#!/usr/bin/env python3
"""
SCAVENGER // connection profile + neighbour map
===============================================

    from scavenger import serve
    serve()

Prints a URL. Open it in Safari. Live-updates.

    python3 scavenger.py          # same, blocking

Profiles the connection you are actually on -- addresses, egress, carrier,
DNS behaviour, which outbound ports are permitted, latency -- and then maps
LAN neighbours if there are any to find.

On cellular there are no neighbours (carriers isolate subscribers), so the
profile is the whole story. On Wi-Fi you get both.

Carnets / iOS safe: no subprocess, no /proc, no psutil, no root.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import errno
import http.server
import ipaddress
import json
import os
import random
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass, field

# ---------------------------------------------------------------- constants

LIVENESS_PORTS = (80, 443, 62078, 22)
RECON_PORTS = (80, 443, 53, 22)

FINGERPRINT_PORTS = (
    21, 22, 23, 25, 53, 80, 139, 443, 445, 515, 548, 554, 631, 993,
    1883, 3689, 5000, 5060, 7000, 8008, 8009, 8080, 8443, 8883,
    9100, 32400, 62078,
)

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    139: "netbios", 443: "https", 445: "smb", 515: "lpd", 548: "afp",
    554: "rtsp", 631: "ipp", 993: "imaps", 1883: "mqtt", 3689: "daap",
    5000: "upnp/airplay", 5060: "sip", 7000: "airplay", 8008: "cast",
    8009: "cast-tls", 8080: "http-alt", 8443: "https-alt", 8883: "mqtt-tls",
    9100: "jetdirect", 32400: "plex", 62078: "lockdownd",
}

SIGNATURES = (
    ("iPhone / iPad",      lambda p: 62078 in p),
    ("Apple TV / HomePod", lambda p: 7000 in p or 3689 in p),
    ("Chromecast",         lambda p: 8009 in p or 8008 in p),
    ("Printer",            lambda p: 9100 in p or 631 in p or 515 in p),
    ("Plex server",        lambda p: 32400 in p),
    ("IP camera",          lambda p: 554 in p),
    ("IoT / MQTT hub",     lambda p: 1883 in p or 8883 in p),
    ("NAS / file share",   lambda p: 445 in p or 139 in p or 548 in p),
    ("Router / gateway",   lambda p: 53 in p and (80 in p or 443 in p)),
    ("Unix host",          lambda p: 22 in p),
    ("Web device",         lambda p: 80 in p or 443 in p or 8080 in p),
)

# What the network lets you talk to. Reveals carrier / ISP / captive policy.
PORT_POLICY = (
    ("https",      "github.com",       443,  "baseline web"),
    ("http",       "github.com",        80,  "baseline web"),
    ("ssh",        "github.com",        22,  "often blocked on guest wifi"),
    ("dns-tcp",    "1.1.1.1",           53,  "DNS over TCP"),
    ("dns-tls",    "1.1.1.1",          853,  "encrypted DNS"),
    ("smtp",       "smtp.gmail.com",    25,  "blocked by most carriers"),
    ("submission", "smtp.gmail.com",   587,  "mail sending"),
    ("imaps",      "imap.gmail.com",   993,  "mail sync"),
    ("ntp-tcp",    "time.cloudflare.com", 123, "time sync"),
    ("quic-alt",   "cloudflare.com",  8443,  "alt https"),
)

LATENCY_ANCHORS = (
    ("cloudflare", "1.1.1.1",     443),
    ("google",     "8.8.8.8",     443),
    ("github",     "github.com",  443),
)

EGRESS_V4 = (
    "https://api.ipify.org?format=json",
    "https://ipv4.icanhazip.com",
    "https://ifconfig.me/ip",
)
EGRESS_V6 = (
    "https://api6.ipify.org?format=json",
    "https://ipv6.icanhazip.com",
)
EGRESS_RICH = (
    "https://ipinfo.io/json",
    "https://ifconfig.co/json",
)

CANARIES = ("203.0.113.7", "198.51.100.29")

CGNAT = ipaddress.ip_network("100.64.0.0/10")
NET_10 = ipaddress.ip_network("10.0.0.0/8")
NET_192 = ipaddress.ip_network("192.168.0.0/16")
NET_172 = ipaddress.ip_network("172.16.0.0/12")


class FdExhausted(Exception):
    """Out of file descriptors. Must never be mistaken for a dead host."""


# ---------------------------------------------------------------- limits

def _is_ios() -> bool:
    try:
        u = os.uname()
        return u.sysname == "Darwin" and any(
            k in u.machine.lower() for k in ("iphone", "ipad"))
    except Exception:
        return False


def fd_budget() -> int:
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    except Exception:
        return 24
    if soft <= 0 or soft > 100000:
        soft = 256
    return max(4, (soft - 64) // 4)


def auto_workers(requested=None) -> int:
    ceiling = fd_budget()
    if requested:
        return max(2, min(int(requested), ceiling))
    return max(2, min(24 if _is_ios() else 64, ceiling))


def chunked(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


# ---------------------------------------------------------------- addresses

def address_class(ip):
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return "unknown"
    if a.version == 6:
        if a.is_loopback:
            return "loopback"
        if a.is_link_local:
            return "v6-link-local"
        if a.is_private:
            return "v6-unique-local"
        return "v6-global"
    if a.is_loopback:
        return "loopback"
    if a in CGNAT:
        return "cgnat"
    if a in NET_192:
        return "home"
    if a in NET_172:
        return "private"
    if a in NET_10:
        return "ambiguous"
    return "public"


def local_address(family):
    """Own address on a given family, via the UDP-connect trick (sends nothing)."""
    target = ("8.8.8.8", 80) if family == socket.AF_INET \
        else ("2001:4860:4860::8888", 80)
    s = None
    try:
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.settimeout(0.6)
        s.connect(target)
        return s.getsockname()[0]
    except Exception:
        return ""
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def local_ip() -> str:
    ip = local_address(socket.AF_INET)
    if ip:
        return ip
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return "127.0.0.1"


def default_cidr() -> str:
    try:
        return str(ipaddress.ip_network(local_ip() + "/24", strict=False))
    except Exception:
        return "192.168.1.0/24"


# ---------------------------------------------------------------- probing

def probe(ip, port, timeout):
    """('open'|'refused'|None, rtt_ms). Raises FdExhausted if out of sockets."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError as e:
        if e.errno in (errno.EMFILE, errno.ENFILE):
            raise FdExhausted() from e
        return None, 0.0

    t0 = time.perf_counter()
    try:
        s.settimeout(timeout)
        s.connect((ip, port))
        return "open", (time.perf_counter() - t0) * 1000.0
    except ConnectionRefusedError:
        return "refused", (time.perf_counter() - t0) * 1000.0
    except (socket.timeout, TimeoutError):
        return None, 0.0
    except OSError as e:
        if e.errno in (errno.EMFILE, errno.ENFILE):
            raise FdExhausted() from e
        if e.errno == errno.ECONNRESET:
            return "refused", (time.perf_counter() - t0) * 1000.0
        return None, 0.0
    finally:
        try:
            s.close()
        except Exception:
            pass


ERRNO_LABEL = {
    errno.ECONNREFUSED: "refused",
    errno.ETIMEDOUT: "timed out",
    errno.EHOSTUNREACH: "no route",
    errno.ENETUNREACH: "no route",
    errno.ECONNRESET: "reset",
    errno.EACCES: "denied",
    errno.EPERM: "denied",
    errno.EAFNOSUPPORT: "blocked",
    errno.EADDRNOTAVAIL: "blocked",
}


def connect_ms(host, port, timeout=3.0):
    """(reachable, ms, detail). Detail is always a short readable label."""
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000.0
        s.close()
        return True, ms, "open"
    except socket.gaierror:
        return False, 0.0, "dns failed"
    except ConnectionRefusedError:
        return False, (time.perf_counter() - t0) * 1000.0, "refused"
    except (socket.timeout, TimeoutError):
        return False, 0.0, "timed out"
    except OSError as e:
        return False, 0.0, ERRNO_LABEL.get(e.errno, "blocked")


def _run_probes(targets, ports, timeout, workers):
    out, starved = {}, 0
    jobs = [(ip, p) for ip in targets for p in ports]
    if not jobs:
        return out, 0
    with cf.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = {ex.submit(probe, ip, p, timeout): (ip, p) for ip, p in jobs}
        for fut in cf.as_completed(futs):
            ip, port = futs[fut]
            try:
                state, rtt = fut.result()
            except FdExhausted:
                starved += 1
                continue
            except Exception:
                continue
            if state is None:
                continue
            rec = out.setdefault(ip, {"ports": set(), "rtt": rtt, "via": state})
            if state == "open":
                rec["ports"].add(port)
                rec["via"] = "open"
            if rtt and (not rec["rtt"] or rtt < rec["rtt"]):
                rec["rtt"] = rtt
    return out, starved


# ---------------------------------------------------------------- profiler

def _fetch(url, timeout=4.0):
    req = urllib.request.Request(
        url, headers={"User-Agent": "scavenger/2", "Accept": "*/*"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.read().decode("utf-8", "replace").strip()


def _first_ip(urls, timeout=4.0):
    for u in urls:
        try:
            body = _fetch(u, timeout)
            if body.startswith("{"):
                d = json.loads(body)
                val = d.get("ip") or d.get("address") or ""
            else:
                val = body.split()[0] if body else ""
            ipaddress.ip_address(val)
            return val
        except Exception:
            continue
    return ""


def egress_profile(timeout=4.0):
    """Public-facing identity. Reveals NAT depth and who your carrier is."""
    out = {"v4": "", "v6": "", "org": "", "city": "", "region": "",
           "country": "", "asn": "", "source": "", "online": False}
    for u in EGRESS_RICH:
        try:
            d = json.loads(_fetch(u, timeout))
            out["v4"] = d.get("ip", "") or out["v4"]
            org = d.get("org") or d.get("asn_org") or ""
            if isinstance(d.get("asn"), dict):
                org = org or d["asn"].get("name", "")
                out["asn"] = d["asn"].get("asn", "")
            out["org"] = org
            out["city"] = d.get("city", "")
            out["region"] = d.get("region", "") or d.get("region_name", "")
            out["country"] = d.get("country", "") or d.get("country_iso", "")
            out["source"] = u.split("/")[2]
            break
        except Exception:
            continue
    if not out["v4"]:
        out["v4"] = _first_ip(EGRESS_V4, timeout)
    out["v6"] = _first_ip(EGRESS_V6, timeout)
    out["online"] = bool(out["v4"] or out["v6"])
    if out["org"] and not out["asn"]:
        head = out["org"].split()[0]
        if head.upper().startswith("AS"):
            out["asn"] = head
            out["org"] = out["org"][len(head):].strip()
    return out


def dns_profile(timeout=3.0):
    """Resolver health plus NXDOMAIN-hijack detection."""
    out = {"ok": False, "ms": 0.0, "hijacked": False, "hijack_ip": "",
           "v6_records": False, "detail": ""}
    t0 = time.perf_counter()
    try:
        socket.setdefaulttimeout(timeout)
        socket.gethostbyname("github.com")
        out["ok"] = True
        out["ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    except Exception as e:
        out["detail"] = type(e).__name__
    finally:
        socket.setdefaulttimeout(None)

    tag = "nx-%06x" % random.getrandbits(24)
    try:
        socket.setdefaulttimeout(timeout)
        bogus = socket.gethostbyname(f"{tag}.invalid")
        out["hijacked"] = True
        out["hijack_ip"] = bogus
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(None)

    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo("github.com", 443, socket.AF_INET6)
        out["v6_records"] = bool(infos)
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(None)
    return out


def port_policy(timeout=3.0, workers=10):
    """Which outbound ports this network permits. Fingerprints carrier policy."""
    def one(row):
        name, host, port, note = row
        ok, ms, detail = connect_ms(host, port, timeout)
        return {"name": name, "port": port, "host": host, "note": note,
                "open": ok, "ms": round(ms, 1), "detail": detail}
    rows = []
    try:
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            rows = list(ex.map(one, PORT_POLICY))
    except Exception:
        rows = [one(r) for r in PORT_POLICY]
    rows.sort(key=lambda r: (not r["open"], r["port"]))
    return rows


def latency_profile(timeout=3.0):
    def one(row):
        name, host, port = row
        samples = []
        for _ in range(3):
            ok, ms, _d = connect_ms(host, port, timeout)
            if ok:
                samples.append(ms)
        if not samples:
            return {"name": name, "host": host, "ok": False,
                    "best": 0.0, "worst": 0.0, "jitter": 0.0}
        return {"name": name, "host": host, "ok": True,
                "best": round(min(samples), 1), "worst": round(max(samples), 1),
                "jitter": round(max(samples) - min(samples), 1)}
    try:
        with cf.ThreadPoolExecutor(max_workers=3) as ex:
            return list(ex.map(one, LATENCY_ANCHORS))
    except Exception:
        return [one(r) for r in LATENCY_ANCHORS]


# ---- additive profilers: each is time-boxed and degrades to a safe default ----

DOWNLINK_URL = "https://speed.cloudflare.com/__down?bytes=2000000"  # ~2 MB
CAPTIVE_URLS = (
    ("http://cp.cloudflare.com/", 204, ""),
    ("http://captive.apple.com/hotspot-detect.html", 200, "Success"),
)


def downlink_profile(timeout=6.0):
    """Rough downlink throughput from one timed fetch. Never raises."""
    out = {"ok": False, "mbps": 0.0, "bytes": 0, "ms": 0.0}
    try:
        req = urllib.request.Request(
            DOWNLINK_URL, headers={"User-Agent": "scavenger/2"})
        ctx = ssl.create_default_context()
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            data = r.read()
        dt = time.perf_counter() - t0
        n = len(data)
        if n > 0 and dt > 0:
            out["ok"] = True
            out["bytes"] = n
            out["ms"] = round(dt * 1000.0, 1)
            out["mbps"] = round((n * 8.0) / dt / 1e6, 1)
    except Exception as e:
        out["detail"] = type(e).__name__
    return out


def captive_profile(timeout=3.0):
    """Detect a captive portal / transparent proxy rewriting HTTP. Never raises."""
    out = {"checked": False, "captive": False, "detail": "clear"}
    for url, want_code, want_body in CAPTIVE_URLS:
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "scavenger/2"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                out["checked"] = True
                body = r.read(512).decode("utf-8", "replace")
                code = getattr(r, "status", None) or r.getcode()
                final = r.geturl()
                if code != want_code or (want_body and want_body not in body):
                    out["captive"] = True
                    out["detail"] = f"expected {want_code}, got {code}"
                    return out
                if url.startswith("http://") and final.startswith("https://"):
                    # silent upgrade is fine; a redirect to a *different* host is not
                    pass
                out["detail"] = "clean pass-through"
                return out
        except urllib.error.HTTPError as e:
            out["checked"] = True
            out["captive"] = True
            out["detail"] = f"HTTP {e.code} on liveness URL"
            return out
        except Exception:
            continue
    return out


def reverse_dns(ip, timeout=2.0):
    """PTR lookup for a single address. Returns '' on failure."""
    if not ip:
        return ""
    try:
        socket.setdefaulttimeout(timeout)
        name, _, _ = socket.gethostbyaddr(ip)
        return name or ""
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(None)


def gateway_rtt(gateway, timeout=1.0):
    """Best of a few connects to the gateway's likely-open ports. 0.0 if silent."""
    if not gateway:
        return 0.0
    best = 0.0
    for port in (80, 443, 53):
        ok, ms, _d = connect_ms(gateway, port, timeout)
        if ok and (best == 0.0 or ms < best):
            best = ms
    return round(best, 1)


def link_quality(latency, dns, ports_blocked):
    """One honest line summarising connection health from data already gathered."""
    reachable = [l for l in (latency or []) if l.get("ok")]
    if not reachable:
        return {"grade": "offline", "line": "No anchor reachable -- no usable "
                "internet path right now."}
    worst = max(l["worst"] for l in reachable)
    jit = max(l["jitter"] for l in reachable)
    loss = len([l for l in (latency or []) if not l.get("ok")])
    dms = (dns or {}).get("ms", 0) or 0
    if worst < 40 and jit < 15 and loss == 0:
        g, note = "excellent", "low latency, steady, no loss"
    elif worst < 90 and jit < 40 and loss == 0:
        g, note = "good", "responsive with mild jitter"
    elif worst < 180 and jit < 90:
        g, note = "moderate", "usable but jittery"
    else:
        g, note = "poor", "high latency or unstable"
    extras = []
    if loss:
        extras.append(f"{loss} anchor(s) unreachable")
    if dms and dms > 120:
        extras.append(f"slow DNS ({dms:.0f} ms)")
    if ports_blocked and ports_blocked >= 4:
        extras.append("restrictive egress policy")
    tail = (" -- " + ", ".join(extras)) if extras else ""
    return {"grade": g, "line": f"{note}{tail}."}


def detect_interception(timeout):
    hits = 0
    for ip in CANARIES:
        try:
            state, _ = probe(ip, 80, timeout)
            if state is not None:
                hits += 1
        except Exception:
            pass
    return hits >= 2


def nat_story(local_v4, egress_v4, local_v6, egress_v6):
    """Plain-language account of where this device sits behind NAT."""
    cls = address_class(local_v4) if local_v4 else "unknown"
    bits = []
    if not egress_v4 and not egress_v6:
        return ("No egress detected. Either there is no internet path, or " 
                "outbound requests are being blocked.")
    if local_v4 and egress_v4:
        if local_v4 == egress_v4:
            bits.append("Your local address is also your public address -- "
                        "no NAT, this device is directly addressable.")
        elif cls == "cgnat":
            bits.append(f"Local {local_v4} is carrier-grade NAT space, public "
                        f"is {egress_v4}. You are behind your carrier's NAT "
                        f"and share that public address with many subscribers.")
        elif cls in ("home", "private", "ambiguous"):
            bits.append(f"Local {local_v4} is private, public is {egress_v4} -- "
                        f"standard NAT. Inbound connections cannot reach you "
                        f"unless forwarded.")
    if local_v6:
        c6 = address_class(local_v6)
        if c6 == "v6-global":
            bits.append("You hold a globally routable IPv6 address, so over "
                        "IPv6 there is no NAT at all -- this device is "
                        "directly addressable from the internet.")
        elif c6 == "v6-link-local":
            bits.append("IPv6 is link-local only; no usable v6 route.")
    elif egress_v6:
        bits.append("IPv6 egress works but no local v6 address was found.")
    else:
        bits.append("No IPv6 -- this connection is IPv4 only.")
    return " ".join(bits)


def build_profile(timeout=3.0):
    """Everything knowable about the connection itself. ~5-8 seconds."""
    t0 = time.perf_counter()
    v4 = local_address(socket.AF_INET)
    v6 = local_address(socket.AF_INET6)
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = ""

    egress, dns, ports, lat = {}, {}, [], []
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        f_eg = ex.submit(egress_profile, timeout + 1.0)
        f_dn = ex.submit(dns_profile, timeout)
        f_pp = ex.submit(port_policy, timeout)
        f_la = ex.submit(latency_profile, timeout)
        for fut, key in ((f_eg, "egress"), (f_dn, "dns"),
                         (f_pp, "ports"), (f_la, "lat")):
            try:
                val = fut.result(timeout=25)
            except Exception:
                val = {} if key in ("egress", "dns") else []
            if key == "egress":
                egress = val
            elif key == "dns":
                dns = val
            elif key == "ports":
                ports = val
            else:
                lat = val

    open_ports = [p for p in ports if p["open"]]
    blocked = [p for p in ports if not p["open"]]

    # additive extras, parallel and independently fail-safe
    downlink, captive, rdns = {}, {}, ""
    with cf.ThreadPoolExecutor(max_workers=3) as ex:
        f_dl = ex.submit(downlink_profile)
        f_cp = ex.submit(captive_profile)
        f_rd = ex.submit(reverse_dns, egress.get("v4", ""))
        for fut, key in ((f_dl, "downlink"), (f_cp, "captive"), (f_rd, "rdns")):
            try:
                val = fut.result(timeout=12)
            except Exception:
                val = {} if key != "rdns" else ""
            if key == "downlink":
                downlink = val
            elif key == "captive":
                captive = val
            else:
                rdns = val

    return {
        "hostname": hostname,
        "local_v4": v4, "local_v6": v6,
        "class_v4": address_class(v4) if v4 else "none",
        "class_v6": address_class(v6) if v6 else "none",
        "egress": egress,
        "egress_rdns": rdns,
        "dns": dns,
        "ports": ports,
        "ports_open": len(open_ports),
        "ports_blocked": len(blocked),
        "latency": lat,
        "downlink": downlink,
        "captive": captive,
        "quality": link_quality(lat, dns, len(blocked)),
        "nat": nat_story(v4, egress.get("v4", ""), v6, egress.get("v6", "")),
        "took_ms": round((time.perf_counter() - t0) * 1000),
        "ts": time.time(),
    }


# ---------------------------------------------------------------- LAN model

@dataclass
class Host:
    ip: str
    name: str = ""
    ports: set = field(default_factory=set)
    kind: str = "unknown"
    rtt_ms: float = 0.0
    alive_via: str = ""
    first_seen: float = 0.0
    last_seen: float = 0.0
    misses: int = 0
    is_self: bool = False
    is_gateway: bool = False
    disco_name: str = ""      # friendly name from mDNS/SSDP
    disco_model: str = ""     # model/vendor string if advertised
    disco_src: str = ""       # "mdns" | "ssdp" | "mdns+ssdp"
    services: set = field(default_factory=set)  # advertised service types

    @property
    def sort_key(self):
        try:
            return (0, int(ipaddress.ip_address(self.ip)))
        except Exception:
            return (1, 0)


def classify(ports) -> str:
    for label, test in SIGNATURES:
        try:
            if test(ports):
                return label
        except Exception:
            continue
    return "unknown"


def ports_label(ports):
    if not ports:
        return "no open ports - answered with a reset"
    shown = sorted(ports)[:6]
    bits = [f"{p} {PORT_NAMES.get(p, '')}".strip() for p in shown]
    extra = len(ports) - len(shown)
    return ", ".join(bits) + (f" +{extra} more" if extra else "")


# ================================================================ discovery
#
# Passive-ish device naming via the two protocols home devices announce on:
#   mDNS  (DNS-SD, UDP 5353, group 224.0.0.251)  -- Apple, printers, Chromecast
#   SSDP  (UPnP,   UDP 1900, group 239.255.255.250) -- TVs, routers, media, IoT
#
# Both are multicast. iOS may gate multicast behind the Local Network prompt;
# if the OS blocks it, every function here degrades to an empty dict and logs
# nothing fatal. Nothing in here can raise into the sweep.

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
SSDP_GROUP = "239.255.255.250"
SSDP_PORT = 1900

MDNS_SERVICES = (
    "_services._dns-sd._udp.local",   # meta-query: enumerate service types
    "_device-info._tcp.local",
    "_airplay._tcp.local", "_raop._tcp.local", "_companion-link._tcp.local",
    "_homekit._tcp.local", "_googlecast._tcp.local", "_spotify-connect._tcp.local",
    "_http._tcp.local", "_ipp._tcp.local", "_ipps._tcp.local",
    "_printer._tcp.local", "_pdl-datastream._tcp.local",
    "_smb._tcp.local", "_afpovertcp._tcp.local", "_ssh._tcp.local",
    "_hap._tcp.local", "_amzn-wplay._tcp.local", "_sonos._tcp.local",
)


def _enc_qname(name):
    out = bytearray()
    for label in name.split("."):
        b = label.encode("utf-8")[:63]
        out.append(len(b))
        out += b
    out.append(0)
    return bytes(out)


def _mdns_query(names):
    """One DNS message packing a PTR question per service name."""
    tid = 0  # mDNS ignores the id
    header = struct.pack(">HHHHHH", tid, 0, len(names), 0, 0, 0)
    body = b"".join(_enc_qname(n) + struct.pack(">HH", 12, 1) for n in names)
    return header + body


def _read_name(buf, off):
    """Decode a DNS name at offset, following compression pointers. -> (name, next_off)."""
    labels = []
    jumped = False
    orig = off
    guard = 0
    while True:
        if off >= len(buf):
            break
        length = buf[off]
        if length == 0:
            off += 1
            break
        if (length & 0xC0) == 0xC0:               # compression pointer
            if off + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                orig = off + 2
            off = ptr
            jumped = True
            guard += 1
            if guard > 64:
                break
            continue
        off += 1
        labels.append(buf[off:off + length].decode("utf-8", "replace"))
        off += length
    return ".".join(labels), (orig if jumped else off)


def _parse_txt(rdata):
    """DNS-SD TXT rdata -> dict of key/value pairs."""
    out, i = {}, 0
    while i < len(rdata):
        ln = rdata[i]; i += 1
        chunk = rdata[i:i + ln]; i += ln
        if b"=" in chunk:
            k, v = chunk.split(b"=", 1)
            out[k.decode("utf-8", "replace").lower()] = v.decode("utf-8", "replace")
    return out


def _parse_mdns(buf, src_ip):
    """Pull instance names, models and A-record ip->name links from one response."""
    result = {"instances": [], "a": {}, "txt": {}}
    try:
        if len(buf) < 12:
            return result
        qd, an, ns, ar = struct.unpack(">HHHH", buf[4:12])
        off = 12
        for _ in range(qd):                       # skip questions
            _, off = _read_name(buf, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = _read_name(buf, off)
            if off + 10 > len(buf):
                break
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
            off += 10
            rdata = buf[off:off + rdlen]
            rend = off + rdlen
            if rtype == 12:                        # PTR -> instance name
                inst, _ = _read_name(buf, off)
                if inst and not inst.startswith("_"):
                    result["instances"].append(inst.split("._")[0])
            elif rtype == 16:                      # TXT
                result["txt"].update(_parse_txt(rdata))
            elif rtype == 1 and rdlen == 4:        # A record
                ip = ".".join(str(b) for b in rdata)
                result["a"][ip] = name.split(".")[0]
            off = rend
    except Exception:
        pass
    return result


def mdns_discover(timeout=2.5):
    """Send mDNS service queries, collect names/models keyed by responder ip."""
    found = {}
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        except Exception:
            pass
        s.settimeout(0.4)
        pkt = _mdns_query(MDNS_SERVICES)
        for _ in range(2):
            try:
                s.sendto(pkt, (MDNS_GROUP, MDNS_PORT))
            except Exception:
                break
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except Exception:
                break
            ip = addr[0]
            parsed = _parse_mdns(data, ip)
            rec = found.setdefault(ip, {"name": "", "model": "", "services": set()})
            txt = parsed["txt"]
            model = txt.get("model") or txt.get("md") or txt.get("am") or ""
            if model and not rec["model"]:
                rec["model"] = model
            for inst in parsed["instances"]:
                if inst and not rec["name"]:
                    rec["name"] = inst
            # an A-record maps a friendly hostname to this very ip
            if ip in parsed["a"] and not rec["name"]:
                rec["name"] = parsed["a"][ip]
    except Exception:
        pass
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    return found


def ssdp_discover(timeout=2.5):
    """UPnP M-SEARCH; parse SERVER/ST/USN headers keyed by responder ip."""
    found = {}
    msg = ("M-SEARCH * HTTP/1.1\r\n"
           f"HOST: {SSDP_GROUP}:{SSDP_PORT}\r\n"
           'MAN: "ssdp:discover"\r\n'
           "MX: 1\r\n"
           "ST: ssdp:all\r\n\r\n").encode("ascii")
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        except Exception:
            pass
        s.settimeout(0.4)
        for _ in range(2):
            try:
                s.sendto(msg, (SSDP_GROUP, SSDP_PORT))
            except Exception:
                break
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                continue
            except Exception:
                break
            ip = addr[0]
            headers = _parse_ssdp(data)
            rec = found.setdefault(ip, {"server": "", "model": "", "type": ""})
            if headers.get("server") and not rec["server"]:
                rec["server"] = headers["server"]
            st = headers.get("st") or headers.get("nt") or ""
            if st and not rec["type"]:
                rec["type"] = st.split(":")[-2] if ":" in st else st
    except Exception:
        pass
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    return found


def _parse_ssdp(data):
    out = {}
    try:
        text = data.decode("utf-8", "replace")
        for line in text.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip().lower()] = v.strip()
    except Exception:
        pass
    return out


def discover_devices(timeout=2.5):
    """Run mDNS + SSDP together, fold into one {ip: {...}} map. Never raises."""
    out = {}
    try:
        with cf.ThreadPoolExecutor(max_workers=2) as ex:
            fm = ex.submit(mdns_discover, timeout)
            fs = ex.submit(ssdp_discover, timeout)
            mdns = fm.result(timeout=timeout + 2)
            ssdp = fs.result(timeout=timeout + 2)
    except Exception:
        mdns, ssdp = {}, {}
    for ip, r in mdns.items():
        e = out.setdefault(ip, {"name": "", "model": "", "src": set()})
        if r.get("name"):
            e["name"] = r["name"]
        if r.get("model"):
            e["model"] = r["model"]
        e["src"].add("mdns")
    for ip, r in ssdp.items():
        e = out.setdefault(ip, {"name": "", "model": "", "src": set()})
        if not e["model"] and r.get("server"):
            e["model"] = r["server"].split("UPnP")[0].strip(" ,/")
        if not e["name"] and r.get("type"):
            e["name"] = r["type"]
        e["src"].add("ssdp")
    return out


def sweep_liveness(targets, timeout, workers, retries=1):
    found, starved = _run_probes(targets, LIVENESS_PORTS, timeout, workers)
    for _ in range(max(0, retries)):
        missing = [ip for ip in targets if ip not in found]
        if not missing:
            break
        more, s2 = _run_probes(missing, LIVENESS_PORTS, timeout * 2.0, workers)
        found.update(more)
        starved += s2
    return found, starved


def sweep_ports(ips, timeout, workers):
    res, starved = _run_probes(ips, FINGERPRINT_PORTS, timeout, workers)
    return {ip: rec["ports"] for ip, rec in res.items()}, starved


def resolve_names(ips, workers):
    def one(ip):
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except Exception:
            return ip, ""
    names = {}
    if not ips:
        return names
    try:
        with cf.ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as ex:
            for ip, nm in ex.map(one, ips):
                names[ip] = nm
    except Exception:
        pass
    return names


def recon(targets, gateway, timeout, workers, sample=16):
    picks = []
    if gateway:
        picks.append(gateway)
    pool = [ip for ip in targets if ip != gateway]
    if pool:
        step = max(1, len(pool) // sample)
        picks += pool[::step][:sample]
        tail = random.sample(pool, min(4, len(pool)))
        picks += [ip for ip in tail if ip not in picks]
    found, starved = _run_probes(picks, RECON_PORTS, timeout, workers)
    return {"checked": len(picks), "found": found,
            "gateway_up": bool(gateway and gateway in found),
            "starved": starved}


# ---------------------------------------------------------------- engine

class Scavenger:
    def __init__(self, cidr=None, timeout=0.6, workers=None, resolve=True,
                 forget_after=3, chunk=32, retries=None, verbose=False,
                 force=False):
        self.cidr = cidr or default_cidr()
        self.timeout = float(timeout)
        self.workers = auto_workers(workers)
        self.chunk = max(4, int(chunk))
        self.retries = retries
        self.resolve = resolve
        self.forget_after = forget_after
        self.verbose = verbose
        self.force = force
        self.me = local_ip()
        self.addr_class = address_class(self.me)
        self.hosts = {}
        self.sweeps = 0
        self.last_ms = 0.0
        self.intercepted = False
        self.isolated = False
        self.verdict = ""
        self.starved = 0
        self.phase = "idle"
        self.started = 0.0
        self.events = []
        self.errors = []
        self.profile = {}

        net = ipaddress.ip_network(self.cidr, strict=False)
        self.targets = [str(h) for h in net.hosts()]
        self._target_set = set(self.targets)
        self.gateway = str(next(net.hosts())) if net.num_addresses > 2 else ""
        self.gateway_confirmed = False
        self.gateway_ms = 0.0
        self.disco_timeout = 2.5

    def _log(self, msg):
        self.events.append(msg)
        del self.events[:-10]

    def _err(self, where, exc):
        msg = f"!! {where}: {exc}"
        if self.verbose:
            msg += "\n" + traceback.format_exc()
        self.errors.append(msg)
        del self.errors[:-4]
        self._log(f"!! {where}: {exc}"[:110])

    def _starve(self, n):
        if not n:
            return
        self.starved += n
        old = self.workers
        self.workers = max(2, self.workers // 2)
        if self.workers != old:
            self._log(f"! out of sockets, workers {old} -> {self.workers}")
        time.sleep(0.4)

    def _retries_for_this_sweep(self):
        if self.retries is not None:
            return self.retries
        return 0 if self.sweeps == 0 else 1

    def sweep_iter(self):
        t0 = time.perf_counter()
        self.started = time.time()
        now = time.time()
        self.errors = []
        self.starved = 0

        try:
            # ---- profile the connection itself: always yields something ----
            if not self.profile:
                self.phase = "profiling"
                yield self.snapshot(0.02)
                try:
                    self.profile = build_profile(timeout=3.0)
                    eg = self.profile.get("egress", {})
                    if eg.get("org"):
                        self._log(f"egress via {eg['org']}")
                    self._log(f"{self.profile['ports_open']} outbound ports "
                              f"open, {self.profile['ports_blocked']} blocked")
                except Exception as exc:
                    self._err("profile", exc)

            self.phase = "recon"
            yield self.snapshot(0.15)
            scouted = {}
            try:
                r = recon(self.targets, self.gateway, self.timeout, self.workers)
                self._starve(r["starved"])
                scouted = r["found"]
                if not scouted and not self.force:
                    self.isolated = True
                    self.verdict = self._diagnose(r)
                    self.phase = "isolated"
                    self.last_ms = (time.perf_counter() - t0) * 1000.0
                    self._log(f"no neighbours in {r['checked']} sampled addresses")
                    yield self.snapshot(1.0)
                    return
                if scouted:
                    self.isolated = False
                    self.verdict = ""
            except Exception as exc:
                self._err("recon", exc)

            self.phase = "canary"
            yield self.snapshot(0.2)
            try:
                self.intercepted = detect_interception(self.timeout)
            except Exception as exc:
                self._err("canary", exc)

            known = [ip for ip in self.hosts if ip in self._target_set]
            known_set = set(known)
            order = known + [ip for ip in self.targets if ip not in known_set]
            total = max(1, len(order))
            retries = self._retries_for_this_sweep()

            live, done = dict(scouted), 0
            self._merge(live, now, partial=True)
            self.phase = "liveness"
            for batch in chunked(order, self.chunk):
                try:
                    got, starved = sweep_liveness(
                        batch, self.timeout, self.workers, retries)
                    live.update(got)
                    self._starve(starved)
                except Exception as exc:
                    self._err("liveness", exc)
                done += len(batch)
                self._merge(live, now, partial=True)
                yield self.snapshot(0.2 + 0.5 * done / total)

            ips = list(live.keys())
            self.phase = "fingerprint"
            for i, batch in enumerate(chunked(ips, 8), start=1):
                try:
                    deep, starved = sweep_ports(batch, self.timeout, self.workers)
                    for ip, ports in deep.items():
                        if ip in live:
                            live[ip]["ports"] |= ports
                    self._starve(starved)
                except Exception as exc:
                    self._err("fingerprint", exc)
                self._merge(live, now, partial=True)
                span = max(1, (len(ips) + 7) // 8)
                yield self.snapshot(0.7 + 0.3 * min(1.0, i / span))

            if self.resolve and ips:
                self.phase = "names"
                try:
                    for ip, nm in resolve_names(ips, self.workers).items():
                        if nm and ip in self.hosts:
                            self.hosts[ip].name = nm
                except Exception as exc:
                    self._err("names", exc)

            # multicast device naming (mDNS + SSDP); additive, never fatal
            self.phase = "discover"
            yield self.snapshot(0.95)
            try:
                disco = discover_devices(self.disco_timeout)
                for ip, d in disco.items():
                    h = self.hosts.get(ip)
                    if h is None:
                        continue
                    if d.get("name") and not h.disco_name:
                        h.disco_name = d["name"][:48]
                    if d.get("model") and not h.disco_model:
                        h.disco_model = d["model"][:48]
                    src = "+".join(sorted(d.get("src", [])))
                    if src:
                        h.disco_src = src
                    named = h.disco_name or h.disco_model
                    if named and self.sweeps:
                        self._log(f"~ {ip} is {named}")
                if disco:
                    self._log(f"discovery named {sum(1 for d in disco.values() if d.get('name') or d.get('model'))} device(s)")
            except Exception as exc:
                self._err("discover", exc)

            self._merge(live, now, partial=False)
            try:
                self.gateway_ms = gateway_rtt(self.gateway, self.timeout)
            except Exception:
                pass
            self.sweeps += 1
            self.last_ms = (time.perf_counter() - t0) * 1000.0
            self.phase = "idle"
            yield self.snapshot(1.0)

        except Exception as exc:
            self._err("sweep", exc)
            self.phase = "error"
            yield self.snapshot(0.0)

    def _diagnose(self, r):
        cls = self.addr_class
        if cls == "cgnat":
            return ("Carrier-grade NAT address (100.64.x): this is a mobile "
                    "network. Carriers isolate subscribers from each other, so "
                    "there are no neighbours to find. The connection profile "
                    "above is the real story here.")
        if cls == "ambiguous":
            return ("Nothing answered, not even the gateway, on a 10.x address "
                    "-- the signature of a mobile connection. Carriers hand out "
                    "10.x and block subscribers from seeing each other. If you "
                    "are on Wi-Fi, your router may use a different range than "
                    "the /24 assumed here; pass cidr= explicitly.")
        if cls in ("home", "private"):
            if r.get("gateway_up"):
                return ("The gateway answered but nothing else did. Client "
                        "isolation (guest Wi-Fi / AP isolation) is likely on, "
                        "which stops devices from seeing each other by design.")
            return ("Nothing replied, including the gateway. Either this "
                    "network uses a different range than the /24 assumed here, "
                    "or a firewall is dropping probes silently.")
        if cls == "loopback":
            return "No network interface -- only loopback is available."
        return "Nothing replied to the sampled addresses."

    def _merge(self, live, now, partial):
        try:
            for ip, rec in live.items():
                h = self.hosts.get(ip)
                if h is None:
                    h = Host(ip=ip, first_seen=now)
                    self.hosts[ip] = h
                    if self.sweeps:
                        self._log(f"+ {ip} joined")
                ports = rec.get("ports") or set()
                if not isinstance(ports, set):
                    ports = set(ports)
                h.ports = ports
                kind = classify(ports)
                if kind != "unknown" or h.kind == "unknown":
                    h.kind = kind
                h.rtt_ms = rec.get("rtt") or 0.0
                h.alive_via = rec.get("via") or "unknown"
                h.last_seen = now
                h.misses = 0
                h.is_self = (ip == self.me)
                h.is_gateway = (ip == self.gateway)
                # behavioural gateway confirmation: DNS + web on one host
                if not self.gateway_confirmed and 53 in h.ports and \
                        (80 in h.ports or 443 in h.ports):
                    self.gateway = ip
                    self.gateway_confirmed = True
                    h.is_gateway = True
                    self._log(f"gateway confirmed at {ip}")
            if partial:
                return
            for ip, h in list(self.hosts.items()):
                if ip in live:
                    continue
                h.misses += 1
                if h.misses == 1 and self.sweeps:
                    self._log(f"- {ip} went quiet")
                if h.misses > self.forget_after:
                    del self.hosts[ip]
        except Exception as exc:
            self._err("merge", exc)

    def snapshot(self, progress=1.0):
        try:
            hs = sorted(self.hosts.values(), key=lambda h: h.sort_key)
        except Exception:
            hs = list(self.hosts.values())
        now = time.time()
        return {
            "cidr": self.cidr, "me": self.me, "gateway": self.gateway,
            "addr_class": self.addr_class,
            "sweeps": self.sweeps, "sweep_ms": round(self.last_ms),
            "intercepted": self.intercepted, "starved": self.starved,
            "isolated": self.isolated, "verdict": self.verdict,
            "targets": len(self.targets),
            "alive": sum(1 for h in hs if h.misses == 0),
            "tracked": len(hs),
            "refused": sum(1 for h in hs if h.misses == 0
                           and h.alive_via == "refused"),
            "answered": sum(1 for h in hs if h.misses == 0
                            and h.alive_via != "refused"),
            "quiet": sum(1 for h in hs if h.misses > 0),
            "gateway_confirmed": self.gateway_confirmed,
            "gateway_ms": round(self.gateway_ms, 1),
            "events": list(reversed(self.events)),
            "errors": list(self.errors),
            "phase": self.phase,
            "elapsed": round(now - self.started, 1) if self.started else 0.0,
            "progress": max(0.0, min(1.0, progress)),
            "workers": self.workers, "ts": now,
            "profile": self.profile,
            "hosts": [{
                "ip": h.ip, "name": h.name, "kind": h.kind,
                "ports": sorted(h.ports), "ports_label": ports_label(h.ports),
                "rtt_ms": round(h.rtt_ms, 1), "alive_via": h.alive_via,
                "misses": h.misses, "is_self": h.is_self,
                "is_gateway": h.is_gateway,
                "disco_name": h.disco_name, "disco_model": h.disco_model,
                "disco_src": h.disco_src,
                "age": max(0, int(now - h.first_seen)),
            } for h in hs],
        }


# ---------------------------------------------------------------- page

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SCAVENGER</title>
<style>
  :root{
    --bg:#0b0f19; --panel:#131c2e; --primary:#00ffcc;
    --accent:#ff007f; --warn:#ffaa00; --muted:#8899ac; --dead:#3d4759;
    --ok:#00ff88;
  }
  *{box-sizing:border-box}
  body{background:var(--bg);color:var(--primary);
    font-family:ui-monospace,'SF Mono',Menlo,'Courier New',monospace;
    margin:0;padding:16px 14px 40px;-webkit-text-size-adjust:100%}
  h2{margin:0 0 10px;font-size:15px;letter-spacing:2px;text-transform:uppercase;
    border-bottom:1px solid #00ffcc44;padding-bottom:10px}
  h3{margin:22px 0 10px;font-size:11px;letter-spacing:2px;
    text-transform:uppercase;color:var(--muted);
    border-bottom:1px solid #8899ac22;padding-bottom:6px}
  .tele{color:var(--muted);font-size:11px;line-height:1.8;margin:10px 0}
  .tele b{color:var(--primary);font-weight:600}
  .bar{height:3px;background:var(--panel);border-radius:2px;
    overflow:hidden;margin:10px 0 4px}
  .bar i{display:block;height:100%;width:0%;background:var(--primary);
    transition:width .3s ease}
  .kv{display:grid;grid-template-columns:minmax(88px,auto) 1fr;
    gap:5px 12px;font-size:11.5px;line-height:1.6}
  .kv dt{color:var(--muted)}
  .kv dd{margin:0;color:var(--primary);word-break:break-all}
  .kv dd.off{color:var(--dead)}
  .story{font-size:11.5px;color:var(--muted);line-height:1.8;margin:12px 0 0;
    padding:11px 12px;background:var(--panel);border-radius:3px;
    border-left:2px solid var(--primary)}
  .story.warnpill{border-left-color:var(--warn)}
  .qpill{display:flex;align-items:center;gap:11px;margin:4px 0 16px;
    padding:11px 13px;background:var(--panel);border-radius:4px;
    border-left:3px solid var(--muted)}
  .qpill .qg{font-size:12px;font-weight:700;letter-spacing:2px;
    text-transform:uppercase}
  .qpill .ql{font-size:11px;color:var(--muted);line-height:1.5}
  .qpill.q-excellent,.qpill.q-good{border-left-color:var(--ok)}
  .qpill.q-excellent .qg,.qpill.q-good .qg{color:var(--ok)}
  .qpill.q-moderate{border-left-color:var(--warn)}
  .qpill.q-moderate .qg{color:var(--warn)}
  .qpill.q-poor,.qpill.q-offline{border-left-color:var(--accent)}
  .qpill.q-poor .qg,.qpill.q-offline .qg{color:var(--accent)}
  .spark{font-size:12px;color:var(--ok);letter-spacing:1px}
  .spark .sparkn{color:var(--muted);font-size:10px;letter-spacing:0}
  .plist{display:grid;gap:5px;grid-template-columns:1fr}
  .prow{display:flex;align-items:baseline;gap:9px;font-size:11.5px;
    padding:6px 9px;background:var(--panel);border-radius:3px;
    border-left:2px solid var(--dead)}
  .prow.open{border-left-color:var(--ok)}
  .prow .pn{color:var(--primary);min-width:78px}
  .prow .pp{color:var(--muted);min-width:42px}
  .prow .ps{margin-left:auto;font-size:10.5px}
  .prow.open .ps{color:var(--ok)}
  .prow .ps{color:var(--dead)}
  .prow .note{color:var(--dead);font-size:10px;flex-basis:100%;
    margin-top:3px;padding-left:0}
  .verdict{margin:12px 0;padding:14px;background:var(--panel);
    border:1px solid var(--warn);border-radius:4px}
  .verdict h4{margin:0 0 8px;font-size:12px;color:var(--warn);
    letter-spacing:1px;text-transform:uppercase}
  .verdict p{margin:0;font-size:11.5px;color:var(--muted);line-height:1.8}
  .verdict code{color:var(--primary);background:#0b0f19;
    padding:1px 5px;border-radius:2px;font-size:11px}
  .log{margin:10px 0 14px;padding:9px 11px;background:var(--panel);
    border-left:2px solid var(--accent);border-radius:2px}
  .evt{font-size:11px;color:var(--warn);line-height:1.7}
  .evt.dim{color:var(--dead)}
  .grid{display:grid;gap:11px;
    grid-template-columns:repeat(auto-fill,minmax(250px,1fr))}
  .card{background:var(--panel);border:1px solid #00ffcc55;
    padding:12px 13px;border-radius:4px}
  .card.self{border-color:#ff007f88}
  .card.stale{opacity:.42;border-color:#3d475988}
  .row{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
  .ip{color:var(--accent);font-weight:700;font-size:15px}
  .tag{font-size:9px;letter-spacing:1px;color:var(--bg);
    background:var(--primary);padding:2px 6px;border-radius:2px;
    white-space:nowrap}
  .kind{font-size:12px;color:var(--primary);margin-top:6px}
  .nm{font-size:11px;color:var(--muted);margin-top:3px;word-break:break-all}
  .sub{font-size:11px;color:var(--dead);margin-top:2px}
  .nm .via{color:var(--dead);font-size:10px}
  .ports{font-size:10px;color:var(--muted);margin-top:8px;line-height:1.7}
  .meta{font-size:10px;color:var(--dead);margin-top:7px}
  .dot{display:inline-block;width:7px;height:7px;border-radius:50%;
    background:var(--dead);margin-right:6px;vertical-align:middle}
  .dot.on{background:var(--primary);box-shadow:0 0 6px var(--primary)}
  .warnpill{color:var(--warn)}
</style>
</head>
<body>
<h2><span id="dot" class="dot"></span>Scavenger</h2>
<div id="tele" class="tele">connecting&hellip;</div>
<div class="bar"><i id="bar"></i></div>

<div id="profile"></div>

<h3>Neighbours</h3>
<div id="verdict"></div>
<div id="banners"></div>
<div id="log" class="log"><div class="evt dim">starting</div></div>
<div id="grid" class="grid"></div>

<script>
var esc = function(s){
  return String(s == null ? "" : s).replace(/[&<>"']/g, function(c){
    return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];
  });
};
function row(k, v, off){
  return "<dt>" + esc(k) + "</dt><dd" + (off ? ' class="off"' : "") +
         ">" + esc(v) + "</dd>";
}

function sparkline(hist){
  if (!hist || hist.length < 2) return "";
  var ticks = "\u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588";
  var lo = Math.min.apply(null, hist), hi = Math.max.apply(null, hist);
  var span = (hi - lo) || 1;
  var s = hist.map(function(v){
    var i = Math.round((v - lo) / span * (ticks.length - 1));
    return ticks.charAt(i);
  }).join("");
  return "<br><span class='spark'>alive " + s + " <span class='sparkn'>" +
         lo + "\u2013" + hi + "</span></span>";
}

function renderProfile(p){
  if (!p || !p.local_v4 && !p.local_v6 && !p.egress) return "";
  var eg = p.egress || {}, dns = p.dns || {};
  var h = "";

  if (p.quality && p.quality.grade) {
    h += "<div class='qpill q-" + esc(p.quality.grade) + "'>" +
         "<span class='qg'>" + esc(p.quality.grade) + "</span>" +
         "<span class='ql'>" + esc(p.quality.line) + "</span></div>";
  }

  h += "<h3>This device</h3><dl class='kv'>";
  h += row("local v4", p.local_v4 || "none", !p.local_v4);
  h += row("class", p.class_v4);
  h += row("local v6", p.local_v6 || "none", !p.local_v6);
  if (p.local_v6) h += row("v6 class", p.class_v6);
  if (p.hostname) h += row("hostname", p.hostname);
  h += "</dl>";

  h += "<h3>Egress</h3><dl class='kv'>";
  if (eg.online) {
    h += row("public v4", eg.v4 || "none", !eg.v4);
    h += row("public v6", eg.v6 || "none", !eg.v6);
    if (eg.org) h += row("carrier", (eg.asn ? eg.asn + " " : "") + eg.org);
    if (p.egress_rdns) h += row("public name", p.egress_rdns);
    var loc = [eg.city, eg.region, eg.country].filter(Boolean).join(", ");
    if (loc) h += row("registered", loc);
    if (p.downlink && p.downlink.ok)
      h += row("downlink", "~" + p.downlink.mbps + " Mbps");
  } else {
    h += row("status", "no egress detected", true);
  }
  h += "</dl>";
  if (p.nat) h += "<div class='story'>" + esc(p.nat) + "</div>";

  h += "<h3>DNS</h3><dl class='kv'>";
  h += row("resolver", dns.ok ? "responding, " + dns.ms + " ms"
                              : "failing " + (dns.detail || ""), !dns.ok);
  h += row("nxdomain", dns.hijacked
        ? "HIJACKED -> " + dns.hijack_ip : "honoured", dns.hijacked);
  h += row("v6 records", dns.v6_records ? "returned" : "none", !dns.v6_records);
  h += "</dl>";
  if (dns.hijacked) {
    h += "<div class='story warnpill'>Your resolver answers made-up names " +
         "with a real address. Something is intercepting DNS -- a captive " +
         "portal, an ad-injecting resolver, or a filtering service.</div>";
  }
  if (p.captive && p.captive.captive) {
    h += "<div class='story warnpill'>A captive portal or transparent proxy " +
         "is rewriting HTTP (" + esc(p.captive.detail) + "). Sign in to the " +
         "network before trusting any result below.</div>";
  }

  if (p.ports && p.ports.length) {
    h += "<h3>Outbound ports &middot; " + p.ports_open + " open, " +
         p.ports_blocked + " blocked</h3><div class='plist'>";
    h += p.ports.map(function(x){
      return "<div class='prow" + (x.open ? " open" : "") + "'>" +
        "<span class='pn'>" + esc(x.name) + "</span>" +
        "<span class='pp'>" + x.port + "</span>" +
        "<span class='ps'>" + (x.open ? x.ms + " ms" : esc(x.detail)) +
        "</span><span class='note'>" + esc(x.note) + "</span></div>";
    }).join("");
    h += "</div>";
    if (p.ports_blocked > 0) {
      h += "<div class='story'>Blocked ports are the network's policy " +
           "fingerprint. Carriers commonly block 25 to stop spam; guest " +
           "and corporate Wi-Fi often block 22 and anything unusual.</div>";
    }
  }

  if (p.latency && p.latency.length) {
    h += "<h3>Latency</h3><dl class='kv'>";
    h += p.latency.map(function(l){
      var tag = "";
      if (l.ok) {
        tag = l.jitter < 15 ? " (steady)" : l.jitter < 50
              ? " (some jitter)" : " (unstable)";
      }
      return row(l.name, l.ok
        ? l.best + " ms best, " + l.worst + " ms worst, " +
          l.jitter + " ms jitter" + tag
        : "unreachable", !l.ok);
    }).join("");
    h += "</dl>";
  }
  return h;
}

function render(d){
  var pct = Math.round((d.progress || 0) * 100);
  document.getElementById("bar").style.width = pct + "%";

  var cover = "";
  if (typeof d.answered === "number") {
    var parts = [];
    if (d.answered) parts.push(d.answered + " answered");
    if (d.refused) parts.push(d.refused + " refused");
    if (d.quiet) parts.push(d.quiet + " quiet");
    if (parts.length) cover = " &middot; " + parts.join(", ");
  }
  var gw = (d.gateway_confirmed && d.gateway_ms)
    ? "<br>gateway <b>" + esc(d.gateway) + "</b> &middot; " +
      d.gateway_ms + " ms first hop" : "";
  document.getElementById("tele").innerHTML =
    "<b>" + esc(d.phase) + "</b> " + pct + "% &middot; " + d.elapsed +
    "s &middot; sweep " + d.sweeps + " &middot; " + d.workers + " workers" +
    "<br>range <b>" + esc(d.cidr) + "</b> &middot; <b>" + d.alive +
    "</b> of " + d.targets + " answering" + cover + gw +
    sparkline(d.alive_history);

  document.getElementById("profile").innerHTML = renderProfile(d.profile);

  var v = "";
  if (d.isolated && d.verdict) {
    var t = d.addr_class === "cgnat" ? "You are on cellular"
          : d.addr_class === "ambiguous" ? "This looks like cellular"
          : "Nothing reachable here";
    v = "<div class='verdict'><h4>" + esc(t) + "</h4><p>" + esc(d.verdict) +
        "</p><p style='margin-top:10px'>Scan anyway with " +
        "<code>serve(force=True)</code>, or set the range with " +
        "<code>serve(cidr=&quot;192.168.1.0/24&quot;)</code>.</p></div>";
  }
  document.getElementById("verdict").innerHTML = v;

  var b = "";
  if (d.intercepted) {
    b += "<div class='log' style='border-left-color:var(--warn)'><div class='evt'>" +
      "<b>Every address answers, including ones that cannot exist.</b> " +
      "A captive portal is intercepting connections, so neighbour results " +
      "are fiction. Sign in to the network first.</div></div>";
  }
  if (d.starved) {
    b += "<div class='log'><div class='evt'><b>Ran out of sockets (" +
      d.starved + " probes lost).</b> Those addresses were not checked." +
      "</div></div>";
  }
  document.getElementById("banners").innerHTML = b;

  var ev = (d.events || []).map(function(x){
    return "<div class='evt'>" + esc(x) + "</div>"; }).join("") +
    (d.errors || []).map(function(x){
    return "<div class='evt' style='color:var(--accent)'>" + esc(x) +
           "</div>"; }).join("");
  document.getElementById("log").innerHTML =
    ev || "<div class='evt dim'>no changes yet</div>";

  var grid = document.getElementById("grid");
  if (!d.hosts || !d.hosts.length) {
    grid.innerHTML = d.isolated ? "" :
      "<div class='card'><div class='kind'>sweeping&hellip;</div>" +
      "<div class='ports'>Devices appear here as they answer.</div></div>";
    return;
  }
  grid.innerHTML = d.hosts.map(function(h){
    var cls = "card" + (h.is_self ? " self" : "") + (h.misses ? " stale" : "");
    var tag = h.is_self ? "THIS DEVICE" : h.is_gateway ? "GATEWAY"
            : h.misses ? "QUIET x" + h.misses : "";
    var title = h.disco_name || h.name || h.ip;
    var sub = (h.disco_name || h.name) ? h.ip : "";
    var model = h.disco_model
      ? "<div class='nm'>" + esc(h.disco_model) +
        (h.disco_src ? " <span class='via'>&middot; " + esc(h.disco_src) +
        "</span>" : "") + "</div>" : "";
    return "<div class='" + cls + "'><div class='row'>" +
      "<span class='ip'>" + esc(title) + "</span>" +
      (tag ? "<span class='tag'>" + esc(tag) + "</span>" : "") +
      "</div>" +
      (sub ? "<div class='sub'>" + esc(sub) + "</div>" : "") +
      "<div class='kind'>" + esc(h.kind) + "</div>" +
      model +
      "<div class='ports'>" + esc(h.ports_label) + "</div>" +
      "<div class='meta'>" + h.rtt_ms + " ms &middot; seen " + h.age +
      "s &middot; via " + esc(h.alive_via) + "</div></div>";
  }).join("");
}

var dot = document.getElementById("dot");
var src = new EventSource("/stream");
src.onopen = function(){ dot.className = "dot on"; };
src.onmessage = function(e){ try { render(JSON.parse(e.data)); } catch(x){} };
src.onerror = function(){ dot.className = "dot"; };
</script>
</body>
</html>
"""


# ---------------------------------------------------------------- server

class Engine:
    def __init__(self, sc, interval=8.0):
        self.sc = sc
        self.interval = interval
        self._lock = threading.Lock()
        self._hist = []            # alive count per completed sweep
        self._latest = sc.snapshot(0.0)
        self._stop = threading.Event()
        self._thread = None

    def _record_history(self, snap):
        if snap.get("phase") == "idle":
            self._hist.append(int(snap.get("alive", 0)))
            del self._hist[:-40]
        snap["alive_history"] = list(self._hist)
        return snap

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def latest(self):
        with self._lock:
            return self._latest

    def _loop(self):
        while not self._stop.is_set():
            try:
                for snap in self.sc.sweep_iter():
                    with self._lock:
                        self._latest = self._record_history(snap)
                    if self._stop.is_set():
                        return
            except Exception:
                pass
            wait = 30.0 if self.sc.isolated else self.interval
            if self._stop.wait(wait):
                return


ENGINE = None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _head(self, ctype, **extra):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        for k, v in extra.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            body = PAGE.encode("utf-8")
            self._head("text/html; charset=utf-8",
                       Content_Length=str(len(body)), Cache_Control="no-store")
            self.wfile.write(body)

        elif path == "/data":
            body = json.dumps(ENGINE.latest()).encode("utf-8")
            self._head("application/json",
                       Content_Length=str(len(body)), Cache_Control="no-store")
            self.wfile.write(body)

        elif path == "/stream":
            self._head("text/event-stream; charset=utf-8",
                       Cache_Control="no-cache", Connection="keep-alive",
                       X_Accel_Buffering="no")
            last = None
            try:
                while True:
                    snap = ENGINE.latest()
                    stamp = (snap.get("ts"), snap.get("progress"))
                    if stamp != last:
                        last = stamp
                        self.wfile.write(
                            b"data: " + json.dumps(snap).encode("utf-8")
                            + b"\n\n")
                    else:
                        self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    time.sleep(1.0)
            except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
                pass
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, *a):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _Handle:
    def __init__(self, httpd, engine, url):
        self.httpd, self.engine, self.url = httpd, engine, url

    def stop(self):
        self.engine.stop()
        self.httpd.shutdown()
        self.httpd.server_close()
        print("[*] stopped")

    def snapshot(self):
        return self.engine.latest()

    def profile(self):
        return self.engine.latest().get("profile", {})

    def __repr__(self):
        s = self.engine.latest()
        return (f"<scavenger {self.url} sweep={s['sweeps']} "
                f"alive={s['alive']}/{s['targets']}>")


def serve(cidr=None, port=8080, interval=8.0, timeout=0.6, workers=None,
          resolve=True, chunk=32, retries=None, force=False,
          background=None, host="0.0.0.0"):
    global ENGINE
    if background is None:
        background = _in_notebook()

    sc = Scavenger(cidr=cidr, timeout=timeout, workers=workers,
                   resolve=resolve, chunk=chunk, retries=retries, force=force)
    ENGINE = Engine(sc, interval=interval)
    ENGINE.start()

    httpd, bound = None, port
    for p in range(port, port + 12):
        try:
            httpd = Server((host, p), Handler)
            bound = p
            break
        except OSError as e:
            if e.errno in (errno.EADDRINUSE, errno.EACCES):
                continue
            raise
    if httpd is None:
        ENGINE.stop()
        raise OSError(f"no free port in {port}..{port + 11}")

    url = f"http://localhost:{bound}"
    print(f"[*] profiling connection, then scanning {sc.cidr}")
    print(f"[*] open this in Safari:  {url}")
    if sc.me and not sc.me.startswith("127."):
        print(f"[*] or from another device:  http://{sc.me}:{bound}")
    print("[*] interrupt the kernel to stop" if background
          else "[*] ctrl-c to stop")

    if background:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return _Handle(httpd, ENGINE, url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] stopping")
    finally:
        ENGINE.stop()
        httpd.shutdown()
        httpd.server_close()
    return None


# ---------------------------------------------------------------- text out

def print_profile(p=None, timeout=3.0):
    """Profile the connection and print it. No server, no browser."""
    if p is None:
        print("profiling...", flush=True)
        p = build_profile(timeout)
    eg, dns = p.get("egress", {}), p.get("dns", {})
    q = p.get("quality", {})
    L = ["", "CONNECTION PROFILE", "=" * 58]
    if q.get("grade"):
        L += [f"link         {q['grade'].upper()} -- {q.get('line','')}", ""]
    L += [f"local v4     {p['local_v4'] or 'none'}  ({p['class_v4']})",
         f"local v6     {p['local_v6'] or 'none'}" +
         (f"  ({p['class_v6']})" if p.get("local_v6") else ""),
         f"hostname     {p.get('hostname') or '-'}", ""]
    if eg.get("online"):
        L += [f"public v4    {eg.get('v4') or 'none'}",
              f"public v6    {eg.get('v6') or 'none'}"]
        if eg.get("org"):
            L.append(f"carrier      {eg.get('asn','')} {eg['org']}".strip())
        if p.get("egress_rdns"):
            L.append(f"public name  {p['egress_rdns']}")
        loc = ", ".join(x for x in (eg.get("city"), eg.get("region"),
                                    eg.get("country")) if x)
        if loc:
            L.append(f"registered   {loc}")
        dl = p.get("downlink", {})
        if dl.get("ok"):
            L.append(f"downlink     ~{dl['mbps']} Mbps")
    else:
        L.append("public       no egress detected")
    L += ["", "  " + (p.get("nat") or ""), "",
          f"dns          {'ok ' + str(dns.get('ms')) + ' ms' if dns.get('ok') else 'failing'}",
          f"nxdomain     {'HIJACKED -> ' + dns.get('hijack_ip','') if dns.get('hijacked') else 'honoured'}",
          f"v6 records   {'returned' if dns.get('v6_records') else 'none'}",
          f"captive      {'PORTAL DETECTED -- ' + p['captive'].get('detail','') if p.get('captive',{}).get('captive') else 'clear'}",
          "", f"OUTBOUND PORTS  ({p.get('ports_open',0)} open, "
              f"{p.get('ports_blocked',0)} blocked)", "-" * 58]
    for x in p.get("ports", []):
        state = f"{x['ms']:.0f} ms" if x["open"] else x["detail"]
        L.append(f"  {'OPEN' if x['open'] else '----'}  {x['name']:<11}"
                 f"{x['port']:<6}{state:<12}{x['note']}")
    if p.get("latency"):
        L += ["", "LATENCY", "-" * 58]
        for l in p["latency"]:
            L.append(f"  {l['name']:<12}" + (
                f"{l['best']:.0f} ms best / {l['worst']:.0f} worst "
                f"/ {l['jitter']:.0f} jitter" if l["ok"] else "unreachable"))
    L.append("")
    out = "\n".join(L)
    print(out)
    return p


# ---------------------------------------------------------------- misc

def _in_notebook():
    try:
        from IPython import get_ipython
        return get_ipython() is not None
    except Exception:
        return False


def selftest():
    ip = local_ip()
    L = ["scavenger selftest", "-" * 40,
         f"python      {sys.version.split()[0]}"]
    try:
        u = os.uname()
        L.append(f"platform    {u.sysname} {u.machine}")
    except Exception:
        L.append(f"platform    {sys.platform}")
    L += [f"ios detect  {_is_ios()}", f"fd budget   {fd_budget()}",
          f"workers     {auto_workers()}", f"notebook    {_in_notebook()}",
          f"local v4    {ip} ({address_class(ip)})",
          f"local v6    {local_address(socket.AF_INET6) or 'none'}",
          f"default net {default_cidr()}"]

    def _bind():
        s = Server(("0.0.0.0", 0), Handler)
        s.server_close()

    checks = (("socket", lambda: probe("127.0.0.1", 9, 0.3)),
              ("pool", lambda: _run_probes(["127.0.0.1"], (9, 80), 0.3, 4)),
              ("bind", _bind),
              ("dns", lambda: dns_profile(2.0)),
              ("egress", lambda: egress_profile(3.0)),
              ("policy", lambda: port_policy(2.0)))
    for label, fn in checks:
        t0 = time.perf_counter()
        try:
            fn()
            L.append(f"{label:<11} ok {(time.perf_counter() - t0) * 1000:.0f} ms")
        except Exception as e:
            L.append(f"{label:<11} FAILED {e!r}")
    out = "\n".join(L)
    print(out)
    return out


def _clean_argv(argv):
    out, skip = [], False
    for a in argv:
        if skip:
            skip = False
            continue
        if a == "-f":
            skip = True
            continue
        if a.startswith("--f=") or a.endswith("kernel.json"):
            continue
        out.append(a)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Connection profile + LAN neighbour map, served.")
    ap.add_argument("--cidr", default=None)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--interval", type=float, default=8.0)
    ap.add_argument("--timeout", type=float, default=0.6)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--chunk", type=int, default=32)
    ap.add_argument("--retries", type=int, default=None)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--no-resolve", action="store_true")
    ap.add_argument("--profile", action="store_true",
                    help="print the connection profile and exit")
    ap.add_argument("--discover", action="store_true",
                    help="run mDNS+SSDP device discovery and exit")
    ap.add_argument("--selftest", action="store_true")
    a, _ = ap.parse_known_args(_clean_argv(
        sys.argv[1:] if argv is None else argv))

    if a.selftest:
        selftest()
        return 0
    if a.discover:
        print("discovering (mDNS + SSDP, ~3s)...", flush=True)
        found = discover_devices(3.0)
        if not found:
            print("no devices announced -- either a quiet network, or the OS "
                  "blocked multicast (on iOS, allow Local Network access).")
        for ip in sorted(found, key=lambda x: tuple(
                int(o) for o in x.split(".")) if x.count(".") == 3 else (x,)):
            d = found[ip]
            label = d.get("name") or d.get("model") or "(unnamed)"
            extra = f"  [{d.get('model')}]" if d.get("model") and d.get("name") else ""
            src = "+".join(sorted(d.get("src", [])))
            print(f"  {ip:<16} {label}{extra}   via {src}")
        return 0
    if a.profile:
        print_profile()
        return 0

    serve(cidr=a.cidr, port=a.port, interval=a.interval, timeout=a.timeout,
          workers=a.workers, resolve=not a.no_resolve, chunk=a.chunk,
          retries=a.retries, force=a.force, background=False)
    return 0


if __name__ == "__main__":
    if _in_notebook():
        main()
    else:
        sys.exit(main())
