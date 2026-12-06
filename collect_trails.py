# collect_trails.py — runs hourly in the trails repo's GitHub Action.
# Pulls new batches from the ntfy topic (ntfy only keeps ~12 h), validates
# them, and appends them to data/YYYY-MM.jsonl. data/index.json lists the
# files for the TRAILS explorer. Standard library only.

# ───────────────────────── CONTROL PANEL ─────────────────────────
TOPIC        = "trails-ufd7soh7uwrnergymmb1"
NTFY         = "https://ntfy.sh"
DATA_DIR     = "data"
STATE_FILE   = "data/state.json"
INDEX_FILE   = "data/index.json"
FIRST_SINCE  = "all"          # first run: everything ntfy still has cached
MAX_EVENTS   = 600            # per batch; anything bigger is junk
MAX_LABEL    = 40
# ──────────────────────────────────────────────────────────────────

import json, os, re, time, urllib.request
from datetime import datetime, timezone

KINDS = set("odmucbhsr")
PATH_RE = re.compile(r"^/[\w\-./%~]{0,200}$")


def load(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, separators=(",", ":"), sort_keys=True)
        f.write("\n")


def num(v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if v != v or v < lo or v > hi:
        return None
    return v


def clean_event(e):
    if not isinstance(e, list) or len(e) < 4 or len(e) > 6:
        return None
    t = num(e[0], 0, 86400000 * 2)
    k = e[1] if isinstance(e[1], str) and e[1] in KINDS else None
    x = num(e[2], 0, 100000)
    y = num(e[3], 0, 100000)
    if t is None or k is None or x is None or y is None:
        return None
    out = [int(t), k, int(x), int(y)]
    for extra in e[4:]:
        out.append(str(extra)[:MAX_LABEL] if extra is not None else "")
    return out


def clean_batch(b):
    if not isinstance(b, dict) or b.get("v") != 1:
        return None
    s, p = b.get("s"), b.get("p")
    if not (isinstance(s, str) and re.fullmatch(r"[a-z0-9]{4,16}", s)):
        return None
    if not (isinstance(p, str) and PATH_RE.match(p)):
        return None
    w, h = num(b.get("w"), 1, 20000), num(b.get("h"), 1, 20000)
    t0 = num(b.get("t0"), 1.5e12, 4.0e12)
    q = num(b.get("q"), 0, 100000)
    ev = b.get("e")
    if None in (w, h, t0, q) or not isinstance(ev, list) or not ev or len(ev) > MAX_EVENTS:
        return None
    events = [c for c in (clean_event(e) for e in ev) if c]
    if not events:
        return None
    return {"s": s, "p": p, "w": int(w), "h": int(h), "t0": int(t0), "q": int(q),
            "m": 1 if b.get("m") else 0, "e": events}


def fetch(since):
    url = f"{NTFY}/{TOPIC}/json?poll=1&since={since}"
    req = urllib.request.Request(url, headers={"User-Agent": "trails-collector"})
    with urllib.request.urlopen(req, timeout=60) as r:
        truncated = r.headers.get("X-Messages-Truncated") == "1"
        body = r.read().decode("utf-8", "replace")
    msgs = []
    for line in body.splitlines():
        try:
            m = json.loads(line)
        except Exception:
            continue
        if m.get("event") == "message" and isinstance(m.get("message"), str):
            msgs.append(m)
    return msgs, truncated


def run():
    state = load(STATE_FILE, {})
    since_t = state.get("since_t")
    seen = set(state.get("seen_ids", []))
    since = str(int(since_t)) if since_t else FIRST_SINCE

    msgs, truncated = fetch(since)
    print(f"├── fetched {len(msgs)} messages since {since}" + ("  (TRUNCATED)" if truncated else ""))

    added, rejected = {}, 0
    max_t = since_t or 0
    for m in sorted(msgs, key=lambda m: m.get("time", 0)):
        mid, mt = m.get("id"), int(m.get("time", 0))
        if mid in seen:
            continue
        try:
            batch = clean_batch(json.loads(m["message"]))
        except Exception:
            batch = None
        if not batch:
            rejected += 1
        else:
            batch["_t"] = mt
            month = datetime.fromtimestamp(mt, timezone.utc).strftime("%Y-%m")
            added.setdefault(month, []).append(batch)
        if mt > max_t:
            max_t, seen = mt, set()
        if mt == max_t:
            seen.add(mid)

    os.makedirs(DATA_DIR, exist_ok=True)
    index = load(INDEX_FILE, {"files": {}})
    files = index.setdefault("files", {})
    for month, batches in sorted(added.items()):
        name = f"{month}.jsonl"
        with open(os.path.join(DATA_DIR, name), "a", encoding="utf-8") as f:
            for b in batches:
                f.write(json.dumps(b, separators=(",", ":")) + "\n")
        files[name] = files.get(name, 0) + len(batches)
        print(f"├── {name}: +{len(batches)}")

    total = sum(len(v) for v in added.values())
    if total:
        index["updated"] = int(time.time())
        save(INDEX_FILE, index)
    save(STATE_FILE, {"since_t": max_t or None, "seen_ids": sorted(seen)})
    print(f"└── added {total}, rejected {rejected}")


if __name__ == "__main__":
    run()
