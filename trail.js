/* trail.js — anonymous touch/controls recorder for NC's tools.
   Loaded by every page with one line:
     <script src="https://floptopbop.github.io/trails/trail.js" defer></script>
   Records: taps, drags, slider / toggle / select changes, button presses,
   screen size. NEVER records typed text, IPs, cookies, or page content.
   Sends small batches to an ntfy.sh topic; the hourly GitHub Action in the
   trails repo collects them into data/*.jsonl for the TRAILS explorer.
   Opt out: add ?notrail to any URL (remembered), or Global Privacy Control. */
(function () {
  "use strict";

  // ───────────── CONTROL PANEL ─────────────
  var CFG = {
    TOPIC:        "trails-ufd7soh7uwrnergymmb1",            // ntfy topic (set by TRAILS_SETUP)
    ENDPOINT:     "https://ntfy.sh/",
    ALLOW_HOSTS:  /\.github\.io$/i,       // don't log Kodo / localhost previews
    FLUSH_MS:     8000,                   // send a batch at most this often
    MOVE_MS:      60,                     // drag sample spacing
    MAX_EVENTS:   220,                    // per batch before forced flush
    MAX_BYTES:    3800,                   // ntfy turns >4096 B into attachments
    MAX_BATCHES:  150,                    // per page visit (~20 min heavy use)
    QUEUE_KEY:    "trail_q",              // offline retry queue
    QUEUE_MAX:    40,
    LABEL_LEN:    24
  };
  // ─────────────────────────────────────────

  var W = window, D = document, LS = null;
  try { LS = W.localStorage; } catch (e) {}

  function lsGet(k) { try { return LS ? LS.getItem(k) : null; } catch (e) { return null; } }
  function lsSet(k, v) { try { if (LS) LS.setItem(k, v); } catch (e) {} }
  function lsDel(k) { try { if (LS) LS.removeItem(k); } catch (e) {} }

  // ── opt-out ──
  try {
    var q = W.location.search;
    if (/[?&]notrail\b/.test(q)) lsSet("trail_off", "1");
    if (/[?&]trail\b/.test(q)) lsDel("trail_off");
  } catch (e) {}
  if (lsGet("trail_off") === "1") return;
  if (navigator.globalPrivacyControl === true) return;
  if (!CFG.ALLOW_HOSTS.test(W.location.hostname || "")) return;
  if (W.__trailLoaded) return;
  W.__trailLoaded = true;

  var URL_ = CFG.ENDPOINT + CFG.TOPIC;
  var sid = Math.random().toString(36).slice(2, 10);
  var t0 = Date.now();
  var path = (W.location.pathname || "/").replace(/index\.html?$/i, "");
  var buf = [], seq = 0, sent = 0, lastMove = 0, down = false, timer = null;

  function now() { return Date.now() - t0; }
  function nx(v) { var w = W.innerWidth || 1; return Math.max(0, Math.min(1000, Math.round(v / w * 1000))); }
  function ny(v) { var h = W.innerHeight || 1; return Math.max(0, Math.min(1000, Math.round(v / h * 1000))); }
  function clip(s) {
    s = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
    return s.length > CFG.LABEL_LEN ? s.slice(0, CFG.LABEL_LEN) : s;
  }

  function push(ev) {
    if (sent >= CFG.MAX_BATCHES) return;
    buf.push(ev);
    if (buf.length >= CFG.MAX_EVENTS) flush(false);
    else if (!timer) timer = setTimeout(function () { timer = null; flush(false); }, CFG.FLUSH_MS);
  }

  // ── label for a control: id, name, aria, <label>, title, text ──
  function labelOf(el) {
    if (!el) return "";
    var l = el.getAttribute && (el.getAttribute("aria-label") || el.getAttribute("title"));
    if (l) return clip(l);
    if ((el.tagName === "BUTTON" || el.tagName === "A" || el.tagName === "SUMMARY") && el.textContent.trim())
      return clip(el.textContent);
    if (el.id) {
      try {
        var lab = D.querySelector('label[for="' + el.id.replace(/"/g, "") + '"]');
        if (lab && lab.textContent.trim()) return clip(lab.textContent);
      } catch (e) {}
    }
    var p = el.closest && el.closest("label");
    if (p && p.textContent.trim()) return clip(p.textContent);
    if (el.id) return clip(el.id);
    if (el.name) return clip(el.name);
    if (el.tagName === "BUTTON" || el.tagName === "A") return clip(el.textContent);
    return clip(el.tagName ? el.tagName.toLowerCase() : "");
  }

  function centerOf(el) {
    try {
      var r = el.getBoundingClientRect();
      return [nx(r.left + r.width / 2), ny(r.top + r.height / 2)];
    } catch (e) { return [0, 0]; }
  }

  // ── pointer: down / drag / up (no hover) ──
  D.addEventListener("pointerdown", function (e) {
    down = true;
    push([now(), "d", nx(e.clientX), ny(e.clientY)]);
  }, { capture: true, passive: true });

  D.addEventListener("pointermove", function (e) {
    if (!down) return;
    var t = now();
    if (t - lastMove < CFG.MOVE_MS) return;
    lastMove = t;
    push([t, "m", nx(e.clientX), ny(e.clientY)]);
  }, { capture: true, passive: true });

  function up(e) {
    if (!down) return;
    down = false;
    push([now(), "u", nx(e.clientX), ny(e.clientY)]);
  }
  D.addEventListener("pointerup", up, { capture: true, passive: true });
  D.addEventListener("pointercancel", up, { capture: true, passive: true });

  // ── controls: values only for non-text inputs ──
  var VALUE_TYPES = /^(range|number|checkbox|radio|color)$/i;
  D.addEventListener("change", function (e) {
    var el = e.target;
    if (!el || !el.tagName) return;
    var tag = el.tagName, v = "";
    if (tag === "SELECT") v = clip(el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex].text : el.value);
    else if (tag === "INPUT" && VALUE_TYPES.test(el.type)) {
      v = (el.type === "checkbox" || el.type === "radio") ? (el.checked ? "on" : "off") : clip(el.value);
    } else if (tag === "INPUT" && el.type === "file") v = "file";
    else return;                                   // text / textarea / password: never
    var c = centerOf(el);
    push([now(), "c", c[0], c[1], labelOf(el), v]);
  }, { capture: true, passive: true });

  D.addEventListener("click", function (e) {
    var el = e.target && e.target.closest ? e.target.closest("button,a,[role=button],summary") : null;
    if (!el) return;
    var c = centerOf(el);
    push([now(), "b", c[0], c[1], labelOf(el)]);
  }, { capture: true, passive: true });

  // ── visibility / resize ──
  D.addEventListener("visibilitychange", function () {
    push([now(), D.hidden ? "h" : "s", 0, 0]);
    if (D.hidden) flush(true);
  });
  var rz = null;
  W.addEventListener("resize", function () {
    clearTimeout(rz);
    rz = setTimeout(function () { push([now(), "r", W.innerWidth | 0, W.innerHeight | 0]); }, 400);
  });
  W.addEventListener("pagehide", function () { flush(true); });

  // ── batching / sending ──
  function header() {
    return { v: 1, s: sid, p: path, w: W.innerWidth | 0, h: W.innerHeight | 0,
             t0: t0, q: seq, m: (navigator.maxTouchPoints || 0) > 0 ? 1 : 0, e: [] };
  }
  function bytes(str) {
    try { return new TextEncoder().encode(str).length; } catch (e) { return str.length * 3; }
  }
  // split events into messages that each fit under MAX_BYTES
  function pack(events) {
    var out = [], i = 0;
    while (i < events.length) {
      var h = header(), lo = 1, hi = events.length - i, best = 1;
      while (lo <= hi) {                           // largest slice that fits
        var mid = (lo + hi) >> 1;
        h.e = events.slice(i, i + mid);
        if (bytes(JSON.stringify(h)) <= CFG.MAX_BYTES) { best = mid; lo = mid + 1; }
        else hi = mid - 1;
      }
      h.e = events.slice(i, i + best);
      out.push(JSON.stringify(h));
      seq++;
      i += best;
    }
    return out;
  }

  function send(body, beacon) {
    if (beacon && navigator.sendBeacon) {
      try { if (navigator.sendBeacon(URL_, body)) return Promise.resolve(true); } catch (e) {}
    }
    return fetch(URL_, { method: "POST", body: body, keepalive: !!beacon,
                         headers: { "Content-Type": "text/plain" } })
      .then(function (r) { return r.ok; })
      .catch(function () { return false; });
  }

  function loadQueue() { try { return JSON.parse(lsGet(CFG.QUEUE_KEY) || "[]"); } catch (e) { return []; } }
  function saveQueue(a) { if (a.length) lsSet(CFG.QUEUE_KEY, JSON.stringify(a.slice(-CFG.QUEUE_MAX))); else lsDel(CFG.QUEUE_KEY); }

  function flush(beacon) {
    if (timer) { clearTimeout(timer); timer = null; }
    if (!buf.length) return;
    var msgs = pack(buf);
    buf = [];
    msgs.forEach(function (m) {
      if (sent >= CFG.MAX_BATCHES) return;
      sent++;
      send(m, beacon).then(function (ok) {
        if (!ok) { var a = loadQueue(); a.push(m); saveQueue(a); }
      });
    });
  }

  // retry anything left over from an offline visit (spaced out for ntfy's rate limit)
  function drainQueue() {
    var a = loadQueue();
    if (!a.length) return;
    saveQueue([]);
    a.forEach(function (m, i) {
      setTimeout(function () {
        send(m, false).then(function (ok) { if (!ok) { var b = loadQueue(); b.push(m); saveQueue(b); } });
      }, 1500 + i * 5500);
    });
  }

  push([0, "o", nx(0), ny(0)]);                    // page opened
  setTimeout(drainQueue, 3000);
})();
