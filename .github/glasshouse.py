#!/usr/bin/env python3
"""
GLASS HOUSE // loader
=====================

Bolts GLASS_HOUSE.html onto scavenger without editing scavenger.py.

    from glasshouse import serve
    serve()

Prints two URLs:
    /       scavenger's own page   (unchanged)
    /lab    glass house            (fingerprint audit + scavenger profile merged)

Because /lab is served from the same origin as /data, the page can read
scavenger's live JSON with no CORS trouble and no permission prompt.

Keep GLASS_HOUSE.html in the same folder as this file. Edit it in Koder and
just reload Safari -- it is re-read from disk on every request, no restart.

    python3 glasshouse.py          # blocking, same thing

Single-file builds set EMBEDDED_PAGE (see build.py); when that is set the
disk lookup is skipped entirely and nothing outside this file is needed.
"""

from __future__ import annotations

import os
import sys

# build.py replaces this line with the full text of GLASS_HOUSE.html.
# Leave it as None for the normal two-file layout.
EMBEDDED_PAGE = None

try:
    import scavenger
except ImportError as exc:                      # notebook-safe: no sys.exit
    raise ImportError(
        "glasshouse: scavenger not importable. Put scavenger.py in the same "
        "folder as this file (or the notebook's folder), then re-run."
    ) from exc


def _candidate_dirs():
    """Directories GLASS_HOUSE.html might actually be sitting in, roughly
    most-to-least likely to be right *now*.

    None of these is trustworthy alone in a notebook:
      - dirname(__file__) only exists for a real script run, not a pasted
        cell.
      - scavenger.__file__ reflects wherever scavenger.py was loaded from
        -- which is fine on a fresh kernel, but a Carnets/Jupyter kernel
        can stay running for a while. If you rename or move the project
        folder without restarting it, the already-imported module keeps
        pointing at the OLD location (import doesn't notice files moving
        on disk), so this can be stale.
      - os.getcwd() is usually right for Carnets (it tracks the open
        notebook's folder) but isn't guaranteed.

    So: collect all of them and let _find_page_file() below check which
    one(s) actually contain the file, instead of trusting any single one.
    """
    dirs = []
    try:
        dirs.append(os.path.dirname(os.path.abspath(__file__)))
    except NameError:
        pass
    try:
        dirs.append(os.getcwd())
    except Exception:
        pass
    try:
        dirs.append(os.path.dirname(os.path.abspath(scavenger.__file__)))
    except Exception:
        pass
    seen, out = set(), []
    for d in dirs:
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out or [os.getcwd()]


def _find_page_file() -> str:
    """Find GLASS_HOUSE.html across the candidate directories.

    Checks each candidate for an exact "GLASS_HOUSE.html", then -- in case
    a folder name picked up an invisible trailing space or similar from
    the iOS keyboard's predictive text -- falls back to actually listing
    each directory and matching the filename case/whitespace-insensitively.
    If nothing is found anywhere, returns a path under the first candidate
    purely so the "missing" message below points somewhere sensible.
    """
    candidates = _candidate_dirs()
    for d in candidates:
        exact = os.path.join(d, "GLASS_HOUSE.html")
        if os.path.exists(exact):
            return exact
        try:
            for name in os.listdir(d):
                if name.strip().lower() == "glass_house.html":
                    return os.path.join(d, name)
        except OSError:
            continue
    return os.path.join(candidates[0], "GLASS_HOUSE.html")


PAGE_FILE = "<embedded>" if EMBEDDED_PAGE else _find_page_file()
HERE = os.path.dirname(PAGE_FILE)

_MISSING = """<!DOCTYPE html><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<body style="font:600 20px -apple-system;padding:24px;background:#FBFAF7;color:#101014">
<h1 style="font-size:32px">GLASS_HOUSE.html not found</h1>
<p>Expected it at:</p>
<p style="font-family:Menlo,monospace;font-size:15px;word-break:break-all;
   background:#fff;border-left:8px solid #E8241B;padding:12px">{path}</p>
<p>Drop the file there and reload. Scavenger's own page is still at
<a href="/">/</a>.</p>
</body>"""


def _read_page() -> bytes:
    """Embedded build: return the baked-in page. Otherwise re-read from disk
    every request so edits in Koder show up on reload."""
    if EMBEDDED_PAGE:
        return EMBEDDED_PAGE.encode("utf-8")
    try:
        with open(PAGE_FILE, "r", encoding="utf-8") as f:
            return f.read().encode("utf-8")
    except OSError:
        return _MISSING.format(path=PAGE_FILE).encode("utf-8")


class LabHandler(scavenger.Handler):
    """scavenger.Handler + a /lab route + permissive CORS on the JSON."""

    def _head(self, ctype, **extra):
        # Same-origin needs nothing, but this lets you open the html straight
        # from Koder (file://) and still reach /data.
        extra.setdefault("Access_Control_Allow_Origin", "*")
        super()._head(ctype, **extra)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/lab", "/lab/", "/glasshouse"):
            body = _read_page()
            self._head("text/html; charset=utf-8",
                       Content_Length=str(len(body)),
                       Cache_Control="no-store")
            self.wfile.write(body)
            return
        super().do_GET()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(**kw):
    """Same signature as scavenger.serve(). Adds the /lab route."""
    original = scavenger.Handler
    scavenger.Handler = LabHandler
    try:
        if not EMBEDDED_PAGE and not os.path.exists(PAGE_FILE):
            print(f"[!] GLASS_HOUSE.html missing at {PAGE_FILE}")
            print("[!] /lab will show a placeholder until you add it")
        handle = scavenger.serve(**kw)
    finally:
        # serve() has already bound the class; restore so re-imports are clean
        scavenger.Handler = original

    if handle is not None:                      # notebook / background mode
        print(f"[*] glass house:  {handle.url}/lab")
        try:
            handle.lab = handle.url + "/lab"
        except Exception:
            pass
    return handle


def main():
    print("[*] glass house loader"
          + ("  (single-file build)" if EMBEDDED_PAGE else ""))
    serve(background=False)
    return 0


if __name__ == "__main__":
    if scavenger._in_notebook():
        main()
    else:
        sys.exit(main())
