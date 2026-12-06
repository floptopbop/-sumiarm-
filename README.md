# TRAILS 軌跡

Anonymous touch trails from every tool on this GitHub Pages site, piled into one
3D heat terrain you can fly around and play back.

**Explorer:** this repo's Pages URL (`index.html`).

## How it works
1. Every tool loads `trail.js` with one line in its `<head>`.
2. `trail.js` records taps, drags, slider / toggle / select changes and button
   presses as screen fractions, and posts small batches to an ntfy.sh topic.
   It never records typed text, IPs, cookies or page content.
3. Every hour, the GitHub Action (`.github/workflows/trails.yml`) runs
   `collect_trails.py`, which pulls new batches from ntfy (ntfy only keeps
   ~12 hours), checks them, and appends them to `data/YYYY-MM.jsonl`.
4. The explorer reads `data/` and builds the terrain.

## Opting out
Add `?notrail` to any page URL once; it's remembered in that browser.
`?trail` turns it back on. Browsers sending Global Privacy Control are skipped.
Previews on localhost / Kodo are never logged.

## Notes
- The ntfy topic is in `trail.js`, so the raw stream is effectively public.
  Only anonymous touch data goes through it.
- GitHub pauses scheduled Actions in a repo after 60 days without activity.
  If collecting ever stops, open Actions → collect-trails and press
  "Enable workflow" / "Run workflow".
