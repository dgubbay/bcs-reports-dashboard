# BCS Reports Dashboard

The BCS Reports Hub in the **clusters** design (Dec 2026).

- **Header:** report count, feed time, **Refresh** (re-reads the feed) and **Lock** (forgets the password on this device).
- **Live pulse:** stat tiles built into the encrypted feed (finance, sales, outbound and marketing numbers). A tile with no source says "No feed yet". Hover a tile for its source; click it to show its department.
- **Center:** the newest Meeting Prep brief sits in the middle of the hub with the clusters arranged around it. Hover it to read the brief in a large panel; click to pin; Esc to close. Hovering any report in a cluster does the same.
- **Clusters:** one per department. Hover a cluster to expand it, click its core to pin it, click a report to open it full size (‹ › to step through, Esc to go back). Outbound shows the live slides of the public [BCS outbound board](https://dgubbay.github.io/bcs-outbound-board/).
- Only routinely scheduled recurring reports plus the Department Projects pages are published, newest version of each.

## Where the reports come from

Encrypted reports are published into `data/` by the daily publisher: an encrypted feed at `data/index.html` plus encrypted report files. The viewer reads that feed via `data-hub="./data/"` on the `<html>` tag, and checks for updates every five minutes and whenever the tab regains focus.

Everything in `data/` is encrypted with StatiCrypt. This page asks for the password, decrypts in the browser, and stores nothing but the same "remember me" key. No report content, stat value or password is kept in this repo in plaintext.

## Files

- `index.html`, `styles.css`, `app.js` — the dashboard
- `fonts/` — Inter and Outfit (latin subsets, SIL Open Font License)
- `three.module.min.js`, `CSS3DRenderer.js` — used by the previous 3D viewer (kept, unused)
- `data/` — encrypted report feed (written by the daily publisher)
