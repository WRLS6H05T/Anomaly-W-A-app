# Trust model and known gaps

Anomaly Watch reads what your device already knows about its own traffic. It is a
reporting tool, not a firewall, not an antivirus, and not a guarantee. This file
states what it can back up, what it cannot, and how to tell a build you should
trust from one you should not.

## What the desktop build can honestly claim

- It **binds `127.0.0.1`** by default. Requests are additionally checked: the
  `Host` header must name the loopback host (or the deliberate `NETWATCH_HOST`),
  a foreign `Origin` is refused, and every `/api/*` request needs the per-run
  token handed out by `GET /api/session`. The token lives in memory and changes
  on every restart, so a page that was left open re-fetches it and a stale link
  stops working.
- Setting `NETWATCH_HOST=0.0.0.0` (or `::`) deliberately exposes the dashboard to
  the local network. The name check is then skipped, and the token becomes the
  only thing in the way — that is a choice you make, not a default.
- It **makes no outbound connections of its own** except best-effort reverse DNS
  (`PTR`) lookups for public endpoints, which go to the resolver your machine is
  already using. No telemetry, no accounts, no update check.
- Everything it learns stays in `data/state.json`: endpoint addresses, process
  names, trust list, alert feed. That file is git-ignored and never uploaded.

## What it cannot do

- **It does not inspect payloads.** "Encrypted" is a guess from the port and a
  few protocol hints; a service on 443 that speaks plaintext will look encrypted,
  and TLS on an odd port will look plaintext.
- **The baseline is behavioural, not signature-based.** What is present at the
  first scan counts as known, so malware already resident when you install is
  inside the baseline. The baseline now only learns the first scan, explicit
  **Trust** and **Re-baseline**, and forgets untrusted entries after 30 days —
  which is a delay, not a detection.
- **It cannot block anything on the desktop.** Blocking needs packet filtering
  and administrator rights; the desktop build only reports.

## Android: what ad blocking does and does not cover

Blocking happens at the DNS step of the local VPN: a listed host is answered with
`NXDOMAIN` before the query is forwarded. That means:

- Only the hosts on the short curated list are refused. There is no downloaded
  blocklist.
- A lookup that leaves by another path is neither seen nor refused: Private DNS
  (DoT/DoH) with a hostname, an app with a hard-coded resolver over its own
  encrypted transport, or IPv6-only traffic. The Traffic tab says so in the row
  title instead of claiming coverage it does not have.
- Ads served from the same hostname as the content (first-party or shared CDN)
  are not on the list and will load.

## Signatures are not authorship

`android/release.keystore` and its password are **in this repository**. Anyone
with a copy of the repo can sign an APK that Android will install as an update
over the official one, with the same package name and the same signature.

So the APK signature proves only that the file was signed with that published
key — not who built it, and not that it is the build described in the README.

**Verify the hash, not the signature:**

```bash
sha256sum anomaly-watch-2.5.apk        # or: shasum -a 256
certutil -hashfile anomaly-watch-2.5.apk SHA256   # Windows
```

and compare it with the SHA-256 printed in `README.md`. `android/build.sh` prints
the hash of the file it just signed, and the APK is fully rebuildable from the
sources in `android/`. If a hash does not match, do not install the file.

The app asks for: Usage access (per-app traffic), the VPN consent dialog (the
capture), Bluetooth scan (`neverForLocation`) and notification permission. On
Android 11 and older the manifest also declares `ACCESS_FINE_LOCATION`, capped
with `maxSdkVersion="30"`, because a BLE scan cannot be started there without it;
the app never reads location. It does not request contacts, storage, or the
ability to draw over other apps.

## Reporting a problem

Open an issue on the repository. Do **not** paste your `data/state.json` or an
Android state dump into a public issue: both contain your endpoints, process
names and app usage.
