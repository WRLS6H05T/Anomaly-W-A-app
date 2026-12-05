<div align="center">

  <h1>Anomaly Watch</h1>

  <p><b>Android and desktop network monitor that flags unverified network activity and unencrypted data in real time.</b></p>

  <p>
    <img src="https://img.shields.io/badge/status-active-2EA043?style=flat-square" alt="Status" />
    <img src="https://img.shields.io/badge/version-2.5-2C2C2C?style=flat-square" alt="Version" />
    <img src="https://img.shields.io/badge/platform-Android%20%C2%B7%20Desktop-007ACC?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/license-MIT-6E40C9?style=flat-square" alt="License" />
  </p>

  <p>
    <a href="https://github.com/WRLS6H05T/Anomaly-W-A-app/raw/main/dist/anomaly-watch-2.5.apk"><b>Download APK</b></a> &nbsp;·&nbsp; <a href="#android-app">Android</a> &nbsp;·&nbsp; <a href="#desktop-app">Desktop</a> &nbsp;·&nbsp; <a href="https://github.com/WRLS6H05T/Anomaly-W-A-app/issues">Issues</a>
  </p>

</div>

---

## Overview

A network monitor that watches live traffic and alerts you when it sees **unverified network activity** or **unencrypted data**. Two builds live in this repo:

| Build | What it watches | Where |
| --- | --- | --- |
| **Desktop** (`server.js`, `lib/`, `public/`) | This computer's sockets: endpoints, processes, listeners | `http://127.0.0.1:4177` |
| **Android** (`android/`) | The phone's networks, Bluetooth LE devices (including drone Remote ID) and plaintext DNS, with background alerts | `dist/anomaly-watch-2.5.apk` |

Both share the same idea: learn what is normal for this device, then flag anything new, and flag anything that is not encrypted.

## Contents

- [Overview](#overview)
- [Install](#install)
- [Android app](#android-app)
- [Desktop app](#desktop-app)
- [Layout](#layout)
- [Limitations (both builds)](#limitations-both-builds)
- [License](#license)

## Install

**Direct download (right-click → Save link as, or just open it on the phone):**
<https://github.com/WRLS6H05T/Anomaly-W-A-app/raw/main/dist/anomaly-watch-2.5.apk>
> `anomaly-watch-2.5.apk` · signed · Android 8.0+ · package `com.wrls6h05t.anomalywatch`
> SHA-256 `5a14f162e23adb6235fc26ec749d124aecd3c9081b65f0d33db0cc9ae2ea78ca` — compare the file before you install it: `sha256sum anomaly-watch-2.5.apk`, or `certutil -hashfile anomaly-watch-2.5.apk SHA256` on Windows. `android/build.sh` prints the hash of whatever it just signed.
> The file also lives in the repo at [`dist/anomaly-watch-2.5.apk`](https://github.com/WRLS6H05T/Anomaly-W-A-app/blob/main/dist/anomaly-watch-2.5.apk) — use its **Download** button if the raw link is blocked by your browser.
>
> **First run:** open the **Traffic** tab and tap the first row → enable Usage access for Anomaly Watch. Android does not report other apps' traffic without it, which is why the list can look empty. The **BLE** tab asks for the Bluetooth scan permission once (no location access); after that, nearby advertisements fill the list while the app is open.

---

## Android app

**Install:** sideload `dist/anomaly-watch-2.5.apk` (Android 8.0 or newer):

```bash
adb install dist/anomaly-watch-2.5.apk
```

or copy the APK to the phone and open it (allow installs from unknown sources once).

Before trusting a build, check its SHA-256 against the line above — the release
keystore is in this repo, so the signature alone does not identify the file (see
[`SECURITY.md`](SECURITY.md)). A per-release device checklist for the ad-block
row, Private DNS states and dual-stack behaviour lives in
[`android/TESTING.md`](android/TESTING.md).

**What it does**

- Measures **per-app traffic** every 4 seconds through `NetworkStatsManager` — bytes up and down per UID over the last two minutes, resolved to an app name. This is the view that works on modern Android without root.
- Lists the phone's **TCP connections from the tunnel itself**, because SELinux keeps `/proc/net/tcp{,6}` away from apps: each relayed flow is reported with its app, remote address, service, plaintext/TLS verdict, risk, open/closed state and the bytes that moved through it. A flow to an endpoint that is not in the baseline raises `unverified-endpoint`.
- **Scans Bluetooth LE advertisements and rates every device it hears.** Passive scanning only — nothing is connected, paired or written to. Each device gets a vulnerability report over the advertisement itself: open UART bridges (Nordic UART, HM‑10/FFE0/FFF0), HID devices that may accept any host, tracker and beacon formats (Apple Find My, iBeacon, Samsung tags, Eddystone), health sensors served without a bond, fixed public addresses, and the plaintext payload anyone in range can read. A new device lands in the alert feed; its row opens the full report with what to check. Scanning runs while the dashboard is open and stops when you leave it.
- **Detects drone Remote ID over Bluetooth** (ASTM F3411 / EN 4709-002). It decodes the Open Drone ID service data on UUID `0xFFFA` — the app code `0x0D`, the rolling counter, and the Basic ID, Location/Vector, System and Operator ID messages, including Bluetooth 5 extended-advertising message packs — and merges the rotating messages into one drone record: serial or CAA registration, aircraft type, airborne/ground status, position, geodetic altitude, height above takeoff, speed and heading, plus the **operator location** and the area the drone is limited to. Drones get their own section at the top of the BLE tab, a `REMOTE ID` badge, and a `drone-remote-id` alert that fills in the identity as further messages arrive.
- **Blocks a small set of ad and tracker hosts at the DNS step.** While the capture is running, a plaintext lookup for a host on a built-in list (`doubleclick.net`, `googlesyndication.com`, the usual exchanges, mobile ad SDKs and attribution trackers — 59 entries) is answered `NXDOMAIN` locally and never forwarded, so nothing on the device or upstream can resolve it. The list is a fixed data set in `AdBlock.java`, nothing is downloaded, and the switch lives at the top of the **Traffic** tab with the number of refused lookups and a per-host list. The row also says whether blocking can see anything on this network at all: **Private DNS**, a DoT/DoH resolver and **IPv6** each carry lookups past the tunnel, and when one of them is in play the row reads *partly blind* and names it instead of showing a confident zero. It reports lookups **seen** against **refused**, so a zero count is explainable rather than mysterious. It is deliberately mild: only hosts that exist to serve ads or measure people are listed, so a site that serves its own ads keeps working, and sign-in, content and update domains are untouched.
- **Relays traffic through a local VpnService** so the clear parts of a connection become visible without root: the tunnel takes the whole IPv4 table, every flow is replayed to its real destination over a socket the VPN protects, and the domain of each **plaintext DNS lookup** is recorded on the way through. TCP payloads are forwarded untouched — no TLS or HTTP inspection. The first two minutes after capture starts only build the domain baseline, so a fresh start does not flood the feed with alerts. The capture is a foreground service with its own notification, so Android keeps it running after you leave the app; it re-arms itself on the next launch once the tunnel has been approved, and **Stop** at the top of the Traffic tab shuts it down until you start it again.
- Fingerprints the network it is attached to (transport, SSID/interface, gateway, DNS servers, Private DNS, VPN, metered) and remembers the ones it has seen.
- Runs in a foreground service, so it keeps watching while the app is closed, and posts a notification for high/critical findings.
- Carries the same look as the desktop dashboard: identical palette, five stat cards with colour rails, segmented tabs, and alert cards with a severity rail, mono metadata and inline Trust/Dismiss actions. The stat row reads **Active apps · BLE devices · BLE at risk · Unverified · Open alerts**, and the tabs are **Alerts · Traffic · Network · BLE**.

**Alerts**

| Alert | Trigger |
| --- | --- |
| `unencrypted-traffic` | A plaintext protocol to a non-loopback peer (severity from the port table) |
| `unverified-endpoint` | Outbound connection to an endpoint that is not in the baseline |
| `unverified-app` | An app not in the baseline transferred data in the last two minutes |
| `unverified-network` | The device joined a network it has never been on before |
| `unencrypted-network` | Wi-Fi/Ethernet with Private DNS off and no VPN — DNS queries leave in clear text |
| `unverified-domain` | An app resolved a domain that is not in the baseline. **Low** for a new domain from a known app, **medium** when the asking app is new too |
| `unverified-ble` | A BLE device was heard for the first time (not in the BLE baseline). Severity follows its report: **low/medium/high/critical** |
| `drone-remote-id` | A drone started broadcasting ASTM F3411 Remote ID over BLE. The alert text is refreshed with the serial, aircraft type, height and operator location as the transmitter rotates through its messages |
| `system` | Informational: baseline established or refreshed |

Open the **Alerts** tab and tap a finding to **Dismiss** it or **Trust** its endpoint. **Re-baseline** accepts the current state as known (BLE devices heard so far included). The **Traffic** tab lists each app with its download/upload bytes for the last two minutes (new apps in amber, known ones in blue), appends the relayed TCP flows (open first, then the ones that ended in the last two minutes), and lists every plaintext DNS lookup with its app and resolver. The **Network** tab shows the current network fingerprint and baseline sizes; the **BLE** tab lists nearby devices sorted by risk, and tapping one opens its vulnerability report.

### BLE vulnerability report

Every report is built from the advertisement alone, so it describes what the device tells the world rather than what a live attack would find:

| Check | What raises it |
| --- | --- |
| Open serial bridge | A UART-over-BLE service (Nordic UART, HM‑10, `FFE0`/`FFF0` clones) — these modules usually accept read/write with no passkey |
| Input device | HID over GATT (`1812`): may accept the next host without confirmation |
| Tracker / beacon | Apple Find My (`0x12`), iBeacon, Apple continuity, Samsung tags, Eddystone — unauthenticated, cloneable, sometimes following you |
| Health or sensor data | Heart rate, thermometer, blood pressure, environment, weight scale served without an explicit bond |
| Address privacy | Fixed IEEE address (trackable everywhere) vs. static random (stable) vs. resolvable private (rotating) |
| Broadcast in the clear | Name, vendor id and service data readable and replayable by any radio nearby — inherent to BLE |

### Drone Remote ID

A drone broadcasting ASTM F3411 Remote ID over BLE is picked out of the normal device list and shown first, under **DRONE REMOTE ID**. The report decodes what the transmitter rotates through, one 25-byte message per advertisement (or a message pack on Bluetooth 5 long range):

| Message | What the report shows |
| --- | --- |
| Basic ID | UAS id (serial number, CAA registration, UTM UUID or session id) and aircraft type |
| Location/Vector | Airborne/ground/emergency status, latitude and longitude, geodetic altitude, height above takeoff, horizontal and vertical speed, heading |
| System | Operator location (takeoff point, live GNSS or fixed), operator altitude, and the area radius/ceiling/floor |
| Operator ID | The CAA operator registration number |

Remote ID is a legal broadcast, not a weakness of the link, so it does not raise the device's risk score. It is worth knowing that the broadcast is **unauthenticated**: it can be cloned or spoofed, and a drone that disables Remote ID — or transmits it only over Wi-Fi Beacon/NAN — never appears in a Bluetooth scan.

**Build it yourself** (no Gradle needed — the script drives aapt2, javac, d8, zipalign and apksigner directly):

```bash
bash android/build.sh        # writes ../dist/anomaly-watch-2.5.apk
```

Requires the Android SDK (build-tools 36.0.0, platform android-34) and any JDK. `android/release.keystore` signs the APK (alias and passwords: `anomalywatch`); keep it if you want later builds to install over this one.

**Android limitations, honestly**

- The flow list is what the **tunnel** can see: IPv4 TCP while capture is running. UDP (including QUIC on UDP 443), IPv6 and anything that never enters the tunnel are invisible, and no listeners can be seen from inside the tunnel, so this build does not claim to detect them. Connections opened before capture started are not listed either.
- Flow attribution uses `getConnectionOwnerUid`, which does not resolve an owner on every build, so a flow can read `unknown app` even though the address and port are exact.
- Android does not expose TLS or HTTP payloads to an unprivileged app, so this build no longer claims to: the tunnel records plaintext DNS only and forwards every other byte untouched.
- Capture covers **IPv4 TCP plus UDP DNS**. QUIC (UDP 443) and IPv6 are not read, so an app that uses only those shows no lookup here. While capture runs the app relays every IPv4 flow, so **Stop** is also the way back to the normal network path.
- A VPN cannot be told which app owns a relayed flow on every build, so a captured lookup can be labelled `unknown app` even though the domain itself is exact.
- The BLE report is **advertisement-level**: it never connects, so it cannot prove whether a device requires pairing, whether its GATT table is open, or which firmware it runs. The address split (public / static random / resolvable private) comes from the two top bits of the address, and installed apps are not attributed to BLE traffic.
- **Remote ID is detected over Bluetooth only.** Wi-Fi Beacon and Wi-Fi NAN Remote ID need a monitor-mode radio, which Android does not give an app, and a drone with Remote ID switched off transmits nothing to find. A drone record is only as complete as the messages heard so far: on Bluetooth 4 the transmitter sends one message per advertisement, so the serial, position and operator can arrive seconds apart, and a drone that stops transmitting keeps its last known values.
- Bluetooth scanning runs only while the dashboard is on screen. Android needs a foreground service of its own (`connectedDevice`) to scan in the background, and this build does not claim that permission.
- With **Private DNS** set to a hostname, lookups are encrypted before they reach the tunnel. The Traffic tab says so and links straight to the setting instead of showing an empty list.
- Per-app traffic requires **Usage access**, granted once in Settings (the Traffic tab links straight there). Until it is granted, only the network-level checks run.
- Ad blocking is **DNS-level and mild by design**: it only affects plaintext DNS crossing the tunnel, so with **Private DNS** set to a hostname (or DoH/DoT in the app itself) the lookups never arrive and nothing is blocked. A blocked host shows up in the app that asked for it as a failure to resolve, which is the intended behaviour; there is no in-page ad hiding. The list is fixed, so new ad hosts are not blocked until they are added.
- Encryption is judged from the port knowledge base, not from packet contents — a service on an unusual port reads as *unknown*.
- Open-Wi-Fi detection (WPA vs. open) needs location permission and a scan, so the app flags *unencrypted DNS* rather than the Wi-Fi cipher.
- The baseline is behavioural: whatever is already running or connected at first launch counts as known. Nothing joins it just for having been seen — only the first scan, **Trust** and **Re-baseline** add entries — and an untrusted entry is forgotten after 30 days, so an endpoint that comes back is reported again.

---

## Desktop app

Runs a small dashboard on `http://127.0.0.1:4177` with zero dependencies — just Node.js.

### Why local

The desktop build reads the operating system's own connection table, so it has to run on the machine it is watching. It binds `127.0.0.1` only; nothing leaves the host.

### Requirements

- Node.js 18 or newer (no `npm install` needed — no dependencies)
- Windows, macOS or Linux
  - Windows: uses `netstat -ano` and `tasklist`
  - macOS/Linux: uses `ss -tunapH`, falling back to `netstat -an`

### Run

```bash
node server.js
# or
npm start
```

Then open http://127.0.0.1:4177. Stop it with Ctrl+C.

### Configuration

| Variable           | Default     | Meaning                       |
| ------------------ | ----------- | ----------------------------- |
| `NETWATCH_PORT`    | `4177`      | HTTP port for the dashboard   |
| `NETWATCH_HOST`    | `127.0.0.1` | Interface to bind. Changing it skips the loopback name check, leaving the session token as the only guard |
| `NETWATCH_POLL_MS` | `2500`      | Scan interval in milliseconds |

Each scan spawns `netstat` (and occasionally `tasklist`/`ps`), so the interval is not free. When no dashboard has been connected for 30 seconds the monitor drops to one scan every 10 seconds (never below that) and keeps learning the baseline; opening the dashboard or calling the API returns it to `NETWATCH_POLL_MS` and triggers an immediate scan. Scans that change nothing are not re-sent to the browser and do not rewrite `data/state.json`.

### How detection works

Every scan is evaluated two ways.

**1. Verified vs unverified (behavioural baseline).** The first scan records every remote endpoint and process it can see into a baseline (`data/state.json`). From then on, a connection to an endpoint that was never in the baseline, or a process that was not, is reported as *unverified*. Trusting an endpoint adds it to an allow-list; dismissing an alert mutes that finding; **Re-baseline** treats everything currently visible as known. A flag is not a promotion: seeing something once never writes it into the baseline, so the same endpoint can be flagged again later. Untrusted endpoints, processes and alert keys are dropped after 30 days, which is what makes that second flag happen.

**2. Encrypted vs unencrypted (port knowledge base).** Each port is classified as TLS, plaintext or unknown from a table of ~70 well-known service ports (`443`, `853`, `5223` → encrypted; `80`, `8080`, `21`, `23`, `143`, `5900` → plaintext). No packet capture is involved, so no admin rights, driver or Npcap is needed.

### Alerts

| Alert | Trigger | Severity |
| --- | --- | --- |
| `unencrypted-traffic` | A plaintext protocol is used to a non-loopback peer | port-dependent (low → critical) |
| `exposed-service` | A high/critical plaintext service is listening on all interfaces (`0.0.0.0` / `::`) | high / critical |
| `unverified-endpoint` | Outbound connection to an endpoint absent from the baseline | low (LAN) / medium (public) |
| `unverified-process` | A process not in the baseline is using the network | medium |
| `system` | Informational: baseline established or refreshed | info |

Alerts are deduplicated, persisted, and survive restarts until dismissed or cleared.

### Dashboard

- Live table: process, PID, protocol, state, endpoint, resolved host name, service, encryption, risk
- Filters: all / unencrypted / unverified / listening, plus free-text search
- **Trust** an endpoint (clears its alerts and suppresses future ones), **Untrust** to reverse it
- **Re-baseline** to accept the current state as known
- Pause/resume the live stream; updates arrive over Server-Sent Events

### HTTP API

Every route needs the run's token, sent as `X-AW-Token` or as `?t=` (which is how the stream gets it, since `EventSource` cannot set headers). The dashboard fetches it from `/api/session` on load. Requests must also carry a loopback `Host` (unless you bind `NETWATCH_HOST` somewhere else on purpose, in which case the token is what protects it), and a request with a foreign `Origin` is refused — that is what stops a page you visit from reading the snapshot through DNS rebinding or clearing the feed with a cross-site POST. After a restart the token changes, so re-read `/api/session`.

| Route | Method | Purpose |
| --- | --- | --- |
| `/api/session` | GET | This run's token (no token required) |
| `/api/state` | GET | Current snapshot (stats, connections, alerts) |
| `/api/stream` | GET | SSE stream of snapshots every poll |
| `/api/trust` | POST `{ ip }` | Trust an endpoint |
| `/api/untrust` | POST `{ ip }` | Remove trust |
| `/api/ack` | POST `{ key }` | Dismiss one alert |
| `/api/alerts/clear` | POST | Clear the alert feed |
| `/api/baseline` | POST | Re-baseline from current state |

Snapshots carry a `version` that increases only when the visible state changes. `/api/stream` sends a frame on those changes alone, so a dashboard left open on an idle machine receives nothing rather than a full snapshot every poll.

---

## Layout

```
server.js                    HTTP server, static files, SSE, actions
lib/collect.js               OS collection, parsing, process names, reverse DNS
lib/classify.js              port knowledge base, address helpers, severity ranking
lib/monitor.js               baseline learning, alert rules, persistence
public/                      desktop dashboard (HTML, CSS, JS)
data/state.json              desktop baseline, trust list, alerts (git-ignored)

android/AndroidManifest.xml  Android package, permissions, service
android/src/…/NetInfo.java   network fingerprint (SSID, gateway, DNS, VPN)
android/src/…/Traffic.java   per-app traffic via NetworkStatsManager
android/src/…/Ports.java     shared port knowledge base
android/src/…/AdBlock.java   ad and tracker host list, matched at the DNS step
android/src/…/BleScan.java   passive BLE advertisement scanning and parsing
android/src/…/BleRisk.java   BLE vulnerability report rules
android/src/…/RemoteId.java  drone Remote ID (ASTM F3411) decoder over BLE
android/src/…/Monitor.java   baseline, alert rules, JSON persistence
android/src/…/WatchService.java  foreground service + notifications
android/src/…/MainActivity.java  dashboard UI
android/build.sh             Gradle-free APK build (aapt2 → javac → d8 → apksigner)
dist/anomaly-watch-2.5.apk   signed, installable Android build
android/TESTING.md           per-release device checklist for the APK
SECURITY.md                  trust model, real limits, hash-vs-signature
```

## Limitations (both builds)

- Port-based encryption classification only — no payload inspection.
- The baseline is behavioural, not signature-based: anything already running at first launch counts as known, so re-baseline after a deliberate change in your habits.
- Desktop reverse DNS is best-effort and skipped for private addresses.
- The APK's signature is not an identity: `android/release.keystore` is in this repo, so verify the file's SHA-256 instead. [`SECURITY.md`](SECURITY.md) explains what each build can and cannot claim.

## License

MIT. The full terms, including the copyright line, are in [LICENSE](LICENSE).

---

<div align="center">
  <sub><b>W1R3L3556H05T</b> &nbsp;·&nbsp; <a href="https://fwstore.attaky.com/en/">Attaky</a> &nbsp;·&nbsp; <a href="https://github.com/WRLS6H05T/Anomaly-W-A-app">Repository</a> &nbsp;·&nbsp; <a href="https://github.com/WRLS6H05T/Anomaly-W-A-app/issues">Issues</a></sub>
</div>
