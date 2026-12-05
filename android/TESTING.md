# Device test checklist — Anomaly Watch 2.5 (Android)

The ad-block row in the **Traffic** tab reports a different state depending on
whether the switch is on, whether the capture is running, and whether the DNS
lookups can actually be seen. Every state below is covered by unit-level checks
in the build, but only a real phone with a real network can confirm the row tells
the truth. Run this once per release and write the result into the sign-off at the
bottom.

**None of this needs root.** Budget 20 minutes. You need one phone (Android 8+)
and one network you can change DNS settings on.

## 0. Install and check the hash first

```bash
adb install -r dist/anomaly-watch-2.5.apk
sha256sum dist/anomaly-watch-2.5.apk   # must equal the SHA-256 in README.md
```

Open the app → **Traffic** → tap the "Per-app traffic is hidden" row → enable
**Usage access** for Anomaly Watch. Then start the capture: the first row offers
**Start capture**, accept the VPN consent dialog.

- [ ] The Android key (VPN) icon is present in the status bar.
- [ ] **Network** tab shows a real SSID or carrier, DNS servers and a gateway.

## 1. Switch off

Turn the **Ad blocking** switch off.

- [ ] Title: `Ad blocking is off`
- [ ] Detail: `<n> ad and tracker hosts resolve normally.`
- [ ] No `BLOCKED` section appears in the Traffic tab, and no host is refused:
      open any page with display ads and let it load fully — the ads appear.
- [ ] `RELAYED FLOWS` still fills up, so the capture is untouched by the switch.

## 2. Capture stopped

Press **Stop** at the top of the Traffic tab (or use the notification's Stop
action) while the switch is **on**.

- [ ] Title: `Ad blocking is on · capture is off`
- [ ] Detail: `Starts with the capture · <n> hosts on the list`
- [ ] No `PLAINTEXT DNS` section and no `BLOCKED` section: nothing is being
      claimed while nothing runs.
- [ ] The VPN key icon is gone from the status bar.
- [ ] Start the capture again → the title returns to `Ad blocking is on`.

## 3. Private DNS **off**, capture on

Android Settings → Network & internet → Private DNS → **Off**. Start the capture
with the switch on, then browse for two or three minutes.

- [ ] Title: `Ad blocking is on` — with **no** third line of explanation.
- [ ] Detail looks like `<n> lookups seen · <m> refused · <k> hosts on the list`,
      and `n` grows while you browse.
- [ ] A site whose ad host is on the list (for example a page with
      `doubleclick.net` or `scorecardresearch.com` ad slots) produces a
      `BLOCKED · <m> · REFUSED AT DNS` section, one row per refused host.
- [ ] `BLOCKED` rows show the asking app and the refused domain.

## 4. Private DNS **on**, with a hostname

Private DNS → **Hostname**, enter `one.one.one.one` (or any DoT provider).
Reload a page, then look at the row.

- [ ] Title: `Ad blocking is on · partly blind`
- [ ] A third line explains why, naming Private DNS (and DoT/DoH if the phone
      reports them), ending with `lookups on those paths are neither seen nor
      refused.`
- [ ] `refused` may stay at 0: that is the honest answer here, because the
      lookups bypass the tunnel's DNS step.
- [ ] Set Private DNS back to **Off** and reload: the third line disappears and
      the row returns to `Ad blocking is on`. **This transition is the core of
      the test** — a stale "partly blind" state that sticks after the cause is
      gone is a bug.

## 5. Private DNS **Automatic**

- [ ] Record which state appears. `Automatic` follows the network: on a network
      that offers DoT it behaves like section 4, elsewhere like section 3.
- [ ] Move between Wi-Fi and mobile data; the state should follow within a scan
      or two, never stay stuck on the wrong one.

## 6. Dual-stack network

On a network with IPv6 (most home routers and mobile data), open the **Network**
tab.

- [ ] An `IPv6` line reads `present · only IPv4 flows are relayed` when the
      network really hands out a global address.
- [ ] On an IPv4-only network that line is absent or reads no IPv6 — it must not
      claim IPv6 because of a link-local or ULA address.
- [ ] With IPv6 present, ad blocking still works for IPv4 lookups; the row does
      not claim to cover IPv6-only traffic.

## 7. Optional: browser DoH

Turn on DNS-over-HTTPS inside a browser (Firefox: "DNS over HTTPS", or Chrome's
secure DNS), keep Private DNS **Off**, and browse.

- [ ] `lookups seen` stops growing for that browser's traffic while pages still
      load.
- [ ] If it sits at zero for a while, the row appends
      `no plaintext lookup yet — if that stays at zero while you browse, the
      lookups are leaving by another path`.
- [ ] Turn browser DoH off: the counts resume. No "partly blind" title is claimed
      here, because the phone cannot tell why a lookup is missing.

## Sign-off evidence

For each numbered section above, capture:

1. A screenshot of the ad-block row (title + detail, and the third line when
   present).
2. The device model, Android version and `Build.FINGERPRINT` if you can, plus
   the private-DNS setting in force.
3. The four titles you actually observed, in order, and which network each was
   on.

If a state fails, attach a `adb logcat` capture taken while reproducing it, plus
the screenshot — that is enough to tell whether the signal (`dnsSeen`,
`adBlockNote`, IPv6 flag) or only its wording is wrong.

| Section | State expected | Observed | Pass |
| --- | --- | --- | --- |
| 1 | `Ad blocking is off` | | |
| 2 | `Ad blocking is on · capture is off` | | |
| 3 | `Ad blocking is on` | | |
| 4 | `Ad blocking is on · partly blind` + reason | | |
| 5 | follows the network | | |
| 6 | IPv6 line only for a routable address | | |
| 7 | lookups drop out, counts resume | | |
