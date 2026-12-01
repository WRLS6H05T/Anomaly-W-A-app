package com.wrls6h05t.anomalywatch;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Turns what a BLE device broadcasts into a vulnerability report.
 *
 * Every check is about the advertisement itself, because that is all a passive
 * scanner can see without pairing. The weak spots covered are the ones that
 * show up in the air: open UART bridges, HID devices that may accept any host,
 * tracker and beacon formats, fixed addresses, and the fact that the payload
 * is a plaintext broadcast anyone nearby can read and replay. What the report
 * cannot say — whether pairing is required, whether the GATT table is
 * protected — is spelled out instead of guessed.
 */
final class BleRisk {

    static final class Finding {
        final String severity;
        final String title;
        final String detail;
        final String advice;
        final int weight;

        Finding(String severity, String title, String detail, String advice, int weight) {
            this.severity = severity;
            this.title = title;
            this.detail = detail;
            this.advice = advice;
            this.weight = weight;
        }
    }

    private BleRisk() {
    }

    static void assess(BleScan.Device d) {
        List<Finding> out = new ArrayList<Finding>();
        remoteId(d, out);
        serialBridge(d, out);
        inputDevice(d, out);
        tracker(d, out);
        sensor(d, out);
        beacon(d, out);
        address(d, out);
        broadcast(d, out);
        connecting(d, out);
        if (out.isEmpty()) {
            out.add(new Finding("info", "Nothing weak in the advertisement",
                    "The device broadcasts a name and services with no known weak spot, and its address does not identify the hardware.",
                    "This is what the device says about itself, not proof that its GATT services are protected.",
                    0));
        }
        Collections.sort(out, new Comparator<Finding>() {
            @Override
            public int compare(Finding a, Finding b) {
                return b.weight - a.weight;
            }
        });
        int total = 0;
        for (Finding f : out) total += f.weight;
        d.findings = out;
        d.risk = Math.min(100, total);
        d.tier = tier(d.risk);
    }

    static String tier(int risk) {
        if (risk >= 70) return "critical";
        if (risk >= 50) return "high";
        if (risk >= 28) return "medium";
        if (risk > 8) return "low";
        return "clean";
    }

    /** The strongest finding, for the one-line alert. */
    static String top(BleScan.Device d) {
        for (Finding f : d.findings) {
            if (f.weight > 0) return f.title;
        }
        return "";
    }

    /* ---------------------------------------------------------------- rules */

    /**
     * Remote ID is a disclosure, not a weakness of the link, so it lands at the
     * top of the report without adding to the score.
     */
    private static void remoteId(BleScan.Device d, List<Finding> out) {
        if (d.drone == null) return;
        out.add(new Finding("info", "Drone Remote ID broadcast",
                "The device is transmitting ASTM F3411 Remote ID: " + d.drone.describe()
                        + ". The broadcast is unauthenticated, so it can be cloned or spoofed, and a"
                        + " drone that switches it off (or uses Wi-Fi Beacon/NAN) never appears here.",
                "Treat the identity as a claim, not proof. Note the time and place if you report it.",
                0));
    }

    private static void serialBridge(BleScan.Device d, List<Finding> out) {
        if (!has(d, "6e400001-b5a3-f393-e0a9-e50e24dcca9e", "ffe0", "ffe1", "fff0", "ffe5", "ff00")) {
            return;
        }
        out.add(new Finding("high", "Open serial bridge",
                "The advertisement includes a UART-over-BLE profile (Nordic UART, HM-10/CC2541 or the FFE0/FFF0 clones). Those modules expose a read/write characteristic and almost never ask for a passkey, so any client in range can read the stream and send commands.",
                "If the vendor app pairs without asking for a code, treat the device as open. Power it off in public or replace it with hardware that requires bonding.",
                50));
    }

    private static void inputDevice(BleScan.Device d, List<Finding> out) {
        if (!has(d, "1812")) return;
        out.add(new Finding("medium", "Input device (HID over GATT)",
                "The device advertises itself as a keyboard, remote or controller. Many HID devices accept the next host that connects without a confirmation step, which lets a nearby attacker inject keystrokes or impersonate the host to capture input.",
                "Pair it somewhere private, check whether the device has a pairing button or code, and remove pairings you no longer use.",
                30));
    }

    private static void tracker(BleScan.Device d, List<Finding> out) {
        if (d.companyId == 0x004C && d.companyType == 0x12) {
            out.add(new Finding("high", "Apple Find My tag",
                    "This is an Offline Finding advertisement: a location beacon that nearby Apple devices relay to whoever owns it. It carries a rotating public key instead of a name, which is exactly how an unknown tracker stays unrecognised.",
                    "If it is not yours, note the address and where you found it, then scan again later — a tag that follows you keeps advertising. Check the phone's own tracker-alert settings.",
                    45));
        } else if (d.companyId == 0x004C && d.companyType == 0x02) {
            out.add(new Finding("medium", "iBeacon broadcast",
                    "A fixed iBeacon identifier (UUID, major, minor) is broadcast continuously and cannot be authenticated: any device can clone it, so an app that trusts it for presence or location can be fooled from a pocket.",
                    "Treat a beacon identifier as a hint, never as proof that you are in a place.",
                    15));
        } else if (d.companyId == 0x004C && d.companyType == 0x10) {
            out.add(new Finding("medium", "Apple continuity advertisement",
                    "This is Apple's Nearby/continuity format, used for handoff between devices. It is a stable vendor payload that nearby Apple hardware can report, and it does not name the device.",
                    "If it is not one of your devices, watch whether it keeps appearing wherever you go.",
                    18));
        } else if (d.companyId == 0x0075) {
            out.add(new Finding("medium", "Samsung tag advertisement",
                    "Samsung's vendor payload is also used by SmartTags and other tracking accessories. The advertisement is unauthenticated and identifies the tag to any scanner in range.",
                    "If you do not own the tag, note where it appears and check for a physical tracker nearby.",
                    18));
        }
    }

    private static void sensor(BleScan.Device d, List<Finding> out) {
        if (!has(d, "180d", "1809", "181a", "1810", "181b", "181d")) return;
        out.add(new Finding("low", "Health or sensor data advertised",
                "The device offers a sensor service (heart rate, thermometer, blood pressure, environment or weight scale). Most of this hardware serves readings to any client unless the vendor app explicitly bonds.",
                "If the reading is medical or personal, check that the vendor app pairs and encrypts before you rely on the device.",
                8));
    }

    private static void beacon(BleScan.Device d, List<Finding> out) {
        if (!has(d, "feaa")) return;
        out.add(new Finding("medium", "Eddystone beacon",
                "Beacon payloads are unauthenticated by design: the identifier is public, cloneable and replayable, so anything that trusts it for presence can be misled by a device in a pocket.",
                "Use beacons for convenience only, never for access control or billing.",
                15));
    }

    private static void address(BleScan.Device d, List<Finding> out) {
        if ("public".equals(d.addressType)) {
            out.add(new Finding("medium", "Fixed hardware address",
                    "The adapter broadcasts its IEEE address (" + d.address + "), which never changes. Any scanner can recognise this device across rooms, days and locations.",
                    "Nothing to fix on the device: prefer products that use private addresses, and remember this address is a permanent identifier.",
                    15));
        } else if ("static random".equals(d.addressType)) {
            out.add(new Finding("low", "Stable random address",
                    "The address is random but does not rotate, so it identifies this device for as long as the firmware keeps it.",
                    "Mostly fine: it is not the hardware address, and re-pairing usually gives a new one.",
                    5));
        } else if ("resolvable private".equals(d.addressType)) {
            out.add(new Finding("info", "Rotating private address",
                    "The device rotates a resolvable private address, usually every fifteen minutes, so it cannot be followed by its address alone.",
                    "",
                    0));
        }
    }

    private static void broadcast(BleScan.Device d, List<Finding> out) {
        if (d.name.isEmpty() && d.companyId < 0 && d.uuids.isEmpty() && d.payload.isEmpty()) {
            out.add(new Finding("low", "Opaque advertisement",
                    "No name, no service and no vendor id: the payload says nothing about the device, which is typical of beacon and tag firmware.",
                    "Nothing to read here, which is also why it cannot be identified from the air.",
                    6));
            return;
        }
        StringBuilder what = new StringBuilder();
        if (!d.name.isEmpty()) what.append("name \"").append(d.name).append('"');
        if (d.companyId >= 0) {
            if (what.length() > 0) what.append(", ");
            what.append("vendor ").append(String.format(Locale.US, "0x%04X", d.companyId));
        }
        if (!d.uuids.isEmpty()) {
            if (what.length() > 0) what.append(", ");
            what.append(d.uuids.size()).append(d.uuids.size() == 1 ? " service" : " services");
        }
        out.add(new Finding("low", "Broadcast in the clear",
                "BLE advertisements are never encrypted: this one carries " + what
                        + ", readable and replayable by every radio nearby without pairing.",
                "This is inherent to BLE. Keep secrets out of the advertising payload, and tell the vendor if the payload identifies you.",
                12));
    }

    private static void connecting(BleScan.Device d, List<Finding> out) {
        if (!d.connectable) return;
        out.add(new Finding("info", "Accepts GATT connections",
                "The device advertises as connectable. Whether it requires a bond or an encrypted link cannot be read from an advertisement, and Anomaly Watch does not connect, pair or write to devices.",
                "To check: open it from a phone that has never paired with it. If that phone sees data, so can anyone else in range.",
                4));
    }

    private static boolean has(BleScan.Device d, String... ids) {
        for (String id : ids) {
            if (d.uuids.contains(id)) return true;
        }
        return false;
    }
}
