package com.wrls6h05t.anomalywatch;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Baseline learning, alert rules and persistence. All public methods are synchronized. */
final class Monitor {

    static final int MAX_FEED = 120;
    private static final String PREFS = "anomaly_watch";
    private static final String KEY = "state";
    private static final int MAX_NOTIFIED = 3000;
    /** BLE devices kept in the list; the weakest ones seen longest ago drop off. */
    private static final int MAX_BLE = 160;
    /** Relayed TCP flows kept in the list, open ones first. */
    private static final int MAX_FLOWS = 160;
    /** A fresh capture learns its endpoints quietly for this long. */
    private static final long FLOW_QUIET_MS = 60_000;
    /** A closed flow stays in the list this long. */
    private static final long FLOW_KEEP_MS = 120_000;
    /** Window used for per-app traffic totals; NetworkStats buckets are coarse. */
    private static final long TRAFFIC_WINDOW_MS = 120_000;
    /** After capture starts, domains only build the baseline this long (no flood). */
    private static final long DNS_QUIET_MS = 120_000;

    private static Monitor instance;

    static synchronized Monitor get(Context ctx) {
        if (instance == null) instance = new Monitor(ctx.getApplicationContext());
        return instance;
    }

    static final class Alert {
        String id = "";
        String type = "";
        String severity = "info";
        String title = "";
        String detail = "";
        String ip = "";
        long at;
    }

    static final class Conn {
        String id = "";
        String proto = "";
        String state = "";
        String process = "";
        String localIp = "";
        String remoteIp = "";
        String service = "";
        String encryption = "unknown";
        String severity = "";
        String why = "";
        int localPort;
        int remotePort;
        int uid;
        int risk;
        long up;
        long down;
        long startedAt;
        long lastAt;
        boolean listener;
        boolean inbound;
        boolean exposed;
        boolean trusted;
        boolean verified;
        boolean open;
    }

    static final class DnsEvent {
        String domain = "";
        String app = "";
        String resolver = "";
        long at;
    }

    /** One ad/tracker host the tunnel refused to resolve, with its hit count. */
    static final class Blocked {
        String domain = "";
        String app = "";
        int count;
        long at;
    }

    static final class Snapshot {
        List<Alert> alerts = new ArrayList<>();
        List<Conn> conns = new ArrayList<>();
        NetInfo net;
        int total;
        int unverified;
        int plaintext;
        int open;
        long baselineAt;
        long updatedAt;
        int endpoints;
        int processes;
        int networks;
        int trustedCount;
        List<Traffic.AppUse> apps = new ArrayList<>();
        boolean usageGranted;
        String trafficNote = "";
        int appsKnown;
        List<DnsEvent> dns = new ArrayList<>();
        int plaintextDns;
        List<Blocked> blocked = new ArrayList<>();
        int adsBlocked;
        boolean adBlockOn;
        /** Forwarded plus refused: every lookup the tunnel actually saw. */
        int dnsSeen;
        /** Blocking is on but something on this network keeps lookups away. */
        boolean adBlockLimited;
        String adBlockNote = "";
        boolean dotSeen;
        boolean dohSeen;
        int domainsKnown;
        boolean dnsRunning;
        List<BleScan.Device> ble = new ArrayList<>();
        int bleRisky;
        String bleState = "idle";
        String bleNote = "";
    }

    private final Context ctx;
    private final SharedPreferences prefs;

    private long baselineAt;
    private long updatedAt;

    private final Map<String, Long> endpoints = new HashMap<>();
    private final Map<String, Long> processes = new HashMap<>();
    private final Map<String, Long> networks = new HashMap<>();
    private final Map<String, Long> trusted = new HashMap<>();
    private final Map<String, Long> muted = new HashMap<>();
    private final Map<String, Long> notified = new HashMap<>();
    private final List<Alert> feed = new ArrayList<>();
    private final List<Alert> fresh = new ArrayList<>();

    private final Map<String, Conn> flows = new LinkedHashMap<>();
    private long flowsQuietUntil;
    private NetInfo net;

    private final Map<String, Long> appSeen = new HashMap<>();
    private final Map<String, Long> domains = new HashMap<>();
    private final List<DnsEvent> dns = new ArrayList<>();
    private int plaintextDns;
    private final List<Blocked> blockedLog = new ArrayList<>();
    private int adsBlocked;
    /** Evidence that lookups leave the device by a path the list never sees. */
    private boolean dotSeen;
    private boolean dohSeen;
    private long dnsQuietUntil;
    private final Map<String, BleScan.Device> ble = new LinkedHashMap<>();
    private final Map<String, Long> bleKnown = new HashMap<>();
    private String bleState = "idle";
    private String bleNote = "";
    private List<Traffic.AppUse> apps = new ArrayList<>();
    private boolean usageGranted;
    private String trafficNote = "";

    private Monitor(Context ctx) {
        this.ctx = ctx;
        this.prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        load();
    }

    /* --------------------------------------------------------------- scanning */

    synchronized void tick() {
        NetInfo info = NetInfo.snapshot(ctx);
        long now = System.currentTimeMillis();
        boolean firstPass = baselineAt == 0;

        pruneFlows(now);
        List<Alert> candidates = new ArrayList<>();


        if (info != null && info.fingerprint != null && !info.fingerprint.isEmpty()) {
            if (!firstPass && !networks.containsKey(info.fingerprint)) {
                candidates.add(alert("network:" + info.fingerprint, "unverified-network", "medium",
                        "Unverified network: " + info.label(),
                        "This device is attached to " + info.describe()
                                + ", which is not in the baseline.", ""));
            }
            if (!firstPass && !info.vpn && "off".equals(info.privateDns) && info.hasDns()) {
                candidates.add(alert("dns:" + info.fingerprint, "unencrypted-network", "medium",
                        "DNS lookups are not encrypted here",
                        "On " + info.label() + ": Private DNS is off and no VPN is active, so name lookups"
                                + " leave the device in clear text to " + info.dns + ".", ""));
            }
        }

        /* ----------------------------------------------- per-app traffic (UID) */
        Traffic.Result traffic = Traffic.sample(ctx, TRAFFIC_WINDOW_MS);
        usageGranted = traffic.granted;
        trafficNote = traffic.note;
        List<Traffic.AppUse> sampled = traffic.apps;
        for (Traffic.AppUse a : sampled) {
            a.known = appSeen.containsKey(a.key);
            if (firstPass || a.known || a.key.isEmpty()) continue;
            candidates.add(alert("app:" + a.key, "unverified-app", "medium",
                    "New app using the network: " + a.label,
                    a.label + " (" + a.key + ") moved " + bytes(a.rx) + " down and " + bytes(a.tx)
                            + " up in the last " + (TRAFFIC_WINDOW_MS / 60000)
                            + " min, and is not part of the baseline.", ""));
        }

        if (firstPass) {
            if (info != null && info.fingerprint != null && !info.fingerprint.isEmpty()) {
                networks.put(info.fingerprint, now);
            }
            baselineAt = now;
            feed.add(0, alert("system:" + now, "system", "info", "Baseline established",
                    "Recorded " + endpoints.size() + " endpoints, " + processes.size() + " processes and "
                            + networks.size() + " network(s). Anything new from here on is reported as unverified.",
                    ""));
        } else {
            for (Alert a : candidates) {
                if (muted.containsKey(a.id) || notified.containsKey(a.id)) continue;
                notified.put(a.id, now);
                feed.add(0, a);
                fresh.add(a);
            }
        }

        if (info != null && info.fingerprint != null && !info.fingerprint.isEmpty()
                && !networks.containsKey(info.fingerprint)) {
            networks.put(info.fingerprint, now);
        }
        for (Traffic.AppUse a : sampled) {
            if (!a.key.isEmpty() && !appSeen.containsKey(a.key)) appSeen.put(a.key, now);
        }

        while (feed.size() > MAX_FEED) feed.remove(feed.size() - 1);
        if (notified.size() > MAX_NOTIFIED) notified.clear();

        apps = sampled;
        net = info;
        updatedAt = now;
        save();
    }

    /** 12345 -> "12.1 KB"; used for alert text and the traffic list. */
    static String bytes(long count) {
        if (count < 1024) return count + " B";
        double kb = count / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.0f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024) return String.format(Locale.US, "%.1f MB", mb);
        return String.format(Locale.US, "%.2f GB", mb / 1024.0);
    }

    private static boolean isRemote(String ip) {
        return ip != null && !ip.isEmpty() && !"*".equals(ip)
                && !"0.0.0.0".equals(ip) && !"::".equals(ip) && !"0:0:0:0:0:0:0:0".equals(ip);
    }

    private static Alert alert(String id, String type, String severity, String title, String detail, String ip) {
        Alert a = new Alert();
        a.id = id;
        a.type = type;
        a.severity = severity;
        a.title = title;
        a.detail = detail;
        a.ip = ip == null ? "" : ip;
        a.at = System.currentTimeMillis();
        return a;
    }

    /* ------------------------------------------------------------------- view */

    synchronized Snapshot snapshot() {
        Snapshot s = new Snapshot();
        s.alerts = new ArrayList<>(feed);
        List<Conn> live = new ArrayList<>(flows.values());
        Collections.sort(live, new Comparator<Conn>() {
            @Override
            public int compare(Conn a, Conn b) {
                if (a.open != b.open) return a.open ? -1 : 1;
                return Long.compare(b.lastAt, a.lastAt);
            }
        });
        s.conns = live;
        s.net = net;
        s.baselineAt = baselineAt;
        s.updatedAt = updatedAt;
        s.endpoints = endpoints.size();
        s.processes = processes.size();
        s.networks = networks.size();
        s.trustedCount = trusted.size();
        s.apps = new ArrayList<>(apps);
        s.dns = new ArrayList<>(dns);
        s.plaintextDns = plaintextDns;
        s.blocked = new ArrayList<>(blockedLog);
        s.adsBlocked = adsBlocked;
        s.adBlockOn = AdBlock.enabled(ctx);
        s.dnsSeen = plaintextDns + adsBlocked;
        s.dotSeen = dotSeen;
        s.dohSeen = dohSeen;
        boolean privateDns = net != null && net.privateDns != null && !"off".equals(net.privateDns);
        List<String> limits = AdBlock.limits(privateDns, net != null && net.ipv6, dotSeen, dohSeen);
        // Nothing is being blocked while the capture is stopped, so "partly blind"
        // would describe a switch that is not doing anything either way.
        s.adBlockLimited = s.adBlockOn && DnsVpnService.RUNNING && !limits.isEmpty();
        StringBuilder note = new StringBuilder();
        for (String why : limits) {
            if (note.length() > 0) note.append(" · ");
            note.append(why);
        }
        s.adBlockNote = note.toString();
        s.domainsKnown = domains.size();
        s.dnsRunning = DnsVpnService.RUNNING;
        List<BleScan.Device> heard = new ArrayList<>(ble.values());
        Collections.sort(heard, new Comparator<BleScan.Device>() {
            @Override
            public int compare(BleScan.Device a, BleScan.Device b) {
                if (a.risk != b.risk) return b.risk - a.risk;
                return b.rssi - a.rssi;
            }
        });
        for (BleScan.Device d : heard) {
            s.ble.add(d.copy());
            if (d.risk >= 50) s.bleRisky++;
        }
        s.bleState = bleState;
        s.bleNote = bleNote;
        s.usageGranted = usageGranted;
        s.trafficNote = trafficNote;
        s.appsKnown = appSeen.size();
        for (Conn c : s.conns) {
            s.total++;
            if (!c.verified) s.unverified++;
            if ("plaintext".equals(c.encryption)) s.plaintext++;
            if (c.open) s.open++;
        }
        return s;
    }

    synchronized List<Alert> drainNewAlerts() {
        List<Alert> out = new ArrayList<>(fresh);
        fresh.clear();
        return out;
    }

    /* ---------------------------------------------------------------- actions */

    synchronized void trust(String ip) {
        if (ip == null || ip.isEmpty()) return;
        long now = System.currentTimeMillis();
        trusted.put(ip, now);
        muted.put("endpoint:" + ip, now);
        Iterator<Alert> it = feed.iterator();
        while (it.hasNext()) {
            Alert a = it.next();
            if (ip.equals(a.ip)) it.remove();
        }
        save();
    }

    synchronized void untrust(String ip) {
        if (ip == null || ip.isEmpty()) return;
        trusted.remove(ip);
        muted.remove("endpoint:" + ip);
        save();
    }

    synchronized void dismiss(String id) {
        if (id == null || id.isEmpty()) return;
        muted.put(id, System.currentTimeMillis());
        Iterator<Alert> it = feed.iterator();
        while (it.hasNext()) {
            if (id.equals(it.next().id)) it.remove();
        }
        save();
    }

    /** Called by the DNS capture for every plaintext lookup it forwards. */
    synchronized void recordDns(String domain, String app, String resolver) {
        if (domain == null || domain.isEmpty()) return;
        long now = System.currentTimeMillis();
        DnsEvent event = new DnsEvent();
        event.domain = domain;
        event.app = app == null || app.isEmpty() ? "unknown app" : app;
        event.resolver = resolver == null ? "" : resolver;
        event.at = now;
        dns.add(0, event);
        while (dns.size() > 60) dns.remove(dns.size() - 1);
        plaintextDns++;
        if (looksLikeDoh(domain)) dohSeen = true;

        boolean known = domains.containsKey(domain);
        domains.put(domain, now);
        if (domains.size() > 2000) domains.clear();

        // The first couple of minutes only teach the baseline: anything the
        // device resolves on a fresh start would otherwise arrive as an alert.
        if (known || now < dnsQuietUntil) return;

        String key = "domain:" + domain;
        if (muted.containsKey(key) || notified.containsKey(key)) return;
        boolean newApp = looksLikePackage(event.app) && !appSeen.containsKey(event.app);
        notified.put(key, now);
        Alert a = alert(key, "unverified-domain", newApp ? "medium" : "low",
                "New domain resolved in clear text",
                event.app + " looked up " + domain + " over plaintext DNS (" + event.resolver
                        + "); this domain is not in the baseline.", "");
        feed.add(0, a);
        fresh.add(a);
    }

    /**
     * Called by the DNS capture for every lookup it refused to resolve. Blocks
     * are counted per domain rather than raised as alerts: a page load can ask
     * for a dozen ad hosts, and a feed that scrolls would never stop.
     */
    synchronized void recordBlocked(String domain, String app) {
        if (domain == null || domain.isEmpty()) return;
        long now = System.currentTimeMillis();
        adsBlocked++;
        Blocked hit = null;
        for (Blocked b : blockedLog) {
            if (domain.equals(b.domain)) {
                hit = b;
                break;
            }
        }
        if (hit == null) {
            hit = new Blocked();
            hit.domain = domain;
            blockedLog.add(0, hit);
            while (blockedLog.size() > 60) blockedLog.remove(blockedLog.size() - 1);
        }
        hit.count++;
        hit.at = now;
        hit.app = app == null || app.isEmpty() ? "unknown app" : app;
    }

    /* ------------------------------------------------------------------ flows */

    /**
     * Called by the relay when a TCP flow starts. SELinux keeps the kernel
     * socket table away from apps, so the tunnel is where a connection can be
     * seen at all.
     */
    synchronized void flowOpened(String key, String ip, int port, String app) {
        if (key == null || ip == null || ip.isEmpty()) return;
        long now = System.currentTimeMillis();
        // DNS over TLS: the payload is opaque to us, so the lookup is lost too.
        if (port == 853) dotSeen = true;

        Conn c = new Conn();
        c.id = key;
        c.proto = "tcp";
        c.state = "open";
        c.process = app == null || app.isEmpty() ? "unknown app" : app;
        c.remoteIp = ip;
        c.remotePort = port;
        Ports.Info pi = Ports.classify(port, "tcp");
        c.service = pi.service;
        c.encryption = pi.mode;
        c.severity = pi.severity == null ? "" : pi.severity;
        c.why = pi.why;
        c.open = true;
        c.startedAt = now;
        c.lastAt = now;
        c.trusted = trusted.containsKey(ip);
        c.verified = c.trusted || Ports.isLoopback(ip) || endpoints.containsKey(ip);

        int risk = 0;
        if ("plaintext".equals(pi.mode)) risk = 50 + pi.rank * 10;
        if (!c.verified) risk += 30;
        if (c.trusted) risk -= 15;
        c.risk = Math.max(0, Math.min(100, risk));

        flows.put(key, c);
        trimFlows();

        boolean quiet = now < flowsQuietUntil;
        if (!endpoints.containsKey(ip)) endpoints.put(ip, now);
        if (!processes.containsKey(c.process)) processes.put(c.process, now);
        if (c.verified || quiet) return;

        if ("plaintext".equals(pi.mode) && pi.severity != null) {
            String plainKey = "plaintext:" + ip + ":" + port + ":" + pi.service;
            if (!muted.containsKey(plainKey) && !notified.containsKey(plainKey)) {
                notified.put(plainKey, now);
                Alert a = alert(plainKey, "unencrypted-traffic", pi.severity,
                        "Unencrypted " + pi.service + " traffic",
                        c.process + " → " + ip + ":" + port + ". " + pi.why, ip);
                feed.add(0, a);
                fresh.add(a);
            }
        }

        String key2 = "endpoint:" + ip;
        if (muted.containsKey(key2) || notified.containsKey(key2)) return;
        notified.put(key2, now);
        Alert a = alert(key2, "unverified-endpoint", Ports.isPrivateIp(ip) ? "low" : "medium",
                "Unverified remote endpoint contacted",
                c.process + " opened TCP " + ip + ":" + port + " (" + pi.service
                        + ") — never seen in the baseline.", ip);
        feed.add(0, a);
        fresh.add(a);
    }

    /** The flow ended; its bytes stay on the row so the entry still means something. */
    synchronized void flowClosed(String key, long up, long down) {
        Conn c = flows.get(key);
        if (c == null) return;
        c.open = false;
        c.state = "closed";
        c.up = up;
        c.down = down;
        c.lastAt = System.currentTimeMillis();
    }

    private void pruneFlows(long now) {
        if (flows.isEmpty()) return;
        Iterator<Map.Entry<String, Conn>> it = flows.entrySet().iterator();
        while (it.hasNext()) {
            Conn c = it.next().getValue();
            if (!c.open && now - c.lastAt > FLOW_KEEP_MS) it.remove();
        }
    }

    private void trimFlows() {
        while (flows.size() > MAX_FLOWS) {
            String oldest = null;
            long when = Long.MAX_VALUE;
            for (Map.Entry<String, Conn> entry : flows.entrySet()) {
                if (entry.getValue().open) continue;
                if (entry.getValue().lastAt < when) {
                    when = entry.getValue().lastAt;
                    oldest = entry.getKey();
                }
            }
            if (oldest == null) {
                // Everything is still open: drop whichever started first.
                for (Map.Entry<String, Conn> entry : flows.entrySet()) {
                    if (entry.getValue().startedAt < when) {
                        when = entry.getValue().startedAt;
                        oldest = entry.getKey();
                    }
                }
            }
            if (oldest == null) return;
            flows.remove(oldest);
        }
    }

    /** Called for every BLE advertisement; a device is reported once, on first sight. */
    synchronized void recordBle(BleScan.Device device) {
        if (device == null || device.address == null || device.address.isEmpty()) return;
        long now = System.currentTimeMillis();

        BleScan.Device seen = ble.get(device.address);
        if (seen != null) {
            // Advertisements repeat every few hundred milliseconds: refresh the
            // signal and the counters, keep the report from the first payload.
            seen.rssi = device.rssi;
            seen.lastAt = now;
            seen.seen++;
            if (seen.name.isEmpty()) seen.name = device.name;
            seen.connectable = device.connectable;
            // Remote ID rotates through its message types, so each advertisement
            // fills in another part of the drone (id, position, operator).
            if (device.drone != null) {
                if (seen.drone == null) {
                    device.drone.firstAt = now;
                    device.drone.lastAt = now;
                    seen.drone = device.drone;
                    BleRisk.assess(seen);
                } else {
                    RemoteId.merge(seen.drone, device.drone);
                    seen.drone.lastAt = now;
                }
                alertDrone(seen, now);
            }
            return;
        }

        device.firstAt = now;
        device.lastAt = now;
        device.seen = 1;
        if (device.drone != null) {
            device.drone.firstAt = now;
            device.drone.lastAt = now;
        }
        BleRisk.assess(device);
        ble.put(device.address, device);
        trimBle();

        boolean known = bleKnown.containsKey(device.address);
        bleKnown.put(device.address, now);
        if (known) return;

        if (device.drone != null) {
            alertDrone(device, now);
            return;
        }
        alertBle(device, now);
    }

    /** A drone that announces itself over Remote ID outranks the generic BLE alert. */
    private void alertDrone(BleScan.Device device, long now) {
        RemoteId.Drone drone = device.drone;
        if (drone == null) return;
        String key = "drone:" + device.address;
        String title = "Drone Remote ID: " + drone.label(device.address);
        String detail = drone.describe() + " · " + device.rssi + " dBm. Remote ID is"
                + " unauthenticated, so the identity can be spoofed, and a drone that"
                + " switches it off is invisible to a Bluetooth scan.";
        // Later messages name the drone, so keep the alert text current.
        for (Alert existing : feed) {
            if (key.equals(existing.id)) {
                existing.title = title;
                existing.detail = detail;
                return;
            }
        }
        if (muted.containsKey(key) || notified.containsKey(key)) return;
        notified.put(key, now);
        Alert a = alert(key, "drone-remote-id", "medium", title, detail, "");
        feed.add(0, a);
        fresh.add(a);
    }

    private void alertBle(BleScan.Device device, long now) {
        String key = "ble:" + device.address;
        if (muted.containsKey(key) || notified.containsKey(key)) return;
        notified.put(key, now);

        String label = device.name.isEmpty() ? device.address : device.name;
        String top = BleRisk.top(device);
        Alert a = alert(key, "unverified-ble", alertSeverity(device.risk),
                "New BLE device: " + label,
                label + " (" + device.address + ", " + device.rssi + " dBm) is advertising nearby."
                        + (top.isEmpty()
                        ? " Nothing weak stands out in its advertisement."
                        : " " + top + " — " + device.findings.size() + " finding"
                        + (device.findings.size() == 1 ? "" : "s") + " in the BLE tab."),
                "");
        feed.add(0, a);
        fresh.add(a);
    }

    /** Risk buckets map onto the alert severities the feed already uses. */
    private static String alertSeverity(int risk) {
        if (risk >= 70) return "critical";
        if (risk >= 50) return "high";
        if (risk >= 28) return "medium";
        return "low";
    }

    private void trimBle() {
        while (ble.size() > MAX_BLE) {
            String oldest = null;
            long when = Long.MAX_VALUE;
            for (Map.Entry<String, BleScan.Device> entry : ble.entrySet()) {
                if (entry.getValue().lastAt < when) {
                    when = entry.getValue().lastAt;
                    oldest = entry.getKey();
                }
            }
            if (oldest == null) return;
            ble.remove(oldest);
        }
    }

    /** Bluetooth state, so the BLE tab can explain an empty list. */
    synchronized void setBleState(String state, String note) {
        bleState = state == null || state.isEmpty() ? "idle" : state;
        bleNote = note == null ? "" : note;
    }

    /** Resolver hostnames whose whole purpose is DNS-over-HTTPS. */
    private static final String[] DOH_HOSTS = {
            "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
            "chrome.cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io",
            "dns.adguard-dns.com", "doh.dnscrypt.info"
    };

    private static boolean looksLikeDoh(String domain) {
        if (domain == null || domain.isEmpty()) return false;
        String host = domain.toLowerCase(Locale.US);
        for (String doh : DOH_HOSTS) {
            if (host.equals(doh) || host.endsWith("." + doh)) return true;
        }
        return false;
    }

    private static boolean looksLikePackage(String app) {
        return app != null && app.indexOf('.') > 0
                && !app.startsWith("uid ") && !"system resolver".equals(app);
    }

    /** DNS events and flows are session-only, so starting capture resets them. */
    synchronized void captureStarted() {
        domains.clear();
        dns.clear();
        blockedLog.clear();
        adsBlocked = 0;
        plaintextDns = 0;
        dotSeen = false;
        dohSeen = false;
        dnsQuietUntil = System.currentTimeMillis() + DNS_QUIET_MS;
        // Every app reconnects once the tunnel is up, so those endpoints are
        // learned quietly instead of arriving as a burst of alerts.
        flows.clear();
        flowsQuietUntil = System.currentTimeMillis() + FLOW_QUIET_MS;
    }

    synchronized void clearFeed() {
        feed.clear();
        save();
    }

    synchronized void baselineNow() {
        long now = System.currentTimeMillis();
        for (Conn c : flows.values()) {
            if (isRemote(c.remoteIp)) endpoints.put(c.remoteIp, now);
            processes.put(c.process, now);
        }
        if (net != null && net.fingerprint != null && !net.fingerprint.isEmpty()) {
            networks.put(net.fingerprint, now);
        }
        for (Traffic.AppUse a : apps) {
            if (!a.key.isEmpty()) appSeen.put(a.key, now);
        }
        for (String address : ble.keySet()) bleKnown.put(address, now);
        baselineAt = now;
        Iterator<Alert> it = feed.iterator();
        while (it.hasNext()) {
            String type = it.next().type;
            if ("unverified-endpoint".equals(type) || "unverified-process".equals(type)
                    || "unverified-network".equals(type)) {
                it.remove();
            }
        }
        feed.add(0, alert("system:" + now, "system", "info", "Baseline refreshed",
                "Everything currently visible is now treated as known (" + endpoints.size()
                        + " endpoints, " + networks.size() + " network(s)).", ""));
        save();
    }

    /* ------------------------------------------------------------ persistence */

    private void load() {
        String raw = prefs.getString(KEY, null);
        if (raw == null) return;
        try {
            JSONObject o = new JSONObject(raw);
            baselineAt = o.optLong("baselineAt", 0);
            readMap(o.optJSONObject("endpoints"), endpoints);
            readMap(o.optJSONObject("processes"), processes);
            readMap(o.optJSONObject("networks"), networks);
            readMap(o.optJSONObject("apps"), appSeen);
            readMap(o.optJSONObject("ble"), bleKnown);
            readMap(o.optJSONObject("trusted"), trusted);
            readMap(o.optJSONObject("muted"), muted);
            JSONArray f = o.optJSONArray("feed");
            if (f != null) {
                for (int i = 0; i < f.length() && i < MAX_FEED; i++) {
                    JSONObject a = f.getJSONObject(i);
                    Alert al = new Alert();
                    al.id = a.optString("id");
                    al.type = a.optString("type");
                    al.severity = a.optString("severity", "info");
                    al.title = a.optString("title");
                    al.detail = a.optString("detail");
                    al.ip = a.optString("ip");
                    al.at = a.optLong("at");
                    feed.add(al);
                }
            }
        } catch (Exception ignored) {
            // corrupt state: start from an empty baseline
        }
    }

    private void save() {
        try {
            JSONObject o = new JSONObject();
            o.put("baselineAt", baselineAt);
            o.put("endpoints", writeMap(endpoints));
            o.put("processes", writeMap(processes));
            o.put("networks", writeMap(networks));
            o.put("apps", writeMap(appSeen));
            o.put("ble", writeMap(bleKnown));
            o.put("trusted", writeMap(trusted));
            o.put("muted", writeMap(muted));
            JSONArray f = new JSONArray();
            for (Alert a : feed) {
                JSONObject x = new JSONObject();
                x.put("id", a.id);
                x.put("type", a.type);
                x.put("severity", a.severity);
                x.put("title", a.title);
                x.put("detail", a.detail);
                x.put("ip", a.ip);
                x.put("at", a.at);
                f.put(x);
            }
            o.put("feed", f);
            prefs.edit().putString(KEY, o.toString()).apply();
        } catch (Exception ignored) {
            // never let a storage problem stop monitoring
        }
    }

    private static void readMap(JSONObject src, Map<String, Long> dst) {
        if (src == null) return;
        Iterator<String> keys = src.keys();
        while (keys.hasNext()) {
            String k = keys.next();
            dst.put(k, src.optLong(k, 0));
        }
    }

    private static JSONObject writeMap(Map<String, Long> map) {
        JSONObject o = new JSONObject();
        for (Map.Entry<String, Long> e : map.entrySet()) {
            try {
                o.put(e.getKey(), e.getValue());
            } catch (Exception ignored) {
                // skip unencodable key
            }
        }
        return o;
    }
}
