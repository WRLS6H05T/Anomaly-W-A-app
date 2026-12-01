package com.wrls6h05t.anomalywatch;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Baseline learning, alert rules and persistence. All public methods are synchronized. */
final class Monitor {

    static final int MAX_FEED = 120;
    private static final String PREFS = "anomaly_watch";
    private static final String KEY = "state";
    private static final int MAX_NOTIFIED = 3000;
    /** BLE devices kept in the list; the weakest ones seen longest ago drop off. */
    private static final int MAX_BLE = 160;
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
        boolean listener;
        boolean inbound;
        boolean exposed;
        boolean trusted;
        boolean verified;
    }

    static final class DnsEvent {
        String domain = "";
        String app = "";
        String resolver = "";
        long at;
    }

    static final class Snapshot {
        List<Alert> alerts = new ArrayList<>();
        List<Conn> conns = new ArrayList<>();
        NetInfo net;
        int total;
        int unverified;
        int plaintext;
        int listeners;
        int exposed;
        long baselineAt;
        long updatedAt;
        String scanNote = "";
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
    private String scanNote = "";

    private final Map<String, Long> endpoints = new HashMap<>();
    private final Map<String, Long> processes = new HashMap<>();
    private final Map<String, Long> networks = new HashMap<>();
    private final Map<String, Long> trusted = new HashMap<>();
    private final Map<String, Long> muted = new HashMap<>();
    private final Map<String, Long> notified = new HashMap<>();
    private final Map<Integer, String> uidNames = new HashMap<>();
    private final List<Alert> feed = new ArrayList<>();
    private final List<Alert> fresh = new ArrayList<>();

    private List<Conn> conns = new ArrayList<>();
    private NetInfo net;

    private final Map<String, Long> appSeen = new HashMap<>();
    private final Map<String, Long> domains = new HashMap<>();
    private final List<DnsEvent> dns = new ArrayList<>();
    private int plaintextDns;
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
        NetScan.Result scan = NetScan.read();
        long now = System.currentTimeMillis();
        boolean firstPass = baselineAt == 0;

        scanNote = scan.error == null ? "" : scan.error;

        List<Conn> built = new ArrayList<>();
        List<Alert> candidates = new ArrayList<>();

        Set<Integer> listenerPorts = new HashSet<>();
        for (NetScan.Sock s : scan.socks) {
            if (s.listener) listenerPorts.add(s.localPort);
        }

        for (NetScan.Sock s : scan.socks) {
            boolean remoteLoopback = !s.listener && Ports.isLoopback(s.remoteIp);
            boolean loopback = !s.listener && (remoteLoopback || Ports.isLoopback(s.localIp));
            Ports.Info pi = Ports.classify(s.listener ? s.localPort : s.remotePort, s.proto);
            boolean exposed = s.listener && ("0.0.0.0".equals(s.localIp)
                    || "::".equals(s.localIp) || "*".equals(s.localIp)
                    || "0:0:0:0:0:0:0:0".equals(s.localIp));
            boolean inbound = !s.listener && listenerPorts.contains(s.localPort) && !remoteLoopback;
            String ip = s.listener ? s.localIp : s.remoteIp;
            String process = nameForUid(s.uid);
            boolean isTrusted = ip != null && trusted.containsKey(ip);
            boolean internal = s.listener || loopback;
            boolean verified = internal || isTrusted || (ip != null && endpoints.containsKey(ip));

            int risk = 0;
            if ("plaintext".equals(pi.mode)) {
                if (s.listener) risk = exposed ? 45 + pi.rank * 10 : 0;
                else if (!remoteLoopback) risk = 50 + pi.rank * 10;
            }
            if (!verified && !internal) risk += 30;
            if (isTrusted) risk -= 15;
            risk = Math.max(0, Math.min(100, risk));

            Conn c = new Conn();
            c.id = s.id();
            c.proto = s.proto;
            c.state = s.state;
            c.process = process;
            c.localIp = s.localIp;
            c.remoteIp = s.remoteIp;
            c.localPort = s.localPort;
            c.remotePort = s.remotePort;
            c.uid = s.uid;
            c.listener = s.listener;
            c.inbound = inbound;
            c.exposed = exposed;
            c.trusted = isTrusted;
            c.verified = verified;
            c.service = pi.service;
            c.encryption = pi.mode;
            c.severity = pi.severity == null ? "" : pi.severity;
            c.why = pi.why;
            c.risk = risk;
            built.add(c);

            if ("plaintext".equals(pi.mode) && pi.severity != null) {
                if (s.listener) {
                    if (exposed && ("high".equals(pi.severity) || "critical".equals(pi.severity))) {
                        candidates.add(alert("exposure:" + s.localIp + ":" + s.localPort + ":" + process,
                                "exposed-service", pi.severity,
                                "Unencrypted " + pi.service + " listening on all interfaces",
                                process + " is listening on " + s.localIp + ":" + s.localPort
                                        + " without encryption. " + pi.why, ""));
                    }
                } else if (!remoteLoopback) {
                    candidates.add(alert("plaintext:" + ip + ":" + s.remotePort + ":" + pi.service,
                            "unencrypted-traffic", pi.severity,
                            "Unencrypted " + pi.service + " traffic",
                            process + " → " + ip + ":" + s.remotePort + ". " + pi.why, ip));
                }
            }

            if (!internal && !isTrusted) {
                if (ip != null && !endpoints.containsKey(ip)) {
                    candidates.add(alert("endpoint:" + ip, "unverified-endpoint",
                            Ports.isPrivateIp(ip) ? "low" : "medium",
                            "Unverified remote endpoint contacted",
                            process + " opened " + s.proto.toUpperCase() + " " + ip + ":" + s.remotePort
                                    + " (" + pi.service + ") — never seen in the baseline.", ip));
                }
                if (!processes.containsKey(process)) {
                    candidates.add(alert("process:" + process, "unverified-process", "medium",
                            "Unverified process using the network",
                            process + " (uid " + s.uid + ") is talking to " + ip + ":" + s.remotePort
                                    + " and is not part of the baseline.", ip));
                }
            }
        }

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
            for (Conn c : built) {
                if (c.listener) continue;
                if (isRemote(c.remoteIp)) endpoints.put(c.remoteIp, now);
                processes.put(c.process, now);
            }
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

        for (Conn c : built) {
            if (c.listener) continue;
            if (isRemote(c.remoteIp) && !endpoints.containsKey(c.remoteIp)) endpoints.put(c.remoteIp, now);
            if (!processes.containsKey(c.process)) processes.put(c.process, now);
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

        conns = built;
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

    private String nameForUid(int uid) {
        String cached = uidNames.get(uid);
        if (cached != null) return cached;
        String name;
        if (uid == 0) {
            name = "root";
        } else if (uid == 1000) {
            name = "android (system)";
        } else {
            try {
                String[] pkgs = ctx.getPackageManager().getPackagesForUid(uid);
                name = (pkgs != null && pkgs.length > 0) ? pkgs[0] : "uid " + uid;
            } catch (Exception e) {
                name = "uid " + uid;
            }
        }
        if (uidNames.size() > 500) uidNames.clear();
        uidNames.put(uid, name);
        return name;
    }

    /* ------------------------------------------------------------------- view */

    synchronized Snapshot snapshot() {
        Snapshot s = new Snapshot();
        s.alerts = new ArrayList<>(feed);
        s.conns = new ArrayList<>(conns);
        s.net = net;
        s.baselineAt = baselineAt;
        s.updatedAt = updatedAt;
        s.scanNote = scanNote;
        s.endpoints = endpoints.size();
        s.processes = processes.size();
        s.networks = networks.size();
        s.trustedCount = trusted.size();
        s.apps = new ArrayList<>(apps);
        s.dns = new ArrayList<>(dns);
        s.plaintextDns = plaintextDns;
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
            if (!c.verified && !c.listener) s.unverified++;
            if ("plaintext".equals(c.encryption)) s.plaintext++;
            if (c.listener) {
                s.listeners++;
                if (c.exposed) s.exposed++;
            }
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

    private static boolean looksLikePackage(String app) {
        return app != null && app.indexOf('.') > 0
                && !app.startsWith("uid ") && !"system resolver".equals(app);
    }

    /** DNS events are session-only, so starting capture only needs to reset them. */
    synchronized void captureStarted() {
        domains.clear();
        dns.clear();
        plaintextDns = 0;
        dnsQuietUntil = System.currentTimeMillis() + DNS_QUIET_MS;
    }

    synchronized void clearFeed() {
        feed.clear();
        save();
    }

    synchronized void baselineNow() {
        long now = System.currentTimeMillis();
        for (Conn c : conns) {
            if (c.listener) continue;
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
