package com.wrls6h05t.anomalywatch;

import android.content.Context;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * A small, fixed list of advertising and tracking hosts, matched by suffix.
 *
 * This is deliberately "mild": only hosts whose whole purpose is serving ads or
 * measuring people are listed, so a site that serves its own ads from its own
 * domain keeps working, and nothing that carries sign-in, content or updates is
 * touched. Blocking happens at the DNS step, so the client is answered
 * NXDOMAIN locally and the lookup never leaves the device.
 *
 * The list is a data set, not a subscription: no list is downloaded, so the app
 * never phones anywhere to decide what to block.
 */
final class AdBlock {

    /** Persisted switch; on by default, because this build is here to be used. */
    private static final String PREFS = "aw";
    private static final String KEY_ON = "block_ads";

    private static final Set<String> HOSTS = new HashSet<>();

    static {
        // Ad exchanges and brokers
        add("doubleclick.net", "googlesyndication.com", "googleadservices.com", "2mdn.net",
                "adnxs.com", "adsrvr.org", "rubiconproject.com", "pubmatic.com", "openx.net",
                "casalemedia.com", "contextweb.com", "33across.com", "bidswitch.net",
                "indexww.com", "sharethrough.com", "triplelift.com", "360yield.com",
                "yieldmo.com", "gumgum.com", "teads.tv", "spotxchange.com", "adform.net",
                "smartadserver.com", "amazon-adsystem.com", "serving-sys.com", "flashtalking.com",
                "advertising.com", "adnxs-simple.com");
        // Measurement and data brokers
        add("google-analytics.com", "adservice.google.com", "scorecardresearch.com",
                "quantserve.com", "moatads.com", "exelator.com", "bluekai.com", "demdex.net",
                "everesttech.net", "app-measurement.com", "appsflyer.com", "adjust.com",
                "kochava.com", "singular.net");
        // Native ad networks and recommendation widgets
        add("taboola.com", "outbrain.com", "media.net", "revcontent.com", "zergnet.com");
        // In-app ad SDKs
        add("applovin.com", "chartboost.com", "vungle.com", "ironsrc.com", "inmobi.com",
                "adcolony.com", "startappservice.com", "unityads.unity3d.com", "supersonicads.com",
                "tapjoy.com", "fyber.com", "mopub.com");
    }

    private static void add(String... hosts) {
        for (String host : hosts) HOSTS.add(host);
    }

    private AdBlock() {
    }

    static boolean enabled(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_ON, true);
    }

    static boolean setEnabled(Context ctx, boolean on) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_ON, on).apply();
        return on;
    }

    /** True when the domain (or any parent of it) is on the list. */
    static boolean blocks(String domain) {
        return match(domain);
    }

    /** Pure matcher, kept separate so it can be exercised without a Context. */
    static boolean match(String domain) {
        if (domain == null) return false;
        String host = domain.toLowerCase(Locale.US);
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (host.isEmpty() || host.length() > 253) return false;
        if (HOSTS.contains(host)) return true;
        for (int i = host.indexOf('.'); i > 0; i = host.indexOf('.', i + 1)) {
            if (HOSTS.contains(host.substring(i + 1))) return true;
        }
        return false;
    }

    /** How many hosts the list carries, shown in the dashboard. */
    static int size() {
        return HOSTS.size();
    }

    /**
     * Why a switch that is "on" may still be doing nothing, most fixable first.
     *
     * Blocking is a decision made on a plaintext lookup inside the tunnel, so
     * anything that moves lookups elsewhere (Private DNS/DoT, an app's own DoH)
     * or out of the IPv4 tunnel is invisible here. An empty sentence means every
     * lookup the device makes is passing the list.
     */
    static String limits(boolean privateDns, boolean ipv6, boolean dot, boolean doh) {
        StringBuilder sb = new StringBuilder();
        if (privateDns) {
            // A hostname-set Private DNS resolves its resolver through this same
            // tunnel, so it also shows up as a DoT/DoH sighting later on: one
            // cause, named once, instead of three names for the same thing.
            add(sb, "Private DNS is on");
        } else {
            if (dot) add(sb, "a DoT resolver was contacted");
            if (doh) add(sb, "DoH hostnames were resolved");
        }
        if (ipv6) add(sb, "IPv6 traffic bypasses the tunnel");
        return sb.toString();
    }

    private static void add(StringBuilder sb, String why) {
        if (sb.length() > 0) sb.append(" · ");
        sb.append(why);
    }

    /** "42 lookups seen · 7 refused · 59 hosts on the list" */
    static String summary(int seen, int refused) {
        StringBuilder sb = new StringBuilder();
        int hosts = HOSTS.size();
        sb.append(seen).append(seen == 1 ? " lookup seen" : " lookups seen");
        sb.append(" · ").append(refused).append(" refused");
        sb.append(" · ").append(hosts).append(hosts == 1 ? " host on the list" : " hosts on the list");
        return sb.toString();
    }
}
