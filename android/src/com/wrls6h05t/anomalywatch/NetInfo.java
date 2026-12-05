package com.wrls6h05t.anomalywatch;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** A fingerprint of the network the device is currently attached to. */
final class NetInfo {

    String transport = "offline";
    String iface = "";
    String ssid = "";
    String gateway = "";
    String dns = "";
    String privateDns = "off";
    boolean vpn;
    boolean metered;
    /** A global IPv6 address is configured, and the tunnel only carries IPv4. */
    boolean ipv6;
    String fingerprint = "";

    static NetInfo snapshot(Context ctx) {
        NetInfo info = new NetInfo();
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return info;

            Network active = cm.getActiveNetwork();
            NetworkCapabilities caps = active == null ? null : cm.getNetworkCapabilities(active);
            LinkProperties lp = active == null ? null : cm.getLinkProperties(active);

            if (caps != null) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) info.transport = "Wi-Fi";
                else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) info.transport = "Cellular";
                else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) info.transport = "Ethernet";
                else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) info.transport = "Bluetooth";
                else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) info.transport = "VPN";
                else info.transport = "Other";
                info.metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
            }

            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    info.vpn = true;
                    break;
                }
            }

            info.ipv6 = underlyingIpv6(cm);

            if (lp != null) {
                info.iface = lp.getInterfaceName() == null ? "" : lp.getInterfaceName();
                List<RouteInfo> routes = lp.getRoutes();
                if (routes != null) {
                    for (RouteInfo r : routes) {
                        if (r.isDefaultRoute() && r.getGateway() != null) {
                            info.gateway = r.getGateway().getHostAddress();
                            break;
                        }
                    }
                }
                List<InetAddress> servers = lp.getDnsServers();
                if (servers != null && !servers.isEmpty()) {
                    StringBuilder sb = new StringBuilder();
                    for (InetAddress a : servers) {
                        if (sb.length() > 0) sb.append(", ");
                        sb.append(a.getHostAddress());
                    }
                    info.dns = sb.toString();
                }
                if (Build.VERSION.SDK_INT >= 28) {
                    boolean active2 = lp.isPrivateDnsActive();
                    String name = lp.getPrivateDnsServerName();
                    if (active2) info.privateDns = name == null || name.isEmpty() ? "on" : name;
                }
            }

            if ("Wi-Fi".equals(info.transport)) {
                try {
                    WifiManager wm = (WifiManager) ctx.getApplicationContext()
                            .getSystemService(Context.WIFI_SERVICE);
                    WifiInfo wi = wm == null ? null : wm.getConnectionInfo();
                    if (wi != null) {
                        String name = wi.getSSID();
                        if (name != null && !name.isEmpty()) {
                            if (name.startsWith("\"") && name.endsWith("\"") && name.length() > 1) {
                                name = name.substring(1, name.length() - 1);
                            }
                            if (!"<unknown ssid>".equals(name) && !"0x".equals(name)) info.ssid = name;
                        }
                    }
                } catch (Exception ignored) {
                    // SSID is hidden without a location permission on newer builds
                }
            }

            info.fingerprint = info.transport + "|" + (info.ssid.isEmpty() ? info.iface : info.ssid)
                    + "|" + info.gateway + "|" + info.dns;
        } catch (Exception ignored) {
            // leave defaults; the app still shows what it could read
        }
        return info;
    }

    /**
     * Whether the network underneath the tunnel carries a global IPv6 address.
     *
     * While the capture runs the active network is this app's own IPv4-only VPN,
     * so its LinkProperties can never show IPv6. The IPv6 the question is really
     * about lives on the Wi-Fi or cellular network the VPN sits on, which the VPN
     * owner is allowed to inspect.
     */
    private static final long IPV6_TTL_MS = 30_000;
    private static boolean ipv6Cached;
    private static long ipv6At;

    private static boolean underlyingIpv6(ConnectivityManager cm) {
        long now = System.currentTimeMillis();
        // The snapshot runs every scan; an IPv6 address does not appear and
        // disappear that fast, and the probe is not free.
        if (ipv6At != 0 && now - ipv6At < IPV6_TTL_MS) return ipv6Cached;
        ipv6Cached = probeIpv6(cm);
        ipv6At = now;
        return ipv6Cached;
    }

    private static boolean probeIpv6(ConnectivityManager cm) {
        boolean inspected = false;
        try {
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                LinkProperties props = cm.getLinkProperties(n);
                if (props == null) continue;
                inspected = true;
                for (LinkAddress link : props.getLinkAddresses()) {
                    if (isGlobalIpv6(link.getAddress())) return true;
                }
            }
        } catch (Exception ignored) {
            // nothing usable was described; the interface scan below is the backup
        }
        // Only when the build described no network at all. Scanning every
        // interface can pick up IPv6 that is not on the link the device is
        // using, which would claim "partly blind" for traffic that never runs.
        return inspected ? false : anyInterfaceIpv6();
    }

    /** Last resort for builds that withhold the underlying network's properties. */
    private static boolean anyInterfaceIpv6() {
        try {
            for (NetworkInterface iface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!iface.isUp() || iface.isLoopback()) continue;
                for (InetAddress address : Collections.list(iface.getInetAddresses())) {
                    if (isGlobalIpv6(address)) return true;
                }
            }
        } catch (Exception ignored) {
            // no interface detail this run; report no IPv6 rather than guess
        }
        return false;
    }

    private static boolean isGlobalIpv6(InetAddress address) {
        if (!(address instanceof Inet6Address)) return false;
        if (address.isLinkLocalAddress() || address.isLoopbackAddress()
                || address.isAnyLocalAddress() || address.isMulticastAddress()) return false;
        // fc00::/7 is unique-local: it never routes off the link, so counting it
        // would call a network blind for IPv6 that carries none of its traffic.
        return (address.getAddress()[0] & 0xFE) != 0xFC;
    }

    String label() {
        if (ssid != null && !ssid.isEmpty()) return transport + " · " + ssid;
        if (iface != null && !iface.isEmpty()) return transport + " · " + iface;
        return transport;
    }

    String describe() {
        StringBuilder sb = new StringBuilder(label());
        if (gateway != null && !gateway.isEmpty()) sb.append(" (gateway ").append(gateway).append(')');
        if (vpn) sb.append(", via VPN");
        return sb.toString();
    }

    boolean hasDns() {
        return dns != null && !dns.isEmpty();
    }

    List<String> lines() {
        List<String> out = new ArrayList<>();
        out.add("Transport|" + transport + (metered ? " · metered" : ""));
        if (ssid != null && !ssid.isEmpty()) out.add("Wi-Fi network|" + ssid);
        if (iface != null && !iface.isEmpty()) out.add("Interface|" + iface);
        if (gateway != null && !gateway.isEmpty()) out.add("Gateway|" + gateway);
        out.add("DNS servers|" + (dns.isEmpty() ? "none reported" : dns));
        // True whether or not the capture is running, and whoever runs the VPN.
        if (ipv6) out.add("IPv6|present · only IPv4 flows are relayed");
        out.add("Private DNS|" + ("off".equals(privateDns) ? "off (lookups in clear text)" : privateDns));
        out.add("VPN|" + (vpn ? "active" : "not detected"));
        return out;
    }
}
