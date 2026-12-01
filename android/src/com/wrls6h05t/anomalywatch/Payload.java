package com.wrls6h05t.anomalywatch;

import java.nio.charset.StandardCharsets;

/**
 * Reads the part of a connection that is still in clear text.
 *
 * A TLS ClientHello carries the server name (SNI) before anything is
 * encrypted, and an HTTP/1.x request carries its Host header. Neither needs a
 * certificate or a decrypted stream, so naming a connection does not require
 * breaking it.
 */
final class Payload {

    static final int TLS = 1;
    static final int HTTP = 2;
    /** Not TLS, not HTTP/1.x: there is nothing readable here. */
    static final int OTHER = 3;

    static final class Hit {
        int kind = OTHER;
        String host = "";
        String note = "";
    }

    private static final String[] METHODS = {
            "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "
    };

    private Payload() {
    }

    /**
     * @return null while the first bytes are still arriving, otherwise a hit
     *         whose host may be empty (TLS without SNI, for example).
     */
    static Hit inspect(byte[] data, int length) {
        if (data == null || length <= 0) return null;
        int first = data[0] & 0xFF;
        if (first == 0x16) return tls(data, length);
        if (first >= 'A' && first <= 'Z') return http(data, length);
        return hit(OTHER);
    }

    private static Hit tls(byte[] data, int length) {
        if (length < 6) return null;
        if ((data[1] & 0xFF) != 0x03) return hit(OTHER);
        int record = u16(data, 3);
        if (record <= 0) return hit(OTHER);
        if (length < 5 + record) return null; // wait for the whole handshake record
        int p = 5;
        if ((data[p] & 0xFF) != 0x01) return hit(OTHER); // not a ClientHello
        if (record < 4) return hit(OTHER);
        p += 4; // handshake type and its 3-byte length
        if (p + 35 > length) return hit(TLS);
        p += 2 + 32; // version, random
        int session = data[p] & 0xFF;
        p += 1 + session;
        if (p + 2 > length) return hit(TLS);
        p += 2 + u16(data, p); // cipher suites
        if (p + 1 > length) return hit(TLS);
        p += 1 + (data[p] & 0xFF); // compression methods
        if (p + 2 > length) return hit(TLS);
        int extensions = u16(data, p);
        p += 2;
        int end = Math.min(length, p + extensions);
        while (p + 4 <= end) {
            int type = u16(data, p);
            int size = u16(data, p + 2);
            p += 4;
            if (p + size > end) break;
            if (type == 0) { // server_name
                Hit found = hit(TLS);
                found.host = serverName(data, p, size);
                return found;
            }
            p += size;
        }
        return hit(TLS); // no SNI, for example a client using ECH
    }

    private static String serverName(byte[] data, int offset, int size) {
        if (size < 2) return "";
        int end = offset + size;
        int p = offset + 2; // length of the name list
        while (p + 3 <= end) {
            int type = data[p] & 0xFF;
            int len = u16(data, p + 1);
            p += 3;
            if (p + len > end) break;
            if (type == 0) return new String(data, p, len, StandardCharsets.ISO_8859_1);
            p += len;
        }
        return "";
    }

    private static Hit http(byte[] data, int length) {
        int head = Math.min(length, 4096);
        String text = new String(data, 0, head, StandardCharsets.ISO_8859_1);

        boolean matches = false;
        boolean couldMatch = false;
        for (String method : METHODS) {
            if (text.startsWith(method)) {
                matches = true;
                break;
            }
            if (head < method.length() && method.startsWith(text)) couldMatch = true;
        }
        if (!matches) return couldMatch ? null : hit(OTHER);

        boolean complete = text.indexOf("\r\n\r\n") >= 0 || head >= 4096 || text.indexOf("\r\n") >= 0;
        Hit found = hit(HTTP);
        int line = text.indexOf("\r\n");
        if (line > 0) found.note = shorten(text.substring(0, line), 96);
        for (String header : text.split("\r\n")) {
            int colon = header.indexOf(':');
            if (colon <= 0) continue;
            if ("host".equalsIgnoreCase(header.substring(0, colon).trim())) {
                found.host = header.substring(colon + 1).trim();
                break;
            }
        }
        if (!complete || (found.host.isEmpty() && head < 4096)) return null; // headers still arriving
        return found;
    }

    private static String shorten(String value, int max) {
        String clean = value.replace('\r', ' ').replace('\n', ' ').trim();
        return clean.length() <= max ? clean : clean.substring(0, max - 1) + "…";
    }

    private static Hit hit(int kind) {
        Hit h = new Hit();
        h.kind = kind;
        return h;
    }

    static int u16(byte[] data, int at) {
        if (at + 1 >= data.length) return 0;
        return ((data[at] & 0xFF) << 8) | (data[at + 1] & 0xFF);
    }
}
