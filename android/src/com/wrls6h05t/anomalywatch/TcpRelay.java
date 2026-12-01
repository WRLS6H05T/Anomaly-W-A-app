package com.wrls6h05t.anomalywatch;

import android.net.VpnService;
import android.util.Log;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Replays the tunnel's TCP flows over ordinary protected sockets.
 *
 * With the whole IPv4 table routed into the tunnel every connection an app
 * makes arrives here as packets. Each flow is rebuilt towards its real
 * destination over a socket the VPN itself protects, which keeps the traffic
 * moving; the first bytes of the flow are copied out on the way so a TLS
 * connection can be named and a plaintext request can be read.
 *
 * The tunnel interface is local, so packets are not lost or reordered between
 * the app and this class: there is no retransmission here, only ordered
 * sequence numbers and a simple unacknowledged-bytes cap.
 */
final class TcpRelay {

    interface Events {
        void tls(String ip, String sni, String app);

        void http(String ip, String host, String request, String app);

        String app(byte[] srcIp, int srcPort, byte[] dstIp, int dstPort);
    }

    private static final int FIN = 0x01;
    private static final int SYN = 0x02;
    private static final int RST = 0x04;
    private static final int PSH = 0x08;
    private static final int ACK = 0x10;

    private static final int MAX_FLOWS = 64;
    private static final int MAX_SNIFF = 8192;
    private static final int MAX_UNACKED = 32 * 1024;
    private static final long IDLE_MS = 120_000;
    private static final int CONNECT_TIMEOUT_MS = 12_000;
    private static final int READ_TIMEOUT_MS = 180_000;
    private static final int DRAIN_TIMEOUT_MS = 15_000;

    private final VpnService vpn;
    private final OutputStream tun;
    private final Events events;
    private final String resolver;
    private final Map<String, Flow> flows = new HashMap<String, Flow>();

    TcpRelay(VpnService vpn, OutputStream tun, Events events, String resolver) {
        this.vpn = vpn;
        this.tun = tun;
        this.events = events;
        this.resolver = resolver;
    }

    /* ------------------------------------------------------------ packet in */

    void handle(byte[] packet) {
        if (packet.length < 40 || (packet[0] >> 4) != 4) return;
        int ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || packet.length < ihl + 20) return;
        int total = ((packet[2] & 0xFF) << 8) | (packet[3] & 0xFF);
        if (total > packet.length) total = packet.length;

        int srcPort = u16(packet, ihl);
        int dstPort = u16(packet, ihl + 2);
        long seq = u32(packet, ihl + 4);
        int offset = ((packet[ihl + 12] & 0xF0) >> 4) * 4;
        if (offset < 20) offset = 20;
        int flags = packet[ihl + 13] & 0xFF;
        int payloadAt = ihl + offset;
        int payloadLength = payloadAt <= total ? total - payloadAt : 0;

        byte[] srcIp = {packet[12], packet[13], packet[14], packet[15]};
        byte[] dstIp = {packet[16], packet[17], packet[18], packet[19]};

        // Encrypted DNS is probed against the resolver address advertised inside
        // the tunnel, which only answers plain lookups. Refuse at once, otherwise
        // the probe waits out a full connect timeout before falling back.
        if (ip(dstIp).equals(resolver)) {
            if ((flags & SYN) != 0) refuse(srcIp, srcPort, dstIp, dstPort, seq);
            return;
        }

        String key = ip(srcIp) + ':' + srcPort + ' ' + ip(dstIp) + ':' + dstPort;

        Flow flow;
        synchronized (this) {
            flow = flows.get(key);
            if (flow == null) {
                if ((flags & SYN) == 0 || (flags & ACK) != 0) return;
                if (flows.size() >= MAX_FLOWS && !evictIdle()) {
                    refuse(srcIp, srcPort, dstIp, dstPort, seq);
                    return;
                }
                flow = new Flow(key, srcIp, srcPort, dstIp, dstPort, seq);
                flows.put(key, flow);
                flow.start();
                return;
            }
        }

        flow.lastAt = System.currentTimeMillis();
        if ((flags & RST) != 0) {
            flow.close();
            return;
        }
        if ((flags & ACK) != 0) {
            long ack = u32(packet, ihl + 8);
            if ((int) (ack - flow.theirAck) > 0) flow.theirAck = ack;
            flow.ackSeen = true;
        }
        if (payloadLength > 0) {
            long skip = flow.theirNext - seq;
            if (skip < 0) skip = 0;
            if (skip < payloadLength) {
                int at = payloadAt + (int) skip;
                int length = payloadLength - (int) skip;
                byte[] data = new byte[length];
                System.arraycopy(packet, at, data, 0, length);
                flow.theirNext = seq + payloadLength;
                flow.offer(data);
                flow.sniff(data, length);
            }
        }
        if ((flags & FIN) != 0) {
            flow.theirNext = seq + payloadLength + 1;
            flow.halfClose();
        }
    }

    /** No room for another flow: tell the app the destination refused it. */
    private void refuse(byte[] srcIp, int srcPort, byte[] dstIp, int dstPort, long seq) {
        byte[] packet = build(dstIp, dstPort, srcIp, srcPort, 0, seq + 1, RST | ACK, null, 0);
        write(packet);
    }

    private boolean evictIdle() {
        long now = System.currentTimeMillis();
        List<Flow> stale = new ArrayList<Flow>();
        synchronized (this) {
            for (Flow flow : flows.values()) {
                if (now - flow.lastAt > IDLE_MS) stale.add(flow);
            }
        }
        for (Flow flow : stale) flow.close();
        return !stale.isEmpty();
    }

    void closeAll() {
        List<Flow> all;
        synchronized (this) {
            all = new ArrayList<Flow>(flows.values());
        }
        for (Flow flow : all) flow.close();
    }

    /* ----------------------------------------------------------- packet out */

    private void respond(Flow flow, byte[] payload, int length, int flags) {
        synchronized (tun) {
            long seq = flow.myNext;
            if ((flags & SYN) != 0 || (flags & FIN) != 0) {
                flow.myNext = seq + 1 + length;
            } else {
                flow.myNext = seq + length;
            }
            byte[] packet = build(flow.dstIp, flow.dstPort, flow.srcIp, flow.srcPort,
                    seq, flow.theirNext, flags, payload, length);
            write(packet);
        }
    }

    private void write(byte[] packet) {
        try {
            tun.write(packet);
        } catch (Exception e) {
            Log.w("anomalywatch", "tcp write to tunnel failed", e);
        }
    }

    private static byte[] build(byte[] srcIp, int srcPort, byte[] dstIp, int dstPort,
                                long seq, long ack, int flags, byte[] payload, int length) {
        int total = 40 + length;
        byte[] p = new byte[total];
        p[0] = 0x45;
        p[2] = (byte) ((total >> 8) & 0xFF);
        p[3] = (byte) (total & 0xFF);
        p[6] = 0x40; // don't fragment
        p[8] = 64;
        p[9] = 6;
        System.arraycopy(srcIp, 0, p, 12, 4);
        System.arraycopy(dstIp, 0, p, 16, 4);
        int ipSum = ipChecksum(p, 20);
        p[10] = (byte) ((ipSum >> 8) & 0xFF);
        p[11] = (byte) (ipSum & 0xFF);

        p[20] = (byte) ((srcPort >> 8) & 0xFF);
        p[21] = (byte) (srcPort & 0xFF);
        p[22] = (byte) ((dstPort >> 8) & 0xFF);
        p[23] = (byte) (dstPort & 0xFF);
        putU32(p, 24, seq);
        putU32(p, 28, ack);
        p[32] = 0x50; // header length 5 words
        p[33] = (byte) flags;
        p[34] = (byte) 0xFF; // window 65535
        p[35] = (byte) 0xFF;
        if (length > 0) System.arraycopy(payload, 0, p, 40, length);
        int tcpSum = tcpChecksum(p, 20 + length);
        p[36] = (byte) ((tcpSum >> 8) & 0xFF);
        p[37] = (byte) (tcpSum & 0xFF);
        return p;
    }

    private static int ipChecksum(byte[] header, int length) {
        long sum = 0;
        for (int i = 0; i < length; i += 2) {
            sum += ((header[i] & 0xFF) << 8) | (header[i + 1] & 0xFF);
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    /** TCP checksum over the pseudo header the sender's kernel will verify. */
    private static int tcpChecksum(byte[] packet, int tcpLength) {
        long sum = 0;
        for (int i = 12; i < 20; i += 2) {
            sum += ((packet[i] & 0xFF) << 8) | (packet[i + 1] & 0xFF);
        }
        sum += 6; // TCP
        sum += tcpLength;
        for (int i = 0; i < tcpLength; i += 2) {
            int high = packet[20 + i] & 0xFF;
            int low = i + 1 < tcpLength ? packet[20 + i + 1] & 0xFF : 0;
            sum += (high << 8) | low;
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    private static void putU32(byte[] p, int at, long value) {
        p[at] = (byte) ((value >> 24) & 0xFF);
        p[at + 1] = (byte) ((value >> 16) & 0xFF);
        p[at + 2] = (byte) ((value >> 8) & 0xFF);
        p[at + 3] = (byte) (value & 0xFF);
    }

    private static int u16(byte[] p, int at) {
        return ((p[at] & 0xFF) << 8) | (p[at + 1] & 0xFF);
    }

    private static long u32(byte[] p, int at) {
        return ((long) (p[at] & 0xFF) << 24) | ((p[at + 1] & 0xFF) << 16)
                | ((p[at + 2] & 0xFF) << 8) | (p[at + 3] & 0xFF);
    }

    static String ip(byte[] address) {
        return (address[0] & 0xFF) + "." + (address[1] & 0xFF) + "."
                + (address[2] & 0xFF) + "." + (address[3] & 0xFF);
    }

    /* ----------------------------------------------------------------- flow */

    private final class Flow {
        final String key;
        final byte[] srcIp;
        final byte[] dstIp;
        final int srcPort;
        final int dstPort;

        final LinkedBlockingQueue<byte[]> queue = new LinkedBlockingQueue<byte[]>(512);
        final byte[] sniff = new byte[MAX_SNIFF];
        int sniffed;
        String app;
        boolean sniffDone;

        long myNext;
        long theirNext;
        long theirAck;
        boolean ackSeen;
        boolean finSent;
        volatile boolean clientClosed;
        volatile boolean closed;
        volatile boolean ready;
        volatile long lastAt = System.currentTimeMillis();

        Socket socket;
        Thread dialer;
        Thread reader;

        Flow(String key, byte[] srcIp, int srcPort, byte[] dstIp, int dstPort, long seq) {
            this.key = key;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.theirNext = seq + 1;
            this.myNext = (long) (Math.random() * 0xFFFFFFFFL);
        }

        void start() {
            // Answer the SYN at once so the app keeps its normal pacing; the
            // destination is dialled while its first bytes wait in the queue.
            respond(this, null, 0, SYN | ACK);
            dialer = new Thread(new Runnable() {
                @Override
                public void run() {
                    dial();
                }
            }, "tcp-dial");
            reader = new Thread(new Runnable() {
                @Override
                public void run() {
                    pump();
                }
            }, "tcp-read");
            dialer.start();
            reader.start();
        }

        private void dial() {
            Socket s = new Socket();
            OutputStream out = null;
            try {
                s.setTcpNoDelay(true);
                vpn.protect(s);
                s.connect(new InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort),
                        CONNECT_TIMEOUT_MS);
                s.setSoTimeout(READ_TIMEOUT_MS);
                out = s.getOutputStream();
                socket = s;
                ready = true;
                if (clientClosed) s.shutdownOutput();
            } catch (Exception e) {
                Log.d("anomalywatch", "tcp " + ip(dstIp) + ":" + dstPort + " unreachable: " + e);
                respond(this, null, 0, RST | ACK);
                close();
                return;
            }
            while (!closed) {
                byte[] chunk;
                try {
                    chunk = queue.poll(500, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    break;
                }
                if (chunk == null) continue;
                try {
                    out.write(chunk);
                    out.flush();
                    lastAt = System.currentTimeMillis();
                } catch (Exception e) {
                    break;
                }
            }
            close();
        }

        private void pump() {
            while (!ready && !closed) {
                try {
                    Thread.sleep(20);
                } catch (InterruptedException e) {
                    return;
                }
            }
            if (closed) return;
            byte[] buffer = new byte[1350];
            try {
                InputStream in = socket.getInputStream();
                while (!closed) {
                    int n = in.read(buffer);
                    if (n <= 0) break;
                    waitForAck();
                    byte[] chunk = new byte[n];
                    System.arraycopy(buffer, 0, chunk, 0, n);
                    respond(this, chunk, n, ACK | PSH);
                    lastAt = System.currentTimeMillis();
                }
                finish();
            } catch (SocketTimeoutException e) {
                // A half-closed connection that stalls is over.
                finish();
            } catch (Exception e) {
                close();
            }
        }

        private void finish() {
            if (!finSent) {
                finSent = true;
                respond(this, null, 0, FIN | ACK);
            }
            close();
        }

        /** Keep the client from running further ahead than we can absorb. */
        private void waitForAck() {
            long deadline = System.currentTimeMillis() + 5000;
            while (!closed && ackSeen && (int) (myNext - theirAck) > MAX_UNACKED
                    && System.currentTimeMillis() < deadline) {
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }

        /**
         * The app stopped sending. Its FIN does not end the connection: the
         * reply still has to come back, so only our write side is closed and
         * our FIN waits for the destination to close its own.
         */
        void halfClose() {
            clientClosed = true;
            try {
                if (socket != null) {
                    socket.shutdownOutput();
                    socket.setSoTimeout(DRAIN_TIMEOUT_MS);
                }
            } catch (Exception ignored) {
                // already shut down
            }
        }

        void offer(byte[] data) {
            queue.offer(data); // a full queue drops the chunk; the app retries it
        }

        void sniff(byte[] data, int length) {
            if (sniffDone) return;
            int copy = Math.min(length, MAX_SNIFF - sniffed);
            if (copy > 0) {
                System.arraycopy(data, 0, sniff, sniffed, copy);
                sniffed += copy;
            }
            Payload.Hit hit = Payload.inspect(sniff, sniffed);
            if (hit == null) return;
            sniffDone = true;
            if (hit.kind == Payload.TLS) {
                events.tls(ip(dstIp), hit.host, app());
            } else if (hit.kind == Payload.HTTP) {
                events.http(ip(dstIp), hit.host.isEmpty() ? ip(dstIp) : hit.host,
                        hit.note, app());
            }
        }

        private String app() {
            if (app != null) return app;
            String name = "";
            try {
                name = events.app(srcIp, srcPort, dstIp, dstPort);
            } catch (Exception ignored) {
                // attribution is best effort
            }
            app = name == null || name.isEmpty() ? "unknown app" : name;
            return app;
        }

        void close() {
            if (closed) return;
            closed = true;
            if (socket != null) {
                try {
                    socket.close();
                } catch (Exception ignored) {
                    // closing
                }
            }
            synchronized (TcpRelay.this) {
                flows.remove(key);
            }
        }
    }
}
