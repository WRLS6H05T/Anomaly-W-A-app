package com.wrls6h05t.anomalywatch;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Drone Remote ID (ASTM F3411 / ASD-STAN prEN 4709-002) as broadcast over BLE.
 *
 * The Bluetooth SIG assigned service UUID 0xFFFA to UAS Remote ID. Behind the
 * UUID comes the Open Drone ID application code 0x0D, then either a rolling
 * message counter plus one 25-byte ODID message (Bluetooth 4 legacy
 * advertising) or a message pack (Bluetooth 5 extended advertising). A
 * transmitter rotates through Basic ID, Location, System and Operator ID, so a
 * single advertisement only carries part of the picture; fields are merged per
 * device address.
 *
 * Only the broadcast is read. Remote ID is unauthenticated by design, and a
 * drone that switches it off or transmits it over Wi-Fi Beacon/NAN instead is
 * invisible to a Bluetooth scan.
 */
final class RemoteId {

    /** Open Drone ID application code inside the ASTM (0xFFFA) address space. */
    static final int APP_CODE = 0x0D;
    private static final int MESSAGE_SIZE = 25;

    private RemoteId() {
    }

    /** What is known about one drone, accumulated over its advertisements. */
    static final class Drone {
        int version = -1;
        int types;
        int advertisements;
        String idType = "";
        String uaType = "";
        String uasId = "";
        String status = "";
        boolean hasPosition;
        double lat;
        double lon;
        boolean hasAltitude;
        double altitude;
        boolean hasHeight;
        double height;
        boolean hasSpeed;
        double speed;
        boolean hasDirection;
        double direction;
        boolean hasVerticalSpeed;
        double verticalSpeed;
        boolean hasOperator;
        double operatorLat;
        double operatorLon;
        boolean hasOperatorAltitude;
        double operatorAltitude;
        String operatorLocation = "";
        String operatorId = "";
        boolean hasArea;
        int areaRadius;
        double areaCeiling;
        double areaFloor;
        String selfId = "";
        long firstAt;
        long lastAt;

        boolean identifies() {
            return !uasId.isEmpty() || !operatorId.isEmpty() || hasPosition || hasOperator;
        }

        /** Detached copy for the UI snapshot. */
        Drone copy() {
            Drone d = new Drone();
            d.version = version;
            d.types = types;
            d.advertisements = advertisements;
            d.idType = idType;
            d.uaType = uaType;
            d.uasId = uasId;
            d.status = status;
            d.hasPosition = hasPosition;
            d.lat = lat;
            d.lon = lon;
            d.hasAltitude = hasAltitude;
            d.altitude = altitude;
            d.hasHeight = hasHeight;
            d.height = height;
            d.hasSpeed = hasSpeed;
            d.speed = speed;
            d.hasDirection = hasDirection;
            d.direction = direction;
            d.hasVerticalSpeed = hasVerticalSpeed;
            d.verticalSpeed = verticalSpeed;
            d.hasOperator = hasOperator;
            d.operatorLat = operatorLat;
            d.operatorLon = operatorLon;
            d.hasOperatorAltitude = hasOperatorAltitude;
            d.operatorAltitude = operatorAltitude;
            d.operatorLocation = operatorLocation;
            d.operatorId = operatorId;
            d.hasArea = hasArea;
            d.areaRadius = areaRadius;
            d.areaCeiling = areaCeiling;
            d.areaFloor = areaFloor;
            d.selfId = selfId;
            d.firstAt = firstAt;
            d.lastAt = lastAt;
            return d;
        }

        /** The clearest name the broadcast offers, with the MAC as a fallback. */
        String label(String fallback) {
            if (!uasId.isEmpty()) return uasId;
            if (!operatorId.isEmpty()) return operatorId;
            return fallback;
        }

        /** One line for alerts and findings. */
        String describe() {
            List<String> parts = new ArrayList<String>();
            if (!uasId.isEmpty()) parts.add(uasId);
            if (!uaType.isEmpty()) parts.add(uaType);
            if (!status.isEmpty()) parts.add(status.toLowerCase(Locale.US));
            if (hasHeight) parts.add(metres(height) + " above takeoff");
            else if (hasAltitude) parts.add(metres(altitude) + " altitude");
            if (hasSpeed) parts.add(String.format(Locale.US, "%.0f m/s", speed));
            if (hasOperator) parts.add("operator at " + coords(operatorLat, operatorLon));
            if (!operatorId.isEmpty() && !operatorId.equals(uasId)) {
                parts.add("operator id " + operatorId);
            }
            if (parts.isEmpty()) return "a Remote ID broadcast with no decoded fields";
            return join(parts);
        }

        /** `key|value` rows for the report dialog. */
        List<String> lines() {
            List<String> out = new ArrayList<String>();
            out.add("profile|ASTM F3411 · proto " + (version < 0 ? "?" : version) + " · "
                    + Integer.bitCount(types) + " message types");
            if (!uasId.isEmpty()) {
                out.add("uas id|" + uasId + (idType.isEmpty() ? "" : " (" + idType + ")"));
            }
            if (!uaType.isEmpty()) {
                out.add("aircraft|" + uaType + (status.isEmpty() ? "" : " · " + status));
            }
            if (hasPosition) out.add("position|" + coords(lat, lon));
            if (hasAltitude) out.add("altitude|" + metres(altitude) + " geodetic");
            if (hasHeight) out.add("height|" + metres(height) + " above takeoff");
            if (hasSpeed || hasDirection) {
                StringBuilder motion = new StringBuilder();
                if (hasSpeed) motion.append(String.format(Locale.US, "%.1f m/s", speed));
                if (hasDirection) {
                    if (motion.length() > 0) motion.append(" · ");
                    motion.append(String.format(Locale.US, "%.0f°", direction));
                }
                if (hasVerticalSpeed) {
                    motion.append(" · ").append(String.format(Locale.US, "%+.1f m/s vertical",
                            verticalSpeed));
                }
                out.add("motion|" + motion);
            }
            if (hasOperator) {
                StringBuilder op = new StringBuilder(coords(operatorLat, operatorLon));
                if (!operatorLocation.isEmpty()) op.append(" · ").append(operatorLocation);
                out.add("operator|" + op);
            }
            if (hasOperatorAltitude) out.add("op altitude|" + metres(operatorAltitude));
            if (hasArea) {
                out.add("area|" + areaRadius + " m radius · "
                        + metres(areaFloor) + " to " + metres(areaCeiling));
            }
            if (!operatorId.isEmpty()) out.add("op id|" + operatorId);
            if (!selfId.isEmpty()) out.add("self id|" + selfId);
            return out;
        }
    }

    /* --------------------------------------------------------------- decode */

    /**
     * Decodes the service data behind UUID 0xFFFA. Returns null when the
     * payload is not a complete Open Drone ID message (or pack), so a partial
     * or foreign ASTM payload is ignored rather than guessed at.
     */
    static Drone parse(byte[] data) {
        if (data == null || data.length < 1 + MESSAGE_SIZE) return null;
        if ((data[0] & 0xFF) != APP_CODE) return null;

        int body = data.length - 1;
        // Legacy advertising: app code, one-byte counter, one message (26 bytes).
        // Extended advertising: app code, then a single message (25) or a pack
        // of 3 + 25n bytes; either may still carry the counter.
        boolean counter = body == MESSAGE_SIZE + 1
                || (body > MESSAGE_SIZE + 1 && (body - 4) % MESSAGE_SIZE == 0);
        int at = 1 + (counter ? 1 : 0);
        int left = data.length - at;
        if (left < MESSAGE_SIZE) return null;

        Drone drone = new Drone();
        drone.advertisements = 1;
        int type = (data[at] >> 4) & 0x0F;
        if (type == 0x0F) {
            if (left < 3 + MESSAGE_SIZE) return null;
            int size = data[at + 1] & 0xFF;
            int count = data[at + 2] & 0xFF;
            if (size < MESSAGE_SIZE || count == 0) return null;
            int p = at + 3;
            for (int i = 0; i < count && p + MESSAGE_SIZE <= data.length; i++) {
                decode(drone, data, p);
                p += size;
            }
        } else {
            decode(drone, data, at);
        }
        return drone.types == 0 ? null : drone;
    }

    static void merge(Drone into, Drone from) {
        if (into == null || from == null) return;
        into.version = Math.max(into.version, from.version);
        into.types |= from.types;
        into.advertisements += from.advertisements;
        into.lastAt = Math.max(into.lastAt, from.lastAt);
        if (!from.uasId.isEmpty()) {
            into.uasId = from.uasId;
            into.idType = from.idType;
            into.uaType = from.uaType;
        }
        if (!from.status.isEmpty()) into.status = from.status;
        if (from.hasPosition) {
            into.hasPosition = true;
            into.lat = from.lat;
            into.lon = from.lon;
        }
        if (from.hasAltitude) {
            into.hasAltitude = true;
            into.altitude = from.altitude;
        }
        if (from.hasHeight) {
            into.hasHeight = true;
            into.height = from.height;
        }
        if (from.hasSpeed) {
            into.hasSpeed = true;
            into.speed = from.speed;
        }
        if (from.hasDirection) {
            into.hasDirection = true;
            into.direction = from.direction;
        }
        if (from.hasVerticalSpeed) {
            into.hasVerticalSpeed = true;
            into.verticalSpeed = from.verticalSpeed;
        }
        if (from.hasOperator) {
            into.hasOperator = true;
            into.operatorLat = from.operatorLat;
            into.operatorLon = from.operatorLon;
        }
        if (from.hasOperatorAltitude) {
            into.hasOperatorAltitude = true;
            into.operatorAltitude = from.operatorAltitude;
        }
        if (!from.operatorLocation.isEmpty()) into.operatorLocation = from.operatorLocation;
        if (from.hasArea) {
            into.hasArea = true;
            into.areaRadius = from.areaRadius;
            into.areaCeiling = from.areaCeiling;
            into.areaFloor = from.areaFloor;
        }
        if (!from.operatorId.isEmpty()) into.operatorId = from.operatorId;
        if (!from.selfId.isEmpty()) into.selfId = from.selfId;
    }

    private static void decode(Drone d, byte[] b, int at) {
        if (at + MESSAGE_SIZE > b.length) return;
        int header = b[at] & 0xFF;
        int type = (header >> 4) & 0x0F;
        int version = header & 0x0F;
        if (type > 5) return;
        d.version = Math.max(d.version, version);
        switch (type) {
            case 0:
                basicId(d, b, at);
                break;
            case 1:
                location(d, b, at);
                break;
            case 3:
                selfId(d, b, at);
                break;
            case 4:
                system(d, b, at);
                break;
            case 5:
                operatorId(d, b, at);
                break;
            default:
                // Authentication carries nothing to show.
                break;
        }
        d.types |= 1 << type;
    }

    private static void basicId(Drone d, byte[] b, int at) {
        int flags = b[at + 1] & 0xFF;
        d.idType = idTypeName((flags >> 4) & 0x0F);
        d.uaType = uaTypeName(flags & 0x0F);
        String id = text(b, at + 2, 20);
        if (!id.isEmpty()) d.uasId = id;
    }

    private static void location(Drone d, byte[] b, int at) {
        int flags = b[at + 1] & 0xFF;
        // Bit 0 doubles the speed unit, bit 1 adds 180° to the heading.
        boolean speedMultiplier = (flags & 0x01) != 0;
        boolean east = (flags & 0x02) != 0;
        d.status = statusName((flags >> 4) & 0x0F);
        d.hasDirection = true;
        d.direction = (b[at + 2] & 0xFF) + (east ? 180 : 0);
        if (d.direction >= 360) d.direction -= 360;
        int speed = b[at + 3] & 0xFF;
        if (speed != 0xFF) {
            d.hasSpeed = true;
            d.speed = speedMultiplier ? speed * 0.75 + 63.75 : speed * 0.25;
        }
        int vertical = b[at + 4];
        if (vertical != 0 && vertical != 63) {
            d.hasVerticalSpeed = true;
            d.verticalSpeed = vertical * 0.5;
        }
        int lat = int32(b, at + 5);
        int lon = int32(b, at + 9);
        if (lat != 0 || lon != 0) {
            d.hasPosition = true;
            d.lat = lat / 1e7;
            d.lon = lon / 1e7;
        }
        int altitude = u16(b, at + 15);
        if (altitude != 0) {
            d.hasAltitude = true;
            d.altitude = altitude * 0.5 - 1000;
        }
        int height = u16(b, at + 17);
        if (height != 0) {
            d.hasHeight = true;
            d.height = height * 0.5 - 1000;
        }
    }

    private static void system(Drone d, byte[] b, int at) {
        int flags = b[at + 1] & 0xFF;
        d.operatorLocation = operatorLocationName(flags & 0x03);
        int lat = int32(b, at + 2);
        int lon = int32(b, at + 6);
        if (lat != 0 || lon != 0) {
            d.hasOperator = true;
            d.operatorLat = lat / 1e7;
            d.operatorLon = lon / 1e7;
        }
        int radius = b[at + 12] & 0xFF;
        int ceiling = u16(b, at + 13);
        int floor = u16(b, at + 15);
        if (radius > 0) {
            d.hasArea = true;
            d.areaRadius = radius * 10;
            d.areaCeiling = ceiling * 0.5 - 1000;
            d.areaFloor = floor * 0.5 - 1000;
        }
        int altitude = u16(b, at + 18);
        if (altitude != 0) {
            d.hasOperatorAltitude = true;
            d.operatorAltitude = altitude * 0.5 - 1000;
        }
    }

    private static void operatorId(Drone d, byte[] b, int at) {
        String id = text(b, at + 2, 20);
        if (!id.isEmpty()) d.operatorId = id;
    }

    private static void selfId(Drone d, byte[] b, int at) {
        String text = text(b, at + 2, 23);
        if (!text.isEmpty()) d.selfId = text;
    }

    /* -------------------------------------------------------------- helpers */

    private static int u16(byte[] b, int at) {
        return (b[at] & 0xFF) | ((b[at + 1] & 0xFF) << 8);
    }

    private static int int32(byte[] b, int at) {
        return (b[at] & 0xFF)
                | ((b[at + 1] & 0xFF) << 8)
                | ((b[at + 2] & 0xFF) << 16)
                | ((b[at + 3] & 0xFF) << 24);
    }

    private static String text(byte[] b, int at, int length) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < length && at + i < b.length; i++) {
            int c = b[at + i] & 0xFF;
            if (c == 0) break;
            out.append(c >= 32 && c < 127 ? (char) c : '?');
        }
        return out.toString().trim();
    }

    private static String join(List<String> parts) {
        StringBuilder out = new StringBuilder();
        for (String part : parts) {
            if (out.length() > 0) out.append(" · ");
            out.append(part);
        }
        return out.toString();
    }

    private static String coords(double lat, double lon) {
        return String.format(Locale.US, "%.5f, %.5f", lat, lon);
    }

    private static String metres(double value) {
        return String.format(Locale.US, "%.1f m", value);
    }

    private static String idTypeName(int type) {
        switch (type) {
            case 1:
                return "serial number";
            case 2:
                return "CAA registration";
            case 3:
                return "UTM UUID";
            case 4:
                return "session id";
            default:
                return "";
        }
    }

    private static String uaTypeName(int type) {
        switch (type) {
            case 1:
                return "Aeroplane";
            case 2:
                return "Multirotor";
            case 3:
                return "Gyroplane";
            case 4:
                return "Hybrid VTOL";
            case 5:
                return "Ornithopter";
            case 6:
                return "Glider";
            case 7:
                return "Kite";
            case 8:
                return "Free balloon";
            case 9:
                return "Captive balloon";
            case 10:
                return "Airship";
            case 11:
                return "Parachute";
            case 12:
                return "Rocket";
            case 13:
                return "Tethered aircraft";
            case 14:
                return "Ground obstacle";
            case 15:
                return "Other aircraft";
            default:
                return "";
        }
    }

    private static String statusName(int status) {
        switch (status) {
            case 1:
                return "Ground";
            case 2:
                return "Airborne";
            case 3:
                return "Emergency";
            case 4:
                return "Remote ID failure";
            default:
                return "";
        }
    }

    private static String operatorLocationName(int type) {
        switch (type) {
            case 0:
                return "takeoff point";
            case 1:
                return "live GNSS";
            case 2:
                return "fixed";
            default:
                return "";
        }
    }
}
