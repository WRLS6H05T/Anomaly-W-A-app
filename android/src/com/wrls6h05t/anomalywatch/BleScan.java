package com.wrls6h05t.anomalywatch;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanRecord;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.ParcelUuid;
import android.util.Log;
import android.util.SparseArray;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Passive BLE discovery.
 *
 * Only advertisements are read: Anomaly Watch never connects, pairs or writes to
 * a device, so everything reported here is what the device itself broadcasts to
 * every radio in range. Scanning runs while the dashboard is open.
 */
final class BleScan {

    private static final String TAG = "anomalywatch";

    /** Everything a report needs, taken from the advertisements of one device. */
    static final class Device {
        String address = "";
        String name = "";
        String addressType = "unknown";
        String vendor = "";
        int rssi;
        int txPower = -128;
        boolean connectable;
        int companyId = -1;
        int companyType = -1;
        List<String> uuids = new ArrayList<String>();
        List<String> payload = new ArrayList<String>();
        /** Set when the advertisement carries drone Remote ID over BLE. */
        RemoteId.Drone drone;
        long firstAt;
        long lastAt;
        int seen;
        int risk;
        String tier = "clean";
        List<BleRisk.Finding> findings = new ArrayList<BleRisk.Finding>();

        Device copy() {
            Device d = new Device();
            d.address = address;
            d.name = name;
            d.addressType = addressType;
            d.vendor = vendor;
            d.rssi = rssi;
            d.txPower = txPower;
            d.connectable = connectable;
            d.companyId = companyId;
            d.companyType = companyType;
            d.uuids = new ArrayList<String>(uuids);
            d.payload = new ArrayList<String>(payload);
            d.drone = drone == null ? null : drone.copy();
            d.firstAt = firstAt;
            d.lastAt = lastAt;
            d.seen = seen;
            d.risk = risk;
            d.tier = tier;
            d.findings = new ArrayList<BleRisk.Finding>(findings);
            return d;
        }
    }

    private final Context ctx;
    private final Monitor monitor;
    private BluetoothLeScanner scanner;
    private ScanCallback callback;
    private boolean scanning;

    BleScan(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        this.monitor = Monitor.get(this.ctx);
    }

    boolean scanning() {
        return scanning;
    }

    void start() {
        if (scanning) return;
        if (!granted()) {
            monitor.setBleState("blocked", "Bluetooth scan permission is not granted, so no advertisements can be read.");
            return;
        }
        BluetoothManager manager = (BluetoothManager) ctx.getSystemService(Context.BLUETOOTH_SERVICE);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        if (adapter == null) {
            monitor.setBleState("unsupported", "This device has no Bluetooth adapter.");
            return;
        }
        if (!adapter.isEnabled()) {
            monitor.setBleState("off", "Bluetooth is off, so no advertisements can be read.");
            return;
        }
        scanner = adapter.getBluetoothLeScanner();
        if (scanner == null) {
            monitor.setBleState("off", "Bluetooth LE scanning is unavailable right now.");
            return;
        }
        callback = new ScanCallback() {
            @Override
            public void onScanResult(int callbackType, ScanResult result) {
                intake(result);
            }

            @Override
            public void onBatchScanResults(List<ScanResult> results) {
                if (results == null) return;
                for (ScanResult result : results) intake(result);
            }

            @Override
            public void onScanFailed(int errorCode) {
                scanning = false;
                Log.w(TAG, "ble scan failed: " + errorCode);
                monitor.setBleState("failed", "The Bluetooth stack refused the scan (error " + errorCode + ").");
            }
        };
        // Remote ID uses legacy advertising for Bluetooth 4 transmitters and
        // extended advertising on the LE Coded PHY for long range, so the scan
        // asks for both instead of legacy packets only.
        ScanSettings settings = new ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
                .setReportDelay(0)
                .setLegacy(false)
                .setPhy(ScanSettings.PHY_LE_ALL_SUPPORTED)
                .build();
        try {
            scanner.startScan(null, settings, callback);
            scanning = true;
            monitor.setBleState("scanning", "");
            Log.d(TAG, "ble scan started");
        } catch (Exception e) {
            Log.w(TAG, "ble scan could not start", e);
            monitor.setBleState("blocked", "The system refused the scan: " + e.getMessage());
        }
    }

    void stop() {
        if (scanner != null && callback != null) {
            try {
                scanner.stopScan(callback);
            } catch (Exception ignored) {
                // the adapter may already be off
            }
        }
        if (scanning) monitor.setBleState("idle", "");
        scanning = false;
        scanner = null;
        callback = null;
    }

    private boolean granted() {
        if (Build.VERSION.SDK_INT >= 31) {
            return ctx.checkSelfPermission("android.permission.BLUETOOTH_SCAN")
                    == PackageManager.PERMISSION_GRANTED;
        }
        return ctx.checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
    }

    /* --------------------------------------------------------------- parsing */

    private void intake(ScanResult result) {
        if (result == null || result.getDevice() == null) return;
        Device d = new Device();
        d.address = result.getDevice().getAddress();
        d.rssi = result.getRssi();
        d.connectable = result.isConnectable();
        d.addressType = addressType(d.address);

        ScanRecord record = result.getScanRecord();
        if (record != null) {
            String name = record.getDeviceName();
            d.name = name == null ? "" : name;
            d.txPower = record.getTxPowerLevel();

            List<ParcelUuid> ids = record.getServiceUuids();
            if (ids != null) {
                for (ParcelUuid id : ids) {
                    String uuid = shortUuid(id.toString());
                    if (!d.uuids.contains(uuid)) d.uuids.add(uuid);
                }
            }

            SparseArray<byte[]> vendors = record.getManufacturerSpecificData();
            if (vendors != null) {
                for (int i = 0; i < vendors.size(); i++) {
                    int id = vendors.keyAt(i);
                    byte[] data = vendors.valueAt(i);
                    if (data == null) continue;
                    if (i == 0) {
                        d.companyId = id;
                        d.companyType = data.length > 0 ? (data[0] & 0xFF) : -1;
                        d.vendor = vendorName(id);
                    }
                    d.payload.add("vendor " + vendorLabel(id) + " · " + data.length + " B · "
                            + hex(data, 8));
                }
            }

            Map<ParcelUuid, byte[]> services = record.getServiceData();
            if (services != null) {
                for (Map.Entry<ParcelUuid, byte[]> entry : services.entrySet()) {
                    String uuid = shortUuid(entry.getKey().toString());
                    byte[] data = entry.getValue();
                    d.payload.add("service " + uuid + " · "
                            + (data == null ? 0 : data.length) + " B · " + hex(data, 8));
                    // 0xFFFA is the Bluetooth SIG service UUID for UAS Remote ID.
                    if ("fffa".equals(uuid) && data != null) {
                        RemoteId.Drone drone = RemoteId.parse(data);
                        if (drone != null) {
                            if (d.drone == null) d.drone = drone;
                            else RemoteId.merge(d.drone, drone);
                        }
                    }
                }
            }
        }
        monitor.recordBle(d);
    }

    /**
     * The top two bits of the address say whether it is public or random; a
     * random address splits again into private and static.
     */
    static String addressType(String address) {
        if (address == null || address.length() < 2) return "unknown";
        int msb;
        try {
            msb = Integer.parseInt(address.substring(0, 2), 16);
        } catch (Exception e) {
            return "unknown";
        }
        if ((msb & 0xC0) != 0xC0) return "public";
        switch ((msb >> 4) & 0x03) {
            case 0x00:
                return "random private";
            case 0x01:
                return "resolvable private";
            case 0x03:
                return "static random";
            default:
                return "random";
        }
    }

    /** 0000xxxx-0000-1000-8000-00805f9b34fb collapses to the 16-bit form. */
    static String shortUuid(String uuid) {
        String u = uuid.toLowerCase(Locale.US);
        if (u.length() == 36 && u.endsWith("-0000-1000-8000-00805f9b34fb")) return u.substring(4, 8);
        return u;
    }

    private static String vendorLabel(int id) {
        String name = vendorName(id);
        String hex = String.format(Locale.US, "0x%04X", id);
        return name.isEmpty() ? hex : name + " " + hex;
    }

    private static String vendorName(int id) {
        switch (id) {
            case 0x004C:
                return "Apple";
            case 0x0075:
                return "Samsung";
            case 0x00E0:
                return "Google";
            case 0x0006:
                return "Microsoft";
            case 0x0059:
                return "Nordic";
            case 0x0087:
                return "Garmin";
            case 0x0499:
                return "Ruuvi";
            default:
                return "";
        }
    }

    private static String hex(byte[] data, int limit) {
        if (data == null || data.length == 0) return "—";
        StringBuilder b = new StringBuilder();
        int count = Math.min(data.length, limit);
        for (int i = 0; i < count; i++) {
            if (i > 0) b.append(' ');
            b.append(String.format(Locale.US, "%02X", data[i] & 0xFF));
        }
        if (data.length > count) b.append(" …");
        return b.toString();
    }
}
