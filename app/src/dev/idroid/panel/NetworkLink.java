// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.wifi.WifiInfo;
import android.os.Build;
import android.util.Log;

import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.Inet4Address;

/** The default network's IPv4 prefixes and next hop, which an app cannot read from Linux's
 * routing tables. Keep one subscription across panel reconnections and activity recreation. */
final class NetworkLink extends ConnectivityManager.NetworkCallback {
    private static NetworkLink current;
    private final File file;
    private Network active;
    private LinkProperties routes;
    private int routeWord = 1;

    private NetworkLink(File home) {
        file = new File(home, "network-v4");
    }

    static synchronized void start(Context context, File home) {
        ConnectivityManager cm = context.getApplicationContext().getSystemService(ConnectivityManager.class);
        if (cm == null || (current != null && current.file.getParentFile().equals(home))) return;
        try {
            if (current != null) cm.unregisterNetworkCallback(current);
            current = new NetworkLink(home);
            current.active = cm.getActiveNetwork();
            if (current.active != null) {
                current.routeWord = quality(cm.getNetworkCapabilities(current.active));
                current.routes = cm.getLinkProperties(current.active);
            }
            current.write(current.routes);
            cm.registerDefaultNetworkCallback(current);
        } catch (RuntimeException e) {
            current = null;
            Log.w("iDroid", "Default network unavailable", e);
        }
    }

    @Override public void onAvailable(Network network) {
        synchronized (NetworkLink.class) {
            if (current != this) return;
            if (!network.equals(active)) {
                active = network;
                // Do not publish the previous default network's route.
                routes = null;
                routeWord = 1;
                write(null);
            }
        }
    }

    private static int quality(NetworkCapabilities caps) {
        // A VPN can advertise its underlying transports. Its signal is not
        // necessarily the Wi-Fi network associated with the selected source.
        if (Build.VERSION.SDK_INT < 29 || caps == null ||
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return 1;
        int dbm = caps.getSignalStrength();
        if (caps.getTransportInfo() instanceof WifiInfo) {
            int rssi = ((WifiInfo) caps.getTransportInfo()).getRssi();
            if (rssi > -127 && rssi < 0) dbm = rssi;
        }
        return LinkQuality.routeWord(true, dbm);
    }

    @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
        synchronized (NetworkLink.class) {
            if (current != this || !network.equals(active)) return;
            int updated = quality(caps);
            if (routeWord == updated) return;
            routeWord = updated;
            if (routes != null) write(routes);
        }
    }

    @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
        synchronized (NetworkLink.class) {
            if (current != this || !network.equals(active)) return;
            routes = properties;
            write(properties);
        }
    }

    @Override public void onLost(Network network) {
        synchronized (NetworkLink.class) {
            if (current != this || !network.equals(active)) return;
            active = null;
            routes = null;
            routeWord = 1;
            write(null);
        }
    }

    // One 16-byte record per IPv4 address. A direct default has no gateway.
    private void write(LinkProperties properties) {
        File tmp = new File(file.getParentFile(), "network-v4.tmp");
        try {
            try (DataOutputStream out = new DataOutputStream(new FileOutputStream(tmp))) {
                if (properties != null) {
                    byte[] gateway = new byte[4];
                    boolean hasDefault = false;
                    for (RouteInfo r : properties.getRoutes()) {
                        if (r.isDefaultRoute() && r.getDestination().getAddress() instanceof Inet4Address) {
                            hasDefault = true;
                            if (r.getGateway() instanceof Inet4Address) gateway = r.getGateway().getAddress();
                            break;
                        }
                    }
                    for (LinkAddress a : properties.getLinkAddresses()) {
                        if (!(a.getAddress() instanceof Inet4Address)) continue;
                        out.write(a.getAddress().getAddress());
                        int prefix = a.getPrefixLength();
                        out.writeInt(prefix == 0 ? 0 : -1 << (32 - prefix));
                        out.write(gateway);
                        out.writeInt(hasDefault ? routeWord : 0);
                    }
                }
            }
            if (!tmp.renameTo(file)) throw new IOException("Cannot publish IPv4 routes");
        } catch (IOException e) {
            tmp.delete();
            file.delete();
            Log.w("iDroid", "Cannot update network-v4", e);
        }
    }
}
