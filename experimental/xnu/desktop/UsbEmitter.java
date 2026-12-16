// SPDX-License-Identifier: GPL-3.0-or-later
package dev.enoootina.netfix.viewerfixture;

/** Disposable emulator test fixture only, no permissions. Never included in either deliverable. */
public final class UsbEmitter extends android.app.Activity {
    @Override public void onCreate(android.os.Bundle state) {
        super.onCreate(state);
        android.util.Log.i("hosted","screen: ring: 120 frames shown in 5.0 s, 119 buffers given back");
        android.util.Log.i("hosted","input: 8 frames sent, 3 dropped in 5 s");
        android.util.Log.i("hosted","additional private message must not pass");
        android.util.Log.i("different","input: 3 frames sent, 7 dropped in 5 s");
        finish();
    }
}
