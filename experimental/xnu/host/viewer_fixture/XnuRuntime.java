// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import android.app.Application;
import java.io.File;
import java.io.IOException;

/** Emulator-only peer for the production viewer. No firmware or engine.
 * This APK has a separate package, no permissions, and is never published. */
public final class XnuRuntime extends Application {
    private static volatile boolean asleep;
    static boolean hasScreen() { return true; }
    static boolean sleeping() { return asleep; }
    static boolean only2D() { return false; }
    static native void serve(String path, boolean input);
    static void key(int code) {
        if (code==HostedInputLink.KEY_POWER) asleep = !asleep;
        if (code==HostedInputLink.KEY_HOMEPAGE) asleep = false;
    }

    @Override public void onCreate() {
        super.onCreate();
        System.loadLibrary("fixture");
        File session = new File(getFilesDir(),"hosted27/run/session");
        if (!session.mkdirs() && !session.isDirectory()) throw new IllegalStateException();
        try { new File(session,"display-copy").createNewFile(); }
        catch (IOException e) { throw new IllegalStateException(e); }
        for (String endpoint:new String[]{"display","input"}) {
            String path = new File(session,endpoint+".sock").getAbsolutePath();
            new Thread(()->serve(path,endpoint.equals("input")),endpoint+"-fixture").start();
        }
    }
}
