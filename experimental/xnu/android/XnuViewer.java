// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import android.app.Activity;
import android.graphics.Color;
import android.os.*;
import android.view.Gravity;
import android.view.WindowManager;
import android.widget.*;
import java.io.File;

public final class XnuViewer extends Activity {
    private HostedScreenView screen;
    private FrameLayout stage;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean powerDown;
    private int frameW, frameH;

    // The guest is sized once at boot. Its hello may arrive after the Android
    // window has already been laid out, and either size can change independently.
    private void fit() {
        int w = stage.getWidth(), h = stage.getHeight();
        frameW = screen.frameWidth();
        frameH = screen.frameHeight();
        if (w <= 0 || h <= 0 || frameW <= 0 || frameH <= 0) return;
        XnuViewport fit = new XnuViewport(frameW, frameH, w, h);
        FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams)screen.getLayoutParams();
        if (fit.width == lp.width && fit.height == lp.height) return;
        screen.setTouchLocked(true);
        lp.width = fit.width;
        lp.height = fit.height;
        screen.setLayoutParams(lp);
        screen.postOnAnimation(() -> {
            if (hasWindowFocus() && !isFinishing() && !isDestroyed()) screen.setTouchLocked(false);
        });
    }

    private final Runnable poll = new Runnable() {
        @Override public void run() {
            if (!XnuRuntime.hasScreen()) { finish(); return; }
            if (frameW != screen.frameWidth() || frameH != screen.frameHeight()) fit();
            ui.postDelayed(this,350);
        }
    };
    private final Runnable releasePower = () -> {
        if (powerDown) {
            screen.sendKey(HostedInputLink.KEY_POWER,false);
            powerDown = false;
        }
    };
    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (!XnuRuntime.hasScreen()) { finish(); return; }
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout box = new LinearLayout(this);
        box.setFitsSystemWindows(true);
        box.setBackgroundColor(Color.BLACK);
        box.setOrientation(LinearLayout.VERTICAL);
        screen = new HostedScreenView(this,new File(getFilesDir(),"hosted27/run/session"));
        stage = new FrameLayout(this);
        stage.addView(screen,new FrameLayout.LayoutParams(-1,-1,Gravity.CENTER));
        stage.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob) -> fit());
        box.addView(stage,new LinearLayout.LayoutParams(-1,0,1f));
        LinearLayout toolbar = new LinearLayout(this);
        for (String item:new String[]{"Режимы","Домой","Экран"}) {
            Button button = new Button(this);
            button.setAllCaps(false);
            button.setText(item);
            button.setOnClickListener(v -> {
                if (item.equals("Режимы")) finish();
                else if (item.equals("Домой")) screen.swipeHome();
                else if (!powerDown) {
                    powerDown = true;
                    screen.sendKey(HostedInputLink.KEY_POWER,true);
                    ui.postDelayed(releasePower,110);
                }
            });
            toolbar.addView(button,new LinearLayout.LayoutParams(0,-2,1f));
        }
        box.addView(toolbar,new LinearLayout.LayoutParams(-1,-2));
        setContentView(box);
        ui.post(poll);
    }
    @Override public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (screen != null) screen.setTouchLocked(!focused);
        if (!focused) releasePower.run();
    }
    @Override protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        releasePower.run();
        if (screen != null) screen.release();
        super.onDestroy();
    }
}
