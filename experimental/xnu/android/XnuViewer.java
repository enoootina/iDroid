// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import android.app.Activity;
import android.graphics.Color;
import android.os.*;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.*;
import java.io.File;

public final class XnuViewer extends Activity {
    private HostedScreenView screen;
    private FrameLayout stage;
    private TextView wake;
    private android.app.AlertDialog networkDialog;
    private String networkText;

    private void showNetwork() {
        if (networkDialog != null) return;
        networkText = XnuRuntime.networkState();
        networkDialog = new android.app.AlertDialog.Builder(this)
                .setTitle("Сеть iOS").setMessage(networkText).setPositiveButton("Закрыть", null).create();
        networkDialog.setOnDismissListener(dialog -> networkDialog = null);
        networkDialog.show();
    }
    private final Handler ui = new Handler(Looper.getMainLooper());
    private int pressed;
    private int frameW, frameH;
    private long motionUntil;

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
            if (hasWindowFocus() && !isFinishing() && !isDestroyed()) screen.setTouchLocked(XnuRuntime.sleeping());
        });
    }

    private final Runnable poll = new Runnable() {
        @Override public void run() {
            if (!XnuRuntime.hasScreen()) { finish(); return; }
            if (networkDialog != null && !networkText.equals(XnuRuntime.networkState())) {
                networkText = XnuRuntime.networkState();
                networkDialog.setMessage(networkText);
            }
            boolean sleeping = XnuRuntime.sleeping();
            if ((wake.getVisibility()==View.VISIBLE) != sleeping) {
                wake.setVisibility(sleeping ? View.VISIBLE : View.GONE);
                screen.setTouchLocked(sleeping || !hasWindowFocus());
                if (sleeping) getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                else getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            }
            if (frameW != screen.frameWidth() || frameH != screen.frameHeight()) fit();
            long now = SystemClock.elapsedRealtime();
            boolean moving = !sleeping && hasWindowFocus() && !screen.touchLocked()
                    && now<motionUntil && screen.getHolder().getSurface().isValid();
            if (moving) {
                try { XnuRuntime.frameSample(now,screen.postedFrames(),true); }
                catch (RuntimeException | LinkageError unavailable) { XnuRuntime.frameSample(now,0,false); }
            } else XnuRuntime.frameSample(now,0,false);
            ui.postDelayed(this,350);
        }
    };
    private final Runnable releaseKey = () -> {
        if (pressed != 0) {
            screen.sendKey(pressed,false);
            pressed = 0;
        }
    };
    private void press(int key) {
        if (pressed != 0) return;
        pressed = key;
        screen.sendKey(key,true);
        ui.postDelayed(releaseKey,110);
    }
    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (!XnuRuntime.hasScreen()) { finish(); return; }
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout box = new LinearLayout(this);
        box.setFitsSystemWindows(true);
        box.setBackgroundColor(Color.BLACK);
        box.setOrientation(LinearLayout.VERTICAL);
        screen = new HostedScreenView(this,new File(getFilesDir(),"hosted27/run/session"));
        // Observe motion only, without reading locations or intercepting any input.
        screen.setOnTouchListener((v,e) -> {
            if (e.getActionMasked()==MotionEvent.ACTION_MOVE && !screen.touchLocked())
                motionUntil=SystemClock.elapsedRealtime()+950;
            return false;
        });
        stage = new FrameLayout(this);
        stage.addView(screen,new FrameLayout.LayoutParams(-1,-1,Gravity.CENTER));
        wake = new TextView(this);
        wake.setBackgroundColor(Color.BLACK);
        wake.setTextColor(Color.WHITE);
        wake.setTextSize(17);
        wake.setGravity(Gravity.CENTER);
        wake.setText("Экран iOS выключен\nКоснитесь, чтобы включить");
        wake.setVisibility(View.GONE);
        wake.setOnClickListener(v -> {
            if (XnuRuntime.sleeping()) press(HostedInputLink.KEY_HOMEPAGE);
        });
        stage.addView(wake,new FrameLayout.LayoutParams(-1,-1));
        stage.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob) -> fit());
        box.addView(stage,new LinearLayout.LayoutParams(-1,0,1f));
        LinearLayout toolbar = new LinearLayout(this);
        for (String item:new String[]{"Режимы","Домой","Сеть","Экран"}) {
            Button button = new Button(this);
            button.setAllCaps(false);
            button.setText(item);
            button.setPadding(3,button.getPaddingTop(),3,button.getPaddingBottom());
            button.setMaxLines(1);
            button.setAutoSizeTextTypeUniformWithConfiguration(11,14,1,android.util.TypedValue.COMPLEX_UNIT_SP);
            button.setOnClickListener(v -> {
                if (item.equals("Режимы")) finish();
                else if (item.equals("Сеть")) showNetwork();
                else if (item.equals("Экран")) press(HostedInputLink.KEY_POWER);
                else if (XnuRuntime.sleeping()) press(HostedInputLink.KEY_HOMEPAGE);
                else screen.swipeHome();
            });
            toolbar.addView(button,new LinearLayout.LayoutParams(0,-2,1f));
        }
        box.addView(toolbar,new LinearLayout.LayoutParams(-1,-2));
        setContentView(box);
        if (XnuRuntime.only2D())
            Toast.makeText(this,"XNU работает без 3D. Рабочий стол может не появиться.",Toast.LENGTH_LONG).show();
        ui.post(poll);
    }
    @Override public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (screen != null) screen.setTouchLocked(!focused || XnuRuntime.sleeping());
        if (!focused) {
            motionUntil=0;
            XnuRuntime.frameSample(SystemClock.elapsedRealtime(),0,false);
            ui.removeCallbacks(releaseKey);
            releaseKey.run();
        }
    }
    @Override protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        XnuRuntime.frameSample(SystemClock.elapsedRealtime(),0,false);
        releaseKey.run();
        if (networkDialog != null) networkDialog.dismiss();
        if (screen != null) screen.release();
        super.onDestroy();
    }
}
