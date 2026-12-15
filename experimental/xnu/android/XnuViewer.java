// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import android.app.Activity;
import android.graphics.Color;
import android.os.*;
import android.view.WindowManager;
import android.widget.*;
import java.io.File;

public final class XnuViewer extends Activity {
    private HostedScreenView screen;
    private final Handler ui=new Handler(Looper.getMainLooper());
    private final Runnable poll=new Runnable() {
        @Override public void run() {
            if (!XnuRuntime.hasScreen()) finish();
            else ui.postDelayed(this,700);
        }
    };
    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (!XnuRuntime.hasScreen()) { finish(); return; }
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout box=new LinearLayout(this);
        box.setFitsSystemWindows(true);
        box.setBackgroundColor(Color.BLACK);
        box.setOrientation(LinearLayout.VERTICAL);
        screen=new HostedScreenView(this,new File(getFilesDir(),"hosted27/run/session"));
        box.addView(screen,new LinearLayout.LayoutParams(-1,0,1f));
        LinearLayout toolbar=new LinearLayout(this);
        for (String item:new String[]{"Режимы","Домой","Экран"}) {
            Button button=new Button(this);
            button.setAllCaps(false);
            button.setText(item);
            button.setOnClickListener(v->{
                if (item.equals("Режимы")) finish();
                else if (item.equals("Домой")) screen.swipeHome();
                else {
                    screen.sendKey(HostedInputLink.KEY_POWER,true);
                    ui.postDelayed(()->screen.sendKey(HostedInputLink.KEY_POWER,false),110);
                }
            });
            toolbar.addView(button,new LinearLayout.LayoutParams(0,-2,1f));
        }
        box.addView(toolbar,new LinearLayout.LayoutParams(-1,-2));
        setContentView(box);
        ui.post(poll);
    }
    @Override protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        if (screen!=null) screen.release();
        super.onDestroy();
    }
}
