// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;
import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import java.io.*;
import java.util.concurrent.TimeUnit;

public class DuoCheckActivity extends Activity {
    private String register(int n) {
        File file = new File(getApplicationInfo().nativeLibraryDir, "libisar"+n+".so");
        try {
            Process p = new ProcessBuilder(file.getPath()).start();
            if (!p.waitFor(3, TimeUnit.SECONDS)) { p.destroyForcibly(); return null; }
            if (p.exitValue()!=0) return null;
            try (BufferedReader r=new BufferedReader(new InputStreamReader(p.getInputStream(),"US-ASCII"))) {
                String s=r.readLine();
                return s!=null && s.matches("[0-9a-f]{16}") ? s : null;
            }
        } catch (IOException e) { return null; }
          catch (InterruptedException e) { Thread.currentThread().interrupt(); return null; }
    }
    static int field(String s,int shift){return s==null ? -1 : Character.digit(s.charAt(15-shift/4),16);}
    static String result(int a,int b,int c) {
        if (a==6||b==6||c==6) return "Android сообщает о поддержке PAuth_LR.";
        if (a<0||b<0||c<0||a>6||b>6||c>6) return "Недостаточно данных для вывода о PAuth_LR.";
        return "В регистрах, доступных приложению, PAuth_LR не заявлена.";
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.orbit_duo_check);
        TextView v=new TextView(this);
        int pad=(int)(20*getResources().getDisplayMetrics().density);
        v.setPadding(pad,pad,pad,pad);v.setTextSize(18);v.setTextIsSelectable(true);
        v.setText("Чтение возможностей процессора…");setContentView(v);
        new Thread(()->{
            String s=register(1),t=register(2);
            String msg=android.os.Build.MODEL+"\n\n"+result(field(s,4),field(s,8),field(t,12))
                +"\n\nЭто проверка процессора. В этой версии Orbit нет профиля для запуска iPhone Duo."
                +"\n\nISAR1: "+(s==null?"недоступен":s)+"\nISAR2: "+(t==null?"недоступен":t);
            runOnUiThread(()->v.setText(msg));
        }).start();
    }
}
