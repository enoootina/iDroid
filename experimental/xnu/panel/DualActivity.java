// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.*;
import android.content.Intent;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.os.*;
import android.view.*;
import android.widget.*;
import com.asoft.ios.XnuRuntime;
import com.asoft.ios.XnuViewer;

/** Entry point only for the separately packaged dual-engine build. */
public final class DualActivity extends Activity {
    private static final int PAPER=0xfff0f3f8, SUB=0xffaeb9ca, BLUE=0xff8ebfff, MINT=0xff77e1c4;
    private LinearLayout body;
    private TextView message, metrics;
    private CheckBox reduce;
    private String previousMetrics = "";
    private ProgressBar bar;
    private Button normal, xnu, shutdown, check;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean openWhenReady;
    private boolean processCheckPending;
    private static final String LIMIT_NOTE = "Android может остановить дочерние процессы iOS. " +
        "Проверьте пункт «Отключить ограничения дочерних процессов» в параметрах разработчика. " +
        "Приложение не меняет настройки телефона.";

    private int dp(int d) { return Math.round(d*getResources().getDisplayMetrics().density); }
    private TextView text(String value, int size, int color, int top) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setPadding(0,dp(top),0,0);
        t.setLineSpacing(0,1.10f);
        body.addView(t);
        return t;
    }
    private Button button(String value,int color, View.OnClickListener action) {
        Button b = new Button(this);
        b.setText(value);
        b.setTextSize(17);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(0xff081623);
        b.setAllCaps(false);
        b.setPadding(dp(16),dp(10),dp(16),dp(10));
        b.setMinimumHeight(dp(54));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(15));
        b.setBackground(new android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(0x33ffffff),bg,null));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin = dp(14);
        body.addView(b,lp);
        b.setOnClickListener(action);
        return b;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (state!=null) openWhenReady = state.getBoolean("open");
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xff0d1521);
        scroll.setFitsSystemWindows(true);
        body = new LinearLayout(this);
        body.setPadding(dp(24),dp(34),dp(24),dp(32));
        body.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(body,new FrameLayout.LayoutParams(Math.min(getResources().getDisplayMetrics().widthPixels,dp(560)),
                -2, Gravity.CENTER_HORIZONTAL));
        setContentView(scroll);
        TextView badge = text("NETFIX    /    FOLD 0.6",12,MINT,0);
        badge.setLetterSpacing(0.13f);
        text("Запуск iOS",32,PAPER,10).setTypeface(Typeface.DEFAULT_BOLD);
        text("Каждый режим хранит систему и приложения отдельно. Одновременно работает один движок.",15,SUB,6);
        text("iKernel",23,BLUE,26).setTypeface(Typeface.DEFAULT_BOLD);
        text("Обычный режим iDroid с настройкой устройства и выбором прошивки.",15,PAPER,6);
        normal=button("Открыть iKernel",BLUE,v->{
            if (!XnuRuntime.busy()) startActivity(new Intent(this,MainActivity.class));
        });
        text("XNU   ·   iOS 27.0.1",23,MINT,25).setTypeface(Typeface.DEFAULT_BOLD);
        text("В iOS выберите Wi-Fi → ASoftware. Показатели доступны по кнопке «Режимы». Вход в Apple Account не подтверждён.",15,PAPER,6);
        reduce=new CheckBox(this);
        reduce.setTextColor(PAPER);
        reduce.setTextSize(15);
        reduce.setButtonTintList(android.content.res.ColorStateList.valueOf(MINT));
        reduce.setMinHeight(dp(48));
        reduce.setChecked(XnuRuntime.reduced(this));
        reduce.setText("Снизить разрешение iOS");
        reduce.setOnCheckedChangeListener((v,on)->{
            XnuRuntime.setReduced(this,on);
            describePlan();
        });
        body.addView(reduce,new LinearLayout.LayoutParams(-1,-2));
        describePlan();
        xnu=button("Подготовить XNU",MINT,v->startXnu());
        check=button("Проверить без загрузки",0xffc7d7e9,v->{
            openWhenReady=false;
            XnuRuntime.checkOnly(this);
        });
        message=text("",14,SUB,14);
        metrics=text("",14,MINT,10);
        metrics.setVisibility(View.GONE);
        metrics.setTextIsSelectable(true);
        bar=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        body.addView(bar,new LinearLayout.LayoutParams(-1,dp(20)));
        shutdown=button("Остановить",0xffffb9ad,v->stopGuest());
        text("Настройки iKernel",15,BLUE,24).setOnClickListener(v->{
            if (!XnuRuntime.busy()) startActivity(new Intent(this,SettingsActivity.class));
        });
        text("Компоненты и лицензии",14,SUB,17).setOnClickListener(v->
            new AlertDialog.Builder(this).setTitle("NetFix XNU")
              .setMessage("Основано на iDroid, ASoftware и OneiOS. В APK есть лицензии и ссылки на исходники в assets/xnulicenses и assets/NOTICES.txt.")
              .setPositiveButton("Закрыть",null).show());
    }
    private void describePlan() {
        reduce.setText("Снизить разрешение iOS  ·  "+XnuRuntime.resolution(this,reduce.isChecked()));
    }
    private void startXnu() {
        if (XnuRuntime.hasScreen()) { openViewer(); return; }
        if (XnuRuntime.busy() || processCheckPending) return;
        processCheckPending=true;
        new Thread(()->{
            boolean limited=ModeLock.mayLimitChildren(getApplicationContext());
            String graphics=Build.SUPPORTED_ABIS.length>0 && "arm64-v8a".equals(Build.SUPPORTED_ABIS[0])
                    ? XnuRuntime.graphicsWarning() : "";
            ui.post(()->{
                processCheckPending=false;
                if (!isFinishing() && !isDestroyed() && !XnuRuntime.busy()) confirm(limited,graphics);
            });
        },"xnu-process-check").start();
    }
    private void confirm(boolean limited, String graphics) {
        boolean installed=XnuRuntime.installed(this);
        if (installed && !limited && graphics.isEmpty()) { begin(); return; }
        String available = String.format(java.util.Locale.getDefault(),"%.1f",getFilesDir().getUsableSpace()/1e9);
        String setup=installed?"":"Загрузка с серверов Apple займёт около 11,4 ГБ, также понадобятся файлы с GitHub. " +
                "Для первой установки ориентируйтесь на 25 ГБ свободного места. Сейчас доступно " +
                available + " ГБ. У этой версии отдельное хранилище. Данные версии 0.5 сохранятся. Не вводите личные данные.";
        java.util.List<String> notes=new java.util.ArrayList<>();
        if (!setup.isEmpty()) notes.add(setup);
        if (!graphics.isEmpty()) notes.add(graphics);
        if (limited) notes.add(LIMIT_NOTE);
        AlertDialog.Builder dialog=new AlertDialog.Builder(this)
            .setTitle(installed?"Запустить XNU?":"Подготовить iOS для XNU?")
            .setMessage(String.join("\n\n",notes))
            .setNegativeButton("Отмена",null).setPositiveButton("Продолжить",(d,w)->begin());
        if (limited && Build.VERSION.SDK_INT >= 34) {
            dialog.setNeutralButton("Параметры",(d,w)->{
                try { startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)); }
                catch (RuntimeException e) {
                    Toast.makeText(this,"Откройте параметры разработчика вручную",Toast.LENGTH_LONG).show();
                }
            });
        }
        dialog.show();
    }
    private void begin() {
        if (DownloadService.running()) { message.setText("Дождитесь загрузки iKernel."); return; }
        openWhenReady=true;
        XnuRuntime.request(this,false);
    }
    private void openViewer() {
        openWhenReady=false;
        startActivity(new Intent(this,XnuViewer.class));
    }
    private void stopGuest() {
        boolean hosted = XnuRuntime.busy();
        new AlertDialog.Builder(this).setTitle(hosted?"Остановить XNU?":"Остановить iKernel?")
            .setMessage("Несохранённые изменения могут потеряться. Образы системы останутся на месте.")
            .setNegativeButton("Отмена",null).setPositiveButton("Остановить",(d,w)->{
                openWhenReady=false;
                if (hosted) XnuRuntime.request(this,true);
                else new Thread(()->{
                    ModeLock.stopIKernel(getApplicationContext());
                    ui.post(()->{ if (!isFinishing() && !isDestroyed()) startXnu(); });
                },"stop-iKernel").start();
            }).show();
    }
    private final Runnable tick = new Runnable() {
        @Override public void run() {
            boolean running=XnuRuntime.busy(), shown=XnuRuntime.hasScreen(), clash=XnuRuntime.conflict();
            check.setVisibility(running?View.GONE:View.VISIBLE);
            reduce.setEnabled(!running);
            String current=XnuRuntime.report(DualActivity.this);
            if (!current.equals(previousMetrics)) {
                previousMetrics=current;
                metrics.setText(current);
                metrics.setVisibility(current.isEmpty()?View.GONE:View.VISIBLE);
            }
            normal.setEnabled(!running);
            normal.setAlpha(running?0.42f:1f);
            String label=shown?"Вернуться в iOS":running?"Подождите…":XnuRuntime.installed(DualActivity.this)?"Запустить XNU":"Подготовить XNU";
            xnu.setText(label);
            xnu.setEnabled(shown||!running);
            shutdown.setVisibility(running||clash?View.VISIBLE:View.GONE);
            shutdown.setText(running?"Остановить XNU":"Остановить iKernel и запустить XNU");
            int pct=XnuRuntime.progress();
            String info=XnuRuntime.status();
            message.setText(info.isEmpty()?"При первом запуске потребуется загрузка около 11,4 ГБ.":info+(pct>=0?"  "+pct+"%":""));
            bar.setVisibility(running&&!shown?View.VISIBLE:View.GONE);
            bar.setIndeterminate(pct<0);
            if (pct>=0) bar.setProgress(pct);
            if (openWhenReady && shown) openViewer();
            ui.postDelayed(this,500);
        }
    };
    @Override protected void onResume() { super.onResume(); describePlan(); ui.post(tick); }
    @Override protected void onPause() { ui.removeCallbacks(tick); super.onPause(); }
    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("open",openWhenReady);
        super.onSaveInstanceState(state);
    }
}
