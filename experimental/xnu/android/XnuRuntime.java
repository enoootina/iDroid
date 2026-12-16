// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import android.app.*;
import android.content.*;
import android.os.*;
import android.system.Os;
import java.io.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import dev.idroid.panel.ModeLock;
import dev.idroid.panel.DualActivity;

/** One child at a time. No external actions, no user-supplied executable, no root service. */
public final class XnuRuntime extends Service {
    private static final String CHANNEL = "xnu-session";
    private static final int NOTICE = 6627;
    private static final AtomicBoolean ACTIVE = new AtomicBoolean();
    private static volatile boolean screen, conflict, sleeping, twoD;
    private static volatile String status = "";
    private static volatile String network = "";
    static String networkState() { return network; }
    private static final String PREFERENCES = "fold-view";
    private static final String LAST = "local-summary";
    private static volatile XnuReport measuring;
    public static boolean reduced(Context c) {
        return c.getSharedPreferences(PREFERENCES,MODE_PRIVATE).getBoolean("reduced",true);
    }
    public static void setReduced(Context c, boolean on) {
        if (!busy()) c.getSharedPreferences(PREFERENCES,MODE_PRIVATE).edit().putBoolean("reduced",on).apply();
    }
    public static String resolution(Context c, boolean on) {
        HostedDisplay.Plan plan=FoldDisplay.choose(HostedDisplay.panel(c),on);
        return plan.frameW()+" × "+plan.frameH();
    }
    public static String report(Context c) {
        XnuReport r = measuring;
        if (r != null) return "Текущий запуск XNU\n"+r.summary();
        String previous=c.getSharedPreferences(PREFERENCES,MODE_PRIVATE).getString(LAST,"");
        return previous.isEmpty() ? "" : "Последний запуск XNU\n"+previous;
    }
    private void save(XnuReport r) {
        // This preference is assembled from bounded numeric counters and fixed labels only.
        getSharedPreferences(PREFERENCES,MODE_PRIVATE).edit().putString(LAST,r.summary()).apply();
    }
    static void frameSample(long now, long frames, boolean active) {
        XnuReport r = measuring;
        if (r != null) r.sample(now,frames,active);
    }
    private static volatile int progress = -1;
    private static volatile String lastPhase = "";
    private final AtomicBoolean cancel = new AtomicBoolean();
    private boolean started;
    private static final String STOP = "stop";
    private static final String CHECK = "check";
    public static boolean busy() { return ACTIVE.get(); }
    public static boolean hasScreen() { return screen; }
    static boolean sleeping() { return sleeping; }
    static boolean only2D() { return twoD; }
    public static String graphicsWarning() {
        return XnuDisplayState.graphicsWarning(new File("/dev/kgsl-3d0").exists(), Os.uname().release);
    }
    public static boolean conflict() { return conflict; }
    public static String status() { return status; }
    public static int progress() { return progress; }

    private static XnuSession session(Context c) {
        return new XnuSession(new File(c.getApplicationInfo().nativeLibraryDir), c.getFilesDir());
    }
    public static boolean installed(Context c) {
        XnuSession x = session(c);
        return new File(x.image,"manifest.json").isFile() && new File(x.data,"data.img").isFile();
    }
    public static void checkOnly(Context c) {
        if (!busy()) c.startForegroundService(new Intent(c,XnuRuntime.class).setAction(CHECK));
    }
    public static void request(Context c, boolean stop) {
        Intent i = new Intent(c, XnuRuntime.class);
        if (stop) {
            if (busy()) c.startService(i.setAction(STOP));
        } else if (!busy()) c.startForegroundService(i);
    }
    @Override public IBinder onBind(Intent intent) { return null; }

    private void update(String label, int pct) {
        progress = pct;
        status = label;
        if (label.equals(lastPhase)) return;
        lastPhase = label;
        NotificationManager m = getSystemService(NotificationManager.class);
        m.createNotificationChannel(new NotificationChannel(CHANNEL,"XNU",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this,0,new Intent(this,DualActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this,1,new Intent(this,XnuRuntime.class).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("NetFix XNU").setContentText(label).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true).addAction(new Notification.Action.Builder(
                android.graphics.drawable.Icon.createWithResource(this,android.R.drawable.ic_media_pause),"Остановить",stop).build())
            .build();
        startForeground(NOTICE,n);
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || STOP.equals(intent.getAction())) {
            cancel.set(true);
            if (!started) stopSelf();
            else update("Завершение работы…",-1);
            return START_NOT_STICKY;
        }
        if (started || !ACTIVE.compareAndSet(false,true)) return START_NOT_STICKY;
        started = true;
        cancel.set(false);
        conflict = screen = sleeping = twoD = false;
        lastPhase = "";
        update("Проверка совместимости",-1);
        boolean checkOnly = CHECK.equals(intent.getAction());
        new Thread(() -> run(checkOnly),"NetFix-XNU").start();
        return START_NOT_STICKY;
    }
    @Override public void onDestroy() { cancel.set(true); super.onDestroy(); }

    private VmTools tools(XnuSession x) throws Exception {
        File lib = x.engine.getParentFile();
        File links = new File(x.root, "helper-libs");
        if (!links.mkdirs() && !links.isDirectory()) throw new IOException("helper libraries");
        File[] list = lib.listFiles();
        if (list == null) throw new IOException("native libraries");
        for (File f : list) {
            String name = f.getName();
            if (!name.startsWith("lib_lib") || !name.endsWith(".so")) continue;
            File link = new File(links,name.substring(4,name.length()-3));
            java.nio.file.Files.deleteIfExists(link.toPath());
            Os.symlink(f.getAbsolutePath(), link.getAbsolutePath());
        }
        Map<String,String> env = new HashMap<>();
        env.put("LD_LIBRARY_PATH",links.getAbsolutePath());
        env.put("TMPDIR",getCacheDir().getAbsolutePath());
        env.put("HOME",x.root.getAbsolutePath());
        env.put("PATH","/system/bin");
        return new VmTools(x.root, new File(lib,"libqemu.so").getPath(),env, name -> getAssets().open(name));
    }

    private final XnuSetup.Progress reporter = new XnuSetup.Progress() {
        public void step(String stage,int v,String ignored) {
            if (cancel.get()) return;
            String name = stage.substring(stage.lastIndexOf(':')+1);
            int i = XnuSetup.STEPS.indexOf(name);
            String[] labels = {"Загрузка iOS","Распаковка системы","Контрольные суммы","Проверка файлов",
                    "Подготовка инструментов","Создание хранилища","Сборка ядра XNU","Проверка образа"};
            update(i<0 ? "Подготовка образа" : (i+1) + "/8   " + labels[i],v);
        }
        public void fetch(List<IpswFetch.Item> items,IpswFetch ignored) {
            long all = 0, bytes = 0;
            for (IpswFetch.Item it : items) { all += it.total; bytes += it.done.get(); }
            if (all>0) step("fetch",(int)(100L*bytes/all),"");
        }
        public void log(String line) { /* Do not forward the guest log to Android. */ }
    };

    private HostedDisplay.Plan displayPlan() {
        return FoldDisplay.choose(HostedDisplay.panel(this),reduced(this));
    }

    private void run(boolean checkOnly) {
        boolean locked = false;
        int pid = -1;
        HostedOverlay overlay = null;
        PowerManager.WakeLock wake = getSystemService(PowerManager.class).newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK, "NetFix:XNU");
        String end = "XNU остановлен";
        XnuSession x = session(this);
        try {
            if (!(locked = ModeLock.reserve(this))) {
                conflict = !checkOnly;
                end = "Завершите iKernel или дождитесь окончания его установки.";
                return;
            }
            wake.acquire(60 * 60 * 1000L);
            // Some x86 emulators also advertise ARM64 via binary translation.
            // That is not native execution and the old self-test exited 139.
            if (Build.SUPPORTED_ABIS.length == 0 || !"arm64-v8a".equals(Build.SUPPORTED_ABIS[0])
                    || !"aarch64".equals(Os.uname().machine)) {
                end = "Для XNU нужен процессор ARM64 с нативным исполнением. Загрузка не началась.";
                return;
            }
            x.check();
            if (cancel.get()) return;
            ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
            getSystemService(ActivityManager.class).getMemoryInfo(info);
            if (info.totalMem < 6L << 30) throw new IOException("Недостаточно оперативной памяти");
            boolean readyImage = XnuSetup.complete(x.root);
            if (checkOnly || !readyImage) {
                update("Проверка инструментов установки",-1);
                VmTools vm = tools(x);
                vm.checkHelper();
                if (cancel.get()) return;
                if (checkOnly) {
                    HostedDisplay.Plan plan = displayPlan();
                    String gpu = graphicsWarning();
                    if (gpu.isEmpty()) gpu = "Драйвер Adreno обнаружен. Вывод 3D проверяется при запуске.";
                    String limit = ModeLock.mayLimitChildren(this)
                        ? "Android может ограничивать дочерние процессы. Проверьте параметры разработчика."
                        : "Проверка iDroid не выявила ограничения процессов.";
                    end = String.format(Locale.getDefault(),
                            "Самотест XNU и запуск QEMU прошли. Прошивка не загружалась.%n" +
                            "ОЗУ %.1f ГБ · свободно %.1f ГБ · кадр %d × %d%n%s%n%s",
                            info.totalMem/1e9, x.root.getUsableSpace()/1e9, plan.frameW(), plan.frameH(), gpu, limit);
                    return;
                }
                XnuSetup.prepare(vm, reporter, cancel::get);
            }
            if (cancel.get()) return;
            if (x.root.getUsableSpace() < 1024L*1024*1024) throw new IOException("Свободно менее 1 ГБ");
            update("Запуск XNU",-1);
            x.prepareSession();
            overlay = HostedOverlay.start(this,x.session);
            int ram = info.totalMem >= 9L << 30 ? 4096 : 3072;
            List<String> cmd = x.command(ram);
            HostedDisplay.Plan plan = displayPlan();
            for (String setting : plan.sets()) {
                cmd.add("--set"); cmd.add(setting);
            }
            for (String setting : HostedNet.sets(this)) { cmd.add("--set"); cmd.add(setting); }
            if (cancel.get()) return;
            File engineLog = new File(x.root,"xnuhost.log");
            pid = Render.spawnLifeLine(cmd.toArray(new String[0]),
                    new String[]{"HOME="+x.root, "TMPDIR="+getCacheDir(), "PATH=/system/bin"},
                    engineLog.getPath(),getFilesDir().getPath(),false);
            if (pid<=0) throw new IOException("Не удалось запустить процесс XNU");
            XnuReport counters = new XnuReport(plan.frameW(),plan.frameH());
            XnuNetwork events = new XnuNetwork(counters);
            long nextSystem = 0, nextSave = 0;
            PowerManager powerManager = getSystemService(PowerManager.class);
            ActivityManager activityManager = getSystemService(ActivityManager.class);
            network = "Жду данные сетевого адаптера.";
            long t0 = SystemClock.elapsedRealtime();
            long nextNetwork = t0;
            File ready = new File(x.session,"ready");
            File power = new File(x.session,"display-power");
            while (!cancel.get()) {
                if (!Render.alive(pid)) {
                    int exit = Render.endStatus(pid);
                    pid = -1;
                    throw new IOException("XNU завершился. Код " + exit);
                }
                sleeping = XnuDisplayState.sleeping(power);
                if (SystemClock.elapsedRealtime() >= nextNetwork) {
                    network = events.poll(engineLog);
                    nextNetwork = SystemClock.elapsedRealtime()+2000;
                }
                if (!screen && ready.isFile() && new File(x.session,"display.sock").exists()
                        && new File(x.session,"input.sock").exists()) {
                    twoD = XnuDisplayState.twoDimensional(engineLog);
                    measuring = counters;
                    screen = true;
                    long elapsed = (SystemClock.elapsedRealtime()-t0)/1000;
                    update("Первый кадр через " + elapsed + " с. " +
                            (twoD ? "Доступно только 2D. Рабочий стол может не появиться." : "Канал ввода открыт."),-1);
                }
                long now = SystemClock.elapsedRealtime();
                if (screen && now>=nextSystem) {
                    int thermal=-1;
                    try { thermal=powerManager.getCurrentThermalStatus(); }
                    catch (RuntimeException unavailable) { /* Android may not expose it. */ }
                    try { activityManager.getMemoryInfo(info); }
                    catch (RuntimeException unavailable) { info.lowMemory=false; }
                    counters.system(thermal,info.lowMemory);
                    nextSystem=now+5000;
                    if (now>=nextSave) {
                        save(counters);
                        nextSave=now+15000;
                    }
                }
                if (!screen && SystemClock.elapsedRealtime()-t0>300000)
                    throw new IOException(ready.isFile() ? "Не подключены экран или ввод" : "Нет первого кадра за 5 минут");
                if (x.root.getUsableSpace() < 512L*1024*1024) throw new IOException("Заканчивается место на диске");
                Thread.sleep(500);
            }
        } catch (Exception | LinkageError e) {
            if (!cancel.get()) {
                String msg = String.valueOf(e.getMessage()).replaceAll("https?://\\S+|[A-Za-z0-9/+=_-]{32,}","…");
                end = status + " · " + e.getClass().getSimpleName() + " · " + msg.substring(0,Math.min(msg.length(),155));
            }
        } finally {
            screen = false;
            XnuReport completed = measuring;
            if (completed != null) save(completed);
            measuring = null;
            network = "";
            if (pid > 0 && Render.alive(pid)) {
                Render.terminate(pid);
                for (int i=0; i<200 && Render.alive(pid); i++) SystemClock.sleep(100);
                if (Render.alive(pid)) Render.forceKill(pid);
                for (int i=0; i<50 && Render.alive(pid); i++) SystemClock.sleep(100);
            }
            if (overlay!=null) overlay.stop();
            if (wake.isHeld()) wake.release();
            if (locked) ModeLock.release();
            final String result = end;
            new Handler(Looper.getMainLooper()).post(() -> {
                status = result;
                progress = -1;
                stopForeground(STOP_FOREGROUND_REMOVE);
                started = false;
                ACTIVE.set(false);
                stopSelf();
            });
        }
    }
}
