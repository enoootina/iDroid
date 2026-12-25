// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Environment;
import android.os.ParcelFileDescriptor;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.atomic.AtomicBoolean;

final class DuoVolumeTest {
    static final int PICK = 4182, PICK_FIRMWARE = 4183;
    private static final String FIRMWARE = "iPhone19,4_27.2.1_24B91034_Restore.ipsw";
    private static final AtomicBoolean running = new AtomicBoolean();
    private final Activity host;
    private final TextView output;
    private final SharedPreferences prefs;
    DuoVolumeTest(Activity host, LinearLayout layout) {
        this.host = host;
        prefs = host.getSharedPreferences("duo_volume_probe", Context.MODE_PRIVATE);
        Button pick = new Button(host);
        pick.setText("Проверить образ Duo (.dmg)");
        layout.addView(pick);
        pick.setOnClickListener(v -> {
            if (running.get()) { outputStatus("Проверка выполняется"); return; }
            if (savedFirmware() == null && !localFirmware().isFile()) {
                selectDocument(PICK_FIRMWARE);
            } else {
                selectDocument(PICK);
            }
        });
        Button chooseFirmware = new Button(host);
        chooseFirmware.setText("Выбрать IPSW или trust.zip");
        layout.addView(chooseFirmware);
        chooseFirmware.setOnClickListener(v -> {
            if (!running.get()) selectDocument(PICK_FIRMWARE);
        });
        output = new TextView(host);
        output.setTextIsSelectable(true);
        layout.addView(output);
        outputStatus(prefs.getString("log", ""));
        Button share = new Button(host);
        layout.addView(share);
        share.setText("Поделиться логом Duo");
        share.setOnClickListener(v -> {
            String log = prefs.getString("log", "");
            if (log.isEmpty()) { outputStatus("Сначала выбери образ Duo"); return; }
            host.startActivity(Intent.createChooser(new Intent(Intent.ACTION_SEND)
                .setType("text/plain").putExtra(Intent.EXTRA_TEXT, log), "Лог Duo"));
        });
    }
    private File localFirmware() {
        return new File(host.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), FIRMWARE);
    }
    private Uri savedFirmware() {
        String uri = prefs.getString("firmware_uri", null);
        return uri == null ? null : Uri.parse(uri);
    }
    private void selectDocument(int request) {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        picker.putExtra(Intent.EXTRA_TITLE, request == PICK_FIRMWARE ? "Выбери IPSW или trust.zip" : "Выбери образ .dmg");
        host.startActivityForResult(picker, request);
    }
    void firmwareSelected(Uri uri) {
        if (uri == null) return;
        try {
            host.getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (SecurityException e) {
            // The grant is still available for the current activity.
        }
        Uri previous = savedFirmware();
        prefs.edit().putString("firmware_uri", uri.toString()).apply();
        if (previous != null && !previous.equals(uri)) {
            try { host.getContentResolver().releasePersistableUriPermission(previous, Intent.FLAG_GRANT_READ_URI_PERMISSION); }
            catch (SecurityException ignored) { }
        }
        selectDocument(PICK);
    }
    private void outputStatus(String msg) { output.setText(msg); }
    private static int execute(ProcessBuilder pb, StringBuilder log) throws IOException, InterruptedException {
        return collect(pb.redirectErrorStream(true).start(), log);
    }
    private static void document(String lib, String kind, File work, ParcelFileDescriptor fd,
                                 StringBuilder log) throws IOException, InterruptedException {
        if (fd == null) throw new IOException("Документ недоступен: " + kind);
        File socket = new File(work, kind + ".sock");
        Process p = new ProcessBuilder(lib + "/libfwprep.so", "check-duo-document",
                kind, socket.toString(), work.toString()).redirectErrorStream(true).start();
        try {
            FirmwareInstall.sendFirmwareFd(socket, fd, p, () -> false);
            if (collect(p, log) != 0) throw new IOException("Ошибка проверки " + kind);
        } finally { p.destroy(); }
    }
    private static int collect(Process p, StringBuilder log) throws IOException, InterruptedException {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line; (line = r.readLine()) != null;) {
                if (log.length() < 16384) log.append(line).append('\n');
            }
            return p.waitFor();
        } finally { p.destroy(); }
    }
    private static void remove(File dir) {
        File[] children = dir.listFiles();
        if (children != null) for (File child : children) remove(child);
        dir.delete();
    }
    void run(Uri uri) {
        if (uri == null || !running.compareAndSet(false,true)) return;
        outputStatus("Читаю образ и проверяю файлы…");
        new Thread(() -> {
            StringBuilder log = new StringBuilder("Orbit 1.58-test · Duo 24B91034 · ").append(android.os.Build.MODEL).append('\n');
            File work = null;
            try {
                work = Files.createTempDirectory(host.getCacheDir().toPath(),"duo-test-").toFile();
                File trust = new File(work,"StaticTrustCache");
                Uri source = savedFirmware();
                log.append(source == null ? "IPSW: Orbit Download\n" : "IPSW/ZIP: выбранный документ\n");
                String lib = host.getApplicationInfo().nativeLibraryDir;
                try (ParcelFileDescriptor firmware = source == null
                        ? ParcelFileDescriptor.open(localFirmware(), ParcelFileDescriptor.MODE_READ_ONLY)
                        : host.getContentResolver().openFileDescriptor(source, "r")) {
                    document(lib, "ipsw", work, firmware, log);
                }
                log.append("BuildManifest + StaticTrustCache SHA-384: OK\n");
                try (ParcelFileDescriptor fd = host.getContentResolver().openFileDescriptor(uri, "r")) {
                    document(lib, "dmg", work, fd, log);
                }
                log.append("APFS superblocks, launchd + dyld SHA-256: OK\n");
                int rc = execute(new ProcessBuilder(lib+"/libikernel.so","--duo-check-images",
                      new File(work,"duo-boot.original").toString(),trust.toString()),log);
                log.append("ikernel exit=").append(rc);
            } catch (Exception e) { log.append("Ошибка: ").append(e); }
            finally {
                if (work != null) remove(work);
                String result = log.toString();
                prefs.edit().putString("log",result).apply();
                running.set(false);
                host.runOnUiThread(() -> { if (!host.isDestroyed()) outputStatus(result); });
            }
        },"Duo volume test").start();
    }
}
