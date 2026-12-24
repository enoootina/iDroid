// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.Activity;
import android.app.DownloadManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.InputStream;
import java.security.MessageDigest;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Download the original IPSW. All state is separate from the installed guest. */
final class DuoFirmware {
    private static final String FILE = "iPhone19,4_27.2.1_24B91034_Restore.ipsw";
    private static final String URL = "https://updates.cdn-apple.com/2026FallFCS/a553d457-a2b6-4b9d-86f9-2f9d67631fd6/" + FILE;
    private static final long BYTES = 13445557143L;
    private static final String SHA256 = "fd1fa0b2634c5cf8db44a7578890ce4bddd3852ca03bb99d4ebe6b2c36382645";
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private static long checking = -1;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Activity host;
    private final DownloadManager downloads;
    private final SharedPreferences prefs;
    private final TextView status;
    private final Button action;
    private boolean visible;

    DuoFirmware(Activity host, LinearLayout layout) {
        this.host = host;
        downloads = (DownloadManager)host.getSystemService(Context.DOWNLOAD_SERVICE);
        prefs = host.getSharedPreferences("duo_firmware_24B91034", Context.MODE_PRIVATE);
        status = new TextView(host);
        status.setTextSize(16);
        layout.addView(status);
        action = new Button(host);
        layout.addView(action);
    }

    private void start() {
        try {
            DownloadManager.Request request = new DownloadManager.Request(Uri.parse(URL));
            request.setTitle(FILE);
            request.setDestinationInExternalFilesDir(host, Environment.DIRECTORY_DOWNLOADS, FILE);
            request.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            request.setAllowedOverRoaming(false);
            long id = downloads.enqueue(request);
            prefs.edit().putLong("id", id).remove("checked").apply();
            refresh();
        } catch (RuntimeException e) {
            status.setText(host.getString(R.string.duofw_error, e.getMessage()));
        }
    }

    private void reset(long id) {
        try {
            downloads.remove(id);
            prefs.edit().remove("id").remove("checked").apply();
            refresh();
        } catch (RuntimeException e) {
            status.setText(host.getString(R.string.duofw_error, e.getMessage()));
        }
    }

    private static synchronized void verify(DownloadManager downloads, SharedPreferences prefs, long id) {
        if (checking == id) return;
        checking = id;
        IO.execute(() -> {
            String result;
            try (InputStream in = new ParcelFileDescriptor.AutoCloseInputStream(downloads.openDownloadedFile(id))) {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] buffer = new byte[1024 * 1024];
                long size = 0;
                for (int n; (n = in.read(buffer)) != -1;) {
                    digest.update(buffer, 0, n);
                    size += n;
                }
                StringBuilder hex = new StringBuilder();
                for (byte b : digest.digest()) {
                    hex.append(Character.forDigit((b & 255) >>> 4, 16));
                    hex.append(Character.forDigit(b & 15, 16));
                }
                result = size == BYTES && SHA256.contentEquals(hex) ? "ok" : "mismatch";
            } catch (Exception e) {
                result = "unreadable";
            }
            synchronized (DuoFirmware.class) {
                if (prefs.getLong("id", -1) == id) prefs.edit().putString("checked", result).apply();
                if (checking == id) checking = -1;
            }
        });
    }

    private void button(int label, Runnable handler) {
        action.setText(label);
        action.setEnabled(handler != null);
        action.setOnClickListener(handler == null ? null : v -> handler.run());
    }

    private final Runnable tick = this::refresh;

    void resume() { visible = true; refresh(); }
    void pause() { visible = false; ui.removeCallbacks(tick); }

    private void refresh() {
        ui.removeCallbacks(tick);
        long id = prefs.getLong("id", -1);
        if (id < 0) {
            status.setText(R.string.duofw_detail);
            button(R.string.duofw_download, this::start);
            return;
        }
        try (Cursor c = downloads.query(new DownloadManager.Query().setFilterById(id))) {
            if (c == null) throw new IllegalStateException("DownloadManager");
            if (!c.moveToFirst()) {
                prefs.edit().remove("id").remove("checked").apply();
                refresh();
                return;
            }
            int state = c.getInt(c.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS));
            if (state == DownloadManager.STATUS_FAILED) {
                int reason = c.getInt(c.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON));
                status.setText(host.getString(R.string.duofw_error, String.valueOf(reason)));
                button(R.string.duofw_clear, () -> reset(id));
                return;
            }
            if (state == DownloadManager.STATUS_SUCCESSFUL) {
                String result = prefs.getString("checked", "");
                if (!result.isEmpty()) {
                    status.setText("ok".equals(result) ? R.string.duofw_complete : R.string.duofw_invalid);
                    button(R.string.duofw_clear, () -> reset(id));
                    return;
                }
                status.setText(R.string.duofw_checking);
                button(R.string.duofw_checking, null);
                verify(downloads, prefs, id);
            } else {
                long bytes = Math.max(0, c.getLong(c.getColumnIndexOrThrow(DownloadManager.COLUMN_BYTES_DOWNLOADED_SO_FAR)));
                status.setText(host.getString(state == DownloadManager.STATUS_RUNNING
                        ? R.string.duofw_downloading : R.string.duofw_waiting, 100.0 * bytes / BYTES));
                button(android.R.string.cancel, () -> reset(id));
            }
        } catch (RuntimeException e) {
            status.setText(host.getString(R.string.duofw_error, e.getMessage()));
            button(R.string.duofw_refresh, this::refresh);
            return;
        }
        if (visible) ui.postDelayed(tick, 1500);
    }
}
