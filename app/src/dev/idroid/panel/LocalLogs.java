// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;
import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;

/**
 * Local test builds keep live logs in /sdcard/iDroidLogs, outside the app's private data, so
 * they survive updates and uninstall and can be read without triggering the share sheet.
 * The switch in Settings starts or stops this collector.
 */
final class LocalLogs {
    static final String PREF = "localLogs";
    static final String DIRECTORY = "iDroidLogs";
    private static final long MAX_LOGCAT = 8L << 20;
    private static final long SNAPSHOT_MS = 30_000;
    private static final int KEEP_SNAPSHOTS = 3;

    private static volatile Thread worker;
    private static volatile Thread snapshotWorker;
    private static volatile Process logcat;
    private static long lastFingerprint = -1;

    private LocalLogs() {}

    static File dir() {
        return new File(Environment.getExternalStorageDirectory(), DIRECTORY);
    }

    static boolean enabled(Context c) {
        return c.getSharedPreferences("panel", 0).getBoolean(PREF, true);
    }

    static boolean hasAccess(Context c) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
            return Environment.isExternalStorageManager();
        return c.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)
                == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    static void requestAccess(Activity a) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                a.startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + a.getPackageName())));
            } catch (RuntimeException e) {
                try {
                    a.startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
                } catch (RuntimeException ignored) {
                    // No all-files settings page on this build; the row still explains the state.
                }
            }
        } else {
            a.requestPermissions(new String[]{android.Manifest.permission.WRITE_EXTERNAL_STORAGE}, 397);
        }
    }

    static synchronized void ensure(Context c) {
        if (enabled(c) && hasAccess(c)) start(c);
        else stop();
    }

    static synchronized void start(Context c) {
        if (worker != null && worker.isAlive()) return;
        if (!enabled(c) || !hasAccess(c)) return;
        File d = dir();
        if (!d.isDirectory() && !d.mkdirs()) return;
        lastFingerprint = -1;
        final Context app = c.getApplicationContext();
        final Thread workerThread = new Thread(() -> capture(app), "iDroid-locallog");
        workerThread.setDaemon(true);
        worker = workerThread;
        workerThread.start();
        final Thread snapshots = new Thread(() -> snapshots(app, workerThread), "iDroid-logsnap");
        snapshots.setDaemon(true);
        snapshotWorker = snapshots;
        snapshots.start();
    }

    static synchronized void stop() {
        Thread w = worker;
        worker = null;
        Process p = logcat;
        logcat = null;
        if (p != null) p.destroy();
        if (w != null) w.interrupt();
        Thread s = snapshotWorker;
        snapshotWorker = null;
        if (s != null) s.interrupt();
    }

    /** One logcat child process for the life of this worker, rotated at MAX_LOGCAT. */
    private static void capture(Context c) {
        android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND);
        Thread owner = Thread.currentThread();
        File d = dir();
        File current = new File(d, "logcat.txt");
        File previous = new File(d, "logcat.1.txt");
        FileOutputStream out = null;
        Process p = null;
        try {
            out = new FileOutputStream(current, true);
            p = new ProcessBuilder("logcat", "-v", "threadtime")
                    .redirectErrorStream(true).start();
            synchronized (LocalLogs.class) {
                if (worker != owner) {
                    p.destroy();
                    return;
                }
                logcat = p;
            }
            byte[] buf = new byte[64 << 10];
            try (InputStream in = p.getInputStream()) {
                for (int n; worker == owner && (n = in.read(buf)) > 0; ) {
                    if (out.getChannel().size() >= MAX_LOGCAT) {
                        out.close();
                        if (previous.exists()) previous.delete();
                        if (!current.renameTo(previous)) {
                            // No rotation; keep appending if rename is impossible.
                        }
                        out = new FileOutputStream(current, true);
                    }
                    out.write(buf, 0, n);
                    out.flush();
                }
            }
        } catch (IOException e) {
            Log.w("iDroidLocalLogs", "logcat capture failed", e);
            appendError(c, e);
        } finally {
            synchronized (LocalLogs.class) {
                if (logcat == p) logcat = null;
                if (worker == owner) worker = null;
            }
            if (p != null) p.destroy();
            if (out != null) {
                try { out.close(); } catch (IOException ignored) {}
            }
        }
    }

    /** Full report snapshots while the app is alive, so kernel/guest logs are on disk too. */
    private static void snapshots(Context c, Thread owner) {
        android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND);
        try {
            Thread.sleep(30_000);
        } catch (InterruptedException e) {
            return;
        }
        while (worker == owner) {
            long fingerprint = fingerprint(c);
            if (fingerprint == lastFingerprint) {
                if (!sleep(SNAPSHOT_MS)) return;
                continue;
            }
            try {
                File zip = LogShare.collect(c);
                File dest = new File(dir(), "snapshot-"
                        + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new Date())
                        + ".zip");
                copy(zip, dest);
                zip.delete();
                rotateSnapshots();
                lastFingerprint = fingerprint;
            } catch (IOException | RuntimeException e) {
                Log.w("iDroidLocalLogs", "snapshot failed", e);
            }
            if (!sleep(SNAPSHOT_MS)) return;
        }
    }

    private static boolean sleep(long millis) {
        try {
            Thread.sleep(millis);
            return true;
        } catch (InterruptedException e) {
            return false;
        }
    }

    /** Avoid re-reading and re-zipping the whole report when no relevant log grew. */
    private static long fingerprint(Context c) {
        File home = Kernel.home(c);
        File[] files = {
            new File(dir(), "logcat.txt"), new File(dir(), "logcat.1.txt"),
            new File(dir(), "capture-error.txt"),
            new File(home, "ikernel.log"), new File(home, "gpu-host.log"),
        };
        long h = 17;
        for (File f : files) {
            h = h * 31 + (f.isFile() ? f.length() : -1);
            h = h * 31 + (f.isFile() ? f.lastModified() : -1);
        }
        return h;
    }

    private static void rotateSnapshots() {
        File[] files = dir().listFiles((d, name) ->
                name.startsWith("snapshot-") && name.endsWith(".zip"));
        if (files == null) return;
        Arrays.sort(files, (a, b) -> Long.compare(b.lastModified(), a.lastModified()));
        for (int i = KEEP_SNAPSHOTS; i < files.length; ++i) files[i].delete();
    }

    private static void copy(File from, File to) throws IOException {
        File tmp = new File(to.getParentFile(), to.getName() + ".tmp");
        try (FileInputStream in = new FileInputStream(from);
             FileOutputStream out = new FileOutputStream(tmp)) {
            byte[] buf = new byte[64 << 10];
            for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
        }
        if (!tmp.renameTo(to)) throw new IOException("Cannot publish " + to);
    }

    private static void appendError(Context c, IOException e) {
        File f = new File(dir(), "capture-error.txt");
        try (FileOutputStream out = new FileOutputStream(f, true)) {
            String line = new Date() + " " + e + "\n";
            out.write(line.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // Nothing more can be written if the folder itself is unavailable.
        }
    }
}
