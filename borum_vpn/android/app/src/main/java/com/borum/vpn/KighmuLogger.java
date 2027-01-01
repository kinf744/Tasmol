package com.borum.vpn;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.BaseColumns;
import android.provider.MediaStore;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Journal unique kighmu.
 *
 * Toutes les lignes Java (et les lignes Go via le meme fichier prive
 * files/logs/kighmu.txt) sont ecrites dans le journal de session. Un thread
 * miroir recopie ce journal en temps reel vers Download/kighmu.txt (MediaStore
 * sur Android 10+), sans ecraser les lignes deja publiees.
 */
public final class KighmuLogger {
    private static final String TAG = "KighmuLogger";
    private static final String FILENAME = "kighmu.txt";
    private static final long POLL_MS = 250L;
    private static final int MAX_PUBLISH_BYTES = 512 * 1024;

    private static final Object STATE_LOCK = new Object();
    private static final Object PUBLISH_LOCK = new Object();

    private static final ThreadLocal<SimpleDateFormat> SDF =
            ThreadLocal.withInitial(() -> new SimpleDateFormat(
                    "yyyy-MM-dd HH:mm:ss.SSS", Locale.getDefault()));

    private static volatile boolean enabled = false;
    private static volatile boolean sessionActive = false;
    private static volatile long sessionOffset = 0L;
    private static volatile long lastPublishedLength = -1L;
    private static volatile Context appContext;
    private static Thread mirrorThread;

    private KighmuLogger() {
    }

    public static void init(Context ctx) {
        if (ctx != null) {
            appContext = ctx.getApplicationContext();
        }
    }

    /** Le journal prive combine Java + Go (source du miroir Download). */
    public static File getLogFile() {
        return BinaryManager.logFile();
    }

    public static void setEnabled(boolean enabled) {
        KighmuLogger.enabled = enabled;
    }

    /** Demarre une nouvelle session: Download/kighmu.txt ne contiendra que celle-ci. */
    public static void beginSession(Context ctx, String label) {
        if (ctx != null) {
            appContext = ctx.getApplicationContext();
        }
        File f = BinaryManager.logFile();
        synchronized (STATE_LOCK) {
            sessionActive = true;
            sessionOffset = f.exists() ? f.length() : 0L;
            lastPublishedLength = -1L;
        }
        String suffix = (label == null || label.trim().isEmpty()) ? "" : " [" + label.trim() + "]";
        BinaryManager.appendLog("[SESSION] ===== Nouvelle session VPN" + suffix + " =====");
        ensureMirrorThread();
        flushNow();
    }

    public static boolean isSessionActive() {
        return sessionActive;
    }

    public static void endSession() {
        flushNow();
        sessionActive = false;
    }

    /** Force la publication immediate de tout le journal de la session courante. */
    public static void flushNow() {
        if (!sessionActive) {
            return;
        }
        publishLive(true);
    }

    public static void write(String tag, String msg) {
        if (!enabled) {
            return;
        }
        String stamp = SDF.get().format(new Date());
        BinaryManager.appendLogRaw(stamp, "[" + tag + "] " + msg);
    }

    public static void writeInit(String msg) {
        write("INIT", msg);
    }

    public static void writeGo(String msg) {
        write("GO", msg);
    }

    public static void writeJava(String msg) {
        write("JAVA", msg);
    }

    public static void writeSsh(String msg) {
        write("SSH", msg);
    }

    public static void writeTunnel(String msg) {
        write("TUNNEL", msg);
    }

    public static void writeError(String msg) {
        write("ERROR", msg);
    }

    /**
     * Hors session active (ex: rapport statique prepare avant connexion),
     * publie un texte dans Download/kighmu.txt. Pendant une session active,
     * le journal temps reel est prioritaire et n'est jamais ecrase.
     */
    public static void publishText(Context ctx, String text) {
        if (ctx != null) {
            appContext = ctx.getApplicationContext();
        }
        if (sessionActive) {
            flushNow();
            return;
        }
        String value = text == null ? "" : text;
        if (!value.endsWith("\n")) {
            value += "\n";
        }
        writePublic(value.getBytes(StandardCharsets.UTF_8));
    }

    private static void ensureMirrorThread() {
        synchronized (STATE_LOCK) {
            if (mirrorThread != null && mirrorThread.isAlive()) {
                return;
            }
            mirrorThread = new Thread(() -> {
                try {
                    android.os.Process.setThreadPriority(
                            android.os.Process.THREAD_PRIORITY_BACKGROUND);
                } catch (Throwable ignored) {
                }
                while (true) {
                    try {
                        Thread.sleep(POLL_MS);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        if (sessionActive) {
                            publishLive(false);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }, "kighmu-mirror");
            mirrorThread.setDaemon(true);
            mirrorThread.start();
        }
    }

    private static void publishLive(boolean force) {
        byte[] data;
        long readLength;
        synchronized (STATE_LOCK) {
            File f = BinaryManager.logFile();
            if (!f.exists()) {
                return;
            }
            long len = f.length();
            if (len < sessionOffset) {
                // Journal prive tronque/efface: on repart du debut.
                sessionOffset = 0L;
                lastPublishedLength = -1L;
            }
            if (!force && len == lastPublishedLength) {
                return;
            }
            long from = Math.max(sessionOffset, len - MAX_PUBLISH_BYTES);
            long count = len - from;
            if (count <= 0) {
                return;
            }
            data = new byte[(int) count];
            try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
                raf.seek(from);
                int off = 0;
                while (off < data.length) {
                    int n = raf.read(data, off, data.length - off);
                    if (n <= 0) {
                        break;
                    }
                    off += n;
                }
                if (off < data.length) {
                    byte[] tmp = new byte[off];
                    System.arraycopy(data, 0, tmp, 0, off);
                    data = tmp;
                }
            } catch (IOException e) {
                Log.w(TAG, "lecture journal prive impossible", e);
                return;
            }
            readLength = len;
            lastPublishedLength = readLength;
        }

        // Ne pas couper une ligne UTF-8/texte en cours d'ecriture: on publie
        // jusqu'au dernier saut de ligne complet.
        int end = data.length;
        while (end > 0 && data[end - 1] != '\n') {
            end--;
        }
        if (end <= 0) {
            return;
        }
        if (end < data.length) {
            byte[] tmp = new byte[end];
            System.arraycopy(data, 0, tmp, 0, end);
            data = tmp;
        }
        writePublic(data);
    }

    private static void writePublic(byte[] data) {
        synchronized (PUBLISH_LOCK) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                writeViaMediaStore(data);
            } else {
                writeLegacyFile(data);
            }
        }
    }

    private static void writeViaMediaStore(byte[] data) {
        Context ctx = appContext;
        if (ctx == null) {
            return;
        }
        ContentResolver resolver = ctx.getContentResolver();
        Uri collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
        try {
            List<Uri> existing = findExistingDownloads(resolver, collection);
            Uri target = existing.isEmpty() ? null : existing.get(0);
            // Nettoyer d'eventuels doublons crees par les anciennes versions.
            for (int i = 1; i < existing.size(); i++) {
                try {
                    resolver.delete(existing.get(i), null, null);
                } catch (Throwable ignored) {
                }
            }
            if (target != null) {
                try (OutputStream out = resolver.openOutputStream(target, "wt")) {
                    if (out != null) {
                        out.write(data);
                        out.flush();
                        return;
                    }
                } catch (Throwable e) {
                    try {
                        resolver.delete(target, null, null);
                    } catch (Throwable ignored) {
                    }
                    target = null;
                }
            }
            insertViaMediaStore(resolver, collection, data);
        } catch (Throwable e) {
            Log.w(TAG, "publication Download/kighmu.txt impossible", e);
        }
    }

    private static List<Uri> findExistingDownloads(ContentResolver resolver, Uri collection) {
        List<Uri> uris = new ArrayList<>();
        Cursor c = null;
        try {
            c = resolver.query(
                    collection,
                    new String[]{BaseColumns._ID},
                    MediaStore.Downloads.DISPLAY_NAME + "=?",
                    new String[]{FILENAME},
                    MediaStore.Downloads.DATE_MODIFIED + " DESC");
            if (c != null) {
                while (c.moveToNext()) {
                    long id = c.getLong(0);
                    uris.add(android.content.ContentUris.withAppendedId(collection, id));
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (c != null) {
                try {
                    c.close();
                } catch (Throwable ignored) {
                }
            }
        }
        return uris;
    }

    private static void insertViaMediaStore(ContentResolver resolver, Uri collection, byte[] data) {
        ContentValues cv = new ContentValues();
        cv.put(MediaStore.Downloads.DISPLAY_NAME, FILENAME);
        cv.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
        cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
        cv.put(MediaStore.Downloads.IS_PENDING, 1);
        Uri item = resolver.insert(collection, cv);
        if (item == null) {
            return;
        }
        try (OutputStream out = resolver.openOutputStream(item, "w")) {
            if (out != null) {
                out.write(data);
                out.flush();
            }
        } catch (Throwable e) {
            try {
                resolver.delete(item, null, null);
            } catch (Throwable ignored) {
            }
            return;
        }
        try {
            ContentValues done = new ContentValues();
            done.put(MediaStore.Downloads.IS_PENDING, 0);
            resolver.update(item, done, null, null);
        } catch (Throwable ignored) {
        }
    }

    private static void writeLegacyFile(byte[] data) {
        Context ctx = appContext;
        try {
            File dir = Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DOWNLOADS);
            if (dir == null || (!dir.exists() && !dir.mkdirs())) {
                dir = ctx == null ? null : ctx.getExternalFilesDir(null);
            }
            if (dir == null) {
                return;
            }
            if (!dir.exists()) {
                dir.mkdirs();
            }
            File out = new File(dir, FILENAME);
            try (FileOutputStream fos = new FileOutputStream(out, false)) {
                fos.write(data);
                fos.flush();
            }
        } catch (Throwable e) {
            Log.w(TAG, "ecriture Download/kighmu.txt impossible", e);
        }
    }
}
