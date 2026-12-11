package com.borum.vpn;

import android.content.Context;
import android.os.Environment;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public final class KighmuLogger {
    private static final String FILENAME = "kighmu.txt";
    private static final SimpleDateFormat SDF = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.getDefault());
    private static boolean enabled = false;
    private static File logFile = null;

    public static void init(Context ctx) {
        // 1) Essayer /sdcard/Download (nécessite permission sur Android 10+)
        File d1 = new File("/sdcard/Download", FILENAME);
        if (canWrite(d1)) {
            logFile = d1;
            return;
        }
        // 2) Essayer Environment.getExternalStoragePublicDirectory
        File pub = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        if (pub != null) {
            File d2 = new File(pub, FILENAME);
            if (canWrite(d2)) {
                logFile = d2;
                return;
            }
        }
        // 3) Stockage privé de l'app (toujours accessible, pas de permission requise)
        File filesDir = ctx.getExternalFilesDir(null);
        if (filesDir != null) {
            File d3 = new File(filesDir, FILENAME);
            if (canWrite(d3)) {
                logFile = d3;
                return;
            }
        }
        // 4) Cache de l'app
        File cacheDir = ctx.getCacheDir();
        if (cacheDir != null) {
            File d4 = new File(cacheDir, FILENAME);
            if (canWrite(d4)) {
                logFile = d4;
                return;
            }
        }
        // Fallback : fichier dans les files de l'app meme si le dossier n'existe pas encore
        if (filesDir != null) {
            logFile = new File(filesDir, FILENAME);
        }
    }

    private static boolean canWrite(File f) {
        try {
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) {
                parent.mkdirs();
            }
            FileWriter fw = new FileWriter(f, true);
            fw.write("");
            fw.close();
            return true;
        } catch (IOException ignored) {
            return false;
        }
    }

    public static File getLogFile() {
        return logFile;
    }

    public static void setEnabled(boolean enabled) {
        KighmuLogger.enabled = enabled;
    }

    public static void write(String tag, String msg) {
        if (!enabled || logFile == null) return;
        try {
            FileWriter fw = new FileWriter(logFile, true);
            fw.write("[" + SDF.format(new Date()) + "] [" + tag + "] " + msg + "\n");
            fw.flush();
            fw.close();
        } catch (IOException ignored) {
        }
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
}