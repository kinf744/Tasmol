package com.borum.vpn;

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

    private static File getLogFile() {
        File downloadDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        if (downloadDir == null) {
            return null;
        }
        return new File(downloadDir, FILENAME);
    }

    public static void setEnabled(boolean enabled) {
        KighmuLogger.enabled = enabled;
    }

    public static void write(String tag, String msg) {
        if (!enabled) return;
        File f = getLogFile();
        if (f == null) return;
        try {
            FileWriter fw = new FileWriter(f, true);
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
