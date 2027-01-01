package com.borum.vpn;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class BinaryManager {
    private static final String TAG = "BinaryManager";

    private static final String[][] NATIVE_LIBS = {
            {"lib_xray.so", "xray"},
            {"lib_zivpn.so", "zivpn"},
            {"lib_slowdns.so", "slowdns"},
    };

    public static File binDir(Context ctx) {
        return new File(ctx.getFilesDir(), "bin");
    }

    public static File configPath(Context ctx) {
        return new File(ctx.getFilesDir(), "config.yaml");
    }

    public static synchronized void ensureReady(Context ctx) throws Exception {
        File dir = binDir(ctx);
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("cannot create " + dir);
        }

        ApplicationInfo ai = ctx.getApplicationInfo();
        String nativeLibDir = ai.nativeLibraryDir;
        Log.i(TAG, "nativeLibraryDir=" + nativeLibDir);

        for (String[] pair : NATIVE_LIBS) {
            File src = findNativeLibrary(nativeLibDir, pair[0]);
            if (src == null) {
                throw new IllegalStateException("bundled binary missing: " + pair[0]);
            }
            File dst = new File(dir, pair[1]);

            if (!dst.exists() || !sameDigest(src, dst)) {
                copyFile(src, dst);
                if (!sameDigest(src, dst)) {
                    throw new IllegalStateException("binary integrity check failed: " + pair[1]);
                }
            }
            if (!dst.setExecutable(true, true)) {
                Log.w(TAG, "setExecutable failed for " + dst);
            }
            if (!dst.canExecute()) {
                throw new IllegalStateException("binary not executable: " + dst);
            }
        }

        new File(dir, "geoip.dat").delete();
        new File(dir, "geosite.dat").delete();

        ensureDefaultConfig(ctx);
    }

    private static File findNativeLibrary(String nativeLibDir, String libName) {
        File direct = new File(nativeLibDir, libName);
        if (direct.exists()) {
            return direct;
        }

        String[] archSubdirs = {"arm", "armeabi-v7a", "arm64-v8a", "x86", "x86_64"};
        for (String arch : archSubdirs) {
            File candidate = new File(nativeLibDir, arch + File.separator + libName);
            if (candidate.exists()) {
                return candidate;
            }
        }
        return null;
    }

    private static void copyFile(File src, File dst) throws Exception {
        try (InputStream in = Files.newInputStream(src.toPath());
             OutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
        }
    }

    private static boolean sameDigest(File a, File b) {
        if (a.length() != b.length()) {
            return false;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(a.toPath())) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                }
            }
            byte[] expected = md.digest();
            md.reset();
            try (InputStream in = Files.newInputStream(b.toPath())) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                }
            }
            return MessageDigest.isEqual(expected, md.digest());
        } catch (Exception e) {
            return false;
        }
    }

    private static void ensureDefaultConfig(Context ctx) throws Exception {
        File cfg = configPath(ctx);
        if (cfg.exists()) {
            return;
        }
        String binDir = binDir(ctx).getAbsolutePath().replace("\\", "/");
        String dataDir = ctx.getFilesDir().getAbsolutePath().replace("\\", "/");
        String yaml =
                "app:\n" +
                "  name: \"borum VPN\"\n" +
                "  version: \"1.4.3\"\n" +
                "  web_port: 0\n" +
                "  web_host: \"127.0.0.1\"\n" +
                "  log_level: \"info\"\n" +
                "  data_dir: \"" + dataDir + "\"\n" +
                "  bin_dir: \"" + binDir + "\"\n" +
                "tunnels:\n" +
                "  - id: \"orange_fast\"\n" +
                "    name: \"Orange Fast\"\n" +
                "    type: \"xray\"\n" +
                "    enabled: true\n" +
                "    priority: 0\n" +
                "    server:\n" +
                "      host: \"\"\n" +
                "      port: 443\n" +
                "      sni: \"crashlyticsreports-pa.googleapis.com\"\n" +
                "    auth:\n" +
                "      uuid: \"aaaa0000-1111-4222-8333-444455556666\"\n" +
                "      flow: \"\"\n" +
                "    transport:\n" +
                "      network: \"ws\"\n" +
                "      security: \"tls\"\n" +
                "      path: \"/@kighmu\"\n" +
                "      host: \"kighmu-vpn-919282834024.asia-south1.run.app\"\n" +
                "    routing:\n" +
                "      domain_strategy: \"AsIs\"\n" +
                "      rules: []\n" +
                "      dns:\n" +
                "        servers: [\"1.1.1.1\", \"8.8.8.8\"]\n" +
                "    advanced:\n" +
                "      orange_fast: true\n" +
                "  - id: \"orange_fast2\"\n" +
                "    name: \"Orange Fast 2\"\n" +
                "    type: \"xray\"\n" +
                "    enabled: true\n" +
                "    priority: 1\n" +
                "    server:\n" +
                "      host: \"\"\n" +
                "      port: 443\n" +
                "      sni: \"crashlyticsreports-pa.googleapis.com\"\n" +
                "    auth:\n" +
                "      uuid: \"aaaa0000-1111-4222-8333-444455556666\"\n" +
                "      flow: \"\"\n" +
                "    transport:\n" +
                "      network: \"ws\"\n" +
                "      security: \"tls\"\n" +
                "      path: \"/@kighmu\"\n" +
                "      host: \"kighmu-vpn-905894351998.us-east1.run.app\"\n" +
                "    routing:\n" +
                "      domain_strategy: \"AsIs\"\n" +
                "      rules: []\n" +
                "      dns:\n" +
                "        servers: [\"1.1.1.1\", \"8.8.8.8\"]\n" +
                "    advanced:\n" +
                "      orange_fast2: true\n" +
                "network:\n" +
                "  interface: \"tun0\"\n" +
                "  mtu: 1300\n" +
                "  dns: [\"8.8.8.8\", \"1.1.1.1\"]\n" +
                "features:\n" +
                "  kill_switch: false\n" +
                "  split_tunneling: false\n" +
                "  dns_leak_protection: false\n" +
                "  auto_reconnect: true\n" +
                "  reconnect_interval: 5\n" +
                "  max_retries: 10\n" +
                "udpgw:\n" +
                "  enabled: true\n" +
                "  listen_addr: 127.0.0.1:" + nativeUdpgwPort() + "\n" +
                "  max_clients: 100\n" +
                "  timeout: 30\n" +
                "  mtu: 1300\n";
        Files.write(cfg.toPath(), yaml.getBytes(StandardCharsets.UTF_8));
    }

    private static int nativeUdpgwPort() {
        try {
            return (int) vpnlib.Vpnlib.phoPortUdpgw();
        } catch (Throwable t) {
            return 7300;
        }
    }

    private static volatile String sLogName = null;

    private static String logFileName() {
        String n = sLogName;
        if (n != null) {
            return n;
        }
        try {
            String v = vpnlib.Vpnlib.phoLogFileName();
            if (v != null && !v.trim().isEmpty()) {
                n = v.trim();
            }
        } catch (Throwable ignored) {
        }
        if (n == null || n.isEmpty()) {
            n = "vpn.log";
        }
        sLogName = n;
        return n;
    }

    public static String buildStartParams(Context ctx, String tunnelId, int tunFd) throws Exception {
        ensureReady(ctx);
        JSONObject p = new JSONObject();
        p.put("config_path", configPath(ctx).getAbsolutePath());

        String nativeDir = ctx.getApplicationInfo().nativeLibraryDir;
        p.put("bin_dir", nativeDir);
        JSONObject names = new JSONObject();
        names.put("zivpn", "lib_zivpn.so");
        names.put("xray", "lib_xray.so");
        names.put("slowdns", "lib_slowdns.so");
        p.put("bin_names", names);

        p.put("native_ssh", true);
        p.put("tun_fd", tunFd);
        p.put("mtu", VPNApplication.getInstance().getCustomMtu());
        p.put("manage_port", VPNApplication.getInstance().getManagePort());
        p.put("active_tunnel", tunnelId == null ? "" : tunnelId);
        p.put("auto_follow", true);

        String selCsv = VPNApplication.getInstance().getSelectedCsv();
        int selCount = selCsv.isEmpty() ? 0 : selCsv.split(",").length;
        p.put("round_robin", selCount >= 2 ? selCsv : "");

        p.put("tmp_dir", ctx.getCacheDir().getAbsolutePath());

        p.put("log_dir", logDir().getAbsolutePath());
        File kighmuDir = kighmuOutDir();
        if (kighmuDir != null) {
            p.put("kighmu_out_dir", kighmuDir.getAbsolutePath());
        }

        p.put("log_quiet", true);

        p.put("dns_ip", VPNApplication.getInstance().getCustomDnsPrimary());
        p.put("dns_protect", VPNApplication.getInstance().isDnsProtectionEnabled());
        p.put("dns_secondary", VPNApplication.getInstance().getCustomDnsSecondary());
        p.put("tcp_nodelay", VPNApplication.getInstance().isTcpNoDelayEnabled());
        p.put("dnstt_tcp", VPNApplication.getInstance().isSlowDnsBoostEnabled());

        String tid = tunnelId != null ? tunnelId
                : VPNApplication.getInstance().getActiveTunnelId();
        JSONObject adv = activeProfileAdvanced(ctx, tid);
        if (adv != null) {
            Object port = adv.opt("udpgw_port");
            if (port != null && !String.valueOf(port).trim().isEmpty()) {
                p.put("udpgw_listen", String.valueOf(port).trim());
            }
            if (adv.has("udpgw_dns")) {
                p.put("udpgw_enabled", adv.optBoolean("udpgw_dns", true));
            }
        }
        return p.toString();
    }

    private static JSONObject activeProfileAdvanced(Context ctx, String id) {
        if (id == null || id.isEmpty()) {
            return null;
        }
        try {
            String tunnelJson = VpnlibHelper.listTunnels(configPath(ctx).getAbsolutePath());
            if (tunnelJson == null || tunnelJson.trim().isEmpty()) {
                return null;
            }
            JSONArray arr = new JSONArray(tunnelJson.trim());
            for (int i = 0; i < arr.length(); i++) {
                JSONObject t = arr.optJSONObject(i);
                if (t != null && id.equals(t.optString("id", ""))) {
                    return t.optJSONObject("advanced");
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    public static File logDir() {
        File d = new File(VPNApplication.getInstance().getFilesDir(), "logs");
        if (!d.exists()) {
            d.mkdirs();
        }
        return d;
    }

    public static File kighmuOutDir() {
        try {
            java.io.File d = android.os.Environment.getExternalStoragePublicDirectory(
                    android.os.Environment.DIRECTORY_DOWNLOADS);
            if (d == null) {
                d = VPNApplication.getInstance().getExternalFilesDir(null);
            }
            if (d != null && !d.exists()) {
                d.mkdirs();
            }
            return d;
        } catch (Exception ignored) {
            return null;
        }
    }

    public static File logFile() {
        return new File(logDir(), logFileName());
    }

    public static synchronized void appendLog(String line) {
        appendLogRaw(null, line);
    }

    public static synchronized void appendLogRaw(String timePrefix, String line) {
        String row;
        try {
            File d = logDir();
            if (!d.exists() && !d.mkdirs()) {
                return;
            }
            String stamp = timePrefix != null ? timePrefix
                    : new java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.US)
                    .format(new java.util.Date());
            row = stamp + "  " + line + "\n";
            try (java.io.FileOutputStream out =
                          new java.io.FileOutputStream(logFile(), true)) {
                out.write(row.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }

            // diffuse l'événement vers le bus central du journal (UI)
            try {
                VpnEventBus.get().ingest(line);
            } catch (Exception ignored) {
            }

        } catch (Exception e) {
            android.util.Log.w("Tasmol", "appendLog: " + e);
        }
    }

    public static long logStamp() {
        try {
            File f = logFile();
            return f.exists() ? (f.length() ^ (f.lastModified() << 1)) : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    public static String readLogTail(int maxChars) {
        try {
            File f = logFile();
            if (!f.exists()) {
                return "";
            }
            long len = f.length();
            long skip = Math.max(0, len - maxChars);
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(f, "r")) {
                raf.seek(skip);
                byte[] buf = new byte[(int) (len - skip)];
                int n = raf.read(buf);
                if (n <= 0) {
                    return "";
                }
                String text = new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8);

                if (skip > 0) {
                    int nl = text.indexOf('\n');
                    if (nl >= 0) {
                        text = text.substring(nl + 1);
                    }
                }
                return text;
            }
        } catch (Exception e) {
            return "";
        }
    }

    public static void clearLog() {
        try {
            File f = logFile();
            if (f.exists()) {
                new java.io.FileOutputStream(f, false).close();
            }
        } catch (Exception e) {
            android.util.Log.w("Tasmol", "clearLog: " + e);
        }
    }

    public static List<Map<String, String>> listTunnels(Context ctx) {
        List<Map<String, String>> out = new ArrayList<>();
        try {
            ensureReady(ctx);
            String cfgPath = configPath(ctx).getAbsolutePath();
            org.json.JSONArray arr = new org.json.JSONArray(VpnlibHelper.listTunnels(cfgPath));
            for (int i = 0; i < arr.length(); i++) {
                org.json.JSONObject t = arr.optJSONObject(i);
                if (t == null) {
                    continue;
                }
                Map<String, String> m = new HashMap<>();
                m.put("id", t.optString("id", ""));
                m.put("name", t.optString("name", ""));
                m.put("type", t.optString("type", ""));
                if (!m.get("id").isEmpty()) {
                    out.add(m);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "listTunnels failed", e);
        }
        return out;
    }

    public static String firstTunnelId(Context ctx) {
        List<Map<String, String>> tunnels = listTunnels(ctx);
        if (!tunnels.isEmpty() && tunnels.get(0).containsKey("id")) {
            return tunnels.get(0).get("id");
        }
        return null;
    }

    private static String unquote(String s) {
        s = s.trim();
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) ||
                (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    /**
     * Ecrit le rapport de crash dans le dossier Download public sous le nom
     * fixe "crash.txt" pour qu'il soit recuperable depuis un gestionnaire de
     * fichiers sans ouvrir l'application.
     */
    public static void writeCrashToDownload(Context ctx, String report) {
        try {
            byte[] bytes = report.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (ctx == null) {
                return;
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                android.content.ContentValues cv = new android.content.ContentValues();
                cv.put(android.provider.MediaStore.Downloads.DISPLAY_NAME, "crash.txt");
                cv.put(android.provider.MediaStore.Downloads.MIME_TYPE, "text/plain");
                cv.put(android.provider.MediaStore.Downloads.IS_PENDING, 1);
                android.net.Uri item =
                        ctx.getContentResolver()
                                .insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                if (item != null) {
                    try (java.io.OutputStream out =
                                 ctx.getContentResolver().openOutputStream(item)) {
                        if (out != null) {
                            out.write(bytes);
                            out.flush();
                        }
                    }
                    cv.clear();
                    cv.put(android.provider.MediaStore.Downloads.IS_PENDING, 0);
                    ctx.getContentResolver().update(item, cv, null, null);
                    return;
                }
            }
            java.io.File dir =
                    android.os.Environment.getExternalStoragePublicDirectory(
                            android.os.Environment.DIRECTORY_DOWNLOADS);
            if (dir != null && (dir.exists() || dir.mkdirs())) {
                java.io.File out = new java.io.File(dir, "crash.txt");
                try (java.io.FileOutputStream fos = new java.io.FileOutputStream(out, false)) {
                    fos.write(bytes);
                    fos.flush();
                }
            }
        } catch (Throwable t) {
            // Ignore silencieusement : le rapport reste dans filesDir/logs/crash.txt
        }
    }

    /**
     * Ecrit un rapport de diagnostic detaille dans le dossier Download public
     * sous le nom fixe "kighmu.txt". Ce fichier permet d'identifier rapidement
     * la cause d'un probleme de connexion (notamment pour les tunnels MTN
     * 100Mo/150Mo qui utilisent le mode mtn_unlimited).
     *
     * @param ctx     Contexte Android
     * @param report  Contenu texte du rapport de diagnostic
     */
    public static void writeKighmuTxt(Context ctx, String report) {
        // Ecrit le rapport dans /sdcard/Download/kighmu.txt pour diagnostic
        try {
            if (ctx == null) {
                return;
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                writeKighmuTxtToDownloads(ctx, report);
                return;
            }
            java.io.File dir =
                    android.os.Environment.getExternalStoragePublicDirectory(
                            android.os.Environment.DIRECTORY_DOWNLOADS);
            if (dir == null) {
                dir = ctx.getExternalFilesDir(null);
            }
            if (dir != null) {
                if (!dir.exists()) {
                    dir.mkdirs();
                }
                java.io.File f = new java.io.File(dir, "kighmu.txt");
                java.io.FileWriter fw = new java.io.FileWriter(f, true);
                fw.write(report);
                fw.write("\n");
                fw.flush();
                fw.close();
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Ecrit le rapport dans le dossier Download public via MediaStore.
     * Sur Android 10+ (Q+), le dossier /sdcard/Download n'est plus
     * accessible par chemin ; seul MediaStore permet de publier le fichier
     * dans le dossier Download du telephone.
     */
    private static void writeKighmuTxtToDownloads(Context ctx, String report) {
        try {
            android.net.Uri uri =
                    android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI;
            String sel = android.provider.MediaStore.Downloads.DISPLAY_NAME + "=?";
            java.lang.String[] selArgs = {"kighmu.txt"};
            android.content.Cursor cur =
                    ctx.getContentResolver().query(uri, null, sel, selArgs, null);
            if (cur != null) {
                try {
                    if (cur.moveToFirst()) {
                        int idCol = cur.getColumnIndex(
                                android.provider.MediaStore.Downloads._ID);
                        if (idCol >= 0) {
                            long id = cur.getLong(idCol);
                            android.net.Uri contentUri =
                                    android.net.ContentUris.withAppendedId(uri, id);
                            try (java.io.OutputStream out =
                                         ctx.getContentResolver()
                                                 .openOutputStream(contentUri)) {
                                if (out != null) {
                                    out.write((report + "\n").getBytes(
                                            StandardCharsets.UTF_8));
                                    out.flush();
                                }
                            }
                            return;
                        }
                    }
                } finally {
                    cur.close();
                }
            }
            byte[] bytes = (report + "\n").getBytes(StandardCharsets.UTF_8);
            android.content.ContentValues cv = new android.content.ContentValues();
            cv.put(android.provider.MediaStore.Downloads.DISPLAY_NAME, "kighmu.txt");
            cv.put(android.provider.MediaStore.Downloads.MIME_TYPE, "text/plain");
            cv.put(android.provider.MediaStore.Downloads.IS_PENDING, 1);
            android.net.Uri item =
                    ctx.getContentResolver().insert(uri, cv);
            if (item != null) {
                try (java.io.OutputStream out =
                             ctx.getContentResolver().openOutputStream(item)) {
                    if (out != null) {
                        out.write(bytes);
                        out.flush();
                    }
                }
                cv.clear();
                cv.put(android.provider.MediaStore.Downloads.IS_PENDING, 0);
                ctx.getContentResolver().update(item, cv, null, null);
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Supprime les fichiers kighmu.txt eventuellement restes dans le dossier
     * Download du telephone (versions anciennes de l'application). Appelle au
     * demarrage de l'app pour nettoyer les fichiers legacy.
     */
    public static void cleanupDownloadFiles(Context ctx) {
        if (ctx == null) {
            return;
        }
        // 1) Legacy chemin public Downloads
        try {
            java.io.File dir =
                    android.os.Environment.getExternalStoragePublicDirectory(
                            android.os.Environment.DIRECTORY_DOWNLOADS);
            if (dir != null && dir.exists()) {
                java.io.File f = new java.io.File(dir, "kighmu.txt");
                if (f.exists()) {
                    f.delete();
                }
            }
        } catch (Throwable ignored) {
        }
        // 2) MediaStore Downloads (Android 10+, stockage paritee)
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            try {
                android.net.Uri uri =
                        android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI;
                String sel = android.provider.MediaStore.Downloads.DISPLAY_NAME + "=?";
                java.lang.String[] selArgs = {"kighmu.txt"};
                ctx.getContentResolver().delete(uri, sel, selArgs);
            } catch (Throwable ignored) {
            }
        }
    }
}
