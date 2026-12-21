package com.borum.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;

import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import vpnlib.Vpnlib;

public final class PhoHelper {
    private static final ExecutorService IO = Executors.newCachedThreadPool();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static boolean ready = false;
    private static android.content.Context appCtx;

    private static final String K_API_HOSTS = "api_hosts";

    private static SharedPreferences p(Context ctx) {
        return ctx.getSharedPreferences("borum_api_prefs", Context.MODE_PRIVATE);
    }

    private static final String SEC_BLOCKED = "Environnement non autorisé";

    public interface Callback {
        void onResult(JSONObject response, Exception error);
    }

    private PhoHelper() {
    }

    private static boolean blocked(Callback cb) {
        if (IntegrityGuard.hardBlocked()) {
            deliver(cb, null, new Exception(SEC_BLOCKED));
            return true;
        }
        return false;
    }

    public static synchronized void init(android.content.Context ctx) {
        if (ready) {
            return;
        }
        ready = true;
        appCtx = ctx.getApplicationContext();
        Vpnlib.phoInit(ctx.getFilesDir().getAbsolutePath() + "/pho");
    }

    public static void setApiHosts(String hosts) {
        Vpnlib.phoSetAPIHosts(hosts);
        p(appCtx).edit().putString(K_API_HOSTS, hosts).apply();
    }

    public static String getApiHosts() {
        if (appCtx == null) {
            return "";
        }
        return p(appCtx).getString(K_API_HOSTS, "");
    }

    public static void selfCheck(Callback cb) {
        if (blocked(cb)) {
            return;
        }
        IO.execute(() -> {
            try {
                deliver(cb, new JSONObject(Vpnlib.phoSelfCheck()), null);
            } catch (Exception e) {
                deliver(cb, null, e);
            }
        });
    }

    public static void activate(String phone, String code, String uuid, Callback cb) {
        if (blocked(cb)) {
            return;
        }

        final String proof = DeviceIdentity.proof(VPNApplication.getInstance(), uuid);
        IO.execute(() -> {
            try {
                JSONObject r = new JSONObject(Vpnlib.phoActivate(phone, code, uuid, proof));
                if (r.has("error")) {
                    deliver(cb, null, new Exception(r.optString("error")));
                    return;
                }
                deliver(cb, r, null);
            } catch (Exception e) {
                deliver(cb, null, e);
            }
        });
    }

    public static void configs(String uuid, String code, Callback cb) {
        if (blocked(cb)) {
            return;
        }
        try {
            TasVpnService.updateApiProxy();
        } catch (Throwable ignored) {
        }
        IO.execute(() -> {
            try {
                JSONObject r = new JSONObject(Vpnlib.phoFetchConfigs(uuid, code));
                if (r.has("error")) {
                    deliver(cb, null, new Exception(r.optString("error")));
                    return;
                }
                deliver(cb, r, null);
            } catch (Exception e) {
                deliver(cb, null, e);
            }
        });
    }

    public static void check(String uuid, Callback cb) {
        if (blocked(cb)) {
            return;
        }

        try {
            TasVpnService.updateApiProxy();
        } catch (Throwable ignored) {
        }
        final String proof = DeviceIdentity.proof(VPNApplication.getInstance(), uuid);
        IO.execute(() -> {
            try {
                JSONObject r = new JSONObject(Vpnlib.phoCheck(uuid, proof));
                if (r.has("error")) {
                    deliver(cb, null, new Exception(r.optString("error")));
                    return;
                }
                deliver(cb, r, null);
            } catch (Exception e) {
                deliver(cb, null, e);
            }
        });
    }

    public static boolean vaultPut(android.content.Context ctx, String uuid, String k, String v) {
        // Vpnlib.phoVaultPut renvoie une chaîne : "" en cas de succès,
        // sinon le message d'erreur. On propage le succès/failure.
        return Vpnlib.phoVaultPut(uuid, k, v).isEmpty();
    }

    public static String vaultGet(String uuid, String k) {
        String v = Vpnlib.phoVaultGet(uuid, k);
        return v == null ? "" : v;
    }

    public static void vaultClear(String uuid) {
        Vpnlib.phoVaultClear(uuid);
    }

    private static void deliver(Callback cb, JSONObject resp, Exception err) {
        MAIN.post(() -> cb.onResult(resp, err));
    }
}
