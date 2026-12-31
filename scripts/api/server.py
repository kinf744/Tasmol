#!/usr/bin/env python3
"""Stivaros activation API (compat EPHANG VPN)."""
import json, os, re, sqlite3, sys, threading, time, collections, hashlib
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs


def _sha256(s):
    return hashlib.sha256(s.encode()).hexdigest()


def _read_tz_offset():
    try:
        p = Path("/opt/stivaros/tz_offset")
        if p.exists():
            s = p.read_text().strip()
            if re.match(r'^-?[0-9]+$', s):
                return int(s)
    except Exception:
        pass
    return 0

DB_PATH = os.environ.get("STIVAROS_DB", "/opt/stivaros/stivaros.db")

# ── Rate limiting (anti brute-force du code d'activation) ─────────────────
# Registre en mémoire : quota par IP sur une fenêtre glissante, et
# verrouillage par téléphone après trop d'échecs d'activation (le code à
# 6 chiffres n'a que 10^6 combinaisons : sans verrou, un brute-force est
# réaliste). threading.Lock : ThreadingHTTPServer est multi-threads.
_RL_LOCK = threading.Lock()
_RL_HITS = collections.defaultdict(collections.deque)  # ip -> timestamps
_RL_FAILS = collections.defaultdict(list)              # phone -> timestamps d'échecs
RL_WINDOW = 60.0      # fenêtre glissante (s)
RL_MAX_HITS = 60      # requêtes max par IP et par fenêtre
RL_FAIL_MAX = 5       # échecs d'activation avant verrouillage
RL_FAIL_LOCK = 900.0  # verrou de 15 min après RL_FAIL_MAX échecs


def _client_ip(handler):
    xff = handler.headers.get("X-Forwarded-For", "")
    return (xff.split(",")[0].strip() if xff else handler.client_address[0])


def rate_limit_hit(ip):
    now = time.time()
    with _RL_LOCK:
        q = _RL_HITS[ip]
        while q and now - q[0] > RL_WINDOW:
            q.popleft()
        if len(q) >= RL_MAX_HITS:
            return True
        q.append(now)
        return False


def activation_locked(phone):
    now = time.time()
    with _RL_LOCK:
        fails = [t for t in _RL_FAILS.get(phone, []) if now - t < RL_FAIL_LOCK]
        _RL_FAILS[phone] = fails
        return len(fails) >= RL_FAIL_MAX


def activation_fail(phone):
    now = time.time()
    with _RL_LOCK:
        fails = [t for t in _RL_FAILS.get(phone, []) if now - t < RL_FAIL_LOCK]
        fails.append(now)
        _RL_FAILS[phone] = fails


def activation_success(phone):
    with _RL_LOCK:
        _RL_FAILS.pop(phone, None)

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uuid TEXT UNIQUE NOT NULL,
            phone TEXT NOT NULL,
            name TEXT DEFAULT '',
            activation_code TEXT NOT NULL,
            device_install_id TEXT DEFAULT '',
            allowed_uuids TEXT DEFAULT '',
            app_version TEXT DEFAULT '',
            created_at TEXT DEFAULT (datetime('now')),
            expires_at TEXT,
            active INTEGER DEFAULT 1,
            quota_mb INTEGER DEFAULT 0,
            bytes_used INTEGER DEFAULT 0,
            multi_device INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS vpn_configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            server_address TEXT,
            server_port INTEGER DEFAULT 443,
            protocol TEXT DEFAULT 'vless',
            transport TEXT DEFAULT 'xhttp',
            tls INTEGER DEFAULT 1,
            sni TEXT, host TEXT DEFAULT '',
            isp TEXT DEFAULT '', mode TEXT DEFAULT '', flow TEXT DEFAULT '',
            tier TEXT DEFAULT '150',
            xray_uuid TEXT DEFAULT '',
            zivpn_password TEXT DEFAULT '', zivpn_port INTEGER DEFAULT 5667,
            port_range TEXT DEFAULT '',
            nameserver TEXT DEFAULT '', slowdns_pubkey TEXT DEFAULT '',
            ssh_user TEXT DEFAULT '', ssh_pass TEXT DEFAULT '',
            ssh_payload TEXT DEFAULT '',
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS devices (
            uuid TEXT PRIMARY KEY,
            proof_sha TEXT NOT NULL DEFAULT '',
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS crash_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uuid TEXT NOT NULL,
            platform TEXT NOT NULL,          -- 'android' or 'go'
            app_version TEXT,
            android_version TEXT,
            device_model TEXT,
            crash_type TEXT,                  -- 'crash', 'anr', 'disconnect', 'error', 'exception'
            crash_message TEXT,
            stack_trace TEXT,
            thread_name TEXT,
            timestamp INTEGER NOT NULL,
            received_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (uuid) REFERENCES users(uuid)
        );
        CREATE INDEX IF NOT EXISTS idx_crash_uuid ON crash_reports(uuid);
        CREATE INDEX IF NOT EXISTS idx_crash_timestamp ON crash_reports(timestamp);
    """)
    for col, ddl in [("nameserver", "TEXT DEFAULT ''"), ("slowdns_pubkey", "TEXT DEFAULT ''"),
                     ("ssh_user", "TEXT DEFAULT ''"), ("ssh_pass", "TEXT DEFAULT ''"),
                     ("host", "TEXT DEFAULT ''"), ("port_range", "TEXT DEFAULT ''"),
                     ("path", "TEXT DEFAULT ''"), ("ssh_payload", "TEXT DEFAULT ''"),
                     ("quota_mb", "INTEGER DEFAULT 0"), ("bytes_used", "INTEGER DEFAULT 0"),
                     ("allowed_uuids", "TEXT DEFAULT ''")]:
        # quota_mb/bytes_used/allowed_uuids ciblent la table users
        table = "users" if col in ("quota_mb", "bytes_used", "allowed_uuids") else "vpn_configs"
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        except Exception:
            pass
    # Migration: les rows zivpn héritées pointaient vers l'ancienne
    # instance partagée (:5667, DNAT 6000-19999). L'instance dédiée
    # stivaros écoute :5668 avec DNAT 34000-49999.
    conn.execute(
        "UPDATE vpn_configs SET server_port = 5668, port_range = ?"
        " WHERE mode = 'zivpn'"
        "   AND port_range != ?",
        ("34000-37999,38000-41999,42000-45999,46000-49999",
         "34000-37999,38000-41999,42000-45999,46000-49999"))

    # Verrou d'appareil : multi_device (0 = mono, activable/joignable
    # uniquement depuis l'UUID qui a activé le compte ; 1 = tout appareil).
    # Les comptes créés AVANT l'introduction du verrou passent en mode
    # multi-appareils : personne ne se retrouve verrouillé hors de son
    # appareil du jour au lendemain ; bascule possible depuis le menu
    # Appareils (menu principal, rubrique "Appareils & verrou UUID").
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    if "multi_device" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN multi_device INTEGER NOT NULL DEFAULT 0")
        conn.execute("UPDATE users SET multi_device = 1")

    conn.commit()
    conn.close()

def find_users(identifier):
    """TOUTes les lignes correspondant à un identifiant (uuid du compte,
    uuid d'appareil lié, ou téléphone). Un appareil lié à plusieurs comptes
    (réactivations successives) faisait gagner une ligne arbitraire : le
    serveur concatène les trois recherches et laisse le contrôle de code
    choisir la bonne (cf. _authorized_user).

    Pour un compte multi-appareils, device_install_id est une LISTE
    d'UUID séparés par des virgules : le LIKE avec délimiteurs de part
    et d'autre retrouve toute ligne dont l'appareil présenté en fait
    partie, qu'il soit le dernier activé ou non."""
    ident = (identifier or "").strip()
    conn = get_db()
    rows = list(conn.execute(
        "SELECT * FROM users WHERE uuid = ? OR device_install_id = ? OR phone = ? OR allowed_uuids = ?",
        (ident, ident, ident, ident)).fetchall())
    if ident and len(ident) <= 64 and "%" not in ident and "_" not in ident:
        rows += conn.execute(
            "SELECT * FROM users WHERE (',' || device_install_id || ',') LIKE ?",
            ("%,%" + ident + ",%",)).fetchall()
        rows += conn.execute(
            "SELECT * FROM users WHERE (',' || allowed_uuids || ',') LIKE ?",
            ("%,%" + ident + ",%",)).fetchall()
    rows = [dict(r) for r in rows]
    seen, out = set(), []
    for r in rows:
        if r["id"] not in seen:
            seen.add(r["id"])
            out.append(r)
    conn.close()
    return out

def find_user(identifier):
    users = find_users(identifier)
    return users[0] if users else None

class APIHandler(BaseHTTPRequestHandler):
    def _send(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return {}
        if length <= 0 or length > 65536:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except Exception:
            return {}

    def _authorized_user(self, uuid, code):
        if not uuid or not code:
            return None, ({"success": False, "message": "Missing uuid/code"}, 400)
        # Un identifiant peut correspondre à plusieurs comptes (un appareil
        # réactivé sur un autre compte, numéro partagé…) : on retient la
        # ligne dont le code correspond, pas "la première trouvée", tout en
        # préservant les statuts d'erreur distincts (404 / 403 / code).
        rows = find_users(uuid)
        if not rows:
            return None, ({"success": False, "message": "User not found or inactive"}, 404)
        user = None
        has_active = False
        for cand in rows:
            if not cand["active"]:
                continue
            has_active = True
            if cand["activation_code"] == code:
                user = cand
                break
        if user is None:
            if not has_active:
                return None, ({"success": False, "message": "User not found or inactive"}, 404)
            return None, ({"success": False, "message": "Invalid activation code"}, 403)
        # Verrou d'appareil (mono) : l'identifiant présenté DOIT être un
        # UUID de la liste des appareils autorisés. Un accès par téléphone —
        # même avec le bon code d'activation — est refusé, exactement comme à
        # l'activation.
        if not user["multi_device"]:
            bound_list = [d.strip().lower()
                          for d in (user["device_install_id"] or "").split(",") if d.strip()]
            allowed_list = [d.strip().lower()
                            for d in (user.get("allowed_uuids") or "").split(",") if d.strip()]
            bound_list.extend(allowed_list)
            if not bound_list:
                return None, ({"success": False,
                               "message": "Compte mono-appareil sans appareil lié ni UUID autorisé"}, 403)
            if uuid.strip().lower() not in bound_list:
                return None, ({"success": False,
                               "message": "Compte verrouillé sur un autre appareil"}, 403)
        exp = user["expires_at"]
        if exp and datetime.fromisoformat(exp) < datetime.now():
            return None, ({"success": False, "message": "Subscription expired"}, 403)
        return user, None

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Activation-Code")
        self.end_headers()

    def do_GET(self):
        # Quota par IP commun à toutes les routes (check périodique des
        # clients = 1 req/30 s ; configs sur ouverture d'écran).
        if rate_limit_hit(_client_ip(self)):
            return self._send({"success": False, "message": "Too many requests, retry later"}, 429)
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        params = parse_qs(parsed.query)

        if path == "/api/v1/devices/check":
            device_id = params.get("device_id", [None])[0]
            if not device_id:
                return self._send({"activated": False, "message": "Missing device_id"}, 400)
            # Preuve d'appareil : un uuid volé depuis un autre matériel
            # échoue ici aussi. Les uuid hérités sans preuve épinglée
            # (anciens clients) restent acceptés (compat).
            conn = get_db()
            drow = conn.execute(
                "SELECT proof_sha FROM devices WHERE uuid = ?", (device_id.lower(),)).fetchone()
            conn.close()
            if drow and drow["proof_sha"]:
                p = (params.get("proof", [""])[0] or "").strip()
                if not p or _sha256(p) != drow["proof_sha"]:
                    return self._send({"activated": False,
                                       "message": "Appareil non autorisé (preuve invalide)"}, 403)
            user = find_user(device_id)
            if user and user["active"]:
                exp = user["expires_at"]
                if exp and datetime.fromisoformat(exp) < datetime.now():
                    return self._send({"activated": False, "message": "Subscription expired"}, 403)
                # Objet account complet (quota) pour l'onglet PROFILS de
                # Borum VPN : quota_mb<=0 => illimite (semantique quota.py).
                qmb = user["quota_mb"] if "quota_mb" in user.keys() else 0
                used = user["bytes_used"] if "bytes_used" in user.keys() else 0
                limit = max(0, qmb or 0) * 1048576
                account = {
                    "active": 1, "name": user["name"], "phone": user["phone"],
                    "expires_at": user["expires_at"],
                    "unlimited": (qmb or 0) <= 0,
                    "data_limit_bytes": limit,
                    "data_remaining_bytes": max(0, limit - (used or 0)),
                    "data_used_bytes": used or 0,
                }
                return self._send({"activated": True, "phone": user["phone"],
                                   "name": user["name"], "expires_at": user["expires_at"],
                                   "server_time": datetime.utcnow().isoformat(),
                                   "tz_offset": _read_tz_offset(),
                                   "account": account,
                                   "message": "Device is active"})
            return self._send({"activated": False, "message": "Device not found or inactive"}, 404)

        if path == "/api/v1/server/time":
            return self._send({"server_time": datetime.utcnow().isoformat(),
                               "tz_offset": _read_tz_offset()})

        if path == "/api/v1/user/configs":
            user, err = self._authorized_user(params.get("uuid", [""])[0],
                                              params.get("code", [""])[0])
            if err:
                return self._send(*err)
            conn = get_db()
            rows = conn.execute(
                "SELECT * FROM vpn_configs WHERE user_id = ? ORDER BY tier DESC, mode ASC, id ASC",
                (user["id"],)).fetchall()
            conn.close()
            configs, seen = [], set()
            # Round-robin par famille : plusieurs configs sshslowdns (resp.
            # v2raydns) DOIVENT être servies avec des labels distincts,
            # l'app les combine ensuite en round-robin à 2 profils.
            mode_total = {}
            for c in rows:
                m = c["mode"] or "xray"
                mode_total[m] = mode_total.get(m, 0) + 1
            mode_rank = {}
            for cfg in rows:
                mode = cfg["mode"] or cfg["protocol"] or "xray"
                isp = cfg["isp"] or ""
                tier = cfg["tier"] or "150"
                if mode == "zivpn":
                    label = "Camtel UDP"
                elif mode == "v2raydns":
                    label = "V2Ray + SlowDNS"
                elif mode == "sshslowdns":
                    label = "SSH + SlowDNS"
                elif mode == "wgslowdns":
                    label = "WireGuard + SlowDNS"
                elif mode == "xray" and isp == "orange":
                    label = "Orange Illimité"
                elif isp == "mtn" and tier == "150":
                    label = "MTN 150Mo"
                elif isp == "mtn" and tier == "100":
                    label = "MTN 100Mo"
                elif mode == "xray" and isp == "":
                    label = f"XRAY {tier}Mo"
                elif mode == "orange_fast":
                    label = "Orange Fast"
                elif mode == "orange_fast2":
                    label = "Orange Fast 2"
                elif mode == "orange_fast3":
                    label = "Orange Fast 3"
                elif mode == "orange_fast4":
                    label = "Orange Fast 4 D"
                elif mode == "orange_fast5":
                    label = "Orange Fast 5 S"
                elif mode == "orange_vip":
                    label = "Orange VIP"
                elif mode == "mtn_unlimited":
                    label = "MTN Illimité"
                else:
                    continue
                if mode in ("sshslowdns", "v2raydns") and mode_total.get(mode, 0) > 1:
                    mode_rank[mode] = mode_rank.get(mode, 0) + 1
                    label = f"{label} {mode_rank[mode]}"
                if label in seen:
                    continue
                seen.add(label)
                entry = {
                    "label": label, "address": cfg["server_address"],
                    "port": cfg["server_port"], "protocol": cfg["protocol"],
                    "transport": cfg["transport"], "tls": bool(cfg["tls"]),
                    "sni": cfg["sni"], "host": cfg["host"] or cfg["server_address"],
                    "flow": cfg["flow"] or "", "tier": tier, "mode": mode, "isp": isp,
                    "xray_uuid": cfg["xray_uuid"] or "",
                    "path": cfg["path"] or "",
                    "config_id": cfg["id"],
                }
                if mode == "zivpn":
                    entry["zivpn_password"] = cfg["zivpn_password"] or ""
                    entry["port_range"] = cfg["port_range"] or \
                        "34000-37999,38000-41999,42000-45999,46000-49999"
                if mode == "wgslowdns":
                    # Les clés WireGuard : servies dans le champ wg_keys
                    # (JSON string) — l'app les parse dans advanced.wg_*.
                    try:
                        wgk = cfg["wg_keys"] or ""
                        if wgk:
                            wg_obj = json.loads(wgk)
                            entry["wg_secret_key"] = wg_obj.get("wg_secret_key", "")
                            entry["wg_peer_public_key"] = wg_obj.get("wg_peer_public_key", "")
                            entry["wg_pre_shared_key"] = wg_obj.get("wg_pre_shared_key", "")
                            entry["wg_address"] = wg_obj.get("wg_address", "10.66.66.2/32")
                            entry["wg_peer_endpoint"] = wg_obj.get("wg_peer_endpoint", "")
                            entry["wg_allowed_ips"] = wg_obj.get("wg_allowed_ips", "0.0.0.0/0,::/0")
                            entry["wg_mtu"] = wg_obj.get("wg_mtu", 1420)
                            entry["wg_keep_alive"] = wg_obj.get("wg_keep_alive", 25)
                            entry["wg_no_kernel_tun"] = wg_obj.get("wg_no_kernel_tun", True)
                            entry["wg_remote_dns"] = wg_obj.get("wg_remote_dns", "1.1.1.1,8.8.8.8")
                    except Exception:
                        pass
                if mode in ("v2raydns", "sshslowdns", "orange_fast3", "orange_fast4", "orange_fast5") or cfg["protocol"] == "ssh" or cfg["isp"] == "mtn":
                    entry["nameserver"] = cfg["nameserver"] or ""
                    entry["slowdns_pubkey"] = cfg["slowdns_pubkey"] or ""
                    entry["ssh_user"] = cfg["ssh_user"] or ""
                    entry["ssh_pass"] = cfg["ssh_pass"] or ""
                    entry["ssh_payload"] = cfg["ssh_payload"] or ""
                configs.append(entry)
            return self._send({"success": True, "configs": configs})

        if path == "/api/v1/status":
            conn = get_db()
            count = conn.execute("SELECT COUNT(*) AS c FROM users WHERE active=1").fetchone()["c"]
            conn.close()
            return self._send({"status": "ok", "active_users": count})

        if path == "/api/v1/tunnel/stats":
            # Récupérer les stats de trafic depuis le manager Go
            # Le manager Go expose les stats via un fichier JSON ou socket
            # Pour l'instant, on lit depuis la DB (bytes_used par user)
            conn = get_db()
            rows = conn.execute("""
                SELECT u.id, u.phone, u.name, u.bytes_used, u.quota_mb, u.multi_device
                FROM users u WHERE u.active=1
            """).fetchall()
            conn.close()
            users = []
            total_up = 0
            total_down = 0
            for r in rows:
                used = r["bytes_used"] or 0
                limit = max(0, (r["quota_mb"] or 0)) * 1048576
                users.append({
                    "id": r["id"],
                    "phone": r["phone"],
                    "name": r["name"],
                    "bytes_used": used,
                    "quota_mb": r["quota_mb"] or 0,
                    "quota_bytes": limit,
                    "multi_device": r["multi_device"],
                    "unlimited": (r["quota_mb"] or 0) <= 0,
                })
                total_up += 0  # TODO: séparer up/down
                total_down += used
            return self._send({"success": True, "users": users, "total_up": total_up, "total_down": total_down})

        return self._send({"error": "Not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")

        if path == "/api/v1/devices/register":
            if rate_limit_hit(_client_ip(self)):
                return self._send({"success": False, "message": "Too many requests, retry later"}, 429)
            body = self._read_body()
            uuid = str(body.get("device_install_id") or body.get("uuid", "")).strip()[:64]
            phone = str(body.get("phone_number", ""))[:20].strip()
            code = str(body.get("activation_code", ""))[:10]
            if not uuid or not phone or not code:
                return self._send({"success": False, "message": "Missing required fields"}, 400)
            # Brute-force du code à 6 chiffres : verrou par téléphone.
            if activation_locked(phone):
                return self._send({"success": False,
                                   "message": "Too many failed attempts, retry in 15 minutes"}, 429)
            conn = get_db()
            user = conn.execute("SELECT * FROM users WHERE uuid = ?", (uuid,)).fetchone()
            if not user:
                user = conn.execute("SELECT * FROM users WHERE phone = ?", (phone,)).fetchone()
            if not user:
                conn.close()
                return self._send({"success": False,
                                   "message": "Device not registered. Contact admin."}, 404)
            if user["activation_code"] != code:
                conn.close()
                activation_fail(phone)
                return self._send({"success": False, "message": "Invalid activation code"}, 403)
            if not user["active"]:
                conn.close()
                return self._send({"success": False, "message": "Device is disabled"}, 403)
            exp = user["expires_at"]
            if exp and datetime.fromisoformat(exp) < datetime.now():
                conn.close()
                return self._send({"success": False, "message": "Subscription expired"}, 403)
            # Verrou d'appareil — strict, même si numéro + code sont corrects.
            # multi_device = 1 : tout appareil accepté, et AJOUTÉ à la liste
            #   des appareils connus du compte (en écraser l'existant rendrait
            #   invisible à find_user tout appareil activé précédemment :
            #   "Invalid activation code" au fetch pour les autres appareils
            #   du même compte).
            # multi_device = 0 : seul l'UUID lié au compte peut activer ;
            #   - aucun appareil lié : PREMIÈRE activation = verrouillage sur
            #     cet appareil (elle "gomme" le défaut "aucune restriction");
            #   - appareil lié différent de celui présenté : refus ferme.
            new_iid = uuid
            if not user["multi_device"]:
                bound_list = [d.strip().lower()
                              for d in (user["device_install_id"] or "").split(",") if d.strip()]
                if bound_list and uuid.lower() not in bound_list:
                    conn.close()
                    return self._send({"success": False,
                                       "message": "Ce compte est verrouillé sur un autre appareil "
                                                  "(UUID différent). Demandez à l'administrateur de "
                                                  "réinitialiser l'appareil lié ou de passer ce "
                                                  "compte en multi-appareils."},
                                      403)
            else:
                known = [d.strip() for d in (user["device_install_id"] or "").split(",") if d.strip()]
                if uuid.lower() not in [d.lower() for d in known]:
                    known.append(uuid)
                new_iid = ",".join(known)
                if len(new_iid) > 2000:
                    conn.close()
                    return self._send({"success": False,
                                       "message": "Trop d'appareils liés à ce compte"}, 403)
            # ── Preuve d'appareil (anti-clonage d'UUID) ────────────────────
            # proof = HMAC-SHA256(SHA-256(ANDROID_ID), uuid) calculée par
            # l'app. Épinglée (SHA-256) au premier contact ; toute
            # réutilisation de l'uuid depuis un autre matériel présente une
            # preuve différente → refus ferme. Les uuid hérités sans preuve
            # restent acceptés (compat anciens clients) mais se font
            # épingler au premier register avec preuve.
            proof = str(body.get("device_proof", "")).strip()[:128]
            proof_sha = _sha256(proof) if proof else ""
            drow = conn.execute(
                "SELECT proof_sha FROM devices WHERE uuid = ?", (uuid.lower(),)).fetchone()
            if drow:
                if drow["proof_sha"] and proof_sha and drow["proof_sha"] != proof_sha:
                    conn.close()
                    activation_fail(phone)
                    return self._send({"success": False,
                                       "message": "UUID cloné refusé : preuve d'appareil "
                                                  "différente (autre matériel)"},
                                      403)
                if drow["proof_sha"] and not proof_sha:
                    conn.close()
                    activation_fail(phone)
                    return self._send({"success": False,
                                       "message": "Mise à jour de l'application requise "
                                                  "(preuve d'appareil manquante)"},
                                      403)
                if not drow["proof_sha"] and proof_sha:
                    conn.execute("UPDATE devices SET proof_sha = ? WHERE uuid = ?",
                                 (proof_sha, uuid.lower()))
            else:
                conn.execute("INSERT INTO devices (uuid, proof_sha) VALUES (?, ?)",
                             (uuid.lower(), proof_sha))
            conn.execute("UPDATE users SET device_install_id=?, app_version=? WHERE id=?",
                         (new_iid, str(body.get("app_version", ""))[:20], user["id"]))
            conn.commit()
            conn.close()
            activation_success(phone)
            return self._send({"success": True, "message": "Device activated successfully",
                               "phone": phone, "expires_at": exp,
                               "device_mode": "multi" if user["multi_device"] else "mono"})

        if path == "/api/v1/usage/report":
            # Recevoir le rapport d'usage depuis l'app Android
            # Body: {uuid, bytes_up, bytes_down, timestamp}
            body = self._read_body()
            uuid = str(body.get("uuid", "")).strip()
            try:
                bytes_up = int(body.get("bytes_up", 0))
                bytes_down = int(body.get("bytes_down", 0))
            except (TypeError, ValueError):
                return self._send({"success": False, "message": "Invalid numeric fields"}, 400)
            if not uuid or (bytes_up == 0 and bytes_down == 0):
                return self._send({"success": False, "message": "Missing fields"}, 400)
            conn = get_db()
            # Mettre à jour bytes_used pour l'utilisateur correspondant à l'UUID
            conn.execute("""
                UPDATE users SET bytes_used = COALESCE(bytes_used, 0) + ?
                WHERE uuid = ? AND active = 1
            """, (bytes_down, uuid))  # On compte le download comme usage principal
            conn.commit()
            conn.close()
            return self._send({"success": True})

        if path == "/api/v1/crash/report":
            # Recevoir un rapport de crash depuis l'app Android ou le backend Go
            # Body: {uuid, platform, app_version, android_version, device_model, 
            #        crash_type, crash_message, stack_trace, thread_name, timestamp}
            body = self._read_body()
            uuid = str(body.get("uuid", "")).strip()
            platform = str(body.get("platform", "")).strip()
            app_version = str(body.get("app_version", "")).strip()
            android_version = str(body.get("android_version", "")).strip()
            device_model = str(body.get("device_model", "")).strip()
            crash_type = str(body.get("crash_type", "")).strip()
            crash_message = str(body.get("crash_message", "")).strip()
            stack_trace = str(body.get("stack_trace", "")).strip()
            thread_name = str(body.get("thread_name", "")).strip()
            try:
                timestamp = int(body.get("timestamp", 0))
            except (TypeError, ValueError):
                return self._send({"success": False, "message": "Invalid timestamp"}, 400)
            
            if not uuid or not platform or not crash_type or not crash_message or timestamp == 0:
                return self._send({"success": False, "message": "Missing required fields"}, 400)
            
            conn = get_db()
            conn.execute("""
                INSERT INTO crash_reports (uuid, platform, app_version, android_version, device_model,
                    crash_type, crash_message, stack_trace, thread_name, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (uuid, platform, app_version, android_version, device_model,
                  crash_type, crash_message, stack_trace, thread_name, timestamp))
            conn.commit()
            conn.close()
            return self._send({"success": True})

        return self._send({"error": "Not found"}, 404)

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s %s\n" %
                         (self.log_date_time_string(), self.client_address[0], fmt % args))

if __name__ == "__main__":
    import ssl, threading

    init_db()
    port = int(os.environ.get("STIVAROS_PORT", 8080))
    tls_port = int(os.environ.get("STIVAROS_TLS_PORT", 9443))
    cert = os.environ.get("STIVAROS_TLS_CERT", "/opt/stivaros/api/api.crt")
    key = os.environ.get("STIVAROS_TLS_KEY", "/opt/stivaros/api/api.key")

    httpd = ThreadingHTTPServer(("0.0.0.0", port), APIHandler)
    print(f"[stivaros-api] HTTP on 0.0.0.0:{port}")

    if os.path.exists(cert) and os.path.exists(key):
        try:
            tlsd = ThreadingHTTPServer(("127.0.0.1", tls_port), APIHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            tlsd.socket = ctx.wrap_socket(tlsd.socket, server_side=True)
            threading.Thread(target=tlsd.serve_forever, daemon=True).start()
            print(f"[stivaros-api] HTTPS on 127.0.0.1:{tls_port} (HAProxy SNI backend)")
        except OSError as e:
            print(f"[stivaros-api] WARNING: Could not start HTTPS on {tls_port}: {e}")

    httpd.serve_forever()
