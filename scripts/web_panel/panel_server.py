#!/usr/bin/env python3
"""
Borum VPN / Stivaros — Panneau Web d'administration.

Serveur HTTP autonome (bibliothèque standard uniquement) exposant :
  - une interface administrateur (comptes, configurations, revendeurs,
    quotas, hosts, tunnels, appareils, journal) ;
  - une interface revendeur (clients créés par le revendeur, quotas,
    familles de configurations autorisées) ;
  - une API JSON authentifiée par sessions persistées en SQLite.

Le panneau partage la base /opt/stivaros/stivaros.db avec stivaros.sh et
l'API d'activation. Toute création/suppression de configuration resynchronise
Xray, V2Ray et ZIVPN via stivaros.sh --sync-only (ou stivaros-sync).
"""

import argparse
import collections
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import socket
import sqlite3
import ssl
import string
import subprocess
import sys
import threading
import time
import traceback
import uuid
from datetime import date, datetime, timedelta
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# ── Chemins & environnement ─────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
ADMIN_DIR = os.path.join(BASE_DIR, "admin")
RESELLER_DIR = os.path.join(BASE_DIR, "reseller")
PUBLIC_DIR = os.path.join(BASE_DIR, "public")
CREDENTIALS_FILE = os.path.join(BASE_DIR, "admin_credentials.txt")

INSTALL_DIR = os.environ.get("STIVAROS_DIR", "/opt/stivaros")
STIVAROS_DB = os.environ.get("STIVAROS_DB", os.path.join(INSTALL_DIR, "stivaros.db"))
PANEL_DB = os.environ.get("STIVAROS_PANEL_DB", os.path.join(INSTALL_DIR, "web_panel.db"))
SLOWDNS_DIR = os.environ.get("STIVAROS_SLOWDNS_DIR", "/etc/slowdns")
SYNC_DISABLED = os.environ.get("STIVAROS_DISABLE_SYNC", "") == "1"
LINUX_DISABLED = os.environ.get("STIVAROS_DISABLE_LINUX", "") == "1"

# ── Constantes alignées sur stivaros.sh ─────────────────────────────────────
ORANGE_ADDR = "reprise.orange-business.com"
ORANGE_PATH = "/vless-xhttp"
ORANGE_FAST_ADDR = "172.217.112.4"
ORANGE_FAST_SNI = "crashlyticsreports-pa.googleapis.com"
ORANGE_FAST_PATH = "/@kighmu"
ORANGE_FAST_UUID = "aaaa0000-1111-4222-8333-444455556666"
ORANGE_FAST2_ADDR = "172.217.112.4"
ORANGE_FAST2_SNI = "crashlyticsreports-pa.googleapis.com"
ORANGE_FAST2_PATH = "/@kighmu"
ORANGE_FAST2_UUID = "aaaa0000-1111-4222-8333-444455556666"
ORANGE_FAST3_ADDR = "99.86.91.72"
ORANGE_FAST3_PORT = 80
ORANGE_FAST3_USER = "prop"
ORANGE_FAST3_PASS = "prop"
ORANGE_FAST3_PATH = "/tieme"
ORANGE_FAST3_UUID = "aaaa0000-1111-4222-8333-444455556667"
ORANGE_FAST3_PAYLOAD_DEFAULT = (
    "GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;"
    "www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;"
    "n41-06-05.opera-mini.net[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]"
    "FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;"
    "www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net"
    "[crlf]Host: [host][crlf][crlf]GET / HTTP/1.1[crlf]Host: sg.ukgamehub.org[crlf]"
    "Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]"
    "Connection: Upgrade[crlf]User-agent:[ua][crlf][crlf]"
)
ORANGE_FAST4_ADDR = "99.86.91.72"
ORANGE_FAST4_PORT = 80
ORANGE_FAST4_PATH = "/tieme"
ORANGE_FAST4_UUID = "aaaa0000-1111-4222-8333-444455556668"
ORANGE_FAST4_PAYLOAD_DEFAULT = ORANGE_FAST3_PAYLOAD_DEFAULT
ORANGE_FAST5_ADDR = "vlo4.kingom.ggff.net"
ORANGE_FAST5_PORT = 80
ORANGE_FAST5_PATH = "/tieme"
ORANGE_FAST5_UUID = "aaaa0000-1111-4222-8333-44445555666a"
# Payload Orange Fast 5 S : jamais altéré, seuls les jetons sont convertis côté client.
ORANGE_FAST5_PAYLOAD_DEFAULT = (
    "GET / HTTP/1.1[crlf]FoxNews.com[crlf]Host: m.batch.com[crlf][crlf]"
    "X / HTTP/1.1[crlf]bing.com[crlf]Host: [host][crlf][crlf]"
    "GET /tieme HTTP/1.1[crlf]Host: loi.bhumbon.com[crlf]"
    "Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]"
    "Connection: Upgrade[crlf]User-agent:[crlf][crlf]"
)
MTN_UNLIMITED_ADDR = "findschoolnews.blogspot.com"
MTN_UNLIMITED_SNI = "findschoolnews.blogspot.com"
MTN_UNLIMITED_PATH = "/@kighmu"
MTN_UNLIMITED_UUID = "aaaa0000-1111-4222-8333-444455556666"
ZIVPN_PORT = 5668
ZIVPN_RANGES = "34000-37999,38000-41999,42000-45999,46000-49999"
V2RAY_PORT = 5402

# Familles proposées par le panneau. Chaque famille crée `count` configs.
FAMILIES = collections.OrderedDict([
    ("mtn500", {"label": "MTN 500Mo", "desc": "VLESS WS TLS — mtnplay.com (tier 150)", "count": 1, "group": "MTN"}),
    ("mtn150", {"label": "MTN 150Mo", "desc": "VLESS WS TLS — yamo.mtn.cm (tier 100)", "count": 1, "group": "MTN"}),
    ("orange", {"label": "Orange Illimité", "desc": "VLESS XHTTP TLS — host XHTTP administrable", "count": 1, "group": "Orange"}),
    ("orange_fast", {"label": "Orange Fast", "desc": "VLESS WS TLS — host dédié", "count": 1, "group": "Orange"}),
    ("orange_fast2", {"label": "Orange Fast 2", "desc": "VLESS WS TLS — host dédié", "count": 1, "group": "Orange"}),
    ("orange_fast3", {"label": "Orange Fast 3", "desc": "SSH + payload (partagé)", "count": 1, "group": "Orange"}),
    ("orange_fast4", {"label": "Orange Fast 4 D", "desc": "SSH + payload (partagé)", "count": 1, "group": "Orange"}),
    ("orange_fast5", {"label": "Orange Fast 5 S", "desc": "SSH :80 — identifiants uniques par compte", "count": 1, "group": "Orange"}),
    ("mtn_unlimited", {"label": "MTN Illimité", "desc": "VLESS WS TLS — host administrable", "count": 1, "group": "MTN"}),
    ("zivpn", {"label": "ZIVPN — Camtel UDP", "desc": "2 profils UDP (tiers 150/100)", "count": 2, "group": "Autres"}),
    ("sshslowdns", {"label": "SSH + SlowDNS", "desc": "2 profils dnstt NS4 → SSH", "count": 2, "group": "Autres"}),
    ("v2raydns", {"label": "V2Ray + SlowDNS", "desc": "2 profils dnstt NV4 → V2Ray", "count": 2, "group": "Autres"}),
])

FAMILY_ALIASES = {
    "xray": ["mtn500", "mtn150", "orange"],
    "mtn": ["mtn500", "mtn150"],
}

TUNNEL_DEFS = collections.OrderedDict([
    ("xray", {"label": "Xray (VLESS/XHTTP/WS)", "services": ["xray"], "port": 443,
              "ensure": "xray", "desc": "Port 443 — Xray + HAProxy SNI"}),
    ("zivpn", {"label": "ZIVPN (Camtel UDP)", "services": ["stivaros-zivpn"], "port": ZIVPN_PORT,
               "ensure": "zivpn", "desc": "UDP 5668 — plages 34000-49999"}),
    ("v2ray", {"label": "V2Ray", "services": ["stivaros-v2ray"], "port": V2RAY_PORT,
               "ensure": "v2ray", "desc": "Loopback 5402 — cible de V2Ray+SlowDNS"}),
    ("slowdns", {"label": "SlowDNS (dnstt + dnsdist)",
                 "services": ["slowdns-ns4", "slowdns-nv4", "dnsdist"], "port": 5300,
                 "ensure": "slowdns", "desc": "NS4/NV4 dnstt + dnsdist :5300"}),
    ("ssh", {"label": "SSH", "services": ["ssh", "sshd"], "port": 22,
             "ensure": "ssh", "desc": "Serveur OpenSSH"}),
])

# ── Exceptions & utilitaires ────────────────────────────────────────────────
class PanelError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _connect(path, readonly=False):
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=8000")
    if not readonly:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass
    return conn


def panel_db():
    return _connect(PANEL_DB)


def stivaros_db():
    if not os.path.exists(STIVAROS_DB):
        raise PanelError(500, "Base stivaros.db indisponible")
    return _connect(STIVAROS_DB)


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def read_tz_offset():
    try:
        with open(os.path.join(INSTALL_DIR, "tz_offset")) as f:
            s = f.read().strip()
            if re.match(r"^-?[0-9]+$", s):
                return int(s)
    except Exception:
        pass
    return 0


def compute_expires(account_type, duration):
    duration = int(duration)
    off = read_tz_offset()
    if account_type == "heures":
        dt = datetime.utcnow() + timedelta(hours=duration)
        if off:
            dt = dt + timedelta(hours=off)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    dt = datetime.utcnow() + timedelta(days=duration)
    if off:
        dt = dt + timedelta(hours=off)
    return dt.strftime("%Y-%m-%d")


def parse_date_value(value):
    """Retourne un datetime depuis 'YYYY-MM-DD' ou 'YYYY-MM-DD HH:MM:SS'."""
    if not value:
        return None
    s = str(value).strip()
    try:
        return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        pass
    try:
        return datetime.strptime(s[:10], "%Y-%m-%d")
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return None


def expires_is_future(value):
    dt = parse_date_value(value)
    if dt is None:
        return True
    now = datetime.now()
    if len(str(value).strip()) <= 10:
        return dt.date() >= now.date()
    return dt >= now


def fmt_bytes(n):
    try:
        n = float(n or 0)
    except Exception:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(n) < 1024.0 or unit == "PB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{n:.1f} PB"


def valid_phone(p):
    return bool(re.match(r"^[+]?[0-9]{8,15}$", str(p or "")))


def valid_uuid(u):
    return bool(re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", str(u or "")))


def valid_name(n):
    return bool(re.match(r"^[A-Za-z0-9._ -]{1,48}$", str(n or "")))


def valid_domain(d):
    return bool(re.match(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$", str(d or ""))) and ".." not in str(d or "")


def valid_username(u):
    return bool(re.match(r"^[A-Za-z0-9._-]{3,32}$", str(u or "")))


def parse_quota_mb(data):
    """Extrait quota_mb depuis quota_mb ou quota_gb (float accepté)."""
    if data.get("quota_mb") is not None and data.get("quota_mb") != "":
        try:
            q = int(float(data.get("quota_mb")))
        except Exception:
            raise PanelError(400, "Quota en Mo invalide")
    elif data.get("quota_gb") is not None and data.get("quota_gb") != "":
        try:
            q = int(round(float(str(data.get("quota_gb")).replace(",", ".")) * 1024))
        except Exception:
            raise PanelError(400, "Quota en Go invalide")
    else:
        q = 0
    if q < 0 or q > 10 ** 9:
        raise PanelError(400, "Quota hors limites")
    return q


def parse_duration(data, default_days=30):
    account_type = data.get("account_type") or ("heures" if data.get("hours") not in (None, "") else "jours")
    if account_type not in ("jours", "heures"):
        raise PanelError(400, "Type de compte invalide")
    raw = data.get("duration")
    if raw in (None, ""):
        raw = data.get("days") if account_type == "jours" else data.get("hours")
    if raw in (None, ""):
        raw = default_days if account_type == "jours" else 1
    try:
        duration = int(raw)
    except Exception:
        raise PanelError(400, "Durée invalide")
    if duration < 1 or duration > (3650 if account_type == "jours" else 8760):
        raise PanelError(400, "Durée hors limites")
    return account_type, duration


def parse_allowed_uuids(raw):
    if raw is None:
        return ""
    if isinstance(raw, list):
        parts = [str(x).strip() for x in raw if str(x).strip()]
    else:
        parts = [p.strip() for p in re.split(r"[,\n; ]+", str(raw)) if p.strip()]
    for p in parts:
        if not valid_uuid(p):
            raise PanelError(400, f"UUID invalide : {p}")
    return ",".join(parts)


def normalize_families(data, require_nonempty=False):
    raw = None
    for key in ("families", "configs", "modes"):
        if key in data and data.get(key) is not None:
            raw = data.get(key)
            break
    if raw is None and data.get("mode"):
        raw = [data.get("mode")]
    if isinstance(raw, str):
        raw = [p.strip() for p in raw.split(",") if p.strip()]
    elif isinstance(raw, list):
        raw = [str(x).strip() for x in raw if str(x).strip()]
    else:
        raw = []
    result = []
    for item in raw:
        if item in FAMILY_ALIASES:
            keys = FAMILY_ALIASES[item]
        elif item in FAMILIES:
            keys = [item]
        else:
            raise PanelError(400, f"Famille de configuration inconnue : {item}")
        for k in keys:
            if k not in result:
                result.append(k)
    if require_nonempty and not result:
        raise PanelError(400, "Sélectionnez au moins une famille de configuration")
    return result


def families_config_count(families):
    return sum(FAMILIES[f]["count"] for f in families)


# ── Base du panneau (auth, sessions, revendeurs, journal) ───────────────────
def _hash_password(password, salt=None, iterations=210000):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_password(stored, password):
    try:
        algo, iters, salt, digest = str(stored).split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iters)).hex()
        return hmac.compare_digest(calc, digest)
    except Exception:
        return False


def gen_password(n=16):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def init_panel_schema():
    os.makedirs(os.path.dirname(os.path.abspath(PANEL_DB)) or ".", exist_ok=True)
    conn = panel_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            reseller_id INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            expires_at INTEGER NOT NULL,
            ip TEXT DEFAULT '',
            user_agent TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS resellers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            quota_data_gb INTEGER DEFAULT 0,
            quota_data_used_gb REAL DEFAULT 0,
            max_configs INTEGER DEFAULT 0,
            configs_created INTEGER DEFAULT 0,
            expires_at TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            is_active INTEGER DEFAULT 1,
            allowed_configs TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS reseller_clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reseller_id INTEGER NOT NULL,
            user_id INTEGER,
            client_name TEXT,
            config_id INTEGER,
            server_address TEXT,
            server_port INTEGER,
            ssh_user TEXT,
            ssh_pass TEXT,
            ssh_payload TEXT,
            path TEXT,
            mode TEXT DEFAULT 'orange_fast5',
            status TEXT DEFAULT 'active',
            data_used_gb REAL DEFAULT 0,
            expires_at TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (reseller_id) REFERENCES resellers(id)
        );
        CREATE TABLE IF NOT EXISTS admin_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT DEFAULT 'admin',
            action TEXT,
            target TEXT,
            details TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
    """)
    # Migrations légères pour bases existantes
    def cols(table):
        return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}

    rc = cols("resellers")
    if "allowed_configs" not in rc:
        conn.execute("ALTER TABLE resellers ADD COLUMN allowed_configs TEXT DEFAULT ''")
    rcc = cols("reseller_clients")
    if "user_id" not in rcc:
        conn.execute("ALTER TABLE reseller_clients ADD COLUMN user_id INTEGER")
    lc = cols("admin_logs")
    if "username" not in lc:
        conn.execute("ALTER TABLE admin_logs ADD COLUMN username TEXT DEFAULT 'admin'")
    conn.commit()
    conn.close()


def get_setting(conn, key, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn, key, value):
    conn.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, value))


def ensure_admin_password(force_password=None, force=False):
    """Initialise/réinitialise le mot de passe admin. Retourne un dict."""
    os.makedirs(BASE_DIR, exist_ok=True)
    conn = panel_db()
    existing = get_setting(conn, "admin_password_hash")
    username = get_setting(conn, "admin_username", "admin") or "admin"
    if existing and not force:
        conn.close()
        return {"created": False, "username": username, "credentials_file": CREDENTIALS_FILE}
    pwd = force_password or os.environ.get("STIVAROS_PANEL_ADMIN_PASSWORD") or gen_password(16)
    if len(pwd) < 8:
        conn.close()
        raise PanelError(400, "Le mot de passe admin doit contenir au moins 8 caractères")
    set_setting(conn, "admin_username", username)
    set_setting(conn, "admin_password_hash", _hash_password(pwd))
    if force:
        conn.execute("DELETE FROM sessions WHERE role='admin'")
    conn.commit()
    conn.close()
    tmp = CREDENTIALS_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write(f"{username}\n{pwd}\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CREDENTIALS_FILE)
    return {"created": True, "reset": bool(force), "username": username, "password": pwd,
            "credentials_file": CREDENTIALS_FILE}


def log_admin(action, target, details="", username="admin"):
    try:
        conn = panel_db()
        conn.execute("INSERT INTO admin_logs (username, action, target, details) VALUES (?, ?, ?, ?)",
                     (username, action, str(target), str(details)))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[panel] log_admin: {e}", file=sys.stderr)


SESSION_DAYS = 7


def create_session(username, role, reseller_id=None, ip="", user_agent=""):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    exp = int(time.time()) + SESSION_DAYS * 86400
    conn = panel_db()
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
    conn.execute(
        "INSERT INTO sessions (token_hash, username, role, reseller_id, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?,?)",
        (token_hash, username, role, reseller_id, exp, ip[:64], user_agent[:255]))
    conn.commit()
    conn.close()
    return token, exp


def get_session_token(handler):
    raw = handler.headers.get("Cookie", "")
    if not raw:
        return None
    try:
        c = SimpleCookie()
        c.load(raw)
        if "session" in c:
            return c["session"].value
    except Exception:
        pass
    for part in raw.split(";"):
        part = part.strip()
        if part.startswith("session="):
            return part.split("=", 1)[1]
    return None


def get_session(handler):
    token = get_session_token(handler)
    if not token:
        return None
    th = hashlib.sha256(token.encode()).hexdigest()
    conn = panel_db()
    row = conn.execute("SELECT * FROM sessions WHERE token_hash=?", (th,)).fetchone()
    if not row or int(row["expires_at"]) < int(time.time()):
        if row:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
            conn.commit()
        conn.close()
        return None
    sess = dict(row)
    conn.close()
    # Vérifie que le revendeur est toujours actif et non expiré
    if sess["role"] == "reseller":
        conn = panel_db()
        r = conn.execute("SELECT * FROM resellers WHERE id=?", (sess.get("reseller_id"),)).fetchone()
        conn.close()
        if not r or not r["is_active"] or (r["expires_at"] and not expires_is_future(r["expires_at"])):
            delete_session_token(token)
            return None
        sess["reseller"] = dict(r)
    return sess


def delete_session_token(token):
    if not token:
        return
    th = hashlib.sha256(token.encode()).hexdigest()
    conn = panel_db()
    conn.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
    conn.commit()
    conn.close()


LOGIN_LOCK = threading.Lock()
LOGIN_FAILS = collections.defaultdict(list)
LOGIN_MAX_FAILS = 5
LOGIN_LOCK_SECONDS = 900


def login_locked(key):
    now = time.time()
    with LOGIN_LOCK:
        fails = [t for t in LOGIN_FAILS.get(key, []) if now - t < LOGIN_LOCK_SECONDS]
        LOGIN_FAILS[key] = fails
        return len(fails) >= LOGIN_MAX_FAILS


def login_fail(key):
    with LOGIN_LOCK:
        LOGIN_FAILS[key].append(time.time())


def login_ok(key):
    with LOGIN_LOCK:
        LOGIN_FAILS.pop(key, None)


# ── Accès stivaros.db : hosts, domaines, comptes Linux ─────────────────────
def get_server_address():
    env = os.environ.get("STIVAROS_SERVER_ADDR", "").strip()
    if env:
        return env
    try:
        for p in ("/etc/xray/domain", os.path.join(INSTALL_DIR, "domain.txt")):
            if os.path.exists(p):
                v = open(p).read().strip().splitlines()
                if v and v[0].strip() and "/" not in v[0] and " " not in v[0]:
                    # /etc/xray/domain peut être vide ; on ne prend que valide
                    cand = v[0].strip()
                    if re.match(r"^[A-Za-z0-9.-]+$", cand):
                        return cand
    except Exception:
        pass
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3)
        for ip in out.stdout.split():
            if not ip.startswith("127.") and ":" not in ip:
                return ip
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


def _read_first(path):
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    return line
    except Exception:
        pass
    return ""


def _read_all(path):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return ""


def _write_secret(path, content, mode=0o600):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def host_file(key):
    return os.path.join(INSTALL_DIR, f"{key}_host.txt")


def get_simple_host(key):
    return _read_first(host_file(key))


def orange_fast3_get():
    return {
        "address": _read_first(os.path.join(INSTALL_DIR, "orange_fast3_host.txt")) or ORANGE_FAST3_ADDR,
        "port": ORANGE_FAST3_PORT,
        "user": _read_first(os.path.join(INSTALL_DIR, "orange_fast3_user.txt")) or ORANGE_FAST3_USER,
        "pass": _read_first(os.path.join(INSTALL_DIR, "orange_fast3_pass.txt")) or ORANGE_FAST3_PASS,
        "payload": _read_all(os.path.join(INSTALL_DIR, "orange_fast3_payload.txt")) or ORANGE_FAST3_PAYLOAD_DEFAULT,
        "path": ORANGE_FAST3_PATH,
    }


def orange_fast4_get():
    return {
        "address": _read_first(os.path.join(INSTALL_DIR, "orange_fast4_host.txt")) or ORANGE_FAST4_ADDR,
        "port": ORANGE_FAST4_PORT,
        "user": _read_first(os.path.join(INSTALL_DIR, "orange_fast4_user.txt")),
        "pass": _read_first(os.path.join(INSTALL_DIR, "orange_fast4_pass.txt")),
        "payload": _read_all(os.path.join(INSTALL_DIR, "orange_fast4_payload.txt")) or ORANGE_FAST4_PAYLOAD_DEFAULT,
        "path": ORANGE_FAST4_PATH,
    }


def slowdns_info():
    ns4 = _read_first(os.path.join(SLOWDNS_DIR, "ns4.conf")) or _read_first(os.path.join(SLOWDNS_DIR, "ns.conf"))
    nv4 = _read_first(os.path.join(SLOWDNS_DIR, "nv4.conf")) or _read_first(os.path.join(SLOWDNS_DIR, "nv4", "ns.conf"))
    pub = _read_all(os.path.join(SLOWDNS_DIR, "server.pub")).strip().replace("\n", "").replace("\r", "")
    pub = re.sub(r"\s+", "", pub)
    return ns4, nv4, pub


def sync_tunnels():
    """Resynchronise Xray, V2Ray et ZIVPN depuis stivaros.db."""
    if SYNC_DISABLED:
        return True, "Synchronisation désactivée (environnement de test)"
    candidates = [
        ["/usr/local/bin/stivaros-sync"],
        ["bash", os.path.join(INSTALL_DIR, "stivaros.sh"), "--sync-only"],
        ["bash", "/usr/local/bin/stivaros.sh", "--sync-only"],
    ]
    for argv in candidates:
        target = argv[1] if argv[0] == "bash" else argv[0]
        if not os.path.exists(target):
            continue
        try:
            r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=180, check=False,
                               env={**os.environ, "STIVAROS_NOPAUSE": "1"})
            return r.returncode == 0, (r.stdout or "")[-4000:]
        except Exception as e:
            return False, str(e)
    return False, "Aucun script de synchronisation trouvé"


def _fast5_new_credentials(conn):
    while True:
        user = "v" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(8))
        try:
            pwd.getpwnam(user)
            continue
        except KeyError:
            pass
        try:
            grp.getgrnam(user)
            continue
        except KeyError:
            pass
        if conn.execute("SELECT 1 FROM vpn_configs WHERE ssh_user=? LIMIT 1", (user,)).fetchone():
            continue
        break
    while True:
        password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16))
        if conn.execute("SELECT 1 FROM vpn_configs WHERE ssh_pass=? LIMIT 1", (password,)).fetchone():
            continue
        break
    return user, password


def _fast5_create_system_user(user, password):
    if LINUX_DISABLED:
        return True
    if os.geteuid() != 0:
        raise PanelError(500, "Le panneau doit tourner en root pour créer les comptes SSH")
    try:
        pwd.getpwnam(user)
        raise PanelError(409, f"Le compte système {user} existe déjà")
    except KeyError:
        pass
    try:
        grp.getgrnam(user)
        raise PanelError(409, f"Le groupe système {user} existe déjà")
    except KeyError:
        pass
    r = subprocess.run(["useradd", "-m", "-s", "/bin/bash", user],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        raise PanelError(500, f"Création du compte système {user} impossible : {(r.stderr or '').strip()}")
    p = subprocess.run(["chpasswd"], input=f"{user}:{password}\n", stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        subprocess.run(["userdel", "-r", user], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
        raise PanelError(500, f"Mot de passe du compte système {user} impossible : {(p.stderr or '').strip()}")
    return True


def _unique_slowdns_ssh_user(conn, phone):
    base = "u" + "".join(ch for ch in str(phone) if ch.isdigit())
    if not base or base == "u":
        base = "u" + str(secrets.randbelow(900000) + 100000)
    base = base[:24]
    candidate = base
    suffix = 1
    while True:
        exists_db = conn.execute("SELECT 1 FROM vpn_configs WHERE ssh_user=? LIMIT 1", (candidate,)).fetchone()
        try:
            exists_sys = pwd.getpwnam(candidate) is not None
        except KeyError:
            exists_sys = False
        if not exists_db and not exists_sys:
            return candidate
        suffix += 1
        candidate = f"{base}{suffix}"[:32]


def _slowsdns_ssh_upsert(user, password, expires):
    if LINUX_DISABLED:
        return
    if os.geteuid() != 0:
        raise PanelError(500, "Le panneau doit tourner en root pour créer les comptes SSH")
    if pwd.getpwnam(user) if _user_exists(user) else False:
        subprocess.run(["chpasswd"], input=f"{user}:{password}\n", stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, text=True, check=True)
        subprocess.run(["usermod", "-U", user], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
    else:
        r = subprocess.run(["useradd", "-M", "-N", "-s", "/usr/sbin/nologin", user],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0:
            raise PanelError(500, f"Impossible de créer le compte SSH {user} : {(r.stderr or '').strip()}")
        p = subprocess.run(["chpasswd"], input=f"{user}:{password}\n", stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, text=True)
        if p.returncode != 0:
            subprocess.run(["userdel", user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            raise PanelError(500, f"Mot de passe SSH {user} impossible : {(p.stderr or '').strip()}")
    exp_date = str(expires or "")[:10]
    if re.match(r"^\d{4}-\d{2}-\d{2}$", exp_date):
        subprocess.run(["chage", "-E", exp_date, user], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)


def _user_exists(user):
    try:
        pwd.getpwnam(user)
        return True
    except KeyError:
        return False


def _delete_linux_user(user, fast5=True):
    if LINUX_DISABLED or not user:
        return False
    if not _user_exists(user):
        return False
    argv = ["userdel", "-r", user] if fast5 else ["userdel", user]
    r = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode != 0:
        subprocess.run(["userdel", user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True


# ── Création / suppression / mise à jour des configurations ────────────────
def _insert_config(conn, user_id, **kw):
    cols = ["user_id"] + list(kw.keys())
    vals = [user_id] + list(kw.values())
    sql = f"INSERT INTO vpn_configs ({', '.join(cols)}) VALUES ({', '.join(['?'] * len(cols))})"
    cur = conn.execute(sql, vals)
    return cur.lastrowid


def insert_configs_for_families(conn, user_id, families, phone, expires):
    """Insère les configs des familles demandées dans la transaction `conn`.
    Lève PanelError en cas d'échec ; le caller fait rollback (et nettoie)."""
    created_linux = []  # (user, is_fast5)
    created_ids = []
    xray_uuid = str(uuid.uuid4())
    server_addr = get_server_address()
    ns4, nv4, dnstt_pub = slowdns_info()
    off3 = orange_fast3_get()
    off4 = orange_fast4_get()
    try:
        for fam in families:
            if fam == "mtn500":
                cid = _insert_config(
                    conn, user_id, server_address=server_addr, server_port=443,
                    protocol="vless", transport="ws", tls=1, sni="mtnplay.com",
                    host="mtnplay.com", isp="mtn", mode="", flow="", tier="150",
                    xray_uuid=xray_uuid, path="/vless")
                created_ids.append((cid, fam))
            elif fam == "mtn150":
                cid = _insert_config(
                    conn, user_id, server_address=server_addr, server_port=443,
                    protocol="vless", transport="ws", tls=1, sni="yamo.mtn.cm",
                    host="yamo.mtn.cm", isp="mtn", mode="", flow="", tier="100",
                    xray_uuid=xray_uuid, path="/vless")
                created_ids.append((cid, fam))
            elif fam == "orange":
                cid = _insert_config(
                    conn, user_id, server_address=ORANGE_ADDR, server_port=443,
                    protocol="vless", transport="xhttp", tls=1, sni=ORANGE_ADDR,
                    host=get_simple_host("orange"), isp="orange", mode="xray", tier="0",
                    xray_uuid=xray_uuid, path=ORANGE_PATH)
                created_ids.append((cid, fam))
            elif fam == "orange_fast":
                cid = _insert_config(
                    conn, user_id, server_address=ORANGE_FAST_ADDR, server_port=443,
                    protocol="vless", transport="ws", tls=1, sni=ORANGE_FAST_SNI,
                    host=get_simple_host("orange_fast"), isp="orange_fast", mode="orange_fast",
                    tier="0", xray_uuid=ORANGE_FAST_UUID, path=ORANGE_FAST_PATH)
                created_ids.append((cid, fam))
            elif fam == "orange_fast2":
                cid = _insert_config(
                    conn, user_id, server_address=ORANGE_FAST2_ADDR, server_port=443,
                    protocol="vless", transport="ws", tls=1, sni=ORANGE_FAST2_SNI,
                    host=get_simple_host("orange_fast2"), isp="orange_fast2", mode="orange_fast2",
                    tier="0", xray_uuid=ORANGE_FAST2_UUID, path=ORANGE_FAST2_PATH)
                created_ids.append((cid, fam))
            elif fam == "orange_fast3":
                addr = off3["address"]
                cid = _insert_config(
                    conn, user_id, server_address=addr, server_port=ORANGE_FAST3_PORT,
                    protocol="ssh", transport="tcp", tls=0, sni=addr, host=addr,
                    isp="orange_fast3", mode="orange_fast3", tier="0",
                    xray_uuid=ORANGE_FAST3_UUID, path=ORANGE_FAST3_PATH,
                    ssh_user=off3["user"], ssh_pass=off3["pass"], ssh_payload=off3["payload"])
                created_ids.append((cid, fam))
            elif fam == "orange_fast4":
                addr = off4["address"]
                cid = _insert_config(
                    conn, user_id, server_address=addr, server_port=ORANGE_FAST4_PORT,
                    protocol="ssh", transport="tcp", tls=0, sni=addr, host=addr,
                    isp="orange_fast4", mode="orange_fast4", tier="0",
                    xray_uuid=ORANGE_FAST4_UUID, path=ORANGE_FAST4_PATH,
                    ssh_user=off4["user"], ssh_pass=off4["pass"], ssh_payload=off4["payload"])
                created_ids.append((cid, fam))
            elif fam == "orange_fast5":
                u, p = _fast5_new_credentials(conn)
                _fast5_create_system_user(u, p)
                created_linux.append((u, True))
                cid = _insert_config(
                    conn, user_id, server_address=ORANGE_FAST5_ADDR, server_port=ORANGE_FAST5_PORT,
                    protocol="ssh", transport="tcp", tls=0, sni=ORANGE_FAST5_ADDR,
                    host=ORANGE_FAST5_ADDR, isp="orange_fast5", mode="orange_fast5",
                    tier="0", xray_uuid=ORANGE_FAST5_UUID, path=ORANGE_FAST5_PATH,
                    ssh_user=u, ssh_pass=p, ssh_payload=ORANGE_FAST5_PAYLOAD_DEFAULT)
                created_ids.append((cid, fam))
            elif fam == "mtn_unlimited":
                cid = _insert_config(
                    conn, user_id, server_address=MTN_UNLIMITED_ADDR, server_port=443,
                    protocol="vless", transport="ws", tls=1, sni=MTN_UNLIMITED_SNI,
                    host=get_simple_host("mtn_unlimited"), isp="mtn", mode="mtn_unlimited",
                    tier="0", xray_uuid=MTN_UNLIMITED_UUID, path=MTN_UNLIMITED_PATH)
                created_ids.append((cid, fam))
            elif fam == "zivpn":
                zp = gen_password(12)
                for tier, isp in (("150", "camtel"), ("100", "")):
                    cid = _insert_config(
                        conn, user_id, server_address=server_addr, server_port=ZIVPN_PORT,
                        protocol="zivpn", transport="udp", tls=0, sni=server_addr,
                        host=server_addr, isp=isp, mode="zivpn", tier=tier,
                        xray_uuid=xray_uuid, zivpn_password=zp, port_range=ZIVPN_RANGES)
                    created_ids.append((cid, fam))
            elif fam == "sshslowdns":
                ssh_user = _unique_slowdns_ssh_user(conn, phone)
                ssh_pass = gen_password(12)
                _slowsdns_ssh_upsert(ssh_user, ssh_pass, expires)
                created_linux.append((ssh_user, False))
                for _ in range(2):
                    cid = _insert_config(
                        conn, user_id, server_address=server_addr, server_port=22,
                        protocol="ssh", transport="dnstt", tls=0, sni=server_addr,
                        host=server_addr, isp="", mode="sshslowdns", tier="150",
                        xray_uuid=xray_uuid, nameserver=ns4, slowdns_pubkey=dnstt_pub,
                        ssh_user=ssh_user, ssh_pass=ssh_pass)
                    created_ids.append((cid, fam))
            elif fam == "v2raydns":
                for _ in range(2):
                    cid = _insert_config(
                        conn, user_id, server_address=server_addr, server_port=V2RAY_PORT,
                        protocol="vless", transport="dnstt", tls=0, sni=server_addr,
                        host=server_addr, isp="", mode="v2raydns", tier="150",
                        xray_uuid=xray_uuid, nameserver=nv4, slowdns_pubkey=dnstt_pub)
                    created_ids.append((cid, fam))
            else:
                raise PanelError(400, f"Famille inconnue : {fam}")
    except Exception:
        for u, is_fast5 in created_linux:
            _delete_linux_user(u, fast5=is_fast5)
        raise
    rows = []
    for cid, fam in created_ids:
        r = conn.execute("SELECT * FROM vpn_configs WHERE id=?", (cid,)).fetchone()
        if r:
            d = dict(r)
            d["family"] = fam
            rows.append(d)
    return rows


def user_status(user):
    expired = bool(user.get("expires_at")) and not expires_is_future(user.get("expires_at"))
    if not user.get("active"):
        return "blocked"
    if expired:
        return "expired"
    return "active"


def enrich_user_row(row, config_count=None, modes=None):
    u = dict(row)
    u["expired"] = bool(u.get("expires_at")) and not expires_is_future(u.get("expires_at"))
    if not u.get("active"):
        u["status"] = "blocked"
    elif u["expired"]:
        u["status"] = "expired"
    else:
        u["status"] = "active"
    if config_count is not None:
        u["config_count"] = int(config_count)
    if modes is not None:
        u["modes"] = modes or ""
    q = int(u.get("quota_mb") or 0)
    used = int(u.get("bytes_used") or 0)
    limit = q * 1024 * 1024 if q > 0 else 0
    u["used_human"] = fmt_bytes(used)
    u["quota_human"] = fmt_bytes(limit) if q > 0 else "Illimité"
    u["pct_used"] = round(used / limit * 100.0, 1) if limit > 0 else 0
    return u


def get_user_or_404(conn, user_id):
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not row:
        raise PanelError(404, "Compte introuvable")
    return row


ZIVPN_CONFIG = os.environ.get("STIVAROS_ZIVPN_CONFIG", "/etc/stivaros-zivpn/config.json")
ZIVPN_USERS_LIST = os.environ.get("STIVAROS_ZIVPN_USERS", "/etc/stivaros-zivpn/users.list")


def _remove_zivpn_passwords(passwords):
    if SYNC_DISABLED or not passwords:
        return
    try:
        if os.path.exists(ZIVPN_USERS_LIST):
            lines = []
            for line in open(ZIVPN_USERS_LIST):
                parts = line.strip().split("|")
                if len(parts) >= 3 and parts[1] in passwords:
                    continue
                lines.append(line)
            tmp = ZIVPN_USERS_LIST + ".tmp"
            with open(tmp, "w") as f:
                f.writelines(lines)
            os.chmod(tmp, 0o600)
            os.replace(tmp, ZIVPN_USERS_LIST)
        if os.path.exists(ZIVPN_CONFIG):
            with open(ZIVPN_CONFIG) as f:
                cfg = json.load(f)
            auth = cfg.get("auth", {})
            if isinstance(auth.get("config"), list):
                auth["config"] = [p for p in auth["config"] if p not in passwords]
            quota = cfg.get("quota")
            if isinstance(quota, dict):
                for p in passwords:
                    quota.pop(p, None)
            tmp = ZIVPN_CONFIG + ".tmp"
            with open(tmp, "w") as f:
                json.dump(cfg, f, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, ZIVPN_CONFIG)
    except Exception as e:
        print(f"[panel] nettoyage ZIVPN: {e}", file=sys.stderr)


def create_user_account(data, actor="admin", reseller=None):
    phone = str(data.get("phone", "")).strip()
    if not valid_phone(phone):
        raise PanelError(400, "Numéro de téléphone invalide (8 à 15 chiffres)")
    name = str(data.get("name", "") or "").strip()
    if name and not valid_name(name):
        raise PanelError(400, "Nom invalide (lettres, chiffres, . _ - espace, 48 caractères max)")
    account_type, duration = parse_duration(data)
    expires = compute_expires(account_type, duration)
    quota_mb = parse_quota_mb(data)
    multi_device = 1 if str(data.get("multi_device", "0")).lower() in ("1", "true", "yes", "on") else 0
    device_install_id = str(data.get("device_install_id", "") or "").strip()
    if device_install_id and not valid_uuid(device_install_id):
        raise PanelError(400, "device_install_id invalide (UUID attendu)")
    allowed_uuids = parse_allowed_uuids(data.get("allowed_uuids", ""))
    families = normalize_families(data, require_nonempty=bool(reseller))

    if reseller:
        r = dict(reseller)
        if not r.get("is_active"):
            raise PanelError(403, "Compte revendeur désactivé")
        if r.get("expires_at") and not expires_is_future(r.get("expires_at")):
            raise PanelError(403, "Compte revendeur expiré")
        allowed = reseller_allowed_families(r)
        forbidden = [f for f in families if f not in allowed]
        if forbidden:
            raise PanelError(403, "Famille(s) non autorisée(s) pour ce revendeur : " +
                             ", ".join(FAMILIES[f]["label"] for f in forbidden))
        r_exp = parse_date_value(r.get("expires_at"))
        c_exp = parse_date_value(expires)
        if r_exp and c_exp and c_exp > r_exp:
            raise PanelError(400, "La durée du client dépasse l'expiration du revendeur (" +
                             str(r.get("expires_at"))[:10] + ")")
        stats = compute_reseller_stats(r)
        quota_total_mb = int(r.get("quota_data_gb") or 0) * 1024
        if quota_total_mb > 0:
            if quota_mb == 0:
                raise PanelError(400, "Un quota client illimité est interdit pour un revendeur limité en data")
            if stats["used_quota_mb"] + quota_mb > quota_total_mb:
                raise PanelError(400, "Quota revendeur dépassé : " +
                                 f"{stats['used_quota_mb'] + quota_mb} Mo demandés / {quota_total_mb} Mo disponibles")
        max_cfgs = int(r.get("max_configs") or 0)
        needed = families_config_count(families)
        if max_cfgs > 0 and stats["configs_created"] + needed > max_cfgs:
            raise PanelError(400, "Limite de configurations du revendeur dépassée : " +
                             f"{stats['configs_created'] + needed} / {max_cfgs}")

    conn = stivaros_db()
    try:
        user_uuid = str(uuid.uuid4())
        code = f"{secrets.randbelow(900000) + 100000:06d}"
        cur = conn.execute(
            """INSERT INTO users
               (uuid, phone, name, activation_code, device_install_id, app_version, created_at,
                expires_at, active, quota_mb, bytes_used, multi_device, plan, allowed_uuids, account_type)
               VALUES (?, ?, ?, ?, ?, '', datetime('now'), ?, 1, ?, 0, ?, 'BASIC', ?, ?)""",
            (user_uuid, phone, name, code, device_install_id, expires, quota_mb,
             multi_device, allowed_uuids, account_type))
        user_id = cur.lastrowid
        configs = insert_configs_for_families(conn, user_id, families, phone, expires)
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        user = enrich_user_row(row, len(configs), ",".join(sorted(set(c.get("mode") or c.get("isp") or "" for c in configs))))
    except Exception:
        conn.rollback()
        conn.close()
        raise
    conn.close()
    sync_ok, sync_out = sync_tunnels()
    log_admin("create_user", phone, f"id={user_id} families={','.join(families)} quota_mb={quota_mb} "
              f"expires={expires} actor={actor}")
    return {"user": user, "configs": configs, "sync_ok": sync_ok, "sync_output": sync_out}


def delete_user_core(user_id, actor="admin"):
    conn = stivaros_db()
    user = dict(get_user_or_404(conn, user_id))
    rows = [dict(r) for r in conn.execute("SELECT * FROM vpn_configs WHERE user_id=?", (user_id,)).fetchall()]
    conn.execute("DELETE FROM vpn_configs WHERE user_id=?", (user_id,))
    conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    try:
        conn.execute("DELETE FROM crash_reports WHERE uuid=?", (user.get("uuid"),))
    except sqlite3.Error:
        pass
    conn.commit()
    deleted_zivpn = []
    for r in rows:
        mode = r.get("mode") or ""
        if mode == "zivpn" and r.get("zivpn_password"):
            deleted_zivpn.append(r["zivpn_password"])
        if mode in ("orange_fast5", "sshslowdns"):
            ssh_user = r.get("ssh_user") or ""
            if not ssh_user:
                continue
            still = conn.execute("SELECT 1 FROM vpn_configs WHERE ssh_user=? LIMIT 1", (ssh_user,)).fetchone()
            if still:
                continue
            _delete_linux_user(ssh_user, fast5=(mode == "orange_fast5"))
    conn.close()
    pconn = panel_db()
    pconn.execute("DELETE FROM reseller_clients WHERE user_id=?", (user_id,))
    pconn.commit()
    pconn.close()
    _remove_zivpn_passwords(set(deleted_zivpn))
    sync_ok, sync_out = sync_tunnels()
    log_admin("delete_user", str(user_id), f"phone={user.get('phone')} configs={len(rows)} actor={actor}")
    return {"ok": True, "user_id": user_id, "phone": user.get("phone"), "configs_deleted": len(rows),
            "sync_ok": sync_ok, "sync_output": sync_out}


def update_user_core(user_id, data, actor="admin"):
    conn = stivaros_db()
    user = dict(get_user_or_404(conn, user_id))
    fields = []
    params = []
    changed_active = False
    changed_expiry = False
    security_changed = False

    if "name" in data:
        name = str(data.get("name") or "").strip()
        if name and not valid_name(name):
            raise PanelError(400, "Nom invalide")
        fields.append("name=?"); params.append(name)
    if "phone" in data:
        phone = str(data.get("phone") or "").strip()
        if not valid_phone(phone):
            raise PanelError(400, "Téléphone invalide")
        fields.append("phone=?"); params.append(phone)
    if "quota_mb" in data or "quota_gb" in data:
        fields.append("quota_mb=?"); params.append(parse_quota_mb(data))
    if "active" in data:
        val = 1 if str(data.get("active")).lower() in ("1", "true", "yes", "on") else 0
        fields.append("active=?"); params.append(val)
        if val != int(user.get("active") or 0):
            changed_active = True
            security_changed = True
    if "multi_device" in data:
        val = 1 if str(data.get("multi_device")).lower() in ("1", "true", "yes", "on") else 0
        fields.append("multi_device=?"); params.append(val)
    if "account_type" in data:
        at = str(data.get("account_type") or "").strip()
        if at not in ("jours", "heures"):
            raise PanelError(400, "Type de compte invalide")
        fields.append("account_type=?"); params.append(at)
    if "device_install_id" in data:
        did = str(data.get("device_install_id") or "").strip()
        if did and not valid_uuid(did):
            raise PanelError(400, "device_install_id invalide")
        fields.append("device_install_id=?"); params.append(did)
    if "allowed_uuids" in data:
        fields.append("allowed_uuids=?"); params.append(parse_allowed_uuids(data.get("allowed_uuids")))

    new_expires = None
    if data.get("expires_at"):
        raw = str(data.get("expires_at")).strip()
        dt = parse_date_value(raw)
        if not dt:
            raise PanelError(400, "Date d'expiration invalide (AAAA-MM-JJ)")
        new_expires = dt.strftime("%Y-%m-%d") if len(raw) <= 10 else dt.strftime("%Y-%m-%d %H:%M:%S")
    elif data.get("add_days") not in (None, "") or data.get("add_hours") not in (None, ""):
        account_type = str(data.get("account_type") or user.get("account_type") or "jours")
        base_dt = parse_date_value(user.get("expires_at")) or datetime.now()
        if base_dt < datetime.now():
            base_dt = datetime.now()
        if data.get("add_days") not in (None, ""):
            try:
                add_days = int(data.get("add_days"))
            except Exception:
                raise PanelError(400, "Nombre de jours invalide")
            if add_days < 1 or add_days > 3650:
                raise PanelError(400, "Nombre de jours hors limites")
            new_dt = base_dt + timedelta(days=add_days)
        else:
            try:
                add_hours = int(data.get("add_hours"))
            except Exception:
                raise PanelError(400, "Nombre d'heures invalide")
            if add_hours < 1 or add_hours > 8760:
                raise PanelError(400, "Nombre d'heures hors limites")
            new_dt = base_dt + timedelta(hours=add_hours)
        new_expires = new_dt.strftime("%Y-%m-%d") if account_type == "jours" else new_dt.strftime("%Y-%m-%d %H:%M:%S")
    if new_expires is not None:
        fields.append("expires_at=?"); params.append(new_expires)
        if new_expires != user.get("expires_at"):
            changed_expiry = True
            security_changed = True

    if not fields:
        conn.close()
        raise PanelError(400, "Aucune modification à appliquer")
    params.append(user_id)
    conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id=?", params)
    conn.commit()

    # Ajuste les comptes Linux associés (uniquement comptes dédiés non partagés)
    if changed_active or changed_expiry:
        rows = conn.execute("SELECT mode, ssh_user FROM vpn_configs WHERE user_id=?", (user_id,)).fetchall()
        seen = set()
        for r in rows:
            mode = r["mode"] or ""
            su = r["ssh_user"] or ""
            if mode not in ("orange_fast5", "sshslowdns") or not su or su in seen:
                continue
            seen.add(su)
            others = conn.execute("SELECT 1 FROM vpn_configs WHERE ssh_user=? AND user_id!=? LIMIT 1",
                                  (su, user_id)).fetchone()
            if others:
                continue
            if not _user_exists(su) or LINUX_DISABLED:
                continue
            if changed_active:
                act = 0 if str(data.get("active")).lower() not in ("1", "true", "yes", "on") else 1
                subprocess.run(["usermod", "-U" if act else "-L", su],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            if changed_expiry and mode == "sshslowdns":
                exp_date = str(new_expires or "")[:10]
                if re.match(r"^\d{4}-\d{2}-\d{2}$", exp_date):
                    subprocess.run(["chage", "-E", exp_date, su],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    cfg_count = conn.execute("SELECT COUNT(*) c FROM vpn_configs WHERE user_id=?", (user_id,)).fetchone()["c"]
    user_new = enrich_user_row(row, cfg_count)
    conn.close()

    if security_changed:
        sync_tunnels()
    log_admin("update_user", str(user_id), f"fields={','.join(f.split('=')[0] for f in fields)} actor={actor}")
    return {"ok": True, "user": user_new}


def list_users_enriched(search=""):
    conn = stivaros_db()
    q = """SELECT u.*, (SELECT COUNT(*) FROM vpn_configs v WHERE v.user_id=u.id) AS config_count,
                  (SELECT GROUP_CONCAT(DISTINCT COALESCE(NULLIF(v.mode,''), NULLIF(v.isp,''), 'xray'))
                   FROM vpn_configs v WHERE v.user_id=u.id) AS modes
           FROM users u ORDER BY u.id DESC"""
    rows = conn.execute(q).fetchall()
    conn.close()
    out = []
    needle = (search or "").strip().lower()
    for r in rows:
        u = enrich_user_row(r, r["config_count"], r["modes"])
        if needle and needle not in str(u.get("phone", "")).lower() and needle not in str(u.get("name", "")).lower() \
                and needle != str(u.get("id")) and needle not in str(u.get("activation_code", "")).lower():
            continue
        out.append(u)
    return out


def config_label(c):
    mode = c.get("mode") or ""
    isp = c.get("isp") or ""
    tier = str(c.get("tier") or "")
    if mode == "zivpn":
        return "Camtel UDP"
    if mode == "v2raydns":
        return "V2Ray + SlowDNS"
    if mode == "sshslowdns":
        return "SSH + SlowDNS"
    if mode == "xray" and isp == "orange":
        return "Orange Illimité"
    if isp == "orange" and mode == "":
        return "Orange Illimité"
    if isp == "mtn" and tier == "150":
        return "MTN 500Mo"
    if isp == "mtn" and tier == "100":
        return "MTN 150Mo"
    if mode == "orange_fast":
        return "Orange Fast"
    if mode == "orange_fast2":
        return "Orange Fast 2"
    if mode == "orange_fast3":
        return "Orange Fast 3"
    if mode == "orange_fast4":
        return "Orange Fast 4 D"
    if mode == "orange_fast5":
        return "Orange Fast 5 S"
    if mode == "mtn_unlimited":
        return "MTN Illimité"
    if isp == "mtn":
        return f"MTN {tier}Mo" if tier and tier != "0" else "MTN"
    if mode:
        return mode
    if isp:
        return isp
    return "Xray"


def list_configs_enriched(mode="", isp="", user_id=None, search=""):
    conn = stivaros_db()
    sql = """SELECT v.*, u.phone AS user_phone, u.name AS user_name
             FROM vpn_configs v LEFT JOIN users u ON v.user_id=u.id WHERE 1=1"""
    params = []
    if mode:
        sql += " AND v.mode=?"; params.append(mode)
    if isp:
        sql += " AND v.isp=?"; params.append(isp)
    if user_id:
        sql += " AND v.user_id=?"; params.append(user_id)
    sql += " ORDER BY v.id DESC"
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    out = []
    needle = (search or "").strip().lower()
    for r in rows:
        c = dict(r)
        c["label"] = config_label(c)
        if needle:
            hay = " ".join(str(c.get(k) or "") for k in
                           ("id", "user_id", "user_phone", "user_name", "mode", "isp", "label",
                            "server_address", "sni", "host", "ssh_user", "path"))
            if needle not in hay.lower():
                continue
        out.append(c)
    return out


# ── Revendeurs ──────────────────────────────────────────────────────────────
def reseller_allowed_families(r):
    raw = r.get("allowed_configs") if isinstance(r, dict) else None
    if raw is None:
        return list(FAMILIES.keys())
    if isinstance(raw, str):
        raw = raw.strip()
        if not raw:
            return list(FAMILIES.keys())
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = [p.strip() for p in raw.split(",") if p.strip()]
    else:
        parsed = raw
    if isinstance(parsed, str):
        parsed = [parsed]
    if not isinstance(parsed, list) or not parsed:
        return list(FAMILIES.keys())
    allowed = []
    for f in parsed:
        if f in FAMILY_ALIASES:
            for k in FAMILY_ALIASES[f]:
                if k not in allowed:
                    allowed.append(k)
        elif f in FAMILIES and f not in allowed:
            allowed.append(f)
    return allowed or list(FAMILIES.keys())


def parse_allowed_families_input(raw):
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [p.strip() for p in raw.split(",") if p.strip()]
    if not isinstance(raw, list):
        raise PanelError(400, "allowed_configs invalide")
    if not raw:
        return []
    fams = normalize_families({"families": raw})
    return fams


def _reseller_map(r):
    return {
        "id": r["id"], "username": r["username"],
        "quota_data_gb": r["quota_data_gb"] or 0,
        "quota_data_used_gb": round(float(r["quota_data_used_gb"] or 0), 3),
        "max_configs": r["max_configs"] or 0,
        "configs_created": r["configs_created"] or 0,
        "expires_at": r["expires_at"], "created_at": r["created_at"],
        "is_active": bool(r["is_active"]),
        "allowed_configs": reseller_allowed_families(dict(r)),
    }


def reseller_clients_rows(reseller_id):
    pconn = panel_db()
    mappings = [dict(r) for r in pconn.execute(
        "SELECT * FROM reseller_clients WHERE reseller_id=? ORDER BY id DESC", (reseller_id,)).fetchall()]
    pconn.close()
    if not mappings:
        return []
    conn = stivaros_db()
    out = []
    for m in mappings:
        uid = m.get("user_id")
        item = dict(m)
        u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
        if u:
            ud = dict(u)
            cnt = conn.execute("SELECT COUNT(*) c FROM vpn_configs WHERE user_id=?", (uid,)).fetchone()["c"]
            item.update({
                "user_exists": True, "phone": ud.get("phone"), "name": ud.get("name"),
                "activation_code": ud.get("activation_code"), "user_active": bool(ud.get("active")),
                "quota_mb": int(ud.get("quota_mb") or 0), "bytes_used": int(ud.get("bytes_used") or 0),
                "expires_at": ud.get("expires_at"), "status": user_status(ud),
                "config_count": cnt, "created_at_user": ud.get("created_at"),
            })
        else:
            item.update({"user_exists": False, "status": "orphan", "config_count": 0,
                         "quota_mb": 0, "bytes_used": 0, "phone": "", "name": m.get("client_name") or ""})
        out.append(item)
    conn.close()
    return out


def compute_reseller_stats(r):
    r = dict(r)
    clients = reseller_clients_rows(r["id"])
    existing = [c for c in clients if c.get("user_exists")]
    used_quota_mb = sum(int(c.get("quota_mb") or 0) for c in existing)
    configs_created = sum(int(c.get("config_count") or 0) for c in existing)
    quota_total = int(r.get("quota_data_gb") or 0)
    quota_gb = quota_total
    used_gb = round(used_quota_mb / 1024.0, 3)
    remaining_gb = round(max(0.0, quota_gb - used_gb), 3) if quota_gb > 0 else None
    max_cfgs = int(r.get("max_configs") or 0)
    remaining_cfgs = max(0, max_cfgs - configs_created) if max_cfgs > 0 else None
    exp = parse_date_value(r.get("expires_at"))
    days_left = None
    if exp is not None:
        days_left = (exp.date() - datetime.now().date()).days
    expired = bool(r.get("expires_at")) and not expires_is_future(r.get("expires_at"))
    allowed = reseller_allowed_families(r)
    return {
        "id": r["id"], "username": r["username"],
        "quota_data_gb": quota_gb, "quota_data_used_gb": used_gb,
        "used_quota_mb": used_quota_mb,
        "quota_remaining_gb": remaining_gb,
        "max_configs": max_cfgs, "configs_created": configs_created,
        "configs_remaining": remaining_cfgs,
        "clients_count": len(existing), "clients_orphans": len(clients) - len(existing),
        "expires_at": r.get("expires_at"), "days_remaining": days_left,
        "expired": expired, "is_active": bool(r.get("is_active")),
        "allowed_configs": allowed, "allowed_families": allowed,
        "created_at": r.get("created_at"),
    }


def _refresh_reseller_cache(conn, reseller_id, stats=None):
    try:
        if stats is None:
            row = conn.execute("SELECT * FROM resellers WHERE id=?", (reseller_id,)).fetchone()
            if not row:
                return
            stats = compute_reseller_stats(dict(row))
        conn.execute("UPDATE resellers SET quota_data_used_gb=?, configs_created=? WHERE id=?",
                     (stats.get("quota_data_used_gb", 0), stats.get("configs_created", 0), reseller_id))
        conn.commit()
    except Exception:
        pass


def create_reseller_record(data, actor="admin"):
    username = str(data.get("username", "")).strip()
    if not valid_username(username):
        raise PanelError(400, "Nom de revendeur invalide (3 à 32 caractères: lettres, chiffres, . _ -)")
    password = str(data.get("password") or "") or gen_password(12)
    if len(password) < 8:
        raise PanelError(400, "Mot de passe revendeur : 8 caractères minimum")
    try:
        quota_gb = int(float(str(data.get("quota_gb", 0) or 0)))
    except Exception:
        raise PanelError(400, "Quota data invalide (Go)")
    if quota_gb < 0:
        raise PanelError(400, "Quota data invalide")
    try:
        max_cfgs = int(data.get("max_configs", 0) or 0)
    except Exception:
        raise PanelError(400, "Nombre max de configurations invalide")
    if max_cfgs < 0:
        raise PanelError(400, "Nombre max de configurations invalide")
    allowed = parse_allowed_families_input(data.get("allowed_configs"))
    if data.get("expires_at"):
        dt = parse_date_value(str(data.get("expires_at")))
        if not dt:
            raise PanelError(400, "Date d'expiration revendeur invalide")
        expires = dt.strftime("%Y-%m-%d")
    else:
        try:
            days = int(data.get("days", 30) or 30)
        except Exception:
            raise PanelError(400, "Durée revendeur invalide")
        if days < 1 or days > 3650:
            raise PanelError(400, "Durée revendeur hors limites")
        expires = compute_expires("jours", days)
    conn = panel_db()
    try:
        cur = conn.execute(
            """INSERT INTO resellers (username, password_hash, quota_data_gb, max_configs, expires_at, allowed_configs)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (username, _hash_password(password), quota_gb, max_cfgs, expires, json.dumps(allowed)))
        rid = cur.lastrowid
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise PanelError(409, "Un revendeur avec ce nom existe déjà")
    row = conn.execute("SELECT * FROM resellers WHERE id=?", (rid,)).fetchone()
    conn.close()
    log_admin("create_reseller", username, f"quota_gb={quota_gb} max_configs={max_cfgs} "
              f"expires={expires} allowed={allowed} actor={actor}")
    pconn = panel_db()
    res = _reseller_map(pconn.execute("SELECT * FROM resellers WHERE id=?", (rid,)).fetchone())
    pconn.close()
    res["password"] = password
    return res


def update_reseller_record(reseller_id, data, actor="admin"):
    conn = panel_db()
    row = conn.execute("SELECT * FROM resellers WHERE id=?", (reseller_id,)).fetchone()
    if not row:
        conn.close()
        raise PanelError(404, "Revendeur introuvable")
    fields, params = [], []
    if "quota_gb" in data:
        try:
            q = int(float(str(data.get("quota_gb") or 0)))
        except Exception:
            conn.close(); raise PanelError(400, "Quota data invalide")
        if q < 0:
            conn.close(); raise PanelError(400, "Quota data invalide")
        fields.append("quota_data_gb=?"); params.append(q)
    if "max_configs" in data:
        try:
            m = int(data.get("max_configs") or 0)
        except Exception:
            conn.close(); raise PanelError(400, "Max configurations invalide")
        if m < 0:
            conn.close(); raise PanelError(400, "Max configurations invalide")
        fields.append("max_configs=?"); params.append(m)
    if "is_active" in data:
        val = 1 if str(data.get("is_active")).lower() in ("1", "true", "yes", "on") else 0
        fields.append("is_active=?"); params.append(val)
    if "allowed_configs" in data:
        allowed = parse_allowed_families_input(data.get("allowed_configs"))
        fields.append("allowed_configs=?"); params.append(json.dumps(allowed))
    if "expires_at" in data:
        dt = parse_date_value(str(data.get("expires_at") or ""))
        if not dt:
            conn.close(); raise PanelError(400, "Date d'expiration invalide")
        fields.append("expires_at=?"); params.append(dt.strftime("%Y-%m-%d"))
    if data.get("add_days"):
        try:
            days = int(data.get("add_days"))
        except Exception:
            conn.close(); raise PanelError(400, "Durée invalide")
        base = parse_date_value(row["expires_at"]) or datetime.now()
        if base < datetime.now():
            base = datetime.now()
        new_exp = base + timedelta(days=days)
        fields.append("expires_at=?"); params.append(new_exp.strftime("%Y-%m-%d"))
    new_pwd = None
    if data.get("password"):
        pwd = str(data.get("password"))
        if len(pwd) < 8:
            conn.close(); raise PanelError(400, "Mot de passe : 8 caractères minimum")
        fields.append("password_hash=?"); params.append(_hash_password(pwd))
        new_pwd = pwd
    if not fields:
        conn.close()
        raise PanelError(400, "Aucune modification à appliquer")
    params.append(reseller_id)
    conn.execute(f"UPDATE resellers SET {', '.join(fields)} WHERE id=?", params)
    if "is_active" in data and str(data.get("is_active")).lower() in ("0", "false", "no", "off"):
        conn.execute("DELETE FROM sessions WHERE role='reseller' AND reseller_id=?", (reseller_id,))
    conn.commit()
    row = conn.execute("SELECT * FROM resellers WHERE id=?", (reseller_id,)).fetchone()
    conn.close()
    out = _reseller_map(row)
    if new_pwd:
        out["password"] = new_pwd
    log_admin("update_reseller", str(reseller_id), f"fields={','.join(f.split('=')[0] for f in fields)} actor={actor}")
    return out


def delete_reseller_record(reseller_id, actor="admin", preserve_accounts=True):
    conn = panel_db()
    row = conn.execute("SELECT * FROM resellers WHERE id=?", (reseller_id,)).fetchone()
    if not row:
        conn.close()
        raise PanelError(404, "Revendeur introuvable")
    username = row["username"]
    # IMPORTANT: on ne supprime jamais les comptes VPN créés par le revendeur.
    conn.execute("DELETE FROM reseller_clients WHERE reseller_id=?", (reseller_id,))
    conn.execute("DELETE FROM sessions WHERE role='reseller' AND reseller_id=?", (reseller_id,))
    conn.execute("DELETE FROM resellers WHERE id=?", (reseller_id,))
    conn.commit()
    conn.close()
    log_admin("delete_reseller", username, f"id={reseller_id} comptes_clients_preserves={preserve_accounts} actor={actor}")
    return {"ok": True, "reseller_id": reseller_id, "username": username,
            "accounts_preserved": bool(preserve_accounts)}


def create_reseller_client(reseller, data, actor=None):
    r = dict(reseller)
    result = create_user_account(data, actor=actor or r.get("username", "reseller"), reseller=r)
    user = result["user"]
    configs = result["configs"]
    first = configs[0] if configs else {}
    pconn = panel_db()
    try:
        cur = pconn.execute(
            """INSERT INTO reseller_clients
               (reseller_id, user_id, client_name, config_id, server_address, server_port,
                ssh_user, ssh_pass, ssh_payload, path, mode, status, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)""",
            (r["id"], user["id"], user.get("name") or user.get("phone"),
             first.get("id"), first.get("server_address"), first.get("server_port"),
             first.get("ssh_user"), first.get("ssh_pass"), first.get("ssh_payload"),
             first.get("path"), first.get("mode") or first.get("family") or "multi",
             user.get("expires_at")))
        map_id = cur.lastrowid
        pconn.commit()
        stats = compute_reseller_stats(r)
        _refresh_reseller_cache(pconn, r["id"], stats)
    except Exception:
        pconn.rollback()
        pconn.close()
        delete_user_core(user["id"], actor=actor or r.get("username", "reseller"))
        raise
    row = pconn.execute("SELECT * FROM reseller_clients WHERE id=?", (map_id,)).fetchone()
    pconn.close()
    log_admin("reseller_create_client", f"{r.get('username')}→{user.get('phone')}",
              f"user_id={user['id']} families={','.join(normalize_families(data))}", username=actor or r.get("username", "reseller"))
    return {"client": dict(row), "user": user, "configs": configs,
            "sync_ok": result.get("sync_ok"), "sync_output": result.get("sync_output")}


def get_reseller_client_detail(reseller_id, mapping_id):
    pconn = panel_db()
    row = pconn.execute("SELECT * FROM reseller_clients WHERE id=? AND reseller_id=?",
                        (mapping_id, reseller_id)).fetchone()
    pconn.close()
    if not row:
        raise PanelError(404, "Client introuvable")
    m = dict(row)
    uid = m.get("user_id")
    if not uid:
        raise PanelError(404, "Compte client supprimé")
    conn = stivaros_db()
    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        conn.close()
        raise PanelError(404, "Compte client supprimé")
    configs = [dict(r) for r in conn.execute("SELECT * FROM vpn_configs WHERE user_id=? ORDER BY id", (uid,)).fetchall()]
    for c in configs:
        c["label"] = config_label(c)
    user = enrich_user_row(u, len(configs))
    conn.close()
    return {"client": m, "user": user, "configs": configs}


# ── Métriques système & tunnels ─────────────────────────────────────────────
_STATS_LOCK = threading.Lock()
_NET_PREV = {"t": None, "rx": 0, "tx": 0}


def _cpu_snapshot():
    with open("/proc/stat") as f:
        parts = f.readline().split()[1:]
    vals = [int(x) for x in parts]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    return sum(vals), idle


def _cpu_info():
    model = "CPU"
    freq = 0.0
    logical = 0
    phys = set()
    cur_phys, cur_core = None, None
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if not line.strip():
                    if cur_phys is not None and cur_core is not None:
                        phys.add((cur_phys, cur_core))
                    cur_phys, cur_core = None, None
                    continue
                k, _, v = line.partition(":")
                k = k.strip(); v = v.strip()
                if k == "model name":
                    model = v
                elif k == "processor":
                    logical += 1
                elif k == "cpu MHz":
                    try:
                        freq = max(freq, float(v))
                    except Exception:
                        pass
                elif k == "physical id":
                    cur_phys = v
                elif k == "core id":
                    cur_core = v
        if cur_phys is not None and cur_core is not None:
            phys.add((cur_phys, cur_core))
    except Exception:
        pass
    return {
        "model": model,
        "cores": len(phys) or logical or os.cpu_count() or 1,
        "logical_cores": logical or os.cpu_count() or 1,
        "frequency_mhz": round(freq, 1) if freq else 0,
    }


def _cpu_usage():
    try:
        with _STATS_LOCK:
            t1, i1 = _cpu_snapshot()
            time.sleep(0.08)
            t2, i2 = _cpu_snapshot()
        dt = t2 - t1
        if dt <= 0:
            return 0.0
        return round(max(0.0, min(100.0, 100.0 * (dt - (i2 - i1)) / dt)), 1)
    except Exception:
        return 0.0


def _memory_info():
    mem = {}
    try:
        for line in open("/proc/meminfo"):
            k, _, rest = line.partition(":")
            parts = rest.split()
            if parts:
                mem[k] = int(parts[0]) * 1024  # kB -> bytes
    except Exception:
        pass
    total = mem.get("MemTotal", 0)
    free = mem.get("MemFree", 0)
    avail = mem.get("MemAvailable", free)
    buffers = mem.get("Buffers", 0)
    cached = mem.get("Cached", 0)
    used = max(0, total - avail)
    swap_total = mem.get("SwapTotal", 0)
    swap_free = mem.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    return {
        "total": total, "used": used, "free": free, "available": avail,
        "buffers": buffers, "cached": cached,
        "percent": round(used / total * 100, 1) if total else 0,
        "used_human": fmt_bytes(used), "total_human": fmt_bytes(total),
        "available_human": fmt_bytes(avail),
        "swap_total": swap_total, "swap_used": swap_used, "swap_free": swap_free,
        "swap_percent": round(swap_used / swap_total * 100, 1) if swap_total else 0,
        "swap_total_human": fmt_bytes(swap_total), "swap_used_human": fmt_bytes(swap_used),
    }


def _disk_info(path=None):
    path = path or (INSTALL_DIR if os.path.isdir(INSTALL_DIR) else "/")
    try:
        st = os.statvfs(path)
        total = st.f_frsize * st.f_blocks
        free = st.f_frsize * st.f_bavail
        used = total - free
        return {
            "path": path, "total": total, "used": used, "free": free,
            "percent": round(used / total * 100, 1) if total else 0,
            "used_human": fmt_bytes(used), "total_human": fmt_bytes(total),
            "free_human": fmt_bytes(free),
        }
    except Exception:
        return {"path": path, "total": 0, "used": 0, "free": 0, "percent": 0,
                "used_human": "0 B", "total_human": "0 B", "free_human": "0 B"}


def _network_info():
    rx = tx = rxp = txp = 0
    try:
        for line in open("/proc/net/dev"):
            if ":" not in line:
                continue
            name, data = line.split(":", 1)
            if name.strip() == "lo":
                continue
            parts = data.split()
            if len(parts) >= 16:
                rx += int(parts[0]); rxp += int(parts[1])
                tx += int(parts[8]); txp += int(parts[9])
    except Exception:
        pass
    now = time.monotonic()
    up = down = 0.0
    with _STATS_LOCK:
        prev = _NET_PREV.copy()
        if prev["t"] is not None and now > prev["t"]:
            dt = now - prev["t"]
            up = max(0.0, (tx - prev["tx"]) / dt)
            down = max(0.0, (rx - prev["rx"]) / dt)
        _NET_PREV.update({"t": now, "rx": rx, "tx": tx})
    return {
        "bytes_sent": tx, "bytes_recv": rx, "packets_sent": txp, "packets_recv": rxp,
        "upload_speed": round(up), "download_speed": round(down),
        "upload_speed_human": fmt_bytes(up) + "/s", "download_speed_human": fmt_bytes(down) + "/s",
        "bytes_sent_human": fmt_bytes(tx), "bytes_recv_human": fmt_bytes(rx),
        "total_bytes": rx + tx, "total_human": fmt_bytes(rx + tx),
    }


def _connections_info():
    tcp = udp = established = 0
    for proto, path in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"),
                        ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")):
        try:
            with open(path) as f:
                lines = f.readlines()[1:]
            if proto.startswith("tcp"):
                tcp += len(lines)
                for l in lines:
                    cols = l.split()
                    if len(cols) > 3 and cols[3] == "01":
                        established += 1
            else:
                udp += len(lines)
        except Exception:
            pass
    return {"tcp": tcp, "udp": udp, "established": established, "total": tcp + udp}


def _uptime_info():
    sys_up = 0.0
    try:
        sys_up = float(open("/proc/uptime").read().split()[0])
    except Exception:
        pass
    xray_up = 0.0
    try:
        r = subprocess.run(["systemctl", "show", "xray", "-p", "ActiveEnterTimestampMonotonic", "--value"],
                           capture_output=True, text=True, timeout=2)
        val = r.stdout.strip()
        if val and val.isdigit() and int(val) > 0:
            xray_up = max(0.0, sys_up - int(val) / 1_000_000.0)
    except Exception:
        pass
    return {"system_seconds": int(sys_up), "xray_seconds": int(xray_up)}


def _service_exists(name):
    for d in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"):
        if os.path.exists(os.path.join(d, f"{name}.service")) or os.path.exists(os.path.join(d, name)):
            return True
    return False


def _service_state(name):
    try:
        r = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=2)
        state = (r.stdout or "").strip() or "inactive"
        if state in ("active", "activating"):
            return state
        if not _service_exists(name):
            return "not_installed"
        return state
    except Exception:
        return "unknown"


def tunnel_overview():
    out = {}
    for key, d in TUNNEL_DEFS.items():
        sub = {}
        states = []
        for svc in d["services"]:
            st = _service_state(svc)
            sub[svc] = st
            states.append(st)
            if st == "active":
                break
        active = any(s == "active" for s in states) if key == "ssh" else all(s == "active" for s in states)
        if active:
            status = "active"
        elif any(s == "active" for s in states):
            status = "degraded"
        elif all(s == "not_installed" for s in states):
            status = "not_installed"
        else:
            status = "inactive"
        out[key] = {
            "key": key, "label": d["label"], "port": d["port"], "desc": d["desc"],
            "status": status, "services": sub,
        }
    return out


def system_stats():
    conn = stivaros_db()
    users = [dict(r) for r in conn.execute("SELECT * FROM users").fetchall()]
    cfg_counts = {r["mode"]: r["c"] for r in conn.execute(
        "SELECT COALESCE(NULLIF(mode,''), NULLIF(isp,''), 'xray') AS mode, COUNT(*) c FROM vpn_configs GROUP BY 1").fetchall()}
    total_configs = conn.execute("SELECT COUNT(*) c FROM vpn_configs").fetchone()["c"]
    servers = conn.execute("SELECT COUNT(DISTINCT server_address) c FROM vpn_configs WHERE server_address!=''").fetchone()["c"]
    active_cfgs = conn.execute(
        """SELECT COUNT(*) c FROM vpn_configs v JOIN users u ON u.id=v.user_id
           WHERE u.active=1 AND (u.expires_at IS NULL OR substr(u.expires_at,1,10) >= DATE('now'))""").fetchone()["c"]
    total_quota_mb = sum(int(u.get("quota_mb") or 0) for u in users)
    conn.close()
    active_users = sum(1 for u in users if user_status(u) == "active")
    expired_users = sum(1 for u in users if user_status(u) == "expired")
    blocked_users = sum(1 for u in users if user_status(u) == "blocked")
    try:
        load1, load5, load15 = os.getloadavg()
    except Exception:
        load1 = load5 = load15 = 0.0
    os_name = "Linux"
    try:
        for line in open("/etc/os-release"):
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[1].strip().strip('"')
                break
    except Exception:
        pass
    return {
        "total_configs": total_configs,
        "active_configs": active_cfgs,
        "total_users": len(users),
        "active_users": active_users,
        "expired_users": expired_users,
        "blocked_users": blocked_users,
        "servers": servers,
        "configs_by_mode": cfg_counts,
        "tunnels": {k: v["status"] for k, v in tunnel_overview().items()},
        "total_quota_gb": round(total_quota_mb / 1024.0, 2),
        "system": {
            "hostname": socket.gethostname(),
            "os": os_name,
            "kernel": os.uname().release,
            "cpu": {**_cpu_info(), "percent": _cpu_usage()},
            "memory": _memory_info(),
            "disk": _disk_info(),
            "network": _network_info(),
            "connections": _connections_info(),
            "load": {"one": round(load1, 2), "five": round(load5, 2), "fifteen": round(load15, 2)},
            "uptime": _uptime_info(),
        },
    }


def add_configs_to_user(user_id, data, actor="admin"):
    families = normalize_families(data, require_nonempty=True)
    conn = stivaros_db()
    try:
        user = get_user_or_404(conn, user_id)
    except Exception:
        conn.close()
        raise
    phone = str(user["phone"] or "")
    expires = user["expires_at"] or ""
    created = []
    try:
        created = insert_configs_for_families(conn, user_id, families, phone, expires)
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    conn.close()
    sync_ok, sync_out = sync_tunnels()
    log_admin("add_configs", f"user={user_id}", f"families={','.join(families)} actor={actor}")
    return {"configs": created, "sync_ok": sync_ok, "sync_output": sync_out}


def delete_config_core(config_id, actor="admin"):
    conn = stivaros_db()
    row = conn.execute("SELECT * FROM vpn_configs WHERE id=?", (config_id,)).fetchone()
    if not row:
        conn.close()
        raise PanelError(404, "Configuration introuvable")
    cfg = dict(row)
    mode = cfg.get("mode") or ""
    ssh_user = cfg.get("ssh_user") or ""
    zivpn_pw = cfg.get("zivpn_password") or ""
    conn.execute("DELETE FROM vpn_configs WHERE id=?", (config_id,))
    conn.commit()
    if mode in ("orange_fast5", "sshslowdns") and ssh_user:
        still = conn.execute("SELECT 1 FROM vpn_configs WHERE ssh_user=? LIMIT 1", (ssh_user,)).fetchone()
        if not still:
            _delete_linux_user(ssh_user, fast5=(mode == "orange_fast5"))
    zivpn_removed = False
    if mode == "zivpn" and zivpn_pw:
        still = conn.execute("SELECT 1 FROM vpn_configs WHERE zivpn_password=? LIMIT 1", (zivpn_pw,)).fetchone()
        if not still:
            _remove_zivpn_passwords({zivpn_pw})
            zivpn_removed = True
    conn.close()
    try:
        pconn = panel_db()
        pconn.execute("UPDATE reseller_clients SET config_id=NULL WHERE config_id=?", (config_id,))
        pconn.commit()
        pconn.close()
    except Exception:
        pass
    sync_ok, sync_out = sync_tunnels()
    log_admin("delete_config", str(config_id), f"user_id={cfg.get('user_id')} mode={mode} actor={actor}")
    return {"config_id": config_id, "user_id": cfg.get("user_id"), "mode": mode,
            "sync_ok": sync_ok, "sync_output": sync_out}


def reset_user_usage(user_id, actor="admin"):
    conn = stivaros_db()
    get_user_or_404(conn, user_id)
    conn.execute("UPDATE users SET bytes_used=0 WHERE id=?", (user_id,))
    conn.commit()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    log_admin("reset_usage", str(user_id), f"actor={actor}")
    return {"user": enrich_user_row(row)}


def get_hosts_payload():
    of3 = orange_fast3_get()
    of4 = orange_fast4_get()
    ns4, nv4, pub = slowdns_info()
    return {
        "server_address": get_server_address(),
        "slowdns": {"ns4": ns4, "nv4": nv4, "pubkey": pub},
        "orange": {"host": get_simple_host("orange")},
        "orange_fast": {"host": get_simple_host("orange_fast")},
        "orange_fast2": {"host": get_simple_host("orange_fast2")},
        "orange_fast3": {"address": of3["address"], "port": of3["port"], "user": of3["user"],
                         "pass": of3["pass"], "payload": of3["payload"], "path": of3["path"]},
        "orange_fast4": {"address": of4["address"], "port": of4["port"], "user": of4["user"],
                         "pass": of4["pass"], "payload": of4["payload"], "path": of4["path"]},
        "orange_fast5": {"address": ORANGE_FAST5_ADDR, "port": ORANGE_FAST5_PORT,
                         "path": ORANGE_FAST5_PATH, "payload": ORANGE_FAST5_PAYLOAD_DEFAULT,
                         "readonly": True},
        "mtn_unlimited": {"host": get_simple_host("mtn_unlimited")},
    }


def _valid_host(value):
    v = str(value or "").strip()
    if not v or len(v) > 253 or any(c.isspace() for c in v) or ".." in v:
        return False
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", v):
        return all(0 <= int(p) <= 255 for p in v.split("."))
    return bool(re.match(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z0-9-]{2,}$", v))


def update_hosts_payload(data, actor="admin"):
    conn = stivaros_db()
    changes = []
    try:
        def set_simple(key, filename, column, where_sql):
            if key not in data:
                return
            val = str(data.get(key) or "").strip()
            if not _valid_host(val):
                raise PanelError(400, f"Host invalide pour {key} : {val}")
            _write_secret(os.path.join(INSTALL_DIR, filename), val + "\n", 0o600)
            conn.execute(f"UPDATE vpn_configs SET {column}=? WHERE {where_sql}", (val,))
            changes.append(key)

        set_simple("orange", "orange_host.txt", "host", "isp='orange' AND mode='xray'")
        set_simple("orange_fast", "orange_fast_host.txt", "host", "isp='orange_fast' AND mode='orange_fast'")
        set_simple("orange_fast2", "orange_fast2_host.txt", "host", "isp='orange_fast2' AND mode='orange_fast2'")
        set_simple("mtn_unlimited", "mtn_unlimited_host.txt", "host", "isp='mtn' AND mode='mtn_unlimited'")

        def set_shared(prefix, mode, default_addr):
            if not any(k in data for k in (f"{prefix}_address", f"{prefix}_user", f"{prefix}_pass", f"{prefix}_payload")):
                return
            addr = str(data.get(f"{prefix}_address", "") or "").strip()
            user = str(data.get(f"{prefix}_user", "") or "").strip()
            pwd = str(data.get(f"{prefix}_pass", "") or "").strip()
            payload = data.get(f"{prefix}_payload")
            if addr:
                if not _valid_host(addr):
                    raise PanelError(400, f"Adresse {prefix} invalide")
                _write_secret(os.path.join(INSTALL_DIR, f"{prefix}_host.txt"), addr + "\n", 0o600)
                conn.execute(
                    f"UPDATE vpn_configs SET server_address=?, sni=?, host=? WHERE mode=?",
                    (addr, addr, addr, mode))
                changes.append(f"{prefix}_address")
            if user:
                if not re.match(r"^[A-Za-z0-9._-]{1,48}$", user):
                    raise PanelError(400, f"Utilisateur {prefix} invalide")
                _write_secret(os.path.join(INSTALL_DIR, f"{prefix}_user.txt"), user + "\n", 0o600)
                conn.execute("UPDATE vpn_configs SET ssh_user=? WHERE mode=?", (user, mode))
                changes.append(f"{prefix}_user")
            if pwd:
                if len(pwd) > 128 or "\n" in pwd or "\r" in pwd:
                    raise PanelError(400, f"Mot de passe {prefix} invalide")
                _write_secret(os.path.join(INSTALL_DIR, f"{prefix}_pass.txt"), pwd + "\n", 0o600)
                conn.execute("UPDATE vpn_configs SET ssh_pass=? WHERE mode=?", (pwd, mode))
                changes.append(f"{prefix}_pass")
            if payload is not None and str(payload) != "":
                pl = str(payload)
                if len(pl) > 65536:
                    raise PanelError(400, f"Payload {prefix} trop long")
                _write_secret(os.path.join(INSTALL_DIR, f"{prefix}_payload.txt"), pl, 0o600)
                conn.execute("UPDATE vpn_configs SET ssh_payload=? WHERE mode=?", (pl, mode))
                changes.append(f"{prefix}_payload")

        set_shared("orange_fast3", "orange_fast3", ORANGE_FAST3_ADDR)
        set_shared("orange_fast4", "orange_fast4", ORANGE_FAST4_ADDR)
        if not changes:
            raise PanelError(400, "Aucune modification de host à appliquer")
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    conn.close()
    log_admin("update_hosts", ",".join(changes), f"actor={actor}")
    return {"changed": changes, "hosts": get_hosts_payload()}


def update_reseller_client_record(reseller, mapping_id, data, actor=None):
    r = dict(reseller)
    pconn = panel_db()
    row = pconn.execute("SELECT * FROM reseller_clients WHERE id=? AND reseller_id=?",
                        (mapping_id, r["id"])).fetchone()
    pconn.close()
    if not row:
        raise PanelError(404, "Client introuvable")
    uid = row["user_id"]
    if not uid:
        raise PanelError(404, "Compte client supprimé")
    conn = stivaros_db()
    urow = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    if not urow:
        raise PanelError(404, "Compte client supprimé")
    update = {}
    if "name" in data:
        update["name"] = data.get("name")
    if "active" in data:
        update["active"] = data.get("active")
    if "quota_mb" in data or "quota_gb" in data:
        new_q = parse_quota_mb(data)
        old_q = int(urow["quota_mb"] or 0)
        stats = compute_reseller_stats(r)
        total_mb = int(r.get("quota_data_gb") or 0) * 1024
        if total_mb > 0:
            if new_q == 0:
                raise PanelError(400, "Quota illimité interdit pour un revendeur limité")
            if stats["used_quota_mb"] + (new_q - old_q) > total_mb:
                raise PanelError(400, "Quota revendeur dépassé")
        update["quota_mb"] = new_q
    reseller_exp = parse_date_value(r.get("expires_at"))
    if data.get("expires_at"):
        dt = parse_date_value(str(data.get("expires_at")))
        if not dt:
            raise PanelError(400, "Date d'expiration invalide")
        if reseller_exp and dt.date() > reseller_exp.date():
            raise PanelError(400, "L'expiration dépasse celle du revendeur")
        update["expires_at"] = data.get("expires_at")
    elif data.get("add_days") not in (None, ""):
        try:
            days = int(data.get("add_days"))
        except Exception:
            raise PanelError(400, "Nombre de jours invalide")
        if days < 1 or days > 3650:
            raise PanelError(400, "Nombre de jours hors limites")
        base = parse_date_value(urow["expires_at"])
        if base is None or base < datetime.now():
            base = datetime.now()
        new_dt = base + timedelta(days=days)
        if reseller_exp and new_dt.date() > reseller_exp.date():
            raise PanelError(400, "L'expiration dépasse celle du revendeur")
        at = str(urow["account_type"] or "jours")
        update["expires_at"] = new_dt.strftime("%Y-%m-%d") if at == "jours" else new_dt.strftime("%Y-%m-%d %H:%M:%S")
    if not update:
        raise PanelError(400, "Aucune modification à appliquer")
    result = update_user_core(uid, update, actor=actor or r.get("username", "reseller"))
    return get_reseller_client_detail(r["id"], mapping_id)


def delete_reseller_client_record(reseller, mapping_id, confirm, actor=None):
    r = dict(reseller)
    pconn = panel_db()
    row = pconn.execute("SELECT * FROM reseller_clients WHERE id=? AND reseller_id=?",
                        (mapping_id, r["id"])).fetchone()
    pconn.close()
    if not row:
        raise PanelError(404, "Client introuvable")
    uid = row["user_id"]
    if uid:
        conn = stivaros_db()
        u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        if u and str(confirm or "") not in (str(u["phone"]), "SUPPRIMER"):
            raise PanelError(400, "Confirmation requise : saisissez le numéro du client")
        try:
            result = delete_user_core(uid, actor=actor or r.get("username", "reseller"))
        except PanelError as e:
            if e.status != 404:
                raise
            result = {"ok": True, "user_id": uid}
    else:
        result = {"ok": True, "user_id": None}
    pconn = panel_db()
    pconn.execute("DELETE FROM reseller_clients WHERE id=? AND reseller_id=?", (mapping_id, r["id"]))
    pconn.commit()
    stats = compute_reseller_stats(r)
    _refresh_reseller_cache(pconn, r["id"], stats)
    pconn.close()
    log_admin("reseller_delete_client", f"{r.get('username')}→id={mapping_id}",
              f"user_id={uid} actor={actor or r.get('username')}", username=actor or r.get("username", "reseller"))
    return {"deleted": True, "mapping_id": mapping_id, "user_id": uid, "sync_ok": result.get("sync_ok")}


# ── Catalogue & réponses API ────────────────────────────────────────────────
def families_catalog():
    out = []
    for key, f in FAMILIES.items():
        out.append({"key": key, "label": f["label"], "desc": f["desc"],
                    "count": f["count"], "group": f["group"]})
    return out


def admin_quota_overview():
    conn = stivaros_db()
    rows = [dict(r) for r in conn.execute(
        "SELECT id, phone, name, quota_mb, bytes_used, active, expires_at FROM users ORDER BY id DESC").fetchall()]
    conn.close()
    out = []
    limit_total = used_total = 0
    limited = 0
    over = 0
    near = 0
    for u in rows:
        q = int(u.get("quota_mb") or 0)
        used = int(u.get("bytes_used") or 0)
        limit = q * 1024 * 1024 if q > 0 else 0
        pct = round(used / limit * 100, 1) if limit else 0
        if q > 0:
            limited += 1
            limit_total += limit
            used_total += used
            if used >= limit:
                over += 1
            elif pct >= 80:
                near += 1
        status = user_status(u)
        out.append({
            "id": u["id"], "phone": u["phone"], "name": u["name"] or "",
            "quota_mb": q, "quota_human": fmt_bytes(limit) if q > 0 else "Illimité",
            "bytes_used": used, "used_human": fmt_bytes(used), "pct_used": pct,
            "status": status, "active": bool(u["active"]), "expires_at": u["expires_at"],
        })
    state_path = os.path.join(INSTALL_DIR, "quota_state.json")
    state_entries = 0
    if os.path.exists(state_path):
        try:
            state_entries = len(json.load(open(state_path)))
        except Exception:
            pass
    return {
        "summary": {
            "users_total": len(rows), "users_limited": limited, "users_unlimited": len(rows) - limited,
            "over_quota": over, "near_quota": near,
            "quota_total_bytes": limit_total, "quota_total_human": fmt_bytes(limit_total),
            "used_total_bytes": used_total, "used_total_human": fmt_bytes(used_total),
            "pct_used": round(used_total / limit_total * 100, 1) if limit_total else 0,
            "state_entries": state_entries,
        },
        "users": out,
    }


def admin_export_data():
    conn1 = stivaros_db()
    users = [dict(r) for r in conn1.execute("SELECT * FROM users ORDER BY id").fetchall()]
    configs = [dict(r) for r in conn1.execute("SELECT * FROM vpn_configs ORDER BY id").fetchall()]
    conn1.close()
    for c in configs:
        c["label"] = config_label(c)
    pconn = panel_db()
    resellers = []
    for r in pconn.execute("SELECT * FROM resellers ORDER BY id").fetchall():
        rd = compute_reseller_stats(dict(r))
        resellers.append(rd)
    pconn.close()
    return {"generated_at": now_str(), "users": users, "configs": configs,
            "resellers": resellers, "hosts": get_hosts_payload()}


def _parse_int(value, label="Identifiant"):
    try:
        return int(value)
    except Exception:
        raise PanelError(400, f"{label} invalide")


def _require_dict(value):
    if not isinstance(value, dict):
        raise PanelError(400, "Objet JSON attendu")
    return value


def _ensure_php_less(value):
    return value


def _run_tunnel_action(key, action):
    if key == "all":
        if action == "sync":
            ok, out = sync_tunnels()
            return {"ok": ok, "output": out, "tunnels": tunnel_overview()}
        raise PanelError(400, "Action globale non supportée")
    if key not in TUNNEL_DEFS:
        raise PanelError(404, "Tunnel inconnu")
    if action == "sync":
        ok, out = sync_tunnels()
        return {"ok": ok, "output": out, "tunnels": tunnel_overview()}
    if action == "ensure":
        script = None
        for cand in (os.path.join(INSTALL_DIR, "stivaros.sh"), "/usr/local/bin/stivaros.sh"):
            if os.path.exists(cand):
                script = cand
                break
        if not script:
            raise PanelError(500, "stivaros.sh introuvable")
        env = {**os.environ, "STIVAROS_NOPAUSE": "1"}
        try:
            r = subprocess.run(["bash", script, "--ensure-tunnel", TUNNEL_DEFS[key]["ensure"]],
                               capture_output=True, text=True, timeout=240, env=env)
        except subprocess.TimeoutExpired:
            raise PanelError(504, "Délai dépassé lors de la vérification du tunnel")
        return {"ok": r.returncode == 0, "output": ((r.stdout or "") + (r.stderr or ""))[-6000:],
                "tunnels": tunnel_overview()}
    if action in ("restart", "start", "stop"):
        results = []
        ran = False
        for svc in TUNNEL_DEFS[key]["services"]:
            if not _service_exists(svc):
                results.append({"service": svc, "ok": False, "message": "service non installé"})
                continue
            ran = True
            try:
                r = subprocess.run(["systemctl", action, svc], capture_output=True, text=True,
                                   timeout=40)
                results.append({"service": svc, "ok": r.returncode == 0,
                                "message": ((r.stdout or "") + (r.stderr or "")).strip()[-500:]})
            except Exception as e:
                results.append({"service": svc, "ok": False, "message": str(e)})
        if not ran:
            raise PanelError(400, "Aucun service systemd trouvé pour ce tunnel")
        return {"ok": all(x["ok"] for x in results), "results": results,
                "tunnels": tunnel_overview()}
    raise PanelError(400, "Action inconnue")


def _login_auth(username, password, ip):
    username = (username or "").strip()
    if not username or not password:
        raise PanelError(400, "Nom d'utilisateur et mot de passe requis")
    key = f"{ip}:{username.lower()}"
    if login_locked(key):
        raise PanelError(429, "Trop de tentatives. Réessayez dans quelques minutes.")
    pconn = panel_db()
    admin_user = get_setting(pconn, "admin_username", "admin") or "admin"
    admin_hash = get_setting(pconn, "admin_password_hash")
    if username == admin_user and admin_hash and verify_password(admin_hash, password):
        pconn.close()
        login_ok(key)
        return {"role": "admin", "username": username, "reseller": None}
    row = pconn.execute("SELECT * FROM resellers WHERE username=?", (username,)).fetchone()
    pconn.close()
    if row and row["is_active"] and verify_password(row["password_hash"], password):
        if row["expires_at"] and not expires_is_future(row["expires_at"]):
            login_fail(key)
            raise PanelError(403, "Compte revendeur expiré")
        login_ok(key)
        return {"role": "reseller", "username": username, "reseller": dict(row)}
    login_fail(key)
    raise PanelError(401, "Identifiants incorrects")


def _change_password(session, token, data):
    current = str(data.get("current_password") or "")
    new = str(data.get("new_password") or "")
    if not current or not new:
        raise PanelError(400, "Mot de passe actuel et nouveau requis")
    if len(new) < 8:
        raise PanelError(400, "Le nouveau mot de passe doit contenir au moins 8 caractères")
    pconn = panel_db()
    if session["role"] == "admin":
        stored = get_setting(pconn, "admin_password_hash")
        if not stored or not verify_password(stored, current):
            pconn.close()
            raise PanelError(403, "Mot de passe actuel incorrect")
        set_setting(pconn, "admin_password_hash", _hash_password(new))
        # Déconnecte les autres sessions admin
        th = hashlib.sha256(token.encode()).hexdigest() if token else ""
        pconn.execute("DELETE FROM sessions WHERE role='admin' AND token_hash!=?", (th,))
        pconn.commit()
        pconn.close()
        # Met à jour le fichier d'identifiants (chmod 600) pour que stivaros.sh
        # affiche toujours le mot de passe courant.
        try:
            os.makedirs(BASE_DIR, exist_ok=True)
            tmp = CREDENTIALS_FILE + ".tmp"
            with open(tmp, "w") as f:
                f.write(f"{session['username']}\n{new}\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, CREDENTIALS_FILE)
        except Exception as e:
            print(f"[panel] mise à jour admin_credentials.txt: {e}", file=sys.stderr)
        log_admin("change_password", session["username"], f"actor={session['username']}")
    else:
        row = pconn.execute("SELECT * FROM resellers WHERE id=?", (session.get("reseller_id"),)).fetchone()
        if not row or not verify_password(row["password_hash"], current):
            pconn.close()
            raise PanelError(403, "Mot de passe actuel incorrect")
        pconn.execute("UPDATE resellers SET password_hash=? WHERE id=?",
                      (_hash_password(new), session["reseller_id"]))
        th = hashlib.sha256(token.encode()).hexdigest() if token else ""
        pconn.execute("DELETE FROM sessions WHERE role='reseller' AND reseller_id=? AND token_hash!=?",
                      (session["reseller_id"], th))
        pconn.commit()
        pconn.close()
        log_admin("change_password", session["username"], f"reseller_id={session.get('reseller_id')}",
                  username=session["username"])
    return {"changed": True}


def dispatch_admin(session, method, sub, query, data):
    actor = session["username"]
    rid = _parse_int(sub[1]) if len(sub) > 1 and sub[0] in ("users", "configs", "resellers") else None

    if sub == ["stats"] and method == "GET":
        stats = system_stats()
        pconn = panel_db()
        stats["resellers_total"] = pconn.execute("SELECT COUNT(*) c FROM resellers").fetchone()["c"]
        stats["resellers_active"] = pconn.execute(
            "SELECT COUNT(*) c FROM resellers WHERE is_active=1").fetchone()["c"]
        try:
            stats["clients_total"] = pconn.execute("SELECT COUNT(*) c FROM reseller_clients").fetchone()["c"]
        except Exception:
            stats["clients_total"] = 0
        pconn.close()
        return stats

    if sub == ["families"] and method == "GET":
        return {"families": families_catalog()}

    if sub == ["users"]:
        if method == "GET":
            search = (query.get("search", [""])[0] or "").strip()
            return {"users": list_users_enriched(search)}
        if method == "POST":
            return create_user_account(_require_dict(data), actor=actor)

    if len(sub) == 2 and sub[0] == "users" and rid is not None:
        if method == "GET":
            conn = stivaros_db()
            row = get_user_or_404(conn, rid)
            configs = [dict(r) for r in conn.execute(
                "SELECT * FROM vpn_configs WHERE user_id=? ORDER BY id", (rid,)).fetchall()]
            for c in configs:
                c["label"] = config_label(c)
            user = enrich_user_row(row, len(configs))
            conn.close()
            return {"user": user, "configs": configs}
        if method == "PUT":
            return update_user_core(rid, _require_dict(data), actor=actor)
        if method == "DELETE":
            conn = stivaros_db()
            row = get_user_or_404(conn, rid)
            phone = str(row["phone"] or "")
            conn.close()
            confirm = str((data or {}).get("confirm") or "")
            if confirm != phone:
                raise PanelError(400, "Confirmation requise : saisissez le numéro de téléphone du compte")
            return delete_user_core(rid, actor=actor)

    if len(sub) == 3 and sub[0] == "users" and rid is not None:
        if sub[2] == "configs" and method == "POST":
            return add_configs_to_user(rid, _require_dict(data), actor=actor)
        if sub[2] == "reset-usage" and method == "POST":
            return reset_user_usage(rid, actor=actor)

    if sub == ["configs"] and method == "GET":
        mode = (query.get("mode", [""])[0] or "").strip()
        isp = (query.get("isp", [""])[0] or "").strip()
        search = (query.get("search", [""])[0] or "").strip()
        uid_raw = (query.get("user_id", [""])[0] or "").strip()
        uid = _parse_int(uid_raw, "user_id") if uid_raw else None
        return {"configs": list_configs_enriched(mode, isp, uid, search)}

    if len(sub) == 2 and sub[0] == "configs" and rid is not None:
        if method == "GET":
            conn = stivaros_db()
            r = conn.execute("""SELECT v.*, u.phone AS user_phone, u.name AS user_name
                                FROM vpn_configs v LEFT JOIN users u ON u.id=v.user_id
                                WHERE v.id=?""", (rid,)).fetchone()
            conn.close()
            if not r:
                raise PanelError(404, "Configuration introuvable")
            c = dict(r)
            c["label"] = config_label(c)
            return {"config": c}
        if method == "DELETE":
            confirm = str((data or {}).get("confirm") or "")
            if confirm != str(rid):
                raise PanelError(400, "Confirmation requise : saisissez l'identifiant de la configuration")
            return delete_config_core(rid, actor=actor)

    if sub == ["hosts"]:
        if method == "GET":
            return {"hosts": get_hosts_payload()}
        if method == "PUT":
            return update_hosts_payload(_require_dict(data), actor=actor)

    if sub == ["tunnels"] and method == "GET":
        return {"tunnels": list(tunnel_overview().values())}

    if len(sub) == 3 and sub[0] == "tunnels" and method == "POST":
        return _run_tunnel_action(sub[1], sub[2])

    if sub == ["sync"] and method == "POST":
        ok, out = sync_tunnels()
        return {"ok": ok, "output": out, "tunnels": tunnel_overview()}

    if sub == ["resellers"]:
        if method == "GET":
            pconn = panel_db()
            rows = [dict(r) for r in pconn.execute("SELECT * FROM resellers ORDER BY id DESC").fetchall()]
            pconn.close()
            out = []
            for r in rows:
                st = compute_reseller_stats(r)
                st["allowed_labels"] = [FAMILIES[f]["label"] for f in st["allowed_configs"]]
                out.append(st)
            return {"resellers": out}
        if method == "POST":
            return {"reseller": create_reseller_record(_require_dict(data), actor=actor)}

    if len(sub) == 2 and sub[0] == "resellers" and rid is not None:
        if method == "GET":
            pconn = panel_db()
            row = pconn.execute("SELECT * FROM resellers WHERE id=?", (rid,)).fetchone()
            pconn.close()
            if not row:
                raise PanelError(404, "Revendeur introuvable")
            st = compute_reseller_stats(dict(row))
            st["allowed_labels"] = [FAMILIES[f]["label"] for f in st["allowed_configs"]]
            return {"reseller": st}
        if method == "PUT":
            return {"reseller": update_reseller_record(rid, _require_dict(data), actor=actor)}
        if method == "DELETE":
            pconn = panel_db()
            row = pconn.execute("SELECT * FROM resellers WHERE id=?", (rid,)).fetchone()
            pconn.close()
            if not row:
                raise PanelError(404, "Revendeur introuvable")
            confirm = str((data or {}).get("confirm") or "")
            if confirm != row["username"]:
                raise PanelError(400, "Confirmation requise : saisissez le nom du revendeur")
            res = delete_reseller_record(rid, actor=actor, preserve_accounts=True)
            res["note"] = "Les comptes VPN créés par ce revendeur sont conservés."
            return res

    if len(sub) == 3 and sub[0] == "resellers" and rid is not None:
        if sub[2] == "clients" and method == "GET":
            pconn = panel_db()
            row = pconn.execute("SELECT * FROM resellers WHERE id=?", (rid,)).fetchone()
            pconn.close()
            if not row:
                raise PanelError(404, "Revendeur introuvable")
            return {"clients": reseller_clients_rows(rid)}
        if sub[2] == "reset-password" and method == "POST":
            newpwd = str((data or {}).get("password") or "") or gen_password(12)
            return {"reseller": update_reseller_record(rid, {"password": newpwd}, actor=actor),
                    "password": newpwd}

    if sub == ["devices"] and method == "GET":
        conn = stivaros_db()
        rows = [dict(r) for r in conn.execute(
            """SELECT id, phone, name, device_install_id, multi_device, app_version,
                      allowed_uuids, active, expires_at, created_at
               FROM users WHERE COALESCE(device_install_id,'')!='' ORDER BY id DESC""").fetchall()]
        conn.close()
        return {"devices": rows}

    if sub == ["logs"] and method == "GET":
        limit = _parse_int((query.get("limit", ["200"])[0] or "200"), "limit")
        limit = max(1, min(limit, 1000))
        pconn = panel_db()
        rows = [dict(r) for r in pconn.execute(
            "SELECT * FROM admin_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
        pconn.close()
        return {"logs": rows}

    if sub == ["quota"] and method == "GET":
        return admin_quota_overview()

    if sub == ["export"] and method == "GET":
        return admin_export_data()

    raise PanelError(404, "Route administrateur introuvable")


def dispatch_reseller(session, method, sub, query, data):
    rid = _parse_int(sub[1]) if len(sub) > 1 and sub[0] == "clients" else None
    pconn = panel_db()
    rrow = pconn.execute("SELECT * FROM resellers WHERE id=?", (session.get("reseller_id"),)).fetchone()
    pconn.close()
    if not rrow:
        raise PanelError(401, "Compte revendeur introuvable")
    reseller = dict(rrow)
    if not reseller.get("is_active") or (reseller.get("expires_at") and not expires_is_future(reseller.get("expires_at"))):
        raise PanelError(403, "Compte revendeur désactivé ou expiré")
    actor = reseller["username"]

    def catalog_for_reseller():
        allowed = reseller_allowed_families(reseller)
        out = []
        for f in families_catalog():
            f["allowed"] = f["key"] in allowed
            out.append(f)
        return out

    if sub == ["stats"] and method == "GET":
        st = compute_reseller_stats(reseller)
        st["allowed_labels"] = [FAMILIES[f]["label"] for f in st["allowed_configs"]]
        return {"stats": st, "families": catalog_for_reseller()}

    if sub == ["families"] and method == "GET":
        return {"families": catalog_for_reseller()}

    if sub == ["clients"]:
        if method == "GET":
            return {"clients": reseller_clients_rows(reseller["id"])}
        if method == "POST":
            return create_reseller_client(reseller, _require_dict(data), actor=actor)

    if len(sub) == 2 and sub[0] == "clients" and rid is not None:
        if method == "GET":
            return get_reseller_client_detail(reseller["id"], rid)
        if method == "PUT":
            return update_reseller_client_record(reseller, rid, _require_dict(data), actor=actor)
        if method == "DELETE":
            confirm = str((data or {}).get("confirm") or "")
            return delete_reseller_client_record(reseller, rid, confirm, actor=actor)

    raise PanelError(404, "Route revendeur introuvable")


def dispatch_api(handler, session, method, path, query, data):
    if path == "/api/auth/me" and method == "GET":
        info = {"username": session["username"], "role": session["role"]}
        if session["role"] == "reseller":
            pconn = panel_db()
            row = pconn.execute("SELECT * FROM resellers WHERE id=?", (session["reseller_id"],)).fetchone()
            pconn.close()
            if not row:
                raise PanelError(401, "Compte revendeur introuvable")
            info["reseller"] = compute_reseller_stats(dict(row))
        return {"user": info}

    if path == "/api/auth/password" and method == "POST":
        return _change_password(session, handler._session_token, _require_dict(data))

    if path == "/api/auth/logout" and method == "POST":
        delete_session_token(handler._session_token)
        return {"logged_out": True}

    if path.startswith("/api/admin/"):
        if session["role"] != "admin":
            raise PanelError(403, "Accès administrateur requis")
        sub = [p for p in path[len("/api/admin/"):].split("/") if p]
        return dispatch_admin(session, method, sub, query, data)

    if path.startswith("/api/reseller/"):
        if session["role"] != "reseller":
            raise PanelError(403, "Accès revendeur requis")
        sub = [p for p in path[len("/api/reseller/"):].split("/") if p]
        return dispatch_reseller(session, method, sub, query, data)

    raise PanelError(404, "Route API introuvable")


# ── Serveur HTTP ────────────────────────────────────────────────────────────
APP_NAME = "Borum VPN / Stivaros — Panneau Web"
APP_VERSION = "3.0.0"


class PanelHandler(BaseHTTPRequestHandler):
    server_version = "StivarosPanel/3.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        try:
            sys.stderr.write("[panel] %s %s\n" % (self.address_string(), fmt % args))
        except Exception:
            pass

    # ── Helpers HTTP ───────────────────────────────────────────────────────
    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

    def _cookie_secure(self):
        return isinstance(self.connection, ssl.SSLSocket) or \
            os.environ.get("STIVAROS_PANEL_COOKIE_SECURE", "") == "1"

    def _queue_session_cookie(self, token, max_age):
        self._pending_cookie = (token, max_age)

    def _send_cookie_header(self):
        if getattr(self, "_pending_cookie", None) is None:
            return
        token, max_age = self._pending_cookie
        self._pending_cookie = None
        cookie = f"session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={int(max_age)}"
        if self._cookie_secure():
            cookie += "; Secure"
        if int(max_age) <= 0:
            cookie = "session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            if self._cookie_secure():
                cookie += "; Secure"
        self.send_header("Set-Cookie", cookie)

    def _send_json(self, obj, status=200):
        raw = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self._send_cookie_header()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _ok(self, data=None, status=200):
        self._send_json({"ok": True, "data": data if data is not None else {}}, status)

    def _error(self, status, message):
        self._send_json({"ok": False, "error": message}, status)

    def _redirect(self, location, status=302):
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self._send_cookie_header()
        self.end_headers()

    def _serve_html(self, path):
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            self._error(404, "Fichier introuvable")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self._send_cookie_header()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise PanelError(400, "Longueur de requête invalide")
        if length < 0 or length > 4 * 1024 * 1024:
            raise PanelError(413, "Corps de requête trop volumineux")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            raise PanelError(400, "JSON invalide")
        if not isinstance(data, dict):
            raise PanelError(400, "Objet JSON attendu")
        return data

    def _check_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return
        host = self.headers.get("Host", "")
        parsed = urlparse(origin)
        if parsed.netloc != host:
            raise PanelError(403, "Origine de requête non autorisée")

    # ── Point d'entrée ─────────────────────────────────────────────────────
    def do_GET(self):
        self._handle("GET")

    def do_HEAD(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self._security_headers()
        self.end_headers()

    def _handle(self, method):
        self._pending_cookie = None
        self._session_token = None
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        query = parse_qs(parsed.query)
        try:
            if not path.startswith("/api/"):
                self._handle_static(method, path)
                return

            if method in ("POST", "PUT", "DELETE"):
                self._check_origin()
            data = self._read_json_body() if method in ("POST", "PUT", "DELETE") else {}

            if path == "/api/health" and method == "GET":
                self._ok({"app": APP_NAME, "version": APP_VERSION, "status": "ok"})
                return

            if path == "/api/auth/login" and method == "POST":
                username = str(data.get("username") or "").strip()
                password = str(data.get("password") or "")
                ip = self.client_address[0] if self.client_address else ""
                auth = _login_auth(username, password, ip)
                token, exp = create_session(auth["username"], auth["role"],
                                            auth["reseller"]["id"] if auth["reseller"] else None,
                                            ip, self.headers.get("User-Agent", ""))
                self._queue_session_cookie(token, SESSION_DAYS * 86400)
                if auth["role"] == "admin":
                    log_admin("login", auth["username"], f"ip={ip}")
                self._ok({"role": auth["role"], "username": auth["username"],
                          "redirect": "/admin" if auth["role"] == "admin" else "/reseller"})
                return

            self._session_token = get_session_token(self)
            session = get_session(self)

            if path == "/api/auth/logout" and method == "POST":
                if self._session_token:
                    delete_session_token(self._session_token)
                self._queue_session_cookie("", 0)
                self._ok({"logged_out": True})
                return

            if not session:
                raise PanelError(401, "Authentification requise")

            result = dispatch_api(self, session, method, path, query, data)
            self._ok(result)
        except PanelError as e:
            self._error(e.status, e.message)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            traceback.print_exc()
            try:
                self._error(500, "Erreur interne du serveur")
            except Exception:
                pass

    def _handle_static(self, method, path):
        if method != "GET":
            self._error(405, "Méthode non autorisée")
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/":
            session = get_session(self)
            if session:
                self._redirect("/admin" if session["role"] == "admin" else "/reseller")
            else:
                self._redirect("/login")
            return
        if path == "/login":
            session = get_session(self)
            if session:
                self._redirect("/admin" if session["role"] == "admin" else "/reseller")
                return
            self._serve_html(os.path.join(PUBLIC_DIR, "login.html"))
            return
        if path in ("/admin", "/admin/", "/admin/index.html"):
            session = get_session(self)
            if not session:
                self._redirect("/login")
                return
            if session["role"] != "admin":
                self._redirect("/reseller")
                return
            self._serve_html(os.path.join(ADMIN_DIR, "index.html"))
            return
        if path in ("/reseller", "/reseller/", "/reseller/index.html"):
            session = get_session(self)
            if not session:
                self._redirect("/login")
                return
            if session["role"] != "reseller":
                self._redirect("/admin")
                return
            self._serve_html(os.path.join(RESELLER_DIR, "index.html"))
            return
        self._error(404, "Page introuvable")


def load_panel_config():
    try:
        with open(CONFIG_FILE) as f:
            cfg = json.load(f)
            return cfg if isinstance(cfg, dict) else {}
    except Exception:
        return {}


def main(argv=None):
    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--bind", default=None)
    parser.add_argument("--cert", default=None, help="Certificat TLS PEM (optionnel)")
    parser.add_argument("--key", default=None, help="Clé privée TLS PEM (optionnel)")
    parser.add_argument("--init-only", action="store_true", help="Initialise la base et quitte")
    parser.add_argument("--reset-admin-password", action="store_true",
                        help="Réinitialise le mot de passe admin (env STIVAROS_PANEL_ADMIN_PASSWORD ou aléatoire)")
    parser.add_argument("--version", action="store_true")
    args = parser.parse_args(argv)

    if args.version:
        print(APP_VERSION)
        return 0

    init_panel_schema()
    reset_pwd = os.environ.get("STIVAROS_PANEL_ADMIN_PASSWORD") if args.reset_admin_password else None
    creds = ensure_admin_password(force_password=reset_pwd, force=args.reset_admin_password)
    if args.init_only or args.reset_admin_password:
        out = {"ok": True, "username": creds["username"],
               "credentials_file": creds["credentials_file"],
               "created": creds.get("created", False), "reset": creds.get("reset", False)}
        print(json.dumps(out, ensure_ascii=False))
        return 0

    cfg = load_panel_config()
    port = args.port or int(os.environ.get("STIVAROS_PANEL_PORT") or cfg.get("port") or 8985)
    bind = args.bind or os.environ.get("STIVAROS_PANEL_BIND") or cfg.get("bind") or "0.0.0.0"
    cert = args.cert or cfg.get("ssl_cert")
    key = args.key or cfg.get("ssl_key")

    try:
        server = ThreadingHTTPServer((bind, port), PanelHandler)
    except OSError as e:
        print(f"[panel] Impossible d'écouter sur {bind}:{port} : {e}", file=sys.stderr)
        return 1
    server.daemon_threads = True
    scheme = "http"
    if cert and key:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=cert, keyfile=key)
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        except Exception as e:
            print(f"[panel] Erreur TLS : {e}", file=sys.stderr)
            return 1
    print(f"[panel] {APP_NAME} v{APP_VERSION} — {scheme}://{bind}:{port}", file=sys.stderr, flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
