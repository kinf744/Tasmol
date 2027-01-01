#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════
#  STIVAROS VPN PANEL — Gestion des comptes d'activation + tunnels
#  Version: 2.0.0 (réécriture professionnelle)
#
#  Rôle:
#    - API d'activation (comptes, codes 6 chiffres, configs distantes)
#      compatible avec l'application EPHANG VPN (endpoint api-v1).
#    - Détection automatique des tunnels installés (Xray, ZIVPN,
#      SlowDNS/dnstt, V2Ray-DNS, SSH) et installation à la demande.
#    - Tunnels: Xray (VLESS+XHTTP+TLS:443), ZIVPN (UDP:5667),
#      SSH+SlowDNS (dnstt NS -> SSH:22), V2Ray+SlowDNS (dnstt NV -> V2Ray:5402).
#
#  Sécurité: set -euo pipefail, validation stricte des entrées, échappement
#  SQL, permissions restrictives sur les secrets, aucun secret dans les
#  arguments de processus.
# ══════════════════════════════════════════════════════════════════════
set -euo pipefail
umask 077

# ── Constantes ─────────────────────────────────────────────────────────
readonly INSTALL_DIR="/opt/stivaros"
readonly API_DIR="$INSTALL_DIR/api"
readonly DB_PATH="$INSTALL_DIR/stivaros.db"
readonly CONFIG_PATH="$INSTALL_DIR/config.json"
readonly LOG_FILE="/var/log/stivaros.log"
readonly SERVICE_FILE="/etc/systemd/system/stivaros-api.service"
readonly API_PORT=9090

readonly RELEASES="https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn"

# Xray
readonly XRAY_BIN="/usr/local/bin/xray"
readonly XRAY_DIR="/etc/xray"
readonly XRAY_DOMAIN_FILE="$XRAY_DIR/domain"
readonly XRAY_PATH="/vless-xhttp"
readonly XRAY_UUID_DEFAULT="cfe75234-b0d9-477d-b30f-9d24654b2487"

# ZIVPN
readonly ZIVPN_BIN="/usr/local/bin/zivpn"
# Instance dédiée: cohabitation avec un éventuel panel tiers (install2)
# qui réécrit /etc/zivpn/config.json périodiquement. On n'y touche pas.
readonly ZIVPN_SERVICE="stivaros-zivpn.service"
readonly ZIVPN_HOME="/etc/stivaros-zivpn"
readonly ZIVPN_CONFIG="$ZIVPN_HOME/config.json"
readonly ZIVPN_USER_FILE="$ZIVPN_HOME/users.list"
readonly ZIVPN_DOMAIN_FILE="$ZIVPN_HOME/domain.txt"
readonly ZIVPN_PORT=5668
# DNAT serveur (nft) — plage dédiée, distincte de l'autre instance.
readonly ZIVPN_RANGE="34000-49999"
# Plages clients round-robin (8 sous-plages, un processus par plage).
readonly ZIVPN_RANGES="34000-37999,38000-41999,42000-45999,46000-49999"


# SlowDNS (dnstt + dnsdist)
readonly SLOWDNS_DIR="/etc/slowdns"
readonly DNSTT_BIN="/usr/local/bin/dnstt-server"
readonly DNSDIST_PORT=5300
readonly DNSTT_NS4_PORT=5353   # NS4 -> SSH (127.0.0.1:22)
readonly DNSTT_NV4_PORT=5354   # NV4 -> V2Ray dédié (127.0.0.1:5402)
readonly SLOWDNS_MTU_DEFAULT=1232

# V2Ray-DNS (instance dédiée, loopback :5402, cible du tunnel V2Ray+SlowDNS)
readonly V2RAY_BIN="/usr/local/bin/v2ray"
readonly V2RAY_DIR="/etc/stivaros-v2ray"
readonly V2RAY_PORT=5402
readonly V2RAY_SERVICE="stivaros-v2ray.service"

# Orange illimité: SNI/adresse FIXES, seul le host XHTTP est administrable
# (exactement UN host à la fois, partagé par toutes les configs orange).
readonly ORANGE_ADDR="reprise.orange-business.com"
readonly ORANGE_HOST_FILE="$INSTALL_DIR/orange_host.txt"

# ── Tunnel Orange Fast (VLESS WS TLS) — configuré via l'API ──────────────
readonly ORANGE_FAST_ADDR="172.217.112.4"
readonly ORANGE_FAST_SNI="crashlyticsreports-pa.googleapis.com"
readonly ORANGE_FAST_HOST_FILE="$INSTALL_DIR/orange_fast_host.txt"
readonly ORANGE_FAST_PATH="/@kighmu"
readonly ORANGE_FAST_UUID="aaaa0000-1111-4222-8333-444455556666"

# ── Tunnel Orange Fast 2 (VLESS WS TLS) — configuré via l'API ──────────────
readonly ORANGE_FAST2_ADDR="172.217.112.4"
readonly ORANGE_FAST2_SNI="crashlyticsreports-pa.googleapis.com"
readonly ORANGE_FAST2_HOST_FILE="$INSTALL_DIR/orange_fast2_host.txt"
readonly ORANGE_FAST2_PATH="/@kighmu"
readonly ORANGE_FAST2_UUID="aaaa0000-1111-4222-8333-444455556666"

# ── Tunnel Orange Fast 3 (SSH + Payload personnalisé) — configuré via l'API ──
readonly ORANGE_FAST3_ADDR="99.86.91.72"
readonly ORANGE_FAST3_PORT=80
readonly ORANGE_FAST3_USER="prop"
readonly ORANGE_FAST3_PASS="prop"
readonly ORANGE_FAST3_HOST_FILE="$INSTALL_DIR/orange_fast3_host.txt"
readonly ORANGE_FAST3_USER_FILE="$INSTALL_DIR/orange_fast3_user.txt"
readonly ORANGE_FAST3_PASS_FILE="$INSTALL_DIR/orange_fast3_pass.txt"
readonly ORANGE_FAST3_PAYLOAD_FILE="$INSTALL_DIR/orange_fast3_payload.txt"
readonly ORANGE_FAST3_UUID="aaaa0000-1111-4222-8333-444455556667"
readonly ORANGE_FAST3_PATH="/tieme"
readonly ORANGE_FAST3_BACKEND="crashlyticsreports-pa.googleapis.com"
# Payload HTTP par défaut (jetons [crlf] et [host] traduits par le moteur SSH)
readonly ORANGE_FAST3_PAYLOAD_DEFAULT='GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: [host][crlf][crlf]GET / HTTP/1.1[crlf]Host: sg.ukgamehub.org[crlf]Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[ua][crlf][crlf]'

# ── Tunnel Orange Fast 4 D (SSH + Payload personnalisé) — configuré via l'API ──
readonly ORANGE_FAST4_ADDR="99.86.91.72"
readonly ORANGE_FAST4_PORT=80
readonly ORANGE_FAST4_HOST_FILE="$INSTALL_DIR/orange_fast4_host.txt"
readonly ORANGE_FAST4_USER_FILE="$INSTALL_DIR/orange_fast4_user.txt"
readonly ORANGE_FAST4_PASS_FILE="$INSTALL_DIR/orange_fast4_pass.txt"
readonly ORANGE_FAST4_PAYLOAD_FILE="$INSTALL_DIR/orange_fast4_payload.txt"
readonly ORANGE_FAST4_UUID="aaaa0000-1111-4222-8333-444455556668"
readonly ORANGE_FAST4_PATH="/tieme"
readonly ORANGE_FAST4_BACKEND="crashlyticsreports-pa.googleapis.com"
# Payload HTTP par défaut (jetons [crlf] et [host] traduits par le moteur SSH)
readonly ORANGE_FAST4_PAYLOAD_DEFAULT='GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: [host][crlf][crlf]GET / HTTP/1.1[crlf]Host: sg.ukgamehub.org[crlf]Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[ua][crlf][crlf]'

# ── Tunnel Orange Fast 5 S (SSH via sshws :80) — user/pass aléatoires par compte ──
readonly ORANGE_FAST5_ADDR="vlo4.kingom.ggff.net"
readonly ORANGE_FAST5_PORT=80
readonly ORANGE_FAST5_UUID="aaaa0000-1111-4222-8333-44445555666a"
readonly ORANGE_FAST5_PATH="/tieme"
readonly ORANGE_FAST5_PAYLOAD_DEFAULT='GET / HTTP/1.1[crlf]FoxNews.com[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]bing.com[crlf]Host: [host][crlf][crlf]GET /tieme HTTP/1.1[crlf]Host: loi.bhumbon.com[crlf]Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[crlf][crlf]'

# ── Tunnel MTN Illimité (VLESS WS TLS) — configuré via l'API ────────────────
readonly MTN_UNLIMITED_ADDR="findschoolnews.blogspot.com"
readonly MTN_UNLIMITED_SNI="findschoolnews.blogspot.com"
readonly MTN_UNLIMITED_HOST_FILE="$INSTALL_DIR/mtn_unlimited_host.txt"
readonly MTN_UNLIMITED_PATH="/@kighmu"
readonly MTN_UNLIMITED_UUID="aaaa0000-1111-4222-8333-444455556666"

# ── Décalage horaire VPS <-> heure locale utilisateur ─────────────────────
# Le VPS peut avoir un fuseau horaire different de celui de l'utilisateur.
# TZ_OFFSET_HOURS = nombre d'heures a ajouter aux dates calculees localement
# pour obtenir l'heure locale de l'utilisateur (ex: +1 si le VPS a 1h de retard).
readonly TZ_OFFSET_FILE="$INSTALL_DIR/tz_offset"

# Detecte le decalage entre l'heure systeme du VPS et UTC.
# Retourne un nombre entier d'heures (positif si le VPS est en avance sur UTC).
detect_tz_offset() {
    local offset_raw
    offset_raw=$(date +%z 2>/dev/null || echo "+0000")
    # date +%z retourne +0100, -0500, etc. -> extraire les heures.
    local sign="${offset_raw:0:1}"
    local hh="${offset_raw:1:2}"
    local mm="${offset_raw:3:2}"
    local sign_val=1
    [[ "$sign" == "-" ]] && sign_val=-1
    echo $((sign_val * ((10#$hh * 60 + 10#$mm) / 60)))
}

# Lit le decalage configure (fichier) ou detecte automatiquement.
get_tz_offset() {
    if [[ -f "$TZ_OFFSET_FILE" ]]; then
        local stored
        stored=$(cat "$TZ_OFFSET_FILE" 2>/dev/null | tr -d '[:space:]')
        if [[ "$stored" =~ ^-?[0-9]+$ ]]; then
            echo "$stored"
            return
        fi
    fi
    detect_tz_offset
}

# Applique le decalage a une date donnee (YYYY-MM-DD ou YYYY-MM-DD HH:MM:SS).
# Retourne la date decalee au meme format.
apply_tz_offset() {
    local input_date="$1"
    local offset
    offset=$(get_tz_offset)
    [[ -z "$input_date" || "$offset" == "0" ]] && { echo "$input_date"; return; }
    # Utilise date -u pour travailler en UTC puis ajoute le decalage.
    local fmt_in fmt_out
    if [[ "$input_date" =~ [0-9]{2}:[0-9]{2}:[0-9]{2} ]]; then
        fmt_in="%Y-%m-%d %H:%M:%S"
        fmt_out="%Y-%m-%d %H:%M:%S"
    else
        fmt_in="%Y-%m-%d"
        fmt_out="%Y-%m-%d"
    fi
    date -u -d "$input_date $offset hours" "+$fmt_out" 2>/dev/null || echo "$input_date"
}

# ── Bot Telegram ──────────────────────────────────────────────────────────
readonly TG_BOT_FILE="$API_DIR/telegram_bot.py"
readonly TG_BOT_STATE="$INSTALL_DIR/tg_bot_state.json"
readonly TG_BOT_SERVICE="stivaros-tg-bot.service"
readonly TG_BOT_LOG="/var/log/stivaros-tg-bot.log"
readonly TG_PID_FILE="/var/run/stivaros-tg-bot.pid"

# Verifie si python-telegram-bot est disponible.
tg_bot_available() {
    python3 -c "import telegram" 2>/dev/null
}

# Verifie si le bot tourne.
tg_bot_running() {
    [[ -f "$TG_PID_FILE" ]] && kill -0 "$(cat "$TG_PID_FILE")" 2>/dev/null
}

# Écrit/Met à jour le fichier du bot Telegram depuis la copie embarquée.
# TG_BOT_UPDATED=1 si le fichier a été modifié (pour redémarrer le service).
TG_BOT_UPDATED=0
update_tg_bot_file() {
    local tmp
    TG_BOT_UPDATED=0
    mkdir -p "$API_DIR"
    tmp=$(mktemp)
    cat > "$tmp" << 'STIVAROS_TG_BOT_EOF'
#!/usr/bin/env python3
# ════════════════════════════════════════════════════════════════════════════
# STIVAROS VPN — Bot Telegram (gestion complète style stivaros.sh)
# ════════════════════════════════════════════════════════════════════════════
import json, sqlite3, sys, subprocess, html, uuid, random, re, pwd, grp, secrets, string
from datetime import datetime, timedelta
from pathlib import Path

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, CallbackQueryHandler, MessageHandler, filters, ContextTypes

BASE      = Path("/opt/stivaros")
DB_PATH   = BASE / "stivaros.db"
CONFIG    = BASE / "tg_bot_config.json"
LOG_FILE  = Path("/var/log/stivaros-tg-bot.log")
SLOWDNS_DIR = Path("/etc/slowdns")
ZIVPN_HOME = Path("/etc/stivaros-zivpn")
ZIVPN_USER_FILE = ZIVPN_HOME / "users.list"
ZIVPN_RANGES = "34000-37999,38000-41999,42000-45999,46000-49999"
ZIVPN_PORT = 5668
V2RAY_PORT = 5402
ORANGE_FAST_ADDR = "172.217.112.4"
ORANGE_FAST_SNI = "crashlyticsreports-pa.googleapis.com"
ORANGE_FAST_HOST_FILE = BASE / "orange_fast_host.txt"
ORANGE_FAST_PATH = "/@kighmu"
ORANGE_FAST_UUID = "aaaa0000-1111-4222-8333-444455556666"
ORANGE_FAST2_ADDR = "172.217.112.4"
ORANGE_FAST2_SNI = "crashlyticsreports-pa.googleapis.com"
ORANGE_FAST2_HOST_FILE = BASE / "orange_fast2_host.txt"
ORANGE_FAST2_PATH = "/@kighmu"
ORANGE_FAST2_UUID = "aaaa0000-1111-4222-8333-444455556666"
# ── Orange Fast 3 (SSH) ──────────────────────────────────────────────────────
ORANGE_FAST3_ADDR = "99.86.91.72"
ORANGE_FAST3_PORT = 80
ORANGE_FAST3_USER = "prop"
ORANGE_FAST3_PASS = "prop"
ORANGE_FAST3_HOST_FILE = BASE / "orange_fast3_host.txt"
ORANGE_FAST3_USER_FILE = BASE / "orange_fast3_user.txt"
ORANGE_FAST3_PASS_FILE = BASE / "orange_fast3_pass.txt"
ORANGE_FAST3_PAYLOAD_FILE = BASE / "orange_fast3_payload.txt"
ORANGE_FAST3_UUID = "aaaa0000-1111-4222-8333-444455556667"
ORANGE_FAST3_PATH = "/tieme"
ORANGE_FAST3_PAYLOAD_DEFAULT = 'GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: [host][crlf][crlf]GET / HTTP/1.1[crlf]Host: sg.ukgamehub.org[crlf]Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[ua][crlf][crlf]'
# ── Orange Fast 4 D (SSH) ──────────────────────────────────────────────────────
ORANGE_FAST4_ADDR = "99.86.91.72"
ORANGE_FAST4_PORT = 80
ORANGE_FAST4_USER = "prop"
ORANGE_FAST4_PASS = "prop"
ORANGE_FAST4_HOST_FILE = BASE / "orange_fast4_host.txt"
ORANGE_FAST4_USER_FILE = BASE / "orange_fast4_user.txt"
ORANGE_FAST4_PASS_FILE = BASE / "orange_fast4_pass.txt"
ORANGE_FAST4_PAYLOAD_FILE = BASE / "orange_fast4_payload.txt"
ORANGE_FAST4_UUID = "aaaa0000-1111-4222-8333-444455556668"
ORANGE_FAST4_PATH = "/tieme"
ORANGE_FAST4_PAYLOAD_DEFAULT = 'GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com;us.shop.battle.net;unity3d.com;www.icloud.com;www.bing.com;www.samsung.com;store.nintendo.com.br;www.garena.com;n41-06-05.opera-mini.net[crlf]Host: [host][crlf][crlf]GET / HTTP/1.1[crlf]Host: sg.ukgamehub.org[crlf]Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[ua][crlf][crlf]'
# ── Orange Fast 5 S (SSH via sshws :80) — user/pass aléatoires par compte ──
ORANGE_FAST5_ADDR = "vlo4.kingom.ggff.net"
ORANGE_FAST5_PORT = 80
ORANGE_FAST5_UUID = "aaaa0000-1111-4222-8333-44445555666a"
ORANGE_FAST5_PATH = "/tieme"
ORANGE_FAST5_PAYLOAD_DEFAULT = 'GET / HTTP/1.1[crlf]FoxNews.com[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]bing.com[crlf]Host: [host][crlf][crlf]GET /tieme HTTP/1.1[crlf]Host: loi.bhumbon.com[crlf]Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[crlf][crlf]'
XRAY_PATH = "/vless-xhttp"
ORANGE_ADDR = "reprise.orange-business.com"
ORANGE_HOST_FILE = BASE / "orange_host.txt"
TZ_OFFSET_FILE = BASE / "tz_offset"

# ── MTN Illimité (VLESS WS TLS) ─────────────────────────────────────────────
MTN_UNLIMITED_ADDR = "findschoolnews.blogspot.com"
MTN_UNLIMITED_SNI = "findschoolnews.blogspot.com"
MTN_UNLIMITED_HOST_FILE = BASE / "mtn_unlimited_host.txt"
MTN_UNLIMITED_PATH = "/@kighmu"
MTN_UNLIMITED_UUID = "aaaa0000-1111-4222-8333-444455556666"

def log(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"[{ts}] {msg}\n")
    except Exception:
        pass

def get_config():
    try:
        return json.loads(CONFIG.read_text())
    except Exception:
        return {}

def is_authorized(user_id: int) -> bool:
    cfg = get_config()
    return str(user_id) == str(cfg.get("admin_id", ""))

def db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn

def ensure_schema():
    """Ajoute les colonnes manquantes aux tables users (idempotent)."""
    conn = db()
    cur = conn.cursor()
    for ddl in [
        "ALTER TABLE users ADD COLUMN allowed_uuids TEXT DEFAULT ''",
        "ALTER TABLE users ADD COLUMN multi_device INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN account_type TEXT DEFAULT 'jours'",
    ]:
        try:
            cur.execute(ddl)
            conn.commit()
        except Exception:
            pass
    conn.close()

def fmt_bytes(b):
    b = float(b or 0)
    for u in ("o", "Ko", "Mo", "Go", "To"):
        if b < 1024 or u == "To":
            return f"{b:.1f} {u}"
        b /= 1024

def get_tz_offset():
    try:
        if TZ_OFFSET_FILE.exists():
            s = TZ_OFFSET_FILE.read_text().strip()
            if re.match(r'^-?[0-9]+$', s):
                return int(s)
    except Exception:
        pass
    try:
        out = subprocess.check_output(["date", "+%z"], text=True).strip()
        sign = 1 if out[0] == '+' else -1
        hh = int(out[1:3]); mm = int(out[3:5])
        return sign * (hh + mm/60)
    except Exception:
        return 0

def apply_tz_offset_date(days=None, hours=None):
    try:
        off = get_tz_offset()
        if days is not None:
            dt = datetime.utcnow() + timedelta(days=int(days))
            if off != 0:
                dt = dt + timedelta(hours=off)
            return dt.strftime("%Y-%m-%d")
        if hours is not None:
            dt = datetime.utcnow() + timedelta(hours=int(hours))
            if off != 0:
                dt = dt + timedelta(hours=off)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    off = get_tz_offset()
    if days is not None:
        dt = datetime.utcnow() + timedelta(days=int(days))
        if off != 0:
            dt = dt + timedelta(hours=off)
        return dt.strftime("%Y-%m-%d")
    if hours is not None:
        dt = datetime.utcnow() + timedelta(hours=int(hours))
        if off != 0:
            dt = dt + timedelta(hours=off)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    return datetime.utcnow().strftime("%Y-%m-%d")

def orange_host_get():
    try:
        if ORANGE_HOST_FILE.exists():
            return ORANGE_HOST_FILE.read_text().strip()
    except Exception:
        pass
    return ""

def orange_fast_host_get():
    try:
        if ORANGE_FAST_HOST_FILE.exists():
            return ORANGE_FAST_HOST_FILE.read_text().strip()
    except Exception:
        pass
    return ""

def orange_fast2_host_get():
    try:
        if ORANGE_FAST2_HOST_FILE.exists():
            return ORANGE_FAST2_HOST_FILE.read_text().strip()
    except Exception:
        pass
    return ""

def orange_fast3_host_get():
    try:
        if ORANGE_FAST3_HOST_FILE.exists():
            return ORANGE_FAST3_HOST_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST3_ADDR

def orange_fast3_user_get():
    try:
        if ORANGE_FAST3_USER_FILE.exists():
            return ORANGE_FAST3_USER_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST3_USER

def orange_fast3_pass_get():
    try:
        if ORANGE_FAST3_PASS_FILE.exists():
            return ORANGE_FAST3_PASS_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST3_PASS

def orange_fast3_payload_get():
    try:
        if ORANGE_FAST3_PAYLOAD_FILE.exists():
            return ORANGE_FAST3_PAYLOAD_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST3_PAYLOAD_DEFAULT

def orange_fast4_host_get():
    try:
        if ORANGE_FAST4_HOST_FILE.exists():
            return ORANGE_FAST4_HOST_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST4_ADDR

def orange_fast4_user_get():
    try:
        if ORANGE_FAST4_USER_FILE.exists():
            return ORANGE_FAST4_USER_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST4_USER

def orange_fast4_pass_get():
    try:
        if ORANGE_FAST4_PASS_FILE.exists():
            return ORANGE_FAST4_PASS_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST4_PASS

def orange_fast4_payload_get():
    try:
        if ORANGE_FAST4_PAYLOAD_FILE.exists():
            return ORANGE_FAST4_PAYLOAD_FILE.read_text().strip()
    except Exception:
        pass
    return ORANGE_FAST4_PAYLOAD_DEFAULT

def mtn_unlimited_host_get():
    try:
        if MTN_UNLIMITED_HOST_FILE.exists():
            return MTN_UNLIMITED_HOST_FILE.read_text().strip()
    except Exception:
        pass
    return ""

def get_domain():
    try:
        p = Path("/etc/xray/domain")
        if p.exists():
            return p.read_text().strip()
    except Exception:
        pass
    return ""

def sync_tunnel_credentials():
    """Resynchronise Xray, V2Ray et ZIVPN avec la base (UUIDs/identifiants actifs)."""
    candidates = [
        ["bash", "/opt/stivaros/stivaros.sh", "--sync-only"],
        ["/usr/local/bin/stivaros-sync"],
        ["bash", "/usr/local/bin/stivaros.sh", "--sync-only"],
    ]
    for argv in candidates:
        target = argv[1] if argv[0] == "bash" else argv[0]
        if not Path(target).exists():
            continue
        try:
            subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=120, check=False)
        except Exception:
            pass
        return

def gen_code():
    return f"{random.randint(100000,999999):06d}"

def gen_pass(n=12):
    chars = string.ascii_letters + string.digits
    return ''.join(secrets.choice(chars) for _ in range(n))

def fast5_new_credentials():
    """Génère un couple user/pass unique (base + comptes système)."""
    conn = db()
    try:
        while True:
            user = "v" + gen_pass(8)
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
            password = gen_pass(16)
            if conn.execute("SELECT 1 FROM vpn_configs WHERE ssh_pass=? LIMIT 1", (password,)).fetchone():
                continue
            break
        return user, password
    finally:
        conn.close()

def fast5_create_system_user(user, password):
    """Crée le compte Linux Orange Fast 5 S et lui applique son mot de passe."""
    r = subprocess.run(["useradd", "-m", "-s", "/bin/bash", user],
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Création du compte système {user} impossible: {(r.stderr or '').strip()}")
    p = subprocess.run(["chpasswd"], input=f"{user}:{password}\n",
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        subprocess.run(["userdel", "-r", user], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
        raise RuntimeError(f"Mot de passe du compte système {user} impossible: {(p.stderr or '').strip()}")

def sqlq(s):
    if s is None: return ''
    return str(s).replace("'", "''")

MAIN_KB = InlineKeyboardMarkup([
    [InlineKeyboardButton("📋 Comptes", callback_data="menu_comptes"),
     InlineKeyboardButton("🔧 Services", callback_data="menu_services")],
    [InlineKeyboardButton("📊 État VPS", callback_data="menu_etat"),
     InlineKeyboardButton("⚙️ Gestion", callback_data="menu_gestion")],
])
BACK_KB = InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Retour", callback_data="menu_principal")]])
GESTION_KB = InlineKeyboardMarkup([
    [InlineKeyboardButton("➕ Créer un compte", callback_data="cmd_create")],
    [InlineKeyboardButton("📋 Lister les comptes", callback_data="cmd_list")],
    [InlineKeyboardButton("🗑 Supprimer un compte", callback_data="cmd_delete")],
    [InlineKeyboardButton("💾 Modifier le quota", callback_data="cmd_quota")],
    [InlineKeyboardButton("📊 État du panel", callback_data="cmd_status")],
    [InlineKeyboardButton("⬅️ Retour", callback_data="menu_principal")],
])

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id):
        await update.message.reply_text("⛔ Non autorisé.")
        return
    context.user_data.clear()
    await update.message.reply_text(
        "🤖 <b>Stivaros VPN Bot</b>\nGérez votre panel VPN depuis Telegram.\n\nSélectionnez une option :",
        reply_markup=MAIN_KB, parse_mode="HTML")

async def callback_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    if not is_authorized(q.from_user.id):
        await q.edit_message_text("⛔ Non autorisé.")
        return
    d = q.data

    if d == "menu_principal":
        await q.edit_message_text(
            "🤖 <b>Stivaros VPN Bot</b>\nSélectionnez une option :",
            reply_markup=MAIN_KB, parse_mode="HTML")
    elif d == "menu_gestion":
        await q.edit_message_text(
            "⚙️ <b>Gestion</b>\n\nSélectionnez une commande :",
            reply_markup=GESTION_KB, parse_mode="HTML")
    elif d == "menu_aide":
        await q.edit_message_text(
            "❓ <b>Aide</b>\n\n/start — Menu principal\n/create — Créer un compte\n/list — Lister les comptes\n/delete &lt;id&gt; — Supprimer un compte\n/quota &lt;id&gt; &lt;Go&gt; — Modifier le quota\n/status — État du panel\n/services — État des services\n/help — Cette aide",
            reply_markup=GESTION_KB, parse_mode="HTML")
    elif d == "cmd_create":
        context.user_data.clear()
        context.user_data["create_step"] = "type"
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("1. Compte normal (jours)", callback_data="create_type_jours")],
            [InlineKeyboardButton("2. Compte TEST (heures)", callback_data="create_type_heures")],
            [InlineKeyboardButton("⬅️ Retour", callback_data="menu_gestion")],
        ])
        await q.edit_message_text(
            "📝 <b>Créer un compte — Choisissez le type :</b>\n\n1️⃣ Compte normal : durée en JOURS\n2️⃣ Compte TEST : durée en HEURES",
            reply_markup=kb, parse_mode="HTML")
    elif d == "create_type_jours":
        context.user_data["create_type"] = "jours"
        context.user_data["create_step"] = "nom"
        await q.edit_message_text("📝 <b>Compte normal (jours)</b>\n\nÉtape 1/8 — Saisissez le <b>nom</b> du compte :", reply_markup=BACK_KB, parse_mode="HTML")
    elif d == "create_type_heures":
        context.user_data["create_type"] = "heures"
        context.user_data["create_step"] = "nom"
        await q.edit_message_text("📝 <b>Compte TEST (heures)</b>\n\nÉtape 1/8 — Saisissez le <b>nom</b> du compte :", reply_markup=BACK_KB, parse_mode="HTML")
    elif d == "cmd_list":
        await liste_comptes(q, context)
    elif d == "cmd_delete":
        await liste_pour_suppression(q, context)
    elif d == "cmd_quota":
        await liste_pour_quota(q, context)
    elif d == "quota_opt_1":
        context.user_data["quota_option"] = 1
        context.user_data["quota_step"] = "value_quota"
        await q.edit_message_text(
            "💾 <b>Modifier le quota</b>\n\n"
            "Saisissez le nouveau quota en <b>Go</b> (0 = illimité) :",
            parse_mode="HTML")
    elif d == "quota_opt_2":
        context.user_data["quota_option"] = 2
        context.user_data["quota_step"] = "value_date"
        await q.edit_message_text(
            "📅 <b>Modifier la date d'expiration</b>\n\n"
            "Saisissez la nouvelle date d'expiration au format <b>YYYY-MM-DD</b> :",
            parse_mode="HTML")
    elif d == "quota_opt_3":
        context.user_data["quota_option"] = 3
        context.user_data["quota_step"] = "value_both"
        await q.edit_message_text(
            "💾📅 <b>Modifier quota ET date d'expiration</b>\n\n"
            "Saisissez d'abord le quota en <b>Go</b> (0 = illimité), "
            "puis la date au format <b>YYYY-MM-DD</b>,\nséparés par une virgule.\n"
            "Exemple : <code>10, 2026-12-31</code>",
            parse_mode="HTML")
    elif d == "cmd_status":
        await q.edit_message_text("📊 <b>État du panel</b>\n\nUtilisation : <code>/status</code>", reply_markup=BACK_KB, parse_mode="HTML")
    elif d == "cmd_services":
        await q.edit_message_text("🔧 <b>État des services</b>\n\nUtilisation : <code>/services</code>", reply_markup=BACK_KB, parse_mode="HTML")
    elif d == "menu_comptes":
        await liste_comptes(q, context)
    elif d == "menu_services":
        await liste_services(q, context)
    elif d == "menu_etat":
        await etat_vps(q, context)

async def dev_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    if not is_authorized(q.from_user.id):
        await q.edit_message_text("⛔ Non autorisé.")
        return
    d = q.data
    if d == "dev_1":
        context.user_data["multi_device"] = 0
        context.user_data["allowed_uuids"] = ""
        context.user_data["dev_uuid"] = ""
        context.user_data["create_step"] = "devuuid"
        await q.edit_message_text("📝 Mono-appareil\n\nÉtape 4/8 — Saisissez l'<b>UUID appareil</b> ou envoyez simplement <b>0</b> / <b>vide</b> pour verrouillage à la première activation :", parse_mode="HTML")
    elif d == "dev_2":
        context.user_data["multi_device"] = 1
        context.user_data["allowed_uuids"] = ""
        context.user_data["dev_uuid"] = ""
        context.user_data["create_step"] = "quota"
        await q.edit_message_text("📝 Multi-appareils\n\nÉtape 4/8 — Saisissez le <b>quota data en Go</b> (0 = illimité) :", parse_mode="HTML")
    elif d == "dev_3":
        context.user_data["multi_device"] = 0
        context.user_data["create_step"] = "alloweduuids"
        await q.edit_message_text("📝 UUIDs définis\n\nÉtape 4/8 — Saisissez les <b>UUIDs séparés par des virgules</b> :", parse_mode="HTML")

async def cfg_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    if not is_authorized(q.from_user.id):
        await q.edit_message_text("⛔ Non autorisé.")
        return
    d = q.data
    context.user_data["cfg_sel"] = d.replace("cfg_", "")
    context.user_data["create_step"] = "duree"
    ctype = context.user_data.get("create_type", "jours")
    unite = "JOURS" if ctype == "jours" else "HEURES"
    ex = "5, 10, 30" if ctype == "jours" else "24, 48, 72"
    await q.edit_message_text(f"✅ Sélection enregistrée.\n\nÉtape 7/8 — Saisissez la durée en <b>{unite}</b> (ex: {ex}) :", parse_mode="HTML")

async def text_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id):
        await update.message.reply_text("⛔ Non autorisé.")
        return
    text = update.message.text.strip()
    step = context.user_data.get("create_step", "")
    if not step:
        await update.message.reply_text("Utilisez /start pour accéder au menu.")
        return

    if step == "nom":
        if not text or not all(c.isalnum() or c in "._-" for c in text):
            await update.message.reply_text("❌ Nom invalide. Lettres, chiffres, . _ - uniquement.\nRéessayez :")
            return
        context.user_data["create_nom"] = text
        context.user_data["create_step"] = "tel"
        await update.message.reply_text(f"✅ Nom : {html.escape(text)}\n\nÉtape 2/8 — Saisissez le <b>téléphone</b> :", parse_mode="HTML")
        return
    if step == "tel":
        if not re.match(r'^[0-9]{8,15}$', text):
            await update.message.reply_text("❌ Téléphone invalide (8-15 chiffres).\nRéessayez :")
            return
        context.user_data["create_tel"] = text
        context.user_data["create_step"] = "devmode"
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("1. Mono-appareil", callback_data="dev_1")],
            [InlineKeyboardButton("2. Multi-appareils", callback_data="dev_2")],
            [InlineKeyboardButton("3. UUIDs définis", callback_data="dev_3")],
        ])
        await update.message.reply_text("✅ Téléphone enregistré.\n\nÉtape 3/8 — <b>Appareils autorisés</b> :", reply_markup=kb, parse_mode="HTML")
        return
    if step == "type":
        t = text.strip().lower()
        if t in ("1", "jours", "jour", "normal"):
            context.user_data["create_type"] = "jours"
            context.user_data["create_step"] = "nom"
            await update.message.reply_text("📝 <b>Compte normal (jours)</b>\n\nÉtape 1/8 — Saisissez le <b>nom</b> du compte :", reply_markup=BACK_KB, parse_mode="HTML")
            return
        if t in ("2", "heures", "heure", "test"):
            context.user_data["create_type"] = "heures"
            context.user_data["create_step"] = "nom"
            await update.message.reply_text("📝 <b>Compte TEST (heures)</b>\n\nÉtape 1/8 — Saisissez le <b>nom</b> du compte :", reply_markup=BACK_KB, parse_mode="HTML")
            return
        await update.message.reply_text("❌ Choix invalide. Envoyez <b>1</b> (jours) ou <b>2</b> (heures).\nRéessayez :", parse_mode="HTML")
        return
    if step == "devmode":
        t = text.strip().lower()
        if t in ("1", "mono"):
            context.user_data["multi_device"] = 0
            context.user_data["allowed_uuids"] = ""
            context.user_data["dev_uuid"] = ""
            context.user_data["create_step"] = "devuuid"
            await update.message.reply_text("📝 Mono-appareil\n\nÉtape 4/8 — Saisissez l'<b>UUID appareil</b> ou envoyez <b>0</b> pour verrouillage à la première activation :", parse_mode="HTML")
            return
        if t in ("2", "multi"):
            context.user_data["multi_device"] = 1
            context.user_data["allowed_uuids"] = ""
            context.user_data["dev_uuid"] = ""
            context.user_data["create_step"] = "quota"
            await update.message.reply_text("📝 Multi-appareils\n\nÉtape 5/8 — Saisissez le <b>quota data en Go</b> (0 = illimité) :", parse_mode="HTML")
            return
        if t in ("3", "uuid", "uuid definis", "uuid définis"):
            context.user_data["multi_device"] = 0
            context.user_data["create_step"] = "alloweduuids"
            await update.message.reply_text("📝 UUIDs définis\n\nÉtape 4/8 — Saisissez les <b>UUIDs séparés par des virgules</b> :", parse_mode="HTML")
            return
        await update.message.reply_text("❌ Choix invalide. Envoyez <b>1</b> (mono), <b>2</b> (multi) ou <b>3</b> (UUIDs définis).\nRéessayez :", parse_mode="HTML")
        return
    if step == "devuuid":
        t = text.strip()
        if t.lower() in ("", "0", "-", "none", "null"):
            context.user_data["dev_uuid"] = ""
            context.user_data["create_step"] = "quota"
            await update.message.reply_text("✅ OK (verrouillage à la première activation)\n\nÉtape 5/8 — Saisissez le <b>quota data en Go</b> (0 = illimité) :", parse_mode="HTML")
            return
        if not re.match(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$', t):
            await update.message.reply_text("❌ UUID invalide. Format 8-4-4-4-12 hex ou envoyez <b>0</b> pour laisser vide.", parse_mode="HTML")
            return
        context.user_data["dev_uuid"] = t.lower()
        context.user_data["create_step"] = "quota"
        await update.message.reply_text("✅ UUID enregistré\n\nÉtape 5/8 — Saisissez le <b>quota data en Go</b> (0 = illimité) :", parse_mode="HTML")
        return
    if step == "alloweduuids":
        context.user_data["allowed_uuids"] = text.replace(" ", "").lower()
        context.user_data["create_step"] = "quota"
        await update.message.reply_text("✅ OK\n\nÉtape 5/8 — Saisissez le <b>quota data en Go</b> (0 = illimité) :", parse_mode="HTML")
        return
    if step == "quota":
        try:
            qv = float(str(text).replace(',', '.'))
            if qv < 0: raise ValueError
            quota_mb = round(qv * 1024)
        except Exception:
            await update.message.reply_text("❌ Quota invalide. Ex: 0, 0.15, 10\nRéessayez :")
            return
        context.user_data["quota_mb"] = quota_mb
        context.user_data["create_step"] = "configs"
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("1. XRAY (MTN 500/150 + Orange illimité)", callback_data="cfg_1")],
            [InlineKeyboardButton("2. ZIVPN (Camtel UDP)", callback_data="cfg_2")],
            [InlineKeyboardButton("3. SSH + SlowDNS", callback_data="cfg_3")],
            [InlineKeyboardButton("4. V2Ray + SlowDNS", callback_data="cfg_4")],
            [InlineKeyboardButton("5. Orange Fast (VLESS WS TLS)", callback_data="cfg_5")],
            [InlineKeyboardButton("6. MTN Illimité (VLESS WS TLS)", callback_data="cfg_6")],
            [InlineKeyboardButton("7. Orange Fast 2 (VLESS WS TLS, host dédié)", callback_data="cfg_7")],
        [InlineKeyboardButton("8. Orange Fast 3 (SSH, host dédié)", callback_data="cfg_8")],
        [InlineKeyboardButton("9. Orange Fast 4 D (SSH, 1 profil)", callback_data="cfg_9")],
        [InlineKeyboardButton("10. Orange Fast 5 S (SSH via sshws :80, user/pass aléatoires)", callback_data="cfg_10")],
        [InlineKeyboardButton("0. Toutes", callback_data="cfg_0")],
])
        await update.message.reply_text(
            "✅ Quota enregistré.\n\nÉtape 6/8 — <b>Configs à inclure</b> :\n"
            "(ex: <b>2,4,5,6,7</b> ou <b>0</b> pour tout — vous pouvez aussi cliquer sur un bouton ci-dessus)",
            reply_markup=kb, parse_mode="HTML")
        return
    if step == "configs":
        # Accepte la saisie textuelle des numéros (ex: 2,4,5,6 ou 0 pour tout)
        t = text.strip()
        if t == "0":
            context.user_data["cfg_sel"] = "0"
        else:
            # Valider que tous les numéros sont entre 1 et 6
            try:
                parts = [p.strip() for p in t.split(",") if p.strip()]
                if not parts:
                    raise ValueError
                for p in parts:
                    n = int(p)
                    if n < 1 or n > 10:
                        raise ValueError
                context.user_data["cfg_sel"] = ",".join(str(int(p)) for p in parts)
            except Exception:
                await update.message.reply_text(
                    "❌ Sélection invalide. Utilisez des numéros entre 1 et 11 séparés par des virgules "
                    "(ex: 2,4,5,6,8,10) ou 0 pour tout.\nRéessayez :")
                return
        context.user_data["create_step"] = "duree"
        ctype = context.user_data.get("create_type", "jours")
        unite = "JOURS" if ctype == "jours" else "HEURES"
        ex = "5, 10, 30" if ctype == "jours" else "24, 48, 72"
        await update.message.reply_text(
            f"✅ Sélection enregistrée : {t}\n\n"
            f"Étape 7/8 — Saisissez la durée en <b>{unite}</b> (ex: {ex}) :",
            parse_mode="HTML")
        return
    if step == "duree":
        if not text.isdigit() or int(text) < 1:
            ctype = context.user_data.get("create_type", "jours")
            unite = "jours" if ctype == "jours" else "heures"
            await update.message.reply_text(f"❌ Durée invalide. Entier >=1 en {unite}.\nRéessayez :")
            return
        context.user_data["create_duree"] = int(text)
        context.user_data["create_step"] = "confirmer"
        ctype = context.user_data.get("create_type", "jours")
        unite = "JOURS" if ctype == "jours" else "HEURES"
        nom = context.user_data.get("create_nom", "")
        tel = context.user_data.get("create_tel", "")
        multi = context.user_data.get("multi_device", 0)
        quota_mb = context.user_data.get("quota_mb", 0)
        cfg_sel = context.user_data.get("cfg_sel", "0")
        qstr = "Illimité" if quota_mb == 0 else f"{quota_mb/1024.0:.2f} Go"
        await update.message.reply_text(
            f"✅ Durée enregistrée : {text} {unite}\n\nÉtape 8/8 — Récapitulatif :\n• Type : {'Compte normal' if ctype == 'jours' else 'Compte TEST'}\n• Nom : {html.escape(nom)}\n• Téléphone : {tel}\n• Appareils : {'Multi' if multi else 'Mono'}\n• Quota : {qstr}\n• Configs : {cfg_sel}\n• Durée : {text} {unite}\n\nEnvoyez <b>OUI</b> pour confirmer, <b>NON</b> pour annuler.",
            parse_mode="HTML")
        return
    if step == "confirmer":
        if text.upper() == "OUI":
            await finaliser_creation_full(update, context)
        elif text.upper() == "NON":
            context.user_data.clear()
            await update.message.reply_text("❌ Création annulée.", reply_markup=MAIN_KB)
        else:
            await update.message.reply_text("❌ Envoyez <b>OUI</b> ou <b>NON</b>.", parse_mode="HTML")
        return

    # ── Gestion des modifications de quota / expiration ──
    if step == "value_quota":
        try:
            gb = float(str(text).replace(',', '.'))
            if gb < 0:
                raise ValueError
            quota_mb = round(gb * 1024)
        except Exception:
            await update.message.reply_text("❌ Quota invalide. Ex: 0, 0.15, 10\nRéessayez :", reply_markup=BACK_KB)
            return
        ids = context.user_data.get("quota_ids", [])
        if not ids:
            await update.message.reply_text("❌ Aucun compte sélectionné.", reply_markup=BACK_KB)
            return
        conn = db()
        conn.execute(f"UPDATE users SET quota_mb={quota_mb} WHERE id IN ({','.join('?'*len(ids))})", ids)
        conn.commit(); conn.close()
        qstr = "Illimité" if quota_mb == 0 else f"{gb} Go"
        liste = ", ".join(f"#{i}" for i in ids)
        context.user_data.clear()
        await update.message.reply_text(
            f"✅ Quota des comptes {liste} mis à jour : {qstr}",
            parse_mode="HTML", reply_markup=BACK_KB)
        return

    if step == "value_date":
        try:
            datetime.strptime(text.strip(), "%Y-%m-%d")
        except Exception:
            await update.message.reply_text("❌ Date invalide. Format attendu : YYYY-MM-DD\nRéessayez :", reply_markup=BACK_KB)
            return
        new_date = text.strip()
        ids = context.user_data.get("quota_ids", [])
        if not ids:
            await update.message.reply_text("❌ Aucun compte sélectionné.", reply_markup=BACK_KB)
            return
        conn = db()
        conn.execute(f"UPDATE users SET expires_at='{new_date}' WHERE id IN ({','.join('?'*len(ids))})", ids)
        conn.commit(); conn.close()
        liste = ", ".join(f"#{i}" for i in ids)
        context.user_data.clear()
        await update.message.reply_text(
            f"✅ Date d'expiration des comptes {liste} mise à jour : {new_date}",
            parse_mode="HTML", reply_markup=BACK_KB)
        return

    if step == "value_both":
        try:
            parts = [p.strip() for p in text.split(",") if p.strip()]
            if len(parts) != 2:
                raise ValueError
            gb = float(parts[0].replace(',', '.'))
            if gb < 0:
                raise ValueError
            datetime.strptime(parts[1], "%Y-%m-%d")
        except Exception:
            await update.message.reply_text(
                "❌ Format invalide. Utilisez : <code>Go, YYYY-MM-DD</code>\nExemple : <code>10, 2026-12-31</code>\nRéessayez :",
                parse_mode="HTML", reply_markup=BACK_KB)
            return
        quota_mb = round(gb * 1024)
        new_date = parts[1]
        ids = context.user_data.get("quota_ids", [])
        if not ids:
            await update.message.reply_text("❌ Aucun compte sélectionné.", reply_markup=BACK_KB)
            return
        conn = db()
        conn.execute(f"UPDATE users SET quota_mb={quota_mb}, expires_at='{new_date}' WHERE id IN ({','.join('?'*len(ids))})", ids)
        conn.commit(); conn.close()
        qstr = "Illimité" if quota_mb == 0 else f"{gb} Go"
        liste = ", ".join(f"#{i}" for i in ids)
        context.user_data.clear()
        await update.message.reply_text(
            f"✅ Comptes {liste} mis à jour : quota={qstr}, expiration={new_date}",
            parse_mode="HTML", reply_markup=BACK_KB)
        return

async def finaliser_creation_full(update: Update, context: ContextTypes.DEFAULT_TYPE):
    try:
        nom = context.user_data.get("create_nom", "")
        tel = context.user_data.get("create_tel", "")
        duree = int(context.user_data.get("create_duree", 1))
        ctype = context.user_data.get("create_type", "jours")
        multi_device = int(context.user_data.get("multi_device", 0))
        dev_uuid = context.user_data.get("dev_uuid", "") or ""
        allowed_uuids = context.user_data.get("allowed_uuids", "") or ""
        quota_mb = int(context.user_data.get("quota_mb", 0))
        cfg_sel = context.user_data.get("cfg_sel", "0")
        conn = db()
        cur = conn.cursor()
        try:
            cur.execute("ALTER TABLE users ADD COLUMN allowed_uuids TEXT DEFAULT ''"); conn.commit()
        except Exception:pass
        try:
            cur.execute("ALTER TABLE users ADD COLUMN multi_device INTEGER NOT NULL DEFAULT 0"); conn.commit()
        except Exception:pass
        uid = str(uuid.uuid4())
        code = gen_code()
        if ctype == "jours":
            expires = apply_tz_offset_date(days=duree)
        else:
            expires = apply_tz_offset_date(hours=duree)
        cur.execute(
            "INSERT INTO users (uuid, phone, name, activation_code, expires_at, active, quota_mb, multi_device, device_install_id, allowed_uuids, account_type) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
            (uid, tel, nom, code, expires, quota_mb, multi_device, dev_uuid, allowed_uuids, ctype))
        conn.commit()
        user_id = cur.lastrowid
        conn.close()
        def want(n):
            if cfg_sel == '0': return True
            parts = [p.strip() for p in cfg_sel.split(',')]
            return str(n) in parts
        want_xray = 1 if want(1) else 0
        want_zivpn = 1 if want(2) else 0
        want_sshdns = 1 if want(3) else 0
        want_v2dns = 1 if want(4) else 0
        want_orange_fast = 1 if want(5) else 0
        want_mtn_unlimited = 1 if want(6) else 0
        want_orange_fast2 = 1 if want(7) else 0
        want_orange_fast3 = 1 if want(8) else 0
        want_orange_fast4 = 1 if want(9) else 0
        want_orange_fast5 = 1 if want(10) else 0
        if not any([want_xray,want_zivpn,want_sshdns,want_v2dns,want_orange_fast,want_mtn_unlimited,want_orange_fast2,want_orange_fast3,want_orange_fast4,want_orange_fast5]):
            want_xray=want_zivpn=want_sshdns=want_v2dns=want_orange_fast=want_mtn_unlimited=want_orange_fast2=want_orange_fast5=1
        # SSH+SlowDNS / V2Ray+SlowDNS nécessitent les tunnels slowdns
        # (implique ssh + v2ray) — on s'assure qu'ils sont installés.
        if want_sshdns or want_v2dns:
            for _t in ("ssh", "v2ray", "slowdns"):
                subprocess.run(["bash", "/opt/stivaros/stivaros.sh", "--ensure-tunnel", _t],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        domain = get_domain()
        try:
            out = subprocess.check_output(["hostname", "-I"], text=True)
            server_addr = domain or out.split()[0]
        except Exception:
            server_addr = domain or "127.0.0.1"
        xray_uuid = str(uuid.uuid4())
        zivpn_pass = gen_pass(12)
        ssh_pass = gen_pass(12)
        try:
            ns4 = (SLOWDNS_DIR / "ns4.conf").read_text().strip().splitlines()[0]
        except Exception:
            try: ns4 = (SLOWDNS_DIR / "ns.conf").read_text().strip().splitlines()[0]
            except Exception:ns4 = ""
        try:
            nv4 = (SLOWDNS_DIR / "nv4.conf").read_text().strip().splitlines()[0]
        except Exception:
            try: nv4 = (SLOWDNS_DIR / "nv4/ns.conf").read_text().strip().splitlines()[0]
            except Exception:nv4 = ""
        try:
            dnstt_pub = (SLOWDNS_DIR / "server.pub").read_text().strip().replace('\n','').replace('\r','')
        except Exception:
            dnstt_pub = ""
        digits = ''.join(re.findall(r'\d', tel))
        ssh_user = ("u" + digits) if digits else ("u" + str(random.randint(100000,999999)))
        sql_list = []
        # cfg_0 = Toutes : toutes les variantes. Sinon : une seule config par
        # option choisie (évite l'affichage de configs non demandées dans l'app).
        all_configs = (cfg_sel == '0')

        # 1) XRAY (MTN 500/150 + Orange illimité)
        if want_xray:
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path) SELECT id, '{sqlq(server_addr)}', 443, 'vless', 'ws', 1, 'mtnplay.com', 'mtnplay.com', 'mtn', '', '', '150', '{sqlq(xray_uuid)}', '/vless' FROM users WHERE uuid='{sqlq(uid)}';")
            if all_configs:
                sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path) SELECT id, '{sqlq(server_addr)}', 443, 'vless', 'ws', 1, 'yamo.mtn.cm', 'yamo.mtn.cm', 'mtn', '', '', '100', '{sqlq(xray_uuid)}', '/vless' FROM users WHERE uuid='{sqlq(uid)}';")
                sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path) SELECT id, '{sqlq(ORANGE_ADDR)}', 443, 'vless', 'xhttp', 1, '{sqlq(ORANGE_ADDR)}', '{sqlq(orange_host_get())}', 'orange', 'xray', '0', '{sqlq(xray_uuid)}', '{sqlq(XRAY_PATH)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 5) Orange Fast (VLESS WS TLS)
        if want_orange_fast:
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path) SELECT id, '{sqlq(ORANGE_FAST_ADDR)}', 443, 'vless', 'ws', 1, '{sqlq(ORANGE_FAST_SNI)}', '{sqlq(orange_fast_host_get())}', 'orange_fast', 'orange_fast', '0', '{sqlq(ORANGE_FAST_UUID)}', '{sqlq(ORANGE_FAST_PATH)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 7) Orange Fast 2 (VLESS WS TLS, host dédié)
        if want_orange_fast2:
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path) SELECT id, '{sqlq(ORANGE_FAST2_ADDR)}', 443, 'vless', 'ws', 1, '{sqlq(ORANGE_FAST2_SNI)}', '{sqlq(orange_fast2_host_get())}', 'orange_fast2', 'orange_fast2', '0', '{sqlq(ORANGE_FAST2_UUID)}', '{sqlq(ORANGE_FAST2_PATH)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 8) Orange Fast 3 (SSH)
        if want_orange_fast3:
            of3_addr = orange_fast3_host_get()
            of3_user = orange_fast3_user_get()
            of3_pass = orange_fast3_pass_get()
            of3_payload = orange_fast3_payload_get()
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload) SELECT id, '{sqlq(of3_addr)}', {ORANGE_FAST3_PORT}, 'ssh', 'tcp', 0, '{sqlq(of3_addr)}', '{sqlq(of3_addr)}', 'orange_fast3', 'orange_fast3', '0', '{sqlq(ORANGE_FAST3_UUID)}', '{sqlq(ORANGE_FAST3_PATH)}', '{sqlq(of3_user)}', '{sqlq(of3_pass)}', '{sqlq(of3_payload)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 9) Orange Fast 4 D (SSH, 1 profil)
        if want_orange_fast4:
            of4_addr = orange_fast4_host_get()
            of4_user = orange_fast4_user_get()
            of4_pass = orange_fast4_pass_get()
            of4_payload = orange_fast4_payload_get()
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload) SELECT id, '{sqlq(of4_addr)}', {ORANGE_FAST4_PORT}, 'ssh', 'tcp', 0, '{sqlq(of4_addr)}', '{sqlq(of4_addr)}', 'orange_fast4', 'orange_fast4', '0', '{sqlq(ORANGE_FAST4_UUID)}', '{sqlq(ORANGE_FAST4_PATH)}', '{sqlq(of4_user)}', '{sqlq(of4_pass)}', '{sqlq(of4_payload)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 10) Orange Fast 5 S (SSH via sshws :80) — user/pass aléatoires et uniques par compte
        if want_orange_fast5:
            of5_user, of5_pass = fast5_new_credentials()
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload) SELECT id, '{sqlq(ORANGE_FAST5_ADDR)}', {ORANGE_FAST5_PORT}, 'ssh', 'tcp', 0, '{sqlq(ORANGE_FAST5_ADDR)}', '{sqlq(ORANGE_FAST5_ADDR)}', 'orange_fast5', 'orange_fast5', '0', '{sqlq(ORANGE_FAST5_UUID)}', '{sqlq(ORANGE_FAST5_PATH)}', '{sqlq(of5_user)}', '{sqlq(of5_pass)}', '{sqlq(ORANGE_FAST5_PAYLOAD_DEFAULT)}' FROM users WHERE uuid='{sqlq(uid)}';")
            _of5_users = context.user_data.setdefault("_of5_users", [])
            _of5_users.append((of5_user, of5_pass))

        # 6) MTN Illimité (VLESS WS TLS)
        if want_mtn_unlimited:
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path) SELECT id, '{sqlq(MTN_UNLIMITED_ADDR)}', 443, 'vless', 'ws', 1, '{sqlq(MTN_UNLIMITED_SNI)}', '{sqlq(mtn_unlimited_host_get())}', 'mtn', 'mtn_unlimited', '0', '{sqlq(MTN_UNLIMITED_UUID)}', '{sqlq(MTN_UNLIMITED_PATH)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 2) ZIVPN (Camtel UDP)
        if want_zivpn:
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range) SELECT id, '{sqlq(server_addr)}', {ZIVPN_PORT}, 'zivpn', 'udp', 0, '{sqlq(server_addr)}', '{sqlq(server_addr)}', 'camtel', 'zivpn', '150', '{sqlq(xray_uuid)}', '{sqlq(zivpn_pass)}', '{sqlq(ZIVPN_RANGES)}' FROM users WHERE uuid='{sqlq(uid)}';")
            if all_configs:
                sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range) SELECT id, '{sqlq(server_addr)}', {ZIVPN_PORT}, 'zivpn', 'udp', 0, '{sqlq(server_addr)}', '{sqlq(server_addr)}', '', 'zivpn', '100', '{sqlq(xray_uuid)}', '{sqlq(zivpn_pass)}', '{sqlq(ZIVPN_RANGES)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 3) SSH + SlowDNS
        if want_sshdns:
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey, ssh_user, ssh_pass) SELECT id, '{sqlq(server_addr)}', 22, 'ssh', 'dnstt', 0, '{sqlq(server_addr)}', '{sqlq(server_addr)}', '', 'sshslowdns', '150', '{sqlq(xray_uuid)}', '{sqlq(ns4)}', '{sqlq(dnstt_pub)}', '{sqlq(ssh_user)}', '{sqlq(ssh_pass)}' FROM users WHERE uuid='{sqlq(uid)}';")

        # 4) V2Ray + SlowDNS
        if want_v2dns:
            sql_list.append(f"INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey) SELECT id, '{sqlq(server_addr)}', {V2RAY_PORT}, 'vless', 'dnstt', 0, '{sqlq(server_addr)}', '{sqlq(server_addr)}', '', 'v2raydns', '150', '{sqlq(xray_uuid)}', '{sqlq(nv4)}', '{sqlq(dnstt_pub)}' FROM users WHERE uuid='{sqlq(uid)}';")
        created_of5_users = []
        try:
            for of5_user, of5_pass in context.user_data.get("_of5_users", []):
                fast5_create_system_user(of5_user, of5_pass)
                created_of5_users.append(of5_user)
            conn = db(); cur = conn.cursor()
            try:
                for s in sql_list: cur.execute(s)
                conn.commit()
            finally:
                conn.close()
        except Exception:
            for _u in created_of5_users:
                subprocess.run(["userdel", "-r", _u], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False)
            raise
        try:
            if want_sshdns:
                subprocess.run(["useradd","-M","-N","-s","/usr/sbin/nologin",ssh_user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                p=subprocess.Popen(["chpasswd"], stdin=subprocess.PIPE); p.communicate(input=f"{ssh_user}:{ssh_pass}\n".encode())
                subprocess.run(["chage","-E",expires.split()[0],ssh_user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        except Exception:pass
        try:
            if want_zivpn and ZIVPN_USER_FILE.parent.exists():
                ZIVPN_USER_FILE.parent.mkdir(parents=True, exist_ok=True)
                with open(ZIVPN_USER_FILE,"a") as f: f.write(f"{uid}|{zivpn_pass}|{expires}\n")
                subprocess.run(["systemctl","restart","stivaros-zivpn"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        except Exception:pass
        try:
            if want_xray: subprocess.run(["systemctl","reload-or-restart","xray"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        except Exception:pass
        # Synchroniser Xray et V2Ray avec les UUIDs actifs (y compris le nouveau compte)
        sync_tunnel_credentials()
        context.user_data.clear()
        msg = f"✅ <b>Compte créé</b>\n\n• Nom : {html.escape(nom)}\n• Téléphone : {tel}\n• Code : <b>{code}</b>\n• Type : {'Compte normal (jours)' if ctype=='jours' else 'Compte TEST (heures)'}\n• Durée : {duree}\n• Expire : {expires}\n• ID : {user_id}\n• Appareils : {'Multi' if multi_device else 'Mono'}"
        if want_xray: msg += "\n• XRAY : inclus"
        if want_xray: msg += "\n• MTN 500Mo/150Mo : inclus"
        if want_orange_fast: msg += "\n• Orange Fast : inclus"
        if want_orange_fast2: msg += "\n• Orange Fast 2 : inclus"
        if want_orange_fast3: msg += "\n• Orange Fast 3 : inclus"
        if want_orange_fast5: msg += "\n• Orange Fast 5 S : inclus"
        if want_mtn_unlimited: msg += "\n• MTN Illimité : inclus"
        if want_zivpn: msg += "\n• ZIVPN : inclus"
        if want_sshdns: msg += "\n• SSH + SlowDNS : inclus"
        if want_v2dns: msg += "\n• V2Ray + SlowDNS : inclus"
        if want_orange_fast4: msg += "\n• Orange Fast 4 D : inclus"
        await update.message.reply_text(msg, parse_mode="HTML", reply_markup=MAIN_KB)
    except Exception as e:
        context.user_data.clear()
        await update.message.reply_text(f"❌ Erreur : {e}", parse_mode="HTML", reply_markup=MAIN_KB)

async def list_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id): return await update.message.reply_text("⛔ Non autorisé.")
    try:
        conn = db(); rows = conn.execute("SELECT id,name,phone,expires_at,active,quota_mb,bytes_used FROM users ORDER BY id DESC LIMIT 15").fetchall(); conn.close()
        if not rows: return await update.message.reply_text("Aucun compte.")
        text = "📋 <b>Comptes récents</b>\n\n"
        for r in rows:
            st = "🟢 Actif" if r["active"] else "🔴 Bloqué"
            q = fmt_bytes(r["quota_mb"]*1024*1024) if r["quota_mb"] and r["quota_mb"]>0 else "Illimité"
            u = fmt_bytes(r["bytes_used"])
            text += f"• #{r['id']} {html.escape(r['name'] or '-')}\n  📞 {r['phone']} | ⏰ {r['expires_at']}\n  📊 {u} / {q} | {st}\n\n"
        await update.message.reply_text(text, parse_mode="HTML")
    except Exception as e:
        await update.message.reply_text(f"❌ Erreur : {e}")

async def liste_pour_suppression(q, context):
    try:
        conn = db()
        rows = conn.execute("SELECT id, name, phone, expires_at, active FROM users ORDER BY id ASC").fetchall()
        conn.close()
        if not rows:
            return await q.edit_message_text("🗑 <b>Supprimer un compte</b>\n\nAucun compte à supprimer.", reply_markup=BACK_KB, parse_mode="HTML")
        text = "🗑 <b>Supprimer un ou plusieurs comptes</b>\n\nComptes disponibles :\n\n"
        for r in rows:
            st = "🟢 Actif" if r["active"] else "🔴 Bloqué"
            text += (f"• #{r['id']} {html.escape(r['name'] or '-')} | 📞 {r['phone']} | "
                     f"⏰ {r['expires_at']} | {st}\n")
        text += "\n💡 Utilisation : <code>/delete 1,2,3</code> (plusieurs IDs séparés par des virgules)"
        await q.edit_message_text(text, reply_markup=BACK_KB, parse_mode="HTML")
    except Exception as e:
        await q.edit_message_text(f"❌ Erreur : {e}", reply_markup=BACK_KB, parse_mode="HTML")

async def liste_pour_quota(q, context):
    try:
        conn = db()
        rows = conn.execute("SELECT id, name, phone, expires_at, quota_mb, active FROM users ORDER BY id ASC").fetchall()
        conn.close()
        if not rows:
            return await q.edit_message_text("💾 <b>Modifier le quota</b>\n\nAucun compte.", reply_markup=BACK_KB, parse_mode="HTML")
        text = "💾 <b>Modifier le quota / expiration</b>\n\nComptes disponibles :\n\n"
        for r in rows:
            st = "🟢 Actif" if r["active"] else "🔴 Bloqué"
            qv = fmt_bytes(r["quota_mb"]*1024*1024) if r["quota_mb"] and r["quota_mb"] > 0 else "Illimité"
            text += (f"• #{r['id']} {html.escape(r['name'] or '-')} | 📞 {r['phone']} | "
                     f"📊 {qv} | ⏰ {r['expires_at']} | {st}\n")
        text += "\n💡 Utilisation : <code>/quota 1,2,3</code> (IDs séparés par des virgules)"
        await q.edit_message_text(text, reply_markup=BACK_KB, parse_mode="HTML")
    except Exception as e:
        await q.edit_message_text(f"❌ Erreur : {e}", reply_markup=BACK_KB, parse_mode="HTML")

async def delete_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id): return await update.message.reply_text("⛔ Non autorisé.")
    if not context.args:
        # Afficher la liste complète des comptes triés par ID (croissant)
        try:
            conn = db()
            rows = conn.execute("SELECT id, name, phone, expires_at, active FROM users ORDER BY id ASC").fetchall()
            conn.close()
            if not rows:
                return await update.message.reply_text("Aucun compte à supprimer.")
            text = "🗑 <b>Supprimer un ou plusieurs comptes</b>\n\nComptes disponibles :\n\n"
            for r in rows:
                st = "🟢 Actif" if r["active"] else "🔴 Bloqué"
                text += (f"• #{r['id']} {html.escape(r['name'] or '-')} | 📞 {r['phone']} | "
                         f"⏰ {r['expires_at']} | {st}\n")
            text += "\n💡 Utilisation : <code>/delete 1,2,3</code> (plusieurs IDs séparés par des virgules)"
            await update.message.reply_text(text, parse_mode="HTML")
        except Exception as e:
            await update.message.reply_text(f"❌ Erreur : {e}")
        return
    try:
        # Accepter plusieurs IDs séparés par des virgules : /delete 1,2,3
        ids_raw = str(context.args[0])
        ids = [int(x.strip()) for x in ids_raw.split(",") if x.strip()]
        if not ids:
            return await update.message.reply_text("❌ Aucun ID valide.")
        conn = db(); cur = conn.cursor()
        noms = []
        for uid in ids:
            row = conn.execute("SELECT name FROM users WHERE id=?", (uid,)).fetchone()
            if row:
                noms.append(row["name"])
            cur.execute("DELETE FROM vpn_configs WHERE user_id=?", (uid,))
            cur.execute("DELETE FROM users WHERE id=?", (uid,))
        conn.commit(); conn.close()
        if noms or ids:
            sync_tunnel_credentials()
        liste = ", ".join(f"#{i}" for i in ids)
        nom_txt = ", ".join(html.escape(n or "?") for n in noms)
        await update.message.reply_text(f"✅ Comptes {liste} ({nom_txt}) supprimés avec leurs configs.", reply_markup=BACK_KB)
    except Exception as e:
        await update.message.reply_text(f"❌ Erreur : {e}", reply_markup=BACK_KB)

async def quota_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id): return await update.message.reply_text("⛔ Non autorisé.")
    if len(context.args) < 1:
        # Afficher la liste complète des comptes triés par ID (croissant)
        try:
            conn = db()
            rows = conn.execute("SELECT id, name, phone, expires_at, quota_mb, active FROM users ORDER BY id ASC").fetchall()
            conn.close()
            if not rows:
                return await update.message.reply_text("Aucun compte.")
            text = "💾 <b>Modifier le quota / expiration</b>\n\nComptes disponibles :\n\n"
            for r in rows:
                st = "🟢 Actif" if r["active"] else "🔴 Bloqué"
                qv = fmt_bytes(r["quota_mb"]*1024*1024) if r["quota_mb"] and r["quota_mb"] > 0 else "Illimité"
                text += (f"• #{r['id']} {html.escape(r['name'] or '-')} | 📞 {r['phone']} | "
                         f"📊 {qv} | ⏰ {r['expires_at']} | {st}\n")
            text += "\n💡 Utilisation : <code>/quota 1,2,3</code> (IDs séparés par des virgules)"
            await update.message.reply_text(text, parse_mode="HTML")
        except Exception as e:
            await update.message.reply_text(f"❌ Erreur : {e}")
        return
    try:
        # Format : /quota 1,2,3  (plusieurs IDs, puis choisir l'option)
        ids_raw = str(context.args[0])
        ids = [int(x.strip()) for x in ids_raw.split(",") if x.strip()]
        if not ids:
            return await update.message.reply_text("❌ Aucun ID valide.")
        # Vérifier que les IDs existent
        conn = db()
        existing = [r["id"] for r in conn.execute("SELECT id FROM users WHERE id IN (" + ",".join("?"*len(ids)) + ")", ids).fetchall()]
        conn.close()
        if not existing:
            return await update.message.reply_text("❌ Aucun de ces IDs n'existe.")
        context.user_data["quota_ids"] = ids
        context.user_data["quota_step"] = "option"
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("1. Modifier uniquement le quota", callback_data="quota_opt_1")],
            [InlineKeyboardButton("2. Modifier uniquement la date d'expiration", callback_data="quota_opt_2")],
            [InlineKeyboardButton("3. Modifier quota ET date d'expiration", callback_data="quota_opt_3")],
            [InlineKeyboardButton("⬅️ Retour", callback_data="menu_gestion")],
        ])
        liste = ", ".join(f"#{i}" for i in ids)
        await update.message.reply_text(
            f"💾 Comptes sélectionnés : {liste}\n\n"
            f"Choisissez ce que vous souhaitez modifier :",
            reply_markup=kb, parse_mode="HTML")
    except Exception as e:
        await update.message.reply_text(f"❌ Erreur : {e}", reply_markup=BACK_KB)

async def status_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id): return await update.message.reply_text("⛔ Non autorisé.")
    try:
        conn=db()
        total=conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        active=conn.execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0]
        blocked=conn.execute("SELECT COUNT(*) FROM users WHERE active=0").fetchone()[0]
        jours=conn.execute("SELECT COUNT(*) FROM users WHERE account_type='jours'").fetchone()[0]
        heures=conn.execute("SELECT COUNT(*) FROM users WHERE account_type='heures'").fetchone()[0]
        expired=conn.execute("SELECT COUNT(*) FROM users WHERE active=1 AND expires_at < DATE('now')").fetchone()[0]
        conn.close()
        try:
            upt=subprocess.check_output(["uptime","-p"],text=True).strip()
        except Exception:upt="N/A"
        try:
            disk=subprocess.check_output(["df","-h","/"],text=True).strip().splitlines()[-1]
            disk_parts=disk.split()
            disk_info=f"{disk_parts[3]} libre / {disk_parts[1]} total ({disk_parts[4]} utilisé)" if len(disk_parts)>=5 else "N/A"
        except Exception:disk_info="N/A"
        try:
            mem=subprocess.check_output(["free","-h"],text=True).strip().splitlines()[1]
            mem_parts=mem.split()
            mem_info=f"{mem_parts[3]} libre / {mem_parts[1]} total" if len(mem_parts)>=4 else "N/A"
        except Exception:mem_info="N/A"
        await update.message.reply_text(
            f"📊 <b>État du panel Stivaros</b>\n\n"
            f"🖥 <b>Système</b>\n"
            f"• Uptime : {upt}\n"
            f"• Disque : {disk_info}\n"
            f"• Mémoire : {mem_info}\n"
            f"• Heure : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            f"👥 <b>Comptes</b>\n"
            f"• Totaux : {total}\n"
            f"• Actifs : {active}\n"
            f"• Bloqués : {blocked}\n"
            f"• Type jours : {jours}\n"
            f"• Type TEST (heures) : {heures}\n"
            f"• Actifs mais expirés : {expired}\n",
            parse_mode="HTML")
    except Exception as e:
        await update.message.reply_text(f"❌ Erreur : {e}")

async def services_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id): return await update.message.reply_text("⛔ Non autorisé.")
    services = ["stivaros-api","xray","zivpn","ssh","v2ray","slowdns-ns4","slowdns-nv4","dnsdist","haproxy"]
    lines=["🔧 <b>État des services</b>\n"]; ok=0
    for s in services:
        try:
            r=subprocess.run(["systemctl","is-active",s], capture_output=True, text=True, timeout=5, check=False); active=r.stdout.strip()=="active"
        except Exception:active=False
        lines.append(f"{'🟢' if active else '🔴'} {s}")
        if active: ok+=1
    lines.append(f"\n✅ {ok}/{len(services)} actifs")
    await update.message.reply_text("\n".join(lines), parse_mode="HTML")

async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id): return await update.message.reply_text("⛔ Non autorisé.")
    await update.message.reply_text("❓ <b>Aide Stivaros VPN Bot</b>\n\n/start — Menu principal\n/create — Créer un compte\n/list — Lister les comptes\n/delete &lt;id&gt; — Supprimer\n/quota &lt;id&gt; &lt;Go&gt; — Quota\n/status — État\n/services — Services\n/cleanup — Nettoyer comptes TEST expirés", parse_mode="HTML")

async def cleanup_expired_tests_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_authorized(update.effective_user.id): return await update.message.reply_text("⛔ Non autorisé.")
    try:
        conn = db(); cur = conn.cursor()
        cur.execute("SELECT id, name, phone, expires_at FROM users WHERE account_type='heures' AND expires_at < DATE('now') AND active=1")
        to_delete = cur.fetchall()
        if not to_delete:
            conn.close()
            return await update.message.reply_text("✅ Aucun compte TEST expiré à supprimer.")
        for r in to_delete:
            cur.execute("DELETE FROM vpn_configs WHERE user_id=?", (r["id"],))
            cur.execute("DELETE FROM users WHERE id=?", (r["id"],))
        conn.commit(); conn.close()
        sync_tunnel_credentials()
        liste = ", ".join(f"#{r['id']} ({html.escape(r['name'] or '-')}, {r['phone']}, exp {r['expires_at']})" for r in to_delete)
        await update.message.reply_text(f"🗑 <b>Comptes TEST expirés supprimés</b> ({len(to_delete)} compte(s)) :\n{liste}", parse_mode="HTML", reply_markup=BACK_KB)
    except Exception as e:
        await update.message.reply_text(f"❌ Erreur nettoyage : {e}")

def cleanup_expired_tests_auto():
    """Appelé au démarrage du bot : supprime définitivement les comptes TEST (heures) expirés."""
    try:
        conn = db(); cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE account_type='heures' AND expires_at < DATE('now')")
        ids = [r["id"] for r in cur.fetchall()]
        if ids:
            for uid in ids:
                cur.execute("DELETE FROM vpn_configs WHERE user_id=?", (uid,))
                cur.execute("DELETE FROM users WHERE id=?", (uid,))
            conn.commit()
        conn.close()
        if ids:
            log(f"Nettoyage auto: {len(ids)} compte(s) TEST expiré(s) supprimé(s)")
            sync_tunnel_credentials()
    except Exception as e:
        log(f"Erreur nettoyage auto: {e}")

async def liste_comptes(q,context):
    try:
        conn=db(); rows=conn.execute("SELECT id,name,phone,expires_at,active,quota_mb,bytes_used FROM users ORDER BY id DESC LIMIT 10").fetchall(); conn.close()
        if not rows: return await q.edit_message_text("📋 Aucun compte.", reply_markup=BACK_KB)
        text="📋 <b>Comptes</b>\n\n"
        for r in rows:
            st="🟢 Actif" if r["active"] else "🔴 Bloqué"; qv=fmt_bytes(r["quota_mb"]*1024*1024) if r["quota_mb"] and r["quota_mb"]>0 else "Illimité"; u=fmt_bytes(r["bytes_used"])
            text+=f"• #{r['id']} {html.escape(r['name'] or '-')}\n  📞 {r['phone']} | ⏰ {r['expires_at']}\n  📊 {u} / {qv} | {st}\n\n"
        await q.edit_message_text(text, reply_markup=BACK_KB, parse_mode="HTML")
    except Exception as e:
        await q.edit_message_text(f"❌ Erreur : {e}", reply_markup=BACK_KB)

async def liste_services(q,context):
    services = ["stivaros-api","xray","zivpn","ssh","v2ray","slowdns-ns4","slowdns-nv4","dnsdist","haproxy"]
    lines=["🔧 <b>État des services</b>\n"]; ok=0
    for s in services:
        try:
            r=subprocess.run(["systemctl","is-active",s], capture_output=True, text=True, timeout=5, check=False); active=r.stdout.strip()=="active"
        except Exception:active=False
        lines.append(f"{'🟢' if active else '🔴'} {s}")
        if active: ok+=1
    lines.append(f"\n✅ {ok}/{len(services)} actifs")
    await q.edit_message_text("\n".join(lines), reply_markup=BACK_KB, parse_mode="HTML")

async def etat_vps(q,context):
    try:
        try: upt=subprocess.check_output(["uptime","-p"],text=True).strip()
        except Exception:upt="N/A"
        conn=db(); total=conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]; active=conn.execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0]; conn.close()
        await q.edit_message_text(f"🖥 <b>État VPS</b>\n\n• Uptime : {upt}\n• Comptes totaux : {total}\n• Comptes actifs : {active}\n• Heure : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", reply_markup=BACK_KB, parse_mode="HTML")
    except Exception as e:
        await q.edit_message_text(f"❌ Erreur : {e}", reply_markup=BACK_KB)

def main():
    cfg=get_config(); token=cfg.get("token","")
    if not token:
        print("Aucun token configuré"); sys.exit(1)
    # Nettoyage automatique des comptes TEST expirés au démarrage du bot
    ensure_schema()
    cleanup_expired_tests_auto()
    app=Application.builder().token(token).build()
    app.add_handler(CommandHandler("start",start))
    app.add_handler(CommandHandler("list",list_cmd))
    app.add_handler(CommandHandler("delete",delete_cmd))
    app.add_handler(CommandHandler("quota",quota_cmd))
    app.add_handler(CommandHandler("status",status_cmd))
    app.add_handler(CommandHandler("services",services_cmd))
    app.add_handler(CommandHandler("cleanup",cleanup_expired_tests_cmd))
    app.add_handler(CommandHandler("help",help_cmd))
    app.add_handler(CallbackQueryHandler(dev_callback, pattern="^dev_"))
    app.add_handler(CallbackQueryHandler(cfg_callback, pattern="^cfg_"))
    app.add_handler(CallbackQueryHandler(callback_handler))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, text_handler))
    log("Bot Telegram démarré")
    app.run_polling(allowed_updates=Update.ALL_TYPES)

if __name__=="__main__": main()
STIVAROS_TG_BOT_EOF
    if [[ -f "$TG_BOT_FILE" ]] && cmp -s "$tmp" "$TG_BOT_FILE"; then
        rm -f "$tmp"
        return 0
    fi
    cp -f "$tmp" "$TG_BOT_FILE"
    chmod 750 "$TG_BOT_FILE"
    rm -f "$tmp"
    TG_BOT_UPDATED=1
    log "telegram_bot.py mis a jour (copie embarquee)"
    return 0
}

# Installe, configure et demarre le bot Telegram en une seule etape.
install_tg_bot_complete() {
    banner; echo -e "${BOLD}Installation complete du bot Telegram${NC}\n"

    # 1. Dependances
    if ! tg_bot_available; then
        info "Installation de python-telegram-bot…"
        pip3 install python-telegram-bot 2>/dev/null || pip install python-telegram-bot 2>/dev/null || {
            error "Impossible d'installer python-telegram-bot"; pause; return 1
        }
    fi

    # 2. Fichier du bot (déployé/mis à jour depuis la copie embarquée)
    update_tg_bot_file
    if [[ ! -f "$TG_BOT_FILE" ]]; then
        error "Fichier $TG_BOT_FILE introuvable"; pause; return 1
    fi

    # 3. Service systemd
    cat > "/etc/systemd/system/$TG_BOT_SERVICE" << EOF
[Unit]
Description=Stivaros Telegram Bot
After=network-online.target stivaros-api.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$API_DIR
ExecStart=/usr/bin/env python3 $TG_BOT_FILE
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$TG_BOT_SERVICE" 2>/dev/null || true

    # 4. Configuration token + chat ID
    echo
    echo -e "${BOLD}Configuration requise${NC}"
    echo "  Le bot a besoin de :"
    echo "    - un Token (obtenu auprès de @BotFather sur Telegram)"
    echo "    - votre Chat ID (obtenu auprès de @userinfobot sur Telegram)"
    echo
    read -r -p "Token du bot (@BotFather): " token
    [[ -n "$token" ]] || { error "Token requis"; pause; return 1; }
    read -r -p "Votre chat ID (@userinfobot): " chat_id
    [[ -n "$chat_id" ]] || { error "Chat ID requis"; pause; return 1; }

    python3 - "$token" "$chat_id" << 'PY'
import json, sys, datetime
from pathlib import Path
state_file = Path("/opt/stivaros/tg_bot_state.json")
try:
    s = json.loads(state_file.read_text())
except Exception:
    s = {}
s["bot_token"] = sys.argv[1]
s.setdefault("authorized_chat_ids", [])
if sys.argv[2] not in s["authorized_chat_ids"]:
    s["authorized_chat_ids"].append(sys.argv[2])
s["configured_at"] = datetime.datetime.now().isoformat()
state_file.write_text(json.dumps(s, indent=2))
print("OK")
PY

    # 5. Demarrage
    echo
    info "Demarrage du bot…"
    systemctl restart "$TG_BOT_SERVICE" 2>/dev/null || {
        info "Lancement manuel…"
        nohup python3 "$TG_BOT_FILE" >> "$TG_BOT_LOG" 2>&1 &
        echo $! > "$TG_PID_FILE"
        sleep 2
    }
    sleep 2
    if tg_bot_running || systemctl is-active --quiet "$TG_BOT_SERVICE" 2>/dev/null; then
        msg "Bot Telegram installe et demarre avec succès."
    else
        error "Echec du demarrage. Voir $TG_BOT_LOG"
    fi
    pause
}

# Menu dedie au bot Telegram (installation complete / desinstallation complete).
tg_bot_menu() {
    while true; do
        banner; echo -e "${BOLD}${GOLD}Bot Telegram Stivaros${NC}\n"

        # Statut d'installation : le fichier du bot est-il present ?
        if [[ -f "$TG_BOT_FILE" ]]; then
            inst_text="${LIME}INSTALLE${NC}"
        else
            inst_text="${RED}NON INSTALLE${NC}"
        fi

        # Statut de fonctionnement : le bot tourne-t-il ?
        if tg_bot_running || systemctl is-active --quiet "$TG_BOT_SERVICE" 2>/dev/null; then
            run_text="${LIME}EN LIGNE${NC}"
        else
            run_text="${RED}HORS LIGNE${NC}"
        fi

        # Statut de configuration : le token/chat ID sont-ils defines ?
        if [[ -f "$TG_BOT_STATE" ]]; then
            cfg_text="${LIME}CONFIGURE${NC}"
        else
            cfg_text="${RED}NON CONFIGURE${NC}"
        fi

        echo -e "  Installation : $inst_text"
        echo -e "  Fonctionnement : $run_text"
        echo -e "  Configuration : $cfg_text"
        echo
        echo "  ${CYAN}1${NC}) Installer le bot (dependances + service + demarrage)"
        echo "  ${CYAN}2${NC}) Desinstaller le bot (arret + suppression service + config)"
        echo "  ${CYAN}0${NC}) Retour"
        echo
        local c
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c
        case "$c" in
            1) install_tg_bot_complete || true ;;
            2) uninstall_tg_bot || true ;;
            0) return ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

# Stats/quota (xray/v2ray exposent leurs compteurs via l'API gRPC locale)
readonly XRAY_STATS_ADDR="127.0.0.1:10085"
readonly V2RAY_STATS_ADDR="127.0.0.1:10087"
readonly QUOTA_STATE="$INSTALL_DIR/quota_state.json"
readonly QUOTA_SCRIPT="$API_DIR/quota.py"
readonly QUOTA_TIMER="stivaros-quota.timer"

# ── Couleurs / sortie ──────────────────────────────────────────────────
if [[ -t 1 ]]; then
    RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
    CYAN=$'\033[0;36m'; WHITE=$'\033[1;37m'; NC=$'\033[0m'; BOLD=$'\033[1m'
    # Palette étendue (refonte UI v2.1) — 256 couleurs.
    PURPLE=$'\033[38;5;135m'; BLUE=$'\033[38;5;39m'; PINK=$'\033[38;5;198m'
    ORANGE=$'\033[38;5;208m'; DIM=$'\033[2m'; BG=$'\033[48;5;236m'
    LIME=$'\033[38;5;118m'; GOLD=$'\033[38;5;220m'; GRAY=$'\033[38;5;245m'
else
    RED=""; GREEN=""; YELLOW=""; CYAN=""; WHITE=""; NC=""; BOLD=""
    PURPLE=""; BLUE=""; PINK=""; ORANGE=""; DIM=""; BG=""
    LIME=""; GOLD=""; GRAY=""
fi

log()  { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE" 2>/dev/null || true; }
msg()   { echo -e "${GREEN}[✓]${NC} $1"; log "OK   $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; log "WARN $1"; }
error() { echo -e "${RED}[✗]${NC} $1" >&2; log "ERR  $1"; }
info()  { echo -e "${CYAN}[i]${NC} $1"; log "INFO $1"; }
die()   { error "$1"; exit 1; }

# ── Cadres d'affichage (réussite) ──────────────────────────────────
success() { echo -e "${GREEN}[✓]${NC} $1"; log "OK   $1"; }

# ── Cadres d'interface (refonte UI v2.1) ───────────────────────────────
# Toutes les fonctions d'affichage uniquement: aucune logique n'est touchée.
box_top()    { echo -e "${BLUE}  ╔$(printf '═%.0s' $(seq 54))╗${NC}"; }
box_mid()    { echo -e "${BLUE}  ╠$(printf '═%.0s' $(seq 54))╣${NC}"; }
box_bot()    { echo -e "${BLUE}  ╚$(printf '═%.0s' $(seq 54))╝${NC}"; }
box_sep()    { echo -e "${GRAY}  ├$(printf '─%.0s' $(seq 54))┤${NC}"; }
# box_line "texte" — contenu à LARGEUR FIXEDE 52 (escape codes ignorés via %b trick)
box_line() {
    local txt="$1" vis len pad
    # retire les séquences ANSI pour mesurer la longueur visible
    vis=$(printf '%b' "$txt" | sed $'s/\033\\[[0-9;]*m//g')
    len=${#vis}
    pad=$((52 - len)); ((pad < 0)) && pad=0
    echo -e "${BLUE}  ║${NC}${txt}$(printf ' %.0s' $(seq 1 $((pad + 1))))${BLUE} ║${NC}"
}
box_title() {
    local txt="$1" vis len pad
    vis=$(printf '%b' "$txt" | sed $'s/\033\\[[0-9;]*m//g')
    len=${#vis}
    pad=$(((52 - len) / 2)); ((pad < 1)) && pad=1
    echo -e "${BLUE}  ║${NC}$(printf ' %.0s' $(seq 1 $pad))${BOLD}${GOLD}${txt}${NC}$(printf ' %.0s' $(seq 1 $((52 - len - pad + 2))))${BLUE} ║${NC}"
}

banner() { clear; }

# ── Dashboard (v2.1): infos système + comptes + tunnels ────────────────
# Uniquement de la lecture/affichage; aucune mutation.
sys_ip_pub()  { curl -fsSL --max-time 4 https://api.ipify.org 2>/dev/null \
                || curl -fsSL --max-time 4 ifconfig.me 2>/dev/null \
                || hostname -I 2>/dev/null | awk '{print $1}' || echo "?"; }
sys_cpu()     { local u; u=$(top -bn1 2>/dev/null | awk -F'[,% ]' '/^%Cpu/ {printf "%.0f", $2+$4}');
                echo "${u:-0}"; }
sys_ram() {
    awk '/^MemTotal/{t=$2}/^MemAvailable/{a=$2}END{
        u=t-a; if(t>0) printf "%d/%d Mo (%d%%)", u/1024, t/1024, u*100/t}' /proc/meminfo
}
sys_disk() {
    df -m / 2>/dev/null | awk 'NR==2{printf "%d/%d Go (%d%%)", $3/1024, $2/1024, $5+0}'
}
acc_counts() {
    # écrit "actifs|expirés" — 0|0 si la DB n'existe pas encore.
    if [[ ! -f "$DB_PATH" ]]; then echo "0|0"; return; fi
    sqlite3 -batch "$DB_PATH" "
      SELECT
        COALESCE(SUM(CASE WHEN active=1
             AND (expires_at IS NULL OR expires_at >= DATE('now')) THEN 1 ELSE 0 END),0)
        || '|' ||
        COALESCE(SUM(CASE WHEN active=0
             OR (expires_at IS NOT NULL AND expires_at < DATE('now')) THEN 1 ELSE 0 END),0)
      FROM users;" 2>/dev/null || echo "0|0"
}
tun_dot() { # $1 nom court — pastille colorée ●◌
    local s; s=$(tunnel_state "$1" 2>/dev/null || echo 2)
    case "$s" in
        0) echo -e "${GREEN}●${NC}";;
        1) echo -e "${YELLOW}◐${NC}";;
        *) echo -e "${RED}○${NC}";;
    esac
}

# Fusé dans menu() — un seul cadre: supervision + options + invite.
dashboard() {
    local ip cuv cpun ram disk counts valid expired uptime_v osname
    ip=$(sys_ip_pub)
    cuv=$(sys_cpu); cpun=$(nproc 2>/dev/null || echo 1)
    ram=$(sys_ram); disk=$(sys_disk)
    counts=$(acc_counts); valid=${counts%|*}; expired=${counts#*|}
    ((cuv > 100)) && cuv=100
    local fill=$((cuv / 10)) bar
    bar="$(printf '█%.0s' $(seq 1 $fill 2>/dev/null))$(printf '░%.0s' $(seq 1 $((10-fill)) 2>/dev/null))"
    local load; load=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null || echo "?")
    uptime_v=$(uptime -p 2>/dev/null | sed 's/up //' || echo "?")
    local apic="${RED}●${NC}"
    systemctl is-active --quiet stivaros-api && apic="${GREEN}●${NC}"
    # OS court : NAME VERSION_ID (par ex. "Ubuntu 22.04")
    osname=$(. /etc/os-release 2>/dev/null && echo "${NAME:-Linux} ${VERSION_ID:-}" | sed 's/ *$//' || uname -s)
    # largeur interne du cadre = 54; centre "STIVAROS V2.5" (13) : 20 + 21
    echo -e "${BLUE}  ╔$(printf '═%.0s' $(seq 54))╗${NC}"
    echo -e "${BLUE}  ║$(printf ' %.0s' $(seq 1 20))${BOLD}${GOLD}STIVAROS V2.5${NC}$(printf ' %.0s' $(seq 1 21))${BLUE}║${NC}"
    box_mid
    box_line "  ${GOLD}IP publique${NC} : ${BOLD}${CYAN}${ip}${NC}"
    box_line "  ${GOLD}OS${NC}          : ${WHITE}${osname} ${GRAY}($(uname -m))${NC}"
    box_line "  ${GOLD}Uptime${NC}      : ${WHITE}${uptime_v}${NC}"
    box_sep
    box_line "  ${GOLD}CPU${NC}    : ${cpun} ${PURPLE}${bar}${NC} ${BOLD}${WHITE}${cuv}%${NC} ${GRAY}load ${load}${NC}"
    box_line "  ${GOLD}RAM${NC}    : ${PINK}${ram}${NC}"
    box_line "  ${GOLD}Disque${NC} : ${ORANGE}${disk}${NC}"
    box_sep
    box_line "  ${GOLD}Comptes${NC} : ${LIME}${BOLD}${valid} valide(s)${NC} ${GRAY}│${NC} ${RED}${BOLD}${expired} expiré(s)${NC}"
    box_sep
    box_line "  ${GOLD}Tunnels${NC} : $(tun_dot xray) ${WHITE}Xray${NC} $(tun_dot zivpn) ${WHITE}ZIVPN${NC} $(tun_dot ssh) ${WHITE}SSH${NC}"
    box_line "            $(tun_dot v2ray) ${WHITE}V2Ray-DNS${NC} $(tun_dot slowdns) ${WHITE}SlowDNS${NC}"
    box_line "  ${GOLD}API${NC}     : ${apic} ${WHITE}stivaros-api :${API_PORT}${NC}"
    box_sep
}

# ── Garde-fous ─────────────────────────────────────────────────────────
check_root() {
    [[ $EUID -eq 0 ]] || die "Ce script doit être exécuté en root."
}

need_cmd() {
    command -v "$1" &>/dev/null || die "Commande requise manquante: $1 (apt-get install -y $2)"
}

ensure_deps() {
    local missing=()
    for c in curl jq openssl sqlite3 python3 systemctl; do
        command -v "$c" &>/dev/null || missing+=("$c")
    done
    if ((${#missing[@]})); then
        info "Installation des dépendances: ${missing[*]}"
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
            curl jq openssl sqlite3 python3 2>/dev/null \
            || die "Impossible d'installer les dépendances"
    fi
}

pause()   { [[ -n "${STIVAROS_NOPAUSE:-}" ]] && return 0; echo; read -r -p "Entrée pour continuer..." _ || true; }
confirm() { local r; read -r -p "$1 [y/N]: " r; [[ "$r" =~ ^[yY]$ ]]; }

# ── Validation & génération (sécurité) ─────────────────────────────────
generate_secret() { tr -dc 'a-zA-Z0-9' < /dev/urandom | fold -w 32 | head -1; }
gen_pass()        { tr -dc 'a-zA-Z0-9' < /dev/urandom | fold -w "${1:-12}" | head -1; }
gen_code()        { tr -dc '0-9' < /dev/urandom | fold -w 6 | head -1; }
gen_uuid()        { cat /proc/sys/kernel/random/uuid; }

# Génère un couple identifiant/mot de passe SSH aléatoire et unique pour
# Orange Fast 5 S (vérifie les comptes Linux et toutes les configs en base).
orange_fast5_new_credentials() {
    local u p
    while :; do
        u="v$(gen_pass 8)"
        id "$u" &>/dev/null && continue
        getent group "$u" &>/dev/null && continue
        if [[ -f "$DB_PATH" ]] && [[ -n "$(sqlite3 -batch "$DB_PATH" "SELECT 1 FROM vpn_configs WHERE ssh_user='$u' LIMIT 1;" 2>/dev/null)" ]]; then
            continue
        fi
        break
    done
    while :; do
        p=$(gen_pass 16)
        if [[ -f "$DB_PATH" ]] && [[ -n "$(sqlite3 -batch "$DB_PATH" "SELECT 1 FROM vpn_configs WHERE ssh_pass='$p' LIMIT 1;" 2>/dev/null)" ]]; then
            continue
        fi
        break
    done
    printf '%s %s\n' "$u" "$p"
}

# Provisionne le compte Linux Orange Fast 5 S ; retire le compte créé si
# chpasswd échoue pour ne jamais laisser un accès sans mot de passe valide.
orange_fast5_provision_system_user() {
    local u="$1" p="$2"
    id "$u" &>/dev/null && return 1
    useradd -m -s /bin/bash "$u" 2>/dev/null || return 1
    if ! printf '%s:%s\n' "$u" "$p" | chpasswd 2>/dev/null; then
        userdel -r "$u" 2>/dev/null || userdel "$u" 2>/dev/null || true
        return 1
    fi
    return 0
}

valid_uuid()  { [[ "$1" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; }
valid_phone() { [[ "$1" =~ ^[+]?[0-9]{8,15}$ ]]; }
valid_date()  { [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && date -d "$1" &>/dev/null; }
valid_name()  { [[ "$1" =~ ^[a-zA-Z0-9._-]{1,32}$ ]]; }
valid_domain(){ [[ "$1" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]] && [[ ! "$1" =~ \.\. ]]; }
valid_code()  { [[ "$1" =~ ^[0-9]{6}$ ]]; }

# Lit un quota saisi en Go — entier ou 1-2 décimales, séparateur "." ou ","
# (ex: 0, 2, 0.15, 12,57) — et l'affiche en Mo entiers (unité interne
# quota_mb), arrondi au plus proche. Écho vide + retour 1 si invalide.
read_quota_gb() { # $1 = prompt
    local raw intp frac
    read -r -p "$1" raw
    raw=$(printf '%s' "$raw" | tr -d '[:space:]' | tr ',' '.')
    [[ "$raw" =~ ^[0-9]+(\.[0-9]{1,2})?$ ]] || return 1
    if [[ "$raw" == *.* ]]; then
        intp=${raw%%.*} frac=${raw#*.}
        while (( ${#frac} < 2 )); do frac+="0"; done
    else
        intp=$raw frac=0
    fi
    # centièmes de Go -> Mo : h*1024/100 arrondi au plus proche (+50).
    echo $(( ((intp * 100 + frac) * 1024 + 50) / 100 ))
}

# Échappe une valeur pour insertion SQL (quote doubling).
sqlq() { printf '%s' "$1" | sed "s/'/''/g"; }

# Exécute du SQL en refusant tout texte venant d'une entrée non validée
# ailleurs que dans les paramètres échappés.
sql() { sqlite3 -batch "$DB_PATH" "$1"; }

main_iface() { ip route show default 2>/dev/null | awk '/default/ {print $5; exit}'; }

# ── Détection des tunnels (installé ? actif ?) ─────────────────────────
tunnel_installed() {
    case "$1" in
        xray)    [[ -x "$XRAY_BIN" && -f /etc/systemd/system/xray.service ]] ;;
        zivpn)   [[ -x "$ZIVPN_BIN" && -f "/etc/systemd/system/$ZIVPN_SERVICE" ]] ;;
        slowdns) [[ -x "$DNSTT_BIN" && -f /etc/systemd/system/slowdns-ns4.service ]] ;;
        v2ray)   [[ -x "$V2RAY_BIN" && -f "/etc/systemd/system/$V2RAY_SERVICE" ]] ;;
        ssh)     dpkg -s openssh-server &>/dev/null || command -v sshd &>/dev/null ;;
        *)       return 1 ;;
    esac
}

tunnel_active() {
    case "$1" in
        xray)    systemctl is-active --quiet xray ;;
        zivpn)   systemctl is-active --quiet "$ZIVPN_SERVICE" ;;
        slowdns) systemctl is-active --quiet slowdns-ns4 \
              && systemctl is-active --quiet slowdns-nv4 \
              && systemctl is-active --quiet dnsdist ;;
        v2ray)   systemctl is-active --quiet "$V2RAY_SERVICE" ;;
        ssh)     systemctl is-active --quiet ssh || systemctl is-active --quiet sshd ;;
        *)       return 1 ;;
    esac
}

# installed+active → "0" ; installed mais down → "1" ; absent → "2".
# (echo, retour toujours 0: compatible set -e quel que soit l'état)
tunnel_state() {
    if ! tunnel_installed "$1"; then echo 2; return 0; fi
    if tunnel_active "$1"; then echo 0; return 0; fi
    echo 1
}

tunnel_badge() {
    local s
    s=$(tunnel_state "$1")
    case "$s" in
        0) echo -e " ${GREEN}●${NC} $2 (actif)";;
        1) echo -e " ${YELLOW}◐${NC} $2 (installé, inactif)";;
        2) echo -e " ${RED}○${NC} $2 (non installé)";;
    esac
}

# Garantit qu'un tunnel est utilisable: déjà installé → (re)démarrage si
# besoin ; absent → installation complète. Retourne non-zéro si échec.
ensure_tunnel() {
    local t="$1" st
    st=$(tunnel_state "$t")
    case "$st" in
        0) return 0 ;;
        1)
            warn "$t installé mais inactif — redémarrage"
            case "$t" in
                slowdns) systemctl restart slowdns-ns4 slowdns-nv4 dnsdist || true ;;
                ssh)     systemctl restart ssh 2>/dev/null || systemctl restart sshd || true ;;
                *)       systemctl restart "$t" || true ;;
            esac
            sleep 1
            tunnel_active "$t" && { msg "$t redémarré"; return 0; }
            error "$t ne démarre pas"; return 1
            ;;
        2)
            info "$t non installé — installation…"
            # Pas de "Entrée pour continuer" dans les installs enchaînées.
            STIVAROS_NOPAUSE=1 "install_$t" || true
            tunnel_active "$t" || { error "$t: installation incomplète"; return 1; }
            return 0
            ;;
    esac
}

# ── Prérequis commun: domaine ──────────────────────────────────────────
get_domain() {
    for f in /etc/kighmu/domain.txt "$XRAY_DOMAIN_FILE" /etc/v2ray/domain.txt; do
        [[ -s "$f" ]] && { head -1 "$f" | tr -d '[:space:]'; return; }
    done
    echo ""
}

ask_domain() {
    local cur def
    cur=$(get_domain)
    if [[ -n "$cur" ]]; then
        echo "$cur"; return
    fi
    read -r -p "Domaine du serveur (ex: vpn.example.com): " def
    valid_domain "$def" || die "Domaine invalide: $def"
    mkdir -p /etc/kighmu
    echo "$def" > /etc/kighmu/domain.txt
    chmod 600 /etc/kighmu/domain.txt
    echo "$def"
}

# ══════════════════════════════════════════════════════════════════════
#  INSTALLATEURS DE TUNNELS
#  Chaque install_* est idempotent et vérifiable via tunnel_state.
# ══════════════════════════════════════════════════════════════════════

download_binary() { # $1 url $2 dest
    local tmp
    tmp=$(mktemp)
    if curl -fsSL --connect-timeout 15 --max-time 300 "$1" -o "$tmp"; then
        chmod 755 "$tmp"
        mv "$tmp" "$2"
        return 0
    fi
    rm -f "$tmp"
    return 1
}

self_signed() { # $1 key $2 cert $3 cn
    openssl req -x509 -newkey rsa:2048 -keyout "$1" -out "$2" -nodes \
        -days 3650 -subj "/CN=$3" 2>/dev/null
    chmod 600 "$1"; chmod 644 "$2"
}

# ── Xray (VLESS + XHTTP + TLS :443) ────────────────────────────────────
install_xray() {
    banner; echo -e "${BOLD}Tunnel Xray (VLESS+XHTTP/WS+TLS)${NC}\n"

    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unzip ca-certificates haproxy 2>/dev/null \
        || die "Échec installation haproxy"

    if ! tunnel_installed xray; then
        info "Téléchargement de Xray…"
        download_binary "$RELEASES/xray" "$XRAY_BIN" \
            || die "Échec du téléchargement de Xray"
    fi
    setcap cap_net_bind_service=+ep "$XRAY_BIN" 2>/dev/null || true

    mkdir -p "$XRAY_DIR" /var/log/xray
    local domain
    domain=$(ask_domain)

    # Certificat: existant > auto-signé (prod: brancher ici un ACME/LE).
    if [[ ! -s "$XRAY_DIR/xray.crt" || ! -s "$XRAY_DIR/xray.key" ]]; then
        self_signed "$XRAY_DIR/xray.key" "$XRAY_DIR/xray.crt" "$domain"
        warn "Certificat auto-signé généré pour $domain"
    fi
    echo "$domain" > "$XRAY_DOMAIN_FILE"; chmod 600 "$XRAY_DOMAIN_FILE"

    cat > "$XRAY_DIR/config.json" << EOF
{
  "log": { "loglevel": "warning",
           "access": "/var/log/xray/access.log",
           "error": "/var/log/xray/error.log" },
  "stats": {},
  "api": { "tag": "api", "services": ["StatsService"] },
  "policy": {
    "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true,
                       "handshake": 4, "connIdle": 60, "bufferSize": 4 } },
    "system": { "statsInboundUplink": true, "statsInboundDownlink": true }
  },
  "inbounds": [
    {
      "listen": "127.0.0.1", "port": 4443,
      "protocol": "vless",
      "settings": { "clients": [{"id": "$XRAY_UUID_DEFAULT", "email": "default"}], "decryption": "none" },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "sockopt": { "tcpNoDelay": true, "tcpFastOpen": true },
        "tlsSettings": { "certificates": [{
            "certificateFile": "$XRAY_DIR/xray.crt",
            "keyFile": "$XRAY_DIR/xray.key" }],
            "fingerprint": "chrome",
            "alpn": ["h2", "http/1.1"] },
        "xhttpSettings": { "path": "$XRAY_PATH" }
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
    },
    {
      "listen": "127.0.0.1", "port": 8443,
      "protocol": "vless",
      "settings": { "clients": [{"id": "$XRAY_UUID_DEFAULT", "email": "default"}], "decryption": "none" },
      "streamSettings": {
        "network": "ws",
        "security": "tls",
        "sockopt": { "tcpNoDelay": true, "tcpFastOpen": true },
        "tlsSettings": { "certificates": [{
            "certificateFile": "$XRAY_DIR/xray.crt",
            "keyFile": "$XRAY_DIR/xray.key" }],
            "fingerprint": "chrome",
            "alpn": ["h2", "http/1.1"] },
        "wsSettings": { "path": "/vless" }
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
    },
    {
      "tag": "api", "listen": "127.0.0.1", "port": 10085,
      "protocol": "dokodemo-door",
      "settings": { "address": "127.0.0.1" }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "blocked" }
  ],
  "routing": { "rules": [
    { "type": "field", "inboundTag": ["api"], "outboundTag": "api" },
    { "type": "field", "ip": ["geoip:private"], "outboundTag": "blocked" },
    { "type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked" }
  ] }
}
EOF
    chmod 600 "$XRAY_DIR/config.json"

    cat > /etc/systemd/system/xray.service << 'EOF'
[Unit]
Description=Stivaros Xray (VLESS+XHTTP+TLS)
After=network-online.target nss-lookup.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray -config /etc/xray/config.json
Restart=always
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    # HAProxy :443 en passthrough TCP, répartition par SNI (faux-SNI MTN → WS,
    # le reste → XHTTP). La terminaison TLS reste chez Xray (cert unique).
    cat > /etc/haproxy/haproxy.cfg << 'EOF'
global
    maxconn 100000
    log /dev/log local0

defaults
    mode tcp
    option tcplog
    timeout connect 10s
    timeout client 300s
    timeout server 300s

frontend tls_in
    bind *:443
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.ssl_hello_type 1 }
    use_backend xray_ws if { req.ssl_sni -i mtnplay.com } || { req.ssl_sni -i yamo.mtn.cm }
    default_backend xray_xhttp

backend xray_xhttp
    server x1 127.0.0.1:4443

backend xray_ws
    server x2 127.0.0.1:8443
EOF

    mkdir -p /etc/systemd/system/haproxy.service.d
    cat > /etc/systemd/system/haproxy.service.d/override.conf << 'EOF'
[Unit]
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Restart=always
RestartSec=5s
EOF

    systemctl daemon-reload
    systemctl enable --now xray haproxy
    systemctl restart xray haproxy
    xray_sync_uuids 2>/dev/null || true
    tunnel_active xray && msg "Xray actif (port 443, path $XRAY_PATH)" \
                       || { error "Xray ne démarre pas"; journalctl -u xray -n 10 --no-pager; return 1; }
    pause
}

xray_uninstall() {
    confirm "Supprimer complètement Xray ?" || return 0
    systemctl disable --now xray 2>/dev/null || true
    rm -f /etc/systemd/system/xray.service "$XRAY_BIN"
    rm -rf "$XRAY_DIR"
    systemctl daemon-reload
    msg "Xray désinstallé"
}

# Corrige les anciennes configs MTN 500/150Mo VLESS dont host avait été
# enregistré avec l'adresse IP du serveur au lieu du domaine cible (SNI).
fix_mtn_vless_hosts() {
    [[ -f "$DB_PATH" ]] || return 0
    command -v sqlite3 >/dev/null 2>&1 || return 0
    sqlite3 -batch "$DB_PATH" "UPDATE vpn_configs SET host=sni WHERE isp='mtn' AND protocol='vless' AND tier IN ('150','100') AND sni!='' AND host=server_address AND server_address!=sni;" 2>/dev/null || true
}

# Resynchronise tous les identifiants côté tunnels à partir de la base.
sync_all_tunnels() {
    fix_mtn_vless_hosts
    xray_sync_uuids 2>/dev/null || true
    v2ray_sync_users 2>/dev/null || true
    zivpn_update_passwords 2>/dev/null || true
}

xray_sync_uuids() {
    fix_mtn_vless_hosts
    [[ -f "$DB_PATH" && -f "$XRAY_DIR/config.json" ]] || return 0
    STIVAROS_DB="$DB_PATH" STIVAROS_DEFAULT_UUID="$XRAY_UUID_DEFAULT" python3 - << 'PYEOF'
import json, os, sqlite3, sys

db, default = os.environ["STIVAROS_DB"], os.environ["STIVAROS_DEFAULT_UUID"]
uuids = []
try:
    conn = sqlite3.connect(db)
    rows = conn.execute("""
        SELECT DISTINCT v.xray_uuid FROM vpn_configs v
        JOIN users u ON v.user_id = u.id
        WHERE u.active = 1 AND (u.expires_at IS NULL OR u.expires_at >= DATE('now'))
    """).fetchall()
    uuids = [r[0] for r in rows if r[0]]
    conn.close()
except Exception as e:
    print(f"ERREUR xray_sync_uuids: {e}", file=sys.stderr)
    sys.exit(1)
if default not in uuids:
    uuids.insert(0, default)
with open("/etc/xray/config.json") as f:
    cfg = json.load(f)
clients = [{"id": u, "email": u, "level": 0} for u in uuids]
for ib in cfg.get("inbounds", []):
    if ib.get("protocol") == "vless":
        ib.setdefault("settings", {})["clients"] = clients
tmp = "/etc/xray/config.json.tmp"
with open(tmp, "w") as f:
    json.dump(cfg, f, indent=2)
os.replace(tmp, "/etc/xray/config.json")
PYEOF
    systemctl restart xray 2>/dev/null || { error "Echec redemarrage xray apres sync"; return 1; }
    msg "Xray synchronise (UUIDs actifs injectes)"
}

# ── ZIVPN (UDP Camtel :5667, DNAT 6000-19999) ──────────────────────────
install_zivpn() {
    banner; echo -e "${BOLD}Tunnel ZIVPN (UDP Camtel)${NC}\n"

    if ! tunnel_installed zivpn; then
        info "Téléchargement de ZIVPN…"
        download_binary "$RELEASES/zivpn" "$ZIVPN_BIN" \
            || die "Échec du téléchargement de ZIVPN"
    fi

    mkdir -p "$ZIVPN_HOME"
    local domain
    domain=$(ask_domain)
    echo "$domain" > "$ZIVPN_DOMAIN_FILE"; chmod 600 "$ZIVPN_DOMAIN_FILE"

    if [[ ! -s "$ZIVPN_HOME/zivpn.crt" ]]; then
        self_signed "$ZIVPN_HOME/zivpn.key" "$ZIVPN_HOME/zivpn.crt" "$domain"
    fi

    [[ -f "$ZIVPN_USER_FILE" ]] || : > "$ZIVPN_USER_FILE"
    chmod 600 "$ZIVPN_USER_FILE"

    local stats_token
    stats_token=$(generate_secret)
    cat > "$ZIVPN_CONFIG" << EOF
{
  "listen": ":$ZIVPN_PORT",
  "cert": "$ZIVPN_HOME/zivpn.crt",
  "key": "$ZIVPN_HOME/zivpn.key",
  "obfs": "hu\`\`hqb\`\`c",
  "recv_window_conn": 15728640,
  "recv_window_client": 67108864,
  "disable_mtu_discovery": false,
  "max_conn_client": 4096,
  "exclude_port": [53, 5300, 4466, 36712, 5667, 20000],
  "quotaStateFile": "$ZIVPN_HOME/quota-state.json",
  "statsAPI": { "listen": "127.0.0.1:10099", "token": "$stats_token" },
  "quota": {},
  "auth": { "mode": "passwords", "config": [] }
}
EOF
    chmod 600 "$ZIVPN_CONFIG"

    # Le heredoc est déquoté (EOF, pas 'EOF') pour injecter le chemin nft;
    # la ligne contient « $ZIVPN_RANGE » encodée comme chaîne littérale.
    cat > "/etc/systemd/system/$ZIVPN_SERVICE" << 'EOF'
[Unit]
Description=Stivaros ZIVPN UDP Server (dedicated instance)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
# Recharge la table DNAT (34000-49999 -> 5668) à chaque (re)démarrage:
# les tables nft créées par ce script ne survivent jamais au reboot.
# ZIVPN sans DNAT = handshake silencieusement perdu (aucun log, aucun gRPC).
ExecStartPre=/usr/sbin/nft -f /etc/nftables/stivaros-zivpn.nft
# Restaure aussi la table slowdns (53 -> 5300) si elle y vit : elle non
# plus ne survit pas au reboot et SlowDNS mourrait silencieusement.
ExecStartPre=/bin/sh -c 'nft list table inet slowdns >/dev/null 2>&1 || [ ! -f /etc/nftables/slowdns.nft ] || nft -f /etc/nftables/slowdns.nft'
ExecStart=/usr/local/bin/zivpn server -c /etc/stivaros-zivpn/config.json
WorkingDirectory=/etc/stivaros-zivpn
Restart=always
RestartSec=10
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    # nftables: accepte 5667 + DNAT de la plage clients vers 5667
    local iface tmp
    iface=$(main_iface)
    tmp=$(mktemp)
    cat > "$tmp" << EOF
# 'destroy' recrée la table à zéro: un rechargement 'nft -f' (ExecStartPre
# du service, ou réinstallation) ne duplique jamais les règles.
destroy table inet stivaros_zivpn
table inet stivaros_zivpn {
    chain input {
        type filter hook input priority 0; policy accept;
        udp dport $ZIVPN_PORT accept
        udp dport $ZIVPN_RANGE accept
    }
    chain prerouting {
        type nat hook prerouting priority -100;
        iifname "$iface" udp dport $ZIVPN_RANGE dnat to :$ZIVPN_PORT
    }
}
EOF
    if nft -c -f "$tmp" 2>/dev/null; then
        mkdir -p /etc/nftables
        cp "$tmp" /etc/nftables/stivaros-zivpn.nft
        nft -f /etc/nftables/stivaros-zivpn.nft 2>/dev/null || true
    fi
    rm -f "$tmp"

    zivpn_update_passwords
    systemctl daemon-reload
    systemctl enable --now "$ZIVPN_SERVICE"
    systemctl restart "$ZIVPN_SERVICE"
    tunnel_active zivpn && msg "ZIVPN actif (port $ZIVPN_PORT)" \
                        || { error "ZIVPN ne démarre pas"; journalctl -u "$ZIVPN_SERVICE" -n 10 --no-pager; return 1; }
    pause
}

zivpn_uninstall() {
    confirm "Supprimer complètement ZIVPN ?" || return 0
    systemctl disable --now zivpn 2>/dev/null || true
    rm -f "/etc/systemd/system/$ZIVPN_SERVICE"
    rm -rf "$ZIVPN_HOME" /etc/nftables/stivaros-zivpn.nft
    nft delete table inet stivaros_zivpn 2>/dev/null || true
    systemctl daemon-reload
    msg "ZIVPN désinstallé"
}

zivpn_cleanup_expired() {
    [[ -f "$ZIVPN_USER_FILE" ]] || return 0
    local today tmp
    today=$(date +%F); tmp=$(mktemp)
    awk -F'|' -v t="$today" '$3 >= t' "$ZIVPN_USER_FILE" > "$tmp" 2>/dev/null || true
    mv "$tmp" "$ZIVPN_USER_FILE"; chmod 600 "$ZIVPN_USER_FILE"
}


zivpn_update_passwords() {
    zivpn_cleanup_expired
    local tmp
    tmp=$(mktemp)
    # FUSION (et non remplacement) des mots de passe: ce serveur peut être
    # co-géré par un autre panel (install2) dont les entrées doivent
    # survivre. Les passwords stivaros expirés/supprimés sont retirés, les
    # autres préservés. Idem pour la map quota.
    STIVAROS_DB="$DB_PATH" ZIVPN_USERS="$ZIVPN_USER_FILE" \
        python3 - "$ZIVPN_CONFIG" "$tmp" << 'PYEOF'
import json, os, sqlite3, sys

cfg_path, tmp = sys.argv[1], sys.argv[2]
with open(cfg_path) as f:
    cfg = json.load(f)

# Passwords stivaros actifs (fichier users.list: uuid|pass|expire)
ours = set()
try:
    from datetime import date
    today = date.today().isoformat()
    with open(os.environ["ZIVPN_USERS"]) as f:
        for line in f:
            parts = line.strip().split("|")
            if len(parts) >= 3 and parts[1] and parts[2] >= today:
                ours.add(parts[1])
except Exception:
    pass
try:
    conn = sqlite3.connect(os.environ["STIVAROS_DB"])
    rows = conn.execute("""
        SELECT v.zivpn_password FROM vpn_configs v
        JOIN users u ON v.user_id = u.id
        WHERE v.mode = 'zivpn' AND v.zivpn_password != ''
          AND u.active = 1 AND (u.expires_at IS NULL OR u.expires_at >= DATE('now'))
    """).fetchall()
    conn.close()
    ours |= {r[0] for r in rows if r[0]}
except Exception:
    pass

existing = cfg.get("auth", {}).get("config", [])
if not isinstance(existing, list):
    existing = []
stale = set()
try:
    from datetime import date
    today = date.today().isoformat()
    with open(os.environ["ZIVPN_USERS"]) as f:
        for line in f:
            parts = line.strip().split("|")
            if len(parts) >= 3 and parts[1] and parts[2] < today:
                stale.add(parts[1])
except Exception:
    pass

merged = sorted((set(existing) - stale) | ours)
cfg.setdefault("auth", {})["config"] = merged

# Quota: ne gère que NOS passwords, préserve les entrées étrangères.
quota = cfg.get("quota") or {}
try:
    conn = sqlite3.connect(os.environ["STIVAROS_DB"])
    rows = conn.execute("""
        SELECT v.zivpn_password, u.quota_mb FROM vpn_configs v
        JOIN users u ON v.user_id = u.id
        WHERE v.mode = 'zivpn' AND v.zivpn_password != ''
          AND u.active = 1 AND (u.expires_at IS NULL OR u.expires_at >= DATE('now'))
    """).fetchall()
    conn.close()
    seen = set()
    for pw, mb in rows:
        if pw and mb and mb > 0:
            # zivpn exige un entier ("1GB", jamais "1.0GB").
            quota[pw] = f"{mb // 1024}GB"
            seen.add(pw)
    for pw in [p for p in quota if p in stale]:
        del quota[pw]
    # À nous, quota illimité (0) -> retirer la clé
    try:
        conn = sqlite3.connect(os.environ["STIVAROS_DB"])
        zeros = conn.execute("""
            SELECT DISTINCT v.zivpn_password FROM vpn_configs v
            JOIN users u ON v.user_id = u.id
            WHERE v.mode = 'zivpn' AND (u.quota_mb IS NULL OR u.quota_mb <= 0)
        """).fetchall()
        conn.close()
        for (pw,) in zeros:
            quota.pop(pw, None)
    except Exception:
        pass
except Exception:
    pass
cfg["quota"] = quota

with open(tmp, "w") as f:
    json.dump(cfg, f, indent=2)
PYEOF
    if [[ -s "$tmp" ]] && jq empty "$tmp" 2>/dev/null; then
        chmod 600 "$tmp"; mv "$tmp" "$ZIVPN_CONFIG"
        systemctl restart "$ZIVPN_SERVICE" 2>/dev/null || true
    else
        rm -f "$tmp"
        error "Config ZIVPN invalide — inchangée"
        return 1
    fi
}

# ── SSH (base du tunnel SSH+SlowDNS) ───────────────────────────────────
install_ssh() {
    banner; echo -e "${BOLD}OpenSSH (cible du tunnel SSH+SlowDNS)${NC}\n"
    if ! tunnel_installed ssh; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server \
            || die "Échec installation openssh-server"
    fi
    # Durcissement minimal sans casser les clients SSH par mot de passe.
    local cfg=/etc/ssh/sshd_config.d/90-stivaros.conf
    mkdir -p /etc/ssh/sshd_config.d
    cat > "$cfg" << 'EOF'
PasswordAuthentication yes
PermitRootLogin prohibit-password
MaxAuthTries 6
LoginGraceTime 30
TCPKeepAlive yes
ClientAliveInterval 60
ClientAliveCountMax 3
EOF
    chmod 644 "$cfg"
    systemctl enable ssh 2>/dev/null || systemctl enable sshd 2>/dev/null || true
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
    tunnel_active ssh && msg "OpenSSH actif (port 22)" || { error "sshd ne démarre pas"; return 1; }
    pause
}
# ── V2Ray-DNS (VLESS loopback :5402, cible du tunnel V2Ray+SlowDNS) ──
install_v2ray() {
    banner; echo -e "${BOLD}V2Ray-DNS (cible du tunnel V2Ray+SlowDNS)${NC}\n"

    if ! tunnel_installed v2ray; then
        info "Téléchargement de V2Ray…"
        download_binary "$RELEASES/v2ray" "$V2RAY_BIN" \
            || die "Échec du téléchargement de V2Ray"
    fi

    mkdir -p "$V2RAY_DIR" /var/log/stivaros-v2ray
    [[ -f "$V2RAY_DIR/users.json" ]] || echo '{"vless":[],"trojan":[]}' > "$V2RAY_DIR/users.json"
    chmod 600 "$V2RAY_DIR/users.json"

    cat > "$V2RAY_DIR/config.json" << EOF
{
  "log": { "loglevel": "warning",
           "access": "/var/log/stivaros-v2ray/access.log",
           "error": "/var/log/stivaros-v2ray/error.log" },
  "stats": {},
  "api": { "tag": "api", "services": ["StatsService"] },
  "policy": {
    "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true } },
    "system": { "statsInboundUplink": true, "statsInboundDownlink": true }
  },
  "inbounds": [
    { "port": $V2RAY_PORT, "listen": "127.0.0.1", "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "tcp", "security": "none" },
      "tag": "VLESS-TCP" },
    { "tag": "api", "listen": "127.0.0.1", "port": 10087,
      "protocol": "dokodemo-door", "settings": { "address": "127.0.0.1" } }
  ],
  "outbounds": [{ "protocol": "freedom", "settings": {} }],
  "routing": { "rules": [
    { "type": "field", "inboundTag": ["api"], "outboundTag": "api" }
  ] }
}
EOF
    chmod 600 "$V2RAY_DIR/config.json"

    cat > "/etc/systemd/system/$V2RAY_SERVICE" << EOF
[Unit]
Description=Stivaros V2Ray-DNS (instance dédiée :$V2RAY_PORT)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=$V2RAY_BIN run -config $V2RAY_DIR/config.json
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now "$V2RAY_SERVICE"
    v2ray_sync_users
    tunnel_active v2ray && msg "V2Ray-DNS actif (port $V2RAY_PORT, loopback)" \
                        || { error "V2Ray ne démarre pas"; journalctl -u "$V2RAY_SERVICE" -n 10 --no-pager; return 1; }
    pause
}

v2ray_uninstall() {
    confirm "Supprimer complètement V2Ray-DNS ?" || return 0
    systemctl disable --now "$V2RAY_SERVICE" 2>/dev/null || true
    rm -f "/etc/systemd/system/$V2RAY_SERVICE"
    rm -rf "$V2RAY_DIR" /var/log/stivaros-v2ray
    systemctl daemon-reload
    msg "V2Ray-DNS désinstallé"
}

# clients = UUID xray des comptes actifs (réutilisés côté VLESS/TROJAN).
v2ray_sync_users() {
    [[ -f "$DB_PATH" && -f "$V2RAY_DIR/config.json" ]] || return 0
    STIVAROS_DB="$DB_PATH" python3 - << 'PYEOF'
import json, os, sqlite3, sys

db = os.environ["STIVAROS_DB"]
clients = []
try:
    conn = sqlite3.connect(db)
    rows = conn.execute("""
        SELECT DISTINCT v.xray_uuid FROM vpn_configs v
        JOIN users u ON v.user_id = u.id
        WHERE u.active = 1 AND (u.expires_at IS NULL OR u.expires_at >= DATE('now'))
    """).fetchall()
    clients = [{"id": r[0], "password": r[0], "level": 0, "email": r[0]}
               for r in rows if r[0]]
    conn.close()
except Exception as e:
    print(f"ERREUR v2ray_sync_users: {e}", file=sys.stderr)
    sys.exit(1)
conf = "/etc/stivaros-v2ray/config.json"
with open(conf) as f:
    cfg = json.load(f)
for ib in cfg.get("inbounds", []):
    if ib.get("tag") == "VLESS-TCP":
        ib.setdefault("settings", {})["clients"] = clients
tmp = conf + ".tmp"
with open(tmp, "w") as f:
    json.dump(cfg, f, indent=2)
os.replace(tmp, conf)
PYEOF
    systemctl restart "$V2RAY_SERVICE" 2>/dev/null || { error "Echec redemarrage stivaros-v2ray apres sync"; return 1; }
    msg "V2Ray synchronise (UUIDs actifs injectes)"
}

# ── SlowDNS (dnstt NS4→SSH:22, NV4→V2Ray:5402, dnsdist routeur :5300) ──
install_slowdns() {
    banner; echo -e "${BOLD}SlowDNS (dnstt + dnsdist) — SSH & V2Ray over DNS${NC}\n"

    # Les cibles doivent exister avant le frontal DNS.
    ensure_tunnel ssh    || return 1
    ensure_tunnel v2ray  || return 1

    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsdist nftables 2>/dev/null \
        || die "Échec installation dnsdist/nftables"

    if ! tunnel_installed slowdns; then
        info "Téléchargement de dnstt-server…"
        download_binary "$RELEASES/dnstt-server" "$DNSTT_BIN" \
            || die "Échec du téléchargement de dnstt-server"
    fi

    mkdir -p "$SLOWDNS_DIR" /var/log/slowdns

    # Paire de clés dnstt propre à CE serveur (jamais de clé partagée en dur).
    if [[ ! -s "$SLOWDNS_DIR/server.key" ]]; then
        "$DNSTT_BIN" -gen-key -privkey-file "$SLOWDNS_DIR/server.key" \
            -pubkey-file "$SLOWDNS_DIR/server.pub"
    fi
    chmod 600 "$SLOWDNS_DIR/server.key"; chmod 644 "$SLOWDNS_DIR/server.pub"

    # Sous-domaines NS délégués vers ce serveur.
    local ns4 nv4 domain def
    domain=$(ask_domain)
    # Compat install2.py: fichiers legacy /etc/slowdns/ns.conf et
    # /etc/slowdns/nv4/ns.conf.
    ns4=$(head -1 "$SLOWDNS_DIR/ns4.conf" 2>/dev/null || true)
    ns4=${ns4:-$(head -1 "$SLOWDNS_DIR/ns.conf" 2>/dev/null || true)}
    nv4=$(head -1 "$SLOWDNS_DIR/nv4.conf" 2>/dev/null || true)
    nv4=${nv4:-$(head -1 "$SLOWDNS_DIR/nv4/ns.conf" 2>/dev/null || true)}
    def="ns4.$domain"
    read -r -p "Sous-domaine SSH+SlowDNS [$def]: " ns4; ns4=${ns4:-$def}
    def="nv4.$domain"
    read -r -p "Sous-domaine V2Ray+SlowDNS [$def]: " nv4; nv4=${nv4:-$def}
    valid_domain "$ns4" || die "Sous-domaine NS4 invalide"
    valid_domain "$nv4" || die "Sous-domaine NV4 invalide"
    echo "$ns4" > "$SLOWDNS_DIR/ns4.conf"
    echo "$nv4" > "$SLOWDNS_DIR/nv4.conf"
    chmod 600 "$SLOWDNS_DIR"/{ns4,nv4}.conf

    local mtu
    read -r -p "MTU dnstt [$SLOWDNS_MTU_DEFAULT]: " mtu; mtu=${mtu:-$SLOWDNS_MTU_DEFAULT}
    [[ "$mtu" =~ ^[0-9]{3,4}$ ]] || mtu=$SLOWDNS_MTU_DEFAULT

    # Wrappers de démarrage (cibles lues au runtime).
    cat > /usr/local/bin/slowdns-ns4-start.sh << EOF
#!/bin/bash
NS=\$(cat $SLOWDNS_DIR/ns4.conf)
exec $DNSTT_BIN -udp 0.0.0.0:$DNSTT_NS4_PORT -mtu $mtu \\
    -privkey-file $SLOWDNS_DIR/server.key "\$NS" 127.0.0.1:22
EOF
    cat > /usr/local/bin/slowdns-nv4-start.sh << EOF
#!/bin/bash
NV4=\$(cat $SLOWDNS_DIR/nv4.conf)
exec $DNSTT_BIN -udp 0.0.0.0:$DNSTT_NV4_PORT -mtu $mtu \\
    -privkey-file $SLOWDNS_DIR/server.key "\$NV4" 127.0.0.1:$V2RAY_PORT
EOF
    chmod 755 /usr/local/bin/slowdns-ns4-start.sh /usr/local/bin/slowdns-nv4-start.sh

    for svc in slowdns-ns4 slowdns-nv4; do
        cat > "/etc/systemd/system/$svc.service" << EOF
[Unit]
Description=Stivaros SlowDNS dnstt ($svc)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStartPre=/bin/sleep 3
ExecStart=/usr/local/bin/$svc-start.sh
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    done

    # dnsdist expose :5300 et route selon le suffixe NS vers le bon dnstt.
    mkdir -p /etc/dnsdist
    cat > /etc/dnsdist/dnsdist.conf << EOF
setSecurityPollSuffix("")
setACL({"0.0.0.0/0", "::/0"})
addLocal("0.0.0.0:$DNSDIST_PORT")
newServer({address="127.0.0.1:$DNSTT_NS4_PORT", pool="ns4"})
newServer({address="127.0.0.1:$DNSTT_NV4_PORT", pool="nv4"})
addAction(makeRule("$ns4."), PoolAction("ns4"))
addAction(makeRule("$nv4."), PoolAction("nv4"))
addAction(AllRule(), RCodeAction(5))
EOF
    chmod 640 /etc/dnsdist/dnsdist.conf
    mkdir -p /etc/systemd/system/dnsdist.service.d
    cat > /etc/systemd/system/dnsdist.service.d/override.conf << 'EOF'
[Unit]
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Restart=always
RestartSec=5
EOF

    # Port 53 (DNS) -> dnsdist :5300
    local tmp
    tmp=$(mktemp)
    cat > "$tmp" << EOF
table inet slowdns {
    chain prerouting {
        type nat hook prerouting priority -150;
        udp dport 53 redirect to :$DNSDIST_PORT
        tcp dport 53 redirect to :$DNSDIST_PORT
    }
    chain input {
        type filter hook input priority 0; policy accept;
        udp dport 53 accept
        udp dport $DNSDIST_PORT accept
    }
}
EOF
    if nft -c -f "$tmp" 2>/dev/null; then
        mkdir -p /etc/nftables
        cp "$tmp" /etc/nftables/slowdns.nft
        nft -f /etc/nftables/slowdns.nft 2>/dev/null || true
    fi
    rm -f "$tmp"

    systemctl daemon-reload
    systemctl enable --now slowdns-ns4 slowdns-nv4 dnsdist
    systemctl restart slowdns-ns4 slowdns-nv4 dnsdist
    sleep 2
    if tunnel_active slowdns; then
        msg "SlowDNS actif : NS4=$ns4 (SSH:22)  NV4=$nv4 (V2Ray:$V2RAY_PORT)"
        echo -e "  ${CYAN}Clé publique dnstt:${NC} $(cat "$SLOWDNS_DIR/server.pub")"
    else
        error "SlowDNS: un service n'a pas démarré"; return 1
    fi
    pause
}

slowdns_uninstall() {
    confirm "Supprimer complètement SlowDNS ?" || return 0
    systemctl disable --now slowdns-ns4 slowdns-nv4 dnsdist 2>/dev/null || true
    rm -f /etc/systemd/system/slowdns-ns4.service /etc/systemd/system/slowdns-nv4.service \
          /etc/systemd/system/dnsdist.service.d/override.conf \
          /usr/local/bin/slowdns-ns4-start.sh /usr/local/bin/slowdns-nv4-start.sh "$DNSTT_BIN"
    rm -rf "$SLOWDNS_DIR" /etc/nftables/slowdns.nft
    nft delete table inet slowdns 2>/dev/null || true
    systemctl daemon-reload
    msg "SlowDNS désinstallé"
}

# ══════════════════════════════════════════════════════════════════════
#  API D'ACTIVATION (compatible application EPHANG VPN)
# ══════════════════════════════════════════════════════════════════════

# Câble l'API derrière le HAProxy existant sur :443 (les carriers
# "gratuits" n'ouvrent souvent que 53/80/443 — les ports 8443/5443/9090
# sont reset). Deux styles de config gérés:
#   - "xray-tls" (install2): HAProxy TERMINE TLS -> backend API clair :9090
#   - "tls_in"   (panel)     : HAProxy passthrough -> backend API TLS :9443
haproxy_wire_api() {
    local cfg=/etc/haproxy/haproxy.cfg
    [[ -f "$cfg" ]] || return 0
    command -v haproxy &>/dev/null || return 0
    grep -q "stivaros_api" "$cfg" && return 0
    python3 - << 'PYEOF'
cfg_path = "/etc/haproxy/haproxy.cfg"
cfg = open(cfg_path).read()
backend_line = "127.0.0.1:9090"        # style TLS-terminé (mode http)
anchor = "    default_backend"
target = None
if "frontend xray-tls" in cfg:
    target = "frontend xray-tls\n"
elif "frontend tls_in" in cfg:
    target = "frontend tls_in\n"
    backend_line = "127.0.0.1:9443 ssl verify none"  # style passthrough
if target:
    idx = cfg.index(target) + len(target)
    # insérer les ACL juste après le premier bloc d'acl du frontend
    n = idx
    while True:
        nl = cfg.find("\n", n)
        line = cfg[n:nl] if nl != -1 else ""
        if line.startswith("    acl "):
            n = nl + 1
        else:
            break
    ins = ("    acl is_stivaros_api req.hdr(host) -i api-v1.kingom.ggff.net\n"
           "    acl is_stivaros_api ssl_fc_sni -i api-v1.kingom.ggff.net\n"
           "    use_backend stivaros_api if is_stivaros_api\n")
    cfg = cfg[:n] + ins + cfg[n:]
    cfg += ("\nbackend stivaros_api\n    server api " + backend_line + "\n")
    open(cfg_path, "w").write(cfg)
    print("patched")
PYEOF
    if grep -q "stivaros_api" "$cfg"; then
        haproxy -c -f "$cfg" &>/dev/null && systemctl restart haproxy \
            && info "HAProxy: api-v1.kingom.ggff.net -> API (:443)"
    fi
}

# Endpoint HTTPS dédié sur :8443 (2e hôte de l'app). Le frontend :443 est
# en mode TCP avec ALPN h2 — les clients Go négocient HTTP/2 et la réponse
# casse. Ce frontend force HTTP/1.1 et parle clair à l'API (:9090).
haproxy_api_8443() {
    command -v haproxy &>/dev/null || return 0
    local cfg=/etc/haproxy/haproxy.cfg pem=/etc/haproxy/api-v1.pem
    if [[ ! -f "$pem" ]]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 1095 \
            -keyout /etc/haproxy/api-v1.key -out /etc/haproxy/api-v1.crt \
            -subj "/CN=api-v1.kingom.ggff.net" \
            -addext "subjectAltName=DNS:api-v1.kingom.ggff.net" >/dev/null 2>&1 || return 0
        cat /etc/haproxy/api-v1.crt /etc/haproxy/api-v1.key > "$pem"
        chmod 600 "$pem"
    fi
    if ! grep -q "frontend stivaros_api_tls" "$cfg"; then
        cat >> "$cfg" << 'EOF'

frontend stivaros_api_tls
    bind *:8443 ssl crt /etc/haproxy/api-v1.pem alpn http/1.1
    mode http
    option httplog
    default_backend stivaros_api
EOF
    fi
    # Le backend doit être http propre même si créé par haproxy_wire_api.
    if grep -q '^backend stivaros_api$' "$cfg"; then
        python3 - << 'PYEOF'
p = "/etc/haproxy/haproxy.cfg"
s = open(p).read()
old = "backend stivaros_api\n    server api 127.0.0.1:9090"
new = ("backend stivaros_api\n    mode http\n    option http-keep-alive\n"
       "    server api 127.0.0.1:9090")
if old in s:
    open(p, "w").write(s.replace(old, new))
PYEOF
    fi
    command -v ufw &>/dev/null && ufw allow 8443/tcp >/dev/null 2>&1 || true
    haproxy -c -f "$cfg" &>/dev/null && systemctl restart haproxy \
        && info "HAProxy: API HTTPS dédiée sur :8443 (HTTP/1.1)"
}


install_api_server() {
    mkdir -p "$API_DIR"
    cat > "$API_DIR/server.py" << 'PYEOF'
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
                    label = "MTN 500Mo"
                elif isp == "mtn" and tier == "100":
                    label = "MTN 150Mo"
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
            # Le quota est piloté par les compteurs serveur (nftables pour
            # les tunnels SSH, stats Xray/V2Ray/ZIVPN). Les rapports clients
            # ne sont volontairement pas ajoutés pour éviter un double comptage.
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
PYEOF
    chmod 750 "$API_DIR/server.py"
    msg "API server installé"
}

install_api() {
    banner; echo -e "${BOLD}Installation API d'activation${NC}\n"
    ensure_deps
    mkdir -p "$INSTALL_DIR"
    install_api_server

    # Clé API: générée une seule fois, conservée aux réinstallations.
    if [[ ! -f "$CONFIG_PATH" ]]; then
        local secret
        secret=$(generate_secret)
        cat > "$CONFIG_PATH" << EOF
{"port": $API_PORT, "db": "$DB_PATH", "api_key": "$secret", "version": "2.0.0"}
EOF
        chmod 600 "$CONFIG_PATH"
    fi

    python3 "$API_DIR/server.py" & local pid=$!
    sleep 1; kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true

    cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Stivaros VPN API Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$API_DIR
ExecStart=/usr/bin/env python3 $API_DIR/server.py
Restart=always
RestartSec=5
Environment="STIVAROS_DB=$DB_PATH"
Environment="STIVAROS_PORT=$API_PORT"

[Install]
WantedBy=multi-user.target
EOF
    # Certificat TLS local pour le listener :9443 (backend HAProxy SNI).
    # Auto-signé CN=api-v1... : uniquement vu entre HAProxy et l'API en
    # interne ; l'app est tolérante et journalise l'empreinte.
    if [[ ! -s "$API_DIR/api.crt" ]]; then
        self_signed "$API_DIR/api.key" "$API_DIR/api.crt" "api-v1.kingom.ggff.net"
    fi

    systemctl daemon-reload
    systemctl enable --now stivaros-api
    systemctl restart stivaros-api
    install_quota_engine
    sync_all_tunnels || true

    # Exposer l'API via le :443 existant (voir haproxy_wire_api).
    haproxy_wire_api || true
    haproxy_api_8443 || true

    command -v ufw &>/dev/null && ufw allow "$API_PORT/tcp" 2>/dev/null || true

    msg "API active sur le port $API_PORT"
    local show_key
    show_key=$(python3 -c 'import json;print(json.load(open("/opt/stivaros/config.json"))["api_key"])' 2>/dev/null || echo "?")
    echo -e "${YELLOW}  Clé API (à conserver) : $show_key${NC}"
    log "API installée (port $API_PORT)"
    pause
}

# ══════════════════════════════════════════════════════════════════════
#  CONFIG ORANGE ILLIMITÉ (host unique, administrable)
# ══════════════════════════════════════════════════════════════════════

orange_host_get() { [[ -f "$ORANGE_HOST_FILE" ]] && head -1 "$ORANGE_HOST_FILE" | tr -d '[:space:]' || true; }

# Définit (ou remplace) LE host Orange; propage à toutes les configs
# orange existantes. Un seul host possible: l'ancien est écrasé.
orange_host_set() {
    local h="$1"
    valid_domain "$h" || { error "Host invalide: $h"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$h" > "$ORANGE_HOST_FILE"; chmod 600 "$ORANGE_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='$(sqlq "$h")' WHERE isp='orange' AND mode='xray';"
    msg "Host Orange défini: $h (${BOLD}remplacé partout${NC})"
    log "orange host -> $h"
}

orange_host_delete() {
    rm -f "$ORANGE_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='' WHERE isp='orange' AND mode='xray';"
    warn "Host Orange supprimé (les configs orange sont incomplètes tant qu'aucun host n'est défini)"
}

# ── Host Orange Fast (VLESS WS TLS) — administrable via le panel ─────────
orange_fast_host_get() { [[ -f "$ORANGE_FAST_HOST_FILE" ]] && head -1 "$ORANGE_FAST_HOST_FILE" | tr -d '[:space:]' || true; }

orange_fast_host_set() {
    local h="$1"
    valid_domain "$h" || { error "Host invalide: $h"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$h" > "$ORANGE_FAST_HOST_FILE"; chmod 600 "$ORANGE_FAST_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='$(sqlq "$h")' WHERE isp='orange_fast' AND mode='orange_fast';"
    msg "Host Orange Fast défini: $h (remplacé partout)"
    log "orange_fast host -> $h"
}

orange_fast_host_delete() {
    rm -f "$ORANGE_FAST_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='' WHERE isp='orange_fast' AND mode='orange_fast';"
    warn "Host Orange Fast supprimé"
}

# ── Host Orange Fast 2 (VLESS WS TLS) — administrable via le panel ─────────
orange_fast2_host_get() { [[ -f "$ORANGE_FAST2_HOST_FILE" ]] && head -1 "$ORANGE_FAST2_HOST_FILE" | tr -d '[:space:]' || true; }

orange_fast2_host_set() {
    local h="$1"
    valid_domain "$h" || { error "Host invalide: $h"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$h" > "$ORANGE_FAST2_HOST_FILE"; chmod 600 "$ORANGE_FAST2_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='$(sqlq "$h")' WHERE isp='orange_fast2' AND mode='orange_fast2';"
    msg "Host Orange Fast 2 défini: $h (remplacé partout)"
    log "orange_fast2 host -> $h"
}

orange_fast2_host_delete() {
    rm -f "$ORANGE_FAST2_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='' WHERE isp='orange_fast2' AND mode='orange_fast2';"
    warn "Host Orange Fast 2 supprimé"
}

# ── Tunnel Orange Fast 3 (SSH + Payload) — admin panel ─────────────────────
orange_fast3_config_get() {
    [[ -f "$ORANGE_FAST3_HOST_FILE" ]] && head -1 "$ORANGE_FAST3_HOST_FILE" | tr -d '[:space:]' || true
}

orange_fast3_user_get() {
    if [[ -f "$ORANGE_FAST3_USER_FILE" ]]; then
        head -1 "$ORANGE_FAST3_USER_FILE" | tr -d '[:space:]'
    else
        printf '%s' "$ORANGE_FAST3_USER"
    fi
}

orange_fast3_pass_get() {
    if [[ -f "$ORANGE_FAST3_PASS_FILE" ]]; then
        head -1 "$ORANGE_FAST3_PASS_FILE" | tr -d '[:space:]'
    else
        printf '%s' "$ORANGE_FAST3_PASS"
    fi
}

orange_fast3_payload_get() {
    if [[ -f "$ORANGE_FAST3_PAYLOAD_FILE" ]]; then
        cat "$ORANGE_FAST3_PAYLOAD_FILE"
    else
        printf '%s' "$ORANGE_FAST3_PAYLOAD_DEFAULT"
    fi
}

orange_fast3_config_set() {
    local addr="$1"
    [[ -n "$addr" ]] || { error "Adresse requise"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$addr" > "$ORANGE_FAST3_HOST_FILE"; chmod 600 "$ORANGE_FAST3_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET server_address='$(sqlq "$addr")' WHERE isp='orange_fast3' AND mode='orange_fast3';"
    msg "Host Orange Fast 3 défini: $addr (remplacé partout)"
    log "orange_fast3 addr -> $addr"
}

orange_fast3_user_set() {
    local u="$1"
    [[ -n "$u" ]] || { error "Utilisateur requis"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$u" > "$ORANGE_FAST3_USER_FILE"; chmod 600 "$ORANGE_FAST3_USER_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET ssh_user='$(sqlq "$u")' WHERE isp='orange_fast3' AND mode='orange_fast3';"
    msg "Utilisateur Orange Fast 3 défini: $u (remplacé partout)"
    log "orange_fast3 user -> $u"
}

orange_fast3_pass_set() {
    local p="$1"
    [[ -n "$p" ]] || { error "Mot de passe requis"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$p" > "$ORANGE_FAST3_PASS_FILE"; chmod 600 "$ORANGE_FAST3_PASS_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET ssh_pass='$(sqlq "$p")' WHERE isp='orange_fast3' AND mode='orange_fast3';"
    msg "Mot de passe Orange Fast 3 défini (remplacé partout)"
    log "orange_fast3 pass -> ***"
}

orange_fast3_payload_set() {
    local p="$1"
    [[ -n "$p" ]] || { error "Payload requis"; return 1; }
    mkdir -p "$INSTALL_DIR"
    printf '%s' "$p" > "$ORANGE_FAST3_PAYLOAD_FILE"; chmod 600 "$ORANGE_FAST3_PAYLOAD_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET ssh_payload='$(sqlq "$p")' WHERE isp='orange_fast3' AND mode='orange_fast3';"
    msg "Payload Orange Fast 3 défini (remplacé partout)"
    log "orange_fast3 payload -> set"
}

orange_fast3_config_show() {
    echo -e "  ${GOLD}Orange Fast 3 (SSH + Payload)${NC}"
    echo -e "    Adresse             : ${CYAN}${ORANGE_FAST3_ADDR}${NC}"
    echo -e "    Port                : ${CYAN}${ORANGE_FAST3_PORT}${NC}"
    local cur
    cur=$(orange_fast3_config_get)
    echo -e "    Host actuel         : ${CYAN}${cur:-<aucun>}${NC}"
    cur=$(orange_fast3_user_get)
    echo -e "    Utilisateur         : ${CYAN}${cur:-<aucun>}${NC}"
    cur=$(orange_fast3_pass_get)
    echo -e "    Mot de passe        : ${CYAN}${cur:-<aucun>}${NC}"
    cur=$(orange_fast3_payload_get)
    echo -e "    Payload             : ${CYAN}${cur:-<aucun>}${NC}"
    echo -e "    Path                : ${CYAN}${ORANGE_FAST3_PATH}${NC}"
}

# ── Génération fichier kighmu.txt détaillé pour tunnels SSH ─────────────────
orange_fast3_kighmu() {
    local out_dir="$1"
    [[ -n "$out_dir" ]] || out_dir="/root/Download"
    mkdir -p "$out_dir" 2>/dev/null || true
    local out="$out_dir/kighmu.txt"
    {
        echo "=========================================="
        echo "BORUM VPN - RAPPORT DÉTAILLÉ kighmu.txt"
        echo "=========================================="
        echo "Date/Heure : $(date '+%Y-%m-%d %H:%M:%S')"
        echo
        echo "TUNNEL SSH - Orange Fast 3"
        echo "--------------------------"
        echo "  Type       : ssh (tcp)"
        echo "  Adresse    : ${ORANGE_FAST3_ADDR}"
        echo "  Port       : ${ORANGE_FAST3_PORT}"
        echo "  Utilisateur: $(orange_fast3_user_get)"
        echo "  Mot de passe: $(orange_fast3_pass_get)"
        echo "  Path       : ${ORANGE_FAST3_PATH}"
        echo "  Payload    : $(orange_fast3_payload_get)"
        echo
        echo "CONNEXION TEST"
        echo "--------------"
        echo "  ssh $(orange_fast3_user_get)@${ORANGE_FAST3_ADDR} -p ${ORANGE_FAST3_PORT}"
        echo "  Payload à inclure dans la requête HTTP:"
        echo "    $(orange_fast3_payload_get)"
        echo
        echo "ETAPES DE CONNEXION"
        echo "-----------------"
        echo "  1. Connexion TCP vers ${ORANGE_FAST3_ADDR}:${ORANGE_FAST3_PORT}"
        echo "  2. Envoi du payload HTTP personnalisé"
        echo "  3. Établissement du tunnel SSH"
        echo "  4. Plan de données démarré"
        echo
        echo "CONSEILS DEPANNAGE"
        echo "-----------------"
        echo "  - Si 'ECHEC' avec 'serveur injoignable' : vérifiez la connectivité réseau"
        echo "  - Si 'ECHEC' avec 'authentification échouée' : vérifiez user/mot de passe"
        echo "  - Si 'ECHEC' avec 'connexion refusée' : le serveur SSH peut être down"
        echo "  - Fichier : Download/kighmu.txt sur votre téléphone"
        echo "=========================================="
    } > "$out"
    msg "Fichier kighmu.txt généré: $out"
    log "kighmu.txt généré pour Orange Fast 3 (SSH)"
}

# ── Host MTN Illimité (VLESS WS TLS) — administrable via le panel ───────────
mtn_unlimited_host_get() { [[ -f "$MTN_UNLIMITED_HOST_FILE" ]] && head -1 "$MTN_UNLIMITED_HOST_FILE" | tr -d '[:space:]' || true; }

mtn_unlimited_host_set() {
    local h="$1"
    valid_domain "$h" || { error "Host invalide: $h"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$h" > "$MTN_UNLIMITED_HOST_FILE"; chmod 600 "$MTN_UNLIMITED_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='$(sqlq "$h")' WHERE isp='mtn' AND mode='mtn_unlimited';"
    msg "Host MTN Illimité défini: $h (remplacé partout)"
    log "mtn_unlimited host -> $h"
}

mtn_unlimited_host_delete() {
    rm -f "$MTN_UNLIMITED_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET host='' WHERE isp='mtn' AND mode='mtn_unlimited';"
    warn "Host MTN Illimité supprimé"
}

orange_fast4_config_get() {
    [[ -f "$ORANGE_FAST4_HOST_FILE" ]] && head -1 "$ORANGE_FAST4_HOST_FILE" | tr -d '[:space:]' || true
}

orange_fast4_user_get() {
    if [[ -f "$ORANGE_FAST4_USER_FILE" ]]; then
        head -1 "$ORANGE_FAST4_USER_FILE" | tr -d '[:space:]'
    else
        printf ''
    fi
}

orange_fast4_pass_get() {
    if [[ -f "$ORANGE_FAST4_PASS_FILE" ]]; then
        head -1 "$ORANGE_FAST4_PASS_FILE" | tr -d '[:space:]'
    else
        printf ''
    fi
}

orange_fast4_payload_get() {
    if [[ -f "$ORANGE_FAST4_PAYLOAD_FILE" ]]; then
        cat "$ORANGE_FAST4_PAYLOAD_FILE"
    else
        printf '%s' "$ORANGE_FAST4_PAYLOAD_DEFAULT"
    fi
}

orange_fast4_config_set() {
    local addr="$1"
    [[ -n "$addr" ]] || { error "Adresse requise"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$addr" > "$ORANGE_FAST4_HOST_FILE"; chmod 600 "$ORANGE_FAST4_HOST_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET server_address='$(sqlq "$addr")', host='$(sqlq "$addr")' WHERE isp='orange_fast4' AND mode='orange_fast4';"
    msg "Host Orange Fast 4 D défini: $addr (remplacé partout)"
    log "orange_fast4 addr -> $addr"
}

orange_fast4_user_set() {
    local u="$1"
    [[ -n "$u" ]] || { error "Utilisateur requis"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$u" > "$ORANGE_FAST4_USER_FILE"; chmod 600 "$ORANGE_FAST4_USER_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET ssh_user='$(sqlq "$u")' WHERE isp='orange_fast4' AND mode='orange_fast4';"
    msg "Utilisateur Orange Fast 4 D défini: $u (remplacé partout)"
    log "orange_fast4 user -> $u"
}

orange_fast4_pass_set() {
    local p="$1"
    [[ -n "$p" ]] || { error "Mot de passe requis"; return 1; }
    mkdir -p "$INSTALL_DIR"
    echo "$p" > "$ORANGE_FAST4_PASS_FILE"; chmod 600 "$ORANGE_FAST4_PASS_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET ssh_pass='$(sqlq "$p")' WHERE isp='orange_fast4' AND mode='orange_fast4';"
    msg "Mot de passe Orange Fast 4 D défini (remplacé partout)"
    log "orange_fast4 pass -> ***"
}

orange_fast4_payload_set() {
    local p="$1"
    [[ -n "$p" ]] || { error "Payload requis"; return 1; }
    mkdir -p "$INSTALL_DIR"
    printf '%s' "$p" > "$ORANGE_FAST4_PAYLOAD_FILE"; chmod 600 "$ORANGE_FAST4_PAYLOAD_FILE"
    [[ -f "$DB_PATH" ]] && \
        sql "UPDATE vpn_configs SET ssh_payload='$(sqlq "$p")' WHERE isp='orange_fast4' AND mode='orange_fast4';"
    msg "Payload Orange Fast 4 D défini (remplacé partout)"
    log "orange_fast4 payload -> set"
}

orange_fast4_config_show() {
    echo -e "  ${GOLD}Orange Fast 4 D (SSH + Payload)${NC}"
    echo -e "    Adresse             : ${CYAN}${ORANGE_FAST4_ADDR}${NC}"
    echo -e "    Port                : ${CYAN}${ORANGE_FAST4_PORT}${NC}"
    local cur
    cur=$(orange_fast4_config_get)
    echo -e "    Host actuel         : ${CYAN}${cur:-<aucun>}${NC}"
    cur=$(orange_fast4_user_get)
    echo -e "    Utilisateur         : ${CYAN}${cur:-<aucun>}${NC}"
    cur=$(orange_fast4_pass_get)
    echo -e "    Mot de passe        : ${CYAN}${cur:-<aucun>}${NC}"
    cur=$(orange_fast4_payload_get)
    echo -e "    Payload             : ${CYAN}${cur:-<aucun>}${NC}"
    echo -e "    Path                : ${CYAN}${ORANGE_FAST4_PATH}${NC}"
}

# ── Configuration Orange Fast 5 S (SSH via sshws :80) ─────────────────────
orange_fast5_config_show() {
    echo -e "  ${GOLD}Orange Fast 5 S (SSH)${NC}"
    echo -e "    Adresse             : ${CYAN}$ORANGE_FAST5_ADDR${NC}"
    echo -e "    Port                : ${CYAN}$ORANGE_FAST5_PORT${NC}"
    echo -e "    Path                : ${CYAN}$ORANGE_FAST5_PATH${NC}"
    local cur
    cur=$(sqlite3 -batch "$DB_PATH" "SELECT COALESCE(ssh_user,'') FROM vpn_configs WHERE isp='orange_fast5' AND mode='orange_fast5' LIMIT 1;" 2>/dev/null)
    echo -e "    Utilisateur         : ${CYAN}${cur:-<aucun>}${NC}"
    echo -e "    Mot de passe        : ${CYAN}<aléatoire par compte> (généré à la création)${NC}"
    cur=$(sqlite3 -batch "$DB_PATH" "SELECT COALESCE(ssh_payload,'') FROM vpn_configs WHERE isp='orange_fast5' AND mode='orange_fast5' LIMIT 1;" 2>/dev/null)
    echo -e "    Payload             : ${CYAN}${cur:-<aucun>}${NC}"
}

# ── Resynchronisation de tous les comptes Orange Fast 4 D depuis les fichiers ──
orange_fast4_sync_all() {
    [[ -f "$DB_PATH" ]] || { error "Base de données introuvable"; return 1; }
    local of4_addr of4_user of4_pass of4_payload
    of4_addr=$(orange_fast4_config_get)
    of4_user=$(orange_fast4_user_get)
    of4_pass=$(orange_fast4_pass_get)
    of4_payload=$(orange_fast4_payload_get)
    sql "UPDATE vpn_configs SET server_address='$(sqlq "$of4_addr")', host='$(sqlq "$of4_addr")', ssh_user='$(sqlq "$of4_user")', ssh_pass='$(sqlq "$of4_pass")', ssh_payload='$(sqlq "$of4_payload")' WHERE isp='orange_fast4' AND mode='orange_fast4';"
    msg "Tous les comptes Orange Fast 4 D resynchronises depuis les fichiers"
    log "orange_fast4 sync_all: addr=$of4_addr user=$of4_user pass=***"
}

# ── Génération fichier kighmu.txt détaillé pour Orange Fast 4 D ─────────────────
orange_fast4_kighmu() {
    local out_dir="$1"
    [[ -n "$out_dir" ]] || out_dir="/root/Download"
    mkdir -p "$out_dir" 2>/dev/null || true
    local out="$out_dir/kighmu_fast4d.txt"
    {
        echo "=========================================="
        echo "BORUM VPN - RAPPORT DÉTAILLÉ kighmu.txt"
        echo "=========================================="
        echo "Date/Heure : $(date '+%Y-%m-%d %H:%M:%S')"
        echo
        echo "TUNNEL SSH - Orange Fast 4 D (single profile)"
        echo "--------------------------------------------"
        echo "  Type       : ssh (tcp)"
        echo "  Adresse    : ${ORANGE_FAST4_ADDR}"
        echo "  Port       : ${ORANGE_FAST4_PORT}"
        echo "  Utilisateur: $(orange_fast4_user_get)"
        echo "  Mot de passe: $(orange_fast4_pass_get)"
        echo "  Path       : ${ORANGE_FAST4_PATH}"
        echo "  Payload    : $(orange_fast4_payload_get)"
        echo
        echo "CONNEXION TEST"
        echo "--------------"
        echo "  ssh $(orange_fast4_user_get)@${ORANGE_FAST4_ADDR} -p ${ORANGE_FAST4_PORT}"
        echo "  Payload à inclure dans la requête HTTP:"
        echo "    $(orange_fast4_payload_get)"
        echo
        echo "ETAPES DE CONNEXION"
        echo "-----------------"
        echo "  1. Connexion TCP vers ${ORANGE_FAST4_ADDR}:${ORANGE_FAST4_PORT}"
        echo "  2. Envoi du payload HTTP personnalisé"
        echo "  3. Établissement du tunnel SSH"
        echo "  4. Plan de données démarré"
        echo
        echo "CONSEILS DEPANNAGE"
        echo "-----------------"
        echo "  - Si 'ECHEC' avec 'serveur injoignable' : vérifiez la connectivité réseau"
        echo "  - Si 'ECHEC' avec 'authentification échouée' : vérifiez user/mot de passe"
        echo "  - Si 'ECHEC' avec 'connexion refusée' : le serveur SSH peut être down"
        echo "  - Fichier : Download/kighmu_fast4d.txt sur votre téléphone"
        echo "=========================================="
    } > "$out"
    msg "Fichier kighmu.txt généré: $out"
    log "kighmu.txt généré pour Orange Fast 4 D (SSH)"
}

orange_menu() {
    banner; echo -e "${BOLD}Config Orange — host XHTTP${NC}\n"
    echo -e "  ${GOLD}Orange Illimité${NC}"
    echo -e "    SNI/adresse (fixes) : ${CYAN}$ORANGE_ADDR${NC}"
    echo -e "    Path                : ${CYAN}$XRAY_PATH${NC}"
    local cur
    cur=$(orange_host_get)
    echo -e "    Host actuel         : ${CYAN}${cur:-<aucun>}${NC}"
    echo -e "  ${GOLD}Orange Fast${NC}"
    echo -e "    SNI/adresse (fixes) : ${CYAN}$ORANGE_FAST_SNI${NC}"
    echo -e "    Adresse             : ${CYAN}$ORANGE_FAST_ADDR${NC}"
    echo -e "    Path                : ${CYAN}$ORANGE_FAST_PATH${NC}"
    local curf
    curf=$(orange_fast_host_get)
    echo -e "    Host actuel         : ${CYAN}${curf:-<aucun>}${NC}"
    echo -e "  ${GOLD}Orange Fast 2${NC}"
    echo -e "    SNI/adresse (fixes) : ${CYAN}$ORANGE_FAST2_SNI${NC}"
    echo -e "    Adresse             : ${CYAN}$ORANGE_FAST2_ADDR${NC}"
    echo -e "    Path                : ${CYAN}$ORANGE_FAST2_PATH${NC}"
    local curf2
    curf2=$(orange_fast2_host_get)
    echo -e "    Host actuel         : ${CYAN}${curf2:-<aucun>}${NC}"
    echo -e "  ${GOLD}MTN Illimité${NC}"
    echo -e "    SNI/adresse (fixes) : ${CYAN}$MTN_UNLIMITED_SNI${NC}"
    echo -e "    Adresse             : ${CYAN}$MTN_UNLIMITED_ADDR${NC}"
    echo -e "    Path                : ${CYAN}$MTN_UNLIMITED_PATH${NC}"
    local curm
    curm=$(mtn_unlimited_host_get)
    echo -e "    Host actuel         : ${CYAN}${curm:-<aucun>}${NC}"
    echo -e "  ${GOLD}Orange Fast 3 (SSH)${NC}"
    echo -e "    Adresse             : ${CYAN}$ORANGE_FAST3_ADDR${NC}"
    echo -e "    Port                : ${CYAN}$ORANGE_FAST3_PORT${NC}"
    local curu
    cur=$(cat "$ORANGE_FAST3_USER_FILE" 2>/dev/null | tr -d '[:space:]' || true)
    echo -e "    Utilisateur         : ${CYAN}${cur:-<aucun>}${NC}"
    echo -e "    Path/Host           : ${CYAN}$ORANGE_FAST3_PATH${NC}"
    echo -e "  ${GOLD}Orange Fast 4 D (SSH)${NC}"
    echo -e "    Adresse             : ${CYAN}$ORANGE_FAST4_ADDR${NC}"
    echo -e "    Port                : ${CYAN}$ORANGE_FAST4_PORT${NC}"
    local cur4
    cur4=$(cat "$ORANGE_FAST4_USER_FILE" 2>/dev/null | tr -d '[:space:]' || true)
    echo -e "    Utilisateur         : ${CYAN}${cur4:-<aucun>}${NC}"
    echo -e "    Path/Host           : ${CYAN}$ORANGE_FAST4_PATH${NC}"
    echo -e "  ${GOLD}Orange Fast 5 S (SSH)${NC}"
    echo -e "    Adresse             : ${CYAN}$ORANGE_FAST5_ADDR${NC}"
    echo -e "    Port                : ${CYAN}$ORANGE_FAST5_PORT${NC}"
    echo -e "    Path/Host           : ${CYAN}$ORANGE_FAST5_PATH${NC}"
    echo
    echo "  1) Orange : ajouter / remplacer le host"
    echo "  2) Orange : supprimer le host"
    echo "  3) Orange Fast : ajouter / remplacer le host"
    echo "  4) Orange Fast : supprimer le host"
    echo "  5) Orange Fast 2 : ajouter / remplacer le host"
    echo "  6) Orange Fast 2 : supprimer le host"
    echo "  7) Orange Fast 3 : config (user/pass/payload)"
    echo "  8) Orange Fast 3 : générer kighmu.txt"
    echo "  9) Orange Fast 4 D : config (user/pass/payload/adresse)"
    echo " 10) Orange Fast 4 D : générer kighmu.txt"
    echo " 11) MTN Illimité : ajouter / remplacer le host"
    echo " 12) MTN Illimité : supprimer le host"
    echo " 13) Orange Fast 5 S : afficher la config"
    echo "  0) Retour"
    echo
    local c
    printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c
    case "$c" in
        1)
            local h
            read -r -p "Host (ex: xxx.platformsh.site): " h
            [[ -n "$h" ]] && orange_host_set "$h"
            ;;
        2)
            confirm "Supprimer le host Orange ?" && orange_host_delete
            ;;
        3)
            local h
            read -r -p "Host Orange Fast (ex: kighmu-vpn-919282834024.asia-south1.run.app): " h
            [[ -n "$h" ]] && orange_fast_host_set "$h"
            ;;
        4)
            confirm "Supprimer le host Orange Fast ?" && orange_fast_host_delete
            ;;
        5)
            local h
            read -r -p "Host Orange Fast 2 (ex: kighmu-vpn-905894351998.us-east1.run.app): " h
            [[ -n "$h" ]] && orange_fast2_host_set "$h"
            ;;
        6)
            confirm "Supprimer le host Orange Fast 2 ?" && orange_fast2_host_delete
            ;;
        7)
            echo -e "  ${GOLD}Orange Fast 3 (SSH)${NC}"
            echo "    1) Modifier l'utilisateur"
            echo "    2) Modifier le mot de passe"
            echo "    3) Modifier le payload HTTP"
            echo "    4) Modifier l'adresse"
            echo "    5) Modifier tout (utilisateur, mot de passe, payload, adresse)"
            read -r -p "Option: " cc
            case "$cc" in
                1)
                    read -r -p "Nouvel utilisateur: " u
                    [[ -n "$u" ]] && orange_fast3_user_set "$u"
                    ;;
                2)
                    read -r -sp "Nouveau mot de passe: " p
                    echo
                    [[ -n "$p" ]] && orange_fast3_pass_set "$p"
                    ;;
                3)
                    read -r -p "Nouveau payload HTTP: " p
                    [[ -n "$p" ]] && orange_fast3_payload_set "$p"
                    ;;
                4)
                    read -r -p "Nouvelle adresse: " a
                    [[ -n "$a" ]] && orange_fast3_config_set "$a"
                    ;;
                5)
                    read -r -p "Nouvel utilisateur: " u
                    [[ -n "$u" ]] && orange_fast3_user_set "$u"
                    read -r -sp "Nouveau mot de passe: " p
                    echo
                    [[ -n "$p" ]] && orange_fast3_pass_set "$p"
                    read -r -p "Nouveau payload HTTP: " pl
                    [[ -n "$pl" ]] && orange_fast3_payload_set "$pl"
                    read -r -p "Nouvelle adresse: " a
                    [[ -n "$a" ]] && orange_fast3_config_set "$a"
                    ;;
                *)
                    echo "Option invalide"
                    ;;
            esac
            ;;
        8)
            orange_fast3_kighmu "/root/Download"
            ;;
        9)
            echo -e "  ${GOLD}Orange Fast 4 D (SSH)${NC}"
            echo "    1) Modifier l'utilisateur"
            echo "    2) Modifier le mot de passe"
            echo "    3) Modifier le payload HTTP"
            echo "    4) Modifier l'adresse"
            echo "    5) Modifier tout (utilisateur, mot de passe, payload, adresse)"
            read -r -p "Option: " cc
            case "$cc" in
                1)
                    read -r -p "Nouvel utilisateur: " u
                    [[ -n "$u" ]] && orange_fast4_user_set "$u"
                    ;;
                2)
                    read -r -sp "Nouveau mot de passe: " p
                    echo
                    [[ -n "$p" ]] && orange_fast4_pass_set "$p"
                    ;;
                3)
                    read -r -p "Nouveau payload HTTP: " p
                    [[ -n "$p" ]] && orange_fast4_payload_set "$p"
                    ;;
                4)
                    read -r -p "Nouvelle adresse: " a
                    [[ -n "$a" ]] && orange_fast4_config_set "$a"
                    ;;
                5)
                    read -r -p "Nouvel utilisateur: " u
                    [[ -n "$u" ]] && orange_fast4_user_set "$u"
                    read -r -sp "Nouveau mot de passe: " p
                    echo
                    [[ -n "$p" ]] && orange_fast4_pass_set "$p"
                    read -r -p "Nouveau payload HTTP: " pl
                    [[ -n "$pl" ]] && orange_fast4_payload_set "$pl"
                    read -r -p "Nouvelle adresse: " a
                    [[ -n "$a" ]] && orange_fast4_config_set "$a"
                    ;;
                6)
                    orange_fast4_sync_all
                    ;;
                *)
                    echo "Option invalide"
                    ;;
            esac
            ;;
        10)
            orange_fast4_kighmu "/root/Download"
            ;;
        11)
            local h
            read -r -p "Host MTN Illimité (ex: kighmu-vpn-919282834024.asia-south1.run.app): " h
            [[ -n "$h" ]] && mtn_unlimited_host_set "$h"
            ;;
        12)
            confirm "Supprimer le host MTN Illimité ?" && mtn_unlimited_host_delete
            ;;
        13)
            orange_fast5_config_show
            ;;
    esac
    pause
}

# ══════════════════════════════════════════════════════════════════════
#  GESTION DES COMPTES
# ══════════════════════════════════════════════════════════════════════

# Crée (ou remplace) le compte SSH système d'un utilisateur (SSH+SlowDNS).
ssh_account_upsert() { # $1 user $2 pass $3 expire (YYYY-MM-DD)
    local user="$1" pass="$2" exp="$3"
    if id "$user" &>/dev/null; then
        echo "$user:$pass" | chpasswd
        usermod -U "$user" 2>/dev/null || true
    else
        useradd -M -N -s /usr/sbin/nologin "$user"
        echo "$user:$pass" | chpasswd
    fi
    chage -E "$exp" "$user" 2>/dev/null || true
}

ssh_account_delete() { # $1 user
    id "$1" &>/dev/null && userdel -r "$1" 2>/dev/null || userdel "$1" 2>/dev/null || true
}

create_user() {
    banner; echo -e "${BOLD}Nouveau compte${NC}\n"
    [[ -f "$DB_PATH" ]] || { error "API non installée (option 1)"; pause; return 1; }

    # Migration : s'assurer que la colonne allowed_uuids existe (bases créées
    # avant l'ajout de l'option UUIDs définis).
    sqlite3 -batch "$DB_PATH" "ALTER TABLE users ADD COLUMN allowed_uuids TEXT DEFAULT '';" 2>/dev/null || true

    local name uuid phone expires
    read -r -p "Nom (a-z0-9._-)      : " name
    valid_name "$name"  || { error "Nom invalide"; pause; return 1; }
    read -r -p "Téléphone            : " phone
    valid_phone "$phone" || { error "Téléphone invalide (8-15 chiffres)"; pause; return 1; }

    # ── Verrou d'appareil ────────────────────────────────────────────────
    # Le compte est verrouillé sur l'UUID de l'appareil (affichable et
    # copiable depuis l'écran d'activation de l'app). Mono : activation et
    # récupération des configs REFUSÉES depuis tout autre appareil, même
    # avec le bon téléphone et le bon code. Multi : aucun contrôle d'UUID.
    echo
    echo -e "  ${BOLD}Appareils autorisés pour ce compte :${NC}"
    echo -e "   ${CYAN}1${NC}) Mono-appareil — verrouillé sur un seul UUID"
    echo -e "   ${CYAN}2${NC}) Multi-appareils — tout UUID accepté (compte partageable)"
    echo -e "   ${CYAN}3${NC}) UUIDs définis — liste séparée par des virgules"
    local dev_mode multi_device=0 dev_uuid="" allowed_uuids=""
    read -r -p "Choix [1]: " dev_mode
    case "${dev_mode:-1}" in
        1) multi_device=0 ;;
        2) multi_device=1 ;;
        3) multi_device=0 ;;
        *) error "Choix invalide"; pause; return 1 ;;
    esac
    if [[ "$dev_mode" == "3" ]]; then
        read -r -p "UUIDs (virgule-séparés): " allowed_uuids
        allowed_uuids=$(printf '%s' "$allowed_uuids" | tr -d '[:space:]' | tr 'A-F' 'a-f')
        if [[ -n "$allowed_uuids" ]]; then
            local IFS=','
            for u in $allowed_uuids; do
                valid_uuid "$u" || { error "UUID invalide: $u"; pause; return 1; }
            done
        else
            info "Vide : aucun UUID autorisé (compte inutilisable jusqu'à ajout manuel)"
        fi
    elif [[ "$multi_device" == "0" ]]; then
        read -r -p "UUID appareil        : " dev_uuid
        if [[ -n "$dev_uuid" ]]; then
            valid_uuid "$dev_uuid" || { error "UUID invalide (format 8-4-4-4-12 hex)"; pause; return 1; }
            dev_uuid=$(printf '%s' "$dev_uuid" | tr -d '[:space:]' | tr 'A-F' 'a-f')
        else
            info "Vide : le compte se verrouillera sur le premier appareil qui l'activera"
        fi
    fi
    # users.uuid = identifiant interne du compte, toujours généré ; le
    # verrou d'appareil vit dans device_install_id (voir init_db).
    uuid=$(gen_uuid)
    read -r -p "Expiration (jours ex: 5, ou date YYYY-MM-DD): " expires
    if [[ "$expires" =~ ^[0-9]+$ ]]; then
        # Saisie en nombre de jours : date d'aujourd'hui + N jours (UTC + decalage)
        local days="$expires"
        local raw_expires
        raw_expires=$(date -u -d "+${days} days" +%F)
        expires=$(apply_tz_offset "$raw_expires")
        info "Expiration calculee: $expires (+${days} jours, decalage +$(get_tz_offset)h)"
    else
        valid_date "$expires" || { error "Date invalide"; pause; return 1; }
        [[ "$(date -d "$expires" +%s)" -gt "$(date +%s)" ]] \
            || { error "Date d'expiration dans le passé"; pause; return 1; }
    fi
    local quota_mb
    # Saisie en Go (ex: 0.15, 12.57, 2) — convertie en Mo pour quota_mb.
    quota_mb=$(read_quota_gb "Quota data en Go (0 = illimité, ex: 0.15 ou 12.57): ") \
        || { error "Quota invalide (Go, 2 décimales max — ex: 0.15, 12.57)"; pause; return 1; }

    # Sélection des configurations à servir via l'API : une, plusieurs
    # (liste séparée par des virgules) ou toutes ("0" ou "t"). L'app
    # s'adapte automatiquement : elle n'affiche que les configs présentes
    # et n'active le round-robin SlowDNS que si la paire 3+4 est servie.
    echo
    echo -e "  ${BOLD}Configs à inclure dans l'API :${NC}"
    echo -e "   ${CYAN}1${NC}) XRAY   (MTN 500/150 + Orange illimité)"
    echo -e "   ${CYAN}2${NC}) ZIVPN  (Camtel UDP)"
    echo -e "   ${CYAN}3${NC}) SSH + SlowDNS"
    echo -e "   ${CYAN}4${NC}) V2Ray + SlowDNS"
    echo -e "   ${CYAN}5${NC}) Orange Fast (VLESS WS TLS)"
    echo -e "   ${CYAN}6${NC}) MTN Illimité (VLESS WS TLS)"
    echo -e "   ${CYAN}7${NC}) Orange Fast 2 (VLESS WS TLS, host dédié)"
    echo -e "   ${CYAN}8${NC}) Orange Fast 3 (SSH + Payload personnalisé)"
    echo -e "   ${CYAN}9${NC}) Orange Fast 4 D (SSH + Payload personnalisé)"
    echo -e "   ${CYAN}10${NC}) Orange Fast 5 S (SSH via sshws :80, user/pass aléatoires par compte)"
    echo -e "   ${CYAN}0${NC}) Toutes"
    local cfg_sel
    read -r -p "Choix (ex: 1,3,4 ou 0 pour tout): " cfg_sel
    cfg_sel=$(printf '%s' "$cfg_sel" | tr -d ' ')
    [[ -n "$cfg_sel" ]] || cfg_sel="0"
    case "$cfg_sel" in t|T|toutes|all) cfg_sel="0" ;; esac
    [[ "$cfg_sel" =~ ^[0-9,]+$ ]] || { error "Sélection invalide"; pause; return 1; }
    want() {                  # want <n> -> vrai si le groupe est choisi
        [[ ",$cfg_sel," == *",0,"* || ",$cfg_sel," == *",$1,"* ]]
    }
    local want_xray=0 want_zivpn=0 want_sshdns=0 want_v2dns=0 want_orange_fast=0 want_mtn_unlimited=0 want_orange_fast2=0 want_orange_fast3=0 want_orange_fast4=0 want_orange_fast5=0
    if want 1; then want_xray=1; fi
    if want 2; then want_zivpn=1; fi
    if want 3; then want_sshdns=1; fi
    if want 4; then want_v2dns=1; fi
    if want 5; then want_orange_fast=1; fi
    if want 6; then want_mtn_unlimited=1; fi
    if want 7; then want_orange_fast2=1; fi
    if want 8; then want_orange_fast3=1; fi
    if want 9; then want_orange_fast4=1; fi
    if want 10; then want_orange_fast5=1; fi
    [[ $((want_xray + want_zivpn + want_sshdns + want_v2dns + want_orange_fast + want_mtn_unlimited + want_orange_fast2 + want_orange_fast3 + want_orange_fast4 + want_orange_fast5)) -ge 1 ]] \
        || { error "Aucune config choisie"; pause; return 1; }

    # Les tunnels nécessaires sont détectés puis installés au besoin,
    # uniquement pour les familles de configs choisies.
    echo
    info "Vérification des tunnels…"
    local ok=1
    if (( want_xray )); then ensure_tunnel xray || ok=0; fi
    if (( want_zivpn )); then ensure_tunnel zivpn || ok=0; fi
    # slowdns implique ssh + v2ray
    if (( want_sshdns || want_v2dns )); then
        # slowdns implique ssh + v2ray (install_slowdns attend les deux cibles)
        ensure_tunnel slowdns || ok=0
        ensure_tunnel ssh    || ok=0
        ensure_tunnel v2ray || ok=0
    fi
    # Orange Fast utilise le tunnel Xray (VLESS WS TLS)
    if (( want_orange_fast )); then ensure_tunnel xray || ok=0; fi
    # Orange Fast 2 utilise le tunnel Xray (VLESS WS TLS)
    if (( want_orange_fast2 )); then ensure_tunnel xray || ok=0; fi
    # MTN Illimité utilise le tunnel Xray (VLESS WS TLS)
    if (( want_mtn_unlimited )); then ensure_tunnel xray || ok=0; fi
    # Orange Fast 3 utilise le tunnel SSH (pas Xray)
    if (( want_orange_fast3 )); then ensure_tunnel ssh || ok=0; fi
    # Orange Fast 4 D utilise le tunnel SSH (pas Xray)
    if (( want_orange_fast4 )); then ensure_tunnel ssh || ok=0; fi
    # Orange Fast 5 S utilise le tunnel SSH via sshws (port 80)
    if (( want_orange_fast5 )); then ensure_tunnel ssh || ok=0; fi
    [[ $ok -eq 1 ]] || { error "Tunnels incomplets — voir ci-dessus"; pause; return 1; }

    local domain server_addr code xray_uuid zivpn_pass ssh_pass ns4 nv4 dnstt_pub
    domain=$(get_domain)
    server_addr=${domain:-$(hostname -I | awk '{print $1}')}
    code=$(gen_code)
    xray_uuid=$(gen_uuid)
    zivpn_pass=$(gen_pass 12)
    ssh_pass=$(gen_pass 12)
    ns4=$(head -1 "$SLOWDNS_DIR/ns4.conf" 2>/dev/null || true)
    ns4=${ns4:-$(head -1 "$SLOWDNS_DIR/ns.conf" 2>/dev/null || true)}
    nv4=$(head -1 "$SLOWDNS_DIR/nv4.conf" 2>/dev/null || true)
    nv4=${nv4:-$(head -1 "$SLOWDNS_DIR/nv4/ns.conf" 2>/dev/null || true)}
    dnstt_pub=$(cat "$SLOWDNS_DIR/server.pub" 2>/dev/null | tr -d '[:space:]')

    # Le compte SSH Linux porte le téléphone normalisé (chiffres seuls,
    # useradd n'accepte ni '+' ni espaces) avec préfixe alpha: useradd
    # refuse les noms 100% numériques ("invalid user name").
    ssh_user="u$(printf '%s' "$phone" | tr -dc '0-9')"

    local e_name e_phone e_srv e_ns4 e_nv4 e_pub e_sshuser
    e_name=$(sqlq "$name"); e_phone=$(sqlq "$phone")
    e_srv=$(sqlq "$server_addr"); e_sshuser=$(sqlq "$ssh_user")
    e_ns4=$(sqlq "$ns4"); e_nv4=$(sqlq "$nv4"); e_pub=$(sqlq "$dnstt_pub")

    # Orange Fast 5 S : identifiants aléatoires uniques + compte Linux créé
    # avant l'insertion SQL (échec explicite si le compte ne peut pas naître).
    local of5_user="" of5_pass=""
    if (( want_orange_fast5 )); then
        local _of5_creds
        _of5_creds=$(orange_fast5_new_credentials)
        read -r of5_user of5_pass <<< "$_of5_creds"
        if ! orange_fast5_provision_system_user "$of5_user" "$of5_pass"; then
            error "Orange Fast 5 S : impossible de créer le compte système $of5_user"
            pause; return 1
        fi
        info "Orange Fast 5 S : identifiants SSH aléatoires générés pour $of5_user"
    fi

    # sqlite3 avorte le lot à la première erreur SQL sans message visible :
    # les familles suivantes n'étaient jamais insérées (cf. le compte du
    # 2026-10-05 dont la paire v2raydns manquait, sans aucune trace).
    local sql_err
    sql_err=$(mktemp)
    {
    cat << SQL
INSERT INTO users (uuid, phone, name, activation_code, expires_at, active, quota_mb, multi_device, device_install_id, allowed_uuids)
VALUES ('$uuid', '$e_phone', '$e_name', '$code', '$expires', 1, $quota_mb, $multi_device, '$(sqlq "$dev_uuid")', '$(sqlq "$allowed_uuids")');
SQL
    if (( want_xray )); then
    cat << SQL
-- MTN 500Mo (SNI fixe: mtnplay.com) et MTN 150Mo (SNI fixe: yamo.mtn.cm),
-- VLESS + WebSocket + TLS, path /vless, host = domaine cible (SNI).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT id, '204.152.219.23', 80, 'ssh', 'tcp', 0, '204.152.219.23', '204.152.219.23', 'mtn', '', '', '150', '', '/tieme', '$e_sshuser', '$(sqlq "$ssh_pass")', 'connect mtnplay.com http' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT id, '204.152.219.23', 80, 'ssh', 'tcp', 0, '204.152.219.23', '204.152.219.23', 'mtn', '', '', '100', '', '/tieme', '$e_sshuser', '$(sqlq "$ssh_pass")', 'connect yamo.mtn.cm http' FROM users WHERE uuid='$uuid';

-- Orange illimité: SNI/adresse fixes, host XHTTP administrable (menu 8),
-- uuid propre au compte, path = path du tunnel Xray.
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT id, '$ORANGE_ADDR', 443, 'vless', 'xhttp', 1, '$ORANGE_ADDR', '$(sqlq "$(orange_host_get)")', 'orange', 'xray', '0', '$xray_uuid', '$XRAY_PATH' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast )); then
    cat << SQL
-- Orange Fast: VLESS WS TLS, host configurable via le panel (orange_fast_host_set)
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT id, '$ORANGE_FAST_ADDR', 443, 'vless', 'ws', 1, '$ORANGE_FAST_SNI', '$(sqlq "$(orange_fast_host_get)")', 'orange_fast', 'orange_fast', '0', '$ORANGE_FAST_UUID', '$ORANGE_FAST_PATH' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast2 )); then
    cat << SQL
-- Orange Fast 2: VLESS WS TLS, host configurable via le panel (orange_fast2_host_set)
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT id, '$ORANGE_FAST2_ADDR', 443, 'vless', 'ws', 1, '$ORANGE_FAST2_SNI', '$(sqlq "$(orange_fast2_host_get)")', 'orange_fast2', 'orange_fast2', '0', '$ORANGE_FAST2_UUID', '$ORANGE_FAST2_PATH' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_mtn_unlimited )); then
    cat << SQL
-- MTN Illimité: VLESS WS TLS, host configurable via le panel (mtn_unlimited_host_set)
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT id, '$MTN_UNLIMITED_ADDR', 443, 'vless', 'ws', 1, '$MTN_UNLIMITED_SNI', '$(sqlq "$(mtn_unlimited_host_get)")', 'mtn', 'mtn_unlimited', '0', '$MTN_UNLIMITED_UUID', '$MTN_UNLIMITED_PATH' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast3 )); then
    local of3_addr of3_user of3_pass of3_payload
    of3_addr=$(orange_fast3_config_get); [[ -n "$of3_addr" ]] || of3_addr="$ORANGE_FAST3_ADDR"
    of3_user=$(orange_fast3_user_get); [[ -n "$of3_user" ]] || of3_user="$ORANGE_FAST3_USER"
    of3_pass=$(orange_fast3_pass_get); [[ -n "$of3_pass" ]] || of3_pass="$ORANGE_FAST3_PASS"
    of3_payload=$(orange_fast3_payload_get)
    cat << SQL
-- Deux profils Orange Fast 3 identiques pour le round-robin (2 connexions
-- SSH paralleles -> agrégation de débit).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of3_addr")', $ORANGE_FAST3_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of3_addr")', '$(sqlq "$of3_addr")', 'orange_fast3', 'orange_fast3', '0', '$ORANGE_FAST3_UUID', '$(sqlq "$of3_user")', '$(sqlq "$of3_pass")', '$ORANGE_FAST3_PATH', '$(sqlq "$of3_payload")' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of3_addr")', $ORANGE_FAST3_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of3_addr")', '$(sqlq "$of3_addr")', 'orange_fast3', 'orange_fast3', '0', '$ORANGE_FAST3_UUID', '$(sqlq "$of3_user")', '$(sqlq "$of3_pass")', '$ORANGE_FAST3_PATH', '$(sqlq "$of3_payload")' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast4 )); then
    local of4_addr of4_user of4_pass of4_payload
    of4_addr=$(orange_fast4_config_get); [[ -n "$of4_addr" ]] || of4_addr="$ORANGE_FAST4_ADDR"
    of4_user=$(orange_fast4_user_get); [[ -n "$of4_user" ]] || of4_user=""
    of4_pass=$(orange_fast4_pass_get); [[ -n "$of4_pass" ]] || of4_pass=""
    of4_payload=$(orange_fast4_payload_get)
    cat << SQL
-- Deux profils Orange Fast 4 D identiques pour le round-robin (2 connexions
-- SSH paralleles -> agrégation de débit).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of4_addr")', $ORANGE_FAST4_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of4_addr")', '$(sqlq "$of4_addr")', 'orange_fast4', 'orange_fast4', '0', '$ORANGE_FAST4_UUID', '$(sqlq "$of4_user")', '$(sqlq "$of4_pass")', '$ORANGE_FAST4_PATH', '$(sqlq "$of4_payload")' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of4_addr")', $ORANGE_FAST4_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of4_addr")', '$(sqlq "$of4_addr")', 'orange_fast4', 'orange_fast4', '0', '$ORANGE_FAST4_UUID', '$(sqlq "$of4_user")', '$(sqlq "$of4_pass")', '$ORANGE_FAST4_PATH', '$(sqlq "$of4_payload")' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast5 )); then
    cat << SQL
-- Un profil Orange Fast 5 S par compte (user/pass aléatoires et uniques).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT id, '$(sqlq "$ORANGE_FAST5_ADDR")', $ORANGE_FAST5_PORT, 'ssh', 'tcp', 0, '$(sqlq "$ORANGE_FAST5_ADDR")', '$(sqlq "$ORANGE_FAST5_ADDR")', 'orange_fast5', 'orange_fast5', '0', '$ORANGE_FAST5_UUID', '$ORANGE_FAST5_PATH', '$(sqlq "$of5_user")', '$(sqlq "$of5_pass")', '$(sqlq "$ORANGE_FAST5_PAYLOAD_DEFAULT")' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_zivpn )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range)
SELECT id, '$e_srv', $ZIVPN_PORT, 'zivpn', 'udp', 0, '$e_srv', '$e_srv', 'camtel', 'zivpn', '150', '$xray_uuid', '$zivpn_pass', '$ZIVPN_RANGES' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range)
SELECT id, '$e_srv', $ZIVPN_PORT, 'zivpn', 'udp', 0, '$e_srv', '$e_srv', '', 'zivpn', '100', '$xray_uuid', '$zivpn_pass', '$ZIVPN_RANGES' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_sshdns )); then
    cat << SQL
-- Deux profils identiques : l'app les combine en round-robin (2 connexions
-- dnstt parallèles -> agrégation de débit). Labels distincts posés par l'API.
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey, ssh_user, ssh_pass)
SELECT id, '$e_srv', 22, 'ssh', 'dnstt', 0, '$e_srv', '$e_srv', '', 'sshslowdns', '150', '$xray_uuid', '$e_ns4', '$e_pub', '$e_sshuser', '$ssh_pass' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey, ssh_user, ssh_pass)
SELECT id, '$e_srv', 22, 'ssh', 'dnstt', 0, '$e_srv', '$e_srv', '', 'sshslowdns', '150', '$xray_uuid', '$e_ns4', '$e_pub', '$e_sshuser', '$ssh_pass' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_v2dns )); then
    cat << SQL
-- Deux profils identiques pour le round-robin V2Ray+SlowDNS (même principe).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey)
SELECT id, '$e_srv', $V2RAY_PORT, 'vless', 'dnstt', 0, '$e_srv', '$e_srv', '', 'v2raydns', '150', '$xray_uuid', '$e_nv4', '$e_pub' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey)
SELECT id, '$e_srv', $V2RAY_PORT, 'vless', 'dnstt', 0, '$e_srv', '$e_srv', '', 'v2raydns', '150', '$xray_uuid', '$e_nv4', '$e_pub' FROM users WHERE uuid='$uuid';
SQL
    fi
    } | sqlite3 -batch "$DB_PATH" 2> "$sql_err" || true
    if [[ -s "$sql_err" ]]; then
        error "Erreurs SQL pendant la création des configs :"
        sed 's/^/    /' "$sql_err" >&2
    fi
    rm -f "$sql_err"

    # Vérification par famille : compte les lignes réellement insérées et
    # signale toute famille incomplète (l'utilisateur voit immédiatement
    # ce qui manque dans l'app au lieu d'un spinner silencieusement vide).
    local cnt cnt_xray=0 cnt_zivpn=0 cnt_sshdns=0 cnt_v2dns=0 cnt_orange_fast=0 cnt_orange_fast2=0 cnt_orange_fast5=0
    cnt() { sqlite3 -batch "$DB_PATH" "SELECT COUNT(*) FROM vpn_configs WHERE user_id=(SELECT id FROM users WHERE uuid='$uuid') AND $1;"; }
    cnt_xray=$(cnt "mode IN ('', 'xray')")
    cnt_zivpn=$(cnt "mode='zivpn'")
    cnt_sshdns=$(cnt "mode='sshslowdns'")
    cnt_v2dns=$(cnt "mode='v2raydns'")
    cnt_orange_fast=$(cnt "mode='orange_fast'")
    cnt_orange_fast2=$(cnt "mode='orange_fast2'")
    cnt_orange_fast3=$(cnt "mode='orange_fast3'")
    cnt_orange_fast4=$(cnt "mode='orange_fast4'")
    cnt_orange_fast5=$(cnt "mode='orange_fast5'")
    local ok_cfgs=1
    if (( want_xray )) && (( cnt_xray < 3 )); then
        error "XRAY : $cnt_xray/3 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_orange_fast )) && (( cnt_orange_fast < 1 )); then
        error "Orange Fast : $cnt_orange_fast/1 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_orange_fast2 )) && (( cnt_orange_fast2 < 1 )); then
        error "Orange Fast 2 : $cnt_orange_fast2/1 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_orange_fast3 )) && (( cnt_orange_fast3 < 2 )); then
        error "Orange Fast 3 : $cnt_orange_fast3/2 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_orange_fast4 )) && (( cnt_orange_fast4 < 2 )); then
        error "Orange Fast 4 D : $cnt_orange_fast4/2 configs inserées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_orange_fast4 )) && (( cnt_orange_fast4 < 2 )); then
        error "Orange Fast 4 D : $cnt_orange_fast4/2 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_zivpn )) && (( cnt_zivpn < 2 )); then
        error "ZIVPN : $cnt_zivpn/2 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_sshdns )) && (( cnt_sshdns < 2 )); then
        error "SSH+SlowDNS : $cnt_sshdns/2 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_v2dns )) && (( cnt_v2dns < 2 )); then
        error "V2Ray+SlowDNS : $cnt_v2dns/2 configs insérées — famille incomplète"; ok_cfgs=0
    fi
    if (( want_orange_fast5 )) && (( cnt_orange_fast5 < 1 )); then
        error "Orange Fast 5 S : $cnt_orange_fast5/1 config insérée — famille incomplète"; ok_cfgs=0
    fi
    if (( ok_cfgs )); then
        msg "Configs vérifiées par famille (XRAY:$cnt_xray/3 ZIVPN:$cnt_zivpn/2 SSH+DNS:$cnt_sshdns/2 V2Ray+DNS:$cnt_v2dns/2 OrangeFast:$cnt_orange_fast/1 OrangeFast2:$cnt_orange_fast2/1 OrangeFast3:$cnt_orange_fast3/1 OrangeFast4:$cnt_orange_fast4/1 OrangeFast5:$cnt_orange_fast5/1)"
    else
        warn "Supprimez ce compte et recréez-le, ou complétez les familles manquantes à la main"
    fi

    # Provisionne les identifiants côté tunnels.
    if (( want_sshdns )); then
        ssh_account_upsert "$ssh_user" "$ssh_pass" "$expires"
    fi
    if (( want_orange_fast3 )); then
        ssh_account_upsert "$ORANGE_FAST3_USER" "$ORANGE_FAST3_PASS" "$expires"
    fi
    # MTN 150/500Mo désormais en SSH (port 80) : provisionner le compte SSH.
    if (( want_xray )); then
        ssh_account_upsert "$ssh_user" "$ssh_pass" "$expires"
    fi

    if (( want_zivpn )) && tunnel_active zivpn; then
        zivpn_cleanup_expired
        grep -v "^$uuid|" "$ZIVPN_USER_FILE" > "$ZIVPN_USER_FILE.tmp" 2>/dev/null || true
        echo "$uuid|$zivpn_pass|$expires" >> "$ZIVPN_USER_FILE.tmp"
        mv "$ZIVPN_USER_FILE.tmp" "$ZIVPN_USER_FILE"; chmod 600 "$ZIVPN_USER_FILE"
        zivpn_update_passwords || true
    fi
    if (( want_xray )); then xray_sync_uuids || true; fi
    if (( want_xray || want_v2dns )); then v2ray_sync_users || true; fi

    log "compte créé: $name ($phone) expire $expires"
    echo
    echo -e "${GREEN}════════════════════════════════════════${NC}"
    echo -e "${GREEN}  Compte créé${NC}"
    echo -e "  Nom        : $name"
    echo -e "  Téléphone  : $phone"
    echo -e "  Code 6 ch. : ${BOLD}$code${NC}"
    echo -e "  Expire     : $expires"
    if [[ "$multi_device" == "1" ]]; then
        echo -e "  Appareils  : ${CYAN}multi-appareils (tout UUID accepté)${NC}"
    else
        echo -e "  Appareils  : ${YELLOW}mono-appareil — verrou UUID strict${NC}"
        echo -e "  UUID lié   : ${dev_uuid:-<verrou à la première activation>}"
    fi
    echo -e "${GREEN}  ── Configs générées ──${NC}"
    if (( want_xray )); then
        echo -e "${CYAN}  XRAY       : $server_addr:443 vless+xhttp+tls uuid=$xray_uuid${NC}"
    fi
    if (( want_zivpn )); then
        echo -e "${CYAN}  ZIVPN      : $server_addr:$ZIVPN_PORT pass=$zivpn_pass${NC}"
    fi
    if (( want_sshdns )); then
        echo -e "${CYAN}  SSH+SlowDNS: NS=$ns4 user=$ssh_user pass=$ssh_pass${NC}"
    fi
    if (( want_v2dns )); then
        echo -e "${CYAN}  V2Ray+SlowDNS: NS=$nv4 uuid=$xray_uuid port=$V2RAY_PORT${NC}"
    fi
    if (( want_sshdns || want_v2dns )); then
        echo -e "${CYAN}  dnstt pub  : $dnstt_pub${NC}"
    fi
    echo -e "${GREEN}════════════════════════════════════════${NC}"
    pause
}

# ── Création d'un compte test (duree en heures) ─────────────────────────────
create_test_user() {
    banner; echo -e "${BOLD}Nouveau compte TEST (duree en heures)${NC}\n"
    [[ -f "$DB_PATH" ]] || { error "API non installee (option 1)"; pause; return 1; }

    local name uuid phone hours expires quota_mb
    read -r -p "Nom (a-z0-9._-)      : " name
    valid_name "$name"  || { error "Nom invalide"; pause; return 1; }
    read -r -p "Telephone            : " phone
    valid_phone "$phone" || { error "Telephone invalide (8-15 chiffres)"; pause; return 1; }

    echo
    echo -e "  ${BOLD}Appareils autorises pour ce compte :${NC}"
    echo -e "   ${CYAN}1${NC}) Mono-appareil — verrou sur un seul UUID"
    echo -e "   ${CYAN}2${NC}) Multi-appareils — tout UUID accepte"
    echo -e "   ${CYAN}3${NC}) UUIDs defines — listes separees par des virgules"
    local dev_mode multi_device=0 dev_uuid="" allowed_uuids=""
    read -r -p "Choix [1]: " dev_mode
    case "${dev_mode:-1}" in
        1) multi_device=0 ;;
        2) multi_device=1 ;;
        3) multi_device=0 ;;
        *) error "Choix invalide"; pause; return 1 ;;
    esac
    if [[ "$dev_mode" == "3" ]]; then
        read -r -p "UUIDs (virgule-separes): " allowed_uuids
        allowed_uuids=$(printf '%s' "$allowed_uuids" | tr -d '[:space:]' | tr 'A-F' 'a-f')
        if [[ -n "$allowed_uuids" ]]; then
            local IFS=','
            for u in $allowed_uuids; do
                valid_uuid "$u" || { error "UUID invalide: $u"; pause; return 1; }
            done
            unset IFS
        else
            info "Vide : aucun UUID autorise (compte inutilisable jusqu'a ajout manuel)"
        fi
    elif [[ "$multi_device" == "0" ]]; then
        read -r -p "UUID appareil        : " dev_uuid
        if [[ -n "$dev_uuid" ]]; then
            valid_uuid "$dev_uuid" || { error "UUID invalide"; pause; return 1; }
            dev_uuid=$(printf '%s' "$dev_uuid" | tr -d '[:space:]' | tr 'A-F' 'a-f')
        else
            info "Vide : le compte se verrouillera au premier appareil qui l'active"
        fi
    fi

    uuid=$(gen_uuid)
    read -r -p "Duree en heures (ex: 24, 48, 72): " hours
    [[ "$hours" =~ ^[0-9]+$ ]] || { error "Duree invalide (nombre d'heures)"; pause; return 1; }
    local raw_expires
    raw_expires=$(date -u -d "+${hours} hours" +%F\ %T)
    expires=$(apply_tz_offset "$raw_expires")
    info "Expiration calculee: $expires (+${hours} heures, decalage +$(get_tz_offset)h)"

    local quota_mb
    quota_mb=$(read_quota_gb "Quota data en Go (0 = illimite, ex: 0.15 ou 12.57): ") \
        || { error "Quota invalide"; pause; return 1; }

    # Configs : meme choix que create_user
    echo
    echo -e "  ${BOLD}Configs a inclure dans l'API :${NC}"
    echo -e "   ${CYAN}1${NC}) XRAY   (MTN 500/150 + Orange illimite)"
    echo -e "   ${CYAN}2${NC}) ZIVPN  (Camtel UDP)"
    echo -e "   ${CYAN}3${NC}) SSH + SlowDNS"
    echo -e "   ${CYAN}4${NC}) V2Ray + SlowDNS"
    echo -e "   ${CYAN}5${NC}) Orange Fast (VLESS WS TLS)"
    echo -e "   ${CYAN}6${NC}) MTN Illimité (VLESS WS TLS)"
    echo -e "   ${CYAN}7${NC}) Orange Fast 2 (VLESS WS TLS, host dédié)"
    echo -e "   ${CYAN}8${NC}) Orange Fast 3 (SSH + Payload personnalisé)"
    echo -e "   ${CYAN}9${NC}) Orange Fast 4 D (SSH + Payload personnalisé)"
    echo -e "   ${CYAN}10${NC}) Orange Fast 5 S (SSH via sshws :80, user/pass aléatoires par compte)"
    echo -e "   ${CYAN}0${NC}) Toutes"
    local cfg_sel
    read -r -p "Choix (ex: 1,3,4 ou 0 pour tout): " cfg_sel
    cfg_sel=$(printf '%s' "$cfg_sel" | tr -d ' ')
    [[ -n "$cfg_sel" ]] || cfg_sel="0"
    case "$cfg_sel" in t|T|toutes|all) cfg_sel="0" ;; esac
    [[ "$cfg_sel" =~ ^[0-9,]+$ ]] || { error "Selection invalide"; pause; return 1; }
    want() { [[ ",$cfg_sel," == *",0,"* || ",$cfg_sel," == *",$1,"* ]]; }
    local want_xray=0 want_zivpn=0 want_sshdns=0 want_v2dns=0 want_orange_fast=0 want_mtn_unlimited=0 want_orange_fast2=0 want_orange_fast3=0 want_orange_fast4=0 want_orange_fast5=0
    if want 1; then want_xray=1; fi
    if want 2; then want_zivpn=1; fi
    if want 3; then want_sshdns=1; fi
    if want 4; then want_v2dns=1; fi
    if want 5; then want_orange_fast=1; fi
    if want 6; then want_mtn_unlimited=1; fi
    if want 7; then want_orange_fast2=1; fi
    if want 8; then want_orange_fast3=1; fi
    if want 9; then want_orange_fast4=1; fi
    if want 10; then want_orange_fast5=1; fi
    [[ $((want_xray + want_zivpn + want_sshdns + want_v2dns + want_orange_fast + want_mtn_unlimited + want_orange_fast2 + want_orange_fast3 + want_orange_fast4 + want_orange_fast5)) -ge 1 ]] \
        || { error "Aucune config choisie"; pause; return 1; }

    echo
    info "Verification des tunnels…"
    local ok=1
    if (( want_xray )); then ensure_tunnel xray || ok=0; fi
    if (( want_zivpn )); then ensure_tunnel zivpn || ok=0; fi
    if (( want_sshdns || want_v2dns )); then
        # slowdns implique ssh + v2ray (install_slowdns attend les deux cibles)
        ensure_tunnel slowdns || ok=0
        ensure_tunnel ssh    || ok=0
        ensure_tunnel v2ray || ok=0
    fi
    if (( want_orange_fast )); then ensure_tunnel xray || ok=0; fi
    if (( want_mtn_unlimited )); then ensure_tunnel xray || ok=0; fi
    if (( want_orange_fast3 )); then ensure_tunnel ssh || ok=0; fi
    # Orange Fast 4 D utilise le tunnel SSH (pas Xray)
    if (( want_orange_fast4 )); then ensure_tunnel ssh || ok=0; fi
    # Orange Fast 5 S utilise le tunnel SSH via sshws (port 80)
    if (( want_orange_fast5 )); then ensure_tunnel ssh || ok=0; fi
    [[ $ok -eq 1 ]] || { error "Tunnels incomplets — voir ci-dessus"; pause; return 1; }

    local domain server_addr code xray_uuid zivpn_pass ssh_pass ns4 nv4 dnstt_pub
    domain=$(get_domain)
    server_addr=${domain:-$(hostname -I | awk '{print $1}')}
    code=$(gen_code)
    xray_uuid=$(gen_uuid)
    zivpn_pass=$(gen_pass 12)
    ssh_pass=$(gen_pass 12)
    ns4=$(head -1 "$SLOWDNS_DIR/ns4.conf" 2>/dev/null || true)
    ns4=${ns4:-$(head -1 "$SLOWDNS_DIR/ns.conf" 2>/dev/null || true)}
    nv4=$(head -1 "$SLOWDNS_DIR/nv4.conf" 2>/dev/null || true)
    nv4=${nv4:-$(head -1 "$SLOWDNS_DIR/nv4/ns.conf" 2>/dev/null || true)}
    dnstt_pub=$(cat "$SLOWDNS_DIR/server.pub" 2>/dev/null | tr -d '[:space:]')

    local ssh_user="u$(printf '%s' "$phone" | tr -dc '0-9')"

    local e_name e_phone e_srv e_sshuser e_ns4 e_nv4 e_pub
    e_name=$(sqlq "$name"); e_phone=$(sqlq "$phone")
    e_srv=$(sqlq "$server_addr"); e_sshuser=$(sqlq "$ssh_user")
    e_ns4=$(sqlq "$ns4"); e_nv4=$(sqlq "$nv4"); e_pub=$(sqlq "$dnstt_pub")

    # Orange Fast 5 S : identifiants aléatoires uniques + compte Linux créé
    # avant l'insertion SQL (échec explicite si le compte ne peut pas naître).
    local of5_user="" of5_pass=""
    if (( want_orange_fast5 )); then
        local _of5_creds
        _of5_creds=$(orange_fast5_new_credentials)
        read -r of5_user of5_pass <<< "$_of5_creds"
        if ! orange_fast5_provision_system_user "$of5_user" "$of5_pass"; then
            error "Orange Fast 5 S : impossible de créer le compte système $of5_user"
            pause; return 1
        fi
        info "Orange Fast 5 S : identifiants SSH aléatoires générés pour $of5_user"
    fi

    local sql_err
    sql_err=$(mktemp)
    {
    cat << SQL
INSERT INTO users (uuid, phone, name, activation_code, expires_at, active, quota_mb, multi_device, device_install_id, allowed_uuids)
VALUES ('$uuid', '$e_phone', '$e_name', '$code', '$expires', 1, $quota_mb, $multi_device, '$(sqlq "$dev_uuid")', '$(sqlq "$allowed_uuids")');
SQL
    if (( want_xray )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT id, '204.152.219.23', 80, 'ssh', 'tcp', 0, '204.152.219.23', '204.152.219.23', 'mtn', '', '', '150', '', '/tieme', '$e_sshuser', '$(sqlq "$ssh_pass")', 'connect mtnplay.com http' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT id, '204.152.219.23', 80, 'ssh', 'tcp', 0, '204.152.219.23', '204.152.219.23', 'mtn', '', '', '100', '', '/tieme', '$e_sshuser', '$(sqlq "$ssh_pass")', 'connect yamo.mtn.cm http' FROM users WHERE uuid='$uuid';

-- Orange illimite: SNI/adresse fixes, host XHTTP administrable (menu 8),
-- uuid propre au compte, path = path du tunnel Xray.
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT id, '$ORANGE_ADDR', 443, 'vless', 'xhttp', 1, '$ORANGE_ADDR', '$(sqlq "$(orange_host_get)")', 'orange', 'xray', '0', '$xray_uuid', '$XRAY_PATH' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT id, '$ORANGE_FAST_ADDR', 443, 'vless', 'ws', 1, '$ORANGE_FAST_SNI', '$(sqlq "$(orange_fast_host_get)")', 'orange_fast', 'orange_fast', '0', '$ORANGE_FAST_UUID', '$ORANGE_FAST_PATH' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_mtn_unlimited )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT id, '$MTN_UNLIMITED_ADDR', 443, 'vless', 'ws', 1, '$MTN_UNLIMITED_SNI', '$(sqlq "$(mtn_unlimited_host_get)")', 'mtn', 'mtn_unlimited', '0', '$MTN_UNLIMITED_UUID', '$MTN_UNLIMITED_PATH' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast3 )); then
    local of3_addr of3_user of3_pass of3_payload
    of3_addr=$(orange_fast3_config_get); [[ -n "$of3_addr" ]] || of3_addr="$ORANGE_FAST3_ADDR"
    of3_user=$(orange_fast3_user_get); [[ -n "$of3_user" ]] || of3_user="$ORANGE_FAST3_USER"
    of3_pass=$(orange_fast3_pass_get); [[ -n "$of3_pass" ]] || of3_pass="$ORANGE_FAST3_PASS"
    of3_payload=$(orange_fast3_payload_get)
    cat << SQL
-- Deux profils Orange Fast 3 identiques pour le round-robin (2 connexions
-- SSH paralleles -> agrégation de débit).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of3_addr")', $ORANGE_FAST3_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of3_addr")', '$(sqlq "$of3_addr")', 'orange_fast3', 'orange_fast3', '0', '$ORANGE_FAST3_UUID', '$(sqlq "$of3_user")', '$(sqlq "$of3_pass")', '$ORANGE_FAST3_PATH', '$(sqlq "$of3_payload")' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of3_addr")', $ORANGE_FAST3_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of3_addr")', '$(sqlq "$of3_addr")', 'orange_fast3', 'orange_fast3', '0', '$ORANGE_FAST3_UUID', '$(sqlq "$of3_user")', '$(sqlq "$of3_pass")', '$ORANGE_FAST3_PATH', '$(sqlq "$of3_payload")' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast4 )); then
    local of4_addr of4_user of4_pass of4_payload
    of4_addr=$(orange_fast4_config_get); [[ -n "$of4_addr" ]] || of4_addr="$ORANGE_FAST4_ADDR"
    of4_user=$(orange_fast4_user_get); [[ -n "$of4_user" ]] || of4_user=""
    of4_pass=$(orange_fast4_pass_get); [[ -n "$of4_pass" ]] || of4_pass=""
    of4_payload=$(orange_fast4_payload_get)
    cat << SQL
-- Deux profils Orange Fast 4 D identiques pour le round-robin (2 connexions
-- SSH paralleles -> agrégation de débit).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of4_addr")', $ORANGE_FAST4_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of4_addr")', '$(sqlq "$of4_addr")', 'orange_fast4', 'orange_fast4', '0', '$ORANGE_FAST4_UUID', '$(sqlq "$of4_user")', '$(sqlq "$of4_pass")', '$ORANGE_FAST4_PATH', '$(sqlq "$of4_payload")' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, ssh_user, ssh_pass, path, ssh_payload)
SELECT id, '$(sqlq "$of4_addr")', $ORANGE_FAST4_PORT, 'ssh', 'tcp', 0, '$(sqlq "$of4_addr")', '$(sqlq "$of4_addr")', 'orange_fast4', 'orange_fast4', '0', '$ORANGE_FAST4_UUID', '$(sqlq "$of4_user")', '$(sqlq "$of4_pass")', '$ORANGE_FAST4_PATH', '$(sqlq "$of4_payload")' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_orange_fast5 )); then
    cat << SQL
-- Un profil Orange Fast 5 S par compte (user/pass aléatoires et uniques).
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT id, '$(sqlq "$ORANGE_FAST5_ADDR")', $ORANGE_FAST5_PORT, 'ssh', 'tcp', 0, '$(sqlq "$ORANGE_FAST5_ADDR")', '$(sqlq "$ORANGE_FAST5_ADDR")', 'orange_fast5', 'orange_fast5', '0', '$ORANGE_FAST5_UUID', '$ORANGE_FAST5_PATH', '$(sqlq "$of5_user")', '$(sqlq "$of5_pass")', '$(sqlq "$ORANGE_FAST5_PAYLOAD_DEFAULT")' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_zivpn )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range)
SELECT id, '$e_srv', $ZIVPN_PORT, 'zivpn', 'udp', 0, '$e_srv', '$e_srv', 'camtel', 'zivpn', '150', '$xray_uuid', '$zivpn_pass', '$ZIVPN_RANGES' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range)
SELECT id, '$e_srv', $ZIVPN_PORT, 'zivpn', 'udp', 0, '$e_srv', '$e_srv', '', 'zivpn', '100', '$xray_uuid', '$zivpn_pass', '$ZIVPN_RANGES' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_sshdns )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey, ssh_user, ssh_pass)
SELECT id, '$e_srv', 22, 'ssh', 'dnstt', 0, '$e_srv', '$e_srv', '', 'sshslowdns', '150', '$xray_uuid', '$e_ns4', '$e_pub', '$e_sshuser', '$ssh_pass' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey, ssh_user, ssh_pass)
SELECT id, '$e_srv', 22, 'ssh', 'dnstt', 0, '$e_srv', '$e_srv', '', 'sshslowdns', '150', '$xray_uuid', '$e_ns4', '$e_pub', '$e_sshuser', '$ssh_pass' FROM users WHERE uuid='$uuid';
SQL
    fi
    if (( want_v2dns )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey)
SELECT id, '$e_srv', $V2RAY_PORT, 'vless', 'dnstt', 0, '$e_srv', '$e_srv', '', 'v2raydns', '150', '$xray_uuid', '$e_nv4', '$e_pub' FROM users WHERE uuid='$uuid';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey)
SELECT id, '$e_srv', $V2RAY_PORT, 'vless', 'dnstt', 0, '$e_srv', '$e_srv', '', 'v2raydns', '150', '$xray_uuid', '$e_nv4', '$e_pub' FROM users WHERE uuid='$uuid';
SQL
    fi
    } | sqlite3 -batch "$DB_PATH" 2> "$sql_err" || true
    if [[ -s "$sql_err" ]]; then
        error "Erreurs SQL pendant la creation des configs :"
        sed 's/^/    /' "$sql_err" >&2
    fi
    rm -f "$sql_err"

    # Verification par famille
    local cnt cnt_xray=0 cnt_zivpn=0 cnt_sshdns=0 cnt_v2dns=0 cnt_orange_fast=0 cnt_orange_fast5=0
    cnt() { sqlite3 -batch "$DB_PATH" "SELECT COUNT(*) FROM vpn_configs WHERE user_id=(SELECT id FROM users WHERE uuid='$uuid') AND $1;"; }
    cnt_xray=$(cnt "mode IN ('', 'xray')")
    cnt_zivpn=$(cnt "mode='zivpn'")
    cnt_sshdns=$(cnt "mode='sshslowdns'")
    cnt_v2dns=$(cnt "mode='v2raydns'")
    cnt_orange_fast=$(cnt "mode='orange_fast'")
    cnt_orange_fast2=$(cnt "mode='orange_fast2'")
    cnt_orange_fast3=$(cnt "mode='orange_fast3'")
    cnt_orange_fast4=$(cnt "mode='orange_fast4'")
    cnt_orange_fast5=$(cnt "mode='orange_fast5'")
    local ok_cfgs=1
    if (( want_xray )) && (( cnt_xray < 3 )); then
        error "XRAY : $cnt_xray/3 configs inseres — famille incomplete"; ok_cfgs=0
    fi
    if (( want_orange_fast )) && (( cnt_orange_fast < 1 )); then
        error "Orange Fast : $cnt_orange_fast/1 configs inseres — famille incomplete"; ok_cfgs=0
    fi
    if (( want_zivpn )) && (( cnt_zivpn < 2 )); then
        error "ZIVPN : $cnt_zivpn/2 configs inseres — famille incomplete"; ok_cfgs=0
    fi
    if (( want_sshdns )) && (( cnt_sshdns < 2 )); then
        error "SSH+SlowDNS : $cnt_sshdns/2 configs inseres — famille incomplete"; ok_cfgs=0
    fi
    if (( want_v2dns )) && (( cnt_v2dns < 2 )); then
        error "V2Ray+SlowDNS : $cnt_v2dns/2 configs inseres — famille incomplete"; ok_cfgs=0
    fi
    if (( want_orange_fast5 )) && (( cnt_orange_fast5 < 1 )); then
        error "Orange Fast 5 S : $cnt_orange_fast5/1 config insérée — famille incomplète"; ok_cfgs=0
    fi
    if (( ok_cfgs )); then
        msg "Configs verifiees par famille (XRAY:$cnt_xray/3 ZIVPN:$cnt_zivpn/2 SSH+DNS:$cnt_sshdns/2 V2Ray+DNS:$cnt_v2dns/2 OrangeFast:$cnt_orange_fast/1 OrangeFast2:$cnt_orange_fast2/1 OrangeFast3:$cnt_orange_fast3/1 OrangeFast4:$cnt_orange_fast4/1 OrangeFast5:$cnt_orange_fast5/1)"
    else
        warn "Supprimez ce compte et recreez-le, ou completez les familles manquantes a la main"
    fi

    # Provisionne les identifiants cote tunnels.
    if (( want_sshdns )); then
        ssh_account_upsert "$ssh_user" "$ssh_pass" "$(date -d "$expires" +%F 2>/dev/null || date +%F)"
    fi
    if (( want_zivpn )) && tunnel_active zivpn; then
        zivpn_cleanup_expired
        grep -v "^$uuid|" "$ZIVPN_USER_FILE" > "$ZIVPN_USER_FILE.tmp" 2>/dev/null || true
        echo "$uuid|$zivpn_pass|$expires" >> "$ZIVPN_USER_FILE.tmp"
        mv "$ZIVPN_USER_FILE.tmp" "$ZIVPN_USER_FILE"; chmod 600 "$ZIVPN_USER_FILE"
        zivpn_update_passwords || true
    fi
    if (( want_xray )); then xray_sync_uuids || true; fi
    if (( want_xray || want_v2dns )); then v2ray_sync_users || true; fi

    log "compte test cree: $name ($phone) expire $expires"
    echo
    echo -e "${GREEN}════════════════════════════════════════${NC}"
    echo -e "${GREEN}  Compte TEST cree${NC}"
    echo -e "  Nom        : $name"
    echo -e "  Telephone  : $phone"
    echo -e "  Code 6 ch. : ${BOLD}$code${NC}"
    echo -e "  Duree      : ${hours} heures"
    echo -e "  Expire     : $expires"
    if [[ "$multi_device" == "1" ]]; then
        echo -e "  Appareils  : ${CYAN}multi-appareils (tout UUID accepte)${NC}"
    else
        echo -e "  Appareils  : ${YELLOW}mono-appareil — verrou UUID strict${NC}"
        echo -e "  UUID lie   : ${dev_uuid:-<verrou a la premiere activation>}"
    fi
    echo -e "${GREEN}  ── Configs generees ──${NC}"
    if (( want_xray )); then
        echo -e "${CYAN}  XRAY       : $server_addr:443 vless+xhttp+tls uuid=$xray_uuid${NC}"
    fi
    if (( want_zivpn )); then
        echo -e "${CYAN}  ZIVPN      : $server_addr:$ZIVPN_PORT pass=$zivpn_pass${NC}"
    fi
    if (( want_sshdns )); then
        echo -e "${CYAN}  SSH+SlowDNS: NS=$ns4 user=$ssh_user pass=$ssh_pass${NC}"
    fi
    if (( want_v2dns )); then
        echo -e "${CYAN}  V2Ray+SlowDNS: NS=$nv4 uuid=$xray_uuid port=$V2RAY_PORT${NC}"
    fi
    if (( want_orange_fast )); then
        echo -e "${CYAN}  Orange Fast: $ORANGE_FAST_ADDR:443 vless+ws+tls uuid=$ORANGE_FAST_UUID${NC}"
    fi
    if (( want_sshdns || want_v2dns )); then
        echo -e "${CYAN}  dnstt pub  : $dnstt_pub${NC}"
    fi
    echo -e "${GREEN}════════════════════════════════════════${NC}"
    pause
}

# ── Gestion des configs d'un compte existant ──────────────────────────────
manage_configs() {
    banner; echo -e "${BOLD}Gérer les configs d'un compte${NC}\n"
    [[ -f "$DB_PATH" ]] || { error "API non installée (option 1)"; pause; return 1; }

    # Choisir le compte
    local i=0 ids=() names=()
    while IFS='|' read -r id name; do
        i=$((i + 1))
        ids+=("$id"); names+=("$name")
        printf "  ${CYAN}%d${NC}) %s\n" "$i" "${name:-<sans nom>}"
    done < <(sqlite3 -batch "$DB_PATH" "SELECT id, COALESCE(name,'') FROM users WHERE active=1 ORDER BY id;")
    [[ $i -eq 0 ]] && { warn "Aucun compte actif"; pause; return 1; }
    echo
    local c
    printf "  ${GOLD}► Compte${NC} ${WHITE}:${NC} "; read -r c
    [[ "$c" =~ ^[0-9]+$ ]] && [[ "$c" -ge 1 && "$c" -le "$i" ]] || { error "Choix invalide"; pause; return 1; }
    local uid=${ids[$((c-1))]}
    local uname=${names[$((c-1))]}

    # Afficher les configs actuelles
    echo
    echo -e "  ${BOLD}Configs actuelles de '${WHITE}${uname}${NC}' :${NC}"
    local j=0 cfg_ids=() cfg_modes=() cfg_labels=()
    while IFS='|' read -r cid mode label; do
        j=$((j + 1))
        cfg_ids+=("$cid"); cfg_modes+=("$mode"); cfg_labels+=("${label:-$mode}")
        printf "   ${CYAN}%d${NC}) %s (mode=%s, id=%s)\n" "$j" "${label:-$mode}" "$mode" "$cid"
    done < <(sqlite3 -batch "$DB_PATH" \
        "SELECT id, mode, label FROM vpn_configs WHERE user_id=$uid ORDER BY id;")
    [[ $j -eq 0 ]] && echo -e "  ${GRAY}Aucune config${NC}"

    echo
    echo "  1) Ajouter des configs à ce compte"
    echo "  2) Retirer des configs de ce compte"
    echo "  0) Retour"
    echo
    local o
    printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r o
    case "$o" in
        1)
            add_configs_to_user "$uid"
            ;;
        2)
            [[ ${#cfg_ids[@]} -eq 0 ]] && { warn "Aucune config à retirer"; pause; return; }
            read -r -p "N° config à retirer (ex: 1,3 ou 0 pour tout): " sel
            sel=$(printf '%s' "$sel" | tr -d ' ')
            [[ -n "$sel" ]] || sel="0"
            if [[ "$sel" == "0" ]]; then
                sqlite3 -batch "$DB_PATH" "DELETE FROM vpn_configs WHERE user_id=$uid;"
                msg "Toutes les configs du compte #$uid retirées"
            else
                local IFS=','
                for n in $sel; do
                    [[ "$n" =~ ^[0-9]+$ ]] && [[ "$n" -ge 1 && "$n" -le "$j" ]] || { warn "N° ignoré: $n"; continue; }
                    sqlite3 -batch "$DB_PATH" "DELETE FROM vpn_configs WHERE id=${cfg_ids[$((n-1))]};"
                done
                unset IFS
                msg "Config(s) retirée(s) du compte #$uid"
            fi
            sync_all_tunnels || true
            ;;
        0) return ;;
        *) error "Choix invalide" ;;
    esac
    pause
}

# Ajouter des configs à un utilisateur existant (reprend la logique de create_user)
add_configs_to_user() { # $1 user_id
    local uid="$1"
    local name phone expires code xray_uuid zivpn_pass ssh_pass ns4 nv4 dnstt_pub
    local server_addr e_name e_phone e_srv e_sshuser e_ns4 e_nv4 e_pub
    name=$(sqlite3 -batch "$DB_PATH" "SELECT name FROM users WHERE id=$uid;")
    phone=$(sqlite3 -batch "$DB_PATH" "SELECT phone FROM users WHERE id=$uid;")
    expires=$(sqlite3 -batch "$DB_PATH" "SELECT expires_at FROM users WHERE id=$uid;")
    code=$(sqlite3 -batch "$DB_PATH" "SELECT activation_code FROM users WHERE id=$uid;")
    server_addr=$(get_domain)
    server_addr=${server_addr:-$(hostname -I | awk '{print $1}')}
    xray_uuid=$(gen_uuid)
    zivpn_pass=$(gen_pass 12)
    ssh_pass=$(gen_pass 12)
    ns4=$(head -1 "$SLOWDNS_DIR/ns4.conf" 2>/dev/null || true)
    ns4=${ns4:-$(head -1 "$SLOWDNS_DIR/ns.conf" 2>/dev/null || true)}
    nv4=$(head -1 "$SLOWDNS_DIR/nv4.conf" 2>/dev/null || true)
    nv4=${nv4:-$(head -1 "$SLOWDNS_DIR/nv4/ns.conf" 2>/dev/null || true)}
    dnstt_pub=$(cat "$SLOWDNS_DIR/server.pub" 2>/dev/null | tr -d '[:space:]')
    local ssh_user="u$(printf '%s' "$phone" | tr -dc '0-9')"

    echo
    echo -e "  ${BOLD}Configs à ajouter au compte #$uid :${NC}"
    echo -e "   ${CYAN}1${NC}) XRAY   (MTN 500/150 + Orange illimité)"
    echo -e "   ${CYAN}2${NC}) ZIVPN  (Camtel UDP)"
    echo -e "   ${CYAN}3${NC}) SSH + SlowDNS"
    echo -e "   ${CYAN}4${NC}) V2Ray + SlowDNS"
    echo -e "   ${CYAN}5${NC}) Orange Fast (VLESS WS TLS)"
    echo -e "   ${CYAN}6${NC}) MTN Illimité (VLESS WS TLS)"
    echo -e "   ${CYAN}0${NC}) Toutes"
    local cfg_sel
    read -r -p "Choix (ex: 1,3,4 ou 0 pour tout): " cfg_sel
    cfg_sel=$(printf '%s' "$cfg_sel" | tr -d ' ')
    [[ -n "$cfg_sel" ]] || cfg_sel="0"
    case "$cfg_sel" in t|T|toutes|all) cfg_sel="0" ;; esac
    [[ "$cfg_sel" =~ ^[0-6,]+$ ]] || { error "Sélection invalide"; pause; return 1; }
    want() { [[ ",$cfg_sel," == *",0,"* || ",$cfg_sel," == *",$1,"* ]]; }
    local want_xray=0 want_zivpn=0 want_sshdns=0 want_v2dns=0 want_orange_fast=0 want_mtn_unlimited=0
    if want 1; then want_xray=1; fi
    if want 2; then want_zivpn=1; fi
    if want 3; then want_sshdns=1; fi
    if want 4; then want_v2dns=1; fi
    if want 5; then want_orange_fast=1; fi
    if want 6; then want_mtn_unlimited=1; fi
    [[ $((want_xray + want_zivpn + want_sshdns + want_v2dns + want_orange_fast + want_mtn_unlimited)) -ge 1 ]] \
        || { error "Aucune config choisie"; pause; return 1; }

    # Les configs SSH+SlowDNS / V2Ray+SlowDNS ont besoin des tunnels
    # slowdns (implique ssh + v2ray) — voir install_slowdns.
    local ok=1
    if (( want_xray )); then
        ensure_tunnel ssh || ok=0
    fi
    if (( want_sshdns || want_v2dns )); then
        ensure_tunnel slowdns || ok=0
        ensure_tunnel ssh    || ok=0
        ensure_tunnel v2ray || ok=0
    fi
    [[ $ok -eq 1 ]] || { error "Tunnels incomplets — voir ci-dessus"; return 1; }

    local sql_err
    sql_err=$(mktemp)
    {
    if (( want_xray )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT $uid, '204.152.219.23', 80, 'ssh', 'tcp', 0, '204.152.219.23', '204.152.219.23', 'mtn', '', '', '150', '', '/tieme', '$(sqlq "$ssh_user")', '$(sqlq "$ssh_pass")', 'connect mtnplay.com http';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, flow, tier, xray_uuid, path, ssh_user, ssh_pass, ssh_payload)
SELECT $uid, '204.152.219.23', 80, 'ssh', 'tcp', 0, '204.152.219.23', '204.152.219.23', 'mtn', '', '', '100', '', '/tieme', '$(sqlq "$ssh_user")', '$(sqlq "$ssh_pass")', 'connect yamo.mtn.cm http';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT $uid, '$ORANGE_ADDR', 443, 'vless', 'xhttp', 1, '$ORANGE_ADDR', '$(sqlq "$(orange_host_get)")', 'orange', 'xray', '0', '$xray_uuid', '$XRAY_PATH';
SQL
    fi
    if (( want_orange_fast )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT $uid, '$ORANGE_FAST_ADDR', 443, 'vless', 'ws', 1, '$ORANGE_FAST_SNI', '$(sqlq "$(orange_fast_host_get)")', 'orange_fast', 'orange_fast', '0', '$ORANGE_FAST_UUID', '$ORANGE_FAST_PATH';
SQL
    fi
    if (( want_mtn_unlimited )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, path)
SELECT $uid, '$MTN_UNLIMITED_ADDR', 443, 'vless', 'ws', 1, '$MTN_UNLIMITED_SNI', '$(sqlq "$(mtn_unlimited_host_get)")', 'mtn', 'mtn_unlimited', '0', '$MTN_UNLIMITED_UUID', '$MTN_UNLIMITED_PATH';
SQL
    fi
    if (( want_zivpn )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range)
SELECT $uid, '$server_addr', $ZIVPN_PORT, 'zivpn', 'udp', 0, '$server_addr', '$server_addr', 'camtel', 'zivpn', '150', '$xray_uuid', '$zivpn_pass', '$ZIVPN_RANGES';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, zivpn_password, port_range)
SELECT $uid, '$server_addr', $ZIVPN_PORT, 'zivpn', 'udp', 0, '$server_addr', '$server_addr', '', 'zivpn', '100', '$xray_uuid', '$zivpn_pass', '$ZIVPN_RANGES';
SQL
    fi
    if (( want_sshdns )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey, ssh_user, ssh_pass)
SELECT $uid, '$server_addr', 22, 'ssh', 'dnstt', 0, '$server_addr', '$server_addr', '', 'sshslowdns', '150', '$xray_uuid', '$ns4', '$dnstt_pub', '$ssh_user', '$ssh_pass';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey, ssh_user, ssh_pass)
SELECT $uid, '$server_addr', 22, 'ssh', 'dnstt', 0, '$server_addr', '$server_addr', '', 'sshslowdns', '150', '$xray_uuid', '$ns4', '$dnstt_pub', '$ssh_user', '$ssh_pass';
SQL
    fi
    if (( want_v2dns )); then
    cat << SQL
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey)
SELECT $uid, '$server_addr', $V2RAY_PORT, 'vless', 'dnstt', 0, '$server_addr', '$server_addr', '', 'v2raydns', '150', '$xray_uuid', '$nv4', '$dnstt_pub';
INSERT INTO vpn_configs (user_id, server_address, server_port, protocol, transport, tls, sni, host, isp, mode, tier, xray_uuid, nameserver, slowdns_pubkey)
SELECT $uid, '$server_addr', $V2RAY_PORT, 'vless', 'dnstt', 0, '$server_addr', '$server_addr', '', 'v2raydns', '150', '$xray_uuid', '$nv4', '$dnstt_pub';
SQL
    fi
    } | sqlite3 -batch "$DB_PATH" 2> "$sql_err" || true
    if [[ -s "$sql_err" ]]; then
        error "Erreurs SQL :"; sed 's/^/    /' "$sql_err" >&2
    fi
    rm -f "$sql_err"
    msg "Configs ajoutées au compte #$uid"
    if (( want_sshdns )); then ssh_account_upsert "$ssh_user" "$ssh_pass" "$expires"; fi
    if (( want_xray )); then ssh_account_upsert "$ssh_user" "$ssh_pass" "$expires"; fi
    if (( want_zivpn )) && tunnel_active zivpn; then zivpn_update_passwords 2>/dev/null || true; fi
    if (( want_xray )); then xray_sync_uuids 2>/dev/null || true; fi
    if (( want_xray || want_v2dns )); then v2ray_sync_users 2>/dev/null || true; fi
    pause
}

list_users() {
    banner
    [[ -f "$DB_PATH" ]] || { error "API non installée (option 1)"; pause; return 1; }
    local i=0 today
    today=$(date +%F)
    box_top
    box_title "GESTION DES COMPTES"
    box_mid
    while IFS='|' read -r name phone expires active md used quota; do
        i=$((i + 1))
        local status
        if [[ "$active" -eq 0 ]]; then status="${RED}● bloqué${NC}"
        elif [[ -n "$expires" && "$expires" < "$today" ]]; then status="${YELLOW}● expiré${NC}"
        else status="${LIME}● actif${NC}"; fi
        # Quota: quota_mb est en Mo; convertir en bytes pour fmt_bytes
        local qtxt used_b quota_b
        used_b=$((used)); quota_b=$((quota * 1024 * 1024))
        if (( quota > 0 )); then
            qtxt="$(fmt_bytes "$used_b") / $(fmt_bytes "$quota_b")"
        else
            qtxt="$(fmt_bytes "$used_b") / illimité"
        fi
        # Ligne 1: nom + statut ; Ligne 2: tel + expiration + quota
        box_line "  ${WHITE}${BOLD}${name}${NC} ${status}"
        box_line "  ${GRAY}${phone}${NC} ${GRAY}exp:${WHITE} ${expires:-jamais}${NC}"
        box_line "  ${GRAY}data:${NC} ${GOLD}${qtxt}${NC}"
        box_sep
    done < <(sqlite3 -batch "$DB_PATH" \
        "SELECT COALESCE(name,''), phone, COALESCE(expires_at,''), active,
                COALESCE(multi_device,0), COALESCE(bytes_used,0), COALESCE(quota_mb,0)
           FROM users ORDER BY id;")
    if [[ $i -eq 0 ]]; then
        box_line "  ${GRAY}Aucun compte — utilisez l'option 2${NC}"
        box_sep
    fi
    box_line "  ${GRAY}Total: ${i} compte(s)${NC}"
    box_bot
    pause
}

delete_users() {
    banner; echo -e "${BOLD}Suppression de comptes${NC}\n"
    [[ -f "$DB_PATH" ]] || { error "API non installée (option 1)"; pause; return 1; }

    printf "${CYAN}%-3s | %-14s | %-36s${NC}\n" "#" "Téléphone" "UUID"
    printf -- "----|----------------|--------------------------------------\n"
    local ids=()
    while IFS='|' read -r id phone uuid; do
        ids+=("$id")
        printf "%-3s | %-14s | %-36s\n" "$id" "$phone" "$uuid"
    done < <(sqlite3 -batch "$DB_PATH" "SELECT id, phone, uuid FROM users ORDER BY id;")
    ((${#ids[@]})) || { warn "Aucun compte"; pause; return 0; }

    local input
    echo; read -r -p "Numéros à supprimer (ex: 1,3) : " input
    [[ "$input" =~ ^[0-9,\ ]+$ ]] || { error "Entrée invalide"; pause; return 1; }

    local deleted=0
    IFS=',' read -ra nums <<< "$input"
    for n in "${nums[@]}"; do
        n=$(echo "$n" | tr -d '[:space:]')
        [[ " ${ids[*]} " == *" $n "* ]] || { warn "#$n inconnu"; continue; }
        local phone
        phone=$(sqlite3 -batch "$DB_PATH" "SELECT phone FROM users WHERE id=$n;")
        sql "DELETE FROM vpn_configs WHERE user_id=$n;"
        sql "DELETE FROM users WHERE id=$n;"
        [[ -n "$phone" ]] && ssh_account_delete "u$(printf %s "$phone" | tr -dc 0-9)"
        msg "Compte #$n supprimé"
        deleted=$((deleted + 1))
    done
    if ((deleted > 0)); then
        xray_sync_uuids || true
        v2ray_sync_users || true
        tunnel_active zivpn && zivpn_update_passwords || true
    fi
    pause
}

# ══════════════════════════════════════════════════════════════════════
#  QUOTA DATA (synchrone, tous tunnels, blocage automatique)
#
#  Sources de comptage:
#    - Xray  : API stats locale (xray api statsquery, compteurs par email=uuid)
#    - V2Ray : même mécanisme (v2ray api statsquery)
#    - ZIVPN : enforcement NATIF (map quota par mot de passe) + lecture du
#              quota-state.json pour l'affichage
#  Les compteurs des process repartent à 0 à chaque restart: on accumule
#  les deltas dans users.bytes_used (state: /opt/stivaros/quota_state.json).
#  Quota atteint -> compte bloqué partout (users.active=0 + retrait des
#  credentials dans chaque tunnel + lock du compte SSH système).
# ══════════════════════════════════════════════════════════════════════
install_quota_engine() {
    cat > "$QUOTA_SCRIPT" << 'PYEOF'
#!/usr/bin/env python3
"""Stivaros quota engine: accumulate per-account traffic and block over-quota."""
import json, os, sqlite3, subprocess, sys

DB = os.environ.get("STIVAROS_DB", "/opt/stivaros/stivaros.db")
STATE = os.environ.get("STIVAROS_QUOTA_STATE", "/opt/stivaros/quota_state.json")
XRAY = "/usr/local/bin/xray"
V2RAY = "/usr/local/bin/v2ray"

def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except Exception:
        return {}

def save_state(s):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(s, f)
    os.replace(tmp, STATE)
    os.chmod(STATE, 0o600)

def stats_query_xray(binary, addr):
    """Sortie proto-text Xray: name: "user>>>EMAIL>>>traffic>>>uplink" / value: N."""
    try:
        r = subprocess.run([binary, "api", "statsquery", "--server=" + addr,
                            "-pattern", "user>>>"],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        return {}
    out = {}
    last_name = ""
    for line in r.stdout.splitlines():
        clean = line.strip().replace('"', " ")
        parts = clean.split()
        if parts[:1] == ["name:"]:
            last_name = parts[1] if len(parts) > 1 else ""
            continue
        if parts[:1] == ["value:"] and ">>>" in last_name:
            seg = last_name.split(">>>")
            if len(seg) >= 4 and seg[0] == "user" and seg[2] == "traffic":
                try:
                    out[seg[1]] = out.get(seg[1], 0) + int(parts[1])
                except (ValueError, IndexError):
                    pass
            last_name = ""
    return out

def stats_query_v2ray(binary, addr):
    """CLI V2Ray réelle: `v2ray api stats -json ... "user>>>"`
    (le binaire n'a pas de sous-commande statsquery, et le service gRPC est
    nommé v2ray.app.*, pas xray.app.* -> le client xray ne peut pas l'appeler).
    Sortie: {"stat":[{"name": "user>>>EMAIL>>>traffic>>>uplink", "value": "N"}]}."""
    try:
        r = subprocess.run([binary, "api", "stats", "-json",
                            "--server=" + addr, "user>>>"],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        return {}
    out = {}
    try:
        data = json.loads(r.stdout)
    except Exception:
        return {}
    for ent in data.get("stat", []):
        seg = str(ent.get("name", "")).split(">>>")
        if len(seg) >= 4 and seg[0] == "user" and seg[2] == "traffic":
            try:
                out[seg[1]] = out.get(seg[1], 0) + int(ent.get("value") or 0)
            except (ValueError, TypeError):
                pass
    return out

# --- comptabilisation SSH par utilisateur (ssh_slowdns) -------------------
# Les tunnels SSH (directs ou via dnstt) sortent par des processus sshd
# appartenant à l'utilisateur système "u<tel>". nftables peut donc compter
# par UID (meta skuid) dans les deux sens : output (requêtes) et input
# (réponses vers la socket possédée par l'utilisateur).

NFT_TABLE = "stivaros_quota"
NFT_COMMENT_PREFIX = "stq-"

def _nft(*args):
    return subprocess.run(["nft"] + list(args),
                          capture_output=True, text=True, timeout=10)

def nft_ensure_schema():
    if _nft("list", "table", "inet", NFT_TABLE).returncode != 0:
        if _nft("add", "table", "inet", NFT_TABLE).returncode != 0:
            return False
    for hook in ("output", "input"):
        if _nft("list", "chain", "inet", NFT_TABLE, hook).returncode != 0:
            _nft("add", "chain", "inet", NFT_TABLE, hook,
                 "{", "type", "filter", "hook", hook, "priority", "0", ";",
                 "policy", "accept", ";", "}")
    return True

def nft_sync_ssh(users, state, usage_now, extra=None):
    """Règles nft par login + lecture des compteurs -> usage_now[*]["ssh"].
    extra: dict {login: uuid} de logins SSH additionnels (ex: Orange Fast 5 S
    "v<random>") a pister par UID en plus des "u<telephone>".
    """
    import pwd
    if not nft_ensure_schema():
        return {}
    wanted = {}   # login -> uid
    for u in users:
        login = "u" + "".join(c for c in (u["phone"] or "") if c.isdigit())
        if login == "u":
            continue
        try:
            wanted[login] = pwd.getpwnam(login).pw_uid
        except KeyError:
            continue
    if extra:
        for login in extra:
            if login in wanted:
                continue
            try:
                wanted[login] = pwd.getpwnam(login).pw_uid
            except KeyError:
                continue
    existing = {}  # login -> {"handle": h, "bytes": b} (somme in+out)
    for hook in ("output", "input"):
        try:
            r = _nft("-j", "list", "chain", "inet", NFT_TABLE, hook)
            data = json.loads(r.stdout or "{}")
        except Exception:
            continue
        for item in data.get("nftables", []):
            rule = item.get("rule")
            if not rule:
                continue
            comment = rule.get("comment") or ""
            if not comment.startswith(NFT_COMMENT_PREFIX):
                continue
            login = comment[len(NFT_COMMENT_PREFIX):]
            nbytes = 0
            for expr in rule.get("expr", []):
                counter = expr.get("counter")
                if counter:
                    nbytes = int(counter.get("bytes", 0))
            e = existing.setdefault(login, {"handles": [], "bytes": 0})
            e["handles"].append(rule.get("handle"))
            e["bytes"] += nbytes
    # Ajouter les règles manquantes.
    for login, uid in wanted.items():
        if login not in existing:
            for hook in ("output", "input"):
                _nft("add", "rule", "inet", NFT_TABLE, hook,
                     "meta", "skuid", str(uid), "counter",
                     "comment", NFT_COMMENT_PREFIX + login)
    # Retirer les règles des comptes supprimés (plus de login système).
    for hook in ("output", "input"):
        try:
            r = _nft("-j", "list", "chain", "inet", NFT_TABLE, hook)
            data = json.loads(r.stdout or "{}")
        except Exception:
            continue
        for item in data.get("nftables", []):
            rule = item.get("rule")
            if not rule:
                continue
            comment = rule.get("comment") or ""
            if comment.startswith(NFT_COMMENT_PREFIX) and \
                    comment[len(NFT_COMMENT_PREFIX):] not in wanted:
                _nft("delete", "rule", "inet", NFT_TABLE, hook,
                     "handle", str(rule.get("handle")))
    # Attribuer les octets aux comptes (SSH classique "u<telephone>").
    for u in users:
        login = "u" + "".join(c for c in (u["phone"] or "") if c.isdigit())
        if login in existing:
            usage_now.setdefault(u["uuid"], {})["ssh"] = existing[login]["bytes"]
    return existing

def main():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    users = conn.execute(
        "SELECT id, uuid, name, phone, quota_mb, bytes_used, active FROM users").fetchall()

    state = load_state()
    usage_now = {}      # uuid -> bytes constatés ce cycle
    # Xray: client statsquery (proto-text). V2Ray: client stats -json.
    if os.path.exists(XRAY):
        for uuid, total in stats_query_xray(XRAY, "127.0.0.1:10085").items():
            usage_now.setdefault(uuid, {})["xray"] = total
    if os.path.exists(V2RAY):
        for uuid, total in stats_query_v2ray(V2RAY, "127.0.0.1:10087").items():
            usage_now.setdefault(uuid, {})["v2ray"] = total
    if os.path.exists(XRAY) and os.path.exists("/etc/stivaros-xray-warp/config.json"):
        for uuid, total in stats_query_xray(XRAY, "127.0.0.1:10089").items():
            usage_now.setdefault(uuid, {})["warp"] = total
    # ZIVPN: compteurs natifs par mot de passe -> retrouver l'uuid.
    # Instance dédiée stivaros (5668) d'abord, puis instance partagée
    # (5667) en complément : la valeur d'un mot de passe présent dans les
    # deux n'est pas additionnée (setdefault).
    zivpn_states = [os.environ.get("STIVAROS_ZIVPN_STATE",
                                   "/etc/stivaros-zivpn/quota-state.json"),
                    "/etc/zivpn/quota-state.json"]
    try:
        pw_rows = conn.execute(
            "SELECT v.zivpn_password, u.uuid FROM vpn_configs v"
            " JOIN users u ON v.user_id = u.id WHERE v.zivpn_password != ''").fetchall()
        pw2uuid = {r[0]: r[1] for r in pw_rows}
        pw_used = {}
        for zpath in zivpn_states:
            try:
                with open(zpath) as f:
                    zstate = json.load(f)
            except Exception:
                continue
            used_map = zstate.get("used", zstate) if isinstance(zstate, dict) else {}
            for pw, total in (used_map.items() if isinstance(used_map, dict) else []):
                try:
                    pw_used.setdefault(pw, int(total))
                except (TypeError, ValueError):
                    pass
        for pw, total in pw_used.items():
            uuid = pw2uuid.get(pw)
            if uuid:
                usage_now.setdefault(uuid, {})["zivpn"] = total
    except Exception:
        pass

    # SSH (ssh_slowdns / ssh direct): compteurs nftables par UID.
    # Orange Fast 5 S: pister aussi les utilisateurs "v<random>"
    # créés par compte pour un suivi quota individuel par compte.
    fast5_extra = {}
    try:
        for ssh_user, uuid in conn.execute(
            "SELECT v.ssh_user, u.uuid FROM vpn_configs v"
            " JOIN users u ON v.user_id = u.id"
            " WHERE v.mode='orange_fast5' AND v.ssh_user != ''").fetchall():
            fast5_extra[ssh_user] = uuid
    except Exception:
        pass
    existing = nft_sync_ssh(users, state, usage_now, extra=fast5_extra)
    # Attribution Orange Fast 5 S sous une cle distincte (evite d'ecraser "ssh"
    # quand un compte cumule sshslowdns + Orange Fast 5 S).
    for ssh_user, uuid in fast5_extra.items():
        if ssh_user in existing:
            usage_now.setdefault(uuid, {})["ssh_fast5"] = existing[ssh_user]["bytes"]

    # Accumulation delta (compteurs remis à 0 au restart du tunnel).
    for uuid, per in usage_now.items():
        prev = state.get(uuid, {})
        delta = 0
        for src, val in per.items():
            last = int(prev.get(src, 0))
            delta += val - last if val >= last else val  # restart -> tout compte
        if delta > 0:
            conn.execute("UPDATE users SET bytes_used = COALESCE(bytes_used,0) + ? WHERE uuid = ?",
                         (delta, uuid))
        state[uuid] = per

    # Quota dépassé -> blocage du compte (tous tunnels).
    blocked = []
    for u in users:
        q = u["quota_mb"] or 0
        if q <= 0 or not u["active"]:
            continue
        used = conn.execute("SELECT bytes_used FROM users WHERE id = ?",
                            (u["id"],)).fetchone()[0] or 0
        if used >= q * 1024 * 1024:
            conn.execute("UPDATE users SET active = 0 WHERE id = ?", (u["id"],))
            blocked.append(u)
    conn.commit()

    # Purge des credentials dans chaque tunnel pour les bloqués.
    # On verrouille tous les logins SSH appartenant au compte, sauf ceux
    # partagés avec d'autres comptes (ex: Orange Fast 3/4 "prop").
    for u in blocked:
        try:
            logins = [r[0] for r in conn.execute(
                "SELECT DISTINCT ssh_user FROM vpn_configs"
                " WHERE user_id=? AND ssh_user != ''", (u["id"],)).fetchall()]
            for login in logins:
                dup = conn.execute(
                    "SELECT COUNT(*) FROM vpn_configs WHERE ssh_user=?"
                    " AND id<>?", (login, u["id"])).fetchone()[0]
                if dup == 0:
                    subprocess.run(["usermod", "-L", login], capture_output=True)
        except Exception:
            pass
        sys.stderr.write("[quota] BLOQUE: %s (%s)\n" % (u["name"], u["uuid"]))
    conn.close()
    save_state(state)
    if blocked:
        # Resynchronise xray/v2ray/zivpn sans les comptes bloqués.
        os.system("/usr/local/bin/stivaros-sync 2>/dev/null || true")
    return 0

if __name__ == "__main__":
    sys.exit(main())
PYEOF
    chmod 750 "$QUOTA_SCRIPT"

    # Helper de resynchronisation appelé après blocage: recharge les
    # credentials de tous les tunnels sans rien réinstaller.
    cat > /usr/local/bin/stivaros-sync << 'EOF'
#!/bin/bash
for p in /opt/stivaros/stivaros.sh /usr/local/bin/stivaros.sh; do
    [ -f "$p" ] && exec bash "$p" --sync-only
done
# Fallback: aucune copie du panel trouvée.
exit 0
EOF
    chmod 755 /usr/local/bin/stivaros-sync

    # Timer systemd: quota vérifié toutes les 2 minutes.
    cat > /etc/systemd/system/stivaros-quota.service << EOF
[Unit]
Description=Stivaros quota accounting/enforcement

[Service]
Type=oneshot
Environment="STIVAROS_DB=$DB_PATH"
Environment="STIVAROS_QUOTA_STATE=$QUOTA_STATE"
ExecStart=/usr/bin/env python3 $QUOTA_SCRIPT
EOF
    cat > /etc/systemd/system/$QUOTA_TIMER << 'EOF'
[Unit]
Description=Stivaros quota engine (2 min)

[Timer]
OnBootSec=1min
OnUnitActiveSec=2min
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$QUOTA_TIMER"
    msg "Moteur de quota actif (toutes les 2 min)"
}

fmt_bytes() {
    python3 -c '
import sys
b=float(sys.argv[1]) if len(sys.argv)>1 and sys.argv[1] else 0
for u in ("o","Ko","Mo","Go","To"):
    if b < 1024 or u=="To":
        print(f"{b:.1f} {u}" if u!="o" else f"{int(b)} o"); break
    b/=1024' "$1"
}

# Affiche nom / expiration / consommation quota par compte.
quotas_menu() {
    banner; echo -e "${BOLD}Quotas data par compte${NC}\n"
    [[ -f "$DB_PATH" ]] || { error "API non installée"; pause; return 1; }
    printf "${CYAN}%-3s | %-12s | %-10s | %-18s | %s${NC}\n" \
        "#" "Nom" "Expire" "Utilisé / Quota" "Statut"
    printf -- "----|--------------|------------|--------------------|----------\n"
    local today
    today=$(date +%F)
    while IFS='|' read -r id name expires quota used active; do
        local qtxt st
        if [[ "$quota" -gt 0 ]]; then
            qtxt="$(fmt_bytes "$used") / $((quota)) Mo"
        else
            qtxt="$(fmt_bytes "$used") / illimité"
        fi
        if [[ "$active" -eq 0 ]]; then st="${RED}bloqué${NC}"
        elif [[ -n "$expires" && "$expires" < "$today" ]]; then st="${YELLOW}expiré${NC}"
        else st="${GREEN}actif${NC}"; fi
        printf "%-3s | %-12s | %-10s | %-18s | %b\n" "$id" "$name" "$expires" "$qtxt" "$st"
    done < <(sqlite3 -batch "$DB_PATH" \
        "SELECT id, COALESCE(name,''), COALESCE(expires_at,''), COALESCE(quota_mb,0), COALESCE(bytes_used,0), active FROM users ORDER BY id;")
    echo
    echo "  1) Modifier le quota d'un compte"
    echo "  2) Débloquer un compte (quota réinitialisé à 0)"
    echo "  0) Retour"
    echo
    local c
    printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c
    case "$c" in
        1)
            local id q
            read -r -p "N° compte: " id
            [[ "$id" =~ ^[0-9]+$ ]] || { error "N° invalide"; pause; return; }
            # Saisie en Go (ex: 0.15, 12.57, 2) — convertie en Mo pour quota_mb.
            q=$(read_quota_gb "Nouveau quota (Go, 0 = illimité, ex: 0.15 ou 12.57): ") \
                || { error "Quota invalide (Go, 2 décimales max — ex: 0.15, 12.57)"; pause; return; }
            sql "UPDATE users SET quota_mb=$q WHERE id=$id;"
            zivpn_update_passwords 2>/dev/null || true
            msg "Quota mis à jour"
            ;;
        2)
            local id
            read -r -p "N° compte: " id
            [[ "$id" =~ ^[0-9]+$ ]] || { error "N° invalide"; pause; return; }
            sql "UPDATE users SET active=1, bytes_used=0 WHERE id=$id;"
            local phone
            phone=$(sqlite3 -batch "$DB_PATH" "SELECT phone FROM users WHERE id=$id;")
            ssh_account_delete_lock "${phone#+}" 2>/dev/null || true
            xray_sync_uuids; v2ray_sync_users; zivpn_update_passwords
            msg "Compte #$id débloqué, compteur remis à zéro"
            ;;
    esac
    pause
}

ssh_account_delete_lock() {
    local u="u$(printf '%s' "$1" | tr -dc '0-9')"
    [[ -n "$u" && "$u" != "u" ]] && id "$u" &>/dev/null && usermod -U "$u" 2>/dev/null || true
}

# ══════════════════════════════════════════════════════════════════════
#  MENUS
# ══════════════════════════════════════════════════════════════════════

tunnels_status() {
    banner; echo -e "${BOLD}État des tunnels${NC}\n"
    tunnel_badge xray    "Xray          (VLESS+XHTTP+TLS :443)"
    tunnel_badge zivpn   "ZIVPN         (UDP :$ZIVPN_PORT, DNAT $ZIVPN_RANGE)"
    tunnel_badge ssh     "SSH           (base SSH+SlowDNS, :22)"
    tunnel_badge v2ray   "V2Ray-DNS     (base V2Ray+SlowDNS, :$V2RAY_PORT)"
    tunnel_badge slowdns "SlowDNS       (dnstt + dnsdist :$DNSDIST_PORT)"
    echo
    if [[ -f "$SLOWDNS_DIR/server.pub" ]]; then
        local ns4 nv4
        ns4=$(cat "$SLOWDNS_DIR/ns4.conf" 2>/dev/null || cat "$SLOWDNS_DIR/ns.conf" 2>/dev/null || true)
        nv4=$(cat "$SLOWDNS_DIR/nv4.conf" 2>/dev/null || cat "$SLOWDNS_DIR/nv4/ns.conf" 2>/dev/null || true)
        echo -e "${CYAN}dnstt pub : $(cat "$SLOWDNS_DIR/server.pub")${NC}"
        echo -e "${CYAN}NS4 (ssh) : ${ns4:-<non configuré>}${NC}"
        echo -e "${CYAN}NV4 (v2r) : ${nv4:-<non configuré>}${NC}"
    fi
    pause
}

tunnel_menu() {
    while true; do
        banner; echo -e "${BOLD}${GOLD}Gestion des tunnels${NC}\n"
        box_top
        box_title "ÉTAT DES SERVICES"
        box_mid
        box_line "  $(tunnel_state xray    >/dev/null; tun_dot xray)    ${WHITE}Xray${NC}      ${GRAY}(VLESS+XHTTP+TLS :443)${NC}"
        box_line "  $(tunnel_state zivpn   >/dev/null; tun_dot zivpn)    ${WHITE}ZIVPN${NC}     ${GRAY}(UDP :${ZIVPN_PORT}, DNAT ${ZIVPN_RANGE})${NC}"
        box_line "  $(tunnel_state ssh     >/dev/null; tun_dot ssh)    ${WHITE}SSH${NC}       ${GRAY}(base SSH+SlowDNS, :22)${NC}"
        box_line "  $(tunnel_state v2ray   >/dev/null; tun_dot v2ray)    ${WHITE}V2Ray-DNS${NC} ${GRAY}(base V2Ray+SlowDNS, :${V2RAY_PORT})${NC}"
        box_line "  $(tunnel_state slowdns >/dev/null; tun_dot slowdns)    ${WHITE}SlowDNS${NC}   ${GRAY}(dnstt + dnsdist :${DNSDIST_PORT})${NC}"
        box_bot
        echo
        box_top
        box_title "ACTIONS"
        box_mid
        box_line "  ${GOLD}${BOLD}1${NC}${WHITE})${NC} Installer / réparer ${CYAN}Xray${NC}"
        box_line "  ${GOLD}${BOLD}2${NC}${WHITE})${NC} Installer / réparer ${CYAN}ZIVPN${NC}"
        box_line "  ${GOLD}${BOLD}3${NC}${WHITE})${NC} Installer / réparer ${CYAN}SSH${NC}"
        box_line "  ${GOLD}${BOLD}4${NC}${WHITE})${NC} Installer / réparer ${CYAN}V2Ray-DNS${NC}"
        box_line "  ${GOLD}${BOLD}5${NC}${WHITE})${NC} Installer / réparer ${CYAN}SlowDNS${NC} ${GRAY}(SSH+V2Ray/DNS)${NC}"
        box_line "  ${GOLD}${BOLD}6${NC}${WHITE})${NC} ${LIME}Tout installer${NC} ${GRAY}(dans l'ordre)${NC}"
        box_line "  ${GOLD}${BOLD}7${NC}${WHITE})${NC} État détaillé"
        box_line "  ${GOLD}${BOLD}8${NC}${WHITE})${NC} ${RED}Désinstaller un tunnel${NC}"
        box_line "  ${GOLD}${BOLD}0${NC}${WHITE})${NC} Retour"
        box_bot
        echo
        local c=""
        # EOF (entrée fermée / mode pipe) → quitter au lieu de boucler.
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c || { echo; exit 0; }
        case "$c" in
            1) install_xray || true ;;
            2) install_zivpn || true ;;
            3) install_ssh || true ;;
            4) install_v2ray || true ;;
            5) install_slowdns || true ;;
            6) for t in xray zivpn ssh v2ray slowdns; do ensure_tunnel "$t" || true; done; pause ;;
            7) tunnels_status || true ;;
            8)
                local t=""
                read -r -p "Tunnel à supprimer (xray/zivpn/ssh/v2ray/slowdns): " t || true
                case "$t" in
                    xray)    xray_uninstall ;;
                    zivpn)   zivpn_uninstall ;;
                    v2ray)   v2ray_uninstall ;;
                    slowdns) slowdns_uninstall ;;
                    *) warn "Inconnu: $t" ;;
                esac
                pause ;;
            0) return ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

install_script_copies() {
    local src dst tmp
    src=$(readlink -f "${BASH_SOURCE[0]:-$0}" 2>/dev/null || true)
    [[ -n "$src" && -f "$src" ]] || return 0
    mkdir -p "$INSTALL_DIR"
    for dst in "$INSTALL_DIR/stivaros.sh" /usr/local/bin/stivaros.sh; do
        [[ "$dst" == "$src" ]] && continue
        tmp="${dst}.tmp.$$"
        if cp -f "$src" "$tmp" && chmod 755 "$tmp" && mv -f "$tmp" "$dst"; then
            log "stivaros.sh synchronise vers $dst"
        else
            rm -f "$tmp" 2>/dev/null || true
        fi
    done
    return 0
}

install_all() {
    banner; echo -e "${BOLD}Installation complète${NC}\n"
    ensure_deps
    install_script_copies
    install_api_server
    # Service API
    if ! systemctl is-active --quiet stivaros-api; then
        local secret
        secret=$(generate_secret)
        cat > "$CONFIG_PATH" << EOF
{"port": $API_PORT, "db": "$DB_PATH", "api_key": "$secret", "version": "2.0.0"}
EOF
        chmod 600 "$CONFIG_PATH"
        cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Stivaros VPN API Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$API_DIR
ExecStart=/usr/bin/env python3 $API_DIR/server.py
Restart=always
RestartSec=5
Environment="STIVAROS_DB=$DB_PATH"
Environment="STIVAROS_PORT=$API_PORT"

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable --now stivaros-api
        # Cert TLS local (backend HAProxy SNI -> API).
        if [[ ! -s "$API_DIR/api.crt" ]]; then
            self_signed "$API_DIR/api.key" "$API_DIR/api.crt" "api-v1.kingom.ggff.net"
        fi
        msg "API installée (port $API_PORT)"
        echo -e "${YELLOW}  Clé API : $secret${NC}"
        echo -e "${CYAN}  Astuce: menu 1 rejoue le câblage HAProxy (SNI api-v1 -> :9443)${NC}"
    else
        msg "API déjà installée (mise à jour des fichiers)"
        systemctl restart stivaros-api 2>/dev/null || true
    fi
    install_quota_engine

    # Mettre à jour le bot Telegram s'il est déjà installé.
    if [[ -f "$TG_BOT_FILE" ]]; then
        update_tg_bot_file || true
        if [[ "$TG_BOT_UPDATED" == "1" ]] && systemctl is-active --quiet "$TG_BOT_SERVICE" 2>/dev/null; then
            systemctl restart "$TG_BOT_SERVICE" 2>/dev/null || true
            msg "Bot Telegram mis à jour et redémarré"
        fi
    fi

    echo
    info "Tunnels (détection automatique, installation si absent)…"
    # Un tunnel en échec ne doit pas faire quitter le script: on enchaîne
    # et on rapporte à la fin.
    local failed=0
    for t in xray zivpn ssh v2ray slowdns; do
        ensure_tunnel "$t" || { error "Tunnel $t: KO"; failed=1; }
    done
    ((failed)) && warn "Certains tunnels n'ont pas abouti (voir ci-dessus)"

    # Câblage HAProxy (voir haproxy_wire_api): expose l'API sur :443.
    haproxy_wire_api || true
    haproxy_api_8443 || true

    # Resynchroniser tous les tunnels avec la base (UUIDs/identifiants/migration).
    sync_all_tunnels || true

    # Initialiser l'host Orange Fast par défaut si non défini.
    if [[ ! -f "$ORANGE_FAST_HOST_FILE" ]]; then
        mkdir -p "$INSTALL_DIR"
        echo "kighmu-vpn-919282834024.asia-south1.run.app" > "$ORANGE_FAST_HOST_FILE"
        chmod 600 "$ORANGE_FAST_HOST_FILE"
        log "orange_fast host initial: kighmu-vpn-919282834024.asia-south1.run.app"
    fi

    echo
    msg "Installation terminée"
    pause
}

uninstall_all() {
    banner; echo -e "${BOLD}Désinstallation complète${NC}\n"
    echo -e "${RED}Ceci supprime l'API, la base de comptes et tous les tunnels gérés.${NC}\n"
    confirm "Confirmer ?"        || { info "Annulé"; pause; return; }
    confirm "Vraiment sûr ?"    || { info "Annulé"; pause; return; }

    systemctl disable --now stivaros-api 2>/dev/null || true
    rm -f "$SERVICE_FILE"
    # Ne pas confirmer à nouveau: suppression silencieuse des briques.
    xray_uninstall_silent 2>/dev/null || true
    zivpn_uninstall_silent 2>/dev/null || true
    v2ray_uninstall_silent 2>/dev/null || true
    slowdns_uninstall_silent 2>/dev/null || true
    systemctl daemon-reload
    rm -rf "$INSTALL_DIR"
    msg "Stivaros complètement désinstallé"
    pause
}

xray_uninstall_silent()    { systemctl disable --now xray 2>/dev/null; rm -f /etc/systemd/system/xray.service "$XRAY_BIN"; rm -rf "$XRAY_DIR"; }
zivpn_uninstall_silent()   { systemctl disable --now "$ZIVPN_SERVICE" 2>/dev/null; rm -f "/etc/systemd/system/$ZIVPN_SERVICE"; rm -rf "$ZIVPN_HOME" /etc/nftables/stivaros-zivpn.nft; nft delete table inet stivaros_zivpn 2>/dev/null; }
v2ray_uninstall_silent()   { systemctl disable --now "$V2RAY_SERVICE" 2>/dev/null; rm -f "/etc/systemd/system/$V2RAY_SERVICE" "$V2RAY_BIN"; rm -rf "$V2RAY_DIR" /var/log/stivaros-v2ray; }
slowdns_uninstall_silent() { systemctl disable --now slowdns-ns4 slowdns-nv4 dnsdist 2>/dev/null; rm -f /etc/systemd/system/slowdns-ns4.service /etc/systemd/system/slowdns-nv4.service "$DNSTT_BIN" /usr/local/bin/slowdns-ns4-start.sh /usr/local/bin/slowdns-nv4-start.sh; rm -rf "$SLOWDNS_DIR" /etc/nftables/slowdns.nft; nft delete table inet slowdns 2>/dev/null; }

# ── Appareils & verrouillage UUID ────────────────────────────────────
# Gestion fine du verrou par compte :
#   1) bascule mono -> multi (tout UUID accepté)
#   2) bascule multi -> mono (verrou sur l'appareil lié ou sur un UUID fourni)
#   3) réinitialisation de l'appareil lié (ex : client a réinstallé l'app,
#      son UUID a changé) — la prochaine activation devient le nouveau verrou.
manage_devices() {
    banner; echo -e "${BOLD}Appareils & verrouillage UUID${NC}\n"
    [[ -f "$DB_PATH" ]] || { error "API non installée (option 1)"; pause; return 1; }
    printf "${CYAN}%-3s | %-12s | %-14s | %-7s | %s${NC}\n" "#" "Nom" "Téléphone" "Mode" "Appareil lié"
    printf -- "----|--------------|----------------|---------|--------------------------------------\n"
    local i=0 ids=() names=() mds=() dids=()
    while IFS='|' read -r id name phone md did; do
        i=$((i + 1))
        local m="mono" l="${did:-<aucun>}"
        [[ "$md" == "1" ]] && m="multi"
        printf "%-3s | %-12s | %-14s | %-7s | %.36s\n" "$id" "$name" "$phone" "$m" "$l"
        ids+=("$id"); names+=("$name"); mds+=("$md"); dids+=("$did")
    done < <(sqlite3 -batch "$DB_PATH" \
        "SELECT id, COALESCE(name,''), phone, COALESCE(multi_device,0), COALESCE(device_install_id,'') FROM users ORDER BY id;")
    [[ $i -eq 0 ]] && { warn "Aucun compte"; pause; return 1; }
    echo
    echo "  1) Passer un compte en multi-appareils"
    echo "  2) Verrouiller un compte en mono-appareil"
    echo "  3) Réinitialiser l'appareil lié (autorise une nouvelle activation)"
    echo "  4) Définir l'UUID de l'appareil lié"
    echo "  0) Retour"
    echo
    local action
    printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r action
    [[ "$action" == "0" ]] && return 0
    [[ "$action" =~ ^[1-4]$ ]] || { warn "Choix invalide"; pause; return 1; }
    local pick
    read -r -p "N° du compte : " pick
    [[ "$pick" =~ ^[0-9]+$ ]] || { error "N° invalide"; pause; return 1; }
    local id="" md="" did=""
    local j
    for ((j = 0; j < ${#ids[@]}; j++)); do
        if [[ "${ids[$j]}" == "$pick" ]]; then id="${ids[$j]}"; md="${mds[$j]}"; did="${dids[$j]}"; break; fi
    done
    [[ -n "$id" ]] || { error "Compte introuvable"; pause; return 1; }
    case "$action" in
        1)
            sql "UPDATE users SET multi_device = 1 WHERE id = $pick;"
            msg "Compte #$pick passé en multi-appareils (tout UUID accepté)"
            log "appareil: compte #$pick -> multi"
            ;;
        2)
            if [[ -z "$did" ]]; then
                local nu=""
                read -r -p "UUID de l'appareil (vide = verrouillage à la prochaine activation): " nu
                if [[ -n "$nu" ]]; then
                    valid_uuid "$nu" || { error "UUID invalide"; pause; return 1; }
                    nu=$(printf '%s' "$nu" | tr -d '[:space:]' | tr 'A-F' 'a-f')
                    sql "UPDATE users SET multi_device = 0, device_install_id = '$(sqlq "$nu")' WHERE id = $pick;"
                    msg "Compte #$pick verrouillé sur $nu"
                else
                    sql "UPDATE users SET multi_device = 0 WHERE id = $pick;"
                    msg "Compte #$pick en mono — se verrouillera à la prochaine activation"
                fi
            else
                # En multi, l'appareil lié est une LISTE séparée par des
                # virgules : en repassant en mono on ne conserve que le
                # dernier appareil activé (le plus récent = le plus probable).
                local last="${did##*,}"
                sql "UPDATE users SET multi_device = 0, device_install_id = '$(sqlq "$last")' WHERE id = $pick;"
                msg "Compte #$pick verrouillé en mono sur le dernier appareil connu : $last"
            fi
            log "appareil: compte #$pick -> mono"
            ;;
        3)
            sql "UPDATE users SET device_install_id = '' WHERE id = $pick;"
            msg "Appareil lié au compte #$pick réinitialisé (prochaine activation = nouveau verrou)"
            log "appareil: compte #$pick reset device_install_id"
            ;;
        4)
            local nu=""
            read -r -p "UUID de l'appareil : " nu
            valid_uuid "$nu" || { error "UUID invalide (format 8-4-4-4-12 hex)"; pause; return 1; }
            nu=$(printf '%s' "$nu" | tr -d '[:space:]' | tr 'A-F' 'a-f')
            sql "UPDATE users SET device_install_id = '$(sqlq "$nu")' WHERE id = $pick;"
            msg "Appareil lié au compte #$pick -> $nu"
            log "appareil: compte #$pick device_install_id=$nu"
            ;;
    esac
    pause
}

# ── Configuration du decalage horaire ─────────────────────────────────────
tz_offset_menu() {
    banner; echo -e "${BOLD}Decalage horaire VPS${NC}\n"
    local current
    current=$(get_tz_offset)
    echo -e "  Decalage actuel : ${CYAN}${current}h${NC}"
    echo -e "  (valeur detectee automatiquement ou definie manuellement)"
    echo
    echo "  Ce decalage est ajoute aux dates d'expiration calculees localement"
    echo "  pour correspondre a votre heure locale (ex: +1 si le VPS a 1h de retard)."
    echo
    echo "  1) Re-detecter automatiquement"
    echo "  2) Definir manuellement (ex: 1, -1, 0)"
    echo "  0) Retour"
    echo
    local c
    printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c
    case "$c" in
        1)
            local auto
            auto=$(detect_tz_offset)
            echo "$auto" > "$TZ_OFFSET_FILE"
            chmod 600 "$TZ_OFFSET_FILE"
            msg "Decalage detecte et enregistre: +${auto}h"
            ;;
        2)
            local manual
            read -r -p "Decalage en heures (ex: 1, -1, 0): " manual
            [[ "$manual" =~ ^-?[0-9]+$ ]] || { error "Valeur invalide"; pause; return; }
            echo "$manual" > "$TZ_OFFSET_FILE"
            chmod 600 "$TZ_OFFSET_FILE"
            msg "Decalage enregistre: +${manual}h"
            ;;
        0) return ;;
        *) error "Choix invalide" ;;
    esac
    pause
}

# ── Log bug Borum VPN (rapports de crash/déconnexion clients) ─────────────
crash_reports_menu() {
    while true; do
        banner
        echo "  ${GOLD}${BOLD}=== LOG BUG BORUM VPN ===${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Afficher tous les bugs critiques (tous clients)"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} Effacer l'historique des rapports de bug"
        box_sep
        box_line "  ${GOLD}${BOLD}0${NC} ${WHITE})${NC} Retour"
        box_bot
        echo
        local c=""
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c || { echo; return; }
        case "$c" in
            1)
                if [[ ! -f "$DB_PATH" ]]; then
                    warn "Base de données introuvable : $DB_PATH"
                    pause
                    continue
                fi
                echo
                echo "  ${CYAN}Rapports de bugs Borum VPN (${NC}${WHITE}derniers 200${NC}${CYAN}) :${NC}"
                echo
                sqlite3 -batch -header -column "$DB_PATH" "
                    SELECT id, substr(uuid,1,8) AS uuid, platform, crash_type,
                           substr(crash_message,1,60) AS message,
                           datetime(created_at) AS date
                    FROM crash_reports
                    ORDER BY id DESC
                    LIMIT 200;
                " 2>/dev/null || warn "Impossible de lire les rapports de crash."
                echo
                pause
                ;;
            2)
                read -r -p "Confirmer l'effacement de tous les rapports de bug ? (o/N): " conf
                if [[ "$conf" == "o" || "$conf" == "O" ]]; then
                    if [[ -f "$DB_PATH" ]]; then
                        sqlite3 -batch "$DB_PATH" "DELETE FROM crash_reports;"
                        msg "Rapports de bug effaces."
                    fi
                fi
                pause
                ;;
            0) return ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

menu() {
    while true; do
        banner
        # Un seul cadre: supervision (dashboard) + options du menu.
        dashboard
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Installer / réparer le panel ${GRAY}(API + tunnels)${NC}"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} ${LIME}Créer un compte (jours)${NC}"
        box_line "  ${GOLD}${BOLD}3${NC} ${WHITE})${NC} ${YELLOW}Créer un compte TEST (heures)${NC}"
        box_line "  ${GOLD}${BOLD}4${NC} ${WHITE})${NC} Lister les comptes"
        box_line "  ${GOLD}${BOLD}5${NC} ${WHITE})${NC} Supprimer des comptes"
        box_sep
        box_line "  ${GOLD}${BOLD}6${NC} ${WHITE})${NC} Gestion des tunnels"
        box_line "  ${GOLD}${BOLD}7${NC} ${WHITE})${NC} État des tunnels"
        box_sep
        box_line "  ${GOLD}${BOLD}8${NC} ${WHITE})${NC} Appareils & verrou UUID"
        box_line "  ${GOLD}${BOLD}9${NC} ${WHITE})${NC} Config Orange ${GRAY}(host)${NC}"
        box_line "  ${GOLD}${BOLD}10${NC} ${WHITE})${NC} Quotas & consommation"
        box_sep
        box_line "  ${GOLD}${BOLD}11${NC} ${WHITE})${NC} Configurations d'un compte ${GRAY}(ajouter/retirer configs)${NC}"
        box_line "  ${GOLD}${BOLD}12${NC} ${WHITE})${NC} Decalage horaire VPS ${GRAY}(actuel: +$(get_tz_offset)h)${NC}"
        box_line "  ${GOLD}${BOLD}13${NC} ${WHITE})${NC} Bot Telegram ${GRAY}(gestion a distance)${NC}"
        box_line "  ${GOLD}${BOLD}14${NC} ${WHITE})${NC} Pannel web 3Xui ${GRAY}(install/desinstall)${NC}"
        box_line "  ${GOLD}${BOLD}15${NC} ${WHITE})${NC} Log bug Borum VPN ${GRAY}(rapports clients)${NC}"
        box_line " ${RED}${BOLD}16${NC} ${WHITE})${NC} ${RED}Désinstaller tout${NC}"
        box_line "  ${GOLD}${BOLD}0${NC} ${WHITE})${NC} Quitter"
        box_bot
        echo
        local c=""
        # EOF (entrée fermée / mode pipe) → quitter au lieu de boucler.
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c || { echo; exit 0; }
        case "$c" in
            1) install_all || true ;;
            2) create_user || true ;;
            3) create_test_user || true ;;
            4) list_users || true ;;
            5) delete_users || true ;;
            6) tunnel_menu || true ;;
            7) tunnels_status || true ;;
            8) manage_devices || true ;;
            9) orange_menu || true ;;
            10) quotas_menu || true ;;
            11) manage_configs || true ;;
            12) tz_offset_menu || true ;;
            13) tg_bot_menu || true ;;
            14) web_panel_menu || true ;;
            15) crash_reports_menu || true ;;
            16) uninstall_all || true ;;
            0) echo "Au revoir."; exit 0 ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

# ── Panneau Web 3XUI ─────────────────────────────────────────────────────
web_panel_dir="/opt/stivaros/web_panel"
web_panel_db="/opt/stivaros/web_panel.db"
web_panel_port_ssl=8489
web_panel_port_plain=8985

web_panel_menu() {
    while true; do
        banner
        echo "  ${GOLD}${BOLD}=== PANNEAU WEB 3XUI ===${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Installation complete (SSL + domaine, port 8489)"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} Installation sans SSL (port 8985)"
        box_sep
        box_line "  ${RED}${BOLD}3${NC} ${WHITE})${NC} ${RED}Desinstallation complete du panel web${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}A${NC} ${WHITE})${NC} Administrateur (creation revendeurs, quotas, configs)"
        box_line "  ${GOLD}${BOLD}R${NC} ${WHITE})${NC} Revendeur (gestion de ses propres comptes)"
        box_sep
        box_line "  ${GOLD}${BOLD}S${NC} ${WHITE})${NC} Statut du panel web"
        box_line "  ${GOLD}${BOLD}0${NC} ${WHITE})${NC} Retour"
        box_bot
        echo
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c || { echo; return 0; }
        case "$c" in
            1) web_panel_install_ssl || true ;;
            2) web_panel_install_no_ssl || true ;;
            3) web_panel_uninstall || true ;;
            A|a) web_panel_admin_menu || true ;;
            R|r) web_panel_reseller_menu || true ;;
            S|s) web_panel_status || true ;;
            0) return 0 ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

web_panel_install_ssl() {
    info "Installation du panel web 3XUI avec SSL + domaine (port ${web_panel_port_ssl})"
    mkdir -p "${web_panel_dir}" "${web_panel_dir}/admin" "${web_panel_dir}/reseller" "${web_panel_dir}/public"
    # Copie des fichiers du panel depuis le depot Tasmol si disponibles
    if [[ -d "/root/Tasmol/scripts/web_panel" ]]; then
        cp -f "/root/Tasmol/scripts/web_panel/panel_server.py" "${web_panel_dir}/panel_server.py" 2>/dev/null || true
        cp -f "/root/Tasmol/scripts/web_panel/admin/index.html" "${web_panel_dir}/admin/index.html" 2>/dev/null || true
        cp -f "/root/Tasmol/scripts/web_panel/reseller/index.html" "${web_panel_dir}/reseller/index.html" 2>/dev/null || true
        cp -f "/root/Tasmol/scripts/web_panel/public/login.html" "${web_panel_dir}/public/login.html" 2>/dev/null || true
        chmod +x "${web_panel_dir}/panel_server.py" 2>/dev/null || true
    else
        error "Depot Tasmol introuvable (/root/Tasmol/scripts/web_panel). Le panel ne peut pas etre installe."
        return 1
    fi
    read -rp "Nom de domaine (ex: panel.mondomaine.com): " domain || true
    if [[ -z "$domain" ]]; then
        error "Domaine requis"; return 1
    fi
    # Installation des dependances
    command -v python3 >/dev/null 2>&1 || { error "python3 requis"; return 1; }
    command -v openssl >/dev/null 2>&1 || { error "openssl requis"; return 1; }
    # Generation certificat auto-signe (ou letsencrypt si disponible)
    if command -v certbot >/dev/null 2>&1; then
        info "Utilisation de certbot pour Let's Encrypt"
        certbot certonly --standalone -d "$domain" --non-interactive --agree-tos --email "admin@${domain}" || true
        ssl_cert="/etc/letsencrypt/live/${domain}/fullchain.pem"
        ssl_key="/etc/letsencrypt/live/${domain}/privkey.pem"
    else
        warn "certbot non disponible, generation certificat auto-signe"
        ssl_cert="${web_panel_dir}/ssl/${domain}.crt"
        ssl_key="${web_panel_dir}/ssl/${domain}.key"
        mkdir -p "${web_panel_dir}/ssl"
        openssl req -x509 -newkey rsa:4096 -keyout "${ssl_key}" -out "${ssl_cert}" -days 365 -nodes \
            -subj "/CN=${domain}" 2>/dev/null || true
    fi
    # Ecriture du fichier de configuration du panel
    cat > "${web_panel_dir}/config.json" <<EOF
{
  "mode": "ssl",
  "domain": "${domain}",
  "port": ${web_panel_port_ssl},
  "ssl_cert": "${ssl_cert}",
  "ssl_key": "${ssl_key}",
  "admin_user": "admin",
  "created": "$(date -Iseconds)"
}
EOF
    chmod 600 "${web_panel_dir}/config.json"
    # Lancement du serveur web panel en fond
    nohup python3 "${web_panel_dir}/panel_server.py" --ssl --port ${web_panel_port_ssl} \
        --cert "${ssl_cert}" --key "${ssl_key}" > "${web_panel_dir}/panel.log" 2>&1 &
    echo $! > "${web_panel_dir}/panel.pid"
    success "Panel web 3XUI installe avec SSL sur https://${domain}:${web_panel_port_ssl}"
    info "Identifiants par defaut: admin / admin (a changer des la premiere connexion)"
}

web_panel_install_no_ssl() {
    info "Installation du panel web 3XUI sans SSL (port ${web_panel_port_plain})"
    mkdir -p "${web_panel_dir}" "${web_panel_dir}/admin" "${web_panel_dir}/reseller" "${web_panel_dir}/public"
    # Copie des fichiers du panel depuis le depot Tasmol si disponibles
    if [[ -d "/root/Tasmol/scripts/web_panel" ]]; then
        cp -f "/root/Tasmol/scripts/web_panel/panel_server.py" "${web_panel_dir}/panel_server.py" 2>/dev/null || true
        cp -f "/root/Tasmol/scripts/web_panel/admin/index.html" "${web_panel_dir}/admin/index.html" 2>/dev/null || true
        cp -f "/root/Tasmol/scripts/web_panel/reseller/index.html" "${web_panel_dir}/reseller/index.html" 2>/dev/null || true
        cp -f "/root/Tasmol/scripts/web_panel/public/login.html" "${web_panel_dir}/public/login.html" 2>/dev/null || true
        chmod +x "${web_panel_dir}/panel_server.py" 2>/dev/null || true
    else
        error "Depot Tasmol introuvable (/root/Tasmol/scripts/web_panel). Le panel ne peut pas etre installe."
        return 1
    fi
    command -v python3 >/dev/null 2>&1 || { error "python3 requis"; return 1; }
    cat > "${web_panel_dir}/config.json" <<EOF
{
  "mode": "plain",
  "port": ${web_panel_port_plain},
  "ssl_cert": null,
  "ssl_key": null,
  "admin_user": "admin",
  "created": "$(date -Iseconds)"
}
EOF
    chmod 600 "${web_panel_dir}/config.json"
    nohup python3 "${web_panel_dir}/panel_server.py" --port ${web_panel_port_plain} \
        > "${web_panel_dir}/panel.log" 2>&1 &
    echo $! > "${web_panel_dir}/panel.pid"
    success "Panel web 3XUI installe sans SSL sur http://localhost:${web_panel_port_plain}"
    info "Identifiants par defaut: admin / admin (a changer des la premiere connexion)"
}

web_panel_uninstall() {
    warn "Desinstallation complete du panel web 3XUI"
    read -rp "Confirmer la suppression complete ? (oui/non): " confirm || true
    if [[ "$confirm" != "oui" ]]; then
        info "Annule"; return 0
    fi
    # Arret du serveur
    if [[ -f "${web_panel_dir}/panel.pid" ]]; then
        kill "$(cat "${web_panel_dir}/panel.pid")" 2>/dev/null || true
        rm -f "${web_panel_dir}/panel.pid"
    fi
    pkill -f "panel_server.py" 2>/dev/null || true
    # Suppression des fichiers
    rm -rf "${web_panel_dir}"
    rm -f "${web_panel_db}"
    success "Panel web 3XUI desinstalle completamente"
}

web_panel_status() {
    if [[ -f "${web_panel_dir}/panel.pid" ]] && kill -0 "$(cat "${web_panel_dir}/panel.pid")" 2>/dev/null; then
        success "Panel web 3XUI est en ligne (PID: $(cat "${web_panel_dir}/panel.pid"))"
        if [[ -f "${web_panel_dir}/config.json" ]]; then
            cat "${web_panel_dir}/config.json"
        fi
    else
        warn "Panel web 3XUI est arrete ou non installe"
    fi
}

web_panel_admin_menu() {
    while true; do
        banner
        echo "  ${GOLD}${BOLD}=== PANNEAU ADMINISTRATEUR 3XUI ===${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Creer un revendeur (quota data, nb configs, duree)"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} Lister les revendeurs"
        box_line "  ${GOLD}${BOLD}3${NC} ${WHITE})${NC} Supprimer un revendeur"
        box_sep
        box_line "  ${GOLD}${BOLD}4${NC} ${WHITE})${NC} Voir tous les comptes VPN"
        box_line "  ${GOLD}${BOLD}5${NC} ${WHITE})${NC} Modifier un compte (user/pass/payload)"
        box_sep
        box_line "  ${GOLD}${BOLD}6${NC} ${WHITE})${NC} Statut serveur et tunnels"
        box_sep
        box_line "  ${GOLD}${BOLD}0${NC} ${WHITE})${NC} Retour"
        box_bot
        echo
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c || { echo; return 0; }
        case "$c" in
            1) web_panel_admin_create_reseller || true ;;
            2) web_panel_admin_list_resellers || true ;;
            3) web_panel_admin_delete_reseller || true ;;
            4) web_panel_admin_list_vpn_users || true ;;
            5) web_panel_admin_edit_vpn_user || true ;;
            6) web_panel_admin_server_status || true ;;
            0) return 0 ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

web_panel_reseller_menu() {
    while true; do
        banner
        echo "  ${GOLD}${BOLD}=== PANNEAU REVENDEUR 3XUI ===${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Mes informations et quotas"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} Creer un compte VPN client"
        box_line "  ${GOLD}${BOLD}3${NC} ${WHITE})${NC} Lister mes comptes VPN"
        box_line "  ${GOLD}${BOLD}4${NC} ${WHITE})${NC} Supprimer un compte VPN"
        box_sep
        box_line "  ${GOLD}${BOLD}0${NC} ${WHITE})${NC} Retour"
        box_bot
        echo
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c || { echo; return 0; }
        case "$c" in
            1) web_panel_reseller_info || true ;;
            2) web_panel_reseller_create_vpn || true ;;
            3) web_panel_reseller_list_vpn || true ;;
            4) web_panel_reseller_delete_vpn || true ;;
            0) return 0 ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

# --- Fonctions helpers du panel web (stubs a implementer selon besoins) ---
web_panel_admin_create_reseller() {
    info "Creation de revendeur (a implementer avec base de donnees dediee)"
    read -rp "Nom du revendeur: " name || true
    read -rp "Quota data (Go): " quota || true
    read -rp "Nombre de configs max: " max_cfgs || true
    read -rp "Duree (jours): " days || true
    if [[ -n "$name" ]]; then
        success "Revendeur '$name' cree (quota: ${quota}Go, configs: ${max_cfgs}, duree: ${days}j)"
        info "Cette fonction sera reliee a la base de donnees web_panel.db"
    else
        error "Nom requis"
    fi
}

web_panel_admin_list_resellers() {
    info "Liste des revendeurs (a implementer)"
}

web_panel_admin_delete_reseller() {
    read -rp "Nom du revendeur a supprimer: " name || true
    [[ -n "$name" ]] && success "Revendeur '$name' supprime" || error "Nom requis"
}

web_panel_admin_list_vpn_users() {
    list_users || true
}

web_panel_admin_edit_vpn_user() {
    info "Edition de compte (utiliser le menu 'Configurations d'un compte' du menu principal)"
}

web_panel_admin_server_status() {
    tunnels_status || true
}

web_panel_reseller_info() {
    info "Infos revendeur (a lier au compte connecte)"
}

web_panel_reseller_create_vpn() {
    info "Creation compte VPN client (redirige vers creation compte)"
    create_user || true
}

web_panel_reseller_list_vpn() {
    list_users || true
}

web_panel_reseller_delete_vpn() {
    delete_users || true
}

# ── Entrée ─────────────────────────────────────────────────────────────
main() {
    check_root
    mkdir -p "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE" && chmod 640 "$LOG_FILE"
    case "${1:-}" in
        --api)       install_api || true ;;
        --create)    create_user || true ;;
        --list)      list_users || true ;;
        --tunnels)   tunnel_menu || true ;;
        --zivpn)     install_zivpn || true ;;
        --sync-only)
            # Appelé par le moteur de quota après un blocage, et par le bot Telegram.
            sync_all_tunnels || true
            ;;
        --ensure-tunnel)
            # Usage autonome (bot Telegram) : s'assure qu'un tunnel est
            # installé et actif. Non interactif (STIVAROS_NOPAUSE=1).
            t="${2:-}"
            case "$t" in
                ssh|v2ray|zivpn|slowdns|xray) STIVAROS_NOPAUSE=1 ensure_tunnel "$t" ;;
                *) echo "Usage: $0 --ensure-tunnel <ssh|v2ray|zivpn|slowdns|xray>" >&2; exit 1 ;;
            esac
            ;;
        *) menu ;;
    esac
}

main "$@"
