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
        box_line "  ${GOLD}${BOLD}14${NC} ${WHITE})${NC} Panneau web ${GRAY}(admin/revendeur)${NC}"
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

# ── Panneau Web Borum / Stivaros ─────────────────────────────────────────
web_panel_dir="/opt/stivaros/web_panel"
web_panel_db="/opt/stivaros/web_panel.db"
web_panel_port_ssl=8489
web_panel_port_plain=8985
web_panel_service="stivaros-webpanel.service"
web_panel_creds="${web_panel_dir}/admin_credentials.txt"
WEB_PANEL_LAST_BACKUP=""
WEB_PANEL_LAST_BACKUP_DIR=""
WEB_PANEL_LAST_BACKUP_DB=""

# Extrait les fichiers du panneau embarqués (base64 + gzip) dans le script.
web_panel_extract_embedded() {
    mkdir -p "${web_panel_dir}/admin" "${web_panel_dir}/reseller" "${web_panel_dir}/public"
    local ok=1
    base64 -d <<'B64_PANEL_SERVER' | gzip -dc > "${web_panel_dir}/panel_server.py" || ok=0
H4sIAAAAAAACA+y923rjRpIgfK+ngNHjEWFTFHWqLtNNe1UllUvTOo2ocrdH1nIgEpRgkQQLAKWS
tfq+udoH2G8eYC679vp/A73JPMkfEXlAZiJxoErl9uyup6cEAnmIjIyMjIyMwx++WJ0n8epFOF0N
pjfO7C69iqYbS67rLr2K4vnE+fH40Fl1eml448dR4vznv/27c+xPp4E/d/4SXDjDZX84CadhksZ+
GkbT1tJSL4hvgnnsvD09PXb8eRpNo0ngNC7Ci3EYpVePf3s/D5wk9adDPx4682kIvyfBNPWc4MMs
Svxp6nSWHGcFPgVOOE2DeOQPAkfpB1tvDKLJLA2SpjOIpqPwcs76h99xcBNMh1AmaUIzjvN+HqU+
vL+KkhT+pHOAfgwP/mzmx0GIj79E83jqjz3nW0vHsj3ocxwCoIkziB8/Pn5MHGjAGSslmqIz6njk
T8LxOEicYWAASWiJw+TxY5ConW4f7zn/1Ds6xO9X0FM4CqEIdZMESUJVZ0GcABqwqhNMnd4/74dp
AGjfx3JsYqB86l8Gzth3LvwkcFajWbqa8CmUD63hhePfBANHvkiunCBdGi8jGDCxA3xPk+qcRvM0
oGHTi9VkPpvFDKLc6AAdyd10cBVHMF3B0l9j/67p/Lh+4t9B686/7CFF3YS+1u3KClZZiabjO6cR
zeU3eu21iB6XwsksilPHjy9hgNAy/z2IAMkDwqt4dRnPxOOVn1yNwwv5c+IPxPMvSTQVz5GsO7sd
isdY9pEEgzhIZZkkGlwDpsSv92OYgg35MxnLxzQOp5fy1/xiFkcDQJt8cycf06s48IdK6TScyO6B
6AfBhT+4Fi/m83C4NIqjiTOE5YBFHf4Ffzfl2yY1MwzGqc+KX6XprDWIousQyIdX6cHfcfCaXiql
ElzHsSj0CggJV/RJAMs1Sd/C8h0HQPCnAm78SEs/Zm3M4zHgvUVTJRqhH/33sOLgK5vEpT84//nv
/wb/c15fBbDCE+cfgaxvQqCeKbEF/vl39b+lV9u93f7O3onTBcqBMaZXrWEILGQSNMRv/yLBv41+
fxSOg37f85ZeHx2+2fuh/2Zvf1ep+EsUThuiwabjssXUQup0vaXtnYO9Q6MrswaxRih7stvb3d/f
PakoDuszgCUTQ43jd6/2915XlJ/NgXMPoPTrk92d3cPTve39XtUgCKQ+LJohsjF/nLTSDyk0sbR3
2Dvd3t/PuuST3boM0obbO937cfvkqIefXWhG41xQPfv+qrT2K6isgaZ0C80qLNCFeTnePtzdr2hS
lClv+Da46AMXDsa85d7+0V92DntVo1WK0aiDdLCajKPb4ZQG/dMhTlFv+9X+7k450qhMHytgO67n
dLuOu+Yu7e8dvvvrQm1QDb0RZakCr4UNHLZfxx+Hl1PajBLYIVWe/luvyaOT7cMfdvvbOzuIa6Dy
GeywQSuK/ellsHIxT8IpsF5gfhNXlD3ePn2LZVdvYJtOVj4g35Mf32z3TmVra39cb62v/bG1trbe
2tSL9A73sMQgxp3mLg0HCXQN3C5Zmfmtyyi6HAf+LNQ7poqy9/92HV5eTeb613fv9nCiXB/+a8N/
K2vw38rm+vr6ysuNjY2VTfhvC/57Af9pNddrAL3+ZKjXy8FefzrcGxLub75pvXzR+mat9cd1o8Tx
0ckplHjZ1l+/6+1SRdheZ2aN7V6v8BMfSBrCTmN8XGAYf8y1+9P+0fZOf2f3zfa7fYS3QfKg+8Pu
KcjSuFGurrXWzgbxeHT+JvpwGNwSnr+9vb1tBbNwcAn7CHszx5UUzVoXfpqOg9Y0SL8FgTm92xjS
Z5e1i/XCwTiaD2UzINBfyh+JP0nm/HcCgic0hOLtdBjhq9ZFTKUuQRqe+mq70821lfaLlfZWKwKp
019BARxhYJC/BXm640wQtsEVVmOv2b9/zQ2Ut/lJ4zUGqgz/08ZbNFDegTreMzxGnKtDtc0qK5tc
tubXOLir+QXwoUsNEa9AnAOQOk6dJchqvptdxv4w6DiwzTARVGvxNYpMJAh3HF6U1wNRbgUOBNO0
czb3NeDdJU8l3s3KNbhpX4ObZatpc5HV9NLsLreayhabWndLDuZmHG22roFEYPYvL0cjNrdaUeuo
tspGtbXIqHwXds9j/24c+UPniLYk542fpM6W03M6zi/+xA9xM4VzHRyymnDgmI8TBw+PvwQpHvtA
GsSjzhTk6xRKDh7/PyjqsANpy4T5afynxrLmlJZf3WL9lS8VV4GDEGpdNuMobF1czScXIJzIJv++
q8ZYMQenh/13h/t7B3unuzuSykbhdJgMrqJoPEWMXoyjy2QWpWwL1avw3XeBGvldV/++2LZLp3BB
8/DuJX9DZET75cYmNrLxx2+++aa58RKfN9fweXOdnrfo+QU9w+M37hKc8Ld/kk1uttdRXnwjVCC4
/Uak7xBKE66saMG5z0eNENeWkJIhcP51EM2n6b9yzULSWnqzfbC3v0ewKQf+1lE8DOCQsRMO0sYZ
TWjDnaTTrXYbZNd7d+xfBGO347iALAdeHkQo0g6DZIAvf9zfBeHgLz3ndL9Hmi2oORv7d4h/pwEE
GjtrW23PpUMZgAN11uD5Mo7mM96o++A1s26hdL5beFnR7Z0/iVpQvTWQ3bZrd8vkW71bzmD24AQ+
CYFP5Hv/K2nnBAC4UPmrTM12MQ4KQWAd5KDoj4ClWUF5wz4U44BAGD5+HIYM3IW7XS/s11n/vD1v
FPe8ofbc6711vga6Z5tAg2npHj96T+p0s7jTTWfns3W7Vdwt7GRmt52XbUJxOGTKTB+Vp0zjy/gA
U+LWhwQWSX8+JaoOhvmlVkLw5oTXo3N9qf0a3symeq9MnYmtvvYnaTB23u0cq52vI+cbhbCXwwe2
uBPkCKvmCl9Xu92ep3GQKD0nyZXQB2jds7ntwaedw569X6iTps5hb9P5z//5vxyoUL/Xm/XYv8v1
yVS59Xr9kfVKVer0e+4tMU7/U397f2+7R/z+nm3UHwAYKH6W8feM5QoueM5Axw/2olDgYWnp9N0h
aXN239TZT6hjDQWo03YaRFirxDZX/9Kj2USdaTiAwWDnVO8cFWggnsCbzc0NBl72nxtMk3kcYJu8
F4nLY1SYQhUiLurwa+ft9nEcfbhzQHyoQ5aNjCbz0EkVO6uuwJkJBya4KryiVwkwEjiKEgQwbKOX
sMaZFMEkBIOuLERVDCOrocCYSRtlMIqOJIz7UTRDPToJKAToIIT1j3cYBMHXgqiVpWddd6yY02B0
/jXS+xC4CaDZBMcxx8TaW5kmmzRe8fOGfvJ21KFubbTbtlazYWYgyoHCel/F1WfA53SwNZ2x5DhK
fhqoEP4ZqoCtrxtgqSCxKnIz4HeCR7Ngij2ItS41irsfBsGM3Y39ozNPw3GY+iFwhd+d9n9pMPaT
BO9Ag/FuHEdxQ4LudQgdw2Dk9PuwuaT9fiMJxqMm3nam86TpTIIkgXXBC+J/yXwWxA2vJSuIIlkJ
aKHFGgBexR70j7wKfOVPS0tLBMSAHW0aqK3Ge1F/iBds3Tf+OBEwYBFsll1htfQaeHcUzdPu2pYn
C7fi6BYkgUEaxXdKxZPoNisSfAgG8zRouMcn2z8cbDsX8+SuLxrDs4TL2gtHzjRKJWAZVtJY+VHY
LL+17U+iYdD9y/a+myEtoDmR0NFE6S3OYBbpRRyk0Az1wPFGCvz+8KLBccRLSHSKqwCPlxdcSqnC
RyZuCoIPsPaShnI/oZBADCf/QCUo2LGaeNJNAke9q4WzYginwykyLD5UEzK1Aw7cFKYLpBxjLOJ+
sAWfgfqgwAh/Ntwvf1r5crLy5dD58m3ny4POlz1XNISz1E9/7UejURKkoj1tpm7D9MqJYIk3Sq5I
ZBOu5zl+4oz0eUEiH7WwMwZXOGt4WoEQQWlNUDvRiN3/vvL9WXvlm/Ov/wHYTeJ1cnySDzicpo2E
NcRpQy7brI5JE20+dJRSgfD6wYcZ8qSGPyA5pp/ezfCuld97i+UvrsG71Kn8Sh9h5PDeRKUgGbVd
unS5Ap6JPFhCOEyhupy8eTqg+QP+Lq95G1ewKpKu3i1vH/rTEcSaSy31oWhWVRBNWkEoNSEc+ncm
gCZwNQArA0oSLbtwRnD6N/54HjToXz5TruueBCkykQAOJdlN+jCYzcPEWf4J/ls5OFjZ2Vl2orn6
23n7tnNw0On1lltomaCseGq/Y2LuMJoGS4K6cTUyMDT61laSuUyh4IyGmJx11r7BPbgI/5y6f8QO
DLYnybt+V221q+fqAc0DwiQaRTGs4upVqeKQzSpfh/0w6Y/m8FGfVqKdgokXUwVlYIaxyVw/p/Gc
zRUQrkrKRMei/hh4XH4ePedPXWet3bEsHGwGlsF3XWyW/9LJmH/jQxxN0v7FXQrMZmrjtMhdRnCe
TxtTJ4qddk0cum3nFSNXQD4exAENU5AC8Vbb/TP9e0D//kD/ntK/x69cha8im7pAqJw/wVDXN1tt
RzSFHAsK6yyG9zxy76ed1trowbnHsg8uNkS1voBar1wnAJkESyHPnHoPAk422NUu72vJ2iR0ytEG
8xEO+7MrmNjGTN/yLqJo3FB3jrOvz9necf+yubb1QBsITOkMx+PC5uRpbaLFTWNe1SQ056+Mtlfe
QKMPK+rPzUV+rq1LcOZ2cMjUZFoFzvbKv/grv0LDrb6zAs02N1/Khqf2hofRxIc9e1i76fPG9x2l
o5Xzr5Rv3vc/t/jP8/v1pux8KDt3/OnQcVstl9gnUKP6WZ8BOJPQsOcLDBtGvdHcKEEnN0lCs73+
5AL2ptTPtofdDylIZ6kjPoutQf6GbYE9X144DVqQuInD6nv86KlbAzbLDC1EVddDDoRjRi5EWLAW
wuXhlkjG77mcwbiBrQkvJxZbGIRVEN0kQfSfsSU0NTyIoCeaCyF/BmPL2C7rjO1ykbHFIBUN+QiJ
PCyNeSAzzsb+AKSAJnKtFoqXXxHbeDYE/GBBQKLsIAhvW0z5e2CQxBvfO98BGM5XXznflAj9aldX
UZw4TMmZ6JL+e12u4TIUIaSJB09/Pk77JF9ttDkZ60KlMhHqB5gMgLQhBE6dZEnwghJ8gTZwUplh
EDFt9xf23SrFijq8UFPKtF4lLk6xPhmXoo7YxHzs32qjEbjI4MASGrhqj0ZlwBgSrUUEZ3CzkeZQ
Ur8rZWoqu1nL7/fGoQIardzx7UjdmdP1moFMnG7RA2zrSAvy93dOY+PFVrsS6pd/fNH26vZfTOH2
s5VG9v54HN0GbEtOCBcdbSIKBLuMG4dJSPZrwCygQhMASVJPlWLjFAX1M+Q1H6R0RzLTB5xn6mXk
6J/PLQxBtjTTGplRIyBqz8YhTKZ71vx5+q1z/jXfo3BERIwzvW1ZlZrVRDJ+9BByysyrw9hGLl0a
C1pwOs797EGfDeCl7AxPXWY6BZDcx+GveCU0CcchSKmMA8XB+zlI5v0p4B8Wra5qYitBHoVwNNfB
HeMOoh1X2r/SI2p2EkP65HWwQ31ngQ/avmOiQFvyWFj7fgGH8msLGRm7F0KUX95nZoHzIlKDCc3X
tlGHf8vJA6bARgy09VYQMm/+k8mYt3POKSMBTpb9xuZgGU94i9pciff6lY4+MTATuET0ImdY8zzb
tsdmY3sFzeQqJkG9pcAtFfLeDOEUtWtzWh7Y+IOiZiQaRpiw946pproWux9DmU03he9b/mwWgHxz
nW0nxjIiGmSaUr2hAibbe/zIL7Smwa+OP3cmERrWo4fJqGCY+rJn/YijKF+bfVahT/y5Id7qsngy
nzTE/JyNzs/4hd85YWqEuJD1lhTtP+k6h3PpwNJA/5em9HnRfHoyZ52n6/BJO46eIX3UWNxGMbBM
/gC9+uO0y3ZymG/usdNdX0OrGj5aLIKaHPwTxcI7pJVG18G0fxV8aKy94NqwayjGXVBas4vr4Wi9
jy4oDTe58te3XgCTEx23AiC0IYiv83S08tL1mg6d/0lbgk1iZ54KkqcfhnnrrN1/uM/KPfzDPdaF
P8PrFrbkPcjjchCHo7sMCWQsOcxgsqke/PFlxMBIGK5glw4vgyTlqi3Whie4Fx68NjQtJDZAor8G
sV1tQPuH/DDwx4NnxyfQMg0GThCEHFNswObRIAidxfpspA0ERAy7puqFjYSh/RKoROJ82gVi4aL6
eHblXwQck2hR5yeDMOyPgxQhdL4Wr6HnMNVU1S7fpwUpDq6iEHYF0SLj+n3Go6eXqDoQmzndO7Er
j2RwFUx8odqPEjhSXwfDME4aVU4u8kqEzhFw+Go6dOfRj667qFDz1Mum7H4ld2WUDGATAqpxM+3P
65Pd7dNd5xS9Epy9N87h0amz+9e93mkP1l2aAjoSbt+obAXO6e5fT53jk72D7ZOfnD/v/qTfVJLa
jsrI19639XrkXnh6j3zhA11WdCx0GKwYNnz4bn9fLxNH4/Lv3H2nHw6dvcPT3R92T/QCQAF+CvKx
n7JmhB3o63cnJ7uHp/3TvYPd3un2wbFeTWhVoRpvtgCAcKa3u7ycH2SfDCfNcgtiW4zURHc2cBXT
zva706O9Q2jvAEZZhvd3h3v//G63YHRiYSrTaS/IdA8o+aH2RwAkBtsuLAywDLEGjHu/qPjE/8C3
26SqZV6sz2e9qrgyyzi2Z6GcEJpDZ9Eg1/maXlCc3MTQnoc8+sIt91OpxLKyCuaeSLxw/RE4fUlv
tvkqrMy8Lvv+cIj+tZb6vAD5U9pbALEG4bPV5RJP4SdmI5j/ikze8hoPO8YkqraCBl/gRgx6eUY4
Rsna6+RzUPObo5PdvR8OiVgaCkl4AMmbXaj5eldhTQ34sCDdMt9ItPV+Zr6WIRV7MHDq04HAgqbU
j+HkavkwDFIfbfk+AbMmZlyXHzT+4ByEl8Ibfvz48fLxb2jtMwPZnnzWEyY/kI+htKoZROOkkaLB
ppeTr+7jszV2zIhRytEMRkbCYoTq9sPpKGrc0/OD53oPS0yQGjBTwKQhHWQVDZ9rsC55XREPMlB0
K5Xt/VOYSEYA2U62vbPjvD7af3dwWMUNxZFskAdMcDwFPs6RFLgWAkzyUAU+g8nxzsYZOBkhG4Ag
SUpIxrUAURaFAUIhfbuK/AgC+iRMVYlyMI4SvGQVInfa5+JiAz83UUqUKnM67omTLF376oD2dvd3
X59ysfHNydFBJnr+5S2wBGys+z0IvahXasJJYhSkA7qE1I/V0e2ZS43AiRjP+dAVUywzMIQ9kR1W
9Y5bB2/vsLd7corzdCQBI0hYFefH7f13u73G983vPefo0EE39P2916dMY7Zz5Lw73kFe1dvlQ+zC
aWY8HwbDFgPWYn3YUEASOGbWf302k/J8A0tyEMif/GBNLzXtIHCGPTiJhP44TILV+PFjKH+ht8gE
aGkYkHDGQ4G0HM14Ixyk8sJNPblkPum1DyRUEHAIX/Jk4+rDIymRE6Ik1pJ6cnVkbvt0YmLPYhFJ
CITih/BlLCNB4CYjdDl3djvs0NlU1mRHAomK1sw7n2IUwFfTw/+BWp/dDtHeQJtIhLrCWZ6FLkAH
3L8cneywgWpHX6El4QYV0A1aFbysGqdd6bVvIxJnGIXkNpcG0zDOVGEvnYEfw45Iuw6fvqTGnInH
iho6dTRzuiYYqBy5bWrlyt4BxgMrk7McfvZkLAePid2FOCFt9pMZTGUukMPXcGaHT4wAMzM+eIVB
DVzTUG/Uuo1D2ljvBUYefp7ew7jgDwcmQiUECIiskXb0ot2WH8RVLX0ygdFYpkrNuG55+Ao0P6Z7
f8KeV0jiAuXwFoDT+Vg9+mesDfYlxtcaTIxqcqmpKYSkrqtQR1csbYv6zM5yynm6KjBmgyuARLB7
B/i9w/9nNUsnNp5vDnV4rEmP22rwdj0DVI3QrMRmKsWQitTbsZgMF9wzQsZ5huSOcx88AD5xUrrJ
XdJK0mEQx7jP9HZ7vb2jw/7O9k/ouvFHYaFJRNLnS0QZFa6SpnqwE5rdmZwxpqroyltbUuagCk7T
6s7jceKPgsbGurdkqHwyjSRTQjbom9A/Mr0iVxwKvMz4RS5ZlpG1nYc2ktrovnJevgDWVlNzVsor
lGPSnxySU8zOm56lSTlThoQhdGAZDppOCcqbSv+IeRXtKrUq/6cS7ELdYPtnnReb52onZ531ra1z
rzaT5LyH+qVWNSGSRt+nj40rFgZJu+Hk72DWfaDahG2NLLoSi6ei2b6rN2amtajOOKBpNVKTuvBa
eGzPrAKEKM5hdelAZNWvD85koXMm7NU1kaabSj9OjcvKb13jIp3ZYqY5U+5wJN7jzTJuOQ0BStf1
rMCy8qyfLqByzYMj35LdRFSZKmOSxPIunkx1fuhLyQw9YfXb13LJseMr65rOVgU7eaRXloOHoDJo
HK9pyZYKziDZenTPUeQyuYF2iQs1ypwxStiOFcR8U9UbidWUGtVjXRL8cVAFS/kPzo+PH+NwFAYO
OpmrwfocvLOCEwQZsdD2N8IAdVPYpwg/jx8FCrGrMxcZDpzbul0lgladfT2umNdMN8CwBnsUYQt7
ZcxDYXKuZ5nlQpyJ6cfJp4czV+pqYSho8hXr1CBPHHkba6OkZyzSYTAOsi2YLyn617MtZjmPYi7P
Mqyey3nV+DGW4su7pLNO5fJ95pX7DMuhUoWxf/QDHKX2j17/GfqXoQJb+9HgGr6zr2+29/ZNd1au
WCBkknEIL3uw/VdZfktpvd/bfX10uIOvv2m3M+GXxM8BHKlJZ9BR7OMVtpEdHrIGlTMD6RK7zhmd
Zh3aOBTAhVVO0zk799j03TorDgosefAyAw+lhTOojZRDHZlsA8+XIyYef9d1DCRo48RSyigLx2P2
LMw4VD6qNRxdL9hsaxbNGEpIPaUaTGwPBo9/SzT3sI4IcMosuFlkVAqR6uyH0/mHT/WkVLZV9YZC
3BZj9NiyCHe7Jz/unlCoFCYEaQIBct7pTW6bhXd5OUiaSDVYnDz0m15lYy6PzcfKsDiEXs5Yx3DV
m1lcyWiAeCyeeYaDGpNKxoh1w1uNt35DfPXmrH0uzbDI7n1VaknxG3vnaO861oPbHxxz7M4smKfO
4/9O48C5QWu+bx3YyKYBnLKAKmnzY2Z+1vYG2HNXA9BaznC+0+z+yQUPG/LsMKtiJ5SqK2hqkx/N
yThCBlJtxfNp48xFyhdatZU99FEe+DPctPpQYTZPu0x1kAYf5CP3Rt3QjblCoiz4gEdO+kPiZp5c
aIZmmvS6tv7HlsvntSPnMJwV+yTOnoSDEA+PLJARLjIc+8UdWWXoL+mVpwkDUFXs71bgrWJ3fTCF
LQo21ob/WxN2Rn3yeByFccJci8udR6mExTUUJwjXGJmR5bFKn7r0p5CGUdMYmqah5lYRToNFR6wP
1B+PP2GYwqKL85ianl0SAtLM9ZnygvtxM/0nnL3JU5qp4qptfBh8JeY8TJc4cu+x5APqD1v3EYms
sxAAf2jd5w3jNtH4bDElI4feplXE8diVigQ8RwkuBlLwKfsvR1vxdgHDgtIPfawsYtdmWyCdw+lb
vk2V2PWuRRNq7KD+ZeZMLXSemd6Fb7JuR2u1ZJPTms5gp3nMxdrMdCwipEMu2KZSBPUpTwQEqxYB
grE7VUD8Jw8Xqxb1grcQWi9k6SA7whVbvxuqW9yTFn1P6zS9yuF4+/QtK/KQJ47Nz0ccmyXEsVlN
HJvPRhybKnE8Bx1sqnTwLFO+WT7lmwtN+aZlynn8FmaYIE5XySYw18LhKxGjAVgojKE7Rhy42rVE
JdbjzSI93jypRxbkxuh4Nr+QHedmRW+AnT1aUAM9/oT0LT3/fp7yw0X2JlZ0rqwjdLyZX4D4+nPy
NX1s4gdN0wD4bCI+6IuYpLvpoM+TRzTUCAJKsgPHmuyAO40qhzXVNVSL7m31RkeLftkHc0oYPn5M
SI2DzlQNPV4+yP4p2iWzHlDUDtHfnM7esvkzl/J+wKHeH1P2Dy3jgoijxUpesEvMOvHU8S4cZfAs
nYO1qaLOW+yrpXrma+LHlzek0JYDUzxImSlTlwqhPRCam+Njm+ntqHtmcsFfm6oy4xjIL8Jy+s8U
TtRBseNqnD+kYH94n4aniq7y7XjveJfeB3Gsvu+d7hy9O20WnqRE1/kjzdrLNoh8V8HgmhlYVLYB
5NO9/+qr7OyOBCcO7odHx9uwRWMQpzX3warKi1vsAdVmiGbovhHzAxR3tz5bwUBgnfNCR1zjatA0
nGc3kYG2SIVxw/Z8MJ86zHIciT8x1koaR3NYJ1JAJtPE/jS4VdMT0P290M1chWiBHauBPMigEiMJ
u3hXbje2r2OznzPEf6mc0HJ0NLsdkjh9CwI5XWp65YTIsfrn4K4s4pG1q8t4hl1dxs/eVTiyq7/X
mJL0ZjaVFnBMTyoMWLvfOxTd1llDbSm+0XXfFasy8+izTai0Y+k+63SuvdBP3IuPHAHTRy5dk542
er5cCH9y2PpiENfnd0kaTAj3Db14plXXM0kUR09hKjWgqAAdUsnXv10Z80rJYUSGO8y+K0bf+zgC
7kzmoRQgOKbY2ELBiSHlLFF0SpaPxYjoGzz07Ut/c0TG498mgUMmLg/sABzgzvvL43/ooXDyi8Cu
uSlZYyXwUJzM54IntqnPsEE4TNDWO6F/yfuWtma+Y2OR88KdpP62xt7LXStzeVT3kDq0MnJfi2xU
6DlYMGmYdyhJKMRjx7lnuxJAhLvS8rIUIIVL58yGnMEVLQKKfBhOUZnIrZ4eOvdieTyQ4FmAhRKk
1UTOrBg51rkcBmOaxVhOnAW2nd0f834NpeCJGqpw4VVO04FqlFd7pmblM6VyG87JWFjhvjhLiU2E
G+ZRSCDOxSgnGrD9ubqXD66IlcMfHoOG1SAeftUKE+L3DU+7VqeGopg3SC1mM6P1Qo6RfHuBjWJ4
EQCYjW/a5FMK39fYkwoe/jnrrG+e62I8/8KuwOejUfgB3qwVbnNMju0PL4ouoRfchSUcBdfQObmC
A5CQd7bGkGVTmtd+PQFDa1V3EuVzkw08u9EWdeymMAIcZW0Rer8W+DXnAfgATsXDPSv44J51NtbP
BT0iISaSEmeAydTYVKVdVN3d9e+5sSIbym2n+JaIpM/PS+wtHbBoVkoY1afw1cV5l8FaBQ/L2Gwh
M51EbGN891sxUyP2QtWGfUD/HirbNp6tE9y7pxHdPFdu3/YtXEJYc6Oq3snLtom9jP8Pg4wUxXaB
gc75TlFjI/8sm3nVHC+wp1fv6xV7eyUhLrx9197ClZlYbM8GZtfnnJMO84z3CQUBxppcslwx/zzE
4Hjw7zr/9x/oMoo15ZXyF/+SXQjvKjV+gzUs5BGTLXYWO6AY56nC7dASX6DPzaPGaPehHufotMfo
sGDLEZZiWL6gD2WTLRqktQ4p7rpOgYhKrhAIHts9csS+tKBerXoh1Dl7fJ4laJNhs9yK8liz6qhp
dledCa7Ox/+gACiwHhMzqfDTwqCEUxRNuPDHpWXu+dd0vvrq+la6nDHzLelpeA5yK9qUNa5vWxj/
RgjHNz4ryMupxcjCWBZM3o9JilKNy1U5tHG/3HSWuXgOvXsPmbW48uls+fvlc+crMvGiYlCO677n
OdtL6JPc1vToKVCwNQbii6PbcCjjYih4SfpwOMiiXRlYEu/5McOU68i1LUFXIy5bseHhDCopoicg
WVJ+pKGPLrE+Jv2dJtxr91+xx39tUXP7j3+7Ubk0CnEDH+otP35ERuR8S/umj6aUaAyH5r/jMWU9
aKB9a5CmURhk4SmFMy9xC4rrhPZFnGOg+SeuSk8rGg6TLAAUGiFR2DHO2PGxhf9syonOLMak4bVu
QyauvPitC2Ut6LPrGv1yTETR3kBbrNw1uvi6qX/dVL7mbMlgCtS4RDlLH/yOZzueSiRvOjKgkRvr
yG5lpZONjoSu8rOpevl3LXlDhANNlEZA8l2X8pcCUyKaoUruLf0eJ901aG0adl0luVWBOxBeCRvl
gABm9Mrl1iN4XTaCKaEHTGfTdSkFi7VBSRpd+cRMM7o85aqbN9FRaEyYVDYGfJUZ1uMUFkyZHwTk
v+78KFnASudHK1drftq/h/nhGXo+3/wo+X+fY35YMmBtitQeiifINBASI/f4ZMmEbWy+eN4fNlWL
T5SSyfi554plc/vsEybzLH+OVWUkal582hgS9LkTae7YBGrvrO3LuVXm0Uz1rE+nzA/9WeZ0/beZ
1PXfYlbXP2Fa123zum6b2PWnzex6wdSuf7653bDMLRe8UGw6k1Zj55+NBPI7ZIlZoZ0GWPoohQLS
geDFbUYCrBOaYnq0m6sbc7thm9uNBbhvLkV4fm5Vm76cCkHo1NlUkNEcniHFtS97TaZv8jVZnskv
zIbt/LOQzmYp6Wz+3Uln8+9JOps20tl8GulsFpDOZk3S2bSTzmYh6Wx+btLZspDOvEk62DJ7m1yd
EnsEaK0YdDq7SuChLOm4vN9il9uy7HK5zOKfTrT5Hov3PAt0Jjlv2ch562m73FYBOW/VIee5QsMz
nXDLkpo/67lRSSn7+QSjfM7wzyEZ5dKMLyIa6ajwLIdLI/9ubWrJ5yrn5JJPcv58M8sylOZn9NcZ
aaHUQETr+V7JSTVkOjDmb9hwebLZAaVVRQQ12OGaMsrYnYrqk88naCBKMrZayEhkblXIaD402I3a
VWGTREUaUEgw8P+CXGRPSBKEzMK2rCdcqp/FDvsVHXsA3j6xrK6ast7urvhUylHSLednVcbX7NYz
OrE2QFE4a1Ch1YxAdJOxzkzlXHOLzJpgt1Z2+lcMG9f/nvSdyzRbbxMlNfKz0bUruaCWjbtKB1pI
3OhkxzrpkuZbENFsfoHhBKUOvLhZuYnmCaIrHp53YciM4J3fNb2UZIeut61+LspRMqo/C93clNDN
M8x8YvGUrUqgoebLgDYf3CoPVkpFmN00kW+HyrN0EGx32+JiW7+sksCK+DqJnrREjFrtELDSqR24
JW8zJ0K3YNN2+zi8bjbiphjBTuT7M5YV585lQS0mRpD4Wzl/QzPIqIiSQuuGRV1Wb+fZVoH9Ugg9
8r+jaA1KeBeemM8eCaaghmoZkBXh0WbylgHuBQspokS9JLjyBfkHV3O55u3K2KNxOGBMsA8YwIhA
TUdNWMLjvlFGITXc6zwXQ2h+Jjs8lzhaEEFV2ClCzRxz3uN8Udc6hogRq8AVVtPwpa9io6RAYuat
IBFmT6U0P3PVQtQKRo9SX8qhErIL22HJnbABVo4MgaiAyPs3z2VDzHKdYnRwvRil96Co4VpBOqxA
yfc8G6D4Qyn6vnPazN6kLaaeoo5fzSf+lK07mYcVP0gCYSDZilF3ntG6uzem9+iFxFuYDVIGK1Zn
CQ5pSKscYISy3WpjlDMWtQBfGuAKzw7FM50WQBT3N9ubupVCdXRjztWwvMnPxAZcFmCsNCsRbFPu
a5HHjxyy/FwW85iS3zKhHkMU7/1QFlBGLUdWjxgPRTox0sFhlRFl65eE8huxGuhu3uvv7/VOq1un
skWNE55aaNkiQwP042AS3QR9/diSSAcexdBX8/oURleynD1ilRYEJBexxhyeIX9RcJpsA7TF1KBo
DBXNiLB+iRFpQ8Tl+x+uPehGIFLIYfilDWKd9JucNKe2kZd6N2mjEvsg/tB7ZxEqchOvRbvNB+Yo
CkhhBKZg4X7oX73Xwsi3SgEtWEUO55XTzOjemJtsBFqhglEMRhjgGtcGix450mHEDFzIKUaXfK+C
37AU7g0XUD0JHRZixdnSQxWJkZNObV/sJcQDz2ZZaCfjI5rKing6klLO8/lVVHjphVsGLJVo0ubv
2Y8zsxqkSa1QpK6ZiNNVRIGcqX0i9dGMDeeTWQPGCgIsGjKjVr27/ixUyInmKfF7ybLszr8MWFMl
UXyVkL0sSitL+smzSIJQEsUihnIW4lWV2kizwu3NstyL9JZr48z4YlmGTJ4dXHEIKokqfjifPH6M
I3Kqf/w4fvzIepY5Mxsv0SJzbcsZXIWjESpgOM3xQPA6gCJGFQ/6no+CRrWEXKlm+saY49XARhMF
MnRZjSkMHAet6bTghL7iBMkMJr3pbGpR0DHnkADenoSVhXI18w57ypkiIdliMgOxos/fNOxtsVoy
j3bXmoebykzm4zSEU99NOECEromUlUrKTaUEYreN04+pNeKGxwLFoeuSm8Zz+nzH0oyiTKAKU6x+
n9jDeNyX5oxKlmCzROlU5tvT55USteYKVU9yvt1syimfq5+msBvO5Vyq2XIlovUcukpSaPU9X0rs
xMztI6GF+ulfeWp2tn4x/JE08Gev9LM2O4aJ0rkgpgzALH5pdY7bjUzqzKK+KqEzXMNxJXdoK4uG
ajniPQ0gHmxWAYZPAsUq4ZFfxbxIjMda4LqLcDikqMZno3yqTbJiFfsnb0gLfCEbqDUAruhpJB7F
yoW9OorD5PEjvWGOZOrwOo7rfF0egoLytZMtt5Y7dOxfBGMtd6iAU1FUofvBLONMuKWQlXmjUENB
wk9RrZwaHQmDCiMpDIyn79i3Wlnk931kfhivBZ1gKdsO0iJzqhkvU8fSnTlDX6MSe5Qy2jJYcqlB
acNTSAsP/yqXlgRGH1SqYqw4hX/GjENT9Gj1RM5T34nTNj9Yq5gz2vjO9HCSRbCDnP9TCTLfTbnE
xxEZivM1BXUGSIN4GHK3xvlUQacsxjJI5wVEwgNXA0jFA6JRAvqdMazaQP8zQaxxIpx9gKbGGqGF
7t4z8JY18JZV8B6cg0h6EyTOqnOvQ8u+h8ksmqLjlmrhS0kHR5eJPtdKKkJNr0JCThAMiU9V5AhW
aUL2gsoMXEoc40YeQ8I5b/87WaneSqPr6VyK40RfWBL7QR30Z6g34FzO4HxAbAtIUe+tBo0W2oMs
brR2nicxuNSJgrU15I7H1c7knfaL4UN2yLD4wujZUFzND4e0GyZKGtzumDm5ZGlDbgi/fYSumZd7
oMxs1r+B9ii/SJY7Ln/voeaJYLt8UxI2z99LSrOmJhUCRGMfWtZkl6YmxOaUEvkcKfS/5eUm8oWA
4jcvT6PbZY/er9G/bVbm1XZv7/WyyKziGvc3DTmVBqYK0cNHrQxVh1Yfa9koPZ2eiJp03yZFo0L3
Ft1n8XOqSAzz3EpHJSCTVe/PPMFoPBiNrCni+0QxEF4jAa424LwNpoQxtYGQLmdCoGd3RDyXIDUl
MuAUX2XREIW3VWVCA3k3lftMseai6yZ/YEGPtfhzTLUtsxK5ymnaldMzcgGX9xyPD3L6uvfLTe47
Jzn0gyS+7n22lbhLJhfkM9695w8P/LR+T3+M8Bz3Iiwku5sWLB5e8CcMHceGCu/koF0xapBQ5Pt5
+qDH/qdhDSJ+HcX4jKo4UDLlWdkvJyA6dJRrzj3tApHf1RWkmqy8IuSN2kkcox965xVZBWq3WdFO
+ZqzZ66ytzSIMb1ZHODduYRprrbJVhe+c2WqIb6Mkvdj2K03WkURi/IshRHAkKnZ9TtdmhCcqayh
CdszY3PFKynG+VWVYjRGggmvomvzXWvaCw6M0ETHZ2atcy/XG2kmDJNM1bTE6EgxO+KAiTe58Sin
ZlHGov+16dRhmYzHzxQqRhql2Bm4lLehx5rQWe7+M8sXZgLQkBOpYdYrSA8zs6f0mBXTei5havUS
nOVJeJaDpOjuCHcrjca8p24RCt90WTxFweBwp6Atg20WRF3L9GIZNgY+19173FZxbXkVTJ+4OQ9c
KpzFO5kUwdW0HcVGgL3xsi2CzzTWk70a2fsW3zjms6Fv3zgseufn3j5GYTBWvaZnfuxPlN/A/IFc
hyKRuhrVSHyiLfdO+wTHgHkcpnd9XkZ+lOl4WSrekB13s3VWrJ626jMXU0/XVFErR0+GHcE+CRBY
St63HE3iQ5Z6E4fGqCY/trLLgdLRVVwRlAzr1HI3UDw8ttYs41MMRnGAUv8gxkjAs7eXF5aRG/1I
kc7WlUXfrmS7ZirWfA8wNLsSXihln6B5t0DOWrPBDQBok4YAfcHtQHI2R0xdYUTKNBeaDLEiN8H8
olLDWur3DQugSKv3TIhS2yxFF5vV7KxoAdxPc4tGq1G2dvxUKJgbLiVUQ/ivgjml1623hKALprPh
ZiJVq0iFzTZ0PzNEslzd5Ic/rHXlU4aEYcElTzish4Liq51iLOTq2FCBEOQy2bMrnkomohUv5iT1
LpQ8cQmE7mDZnaEM/IdIlFVVbbZ6LXabmyZN752bmWFqvR8wsmXipA3TWvO0g1GshqrKPruC24b/
Vg4OVv7pn1S1uz7cIaXDHJGSyf3yp5UvJytfImVxQxmEzPkTsBBu7GUt7nz5tvPlQefLnrCvHWu4
84dDGOwdqmzFumQGkPzCUi95RSvWUlRhDspqq8EmVF6cYyGMQXhaqMy+fZaKjFPZEEhP15pGt/o6
FO39ySijT27Wa3FL9RCqt5sLgcn9aKk6163b2jWMrwuVTNUS1kVMnJQltrSwEMGzBUx/gt0KI+uL
3985Gy+22k/u8SqCf5iPmBlABNcBoVwg/2sKWw/Sfuo3sO+uACKrlzdDL8Qw0bEVxZzCnxnHy2yH
q8Axg0pBMnvxnfPyjy/aT+7zqVimzrsSjCIexdoo5FM6O+iKNc0YVmFdk2kh21V6tVoKG9tRxgas
B4SsNZ25K72AtGjnKnY5UZ66asuJqskRg75TQxOcn3FKbBCgsigchQO20Tz+B96mjNHrLBZRqzUM
iFNnXvk3ct8d72yf7nLFX2/31FGiqDFA4WivKQRZ27YkpTy77vYvc4xCrsaMZdkm/SSJBiFeQTaY
kxzlJhFlho8fh/QRLQjQENS/hF+SKAwZneIyq7PRUa8WkiJ91YQuXKTe7MkKWSVNLU8Mr15uFKgd
VdUjs3VnCXcNNV0yZwWkLu/crsujpqSEXaY1FMbE0DI8wb8YzzoIpnU1gFC0BdyhkcwNc8H0KoiT
T9ENbh/uCGx/oaoKqy++HYBGUaiUqBMZlDXHaotiCcNGvBUFYq5qT6dcyy41QL7crnN+lrNdfjRc
y/uXlocxZuw75Z4JK/uoDJyfV87CM8eaVXDFOSyenKT2ttQD14gkqzJ3M5qs0eVTIsuWorYoymwd
jD4jVp/7hnUwEl5ABa2+Pnp3eNr4ynMGT+Kr1BNgj4eSoc8wjUUXuhIcW3JscZFg7MZKENdStbii
Fbaoxdm2qN6Yck+H5e6yh2mlMuM0sYEupBsXinEYvFBTo8E8gZP0GTLoztqPB1ddt1It/Z7y2YhZ
mre+AuSbU5absBs+ZTctMWnzFozf2e5pHmE2ghaN/3By9O4Yjcdfb582gG2e7h1Sl9v7u73Xuw0k
2703jZsW7cnLaFUhX2G8AHqzjE6uy57Vb3URmMmdbMmszBbA3Dk62dk9cV795GB5ZwfAE4FQbbLE
+5wgkJPg2N0LV+OjJdAYGROfMkNbJJh72YXl3LYKmigk6J53TSFYJMbtIoeBNFHskW8lRNwWU3mx
45TWyGzXswo/5/e3rIkvump1VJ1V9GCYEhmdVeQ7wmTNQgTW1hx8EB4HDH1kVtoY8Aa5jDYouB7G
2B9di3XIkoh0wvcgXgLfSBXhkv1uOe/f+priiTjvdo7dXB2Lx72oxtIMfu30AEM7h718XesmKmpj
HPeSuhSWkuaLUGAL4ClaOqIPjuHjSM42Wk19h39KQxiKhlphmIc3eshX0dDB6aGz1W4fRHVaaBe1
AG0rLdgulovH8Aa/llVdL6/rrJfW3qiovVFae7Oi9qazU1p/q6L+lmMhqKI4SyrGy2c+V2dEle5x
Kh9gprA8TaucX2BBbpsrJbCsBlWuOXyp9Jv7Du80D3RM9umqm7a4vJbbtozIK6JAiL2KqQ5r7+os
Unq2r9/gvj5vsftG2PGoWW70NW/RLa14iz+WqrbS/d03p84/He0dZrvkobGz8u12rbsmtkvzBjuH
VoT6awCbDn5s6wdp0FTZZDm8TbQb9RGH+erwVtbm8Ba2kImk35ZpTWQtKSrcSFGhUFCgwPJcXfKb
iwwDSwyJQeZA0TW3vry0oO+uVz4qvFzhlZFtcNdibyNIrgGSskMO7fqKEYh4lMKHpFD8MeF7Pu6y
8IcBX36IcvWAMKQKmYZ09RhRhN5Mr9LkyZi93DFUl0dg6HaJo0rqGFikDpnU4USYnS+epeH38z9i
dGUeSTzEAF3Qxfr1X+ZBoDvhxtwBl/Fo9R4QmwkTQxnMsUv5JISvkJZ8wmjdv6UjXe76EP4tsgCB
T9b8YMV9Wq8k6CZrqHpYJ/qVY/nlg6x+NhOAZi7JBD3zt28yjMpC55aYH7ItqGdBEvts4kkBgJ7O
Va22pTa5eWeBDPDlAtOWebwpxpwj5n6tN0W+bPCemvmpv72/t93b7XVyQQ2u84XORucdm1Lo2vCN
s6t++Eex3K/VCyoNKBgbSSCj0maN5kYa9xDooOAMNpwxoUO/eZc+OJTYioitU2cxZdt3nZXzJHrM
kw21b4QGKLgGMViIedlmW7b6yEZMTLG4rd674tHtYAsP2ixgvSyyB2d7E3+WcTqu1ZH9umTpCMfy
kDKM0f5G2xu9lL8U1aDhSkfl9Fd0IdC21yA3MFaNIsiMgM+kDb0JUYa14zWdDcWSUvPuos7VF7mu
TR+tTqaVUB23jFrKHRtVUH4jkjKHIN5e9ltFVOb422ExmRDN8t25Oihz0+mU7FpcbOLVhQ7OtPJF
JUwifZMzP+0C+2Egklk4vbT7C8zsTliGvrbAzlgBoft9JqAK8RQzr2clbH4FectjvoAEzEWrqPBw
ogmzOEqKqJZvjjm3TbgrABcJle03DSZCjJ14mjZsYb22qWmmwwF0rwsZ4tSgM+a5DMhmXIANnk8b
XqwJV7HRYqrpxn1uP3KVG6tMnyztqoemVTXnQeIDs/PNi9Y5DVxWxfziCeldX5NacbzNsnQirVo7
zGpzaI/yBR0oEb30svlQX5Z+NLYjaqr3/Xg8YLHQOnqovKGtOU352kFq0HhXX2jzeUcKFzNaeygz
bdHm3Zhmuu9RgXajeHblT91mDrp2yblJnYC2ieW2QkeosBCkw5ctY0Z91VBcGY5yGsJxFBx+LXrZ
Al/0zpIeGoI3yBlit4hLs+1XOBkB8oAPIYcaKC59vA28hVQYEke1J2+lMidryjw4aVCsOzvBZq2L
TiUC1P0x35A2dxWNKc7cNVzylSqXOAKldjZC+pJFoMtGvEr+/BiDbkPM3MQPpwCLWgcEhgYFqpP9
rIh2SdjInPwvL7IAdpIJL+Z0nkHA61DvzayVFRPdXs7nXO9/0egRaJvWHwej1DBbxXas9ktqBQwv
0aK17QGkutkhf49/7xJbnM4Fg3QWjmCB6CKfQ8AVtNAskGT5k9KCHouho6/LXE8qkZLkl/0slHsF
fTRtIq7xxiIOyz60/qhBpTDnUYJFo6WvXNvN7Dvj6Qkvwd8iuegVisRr6zZHNKhCKYky1w6OmD81
bUJ3LgpPueDN3yjHOOXEJT4qSNLOAkU76UN2KsO4VlfZzjHwB1cB979SBWEWZEKNIGZGU2SBUXJn
5HrGFaIrUxC1yeJWs6VcDE1L/MeaIVxkMFuvwHOXWwFmMKMlYH4pdr9vmqQPJw51fEsFploIRm5T
Egu8SaKdUsZccKyAetQqCy9QrEUjB2It1JxsMw4GGG+/2OtPMLKcobvkcFVB5kTBhnioF71tqEZO
ypwKNtDuc2NdDdeG7MEe382TdqHMhzTvCSddmYUyH/5YMxHIyJ3svef8yXlZOQ4tW7gaB8oINwe8
aDKfuBZPc0VioQiDpNXQxyCd4JBcmIBQGZ2hNCwPuddlGP8h8jL9koTnT2qIovrN2cZoyD2Kl5iy
M2WDe9rQuM04NGmJhpPXo0mY6oxzkbYzkaNUZZn3GpIyoFfXPcjuRlLiLvR8TkD5leuq6v4K7x+L
4j53qWD1ICHvEZC0GalstOteMRSNiwUpKx0MzUPmOFLoNFK3iwJfhuKgktLHMHMVsWvi9AgWi8VA
ynZIycWbkqv2r/zkqulo0i0/h4jYJlo0I52g68YjKoovxGAhGDKuLdl0UxGyM9FWhhmSEWSTBgdL
XQVxedQg+/4rgnjsTdPgEq0wjWgedd0evmGx3TLK8G+CAcYTnMLmSMJvgL4Dvzz+h1vX8LVQNrMb
vpqA5mPsiAa5OQebipHckUT8nMuLB5UcullksHphddjMdO/5g92utED/zBaNfmkxexYkFYWvgAbO
MsHinEBiP7QQ70Gix2IwRTJNZq+MymCO+jPJ6Tb5vC5BY+D7E4WVmrHvmdVwUzWmaSo3cmXO/rnd
4X0deUkXlqp3CXWg3y4u8wgJShcpnqlha7gDzott3mHvMydoVcqqgdpJqZhmhkV8BowegFhVLlMJ
me2JmK3XgRltQOFnFvxOMvxmCoIFAiSoWoVniY4gG6wOjWAInJboCM8kw5a42Jeg1rZnS+AVedYS
1mBBgZifCSvF4lpUVuwpX0xk5R6eBdKz5XyQeVYvKlHbfLKfYU1zsdeCAfTTtWqho1v9uryG43sN
r/dil3fuSsVdh/Pe2bpn9lNcc0tmD0vMboeF8SBsIdhY+SL9hoYc0mTcmkqM+gxTVWuUKzNsIX/U
Y4MNPaYsf6vqvTLMwL9/V/diVS9X4mKsKxcXcjO27x48UnC93YIyso7wtpRuMCPaLUYjlW6KA7wl
QZLQdsgNLqJx0F0W41kmS2LNCCMvPxaELfxc4mmBdbFhsiSym3FneKCjjnpvawjvvEiBr5xyAqLg
4wpNPL/PXHZPzAPYlZ4ZjNwhs5ilShQZRpIuJQb/P+0UoeiracvILuK4m/7eASbD3D487TiwymHV
J/PZLAYu7PziT6A/zYH/x+NDZwBbFfrnw8qEb9mBvFURVLSO2VLZivnsS7IU6vIZLVjXZSoDg2QN
lQFG51W6eBAzIO0ZBPnCYspR8gKOpkofqi0cBWNUbnAlaEuGURDrUEIzFJeBOZi8h4IbFzYgiU/9
bK/cyhWkAYFf8zFZX1UkDaJ/UUaK8/c1chKU66VurEVzZP2w9eOeL+mBssVHaR3JD/BxkkoPiwTZ
m0ykmLDjyf1Dma7GoqGcLayiFBSTi9iuTbaMd6mY8cgsmfn8ulpO3WZhHmw1CzV7ukNzd5bgvSmi
cJDNkqoTra0Czf1vmW37y3b1qDROQNjUZzPGZT78qA4RzWzmvNpUXxh+J9aPiLWyRrPwvU3zNSLT
+powW9Yo83HRamY+rcpLnlqWnfYoiKB5n1sQeUtNFzErizA/s8eCr5+ApOh2f8av98XcUsXK2+Ci
0Owz6x5sjTEuOlyE1RSkIs4t8nrWv2JfYqi3CBmzss0oa5RxUdY2Zmhz73nQXzGIZe/hP//n/7JE
A87d+o+EKS+LHXy2HA6Xz62x5gvSRnnYqNx7FkKr3Oz4SDpZJl89vII19nxROGHG5/mq42+9XHDh
fCn2RW6BGBTYmMb+MEj9cKwzZW4oXWlT/mlUYxOSCk1EGxlMhiVGNb0tkhCW5+7JibOTfE7mYttx
kVJZ9fssz0DLcwZxEVhm3ioO9fwcJugarE87AVSCzwWVZ0tRoPoXmINSXArMRBmd+j6oBVk85noO
j3JDYmX5T6qX/YPqlnnw+DGNUdmROMldkj7+DQ5E/+jwUDG/F0/NpX7vdPu0198/ev1nwFV6Bdx7
CKuztR/RTtY/3D3tH5/s/ggf711EAw9MGX/gBt0pPUirucFs3k+m/iy5ilKhHszyj7qrGG5oFXfV
XA5Skfl31EIYMPWtzPzrna11GDnc+GOiQtSpfmBE+IF78qU8a2vIHJ6x5NkGJlBq0OPmudDT4U/P
+c7Z5Ap+bcLRfJoKNKkhdVjhdBQ1lMge5Db/+vgdu3EFcQLvyNqtttgawwHdRbR5UlHSBWfh3UCw
6ePLJj2hHMB1k81MQ6mJ7zksAkwIkjWZq5p6eWR1TEReoSZZtjsm4nGDA6paILM0dQJuq2lyLrEz
NEGx3xr5kdvD8tRCUe1sztdNp990bkRqaSSYkPKMuh1LWulrKHctUPMtVbvJOfVqbp4USIKogp14
rdAJsrnJhx0by1Z4RK4oLmhEkNbXXUt8NqUdoA/n4O2vBa1Y45xK8mHEjAbw+AhSHF373hRMVHWs
01zmlaKxw3TT4MJhAdySHCuwyCizrBVOUDdLz0PsNQi8wqDUbhVPNIP7D/7VDMTjQFhyY2903BK0
gWJu0kKuxfQY9HFNqc0L9mUrdSsiPcyD6eCuP7n6NXMOJSpZI4cIIh7GWg2Tamx2nviXQcNmKE0M
TtmPjLi8a8CR11D3rG8xeiG8dUrGQTBDt5GXxsd1aGG9pAW6zUzXnRXoTDNHSzFidtvquS/4vWqI
oruu4PForU2P9Adkowa0uOI0QuwqXPM8ZxX68DxEYJUtZtYrx+kkmETxnb45kbMj1wxpKFa3BXUr
gRpsK9HHyHhmHJASqoptiv0bi4t92zRFpzL5FQndn12f86tSKnPWPhc5P1HFfP3KWfmO5eiru5CE
GxO0zST7g2Byiu/I8FVs2YFR4g28ygr4N3CiMkps4zs6TzSpAVbyYj4asQimsuwr9iprjTQMQ7XI
a3qTlZizqAjc74iNYIVBwaPH3MLhPDeyHrw1hkYFzfFhOX2AVEzvVeliJWumyGWHCgIXoL9MQOb5
eFD/izXhF/5BJw2JuQ4bk8JVOP5Q+cueULxm2OlwxCmlZ0E8YEJ55loGa4hBjVTTFryIvVKZUeb1
czWf+FMEb5L2ibSoHTyNs3ym+e/0XvNJEUOyFGbTphTOMIv5g+SPJv/CUSefxXuORPlstmgiI5vT
VXUyNbQo73O4yb5ZBpV99FS4i0oyhOqbwDBMrhm7Qn2iqqDH36SbSClOUWPvEDaD/f3+zt4Jhd9N
WvipFSbDMFY/cksdd9VmC0+8C6rimeNmlFCnSmgVvpaAZY0Au0n4awCYol8XYzgCZcIKX0y2gjTT
avJIXE5iCWE9k33rTtdMr9rhKu0FlpTRyicuiudcGEJSsK0LYidZ0Yd6O959AZbaGYbaGXrI01ji
w+KwrA/UbTuv3NzwxFttHPRS0vI0SG+j+FrbfeMPOPv4T0zGLin9266/GUOjq8PgxtyM0Xah44q4
L1ixZuRodhNDhg58F+fxVDqulDiMPFwyDAtK0uPIrdmTEAHIjqJABGA+PzG6HX4HB5gXFre0D3i0
0USBbwmX2tu18/xZJDVqvsSaqVnzm/Pa0viU9KIkVU4iwHw0DQdCcYezOoxup8qhv1iCncUBniGl
OqU1iGZ3un0VFjlzU/c8d/ZAKL7LvhtGZimFn7kFViNL6DEnZmJzRxG0ATiSJT+g0RfJnnqTbFRZ
nTirE1vqZKOSwQVw2U0xujJTFMUfhKYo/fBQJEuwWAEJW7PpBxk9IA4GN6KNmT+4DlKl1Ex5KQvO
1K1+htda/WQWsJgyjDfOyHMVxmn5iK+9ghZsvHGGebHdVbIb1Zu0lKbGRXnb2G3c9YOnIcNSJP6g
Qsz4GH0hfKCt3YcS9s1LmDs1KkWDAdnvahwuHSBJzYf4Lwj7IP+ECZNs21JnC5wsjdg1LdlNNVyo
hRjKeBy+gIHRlxe5Ty9sQUSy4H/Qu14FX1Br8PAi9wlaK7PUzHRrJB5YFGqkeAHeqWsoE0U1qS1l
GDxKHMBusGk2eIuKDTEJvAl5IjWXZ2m0SQiGnxQoMyJSio6tLNdgvVgWlZ8bTKsRMSUpsvn2mlus
t1GnOad3ykcaYbFuisZWFZ3OUIUQ8jqIK9zrhzMKhILPClDoWJ79UqUoxDCWl1Q9nyE/1wg6uUv6
xCYFI9clSPGVKcHUrZq15XpEEIq6ul1/i8FYyCWdUwxoMzEA3icEk0E6piiUV9Et/qWgypgsgBbG
Npkx7E7TID4FEAE3k9mB2MKo2AqZAbvlqQQG/gwDPvALyC6z+UmDD/IR2sYcA+ueYYEft1j2AVsk
RCyB1Ad/SZi/RJyxcNCwSaPpPMbS0KkiQ5Pclvi8rGS1Vp21frvdxv9vtRdWuXG0AhcGxjdMeFgg
1ovHEWx85FDJe9k+mmdgyjye8ENxzsaFPGQmpKtBOlhlnQ35X2JY4/DC9nqexLZPnhZiQByOeMfi
J12OD+kWHmF5aHEAeZqziloEvmfVe8mERfw3zwyrYwHPXFoC1wVJO0xWuBUug+W8+RSCJCgwQIqg
SSMILv0Mp7wnM24Dz6Ut4ZDRqqaXrh01VMv0cCihDDNYNRQXKReBsS0Vtl55ZnLn02sQwqYijjS7
e+xHNwhKIK33mUkvVxdSeMvgrslo9fTd4eEunLF33/RaGHUpUe+JYO6yehLRStBm0V5yQze4wzOX
IyExhVg6pBtkA7U8I53RxRm8PKdTeC5qRSDNyJPUkgictjgRbiTH8S6Af18r6Qh59lZ/etdI1Jps
OCy1AHZJx2lAl4iIz8OB4/11eT0tvaklnQ8zaXOyFvSAoNWAFTU3DC5jf6jSFWtQQqxTX+12C4g2
LxpkVfJLDm3FAZs4w4aKBN4CyyXC5Lf+HaQnbgCAZwA0iKN39HROGU+TAXtFT+emUY6IdCbMBzPq
7CCtmSqKnMm42C7ItqxOSu/F7Seolpu3ipA5a7DJe5kDjIW4dM8LGs+FgzRTqOQSqJjpU0QGlGZp
VELK14KWHWsa6A+ZXr6fGZQsGvPQtcc2ZHaRFQ3K3DG6iWVJaEW94Bfd5eWC/hkpi6gbBWh368R0
vMkFy8cQ+V0ZYV6lYm5T0+KOiGtkidWYtzKrSmevR5PpHJ0gUbOMKErwgLXmWps0Meha01iG7WLZ
Q8NX+yjZ5FnC1s1LwtZRljgaToGtDcedWCLY5ppRU0bgF2EUPZX7eWpIs6e0I8JT8csc1Pw+rSFe
1aaIRrXAWpP+bLE/a1tMNQ2ow5/+zWVl4CGqhmc9bIX/pWbE4QF4DnfWcClXoltL74gCaZSsxME4
8JPAonnkliLZgfb4ZPf09Kf+4fbBbtd2ss3gUDWOXdI4nq2dywQE7O+yu+yVbMpPujfXGI3Qp/dz
BpquWLlZWLFsKed0Kowhs0t3RtL5lkQZ9Wc+FJospv1WVUIqFeLFmPpbva9hnA83LfZkCSJ3cdef
sJir2c6hjo0ZpcHn++uOc3Mm9ka2kVyj2QzQSk58FCLhQw5NMiKA0KkZjCOL/riu3ZCxk03H3P0x
4QL3I0kQCWQaK142zHuHCAfC6a9pihHxlGQHWHVzVrnFid4oOZjNEY6vvlJMv7RLBdWY4cGozO7k
sZB2O2+UwoswLJNdiJkl+PUCFtJvGkxgM0UdQZbT2xnlydC/g448FIuVTRHnT+s4zBGLypd92JIf
RmkQTPVK9NHEAVeNdAyFiyJV6dpG9IsW5JpGROUys19JtA5h7m2Pwc7qocUKLLH+FIY7maV3zE+v
XF7TOCa3JEWrawIpivub7U0eClBL71LMqYqNcbl9IGr7uzJH4Bl3HDlX831lMYtYEdV7W0kdlgWD
5Qcx3Q1IfgV5PYizzEKw1jPMaWNrSjQ3HZ4JKJcIeZHweUX+EhU4yn3mFvRNRxjJIwJLEzIqVEa+
CZQ99p4P84FeWbwLxKuqBIyKQTCP56na/ktoDWt/8etBd0WVkXvjoKG4UZWErMlTcbW/aV7kFVbm
WZ/P72/6Wg0OYjHSh10qZ6YvkumNLgvS6clkzEqhzA9KKUip8vqzW7Ugf2dEL6xw7ayHvALXTpG/
rDrpMrmn84Gohg3hePwpKZNljmSnId3t7IFE+XRTj7qo1+fEOkZZkzHtzHWPRtNt2LO8cbwwvMew
Td4QT2J6RHtyQ0KEmLxPRYQ+4To6RB+Lo4MNpK83njTuRYsPuphrjl5qVXOLSWPhBV48mdNMUTxW
6byDkRMkjXbpgMjQkr2003GJ913eX6eG3L44C9fYI48SIMH0mqrTmFjdy/zNMjBwyhR3j//WYubM
rVnhv9JDqJMxD+k0JDKNMWvdQi+wujsBThsXOZikKffjhXaBGnKLlWrYQRdJJQvj320X5nl+cmiK
BdNHV3ghpgxXlnzLpdPNXXssKaI1rzs8dSTCWVZq0EcbeJJXUmj2L6WjRzTa1D9uKh+nCWyH0xv4
Z0badM70ubBccLI1HIQ7BJj+sqEdq0SeVhgmdIimGditC/3iM/buQvdMxwoP6nlOJGaFqpT2jncW
TmZo9AhvxN7levlqPI9pZV1WrqiB9botrBc2sUFNZAiDCTuTPxX1Mb2XCmROEvSSee2XZb4gv2rR
hC/a5V7V8j37ed6UVn/8PTyfFwC/mQN+swD4TRvwmwsBv1kA/GYB8JsVwG8ZwB+dbB/+sNt/s907
3epv7+ycZPBrnzCkSDnABIBeZ/v0rQa28fWn/aPtHbzM2n63X9o43uZH0/Edj3KhDs3INFtCmHpJ
zzju9lkobypKF/GcldzwMyC9My4qtUjg5O2B3mx4Wb6+tYG/8Vpo0AqTZOYPgoaS5+OGybOtFsU8
usndFGpSVxy0Jj6w3Ebs/vefh/drzY2Hxvedn1v82bvfePgH4K43Xq4ZVPO30VeCjO08fFrf2spy
ud0IPWDL8LJm4f+Vfs+2V/7FX/m1vfLNOfSd/WqtnH+lfPO+/7mV/Vw5v19vctg8PRaozrYrg3/m
99DBFZJ0UnCmpusgSQANuqcahTA9PAjGeD6BHff2KoiDfvJ+nNev4h0it+zUI+yVxOq/4ZbLStwq
aMazEY15Ga0Tn0V9aw/rNXLfQpUskvksmsfOPXT64MBKgJcPhk9I/zYG6kejCYBfNy9Q7LczXME2
jaP62nF/xghL7ehFu+3lw6nlQoKp4j0FBWMof5BJBe4l7vGQj4NuGr5sfIJlCkbA5FJ2xMjmVmx3
TcnmEI2t9EOqpobFfMLL7DuLIURiJ7tFU3CUb5dthU2Nh1b1QIXUbtTX1b2tG92t1+pvvaDD9aIe
dX7YNFhpcZ9QTO1Kq4V95RfhlR8HQwwgNAo/iBgx8NGfj1OSj/LLDxcFMs9rGRJOpvkEIrtnTT0o
qYCVlzwDsPKGNlDjDQ+u4tVa2diPubStYLhu6XLn2pCidkTu4vJGLFEQ82OtaoONX5iG59rg2DGn
BQda6LysMjHLrFZxsm3CYeAIKGyhMxdmY9mYJDkDS6PpLOFpOb5mHUghs9Mlf0ytkkxD/IMwSA7I
M6TbxR5CIANU/Eup0y1w6mzSQpW5WdTVVmZiGuum3+rDXr7W3HxJuzk2sODsvkvDcZjAzo8b1OeZ
YYpfw2eYFtoiM1w4l5l6Tp82diJ+wrQw7WfOQvl2aJ0SGcf0O2dt/SUtaRgTRVi4HbKfsfi52Ixo
IU4/05Rg42JKEN7nmhFs1zIj0MUTJoTF38p7xjIOafp+IN/l3zzniy5w2DzaZ0IOFAULZ5Ysa19s
bW28WGzyjjl0ct7SOJo54whtIJ9n4qh9OXfj55gzatI2beMnzZrYo3Thhskauq6h6Zi/lYPoBp16
vapWNo1WNvVWNo1WODfl8NdKlGIL0QsLFDcNW6jev9cdXz5CLJ3lED1Nl1EVH3W1jo8VJNUtq8Jl
TaFDM5R7DwX5JHjALSNErBpta9EYlL+3sFw8y+lvFJKLBeCSwWVRk37+W4XfeqJ2up5mWsBfCzul
A2AkmJlbozMoWcTkNQas6Bn7fK6K3Dw+ZZaXoCiJgmhC5D/XGtFs7rI0IpMsjQjJCSXJRTAA9HsZ
kl5UZwH7Mlvg8bAvko7MiTZkP+dGSoz6YR+ZGdLkokZ6Wx59QuWwsnbOO4UHvn6Pl5XtutoUnoAk
HNNh9vEjghTEwzBlepW5mqqIF3Etlu0wxDMjjSlFvWIArTBE4r4vwF8QvgyI4eNHFF40MASpKH2z
CN/vRXBdNhWLpsL9fWdjs6dL0QaLwtswFQl5v9M+8re1Ot9X++UzAGwC23KG82x2LHOimQd1C/C5
JH0AbDkqhFKywcO+/Rb5LspzAoKIQvnZPkPqOLOHgsxxRQk15vmMGrn8GTwHLEL3LPk0aA3USadh
I0/WwN+FRP1U2LoR0ni47X56NxMmbywJXyVR8zHYEn+QBok5/rDGmHNOYQ3ny7edLw86X/aM4J/U
ceeZMl7IaONcqFSiAFMUbXr7lDDAXMgtiwwrYgwrUWELsh/UkXDpwBVP/p+Q++lCribgFsqqzxsu
tvAshvBI1QOfZJHLV+wGtHKliSqavfTeHR+f7B3snrj1eMZr1rBIbvp+HlLmmwRKh8A9fsXEENM5
CMBxhDyER2H1ijcfubDy4bUzg5lF42rzjSqDHiMDBDnZj1wj0Kvti64DZFAgYNnB1bMpZMZFAPWD
JW1rZT1ch6U5AWYLJ9goWmcF62mpwEasnpj+hMjs9QKTC7uxqsDkaDiWjas8KHlopM7MSEtt9JND
kDPQh9l0Z/ChqZkyCToBNStDj2sRi1+D0AaYm2Oc4hi28WiaBImzfbz3e4lWnIUtxk1LJscbMLh1
f+azc92fmXICvdk+2Nvf27U4M2OoAq71u7d6m45Ub1PuWjqyu5Yqfhlz8hUZnfFHrHsJG8OMvWSP
5w8FOYmIgvmpznTaLjP5ruFnmnMFRWLhpv3MaEEc6JqK8V+T+zSpqTbUfUcJ6e3s7PZe2zxX7Qml
+GyRsC0DHNKhVvxoZwWUUDOIFvljGvixFoSG3PUQIUr6d6FSsDssmlHclKIZGnKFCSoo/V6ErOR/
KDnpd07bzCQ5G6QkCyhh2lgTWpg29sqoKprU9xiBllxoFhWhGIwFf5pXxMPsO/6yXN8N0UGU6loc
/XAGLCFh8E4DhgkVX1o0IjRVWi3pF657VVoXqG5Xy7id2Be4UEJvuHzS5LoyesfVYiTQGAa6khg6
zvum+JmPlkSI8IzJdfeEGsdsVaEbGcWvIsweIE5UgMdKv3UR1oCZUc0zvR22pZyXaPzq+Ulxxsq2
6KDP4zAW39xw1FDpFmYPddXqsL3GzCOrvWSPTpJ1U6ZOMFvDGyxKVUraefJcVRrynhxfSDGUnU8m
Pjnu3efCIsaJjN2JgCBXEYlAkn5mD8if5BfVVlDWc1ZkOcN1ES/yCbloXHlDWQZwqch3+MNKtXrI
L2XZN/USBeTct0ZwzJiDbDl71dS+24nZ3qxC3hkP5ExoVWNZeX7YLwleqREMXyDyd87xMJtYxPU8
Nd0Rce+FxRLFKamG1Y137QkhHtbKj2xqNgzrrlmaf2OtjntXZRfQjLozf0LqjeLU8TwVniaf0TBq
ppAvGoRyQhoWnzE48jz1OMUaljlIh8VZ6Lk0fhlMgxi9+xhPnUa3fTwPS27AE4QkNRIDye6V1Hk1
LyX7TP/IY1/hqYBmoOvuDYHiw1HoT6W2XA+7xMYhK1aGHC+wCbin/jQTDg6Z8LclbKvGzVyPAkd8
jBQzHQQCdCzpVarYji5+CVLnn3pHh46fpjBbc/2ClxoTQATTBONEza5m/TE6RKhw2MrH8yn3OaLM
r9GUWfGy5wx+EewHiM7tmFF8oikLBASnK8NMA519Cp2bcqFu6bxG/kHSNQgZlOqon3PGf6hUUDIA
L8fRhY/KlWhKt4zA3x4/Ktd5iiWyEv2pUu91SvBALVw386y5YrRUouQZ0KEDwEhCASEZxOEsVXNC
S77HotE5JeYrrtgBWgllxeOB2qKBP169CKer2uecysiQiLA/i4mbBBC/V0StEl6JVKVCB7dFFKFA
aFFYEleYoj/C/VdfQSF4DuNoirq+070ft0+Oev3Do+Ptd71dDIu85j6U6OZskd4ufEBMk8NLAQnZ
/KywuYRPCv1RWKgzMYPn5UELFwpcuAmYgKF14f9zEqQC8ykrv8uCdVSiF5fEzuPHsR9mt6bOGO+T
hgEwaufm8WOsmN3MOQG7RdQft9jvAfeIbauLoWFGtsPrX3oVxDF/5Z2tvGi32x0L5hZZRuSsjBke
/JgstJWHSItwyrRNRjC42J9qLr5GgLj8fBfFiysIqoch42wG1gRKpt4RMRA72DEiEjFMUKFqDWbb
J483UY5YJY9tBse7B69eMGw2WOnRW5p3pzIUIkN/EwGuDoJYtTZEphSk/02LjV09hOVJsrJfBbm1
aFbYkp+tbCHpGpg3RRaLbv5Tph9lusB7yBkNwLzWt69zBA3x4J0OcVngBWTiAe8r1j3Kth/O8Pk8
S3bGR+QxlTE+SvVu8pTlXS4w8C1dke8wV9C078/Tq0aWcVo4uzedcMYXoZI5XBYscWlTi+Bv0WKl
XHgYTZzh8lwx+QYxcaLaG7MLJo5lEuFQgA1nD5170WtrHN0GIMU/uAImNkwWdYn8gcoAWf8GhSC0
ioVOQTaF40Z4EyQt5wSkKyCpu+BXZ+hPE+f9PBhTUkA4X84xaqVbemRi51AlAE0SpBh7VNyHuFkB
cY3AHdoI0+xZaekKdt3SlgTWqWQmx2Vz2VVhQjFJaZii+gaws93JdhrZ54xIvE5FjlyG++ia+WHl
1gZmaUcOzYZXkGlcuVBRr8UWuG9Wk1bS7Y00xKcOal4dY4eIGLr7DZO+tKqzYYsK6XNwbsUba9iw
h2DZAlKpnofeRnPcKhp52xRDg0wIH6GdgIbygmW3kVksZvZh1LxmHVZzGpUU9tUzKaPCPCwVAW4B
eA0aUU7GCbG1OA4GaZIxNmYVnE1GAiuXtt00ug6mzKhXqIHmUHmamp5RLn+fiyTD3f2D21wNtEex
lxZG3bwrzhahfCVH1JwtgN6A5yBPnMLeE/hznR1y3wBo1nP+5LysbHs/kO1oPHYYhSlJQsE0BMaA
X0Focl6CtBIDCI9/i6UVVQGvQ3NGhvEzRhosMD1b5Gq8lyimy5nFmJgWuYVa4Ag1lyD72hR4NxaK
nV+VLBPbXEjiM30la4ym6dDfDF6cuayZPzhw7uAR4OCoARsNbNQYNIyjNmH8Ojus4XaADY7DCzgI
+utbLxpE7nDgQ9GuAVzuKvgwDC9B6m/w/EHwmV97uEWRZ1S7Atk1Y6c4t91lAoN5dlKDNKovGItN
r54Ub4aN/yAgBwa0+UIrEjhlXYWwVQ2XQ3X9NwZXk2jooJMJE8ZgU3aUE7HSoD/CNmBbj+bMMHAc
6KQ/gLfQaKv4BAxNTnyQI8I4abza7u0yFQIdW4A9KgHpZAsTtJd9fbK7s3t4ure93+u/2dvfRY+m
FnxyC7JXwCegmlu3KIPFqEW+OejYIlZaZqhw/vDz9B6ICf4YdsaYERKxxdq3eOZAgTiYjTHqABUx
4S6+m7EI7bMYdZMj94zYwzkISoBiMaFsRQxggeJcgtCOPkMd5z6g4G0hEBZI2vwYoe1Dwh7E4PGo
gRA8R24954oniQ1P0mpWs8xZXK4QZjS8D7YfKEY2rlcegQq7LGBidjniN2Zp5cGomK+WBqP01io1
5GtYGKAyjSoCzxU28nfjdAKg5bwRlY39FY3aPkAQTq6eyiufsixU8O9Vwl1WvpDRk2UcUpC2NF7o
q0UhWIShapjM0F2Ygy0FtAnGg4U9G+O2IyeP7zRpjVlddW1jYr2ScaZypYK5BtbOPSEcwU9yiWV2
kfCtfc5UYezCR7npaaqXOjwxIWmXpYSDcZ66Douxm3CZnYFP0s4Pu6earMNs5vRY83UCwXHHEAkM
v70+L+RRZkxyZRjWWODWThSPoVmxS3tll4ILiAa7ayVAWA0HACpuxPjkgQsryJKuyy0NCuFoV6xL
JdVHkiccYfdWRTtyKckKHYvN3EO+A0bU59pZs7AXJrr68QC5a4OWHrcxpJewIM5cWNy4YkoCRGhh
2JgFQ8KC1iV9FpItwOMYtqjcdOlwHR/1TMB4sywaKzMJ5q4GDf2WkniFZiXsLamnI2IA0Mm6ygGw
UwYvO9+HQ3t28Cr0lVp8Z6KFPYxfHA5zEXJKbQWKo0xUhoYVhq/fa9fwmCBQMTFXbAq0GzWrJUFt
iwIjpIklTF+T5zejHjxL1CCrgGOE/2NBFvL39oU0966A5HLuHYgip5ro7N0wEeOzko0agJoJj/n4
05XoFO4CrJmGcAa9f/C4doR919UcypBF/S+6DJ7arooLuRPASe7x4/jxIxsyeheQJsu1kkbOnSA2
3AnsjGLjiYwCa6yzGoIITS5fzOdsMdQXpzsFBIqnucLiadYHIxe2tBhlcs8Rg63Y03gQaHWfoYCr
1bsMCI5GRXhTo96n7W3zcNiP/VujujDSr1VfF0x5g4qlv8c9iKifTN7McbiMp9HeKuhE7q4sThZm
/GGuA3K3rbUPasT6GXfCnP+TzKlz0/oKIG+xRb3dY5sVN2mft+juQrzFH5WXlZbEPPu7b04XyM5j
/Y/tpDctOuG65uapH/NLea3QAdTikXWCrssepfue8b7uHm2QHO6iDwtubM+1i9BuFg69Z9xIVDUi
t+YYqJgt3UbUoP41uCKzA1xAEpeoL7UgfJosozdTX36WoxEX0XXPLdnFNXKsRj7/DBnwwXm4gEnl
9mDRYMVWxgGwmAQytUCTb5GWIZKN23lF+5/b8i0HVXaUX4CUSnQLpX5GixvyFvkKVesnNech9bQR
5z1/tFyT1aFCsuJnaOwZ3QZDxu0S4n9nwpXsbHSe8UXsesSyJWa1pGhznneeyZxazKyV2SWpYiNM
seEXPf3eq7en/Cgsx81dvCtXc00xIAP20wSBauJ7qq69fLedVW63qg94xYZ7Im/GizfbMmqUN91m
lc9EkTZ6SdKFtwutvhk7S4QUqHUqWUhq+L+GZJ5RPJLhCJgu/HmP22iVZY/+wc3yMmd9K3kolNB0
ZlgkvgmE/i6x3JlCkTNMRMv0z+4+9MBO9onz4/EhsL7Hj48fEwzcgpZ3md1KEk3JcgE7gAItt+BQ
W0/IWIAFqod9rmsuF43+r6Lz7BjBcdPJqeZR95eQgP9QqsGQ11o1lBjT4DYLeZxfXTlTHfxzGWRW
Go21de+T2OJ91keHQ/Og88UCd/N8tbwoOAy4QXU5oZUexBd0MSfY3EJHcwaRSB5NUQwm83Ea9tmH
JobQ6WNeS7zoKzhei41tPg+Hic1LvSkyssHzku2grwZOkWmR86AtL3uYBDgvvboF8mvZ/c69nI0O
4dQyXeOoWicmvM8VLZGqbKLPpGpab7cVbRP+QhNi9j3vzD7xPzTWmmimylxEm+iL2fZqXT7WPBws
ldw+MEMPHH8O2TxVF/EsBlrB3cOsHPuE3ELUM5fbemdVe6SGfJvMn3ShRjUX1KWlMp4Kp4OA1YLj
cswsoXX2alyiC/ZT+x79Kffk2u6m6yeL3ER/K1Oa4khPVaGe1mz2r/mtTAAgNWoym6EMf84KCI20
uECnXaWhf1Wj9pVZ+hZW8spdLK02vUMQiAimx49w+jRMfIVZhehSs6tYEjkZ+FUz5ReVFKeAwpm3
0k5f8HOZjlSPJGY9+suTTlFcGFlQHoRIToSfGO+FDDr4+6WCM/oox0QoWMsTLTtK1BC50X6WM59k
hAxgPOxhit/MWsA+cw/Pa5JQuxPBRJ6iDq0UISUFk9HYk00MjNaV0HnPZG+gnROerF6pESxQQ4hx
X7yY3rgyquBnuRp/+hFZ19jXg94IhqjOaOluXbR5mNZus7BxBTNOHeY2a3Qktu3WlFYArR4BTavQ
xCq6bK1OgopDJuYepABziiuG1RhQ+G8YRvv6Ucxi0J+dg36jg22B5eRvcNatKSeoqM+g5BdtdXWD
pi0LNpaxUQsl1D0Vi/uQQvcYTpqtPn/T5/4yljXtlQEE2wCsiipw+MLU+mrYQbAL/ZewHUZ0mcJN
SxWIWuTRnKBJfYNDhgL1qqu7Xplk/YXFT6VEzNoeDB7/lpiyuuaWQ7s+5QQ9m2UZ9BDEM9wgDNjO
RWa9VWYPMMvt8gtbzlagRdBjHcwULPhy5GTrZXG8qMAtgJoFzkM1eDsGTjS5uoy12ENlJozt7enp
8e8uvGKtEIzbx8f9w+2DXVS1vori+YSUrKtOj+uMnP/8t39H1EzRU+wvwYVLNX7cPentHR1ipY1W
u9V2ASmDMXAUhsW3bBk3XvlJgKg5CdBXNuWvOaXxhFdcJ4RNiT6pjdUNbJYK3iVqKfZyFkdpNIjG
6hfsanWtteZmpxYUSbkzOJDDeNTE0FZN5ys/vkxKo5ZJ9xPuayP9WL5M4H+YTelLh1ps8YxZGD0I
nb486gK+UhcLhTNbYo5KnLbeBuMZboL/dWhLYh2zBs0BbXf9q8AHJCaEKQXfhLgEGAMv0HD/uvKa
nA7TldO7WbByRDgiQ/xplEzD0UjzscvXfhODOKNW29k9/Km0zkkwgukN4pXjaBwO7lhXKzF/W1r1
OIgnIXMRUWpfBhHGjUEIukgGk3AQR6QkpZ8DADD24bG0aYGFHsegbL8k0S3PiriSxANnGZtc/pYH
ZFFeOcvzaeKPgpVwOg6nARRxS5pM0rtxUFo7nFyq3yk3SHmb3J1RA3NE04ZBpNBfM3GWpxG1jsHw
VwAB8gXsEZMVHr6EVRZJnJjPbxRdhwGju8CkNhErKwtYRXjn8LCIHMm41evt9zBMQErniZ9N1zge
OYcdPWTwnONtDHby+ujoz3u7/d7u63cnuzyRIso8KivqAw+cZwIPg5gzJS5pTfwPfeBU5kLpo9oC
YwOzOmiGaFRYUpfedCjQwYnKQEdIOdD9NI15767RAQyA4sCLPAe2Y6GSjEWFhLxz8iBXjUezdZRv
Ry5HVveeenn4FraX9Kq7+q3zNk1nR9Px3bdODwioBxy6u+9/+NY58D+sbF8G3XtUawrsPLi6aIMg
6ATjmQdPguBrmEHogIpoTaiNY3rktrU6Bsvi8NcHvO3mcsNUw1sJc57P9IIUOC6fbVY3R0UYppOT
SHTxS5OHKu2ut9uaChIPdBTRczifzJIGFeVx2/xkEIZdHpWFs6kubJSecNZz5+lo5aWVI8KmSrGr
G6zbOkwTtw6KnYHpGhgnXkXIvsVMYXESpN3i7sy29oPpZUqhrWCdUMxP/1YNT2qpiRHOaRsDoZlv
J+SFbvaX3x7zBXKL2CiSdZzoHqWctU0mePxCsf3t7vZOztMHytyiny2XbnBsyuxH13zakat3WdIY
6+Qr0BKx6OHssTaGekC9Dc9Mo2VGpGuE+4cH0bgKQkCCOINChMjlglx1/yIMEDWCsdVZRWtHMbpz
wzbA+xI7uBzwRnvdKrgsQJ77vE03a34hCnTb7u+U7lSGgWYdV+lkzBFZFRc4c3dnii83vih0eGc8
ZtSKA7R8NUXqN0DHh1H6BoPQ0vnNQuycntjB7g2PJVBltFA26+uq83w1R8KwXquInf/HihZjRTjl
tLb7F9HwzhRlclQ1JlTxkO/UNoeMiW0GRs0I8JygfkSDZAslFYVSiaaXc7plYyGqHv93GhTkteLg
/clpY8/813fOph5xvqrXNXbHF88SrUvK5noTjecTkNDnH6w95zPbCZXag7GjE/JimhhadqwBSxy1
26r2LBnGYCPgMgNaoSc46a1hoEkEn5hnjOLL2ifBCF7LcnwasWufEr9W1UVBm+rp5CoYXPejOLwM
pyYJs7cC4Rq1HtGnPPCsSqlUTvlfbW2+hQ/sgJLZVyA/wovbeTym5wbrQOuXFWpNgxS2MFzM2EMt
RSAbRaCRKsZi9OfAkMKEha3VVR/HUYheGcsY9Bu+O/9V9B7DqP/D7qlV2dFnqu0G3dIoDA6qIFdc
tA4q08vrkLrdqPSuqs47swq7lyuvxe/u9IpHx6d7R4e9YsWPspNulm1l23jzjRQLSGg6OCr49x38
w7ptOrwn9xNFqsqdsEjy4WhgUg/TNFcf4LUDr+hfufIwi+TXKFUiIUspRFsfX6r0Cy9GV7NzIOm+
s5ytSYOXpfclabk447HfIbi2kMcKhdBdVzhoqBedtnClxMDMbvkFEoXpIJJusqvqprwzLuxd47qe
bQdi5QwRw6vZrTi+LOWTwKtXYkAyYyC5aovgDHA4ft3jGRZOLkI9D/1yRTd/yTXwTSWTCJ59Hmoj
1n5xB9tNDeNaIyyoHglP3i17ZaEihNIbryBzTdgD6WkDmInp4xf6XAtPIV1Gti+5+D/ScGlOq6ZG
PNRcVa77Yllxue0IX8YNbEi/aGdv2IVarei+GojqhTIz56CAzsaXzDRvsR7CWdMiLLwD6FErNeUi
g1dAsFbNJkdOb7eHhNrf2f6pB/LtyxebbUuw4mwoxREDjUCXIuYRo1qBXj3MUTjrYnxY1ytbadz+
QZseLYJlruUS1LpCn4ALkt3suiWj41QprzrrLmD7lsFCKaoX6rT9GjUTfl+mlObl6vGIGpf7OfWl
BpV9Sq0GAZbaCxEhuma3S2c/b0lQm4VSEErWX20zkm1AInM8Hmh+N66B/SwRpmo9xPVh1aZDS9bR
skYXS4ypqk9EhkxgeS2hjDMba7yKcZaOwxk7Qjed1/Ke5QTdOOitV5DNqfq8l8b+ILjwB9ctijDY
h9LG1mKNza4Og+VNADi4GQ+sawogkrDbfLc8QHnHuo/lBEIh9ahyYU4rlkkaXxSEZFJ1V1sYtO/x
I5a3HKFKToPaUh75N+EATt7wj623EuH8KbJ1hZaoCtgchMXMK8d3ChamEPq42ldl0sVxa3N82qAR
LYZkYU9sq6o/elb+vwYKLGNRNyqpHdZSsRy/e7W/95pnYqHRtrCQKWkU4Iik81UZPVzYUWWP4XQY
fOAtPhmLpVy+1hQXoGYBAzRrV885Eds7B3uHfB5UrC0wD2r4b8V0S/v1X3JCCuzeShbSM0zIyW5v
d39/92TROcnfdhzjtbzNLhlVr31mpsvcChq2RGPZPc3ro8M3ez+wSMCWi5rB6FJV6jZGVntsLIU3
6Jn+Fd5w9as8UZdvu5mGmY1j4gO+/PjyRs1eT4oN9GqBD/Tc2o4v5xPYqI7pSwNT/qKJDF7Pi1O2
p1RFu66+z+s03JUV8vlqOundLOgCOrP7bOq1rOYFzJ67QPlBQD2p5ZvOVTCedd3X8InJjs7pfs85
3j1wGhENAqZRWBYVNIv+MQWtjjGXSYzuQcHi7YbTMF2JpuM7meGm69JlUz8FcdoVnexBsdAfo1Q8
9snAB4PZg/CbyqBtBR0w719aWitKaFtbX4UnMwbDyePHUAHDCABOPTgNTJdl2Pcw9ni83ev95ehk
B12ofECZn0aw7iuwI9Q2Vni5A1ZMgR55A0w3h++IqDMLXnzV4s0pmTcozraiEspdRrR5CzBwvtyT
wVUw8ZV0jvCBnKUrzJx0NDBDXIKKtaHHuTe8BDHYd0IxH5lliFa2MYriQWaT3pUwNR360i3sxdOw
Q2NEUkS9UWGdjuF+plstKAd/grn05O8qMcz7eFmW1cp9sdf2WVZZqsTdWvjLJrNj4AmCglQvxV6J
Mg8GPaj2OBhqKG+P4xXRCePjls2BUTlwQcZVYbfC54iOUI0Kyjk+Ojll2jxoniv5kJ/Sq5ffvNxi
rSOnFK3TM3ytaPnV3uGO0TLxW6Y6bLfazD6ZRhZksNOzWilJYKTIeNX0QlQUH82SyEv5ytR2S2bU
jBnDrlCtHE4v0XyXzMTjRgMBaxIKYVJVS2kte+dRz3YWN+Pp701mEcgqsKE7w2XMFTGHc6wDs+zc
YzcPnXvs58GpjKrPZ39NMcpuDf1ggvoWGkSiJkAj1kG2bVdpOpNZlgidqBMCxJRczw/SD6i3ZcaW
dHD8kDbw5/HJ0enR66P9Puw+/d7uCfAyz6zZQjeLyXyimHxjVajxI3uBjzdr/fVcRSJmBBGdX0BY
wEfCBz40EWb6lUuZw7GRkFUoqnihrdvYn/XZm4b2vSks2pNwGPz/w3KuCWrIFStRcpkCdOwCVFUT
jF+MOEY3rBrW/KlVKKtGqkhqwWv/qyHurrXS10dJWJhWAgVySoszkLyOJWvoQRq8wFI9FZQlCvJB
JzKAhmDKEnNsDfRMUXKCd2plUn5iUYonSEFRKfKFmPARo7TMvMScHBz2gPb7Ydz9CyznuIBJNh58
gGR8PLiLGx8PakXGx0Pb+CBPpVZkglZ5guaONLkAFBe7BgXxAQA=
B64_PANEL_SERVER
    base64 -d <<'B64_PANEL_ADMIN' | gzip -dc > "${web_panel_dir}/admin/index.html" || ok=0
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
B64_PANEL_ADMIN
    base64 -d <<'B64_PANEL_RESELLER' | gzip -dc > "${web_panel_dir}/reseller/index.html" || ok=0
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
B64_PANEL_RESELLER
    base64 -d <<'B64_PANEL_LOGIN' | gzip -dc > "${web_panel_dir}/public/login.html" || ok=0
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
uugPfRU1DFd1I4eXTDVWDas/N/0Pxu9i/H8SAAA=
B64_PANEL_LOGIN
    if [[ "$ok" -ne 1 ]]; then
        error "Extraction des fichiers embarqués du panneau impossible"
        return 1
    fi
    chmod 755 "${web_panel_dir}/panel_server.py" 2>/dev/null || true
    chmod 644 "${web_panel_dir}/admin/index.html" "${web_panel_dir}/reseller/index.html" "${web_panel_dir}/public/login.html" 2>/dev/null || true
    return 0
}

web_panel_copy_files() {
    mkdir -p "${web_panel_dir}/admin" "${web_panel_dir}/reseller" "${web_panel_dir}/public"
    local src="${STIVAROS_PANEL_SOURCE_DIR:-}"
    if [[ -n "$src" && -s "${src}/panel_server.py" && -s "${src}/admin/index.html" && -s "${src}/reseller/index.html" && -s "${src}/public/login.html" ]]; then
        cp -f "${src}/panel_server.py" "${web_panel_dir}/panel_server.py" || return 1
        cp -f "${src}/admin/index.html" "${web_panel_dir}/admin/index.html" || return 1
        cp -f "${src}/reseller/index.html" "${web_panel_dir}/reseller/index.html" || return 1
        cp -f "${src}/public/login.html" "${web_panel_dir}/public/login.html" || return 1
    else
        web_panel_extract_embedded || return 1
    fi
    chmod 755 "${web_panel_dir}/panel_server.py" 2>/dev/null || true
    chmod 644 "${web_panel_dir}/admin/index.html" "${web_panel_dir}/reseller/index.html" "${web_panel_dir}/public/login.html" 2>/dev/null || true
    python3 -m py_compile "${web_panel_dir}/panel_server.py" || { error "panel_server.py invalide"; return 1; }
    return 0
}

web_panel_backup() {
    local stamp backup_dir backup_db
    stamp=$(date +%Y%m%d-%H%M%S)
    WEB_PANEL_LAST_BACKUP=""
    WEB_PANEL_LAST_BACKUP_DIR=""
    WEB_PANEL_LAST_BACKUP_DB=""
    if [[ -d "${web_panel_dir}" ]]; then
        backup_dir="${web_panel_dir}.bak.${stamp}"
        if cp -a "${web_panel_dir}" "${backup_dir}" 2>/dev/null; then
            WEB_PANEL_LAST_BACKUP_DIR="${backup_dir}"
            WEB_PANEL_LAST_BACKUP="${backup_dir}"
        fi
    fi
    if [[ -f "${web_panel_db}" ]]; then
        backup_db="${web_panel_db}.bak.${stamp}"
        if command -v sqlite3 >/dev/null 2>&1; then
            sqlite3 "${web_panel_db}" ".backup '${backup_db}'" 2>/dev/null || cp -a "${web_panel_db}" "${backup_db}" 2>/dev/null || true
        else
            cp -a "${web_panel_db}" "${backup_db}" 2>/dev/null || true
        fi
        if [[ -f "${backup_db}" ]]; then
            WEB_PANEL_LAST_BACKUP_DB="${backup_db}"
            [[ -z "$WEB_PANEL_LAST_BACKUP" ]] && WEB_PANEL_LAST_BACKUP="${backup_db}"
        fi
    fi
    [[ -n "$WEB_PANEL_LAST_BACKUP" ]] && log "web_panel backup: $WEB_PANEL_LAST_BACKUP" || true
    return 0
}

# Restaure l'installation précédente en cas d'échec de mise à jour/installation.
web_panel_rollback() {
    systemctl stop "${web_panel_service}" >/dev/null 2>&1 || true
    if [[ -n "${WEB_PANEL_LAST_BACKUP_DIR:-}" && -d "${WEB_PANEL_LAST_BACKUP_DIR}" ]]; then
        rm -rf "${web_panel_dir}"
        cp -a "${WEB_PANEL_LAST_BACKUP_DIR}" "${web_panel_dir}" 2>/dev/null || true
    fi
    if [[ -n "${WEB_PANEL_LAST_BACKUP_DB:-}" && -f "${WEB_PANEL_LAST_BACKUP_DB}" ]]; then
        rm -f "${web_panel_db}-wal" "${web_panel_db}-shm"
        cp -a "${WEB_PANEL_LAST_BACKUP_DB}" "${web_panel_db}" 2>/dev/null || true
    fi
    if [[ -z "${WEB_PANEL_LAST_BACKUP_DIR:-}" && -z "${WEB_PANEL_LAST_BACKUP_DB:-}" ]]; then
        # Installation neuve en échec : nettoyage des fichiers partiels.
        systemctl disable "${web_panel_service}" >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/${web_panel_service}"
        systemctl daemon-reload >/dev/null 2>&1 || true
        rm -rf "${web_panel_dir}"
        rm -f "${web_panel_db}" "${web_panel_db}-wal" "${web_panel_db}-shm"
        return 0
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    if grep -q '^ExecStart=' "/etc/systemd/system/${web_panel_service}" 2>/dev/null; then
        systemctl enable "${web_panel_service}" >/dev/null 2>&1 || true
        systemctl restart "${web_panel_service}" >/dev/null 2>&1 || true
    fi
    [[ -n "${WEB_PANEL_LAST_BACKUP:-}" ]] && warn "Restauration de la sauvegarde précédente : ${WEB_PANEL_LAST_BACKUP}" || true
    return 0
}

web_panel_write_config() {
    # $1 mode (plain|ssl) $2 port $3 domaine("-" si aucun) $4 cert $5 key
    python3 - "${web_panel_dir}/config.json" "$1" "$2" "${3:--}" "${4:-}" "${5:-}" <<'PYEOF'
import datetime, json, os, sys
path, mode, port, domain, cert, key = sys.argv[1:7]
data = {"mode": mode, "bind": "0.0.0.0", "port": int(port), "admin_user": "admin"}
if domain and domain != "-":
    data["domain"] = domain
if mode == "ssl":
    data["ssl_cert"] = cert
    data["ssl_key"] = key
else:
    data["ssl_cert"] = None
    data["ssl_key"] = None
data["created"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PYEOF
}

web_panel_write_service() {
    local py
    py=$(command -v python3) || { error "python3 introuvable"; return 1; }
    mkdir -p /etc/systemd/system
    cat > "/etc/systemd/system/${web_panel_service}" <<EOF
[Unit]
Description=Borum VPN / Stivaros - Panneau Web
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${web_panel_dir}
Environment=PYTHONUNBUFFERED=1
Environment=STIVAROS_DIR=${INSTALL_DIR}
Environment=STIVAROS_DB=${DB_PATH}
Environment=STIVAROS_PANEL_DB=${web_panel_db}
Environment=STIVAROS_SLOWDNS_DIR=/etc/slowdns
ExecStart=${py} ${web_panel_dir}/panel_server.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "/etc/systemd/system/${web_panel_service}"
    systemctl daemon-reload
}

web_panel_service_restart() {
    systemctl enable "${web_panel_service}" >/dev/null 2>&1 || true
    if ! systemctl restart "${web_panel_service}"; then
        error "Impossible de démarrer ${web_panel_service}"
        systemctl status "${web_panel_service}" --no-pager -l 2>/dev/null | tail -20 || true
        return 1
    fi
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if systemctl is-active --quiet "${web_panel_service}"; then
            sleep 0.35
            if systemctl is-active --quiet "${web_panel_service}"; then
                return 0
            fi
        fi
        sleep 0.4
    done
    error "Le service ${web_panel_service} n'est pas actif"
    journalctl -u "${web_panel_service}" -n 25 --no-pager 2>/dev/null || true
    return 1
}

web_panel_show_creds() {
    local u p
    u=$(sed -n '1p' "${web_panel_creds}" 2>/dev/null || true)
    p=$(sed -n '2p' "${web_panel_creds}" 2>/dev/null || true)
    if [[ -n "$u" && -n "$p" ]]; then
        echo -e "  ${GOLD}Identifiant admin :${NC} ${CYAN}${u}${NC}"
        echo -e "  ${GOLD}Mot de passe admin :${NC} ${CYAN}${p}${NC}"
        echo -e "  ${WHITE}Fichier (chmod 600) :${NC} ${web_panel_creds}"
    else
        warn "Identifiants admin introuvables (${web_panel_creds})"
    fi
}

web_panel_init_db() {
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" \
        python3 "${web_panel_dir}/panel_server.py" --init-only >/dev/null || {
        error "Initialisation de la base du panneau impossible"; return 1;
    }
    chmod 600 "${web_panel_creds}" 2>/dev/null || true
    return 0
}

web_panel_install_common() {
    # $1 = ssl | plain
    local mode="$1" port domain="" cert="" key="" ip
    command -v python3 >/dev/null 2>&1 || { error "python3 requis"; return 1; }
    command -v systemctl >/dev/null 2>&1 || { error "systemd (systemctl) requis"; return 1; }
    if [[ "$mode" == "ssl" ]]; then
        info "Installation du panneau web avec SSL (port ${web_panel_port_ssl})"
        read -rp "Nom de domaine (ex: panel.mondomaine.com) : " domain || true
        domain="${domain//[[:space:]]/}"
        if [[ ! "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$ || "$domain" == *..* ]]; then
            error "Nom de domaine invalide"; return 1
        fi
        port="$web_panel_port_ssl"
        if [[ -f "/etc/letsencrypt/live/${domain}/fullchain.pem" && -f "/etc/letsencrypt/live/${domain}/privkey.pem" ]]; then
            cert="/etc/letsencrypt/live/${domain}/fullchain.pem"
            key="/etc/letsencrypt/live/${domain}/privkey.pem"
            info "Certificat Let's Encrypt existant utilisé"
        else
            command -v openssl >/dev/null 2>&1 || { error "openssl requis pour le certificat SSL"; return 1; }
            mkdir -p "${web_panel_dir}/ssl"; chmod 700 "${web_panel_dir}/ssl"
            cert="${web_panel_dir}/ssl/${domain}.crt"
            key="${web_panel_dir}/ssl/${domain}.key"
            openssl req -x509 -newkey rsa:4096 -sha256 -keyout "$key" -out "$cert" -days 365 -nodes \
                -subj "/CN=${domain}" -addext "subjectAltName=DNS:${domain}" >/dev/null 2>&1 || {
                error "Génération du certificat auto-signé impossible"; return 1;
            }
            chmod 600 "$key"; chmod 644 "$cert"
            info "Certificat auto-signé généré (remplaçable par un certificat Let's Encrypt)"
        fi
    else
        info "Installation du panneau web sans SSL (port ${web_panel_port_plain})"
        port="$web_panel_port_plain"
    fi

    mkdir -p "${web_panel_dir}"
    web_panel_backup
    systemctl stop "${web_panel_service}" >/dev/null 2>&1 || true

    if ! web_panel_copy_files; then
        error "Copie des fichiers du panneau impossible"
        web_panel_rollback
        return 1
    fi
    if ! web_panel_write_config "$mode" "$port" "${domain:--}" "$cert" "$key"; then
        error "Écriture de config.json impossible"
        web_panel_rollback
        return 1
    fi
    if ! web_panel_init_db; then
        error "Initialisation du panneau impossible"
        web_panel_rollback
        return 1
    fi
    if ! web_panel_write_service; then
        error "Écriture du service systemd impossible"
        web_panel_rollback
        return 1
    fi
    if ! web_panel_service_restart; then
        error "Démarrage du panneau impossible"
        web_panel_rollback
        return 1
    fi

    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    [[ -z "$ip" ]] && ip="<IP_SERVEUR>"
    if [[ "$mode" == "ssl" ]]; then
        success "Panneau web installé : https://${domain}:${port} (ou https://${ip}:${port})"
    else
        success "Panneau web installé : http://${ip}:${port}"
    fi
    info "Service systemd : ${web_panel_service} (actif, démarrage automatique)"
    info "Base du panneau : ${web_panel_db} — base VPN partagée : ${DB_PATH} (intacte)"
    web_panel_show_creds
    warn "Conservez ces identifiants en lieu sûr et changez le mot de passe depuis le panneau (Paramètres)."
    log "web_panel installé (${mode}) port=${port} domaine=${domain:-aucun}"
    pause
}

web_panel_install_ssl() { web_panel_install_common ssl; }
web_panel_install_no_ssl() { web_panel_install_common plain; }

web_panel_update() {
    if [[ ! -f "${web_panel_dir}/panel_server.py" || ! -f "${web_panel_dir}/config.json" ]]; then
        error "Panneau non installé"; return 1
    fi
    info "Mise à jour des fichiers du panneau et redémarrage du service"
    web_panel_backup
    if ! web_panel_copy_files; then
        error "Mise à jour des fichiers impossible"
        web_panel_rollback
        return 1
    fi
    if ! web_panel_write_service; then
        error "Écriture du service systemd impossible"
        web_panel_rollback
        return 1
    fi
    if ! web_panel_service_restart; then
        error "Redémarrage impossible"
        web_panel_rollback
        return 1
    fi
    success "Fichiers du panneau mis à jour et service redémarré"
    [[ -n "$WEB_PANEL_LAST_BACKUP" ]] && info "Sauvegarde précédente : ${WEB_PANEL_LAST_BACKUP}"
    pause
}

web_panel_reset_admin_password() {
    if [[ ! -f "${web_panel_dir}/panel_server.py" ]]; then
        error "Panneau non installé"; return 1
    fi
    local newpass
    newpass=$(python3 - <<'PYEOF'
import secrets, string
alphabet = string.ascii_letters + string.digits
print("".join(secrets.choice(alphabet) for _ in range(20)))
PYEOF
)
    if ! STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" \
        STIVAROS_PANEL_ADMIN_PASSWORD="$newpass" python3 "${web_panel_dir}/panel_server.py" --reset-admin-password >/dev/null; then
        error "Réinitialisation du mot de passe admin impossible"; return 1
    fi
    chmod 600 "${web_panel_creds}" 2>/dev/null || true
    systemctl restart "${web_panel_service}" >/dev/null 2>&1 || true
    success "Mot de passe administrateur réinitialisé (sessions admin déconnectées)"
    web_panel_show_creds
    log "web_panel reset admin password"
    pause
}

web_panel_uninstall() {
    warn "Désinstallation du panneau web (le service, ses fichiers et web_panel.db seront supprimés)"
    read -rp "Confirmer la suppression complète ? (oui/non) : " confirm || true
    if [[ "$confirm" != "oui" ]]; then
        info "Annulé"; return 0
    fi
    systemctl disable --now "${web_panel_service}" >/dev/null 2>&1 || true
    systemctl stop "${web_panel_service}" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${web_panel_service}"
    systemctl daemon-reload >/dev/null 2>&1 || true
    # Arrêt ciblé d'éventuels anciens processus du panneau uniquement
    local p
    for p in $(pgrep -f "python3 ${web_panel_dir}/panel_server.py" 2>/dev/null || true); do
        kill "$p" 2>/dev/null || true
    done
    if [[ -f "${web_panel_dir}/panel.pid" ]]; then
        kill "$(cat "${web_panel_dir}/panel.pid")" 2>/dev/null || true
    fi
    rm -rf "${web_panel_dir}"
    rm -f "${web_panel_db}" "${web_panel_db}-wal" "${web_panel_db}-shm"
    success "Panneau web désinstallé. La base VPN ${DB_PATH} et les comptes clients n'ont pas été touchés."
    log "web_panel désinstallé"
    pause
}

web_panel_status() {
    local cfg="${web_panel_dir}/config.json" active=no pid=""
    if systemctl is-active --quiet "${web_panel_service}" 2>/dev/null; then
        active=yes
        pid=$(systemctl show -p MainPID --value "${web_panel_service}" 2>/dev/null || true)
    fi
    echo
    if [[ "$active" == "yes" ]]; then
        success "Panneau web actif (service ${web_panel_service}, PID ${pid:-?})"
    else
        warn "Panneau web inactif ou non installé"
    fi
    if [[ -f "$cfg" ]]; then
        local ip
        ip=$(hostname -I 2>/dev/null | awk '{print $1}')
        python3 - "$cfg" "${ip:-<IP_SERVEUR>}" <<'PYEOF'
import json, sys
try:
    c = json.load(open(sys.argv[1]))
except Exception as e:
    print("config.json illisible:", e); sys.exit(0)
mode = c.get("mode", "plain"); port = c.get("port", 8985)
ip = sys.argv[2] if len(sys.argv) > 2 else "<IP_SERVEUR>"
if mode == "ssl":
    print(f"  Mode        : SSL ({c.get('domain','?')})")
    print(f"  URL         : https://{c.get('domain','<domaine>')}:{port}")
    print(f"  Certificat  : {c.get('ssl_cert','')}")
else:
    print("  Mode        : HTTP (sans SSL)")
    print(f"  URL         : http://{ip}:{port}")
print(f"  Écoute      : {c.get('bind','0.0.0.0')}:{port}")
PYEOF
    fi
    [[ -f "${web_panel_db}" ]] && echo -e "  ${WHITE}Base panneau :${NC} ${web_panel_db}"
    [[ -f "${web_panel_db}" ]] && echo -e "  ${WHITE}Base VPN     :${NC} ${DB_PATH}"
    [[ -f "${web_panel_creds}" ]] && echo -e "  ${WHITE}Identifiants :${NC} ${web_panel_creds} (chmod 600)"
    systemctl status "${web_panel_service}" --no-pager -l 2>/dev/null | sed -n '1,8p' || true
    pause
}

web_panel_menu() {
    while true; do
        banner
        echo "  ${GOLD}${BOLD}=== PANNEAU WEB BORUM / STIVAROS ===${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Installation SSL + domaine (port ${web_panel_port_ssl})"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} Installation HTTP sans SSL (port ${web_panel_port_plain})"
        box_line "  ${GOLD}${BOLD}4${NC} ${WHITE})${NC} Réinitialiser le mot de passe administrateur"
        box_line "  ${GOLD}${BOLD}5${NC} ${WHITE})${NC} Mettre à jour les fichiers et redémarrer le service"
        box_sep
        box_line "  ${RED}${BOLD}3${NC} ${WHITE})${NC} ${RED}Désinstallation complète du panneau web${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}A${NC} ${WHITE})${NC} Console administrateur (revendeurs, comptes, statut)"
        box_line "  ${GOLD}${BOLD}R${NC} ${WHITE})${NC} Console revendeur (clients, quotas)"
        box_sep
        box_line "  ${GOLD}${BOLD}S${NC} ${WHITE})${NC} Statut du panneau web"
        box_line "  ${GOLD}${BOLD}0${NC} ${WHITE})${NC} Retour"
        box_bot
        echo
        printf "  ${GOLD}► Option${NC} ${WHITE}:${NC} "; read -r c || { echo; return 0; }
        case "$c" in
            1) web_panel_install_ssl || true ;;
            2) web_panel_install_no_ssl || true ;;
            3) web_panel_uninstall || true ;;
            4) web_panel_reset_admin_password || true ;;
            5) web_panel_update || true ;;
            A|a) web_panel_admin_menu || true ;;
            R|r) web_panel_reseller_menu || true ;;
            S|s) web_panel_status || true ;;
            0) return 0 ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

web_panel_admin_menu() {
    while true; do
        banner
        echo "  ${GOLD}${BOLD}=== CONSOLE ADMINISTRATEUR PANNEAU WEB ===${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Créer un revendeur (quota data, max configs, durée)"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} Lister les revendeurs"
        box_line "  ${GOLD}${BOLD}3${NC} ${WHITE})${NC} Supprimer un revendeur (comptes clients conservés)"
        box_sep
        box_line "  ${GOLD}${BOLD}4${NC} ${WHITE})${NC} Lister tous les comptes VPN (tableau)"
        box_line "  ${GOLD}${BOLD}5${NC} ${WHITE})${NC} Gérer les configurations d'un compte"
        box_sep
        box_line "  ${GOLD}${BOLD}6${NC} ${WHITE})${NC} Statut serveur, tunnels et panneau web"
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
            5) manage_configs || true ;;
            6) web_panel_admin_server_status || true ;;
            0) return 0 ;;
            *) warn "Choix invalide" ;;
        esac
    done
}

web_panel_reseller_menu() {
    while true; do
        banner
        echo "  ${GOLD}${BOLD}=== CONSOLE REVENDEUR PANNEAU WEB ===${NC}"
        box_sep
        box_line "  ${GOLD}${BOLD}1${NC} ${WHITE})${NC} Informations et quotas d'un revendeur"
        box_line "  ${GOLD}${BOLD}2${NC} ${WHITE})${NC} Créer un compte VPN client"
        box_line "  ${GOLD}${BOLD}3${NC} ${WHITE})${NC} Lister les comptes VPN d'un revendeur"
        box_line "  ${GOLD}${BOLD}4${NC} ${WHITE})${NC} Supprimer un compte VPN client"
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

# ── Console administrateur (fonctions réelles via le module du panneau) ──
web_panel_admin_create_reseller() {
    local name pwd quota maxcfg days fams
    read -rp "Nom d'utilisateur du revendeur : " name || true
    [[ -n "$name" ]] || { error "Nom requis"; return 1; }
    read -rsp "Mot de passe (vide = généré automatiquement) : " pwd; echo
    read -rp "Quota data en Go (0 = illimité) : " quota || true
    read -rp "Nombre max de configurations (0 = illimité) : " maxcfg || true
    read -rp "Durée du compte en jours [30] : " days || true
    echo -e "  ${WHITE}Familles disponibles :${NC} mtn500, mtn150, orange, orange_fast, orange_fast2, orange_fast3, orange_fast4, orange_fast5, mtn_unlimited, zivpn, sshslowdns, v2raydns"
    read -rp "Familles autorisées (clés séparées par virgule, vide = toutes) : " fams || true
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" \
        STIVAROS_NEW_RESELLER_PASSWORD="$pwd" \
        python3 - "${web_panel_dir}" "$name" "$quota" "$maxcfg" "$days" "$fams" <<'PYEOF'
import os, sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
name, quota, maxcfg, days, fams = sys.argv[2:7]
pwd = os.environ.get("STIVAROS_NEW_RESELLER_PASSWORD", "")
try:
    allowed = [x.strip() for x in fams.replace(";", ",").split(",") if x.strip()]
    if allowed:
        unknown = [x for x in allowed if x not in ps.FAMILIES]
        if unknown:
            raise ps.PanelError(400, "Familles inconnues: " + ", ".join(unknown) + " (valides: " + ", ".join(ps.FAMILIES) + ")")
    data = {
        "username": name, "password": pwd,
        "quota_gb": int(float(quota or 0)), "max_configs": int(maxcfg or 0),
        "days": int(days or 30),
    }
    if allowed:
        data["allowed_configs"] = allowed
    ps.init_panel_schema()
    res = ps.create_reseller_record(data, actor="admin-cli")
    print("Revendeur cree :", res["username"])
    print("Mot de passe   :", res.get("password"))
    print("Quota data     :", str(res["quota_data_gb"]) + " Go" if res["quota_data_gb"] else "illimite")
    print("Max configs    :", res["max_configs"] or "illimite")
    print("Expiration     :", res["expires_at"])
    print("Familles       :", ", ".join(res["allowed_configs"]))
except Exception as e:
    print("ERREUR:", e, file=sys.stderr); sys.exit(1)
PYEOF
    local rc=$?
    [[ $rc -eq 0 ]] && success "Revendeur créé" || error "Création impossible"
    pause
}

web_panel_admin_list_resellers() {
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" python3 - "${web_panel_dir}" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
ps.init_panel_schema()
conn = ps.panel_db()
rows = [dict(r) for r in conn.execute("SELECT * FROM resellers ORDER BY id").fetchall()]
conn.close()
if not rows:
    print("Aucun revendeur.")
else:
    print(f"{'ID':>4}  {'Nom':<20} {'Actif':<6} {'Quota':>8} {'Alloue':>8} {'Configs':>11} {'Expiration':<12} Familles")
    for r in rows:
        st = ps.compute_reseller_stats(r)
        quota = f"{r['quota_data_gb']}Go" if r['quota_data_gb'] else "illim."
        cfg = f"{st['configs_created']}/{r['max_configs']}" if r['max_configs'] else f"{st['configs_created']}/illim."
        print(f"{r['id']:>4}  {r['username']:<20} {('oui' if r['is_active'] else 'non'):<6} {quota:>8} {str(st['used_quota_mb'])+'Mo':>8} {cfg:>11} {str(r['expires_at'] or '-'):<12} {','.join(st['allowed_configs'])}")
PYEOF
    pause
}

web_panel_admin_delete_reseller() {
    local name
    read -rp "Nom du revendeur à supprimer : " name || true
    [[ -n "$name" ]] || { error "Nom requis"; return 1; }
    read -rp "Confirmer la suppression du revendeur '$name' ? (oui/non) : " conf || true
    [[ "$conf" == "oui" ]] || { info "Annulé"; return 0; }
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" python3 - "${web_panel_dir}" "$name" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
ps.init_panel_schema()
conn = ps.panel_db()
row = conn.execute("SELECT * FROM resellers WHERE username=?", (sys.argv[2],)).fetchone()
conn.close()
if not row:
    print("ERREUR: revendeur introuvable", file=sys.stderr); sys.exit(1)
res = ps.delete_reseller_record(row["id"], actor="admin-cli", preserve_accounts=True)
print("Revendeur supprime :", res["username"], "- comptes clients conserves")
PYEOF
    pause
}

web_panel_admin_list_vpn_users() {
    STIVAROS_DB="${DB_PATH}" python3 - "${web_panel_dir}" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
users = ps.list_users_enriched("")
print(f"{'ID':>4}  {'Telephone':<14} {'Nom':<18} {'Statut':<8} {'Configs':>7} {'Consommation':>15} {'Expiration':<19} Familles")
for u in users:
    print(f"{u['id']:>4}  {str(u.get('phone','')):<14} {str(u.get('name','') or '')[:18]:<18} {u.get('status',''):<8} {u.get('config_count',0):>7} {(u.get('used_human','')+'/'+u.get('quota_human','')):>15} {str(u.get('expires_at') or '-'):<19} {u.get('modes','')}")
print(f"\nTotal : {len(users)} comptes")
PYEOF
    pause
}

web_panel_admin_server_status() {
    tunnels_status || true
    web_panel_status || true
}

# ── Console revendeur (fonctions réelles via le module du panneau) ────────
web_panel_reseller_info() {
    local username
    read -rp "Nom d'utilisateur du revendeur : " username || true
    [[ -n "$username" ]] || { error "Nom requis"; return 1; }
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" python3 - "${web_panel_dir}" "$username" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
ps.init_panel_schema()
conn = ps.panel_db()
row = conn.execute("SELECT * FROM resellers WHERE username=?", (sys.argv[2],)).fetchone()
conn.close()
if not row:
    print("ERREUR: revendeur introuvable", file=sys.stderr); sys.exit(1)
st = ps.compute_reseller_stats(dict(row))
print("Revendeur        :", st["username"], "(id", str(st["id"]) + ")")
print("Actif            :", "oui" if st["is_active"] else "non")
print("Expiration       :", st["expires_at"] or "aucune", "-", (str(st["days_remaining"]) + " jour(s) restant(s)") if st["days_remaining"] is not None else "")
print("Quota data       :", (str(st["used_quota_mb"]) + " Mo alloues / " + str(st["quota_data_gb"]) + " Go") if st["quota_data_gb"] else "illimite")
print("Configurations   :", str(st["configs_created"]) + (" / " + str(st["max_configs"]) if st["max_configs"] else " (illimite)"))
print("Clients          :", st["clients_count"])
print("Familles         :", ", ".join(st["allowed_configs"]))
PYEOF
    pause
}

web_panel_reseller_create_vpn() {
    local username phone cname days quota fams
    read -rp "Nom d'utilisateur du revendeur : " username || true
    [[ -n "$username" ]] || { error "Nom requis"; return 1; }
    read -rp "Téléphone du client : " phone || true
    read -rp "Nom du client : " cname || true
    read -rp "Durée en jours [30] : " days || true
    read -rp "Quota data du client en Mo (0 = illimité) : " quota || true
    echo -e "  ${WHITE}Familles disponibles :${NC} mtn500, mtn150, orange, orange_fast, orange_fast2, orange_fast3, orange_fast4, orange_fast5, mtn_unlimited, zivpn, sshslowdns, v2raydns"
    read -rp "Familles à créer (clés séparées par virgule) : " fams || true
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" python3 - "${web_panel_dir}" "$username" "$phone" "$cname" "$days" "$quota" "$fams" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
username, phone, cname, days, quota, fams = sys.argv[2:8]
try:
    ps.init_panel_schema()
    conn = ps.panel_db()
    row = conn.execute("SELECT * FROM resellers WHERE username=?", (username,)).fetchone()
    conn.close()
    if not row:
        raise ps.PanelError(404, "Revendeur introuvable")
    families = [x.strip() for x in fams.replace(";", ",").split(",") if x.strip()]
    data = {
        "phone": phone, "name": cname, "account_type": "jours",
        "duration": int(days or 30), "quota_mb": int(quota or 0), "families": families,
    }
    res = ps.create_reseller_client(dict(row), data, actor=username)
    u = res["user"]; cfgs = res["configs"]
    print("Client cree : #%s %s (%s)" % (u["id"], u["phone"], u.get("name") or "-"))
    print("Code activation :", u["activation_code"])
    print("Expiration      :", u["expires_at"])
    print("Quota           :", u["quota_human"])
    print("Configurations  :", len(cfgs), "- synchro:", "ok" if res.get("sync_ok") else "ECHEC")
    for c in cfgs:
        print(" - #%s %s %s:%s %s" % (c.get("id"), c.get("label") or c.get("mode") or c.get("isp"), c.get("server_address"), c.get("server_port"), c.get("transport") or c.get("protocol")))
        for k in ("ssh_user", "ssh_pass", "xray_uuid", "zivpn_password", "nameserver", "slowdns_pubkey"):
            if c.get(k):
                print("     %s: %s" % (k, c.get(k)))
except Exception as e:
    print("ERREUR:", e, file=sys.stderr); sys.exit(1)
PYEOF
    local rc=$?
    [[ $rc -eq 0 ]] && success "Compte client créé" || error "Création impossible"
    pause
}

web_panel_reseller_list_vpn() {
    local username
    read -rp "Nom d'utilisateur du revendeur : " username || true
    [[ -n "$username" ]] || { error "Nom requis"; return 1; }
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" python3 - "${web_panel_dir}" "$username" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
ps.init_panel_schema()
conn = ps.panel_db()
row = conn.execute("SELECT * FROM resellers WHERE username=?", (sys.argv[2],)).fetchone()
conn.close()
if not row:
    print("ERREUR: revendeur introuvable", file=sys.stderr); sys.exit(1)
clients = ps.reseller_clients_rows(row["id"])
if not clients:
    print("Aucun client pour ce revendeur.")
else:
    print(f"{'Map':>4} {'Compte':>7} {'Telephone':<14} {'Nom':<18} {'Statut':<8} {'Quota':>18} {'Cfg':>4} {'Expiration':<19}")
    for c in clients:
        quota = f"{ps.fmt_bytes(c.get('bytes_used',0))}/{ps.fmt_bytes(int(c.get('quota_mb',0))*1024*1024)}" if c.get('quota_mb') else "illimite"
        print(f"{c['id']:>4} {str(c.get('user_id') or '-'):>7} {str(c.get('phone','') or '-'):<14} {str(c.get('name','') or '')[:18]:<18} {str(c.get('status','')):<8} {quota:>18} {str(c.get('config_count',0)):>4} {str(c.get('expires_at') or '-'):<19}")
PYEOF
    pause
}

web_panel_reseller_delete_vpn() {
    local username mid
    read -rp "Nom d'utilisateur du revendeur : " username || true
    [[ -n "$username" ]] || { error "Nom requis"; return 1; }
    read -rp "Identifiant du mapping client (colonne Map) : " mid || true
    [[ -n "$mid" ]] || { error "Identifiant requis"; return 1; }
    STIVAROS_DIR="${INSTALL_DIR}" STIVAROS_DB="${DB_PATH}" STIVAROS_PANEL_DB="${web_panel_db}" python3 - "${web_panel_dir}" "$username" "$mid" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
import panel_server as ps
ps.init_panel_schema()
conn = ps.panel_db()
row = conn.execute("SELECT * FROM resellers WHERE username=?", (sys.argv[2],)).fetchone()
conn.close()
if not row:
    print("ERREUR: revendeur introuvable", file=sys.stderr); sys.exit(1)
r = dict(row)
try:
    detail = ps.get_reseller_client_detail(r["id"], int(sys.argv[3]))
except Exception as e:
    print("ERREUR:", e, file=sys.stderr); sys.exit(1)
u = detail["user"]
print("Client cible : #%s %s (%s) - %s configs" % (u["id"], u["phone"], u.get("name") or "-", len(detail["configs"])))
if not u.get("active"):
    pass
conf = input("Confirmer la suppression de ce client et de ses configurations ? (oui/non) : ").strip()
if conf != "oui":
    print("Annule."); sys.exit(0)
res = ps.delete_reseller_client_record(r, int(sys.argv[3]), str(u["phone"]), actor=r["username"])
print("Client supprime. Synchronisation:", "ok" if res.get("sync_ok") else "echec")
PYEOF
    pause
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
