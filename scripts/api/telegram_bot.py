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
            [InlineKeyboardButton("1. XRAY (MTN 150/100 + Orange illimité)", callback_data="cfg_1")],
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

        # 1) XRAY (MTN 150/100 + Orange illimité)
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
        if want_xray: msg += "\n• MTN 150Mo/100Mo : inclus"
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
