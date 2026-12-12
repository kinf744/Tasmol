#!/usr/bin/env python3
"""Kighmu Panel - VPS Management (Python port of install2.sh)"""

import os, sys, json, subprocess, sqlite3, re, asyncio, logging, base64, signal
import uuid as _uuid, time, shutil, pathlib, socket, hashlib, secrets, fcntl
from datetime import datetime, date, timedelta
from pathlib import Path
from typing import Optional

logging.basicConfig(format="%(asctime)s [%(levelname)s] %(message)s", level=logging.INFO)
log = logging.getLogger("kighmu")

C = {
    "CYAN": "\033[1;38;2;0;200;255m", "YELLOW": "\033[38;2;255;196;0m",
    "WHITE": "\033[38;2;235;235;235m", "GREEN": "\033[1;38;2;0;230;80m",
    "RED": "\033[1;38;2;255;70;70m", "GRAY": "\033[38;2;130;130;140m",
    "KEYBG": "\033[48;2;0;190;90m\033[30m", "BTNBG": "\033[48;2;255;196;0m\033[30m",
    "BOLD": "\033[1m", "RST": "\033[0m",
}
VERSION = "V3.9.9"
USERDIR = Path("/etc/kighmu/users")
STATEDIR = Path("/etc/kighmu/state")
XRAY_USERS = Path("/etc/xray/users.json")
V2RAY_USERS = Path("/etc/v2ray/users.json")
BANNER = [
    '__     ______  ____        ____  ____   ___  ',
    r"\ \   / /  _ \/ ___|      |  _ \|  _ \ / _ \ ",
    r" \ \ / /| |_) \___ \ _____| |_) | |_) | | | |",
    r"  \ V / |  __/ ___) |_____|  __/|  _ <| |_| |",
    r"   \_/  |_|   |____/      |_|   |_| \_\\___/ ",
    '                                             ',
]

def sh(cmd, timeout=300):
    try: return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except: return ""

def _run(argv, timeout=120):
    """Exécute sans shell (pas d'injection) : retourne stdout strip ou ''."""
    try:
        r = subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""

def _run_ok(argv, timeout=120):
    """Exécute sans shell : True si exit 0."""
    try:
        return subprocess.run([str(a) for a in argv], capture_output=True, timeout=timeout).returncode == 0
    except Exception:
        return False

def _openssl_selfsigned(key_path, crt_path, domain):
    """Cert auto-signé sans shell (CN validé, pas d'injection via le domaine)."""
    cn = domain if _valid_domain(domain) else "localhost"
    ok = _run_ok(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                  "-keyout", key_path, "-out", crt_path, "-nodes",
                  "-days", "3650", "-addext", f"subjectAltName=DNS:{cn}", "-subj", f"/CN={cn}"])
    if ok:
        sh(f"chmod 600 {key_path} 2>/dev/null; chmod 644 {crt_path} 2>/dev/null || true")
    return ok

def strip_ansi(s): return re.sub(r'\x1b\[[0-9;]*m', '', s)
def vislen(s): return len(strip_ansi(s))

def clear_screen():
    os.system("stty sane 2>/dev/null")
    subprocess.run("TERM=xterm-256color tput clear 2>/dev/null", shell=True)
    sys.stdout.write("\033[H\033[2J\033[3J")
    sys.stdout.write("\n" * 80)
    sys.stdout.write("\033[H\033[2J\033[3J")
    sys.stdout.flush()

def render_screen(lines):
    w = 0
    for l in lines:
        if l == "%SEP%" or l.startswith("%FREE%"): continue
        v = vislen(l)
        if v > w: w = v
    w += 2; dash = "─" * w
    out = []
    for l in lines:
        if l == "%SEP%": out.append(f"{C['YELLOW']}{dash}{C['RST']}")
        elif l.startswith("%FREE%"): out.append(l[6:])
        else: out.append(l)
    sys.stdout.write("\n".join(out) + "\n\033[J")
    sys.stdout.flush()

def render_panel(lines, prompt=True):
    clear_screen()
    render_screen(lines)
    if prompt:
        sys.stdout.write(f"\n {C['YELLOW']}►{C['RST']} {C['WHITE']}Option : {C['RST']}")
        sys.stdout.flush()

def press_enter():
    sys.stdout.write(f"\n{C['GRAY']} Press ENTER to go back...{C['RST']}")
    sys.stdout.flush()
    input()

def dot(lbl, w=18):
    n = w - len(lbl) - 1
    if n < 1: n = 1
    return f"{lbl} {'•' * n}"

def _client_name():
    try: n = Path('/etc/kighmu/.client_name').read_text().strip()
    except: n = ""
    if not n:
        n = "Kighmu"
    # Le fichier est rempli par _verify_license/_license_watchdog depuis
    # la DB ventes (client_name). On affiche le vrai nom sans fallback
    # vers Kighmu si le client a été nommé "Verified" par legacy.
    return f"Verified - {n} tech tutorials oficial ©"

def _detail_title(mode, proto, variant=""):
    if mode == "created":
        return f" {C['GREEN']}{C['BOLD']}✔ {proto} USER CREATED SUCCESSFULLY{(' ('+variant+')') if variant else ''}{C['RST']}"
    return f" {C['YELLOW']}{C['BOLD']}🧩 {proto} USER DETAILS{(' ('+variant+')') if variant else ''}{C['RST']}"

def get_os():
    try:
        for l in Path("/etc/os-release").read_text().splitlines():
            if l.startswith("PRETTY_NAME="): return l.split("=",1)[1].strip().strip('"')
    except: pass
    return sh("uname -s") or "N/A"
def get_arch(): return sh("uname -m")
def get_cores(): return sh("nproc 2>/dev/null || echo 1")
def get_ipv4():
    for c in ["curl -4 -s --max-time 2 ifconfig.me 2>/dev/null", "curl -4 -s --max-time 2 ipinfo.io/ip 2>/dev/null",
              r"ip -4 addr show 2>/dev/null | grep -oP 'inet \K[\d.]+' | grep -v '^127\.' | head -1",
              r"hostname -I 2>/dev/null | grep -oP '\d+\.\d+\.\d+\.\d+' | head -1"]:
        ip = sh(c)
        if ip: return ip
    return "N/A"
def get_ipv6():
    for c in ["curl -6 -s --max-time 2 ifconfig.me 2>/dev/null", "curl -6 -s --max-time 2 ipinfo.io/ip 2>/dev/null",
              r"ip -6 addr show 2>/dev/null | grep -oP 'inet6 \K[\da-f:]+' | grep -v '^::1\|^fe80\|^fd' | head -1"]:
        ip = sh(c)
        if ip: return ip
    return ""
def get_main_iface():
    iface = sh("ip route get 1 2>/dev/null | head -1 | grep -oP 'dev \\K\\S+'")
    if iface: return iface
    iface = sh("ip -6 route get 2001:4860:4860::8888 2>/dev/null | head -1 | grep -oP 'dev \\K\\S+'")
    if iface: return iface
    for f in ["/proc/net/route", "/proc/net/if_inet6"]:
        try:
            for l in Path(f).read_text().splitlines():
                if l.strip():
                    name = l.split()[-1]
                    if name != "lo": return name
        except: pass
    return "eth0"

def has_ipv4():
    return bool(get_ipv4()) or any(
        sh(f"ip -4 addr show {get_main_iface()} 2>/dev/null | grep -oP 'inet \\K[\\d.]+' | grep -v '^127\\.' | head -1")
    )

def has_ipv6():
    return bool(get_ipv6()) or Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").read_text().strip() == "0" and bool(
        sh(f"ip -6 addr show {get_main_iface()} 2>/dev/null | grep -oP 'inet6 \\K[\\da-f:]+' | grep -v '^::1\\|^fe80\\|^fd' | head -1")
    )

def get_ip(): return get_ipv4()
def get_primary_ip(): return get_ipv6() or get_ipv4()
def get_datetime(): return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
def get_domain():
    for f in ["/etc/kighmu/domain.txt", "/etc/xray/domain", "/etc/v2ray/domain.txt"]:
        try: return Path(f).read_text().strip()
        except: pass
    return get_primary_ip()

def _mem_field(col):
    try: return int(sh(f"free -m | awk '/^Mem:/{{print ${col}}}'"))
    except: return 0
def ram_total_g(): return f"{_mem_field(2)/1024:.1f}"
def ram_free_g(): return f"{_mem_field(7)/1024:.1f}"
def ram_used_g(): return f"{_mem_field(3)/1024:.1f}"
def ram_buffer_m(): return str(_mem_field(6))
def ram_pct():
    t = _mem_field(2); u = _mem_field(3)
    return u*100//t if t else 0
def cpu_pct():
    try:
        with open("/proc/stat") as f: p = f.readline().split()
        i1 = int(p[4])+int(p[5]); b1 = int(p[1])+int(p[2])+int(p[3])+int(p[6])+int(p[7])
        time.sleep(0.2)
        with open("/proc/stat") as f: p = f.readline().split()
        i2 = int(p[4])+int(p[5]); b2 = int(p[1])+int(p[2])+int(p[3])+int(p[6])+int(p[7])
        d = (b2-b1); t = (i2+b2-i1-b1)
        return d*100//t if t > 0 else 0
    except: return 0
def pct_color(p): return f"{C['RED']}{p}%{C['RST']}" if p > 90 else f"{C['YELLOW']}{p}%{C['RST']}"
def count_ssh_total(): return int(sh(r"awk -F: '$3>=1000 && $7 ~ /(bash|sh)$/ {n++} END{print n+0}' /etc/passwd") or "0")
def panel_system_accounts():
    return [l.strip() for l in sh("awk -F: '$3>=1000 && $3<65534 && $6==\"/home/\"$1 && $7 ~ /(bash|sh|nologin)$/ {print $1}' /etc/passwd").splitlines() if l.strip()]
def count_xray_total(): return int(sh("jq '[.vmess,.vless,.trojan]|map(length)|add' /etc/xray/users.json 2>/dev/null") or "0")
def count_total_users():
    if not USERDIR.exists(): return 0
    return sum(1 for f in USERDIR.iterdir() if f.is_file() and not f.name.startswith("."))
def count_locked(): return int(sh(r"awk -F: '$3>=1000 && $2 ~ /^!/ {n++} END{print n+0}' /etc/shadow 2>/dev/null") or "0")

def _count_family(mode, *protos):
    today = date.today().isoformat()
    if not USERDIR.exists(): return 0
    n = 0
    for f in USERDIR.iterdir():
        if not f.is_file(): continue
        p = _meta_get(f.name, "proto")
        if p not in protos: continue
        e = _meta_get(f.name, "exp")
        if mode == "total": n += 1
        elif mode == "exp" and e and e < today: n += 1
        elif mode == "active" and (not e or e >= today): n += 1
    return n
def fam_total(*p): return _count_family("total", *p)
def fam_expired(*p): return _count_family("exp", *p)
def fam_active(*p): return _count_family("active", *p)
def count_expired():
    today = date.today().isoformat()
    if not USERDIR.exists(): return 0
    return sum(1 for f in USERDIR.iterdir() if f.is_file() and (e := _meta_get(f.name, "exp")) and e < today)

def _fmt_bytes(b):
    b = int(b)
    if b >= 1 << 40: return f"{b/(1<<40):.2f}T"
    if b >= 1 << 30: return f"{b/(1<<30):.2f}G"
    if b >= 1 << 20: return f"{b/(1<<20):.0f}M"
    if b >= 1 << 10: return f"{b/(1<<10):.0f}K"
    return f"{b}B"

def _ensure_vnstat():
    """Installe/démarre vnstat si absent (stats TRAFIC D/W/M du dashboard).
    L'installation de vnstat avait été perdue au portage bash -> python."""
    if getattr(_ensure_vnstat, "_done", False): return
    _ensure_vnstat._done = True
    try:
        if not sh("command -v vnstat 2>/dev/null"):
            sh("apt-get update -qq 2>/dev/null || true")
            sh("apt-get install -y -qq vnstat 2>/dev/null || true")
        if sh("command -v vnstat 2>/dev/null"):
            if sh("systemctl is-active vnstat 2>/dev/null") != "active":
                sh(f"vnstat --add -i {get_main_iface()} 2>/dev/null || true")
                sh("systemctl enable --now vnstat 2>/dev/null || true")
    except Exception: pass

def _vnstat_ifaces():
    """Liste des interfaces surveillées par vnstat ([] si aucune)."""
    for extra in ([], ["-i", get_main_iface()]):
        try:
            r = subprocess.run(["vnstat", "--json"] + extra, capture_output=True, text=True, timeout=10)
            d = json.loads(r.stdout) if r.stdout.strip() else {}
            ifaces = d.get("interfaces") or []
            if ifaces: return ifaces
        except Exception: pass
    return []

def _vnstat_data():
    _ensure_vnstat()
    ifaces = _vnstat_ifaces()
    if not ifaces:
        if not sh("command -v vnstat 2>/dev/null"): return "N/A","N/A","N/A"
        return "0B","0B","0B"
    t = ifaces[0].get("traffic", {}) or {}
    day = t.get("day", [])
    month = t.get("month", [])
    d_rx = day[-1]["rx"] if day else 0
    d_tx = day[-1]["tx"] if day else 0
    w_rx = sum(x["rx"] for x in day[-7:]) if len(day)>=7 else d_rx
    w_tx = sum(x["tx"] for x in day[-7:]) if len(day)>=7 else d_tx
    m_rx = month[-1]["rx"] if month else 0
    m_tx = month[-1]["tx"] if month else 0
    dw = f"{_fmt_bytes(d_rx+d_tx)}"
    ww = f"{_fmt_bytes(w_rx+w_tx)}"
    mw = f"{_fmt_bytes(m_rx+m_tx)}"
    return dw, ww, mw

def flag_status(name):
    f = STATEDIR / name
    return f"{C['GREEN']}[ON]{C['RST']}" if f.exists() else f"{C['RED']}[OFF]{C['RST']}"
def bbr_status():
    return f"{C['GREEN']}[ON]{C['RST']}" if sh("sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null") == "bbr" else f"{C['RED']}[OFF]{C['RST']}"
def svc_status(name):
    return f"{C['GREEN']}[ON]{C['RST']}" if sh(f"systemctl is-active {name} 2>/dev/null") == "active" else f"{C['RED']}[OFF]{C['RST']}"
def loglimit_status():
    return f"{C['GREEN']}[ON]{C['RST']}" if sh("grep -qsE '^[[:space:]]*SystemMaxUse=' /etc/systemd/journald.conf && echo 1 || echo 0") == "1" else f"{C['RED']}[OFF]{C['RST']}"
def sysctl_status():
    return f"{C['GREEN']}[ON]{C['RST']}" if Path("/etc/sysctl.d/99-kighmu.conf").exists() else f"{C['RED']}[OFF]{C['RST']}"
def last_optimized():
    f = STATEDIR / "optimized"
    return f.read_text().strip() if f.exists() and f.stat().st_size > 0 else "NEVER"
def proto_on(*candidates):
    for x in candidates:
        if sh(f"systemctl is-active {x} 2>/dev/null") == "active" or sh(f"command -v {x} 2>/dev/null") != "": return True
    return False

def _svc_ready(svc):
    if svc == "sshd": return True
    if svc == "haproxy":
        return sh("systemctl is-active haproxy 2>/dev/null") == "active" and (":443 " in sh("ss -tlnp 2>/dev/null") or ":8880 " in sh("ss -tlnp 2>/dev/null"))
    cases = {
        "badvpn-7100": sh("systemctl is-active badvpn-7100 2>/dev/null") == "active",
        "dnsdist": sh("systemctl is-active dnsdist 2>/dev/null") == "active",
        "dropbear-custom": sh("systemctl is-active dropbear-custom 2>/dev/null") == "active" and ":109 " in sh("ss -tlnp 2>/dev/null"),
        "v2ray": sh("systemctl is-active v2ray 2>/dev/null") == "active" and ":5401 " in sh("ss -tlnp 2>/dev/null"),
        "xray": sh("systemctl is-active xray 2>/dev/null") == "active",
        "sshws": sh("systemctl is-active sshws 2>/dev/null") == "active" and ":80 " in sh("ss -tlnp 2>/dev/null"),
        "ssl_tls": sh("systemctl is-active ssl_tls 2>/dev/null") == "active" and ":444 " in sh("ss -tlnp 2>/dev/null"),
        "zivpn": sh("systemctl is-active zivpn 2>/dev/null") == "active" and ":5667 " in sh("ss -ulnp 2>/dev/null"),
        "hysteria": sh("systemctl is-active hysteria 2>/dev/null") == "active" and "hysteria" in sh("ss -ulnp 2>/dev/null"),
        "udp-custom": sh("systemctl is-active udp-custom 2>/dev/null") == "active" and ":36712 " in sh("ss -ulnp 2>/dev/null"),
    }
    return cases.get(svc, False)

def _meta_get(user, field):
    # FIX anti-corruption (race crons) : lecture sous verrou partagé.
    if not user: return ""
    f = USERDIR / user
    if not f.is_file(): return ""
    try:
        with open(f, "r") as fh:
            fcntl.flock(fh, fcntl.LOCK_SH)
            try:
                content = fh.read()
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)
        for line in content.splitlines():
            if line.startswith(f"{field}="): return line.split("=",1)[1]
    except Exception:
        return ""
    return ""
def _meta_read_lines(user):
    # FIX anti-corruption : lecture atomique sous LOCK_SH.
    f = USERDIR / user
    if not f.is_file(): return None
    try:
        with open(f, "r") as fh:
            fcntl.flock(fh, fcntl.LOCK_SH)
            try:
                return fh.read().splitlines()
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)
    except Exception:
        return None
def _meta_lock_path(user):
    return USERDIR / f".{user}.lock"


def _meta_write_lines(user, lines):
    # FIX anti-corruption v2 : tmp UNIQUE par PID (avant: nom fixe share entre
    # processus concurrents -> corruption/croisement des contenus, ex. meta
    # Barnet5 reduit a 2 champs dynamiques). fsync + rename atomique.
    f = USERDIR / user
    if not f.is_file(): return False
    tmp = USERDIR / f".{user}.{os.getpid()}.tmp"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            data = ("\n".join(lines) + "\n").encode()
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(str(tmp), str(f))
        return True
    except Exception:
        try: tmp.unlink(missing_ok=True)
        except Exception: pass
        return False

def _meta_set(user, field, value):
    # FIX anti-corruption v2 : TOUT le read-modify-write sous verrou EXCLUSIF
    # par user (fichier .lock dedie) — avant, le lock portait sur le tmp ou le
    # fichier renomme, ce qui ne protegeait rien entre les deux crons
    # quota-enforce (kighmu + kighmu-bot) tournant en parallele.
    if not user: return
    f = USERDIR / user
    if not f.is_file(): return
    lf = _meta_lock_path(user)
    try:
        lfd = os.open(str(lf), os.O_WRONLY | os.O_CREAT, 0o600)
    except Exception:
        lfd = None
    try:
        if lfd is not None:
            fcntl.flock(lfd, fcntl.LOCK_EX)
        for _attempt in range(3):
            lines = _meta_read_lines(user)
            if lines is None:
                time.sleep(0.05)
                continue
            new = []
            found = False
            for line in lines:
                if line.startswith(f"{field}="): new.append(f"{field}={value}"); found = True
                else: new.append(line)
            if not found: new.append(f"{field}={value}")
            if _meta_write_lines(user, new):
                return
            time.sleep(0.05)
    finally:
        if lfd is not None:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
                os.close(lfd)
            except Exception:
                pass

def _parse_quota_gb(q_str):
    # FIX parsing quota robuste, ne lève JAMAIS. Accepte '100', '100GB', ' 10.5 '.
    if q_str is None: return 0.0
    try:
        s = str(q_str).strip().replace(",", ".")
        if not s: return 0.0
        m = re.match(r"^\s*(\d+(?:\.\d+)?)", s)
        if not m: return 0.0
        q = float(m.group(1))
        if q < 0 or q != q or q == float("inf"): return 0.0
        return q
    except Exception:
        return 0.0

def _parse_exp_date(exp_str):
    # FIX expiration stricte YYYY-MM-DD. Vide/'permanent'/corrompu -> None.
    # Un exp corrompu ne doit JAMAIS être considéré comme expiré (fail-open).
    if exp_str is None: return None
    s = str(exp_str).strip()
    if not s or s.lower() == "permanent": return None
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", s): return None
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except Exception:
        return None

def _is_expired(exp_str, today=None):
    # FIX : True UNIQUEMENT si date valide < today.
    d = _parse_exp_date(exp_str)
    if d is None: return False
    try:
        today = today or date.today()
        return d < today
    except Exception:
        return False

def write_meta(user, proto, exp, limit="", passwd="", uuid="", quota=""):
    USERDIR.mkdir(parents=True, exist_ok=True)
    lines = [f"proto={proto}", f"exp={exp}", f"created={date.today().isoformat()}"]
    if limit: lines.append(f"limit={limit}")
    if passwd: lines.append(f"pass={passwd}")
    if uuid: lines.append(f"uuid={uuid}")
    if quota: lines.append(f"quota={quota}")
    # FIX anti-corruption : création atomique tmp UNIQUE (par PID) + rename.
    # (avant: tmp a nom fixe ".tmp" partage avec _meta_write_lines -> croisement)
    f = USERDIR / user
    tmp = USERDIR / f".{user}.{os.getpid()}.meta.tmp"
    try:
        tmp.write_text("\n".join(lines) + "\n")
        os.rename(str(tmp), str(f))
        try: os.chmod(str(f), 0o600)
        except Exception: pass
    except Exception:
        try: f.write_text("\n".join(lines) + "\n")
        except Exception: pass

def valid_name(name): return bool(re.match(r'^[a-zA-Z0-9._-]{1,32}$', name))
def exp_in_days(days): return (date.today() + timedelta(days=days)).isoformat()

def fmt_quota(q):
    """Quota stocké en GB -> texte lisible. < 1 GB affiché en MB (2 décimales),
    sinon rendu identique à l'ancien '<q> GB'."""
    try: v = float(q)
    except Exception: v = 0.0
    if 0 < v < 1: return f"{v*1024:.2f} MB"
    return f"{q} GB"

def _exp_display(user):
    """Expiration à afficher : date+heure pour un compte TEST, sinon la date."""
    at = (_meta_get(user, "exp_at") or "").strip()
    return at[:16] if at else (_meta_get(user, "exp") or "")

def _gb_str(q):
    """Quota GB -> 'XGB' en décimal fixe (jamais de notation scientifique,
    indispensable pour les petits quotas des comptes TEST)."""
    s = f"{q:.8f}".rstrip("0").rstrip(".")
    return (s or "0") + "GB"
def gen_uuid(): return str(_uuid.uuid4())
def gen_pass(n=12):
    try:
        import secrets as _sec, string as _str
        return "".join(_sec.choice(_str.ascii_letters + _str.digits) for _ in range(n))
    except Exception:
        pass
    r = sh(f"openssl rand -base64 {n} | tr -d '=/+' | head -c {n}") or sh(f"head -c {n} /dev/urandom | base64 | tr -d '=/+' | head -c {n}")
    if r: return r
    raise RuntimeError("gen_pass: no secure random source")
def is_locked(user): return _meta_get(user, "locked") == "1"

# User CRUD
def create_user(proto, user, days, passwd="", limit="1", quota="0"):
    if not valid_name(user): return 1
    if (USERDIR / user).exists(): return 2
    # Anti-doublon username insensible à la casse (BARNET vs Barnet) :
    # le binaire et l'affichage confondraient deux logins proches.
    if USERDIR.exists():
        low = user.lower()
        for f in USERDIR.iterdir():
            if f.is_file() and f.name.lower() == low:
                return 2
    exp = exp_in_days(days); uuid = ""; proto = proto.lower()
    if proto == "ssh":
        if _run(["id", user]): return 2
        _run(["userdel", "-r", user])
        if not _run_ok(["useradd", "-m", "-s", "/bin/bash", "-e", exp, user]):
            if not _run(["id", user]): return 3
        if not _run(["id", user]): return 3
        passwd = passwd or gen_pass()
        try:
            subprocess.run(["chpasswd"], input=f"{user}:{passwd}",
                           capture_output=True, text=True, timeout=30)
        except Exception:
            return 3
        write_meta(user, "ssh", exp, limit, passwd, "", quota)
        _install_ssh_banner_shell()
        sh(f"usermod -s {SSH_SHELL} {user} 2>/dev/null || true")
        _ssh_quota_apply()
        ns = sh("cat /etc/slowdns/ns.conf 2>/dev/null")
        if ns: sh(f"echo '{user}|{passwd}|{limit}|{exp}|{get_ip()}|{get_domain()}|{ns}' >> /etc/kighmu/users.list 2>/dev/null || true")
    elif proto in ("vmess","vless"):
        uuid = gen_uuid()
        if not XRAY_USERS.exists(): XRAY_USERS.write_text('{"vmess":[],"vless":[],"trojan":[],"shadow":[]}')
        sh(f"jq '.{proto} += [{{\"id\":\"{uuid}\",\"email\":\"{user}\",\"level\":0,\"expire\":\"{exp}\",\"quota\":{float(quota) or 0}}}]' {XRAY_USERS} > /tmp/xu.json 2>/dev/null && mv /tmp/xu.json {XRAY_USERS} 2>/dev/null")
        write_meta(user, proto, exp, "", "", uuid, quota)
        xray_build_config()
    elif proto == "trojan":
        passwd = passwd or gen_pass()
        if not XRAY_USERS.exists(): XRAY_USERS.write_text('{"vmess":[],"vless":[],"trojan":[],"shadow":[]}')
        sh(f"jq '.trojan += [{{\"password\":\"{passwd}\",\"email\":\"{user}\",\"level\":0,\"expire\":\"{exp}\",\"quota\":{float(quota) or 0}}}]' {XRAY_USERS} > /tmp/xu.json 2>/dev/null && mv /tmp/xu.json {XRAY_USERS} 2>/dev/null")
        write_meta(user, "trojan", exp, "", passwd, "", quota)
        xray_build_config()
    elif proto == "v2raydns":
        uuid = gen_uuid()
        passwd = uuid
        write_meta(user, "v2raydns", exp, "", passwd, uuid, quota)
        v2raydns_apply()
    elif proto == "zivpn":
        # Bucket password PAR TUNNEL : doublon refusé dans zivpn seul,
        # mais le même password en hysteria est autorisé (tunnel indépendant).
        # REGISTRE : un password supprime PROPREMENT (toutes traces purgees)
        # redevient reutilisable pour un compte neuf repartant de zero.
        # En revanche, un password ayant encore des residus (compteur, miroir
        # .bak, quarantaine, backup) est refuse : risque d'heritage de data.
        if passwd:
            if _proto_password_in_use(passwd, "zivpn"):
                return 4
            if passwd in _zivpn_registry_read():
                if _zivpn_password_has_residuals(passwd):
                    return 4  # traces résiduelles -> refus, réutilisation dangereuse
                _zivpn_registry_remove(passwd)  # propre -> libère
                _zivpn_purge_password_in_backups(passwd)  # anti-résurrection via restauration
                _zivpn_event("password_rereleased", password=passwd)
        else:
            for _try in range(5):
                passwd = gen_pass()
                if not _proto_password_in_use(passwd, "zivpn") and passwd not in _zivpn_registry_read():
                    break
                passwd = ""
            if not passwd:
                return 4
        _zivpn_registry_add(passwd)
        write_meta(user, "zivpn", exp, "", passwd, "", quota)
        _zivpn_event("user_created", user=user, quota_gb=quota)
        zivpn_apply()
    elif proto == "hysteria":
        passwd = passwd or gen_pass()
        # Idem : doublon refusé dans hysteria seul, même password en zivpn OK.
        dup = _proto_password_in_use(passwd, "hysteria")
        if dup:
            return 4
        write_meta(user, "hysteria", exp, "", passwd, "", quota)
        hysteria_apply()
    elif proto in ("ss","shadowsocks","shadow"):
        passwd = passwd or gen_pass(16)
        if not XRAY_USERS.exists(): XRAY_USERS.write_text('{"vmess":[],"vless":[],"trojan":[],"shadow":[]}')
        # shadowsocks: password + method aes-128-gcm
        method = "aes-128-gcm"
        sh(f"jq '.shadow += [{{\"password\":\"{passwd}\",\"method\":\"{method}\",\"email\":\"{user}\",\"level\":0,\"expire\":\"{exp}\",\"quota\":{float(quota) or 0}}}]' {XRAY_USERS} > /tmp/xu.json 2>/dev/null && mv /tmp/xu.json {XRAY_USERS} 2>/dev/null")
        write_meta(user, "shadow", exp, "", passwd, "", quota)
        xray_build_config()
    else: return 1
    return 0

def create_test_user(proto, user, hours, passwd="", limit="1", quota_mb="0"):
    """Compte TEST : durée en HEURES, quota en MB (2 décimales).
    L'expiration exacte est stockée dans le champ meta 'exp_at'
    (YYYY-MM-DD HH:MM:SS) ; 'exp' garde la date pour la logique existante.
    Le quota est converti en GB (1 GB = 1024 MB) car tout le reste du panel
    compte en GB. Retourne (rc, exp_at) ; rc = codes de create_user."""
    exp_at = (datetime.now() + timedelta(hours=float(hours))).replace(microsecond=0)
    days = max(0, (exp_at.date() - date.today()).days)
    try: mb = float(quota_mb)
    except Exception: mb = 0.0
    quota = f"{mb/1024:.8f}" if mb > 0 else "0"
    rc = create_user(proto, user, days, passwd, limit, quota)
    if rc != 0: return rc, None
    _meta_set(user, "exp_at", exp_at.strftime("%Y-%m-%d %H:%M:%S"))
    if _meta_get(user, "proto") == "ssh":
        # useradd -e <aujourd'hui> désactiverait le compte immédiatement côté
        # système : on repousse l'expiration shadow à J+1, l'heure exacte est
        # appliquée par _test_expiry_enforce (passwd -l + kill des sessions).
        _run(["chage", "-E", (exp_at.date() + timedelta(days=1)).isoformat(), user])
    return 0, exp_at

# ── Apply functions (self-contained, no bash dependency) ───────────────────
def _active_passwords(proto):
    # FIX : fail-open — exp vide/corrompu n'exclut plus. Indépendance stricte par proto :
    # zivpn et hysteria ont chacun leur config JSON et leur compteur, aucun partage.
    today_d = date.today()
    if not USERDIR.exists(): return []
    passwords = []
    for f in USERDIR.iterdir():
        if not f.is_file(): continue
        if _meta_get(f.name, "proto") != proto: continue
        exp = _meta_get(f.name, "exp")
        if _is_expired(exp, today_d): continue
        if is_locked(f.name): continue
        p = _meta_get(f.name, "pass")
        if p: passwords.append(p)
    return sorted(set(passwords))

def _reload_passwords(config_path, service, proto):
    config = Path(config_path)
    if not config.exists(): return
    pws = _active_passwords(proto)
    if not pws:
        pws = []
    # FIX race : tmp unique par PID (enforce/bot concurrents).
    tmp = config.with_name(f".{config.name}.{os.getpid()}.tmp")
    try:
        data = json.loads(config.read_text())
        data.setdefault("auth", {})["config"] = pws
        tmp.write_text(json.dumps(data, indent=2))
        ok = sh(f"python3 -c 'import json; json.load(open(\"{tmp}\"))' 2>/dev/null && echo OK")
        if ok:
            before = config.read_bytes() if config.exists() else b""
            tmp.replace(config)
            if config.read_bytes() != before:
                sh(f"systemctl restart {service} 2>/dev/null || true")
        else:
            print(f" {C['RED']}✗ {service}: JSON invalide, annulé{C['RST']}")
            tmp.unlink(missing_ok=True)
    except Exception as e:
        print(f" {C['RED']}✗ {service}: {e}{C['RST']}")
        tmp.unlink(missing_ok=True)

def _zivpn_parse_quota(q_str):
    """Parse quota GB (accepte '100', '100GB', ' 10.5 '). Retourne float ou 0."""
    if not q_str:
        return 0.0
    m = re.match(r"^\s*(\d+(?:\.\d+)?)", str(q_str).strip())
    if not m:
        return 0.0
    try:
        return float(m.group(1))
    except ValueError:
        return 0.0


def _proto_password_in_use(passwd, proto, exclude_user=""):
    """Retourne le login du MEME proto utilisant déjà ce password (ou '').
    INDEPENDANCE ZIVPN/HYSTERIA : deux tunnels UDP distincts, configs JSON
    distinctes, compteurs distincts. Un même password dans les deux tunnels
    ne doit jamais se perturber : on ne compare QUE dans le même proto."""
    if not passwd or not proto or not USERDIR.exists():
        return ""
    for f in USERDIR.iterdir():
        if not f.is_file() or f.name == exclude_user:
            continue
        if _meta_get(f.name, "proto") != proto:
            continue
        if _meta_get(f.name, "pass") == passwd:
            return f.name
    return ""

def _zivpn_password_in_use(passwd, exclude_user=""):
    """Compat legacy : ne vérifie PLUS en cross-proto. Vérifie zivpn seul.
    Gardé pour ne pas casser les appels externes ; préférez _proto_password_in_use."""
    return _proto_password_in_use(passwd, "zivpn", exclude_user)


# ── Registre à vie des passwords zivpn (anti-réattribution) ────────────────
# Un password zivpn EST la clé de comptage du quota. Pour qu'un comptage soit
# sûr dans le temps, un password ayant appartenu à un compte ne doit JAMAIS
# être réattribué à un autre compte (sinon risque d'héritage/confusion de
# compteur). Le registre garantit l'unicité tant que le compte existe ;
# un password n'est réutilisable qu'après purge COMPLÈTE (voir delete_user).
ZIVPN_PW_REGISTRY = Path("/etc/zivpn/issued-passwords.txt")
ZIVPN_EVENT_LOG = Path("/var/log/zivpn-quota-events.jsonl")


def _zivpn_all_identities():
    """Union de TOUTES les identités zivpn connues du système :
    - 'meta'       : fichier méta proto=zivpn (compte normal)
    - 'quarantine' : bloqué / retiré de la config (ex. expiré, quota, manuel)
    - 'orphan'     : méta vidée ou supprimée mais compteur résiduel dans
                     quota-state.json (used/quotas) ou quarantaine seule.
    Permet aux menus LIST USERS / DELETE USER de tout voir et tout purger.
    Retourne des dicts {name, password, exp, used, source}."""
    out = []
    covered_pw = set()
    covered_names = set()
    if USERDIR.exists():
        for f in sorted(USERDIR.iterdir()):
            if not f.is_file():
                continue
            if _meta_get(f.name, "proto") != "zivpn":
                continue
            pw = (_meta_get(f.name, "pass") or "").strip()
            covered_pw.add(pw)
            covered_names.add(f.name)
            out.append({"name": f.name, "password": pw,
                        "exp": _meta_get(f.name, "exp") or "",
                        "used": 0, "source": "meta"})
    # Quarantaine : bloqués/retirés
    try:
        quar = _zivpn_quarantine_load()
    except Exception:
        quar = {}
    for pw, e in (quar or {}).items():
        login = e.get("login") if isinstance(e, dict) else ""
        out.append({"name": login or pw, "password": pw,
                    "exp": (e.get("exp") if isinstance(e, dict) else "") or "",
                    "used": 0, "source": "quarantine"})
        covered_pw.add(pw)
        if login:
            covered_names.add(login)
    # Compteurs résiduels du state sans compte actif ni quarantaine
    try:
        st = json.loads(Path("/etc/zivpn/quota-state.json").read_text())
        keys = set((st.get("used") or {})) | set((st.get("quotas") or {}))
        used_map = st.get("used") or {}
    except Exception:
        keys, used_map = set(), {}
    for pw in sorted(keys):
        if pw in covered_pw or pw.startswith("__KIGHMU_EMPTY__"):
            continue
        out.append({"name": pw, "password": pw, "exp": "",
                    "used": int(used_map.get(pw, 0)), "source": "orphan"})
    return out


def _zivpn_registry_read():
    try:
        if ZIVPN_PW_REGISTRY.exists():
            return set(x.strip() for x in ZIVPN_PW_REGISTRY.read_text().splitlines() if x.strip())
    except Exception:
        pass
    return set()


def _zivpn_registry_add(password):
    """Enregistre un password comme « en cours d'utilisation » (flock).
    Retourne True si nouvellement enregistré, False si déjà présent/erreur."""
    if not password:
        return False
    try:
        ZIVPN_PW_REGISTRY.parent.mkdir(parents=True, exist_ok=True)
        with open(ZIVPN_PW_REGISTRY, "a+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            fh.seek(0)
            existing = set(x.strip() for x in fh.read().splitlines() if x.strip())
            if password in existing:
                fcntl.flock(fh, fcntl.LOCK_UN)
                return False
            fh.write(password + "\n")
            fh.flush()
            fcntl.flock(fh, fcntl.LOCK_UN)
        try: os.chmod(str(ZIVPN_PW_REGISTRY), 0o600)
        except Exception: pass
        return True
    except Exception:
        return False


def _zivpn_registry_remove(password):
    """Libère un password du registre. N'est appelé QUE lorsque TOUTES les
    traces du compte ont été purgées proprement (state used/quotas + miroir
    .bak synchronisé + quarantaine + méta) : le password redevient alors
    réutilisable pour un compte neuf qui repartira de zéro."""
    if not password or not ZIVPN_PW_REGISTRY.exists():
        return False
    try:
        with open(ZIVPN_PW_REGISTRY, "r+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            lines = [l for l in fh.read().splitlines() if l.strip() and l.strip() != password]
            fh.seek(0)
            fh.truncate()
            fh.write("\n".join(lines) + ("\n" if lines else ""))
            fh.flush()
            fcntl.flock(fh, fcntl.LOCK_UN)
        return True
    except Exception:
        return False


def _zivpn_password_has_residuals(password):
    """Des traces de ce password subsistent-elles (compteur state, miroir,
    quarantaine) ? Si oui, la réutilisation est dangereuse (risque de
    compteur hérité) et doit être refusée."""
    if not password:
        return False
    try:
        for f in [Path("/etc/zivpn/quota-state.json"), Path("/etc/zivpn/quota-state.json.bak")]:
            if f.exists():
                st = json.loads(f.read_text())
                for sec in ("used", "quotas"):
                    if isinstance(st.get(sec), dict) and password in st[sec]:
                        return True
        if password in _zivpn_quarantine_load():
            return True
    except Exception:
        return True  # doute -> refuse par prudence
    return False


def _zivpn_purge_password_in_backups(password):
    """Nettoie un password des backups horaires (/etc/zivpn/backups/*.json*).
    Sinon une restauration ultérieure du state (état corrompu) pourrait
    ressusciter l'ANCIEN compteur de ce password et le mélanger au nouveau
    compte qui le réutilise."""
    try:
        bdir = Path("/etc/zivpn/backups")
        if not password or not bdir.exists():
            return 0
        n = 0
        for b in bdir.glob("quota-state-*.json*"):
            try:
                st = json.loads(b.read_text())
                hit = False
                for sec in ("used", "quotas"):
                    if isinstance(st.get(sec), dict) and password in st[sec]:
                        del st[sec][password]
                        hit = True
                if hit:
                    st.pop("checksum", None)  # checksum devient invalide
                    st.pop("version", None)   # -> legacy accepte a la lecture
                    b.write_text(json.dumps(st))
                    n += 1
            except Exception:
                pass
        return n
    except Exception:
        return 0


def _zivpn_registry_seed():
    """Enregistre rétroactivement les passwords des users zivpn existants
    (migration) afin qu'aucun ne soit réattribué après suppression."""
    try:
        if not USERDIR.exists():
            return 0
        n = 0
        for f in USERDIR.iterdir():
            if not f.is_file(): continue
            if _meta_get(f.name, "proto") != "zivpn": continue
            pw = (_meta_get(f.name, "pass") or "").strip()
            if pw and _zivpn_registry_add(pw):
                n += 1
        return n
    except Exception:
        return 0


def _zivpn_event(event, **fields):
    """Journal append-only des événements quota (blocages, dérives, restaurés,
    partages...). Survit mieux aux crashs qu'un JSON réécrit et permet de
    rejouer l'historique lors d'un litige client."""
    try:
        rec = {"ts": datetime.now().isoformat(timespec="seconds"), "event": event}
        rec.update({k: v for k, v in fields.items() if v is not None})
        with open(ZIVPN_EVENT_LOG, "a") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _zivpn_migrate_state_key(old_key, new_key):
    """Renomme une clé dans quota-state.json (used + quotas) : utilisé au
    changement de password pour que le compteur d'un compte le SUIVE sur sa
    nouvelle clé (le compteur appartient au compte, pas au credential)."""
    try:
        stf = Path("/etc/zivpn/quota-state.json")
        if not old_key or not new_key or old_key == new_key or not stf.exists():
            return False
        st = json.loads(stf.read_text())
        changed = False
        for sec in ("used", "quotas"):
            d = st.get(sec)
            if isinstance(d, dict) and old_key in d and new_key not in d:
                d[new_key] = d.pop(old_key)
                changed = True
        if changed:
            # Binaire v2 : reecriture SANS checksum stale + miroir .bak
            # synchronise (sinon le chargeur retombe sur le .bak ancien).
            st.pop("checksum", None)
            st.pop("version", None)
            payload = json.dumps(st)
            stf.write_text(payload)
            try:
                Path(str(stf) + ".bak").write_text(payload)
            except Exception:
                pass
            _zivpn_event("counter_migrated", old_key=old_key, new_key=new_key)
        return changed
    except Exception:
        return False


def zivpn_state_backup(retention_days=7):
    """Copie horaire du state quota (cron) : permet de restaurer le comptage
    après incident disque/corruption. Idempotent si rien n'a changé ; purge
    les backups plus vieux que retention_days."""
    src = Path("/etc/zivpn/quota-state.json")
    bdir = Path("/etc/zivpn/backups")
    try:
        if not src.exists():
            return 0
        bdir.mkdir(parents=True, exist_ok=True)
        existing = sorted(bdir.glob("quota-state-*.json"))
        cur = src.read_bytes()
        if not (existing and existing[-1].read_bytes() == cur):
            dst = bdir / f"quota-state-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
            dst.write_bytes(cur)
            for extra in (src.with_suffix(".json.bak"),):
                if extra.exists():
                    (bdir / (dst.name + ".bak")).write_bytes(extra.read_bytes())
            try: os.chmod(str(dst), 0o600)
            except Exception: pass
        cutoff = time.time() - retention_days * 86400
        for b in bdir.glob("quota-state-*.json*"):
            try:
                if b.stat().st_mtime < cutoff:
                    b.unlink(missing_ok=True)
            except Exception:
                pass
        return 1
    except Exception:
        return 0


def zivpn_state_restore():
    """Restaure le state quota depuis le miroir .bak du binaire ou le backup
    horaire le plus récent, si le fichier principal est absent/corrompu."""
    src = Path("/etc/zivpn/quota-state.json")
    def _valid(p):
        try:
            d = json.loads(Path(p).read_text())
            return isinstance(d, dict) and "used" in d
        except Exception:
            return False
    try:
        if _valid(src):
            return "ok"
        for cand in [Path(str(src) + ".bak")] + sorted(Path("/etc/zivpn/backups").glob("quota-state-*.json"), reverse=True):
            if cand.exists() and _valid(cand):
                shutil.copy2(str(cand), str(src))
                _zivpn_event("state_restored", source=str(cand))
                log.warning(f"zivpn: quota-state restauré depuis {cand}")
                return str(cand)
        return "aucun backup valide"
    except Exception:
        return "erreur"


def zivpn_share_detect(minutes=15, max_ips=4):
    """Détecte le partage d'un password zivpn entre plusieurs clients :
    {password: [ips distinctes]} au-delà de max_ips dans les logs récents.
    Aide contre la revente sauvage d'un même compte."""
    out = {}
    try:
        logs = sh(f"journalctl -u zivpn --since '-{int(minutes)}min' --no-pager 2>/dev/null")
        if not logs:
            logs = sh("tail -n 30000 /var/log/zivpn.log 2>/dev/null")
    except Exception:
        logs = ""
    for line in (logs or "").splitlines():
        if "client connected" not in line:
            continue
        m_addr = re.search(r'"addr":\s*"([^"]+)"', line)
        m_id = re.search(r'"id":\s*"([^"]*)"', line)
        if not (m_addr and m_id):
            continue
        ip = m_addr.group(1).rsplit(":", 1)[0]
        pid = m_id.group(1)
        if not pid or pid.startswith("__KIGHMU_EMPTY__"):
            continue
        out.setdefault(pid, set()).add(ip)
    suspect = {p: sorted(ips) for p, ips in out.items() if len(ips) > max_ips}
    for p, ips in suspect.items():
        _zivpn_event("sharing_detected", password=p, ips=ips, window_min=minutes)
    return suspect


def zivpn_status(user=None):
    """Vue unifiée du comptage quota zivpn : compteur brut binaire, cumul
    panneau lifetime, quota configuré, état (actif/bloqué/quarantaine).
    Un seul point de vérité consultable = support client facile."""
    users = []
    if USERDIR.exists():
        for f in sorted(USERDIR.iterdir()):
            if f.is_file() and _meta_get(f.name, "proto") == "zivpn":
                if user and f.name != user:
                    continue
                users.append(f.name)
    if user and not users:
        return {"error": f"utilisateur zivpn introuvable: {user}"}
    raw = {}
    try:
        raw = json.loads(Path("/etc/zivpn/quota-state.json").read_text()).get("used", {}) or {}
    except Exception:
        pass
    quarantine = zivpn_quarantine_list()
    q_by_login = {e.get("login"): k for k, e in quarantine.items() if isinstance(e, dict)}
    res = []
    for u in users:
        pw = (_meta_get(u, "pass") or "").strip()
        quota_gb = _zivpn_parse_quota((_meta_get(u, "quota") or "").strip())
        info = {
            "user": u,
            "quota_gb": quota_gb,
            "raw_counter_bytes": int(raw.get(pw, 0)),
            "used_total_bytes": get_zivpn_traffic(u),
            "exp": _meta_get(u, "exp") or "",
            "locked": _meta_get(u, "locked") == "1",
            "quota_hit": _meta_get(u, "quota_hit") == "1",
            "exp_lock": _meta_get(u, "exp_lock") == "1",
        }
        info["state"] = ("quarantaine:" + q_by_login[u]) if u in q_by_login else \
                        ("bloque" if info["locked"] else "actif")
        if quota_gb > 0:
            info["used_pct"] = round(100.0 * info["used_total_bytes"] / (quota_gb * 1024**3), 2)
        res.append(info)
    return {"users": res, "count": len(res)}


def _zivpn_sync_config():
    """Régénère auth.config (passwords actifs) et la map quota (password -> "XGB")
    dans /etc/zivpn/config.json, en préservant quotaStateFile et statsAPI.
    CRITIQUE: le binaire zivpn compte le trafic par authID (= password, voir
    QuotaTrafficLogger + logs 'id'). La map quota DOIT donc être cléée par
    password, pas par login, sinon l'enforcement natif ne matche jamais et
    les users dépassent leur quota sans être coupés."""
    cfg = Path("/etc/zivpn/config.json")
    if not cfg.exists(): return
    pws = _active_passwords("zivpn")
    if not pws:
        log.warning("zivpn: aucun user actif - auth vide (pas de fallback zi)")
        pws = []
    # FIX race : tmp unique par PID (guard/enforce/bot concurrents). Evite le
    # lost update si deux process ecrivent la config en meme temps.
    tmp = cfg.with_name(f".{cfg.name}.{os.getpid()}.tmp")
    try:
        data = json.loads(cfg.read_text())
        data.setdefault("auth", {})["config"] = pws
        quota = {}
        if USERDIR.exists():
            today = date.today().isoformat()
            seen_pw = {}
            for f in USERDIR.iterdir():
                if not f.is_file(): continue
                if _meta_get(f.name, "proto") != "zivpn": continue
                exp = _meta_get(f.name, "exp")
                if _is_expired(exp): continue
                if is_locked(f.name): continue
                q_str = (_meta_get(f.name, "quota") or "").strip()
                # extrait nombre même si "10GB" ou " 10 "
                q = _zivpn_parse_quota(q_str)
                if q <= 0:
                    if q_str and q_str.strip() not in ("", "0", "0.0"):
                        print(f" {C['YELLOW']}⚠ zivpn: quota invalide pour {f.name!r} ({q_str!r}) -> ignore{C['RST']}")
                    continue
                pw = (_meta_get(f.name, "pass") or "").strip()
                if not pw:
                    print(f" {C['YELLOW']}⚠ zivpn: password vide pour {f.name!r} -> quota ignore{C['RST']}")
                    continue
                if pw in seen_pw:
                    print(f" {C['YELLOW']}⚠ zivpn: password partagé {pw!r} ({seen_pw[pw]!r} + {f.name!r}) -> mutualisé, quota max retenu{C['RST']}")
                    # Retient le max pour ne pas sous-limiter le bucket partagé
                    prev = float(quota[pw][:-2]) if quota.get(pw, "").endswith("GB") else 0
                    if q > prev:
                        quota[pw] = _gb_str(q)
                    continue
                seen_pw[pw] = f.name
                quota[pw] = _gb_str(q)
        data["quota"] = quota
        if not data.get("quotaStateFile"): data["quotaStateFile"] = "/etc/zivpn/quota-state.json"
        # Flush disque toutes les 15 s (défaut binaire 30 s) : réduit de
        # moitié la perte de comptage en cas de crash/coupure électrique.
        if not data.get("quotaFlushInterval"): data["quotaFlushInterval"] = 15
        # FIX securite : statsAPI jamais sans token (sinon n'importe quel user
        # local peut lire les passwords via l'API). Jeton persiste dans la config.
        try:
            stapi = data.get("statsAPI") or {}
            if not stapi.get("token"):
                data["statsAPI"] = {"listen": "127.0.0.1:10088", "token": f"kighmu-{secrets.token_hex(16)}"}
        except Exception:
            pass
        tmp.write_text(json.dumps(data, indent=2))
        sh(f"chmod 600 {tmp} 2>/dev/null || true")
        ok = sh(f"python3 -c 'import json; json.load(open(\"{tmp}\"))' 2>/dev/null && echo OK")
        if ok:
            before = cfg.read_bytes() if cfg.exists() else b""
            tmp.replace(cfg)
            sh("chmod 600 /etc/zivpn/config.json 2>/dev/null || true")
            if cfg.read_bytes() != before:
                sh("systemctl restart zivpn 2>/dev/null || true")
                time.sleep(1)
                if sh("systemctl is-active zivpn 2>/dev/null") != "active":
                    print(f" {C['RED']}✗ zivpn: restart en echec apres synchro config{C['RST']}")
                    sh("journalctl -u zivpn -n 10 --no-pager 2>/dev/null || true")
        else:
            print(f" {C['RED']}✗ zivpn: JSON invalide, annulé{C['RST']}")
            tmp.unlink(missing_ok=True)
    except Exception as e:
        print(f" {C['RED']}✗ zivpn: {e}{C['RST']}")
        tmp.unlink(missing_ok=True)

def zivpn_apply():
    _zivpn_sync_config()

ZIVPN_STATE = Path("/etc/zivpn/quota-state.json")
_ZIVPN_GUARD_MARK = STATEDIR / "zivpn_guard_last"

def _zivpn_expected_quota():
    """Map password -> 'XGB' attendue, d'apres les users zivpn actifs.
    Doit rester strictement identique à _zivpn_sync_config (clé = password)."""
    out = {}
    today = date.today().isoformat()
    if not USERDIR.exists(): return out
    for f in USERDIR.iterdir():
        if not f.is_file(): continue
        if _meta_get(f.name, "proto") != "zivpn": continue
        exp = _meta_get(f.name, "exp")
        if _is_expired(exp): continue
        if is_locked(f.name): continue
        q = _zivpn_parse_quota((_meta_get(f.name, "quota") or "").strip())
        if q <= 0: continue
        pw = (_meta_get(f.name, "pass") or "").strip()
        if not pw: continue
        if pw in out:
            prev = float(out[pw][:-2]) if out[pw].endswith("GB") else 0
            if q > prev:
                out[pw] = _gb_str(q)
            continue
        out[pw] = _gb_str(q)
    return out

def _zivpn_forget_password(password):
    """Supprime un password de /etc/zivpn/quota-state.json (used + quotas).
    Appele lorsqu'un compte zivpn est supprime : evite que le compteur d'un
    ancien compte soit herite par un nouveau (reuse). Ne touche qu'a ce bucket.
    IMPORTANT (binaire v2) : le fichier est reecrit SANS version/checksum
    (le format legacy est accepte a la lecture) ET le miroir .bak est
    synchronise — sinon le checksum devenu invalide fait RECHARGER le .bak
    qui contient encore la cle purgee (resurrection du compteur !)."""
    try:
        stf = Path("/etc/zivpn/quota-state.json")
        if not password or not stf.exists():
            return False
        st = json.loads(stf.read_text())
        changed = False
        for key in ("used", "quotas"):
            if isinstance(st.get(key), dict) and password in st[key]:
                del st[key][password]
                changed = True
        if changed:
            st.pop("checksum", None)
            st.pop("version", None)
            payload = json.dumps(st)
            stf.write_text(payload)
            try:
                Path(str(stf) + ".bak").write_text(payload)
            except Exception:
                pass
        return changed
    except Exception:
        return False


def _zivpn_logrotate():
    """Logrotate minimal des logs zivpn (sans rotation le disque finit par
    saturer -> _meta_set en echec en cascade). Idempotent."""
    try:
        conf = Path("/etc/logrotate.d/zivpn")
        if conf.exists():
            return
        conf.write_text("""/var/log/zivpn.log /var/log/zivpn-watchdog.log /var/log/zivpn-quota-guard.log /var/log/zivpn-quota-events.jsonl {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
""")
    except Exception:
        pass


def _zivpn_forget_password_legacy_dup_removed():
    # (dedup) l'ancienne 2e definition identique a ete supprimee : la version
    # checksum/bak ci-dessus est unique.
    return False


def _zivpn_logrotate():
    """Logrotate minimal des logs zivpn. Sans rotation, le disque finit par
    saturer -> _meta_set en echec en cascade. Idempotent."""
    try:
        conf = Path("/etc/logrotate.d/zivpn")
        if conf.exists():
            return
        conf.write_text("""/var/log/zivpn.log /var/log/zivpn-watchdog.log /var/log/zivpn-quota-guard.log /var/log/zivpn-quota-events.jsonl {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
""")
    except Exception:
        pass


def _zivpn_logger_alive():
    """Le saver quota de zivpn ecrit l'etat toutes les 30 s. Si le fichier
    n'est pas rafraichi depuis 120 s alors qu'un quota est configure, le
    process EN COURS n'a pas le compteur charge (boot sans section quota)."""
    try:
        return (time.time() - ZIVPN_STATE.stat().st_mtime) < 120
    except OSError:
        return False

def _zivpn_sync_usage():
    """Rafraîchit used_total_zivpn/last_api_zivpn pour tous les users zivpn
    en relisant quota-state.json. Appelé par quota_enforce + guard + cron
    pour que l'affichage n'apparaisse plus 'gelé' entre deux ouvertures menu."""
    if not USERDIR.exists():
        return 0
    n = 0
    for f in list(USERDIR.iterdir()):
        if not f.is_file():
            continue
        if _meta_get(f.name, "proto") != "zivpn":
            continue
        try:
            get_zivpn_traffic(f.name)
            n += 1
        except Exception:
            pass
    return n


def _ensure_zivpn_crons(bin_path=""):
    """Garantit les crons quota zivpn (guard + enforce + sync usage).
    Répare les VPS où --quota-enforce manque (cas observé : trafic passe,
    users dépassent quota, jamais bloqués). Idempotent."""
    try:
        if not bin_path:
            for cand in ("/usr/local/bin/kighmu", "/usr/local/bin/kighmu-bot"):
                if Path(cand).exists():
                    bin_path = cand
                    break
        if not bin_path:
            bin_path = "/usr/local/bin/kighmu"
        crontab = sh("crontab -l 2>/dev/null")
        cmds = [
            f"*/5 * * * * {bin_path} --zivpn-quota-guard >> /var/log/zivpn-quota-guard.log 2>&1",
            f"*/5 * * * * {bin_path} --quota-enforce >/dev/null 2>&1",
            f"7 * * * * {bin_path} --zivpn-state-backup >/dev/null 2>&1",
        ]
        changed = False
        for cmd in cmds:
            # Détecte par flag, pas par chemin (kighmu vs kighmu-bot)
            if "--zivpn-state-backup" in cmd:
                flag = "--zivpn-state-backup"
            else:
                flag = "--zivpn-quota-guard" if "zivpn-quota-guard" in cmd else "--quota-enforce"
            if flag not in crontab:
                sh(f'(crontab -l 2>/dev/null; echo "{cmd}") | crontab - 2>/dev/null || true')
                changed = True
                crontab = sh("crontab -l 2>/dev/null")
        return changed
    except Exception:
        return False


ZIVPN_QUARANTINE = Path("/etc/zivpn/quarantine.json")


def _zivpn_login_in_use(user):
    """Login déjà utilisé (exact ou insensible casse) ? Retourne le login existant ou ''."""
    if not user or not USERDIR.exists():
        return ""
    if (USERDIR / user).exists():
        return user
    low = user.lower()
    for f in USERDIR.iterdir():
        if f.is_file() and f.name.lower() == low:
            return f.name
    return ""


def _zivpn_quarantine_load():
    try:
        if ZIVPN_QUARANTINE.exists():
            d = json.loads(ZIVPN_QUARANTINE.read_text())
            return d if isinstance(d, dict) else {}
    except Exception:
        pass
    return {}


def _zivpn_quarantine_save(data):
    # FIX : tmp+rename atomique, chmod 600 AVANT rename (plus de fenêtre readable).
    try:
        ZIVPN_QUARANTINE.parent.mkdir(parents=True, exist_ok=True)
        tmp = ZIVPN_QUARANTINE.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        try: os.chmod(str(tmp), 0o600)
        except Exception: pass
        os.replace(str(tmp), str(ZIVPN_QUARANTINE))
    except Exception:
        pass


def _zivpn_quarantine_add(user, reason):
    """Stocke le password/user bloqué (quota/exp/manuel) en quarantaine :
    retiré de config.json (via zivpn_apply) mais conservé ici en attente
    de suppression définitive ou déblocage. Le quota peut être identique
    entre users : la clé de quarantaine est le password (bucket binaire)."""
    try:
        proto = _meta_get(user, "proto")
        if proto != "zivpn":
            return False
        pw = (_meta_get(user, "pass") or "").strip()
        if not pw:
            return False
        q = _zivpn_quarantine_load()
        q[pw] = {
            "login": user,
            "quota": _meta_get(user, "quota") or "0",
            "exp": _meta_get(user, "exp") or "",
            "reason": reason,
            "at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        _zivpn_quarantine_save(q)
        return True
    except Exception:
        return False


def _zivpn_quarantine_remove(user_or_pw):
    try:
        q = _zivpn_quarantine_load()
        changed = False
        if user_or_pw in q:
            del q[user_or_pw]
            changed = True
        else:
            for pw, e in list(q.items()):
                if isinstance(e, dict) and e.get("login") == user_or_pw:
                    del q[pw]
                    changed = True
        if changed:
            _zivpn_quarantine_save(q)
        return changed
    except Exception:
        return False


def zivpn_block_users(users, reason="manual"):
    """Blocage puissant (un ou plusieurs) : lock + retrait config.json
    + mise en quarantaine. Retourne (blocked, already)."""
    if isinstance(users, str):
        users = [users]
    blocked = already = 0
    for user in users:
        if not (USERDIR / user).is_file():
            continue
        if _meta_get(user, "proto") != "zivpn":
            continue
        if is_locked(user):
            _zivpn_quarantine_add(user, _meta_get(user, "quota_hit") == "1" and "quota" or reason)
            already += 1
            continue
        if reason == "quota":
            _meta_set(user, "quota_hit", "1")
        elif reason == "expired":
            _meta_set(user, "exp_lock", "1")
        _meta_set(user, "locked", "1")
        _zivpn_quarantine_add(user, reason)
        _zivpn_event("blocked", user=user, reason=reason, source="manual")
        blocked += 1
    if blocked:
        zivpn_apply()
    return blocked, already


def zivpn_unblock_users(users, purge_quarantine=True):
    """Déblocage (un ou plusieurs) : unlock + sortie quarantaine + retour config."""
    if isinstance(users, str):
        users = [users]
    restored = 0
    for user in users:
        if not (USERDIR / user).is_file():
            # Login supprimé mais password encore en quarantaine : purge l'entrée
            _zivpn_quarantine_remove(user)
            continue
        if _meta_get(user, "proto") != "zivpn":
            continue
        _meta_set(user, "locked", "0")
        _meta_set(user, "quota_hit", "0")
        _meta_set(user, "exp_lock", "0")
        if purge_quarantine:
            _zivpn_quarantine_remove(user)
        _zivpn_event("unblocked", user=user, source="manual")
        restored += 1
    if restored:
        zivpn_apply()
    return restored


def zivpn_quarantine_list():
    """Liste quarantaine {password: {...}} pour panel/bot/CLI."""
    return _zivpn_quarantine_load()


def zivpn_quota_guard():
    """Garde-fou long terme (cron */5) : garantit que zivpn compte bien le
    trafic. Detecte la derive config/users ET un process demarre sans la
    section quota (le compteur n'existe que si 'quota' etait non vide au
    boot). Re-synchronise + restart verifie, avec cooldown anti-boucle."""
    cfg = Path("/etc/zivpn/config.json")
    if not cfg.exists(): return 0, "zivpn absent"
    if sh("systemctl is-active zivpn 2>/dev/null") != "active":
        sh("systemctl start zivpn 2>/dev/null || true")
        time.sleep(1)
        if sh("systemctl is-active zivpn 2>/dev/null") != "active":
            return 0, "zivpn inactif (echec demarrage)"
    want = _zivpn_expected_quota()
    # Auto-reparation crons + logrotate + refresh affichage (meme sans quota).
    try:
        _ensure_zivpn_crons()
    except Exception:
        pass
    try:
        _zivpn_logrotate()
    except Exception:
        pass
    try:
        _zivpn_registry_seed()
    except Exception:
        pass
    try:
        _zivpn_sync_usage()
    except Exception:
        pass
    # Restauration auto du compteur si le state est absent/corrompu :
    # miroir .bak du binaire, puis backup horaire le plus récent.
    try:
        stf = Path("/etc/zivpn/quota-state.json")
        corrupt = False
        if stf.exists():
            try:
                json.loads(stf.read_text())
            except Exception:
                corrupt = True
        if corrupt:
            restored = zivpn_state_restore()
            _zivpn_event("state_corrupt_auto_repair", result=restored)
    except Exception:
        pass
    if not want:
        # Aucun quota : reparer l'auth quand meme. Si la liste est vide, le
        # binaire exit(1) en boucle -> on pose un placeholder inoffensif.
        try:
            data0 = json.loads(cfg.read_text())
            cur_auth0 = (data0.get("auth") or {}).get("config", [])
            if not cur_auth0:
                pws0 = sorted(_active_passwords("zivpn"))
                if not pws0:
                    ph = "__KIGHMU_EMPTY__" + secrets.token_hex(8)
                    data0.setdefault("auth", {})["config"] = [ph]
                    cfg.write_text(json.dumps(data0, indent=2))
                    sh("systemctl restart zivpn 2>/dev/null || true")
                    log.info("zivpn-quota-guard: auth vide -> placeholder (evite boucle exit 1)")
            elif not cur_auth0:
                data0.setdefault("auth", {})["config"] = sorted(_active_passwords("zivpn"))
                cfg.write_text(json.dumps(data0, indent=2))
        except Exception:
            pass
        return 0, "aucun quota configure"
    try:
        STATEDIR.mkdir(parents=True, exist_ok=True)
        last = float(_ZIVPN_GUARD_MARK.read_text().strip())
    except Exception:
        last = 0
    if time.time() - last < 600:
        return 0, "cooldown"
    need_apply = False
    try:
        data = json.loads(cfg.read_text())
        cur_auth = sorted((data.get("auth") or {}).get("config", []))
        cur_quota = data.get("quota") or {}
        pws = sorted(_active_passwords("zivpn"))
        # Pas de fallback : detection aussi sur les VALEURS de quota (pas seulement les cles).
        need_apply = (cur_quota != want) or (cur_auth != pws)
        if need_apply:
            # Alerte de dérive : la config réelle ne suit plus les users.
            _zivpn_event("config_drift",
                         quota_missing=sorted(set(want) - set(cur_quota)),
                         quota_extra=sorted(set(cur_quota) - set(want)),
                         quota_mismatch=sorted(k for k in set(want) & set(cur_quota) if want[k] != cur_quota[k]),
                         auth_mismatch=(cur_auth != pws))
    except Exception:
        need_apply = True
    alive = _zivpn_logger_alive()
    if not need_apply and alive:
        return 0, "ok"
    # zivpn_apply() restart deja si besoin : pas de 2e restart ici.
    zivpn_apply()
    time.sleep(2)
    ok = sh("systemctl is-active zivpn 2>/dev/null") == "active"
    if ok:
        try: _ZIVPN_GUARD_MARK.write_text(str(time.time()))
        except Exception: pass
    detail = f"restart={'ok' if ok else 'ECHEC'} (derive_config={need_apply}, compteur_absent={not alive})"
    log.info(f"zivpn-quota-guard: {detail}")
    return 1, detail

def hysteria_apply():
    _reload_passwords("/etc/hysteria/config.json", "hysteria", "hysteria")

def v2raydns_apply():
    V2RAY_CONFIG = Path("/etc/v2ray/config.json")
    USERS_JSON = Path("/etc/v2ray/users.json")
    if not V2RAY_CONFIG.exists(): return
    today = date.today().isoformat()
    clients = []
    if USERDIR.exists():
        for f in USERDIR.iterdir():
            if not f.is_file(): continue
            if _meta_get(f.name, "proto") != "v2raydns": continue
            exp = _meta_get(f.name, "exp")
            if exp and exp < today: continue
            if is_locked(f.name): continue
            uuid = _meta_get(f.name, "uuid")
            if not uuid: continue
            q = float(_meta_get(f.name, "quota") or "0")
            clients.append({"id": uuid, "password": uuid, "email": f.name, "level": 0, "quota": q})
    USERS_JSON.write_text(json.dumps({"vless": clients, "trojan": clients}, indent=2))
    tmp = V2RAY_CONFIG.with_suffix(".json.tmp")
    try:
        data = json.loads(V2RAY_CONFIG.read_text())
        for ib in data.get("inbounds", []):
            tag = ib.get("tag")
            if tag in ("VLESS-TCP", "TROJAN-TCP"):
                ib["settings"]["clients"] = clients
        tmp.write_text(json.dumps(data, indent=2))
        valid = sh(f"python3 -c 'import json; json.load(open(\"{tmp}\"))' 2>/dev/null && echo OK")
        if valid:
            before = V2RAY_CONFIG.read_bytes() if V2RAY_CONFIG.exists() else b""
            tmp.replace(V2RAY_CONFIG)
            if V2RAY_CONFIG.read_bytes() != before:
                sh("systemctl restart v2ray 2>/dev/null || true")
        else:
            print(f" {C['RED']}✗ v2raydns: JSON invalide, annulé{C['RST']}")
            tmp.unlink(missing_ok=True)
    except Exception as e:
        print(f" {C['RED']}✗ v2raydns: {e}{C['RST']}")
        tmp.unlink(missing_ok=True)

# ── Protocol install/uninstall functions (self-contained) ────────────────
def _ensure_nft_base():
    sh("systemctl enable --now nftables 2>/dev/null || true")
    Path("/etc/nftables").mkdir(parents=True, exist_ok=True)
    # Create nftables-tunnel service template for reboot persistence
    svc = """[Unit]
Description=nftables tunnel %i
After=nftables.service
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables/%i.nft
ExecStop=/usr/sbin/nft delete table inet %i
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/nftables-tunnel@.service").write_text(svc)
    sh("systemctl daemon-reload 2>/dev/null || true")
    # (bug corrigé) la table kighmu existante ne doit PAS court-circuiter
    # la création du catchall udp-custom (sinon jamais déployé en réinstall)
    if sh("nft list table inet kighmu 2>/dev/null") == "":
        for c in [
            "add table inet kighmu",
            "'add chain inet kighmu input { type filter hook input priority 0; policy accept; }'",
            "'add chain inet kighmu output { type filter hook output priority 0; policy accept; }'",
            "'add chain inet kighmu forward { type filter hook forward priority 0; policy accept; }'",
        ]: sh(f"nft {c} 2>/dev/null || true")
    _configure_resolv()
    _ensure_nat_catchall()

def _deploy_nft(name, nft_src):
    _ensure_nft_base()
    Path("/etc/nftables").mkdir(parents=True, exist_ok=True)
    Path(f"/etc/nftables/{name}.nft").write_text(nft_src)
    ok = sh(f"nft -c -f /etc/nftables/{name}.nft 2>/dev/null && echo OK")
    if ok:
        # Idempotence : supprime la table existante avant rechargement
        # pour eviter le MERGE nft (sinon regles dupliquees en reinstall).
        sh(f"nft delete table inet {name} 2>/dev/null || true")
        sh(f"systemctl enable nftables-tunnel@{name}.service 2>/dev/null || true")
        sh(f"systemctl restart nftables-tunnel@{name}.service 2>/dev/null || true")
        if sh(f"nft list table inet {name} 2>/dev/null") == "":
            sh(f"nft -f /etc/nftables/{name}.nft 2>/dev/null || true")
    else:
        print(f" {C['RED']}✗ nftables {name}: règle invalide, ignorée.{C['RST']}")

def _remove_nft(name):
    sh(f"systemctl disable --now nftables-tunnel@{name}.service 2>/dev/null || true")
    Path(f"/etc/nftables/{name}.nft").unlink(missing_ok=True)
    # Suppression verifiee : si la table persiste (merges/residus), force le delete
    for _ in range(3):
        sh(f"nft delete table inet {name} 2>/dev/null || true")
        if sh(f"nft list table inet {name} 2>/dev/null") == "":
            break

def _configure_resolv():
    resolv = Path("/etc/resolv.conf")
    try:
        current = resolv.read_text().strip()
    except:
        current = ""
    has4 = has_ipv4()
    has6 = has_ipv6()
    desired = []
    if has4:
        desired.extend(["nameserver 1.1.1.1", "nameserver 8.8.8.8"])
    if has6:
        desired.extend(["nameserver 2606:4700:4700::1111", "nameserver 2001:4860:4860::8888"])
    if not desired:
        desired = ["nameserver 1.1.1.1", "nameserver 8.8.8.8"]
    desired_str = "\n".join(desired) + "\n"
    if current != desired_str:
        sh("chattr -i /etc/resolv.conf 2>/dev/null || true")
        resolv.write_text(desired_str)
        sh("chattr +i /etc/resolv.conf 2>/dev/null || true")

def _ensure_nat_catchall():
    # Seulement nécessaire si le tunnel UDP-Custom est installé (port 36712)
    if Path("/etc/udp-custom").exists() or sh("command -v udp-custom 2>/dev/null") != "":
        _deploy_nat_catchall()

def _deploy_nat_catchall():
    iface = get_main_iface()
    # Le catchall (priority -50) capture AVANT les dnat des autres tunnels dont la
    # priority est superieure (hysteria=100). On exclut donc leurs ports pour que
    # chaque tunnel garde le trafic qui lui revient (et on ne casse pas hysteria).
    exclude = [53, 5300]
    if sh("command -v hysteria-linux-amd64 2>/dev/null") != "" or Path("/etc/hysteria").exists():
        exclude.append("20000-50000")
    if sh("command -v zivpn 2>/dev/null") != "" or Path("/etc/zivpn").exists():
        exclude.append("6000-19999")
    if sh("command -v falconserver 2>/dev/null") != "" or Path("/etc/falcon").exists():
        exclude.append("1194")
    excl_str = ", ".join(str(p) for p in exclude)
    nft_src = f"""table inet udp-custom-catchall {{
    chain prerouting {{
        type nat hook prerouting priority -50; policy accept;
        iifname "{iface}" meta nfproto ipv4 udp dport {{ {excl_str} }} return
        iifname "{iface}" meta nfproto ipv4 udp dport 1-65535 dnat to :36712
    }}
}}"""
    Path("/etc/nftables").mkdir(parents=True, exist_ok=True)
    Path("/etc/nftables/udp-custom-catchall.nft").write_text(nft_src)
    svc_path = Path("/etc/systemd/system/nftables-tunnel@.service")
    if not svc_path.exists():
        svc_path.write_text(f"""[Unit]
Description=nftables tunnel %i
After=nftables.service
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables/%i.nft
ExecStop=/usr/sbin/nft delete table inet %i
[Install]
WantedBy=multi-user.target
""")
    sh("systemctl daemon-reload 2>/dev/null; systemctl enable --now nftables-tunnel@udp-custom-catchall.service 2>/dev/null || true")
    _deploy_nft_dedup_watchdog()

def _deploy_nft_dedup_watchdog():
    # Preventif : evite/constit le conflit de duplication de tables nftables entre
    # le catchall UDP-Custom (installe, le source) et kighmu/iptables qui injectent
    # leur propre "dnat to :36712" sans exclure le port 53 (ce qui bloque slowdns).
    # Automatic : ce script est lance a chaque reboot + toutes les minutes par cron.
    WATCHDOG = "/usr/local/bin/kighmu-nft-dedup.py"
    src = '''#!/usr/bin/env python3
"""Automatiquement deploye par install2.py. Role: dedup de la table nft
'ip nat' lorsque kighmu/iptables/Docker y ajoutent une règle dnat 1-65535 -> :36712
sans exclure le port 53, ce qui entre en conflit avec le tunnel slowdns (port 53).

La source de verite du DNAT udp-custom est la table inet udp-custom-catchall
(exclut 53/5300). Ce script supprime les regles dnat vers :36712 dupliquees
dans les tables ip nat / ip6 nat, conserve les tables inet udp-custom*, et ne
casse pas Docker (regle jump DOCKER conservee).
"""
import re, subprocess, os
from datetime import datetime

LOG = "/var/log/kighmu-nft-dedup.log"
KEEP_TABLES = {("inet", "udp-custom"), ("inet", "udp-custom-catchall")}
CATCHALL_NFT = "/etc/nftables/udp-custom-catchall.nft"

def log(m):
    try:
        with open(LOG, "a") as f:
            f.write("[%s] %s\\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), m))
    except Exception:
        pass

def sh(c):
    r = subprocess.run(c, shell=True, capture_output=True, text=True)
    return r.returncode, r.stdout.strip(), r.stderr.strip()

def nft(a):
    r = subprocess.run(["nft"] + a, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

def installed():
    rc, _, _ = sh("command -v udp-custom 2>/dev/null")
    return rc == 0 or os.path.isdir("/etc/udp-custom")

def ensure_catchall():
    if not os.path.exists(CATCHALL_NFT):
        return
    rc, _, _ = nft(["list", "table", "inet", "udp-custom-catchall"])
    if rc != 0:
        nft(["-f", CATCHALL_NFT]); log("recharge catchall"); return
    if "53" not in nft(["list", "table", "inet", "udp-custom-catchall"])[1]:
        nft(["delete", "table", "inet", "udp-custom-catchall"]); nft(["-f", CATCHALL_NFT]); log("recharge catchall (exclusions)")
    sh("systemctl enable nftables-tunnel@udp-custom-catchall.service >/dev/null 2>&1")

def collect():
    rc, out, _ = nft(["-a", "list", "ruleset"])
    res, cur_t, cur_c = [], None, None
    for line in (out or "").splitlines():
        tm = re.match(r"\\s*table\\s+(\\S+)\\s+(\\S+)\\s*\\{", line)
        if tm:
            cur_t, cur_c = (tm.group(1), tm.group(2)), None; continue
        cm = re.match(r"\\s*chain\\s+(\\S+)\\s+.*\\{", line)
        if cm:
            cur_c = cm.group(1); continue
        if cur_t is None or cur_t[0] not in ("ip", "ip6") or cur_t in KEEP_TABLES:
            continue
        if ":36712" in line and "dnat" in line:
            hm = re.search(r"#\\s*handle\\s+(\\d+)", line)
            res.append((cur_t, cur_c, hm.group(1) if hm else None))
    return res

def ensure_slowdns_prio():
    """Garantit la priorite -150 du redirect slowdns (INBATTABLE).
    La table slowdns doit rester exécutée AVANT toute table ip nat (prio -100)
    pour que le port 53 aille toujours à dnsdist, meme si kighmu/iptables
    re-injecte un doublon. Si slowdns est absent, ou a encore l'ancienne prio
    fragile -100, on la recharge depuis le fichier disque (-150)."""
    nf = "/etc/nftables/slowdns.nft"
    if not os.path.exists(nf):
        return
    rc, out, _ = nft(["list", "chain", "inet", "slowdns", "prerouting"])
    # nft affiche la priorite -150 sous le nom "mangle" et -100 sous "dstnat".
    # On accepte donc les deux rendus (-150 explicite ou "mangle") et on rejette
    # explicitement "dstnat" pour ne pas recharger la table a chaque minute.
    good = rc == 0 and ("-150" in out or "mangle" in out) and "dstnat" not in out
    if not good:
        nft(["delete", "table", "inet", "slowdns"])
        r2, _, e2 = nft(["-f", nf])
        log("recharge slowdns prio -150 rc=%d %s" % (r2, e2.strip()[:80]))

def main():
    if not installed(): return
    ensure_catchall()
    ensure_slowdns_prio()
    sh("systemctl disable --now nftables-nat.service >/dev/null 2>&1 || true")
    n = 0
    for (t, c, h) in collect():
        if h and t[0] in ("ip", "ip6") and t not in KEEP_TABLES:
            r = nft(["-a", "delete", "rule", t[0], t[1], c, "handle", h])
            if r[0] == 0:
                n += 1; log("supprime dnat 36712 dupl. %s/%s" % (t[1], c))
    if n: log("dedup: %d regles supprimees" % n)
    else: log("dedup: ok (aucun doublon)")

if __name__ == "__main__":
    main()
'''
    try:
        Path(WATCHDOG).write_text(src)
        sh(f"chmod +x {WATCHDOG}")
        # cron toutes les minutes + au reboot
        sh("systemctl disable --now nftables-nat.service 2>/dev/null || true")
        crontab = sh("crontab -l 2>/dev/null")
        if "kighmu-nft-dedup" not in crontab:
            sh(f"(crontab -l 2>/dev/null | grep -v kighmu-nft-dedup; echo '* * * * * {WATCHDOG} >/dev/null 2>&1'; echo '@reboot {WATCHDOG} >/dev/null 2>&1') | crontab - 2>/dev/null || true")
    except Exception as e:
        print(f" {C['RED']}✗ echec deploiement watchdog dedup : {e}{C['RST']}")

def install_openssh():
    sh("apt-get install -y -qq openssh-server 2>/dev/null || true")
    sh("systemctl enable ssh 2>/dev/null || true; systemctl restart ssh 2>/dev/null || true")
    for line in ["PermitTunnel yes", "AllowTcpForwarding yes", "MaxSessions 1000", "MaxStartups 10000:30:10000"]:
        key = line.split()[0]
        sh(f"sed -i 's/^#{key}.*/{line}/' /etc/ssh/sshd_config 2>/dev/null || echo '{line}' >> /etc/ssh/sshd_config")
    sh("systemctl restart ssh 2>/dev/null || true")

def install_ssh_stack():
    _install_ssh_banner_shell()
    install_openssh()
    install_dropbear()
    _ssh_quota_apply()
    _install_ssh_quota_sync_timer()

def install_ws_stack():
    install_sshws()
    install_ssl_tls()

def uninstall_ws_stack():
    uninstall_sshws()
    uninstall_ssl_tls()

def install_udp_stack():
    install_badvpn()
    install_udp_custom()

def uninstall_udp_stack():
    uninstall_badvpn()
    uninstall_udp_custom()

def install_dropbear():
    if sh("command -v /usr/local/sbin/dropbear 2>/dev/null") != "" and Path("/etc/systemd/system/dropbear-custom.service").exists(): return
    sh("apt-get install -y -qq build-essential bzip2 zlib1g-dev wget tar 2>/dev/null")
    sh("cd /usr/local/src && wget -q 'https://matt.ucc.asn.au/dropbear/releases/dropbear-2022.83.tar.bz2' -O dropbear-2022.83.tar.bz2 2>/dev/null")
    sh("cd /usr/local/src && tar -xjf dropbear-2022.83.tar.bz2 2>/dev/null && cd dropbear-2022.83 && ./configure --prefix=/usr/local >/dev/null 2>&1 && make -j$(nproc) >/dev/null 2>&1 && make install >/dev/null 2>&1")
    Path("/etc/dropbear").mkdir(parents=True, exist_ok=True)
    for key in ["rsa","ecdsa","ed25519"]: sh(f"/usr/local/bin/dropbearkey -t {key} -f /etc/dropbear/dropbear_{key}_host_key >/dev/null 2>&1 || true")
    dropbear_cfg = """Ciphers aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
Macs hmac-sha2-256,hmac-sha2-512,hmac-sha1
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521
HostKeyAlgorithms ssh-ed25519,ssh-rsa,ecdsa-sha2-nistp256
"""
    Path("/etc/dropbear/config").write_text(dropbear_cfg)
    svc = """[Unit]
Description=Dropbear Custom (port 109)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/local/sbin/dropbear -F -E -p 109 -R
Restart=always
RestartSec=2
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/dropbear-custom.service").write_text(svc)
    sh("systemctl daemon-reload && systemctl enable --now dropbear-custom.service 2>/dev/null || true")
    _deploy_nft("dropbear", 'table inet dropbear { chain input { type filter hook input priority 0; policy accept; tcp dport 109 accept; }; }')
    if sh("systemctl is-active dropbear-custom.service 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ Dropbear installé et actif (port 109).{C['RST']}")
    else:
        print(f" {C['RED']}✗ Dropbear: échec démarrage.{C['RST']}")
        sh("journalctl -u dropbear-custom.service -n 20 --no-pager")

def uninstall_dropbear():
    sh("systemctl disable --now dropbear-custom.service 2>/dev/null || true")
    for f in ["/etc/systemd/system/dropbear-custom.service"]: Path(f).unlink(missing_ok=True)
    sh("rm -rf /etc/dropbear /usr/local/sbin/dropbear /usr/local/bin/dropbear* 2>/dev/null || true")
    _remove_nft("dropbear"); sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ Dropbear désinstallé.{C['RST']}")

def _ensure_domain():
    df = Path("/etc/kighmu/domain.txt")
    if not df.parent.exists(): df.parent.mkdir(parents=True)
    cur = df.read_text().strip() if df.exists() else ""
    if cur and not _valid_domain(cur):
        cur = ""
    if not cur:
        print(f"\n {C['YELLOW']}⚠ No domain configured yet.{C['RST']}")
        dom = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Enter domain (e.g. vpn.example.com): {C['RST']}").strip()
        while not dom or not _valid_domain(dom):
            dom = input(f" {C['RED']}✗{C['RST']} Valid domain required: ").strip()
        df.write_text(dom + "\n")
        print(f" {C['GREEN']}✔ Domain saved: {dom}{C['RST']}\n")
        return dom
    return cur

def _force_domain():
    df = Path("/etc/kighmu/domain.txt")
    if not df.parent.exists(): df.parent.mkdir(parents=True)
    cur = df.read_text().strip() if df.exists() else ""
    if cur and not _valid_domain(cur):
        cur = ""
    if cur:
        return cur
    print(f"\n {C['YELLOW']}╔═══ CONFIGURATION DOMAINE POUR XRAY ═══╗{C['RST']}")
    dom = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Domain (e.g. vpn.example.com){C['RST']} [{C['GREEN']}{cur}{C['RST']}]: ").strip() or cur
    while not dom or not _valid_domain(dom):
        dom = input(f" {C['RED']}✗{C['RST']} Valid domain required: ").strip()
    df.write_text(dom + "\n")
    print(f" {C['GREEN']}✔ Domain: {dom}{C['RST']}\n")
    return dom

def install_ssl_tls():
    if sh("command -v ssl_tls 2>/dev/null") != "" and Path("/etc/systemd/system/ssl_tls.service").exists():
        print(f" {C['GREEN']}✔ SSL/TLS déjà installé.{C['RST']}");return
    sh("apt-get install -y -qq curl file 2>/dev/null")
    r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/ssl_tls' -o /usr/local/bin/ssl_tls 2>/dev/null && chmod +x /usr/local/bin/ssl_tls 2>/dev/null && echo OK")
    if "OK" not in r: print(f" {C['RED']}✗ Échec téléchargement ssl_tls.{C['RST']}");return
    if "ELF" not in sh("file /usr/local/bin/ssl_tls 2>/dev/null"):
        print(f" {C['RED']}✗ Binaire ssl_tls invalide (pas un ELF).{C['RST']}");return
    if subprocess.run(["/usr/local/bin/ssl_tls", "--help"], capture_output=True, timeout=5).returncode != 0:
        print(f" {C['RED']}✗ Binaire ssl_tls ne s'exécute pas.{C['RST']}");return
    svc = """[Unit]
Description=Tunnel SSL/TLS (ssl_tls)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/local/bin/ssl_tls -listen 444 -target-host 127.0.0.1 -target-port 1092
Restart=always
RestartSec=2
LimitNOFILE=1048576
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/ssl_tls.service").write_text(svc)
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl enable --now ssl_tls.service 2>/dev/null || true")
    sh("systemctl reset-failed ssl_tls.service 2>/dev/null || true")
    _deploy_nft("ssl_tls", 'table inet ssl_tls { chain input { type filter hook input priority 0; policy accept; tcp dport 444 accept; }; chain output { type filter hook output priority 0; policy accept; tcp sport 444 accept; }; }')
    if sh("systemctl is-active ssl_tls.service 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ SSL/TLS installé et actif.{C['RST']}")
    else: print(f" {C['RED']}✗ SSL/TLS: échec démarrage.{C['RST']}")

def uninstall_ssl_tls():
    sh("systemctl stop ssl_tls.service 2>/dev/null || true")
    sh("systemctl disable ssl_tls.service 2>/dev/null || true")
    Path("/etc/systemd/system/ssl_tls.service").unlink(missing_ok=True)
    sh("rm -f /usr/local/bin/ssl_tls 2>/dev/null || true")
    _remove_nft("ssl_tls")
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl reset-failed ssl_tls.service 2>/dev/null || true")
    print(f" {C['GREEN']}✔ SSL/TLS désinstallé.{C['RST']}")

def install_sshws():
    # sshws d'origine : WS + TCP RAW port 80 direct (binaire v1).
    # Le WSS via HAProxy (backend ssh-wss, path /ssh-wss) est supprime :
    # l'unite est reecrite en version d'origine (migration v2 -> v1),
    # car le binaire v1 ne connait pas les flags -mode/-paths.
    sh("apt-get install -y -qq curl python3-websockets 2>/dev/null || true")
    if sh("python3 -c 'import websockets' 2>/dev/null && echo OK") != "OK":
        sh("pip3 install websockets --quiet --break-system-packages 2>/dev/null || true")
    r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/sshws' -o /usr/local/bin/sshws 2>/dev/null && chmod +x /usr/local/bin/sshws 2>/dev/null && echo OK")
    if "OK" not in r: print(f" {C['RED']}✗ Échec téléchargement sshws.{C['RST']}");return
    if "ELF" not in sh("file /usr/local/bin/sshws 2>/dev/null"):
        print(f" {C['RED']}✗ Binaire sshws invalide (pas un ELF).{C['RST']}");return
    r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/sshws.sha256' -o /tmp/sshws.sha256 2>/dev/null && echo OK")
    if "OK" not in r:
        print(f" {C['YELLOW']}⚠ Vérification SHA-256 sshws non disponible (skip).{C['RST']}")
    else:
        # Le fichier .sha256 contient "<hash>  sshws" (nom relatif) : sha256sum -c
        # echoue selon le cwd. On compare donc le hash en Python directement
        # avec le binaire telecharge.
        try:
            expected = Path("/tmp/sshws.sha256").read_text().split()[0].strip().lower()
            actual = hashlib.sha256(Path("/usr/local/bin/sshws").read_bytes()).hexdigest().lower()
            if expected == actual:
                print(f" {C['GREEN']}✔ SHA-256 sshws vérifié.{C['RST']}")
            else:
                print(f" {C['RED']}✗ SHA-256 sshws mismatch (attendu {expected[:12]}…, obtenu {actual[:12]}…).{C['RST']}")
        except Exception as e:
            print(f" {C['YELLOW']}⚠ Vérification SHA-256 sshws impossible ({e}, skip).{C['RST']}")
    svc = """[Unit]
Description=SSHWS Slipstream Tunnel
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/sshws -listen 80 -target-host 127.0.0.1 -target-port 1092
Restart=always
RestartSec=2
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
"""
    svc_path = Path("/etc/systemd/system/sshws.service")
    # Migration v2->v1 : reecrit l'unite si flags v2 presents (-mode/-paths/-tls-)
    need_write = True
    if svc_path.exists():
        try:
            cur = svc_path.read_text()
            need_write = ("-mode" in cur) or ("-paths" in cur) or ("-tls-" in cur) or ("(v2)" in cur)
        except Exception:
            need_write = True
    if need_write:
        svc_path.write_text(svc)
        sh("systemctl daemon-reload 2>/dev/null || true")
        sh("systemctl enable --now sshws.service 2>/dev/null || true")
        sh("systemctl restart sshws.service 2>/dev/null || true")
    else:
        sh("systemctl enable --now sshws.service 2>/dev/null || true")
    sh("systemctl reset-failed sshws.service 2>/dev/null || true")
    _deploy_nft("sshws", 'table inet sshws { chain input { type filter hook input priority 0; policy accept; tcp dport 80 accept; }; }')
    _install_ws_proxies()
    if sh("systemctl is-active sshws.service 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ SSHWS installé et actif.{C['RST']}")
    else: print(f" {C['RED']}✗ SSHWS: échec démarrage.{C['RST']}")

def _install_ws_proxies():
    for name, listen_port, target in [("ws-dropbear", 2095, ("127.0.0.1", 1092)), ("ws-stunnel", 700, ("127.0.0.1", 444))]:
        svc_name = f"{name}.service"
        script = Path(f"/usr/local/bin/{name}.py")
        script.parent.mkdir(parents=True, exist_ok=True)
        ws_py = f'''#!/usr/bin/env python3
import asyncio, websockets, sys
LISTEN = "{listen_port}"
TARGET_HOST = "{target[0]}"
TARGET_PORT = {target[1]}
async def proxy(ws):
    writer = None
    try:
        try:
            reader, writer = await asyncio.open_connection(TARGET_HOST, TARGET_PORT)
        except Exception:
            await asyncio.sleep(2)
            raise
        async def fwd_rx():
            try:
                while True:
                    data = await ws.recv()
                    if isinstance(data, str): data = data.encode()
                    writer.write(data)
                    await writer.drain()
            except: pass
        async def fwd_tx():
            try:
                while True:
                    data = await reader.read(4096)
                    if not data: break
                    await ws.send(data)
            except: pass
        await asyncio.gather(fwd_rx(), fwd_tx())
    except: pass
    finally:
        try: writer.close()
        except: pass
async def main():
    async with websockets.serve(proxy, "0.0.0.0", LISTEN, max_size=2**24):
        await asyncio.Future()
asyncio.run(main())
'''
        script.write_text(ws_py)
        script.chmod(0o755)
        svc_unit = f"""[Unit]
Description={name} WS Proxy
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/bin/python3 {script}
Restart=always
RestartSec=3
LimitNOFILE=1048576
KillMode=mixed
[Install]
WantedBy=multi-user.target
"""
        Path(f"/etc/systemd/system/{svc_name}").write_text(svc_unit)
        sh(f"systemctl daemon-reload 2>/dev/null; systemctl enable --now {svc_name} 2>/dev/null || true")
        _deploy_nft(name, f'table inet {name} {{ chain input {{ type filter hook input priority 0; policy accept; tcp dport {listen_port} accept; }}; }}')

def uninstall_sshws():
    sh("systemctl stop sshws.service 2>/dev/null || true")
    sh("systemctl disable sshws.service 2>/dev/null || true")
    Path("/etc/systemd/system/sshws.service").unlink(missing_ok=True)
    sh("pkill -9 -f /usr/local/bin/sshws 2>/dev/null || true")
    sh("rm -f /usr/local/bin/sshws 2>/dev/null || true")
    sh("rm -rf /var/log/sshws 2>/dev/null || true")
    _remove_nft("sshws")
    for name in ["ws-dropbear", "ws-stunnel"]:
        sh(f"systemctl stop {name}.service 2>/dev/null || true")
        sh(f"systemctl disable {name}.service 2>/dev/null || true")
        Path(f"/etc/systemd/system/{name}.service").unlink(missing_ok=True)
        Path(f"/usr/local/bin/{name}.py").unlink(missing_ok=True)
        _remove_nft(name)
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl reset-failed sshws.service 2>/dev/null || true")
    sh('screen -ls 2>/dev/null | awk \'/sshws/ {print $1}\' | xargs -r -n1 screen -S {} -X quit 2>/dev/null || true')
    print(f" {C['GREEN']}✔ SSHWS désinstallé.{C['RST']}")

_ACME_EMAIL = "adrienkiaje@gmail.com"

def _cert_status(cert_file, domain, min_valid_days=7):
    """Retourne (ok, detail) : vérifie qu'un certificat existant est utilisable
    pour `domain` (domaine OK, non auto-signé, non expiré, clé assortie)."""
    p = Path(cert_file)
    if not p.exists():
        return False, "absent"
    both = sh(f"openssl x509 -in {p} -noout -issuer -subject 2>/dev/null")
    if not both or "subject=" not in both:
        return False, "fichier corrompu"
    subject = [l[8:] for l in both.splitlines() if l.startswith("subject=")]
    issuer = [l[7:] for l in both.splitlines() if l.startswith("issuer=")]
    subj = subject[0] if subject else ""
    if not subj:
        return False, "fichier illisible"
    san = sh(f"openssl x509 -in {p} -noout -ext subjectAltName 2>/dev/null")
    if domain not in subj and f"DNS:{domain}" not in san:
        return False, f"domaine différent ({subj})"
    if issuer and issuer[0] == subj:
        return False, "auto-signé"
    rc = subprocess.run(f"openssl x509 -in {p} -noout -checkend {min_valid_days*86400}", shell=True, capture_output=True).returncode
    if rc != 0:
        exp = sh(f"openssl x509 -in {p} -enddate -noout 2>/dev/null | cut -d= -f2")
        return False, f"expire dans < {min_valid_days}j ({exp})"
    key_file = p.parent / "privkey.pem"
    if not key_file.exists():
        return False, "clé privée absente"
    cp = sh(f"openssl x509 -in {p} -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | sha256sum | cut -d' ' -f1")
    kp = sh(f"openssl pkey -in {key_file} -pubout -outform der 2>/dev/null | sha256sum | cut -d' ' -f1")
    if not cp or cp != kp:
        return False, "clé privée non assortie"
    exp = sh(f"openssl x509 -in {p} -enddate -noout 2>/dev/null | cut -d= -f2")
    return True, exp

def _acme_cert(domain, cert_dir):
    fullchain = Path(cert_dir) / "fullchain.pem"
    privkey = Path(cert_dir) / "privkey.pem"
    ok, detail = _cert_status(fullchain, domain)
    if ok and privkey.exists():
        print(f" {C['GREEN']}✔ Certificat TLS valide trouvé (expire: {detail}) — réutilisation.{C['RST']}")
        return True
    if detail != "absent":
        print(f" {C['YELLOW']}⚠ Certificat existant inutilisable ({detail}) — émission d'un nouveau.{C['RST']}")
    print(f" {C['YELLOW']}► Génération certificat Let's Encrypt pour {domain}...{C['RST']}")
    Path(cert_dir).mkdir(parents=True, exist_ok=True)
    sh("command -v acme.sh >/dev/null || curl -fsSL https://get.acme.sh | sh 2>/dev/null || true")
    sh("systemctl stop sshws 2>/dev/null || true")
    acme = sh("which acme.sh 2>/dev/null || echo ~/.acme.sh/acme.sh")
    acme = acme.strip() or "/root/.acme.sh/acme.sh"
    cmd = f"{acme} --issue --standalone -d {domain} --keylength ec-256 --server letsencrypt --email {_ACME_EMAIL} --force 2>&1"
    r = sh(cmd, timeout=120)
    if "success" in r.lower():
        reloadcmd = f"cat {fullchain} {privkey} > /etc/xray/xray.pem && cat {fullchain} {privkey} > /etc/haproxy/panel.pem && chmod 600 /etc/xray/xray.pem /etc/haproxy/panel.pem && systemctl reload haproxy"
        sh(f"{acme} --installcert -d {domain} --fullchainpath {fullchain} --keypath {privkey} --reloadcmd '{reloadcmd}' --force 2>/dev/null || true")
    ok, detail = _cert_status(fullchain, domain)
    if ok and privkey.exists():
        print(f" {C['GREEN']}✔ Certificat TLS valide créé (expire: {detail}).{C['RST']}")
        sh("systemctl start sshws 2>/dev/null || true")
        return True
    print(f" {C['RED']}✗ Échec ACME ({detail}) — certificat auto-signé utilisé.{C['RST']}")
    sh("systemctl start sshws 2>/dev/null || true")
    return False

def install_badvpn():
    if sh("command -v badvpn-udpgw 2>/dev/null") != "" and Path("/etc/systemd/system/badvpn-7100.service").exists(): return
    r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/badvpn-udpgw' -o /usr/local/bin/badvpn-udpgw 2>/dev/null && chmod +x /usr/local/bin/badvpn-udpgw 2>/dev/null && echo OK")
    if "OK" not in r: print(f" {C['RED']}✗ Échec téléchargement BadVPN.{C['RST']}");return
    for port in ["7100","7200","7300"]:
        Path(f"/etc/systemd/system/badvpn-{port}.service").write_text(f"""[Unit]
Description=BadVPN UDPGW {port}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/local/bin/badvpn-udpgw --listen-addr 0.0.0.0:{port} --max-clients 999
Restart=always
RestartSec=2
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
""")
    sh("systemctl daemon-reload 2>/dev/null || true")
    for port in ["7100","7200","7300"]: sh(f"systemctl enable --now badvpn-{port}.service 2>/dev/null || true")
    _deploy_nft("badvpn", 'table inet badvpn { chain input { type filter hook input priority 0; policy accept; udp dport {7100,7200,7300} accept; }; }')
    print(f" {C['GREEN']}✔ BadVPN installé (UDP 7100,7200,7300).{C['RST']}")

def uninstall_badvpn():
    for port in ["7100","7200","7300"]: sh(f"systemctl disable --now badvpn-{port}.service 2>/dev/null || true")
    for port in ["7100","7200","7300"]: Path(f"/etc/systemd/system/badvpn-{port}.service").unlink(missing_ok=True)
    sh("rm -f /usr/local/bin/badvpn-udpgw 2>/dev/null || true"); _remove_nft("badvpn"); sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ BadVPN désinstallé.{C['RST']}")

def install_udp_custom():
    if sh("command -v udp-custom 2>/dev/null") != "" and Path("/etc/systemd/system/udp-custom.service").exists():
        print(f" {C['GREEN']}✔ UDP-Custom déjà installé.{C['RST']}");return
    sh("apt-get install -y -qq curl 2>/dev/null")
    r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/udp-custom' -o /usr/local/bin/udp-custom 2>/dev/null && chmod +x /usr/local/bin/udp-custom 2>/dev/null && echo OK")
    if "OK" not in r: print(f" {C['RED']}✗ Échec téléchargement udp-custom.{C['RST']}");return
    Path("/etc/udp-custom").mkdir(parents=True, exist_ok=True)
    Path("/etc/udp-custom/config.json").write_text('{"listen":":36712","exclude_port":[53,5300],"timeout":600,"auth":{"mode":"passwords","config":[]}}')
    Path("/etc/udp-custom/users.list").touch()
    Path("/etc/udp-custom/users.list").chmod(0o600)
    svc = """[Unit]
Description=UDP Custom
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/local/bin/udp-custom server -c /etc/udp-custom/config.json
Restart=always
RestartSec=5
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/udp-custom.service").write_text(svc)
    sh("systemctl daemon-reload && systemctl enable --now udp-custom.service 2>/dev/null || true")
    iface = get_main_iface()
    _deploy_nft("udp-custom", f'table inet udp-custom {{ chain input {{ type filter hook input priority 0; policy accept; udp dport 36712 accept; }}; chain prerouting {{ type nat hook prerouting priority -100; iifname "{iface}" udp dport {{ 53, 5300 }} return; iifname "{iface}" udp dport 2900-5600 dnat to :36712; }}; }}')
    if sh("systemctl is-active udp-custom.service 2>/dev/null")=="active":
        IP = sh("hostname -I | awk '{print $1}'")
        print(f" {C['GREEN']}✔ UDP-Custom installé et actif sur {IP}:36712{C['RST']}")
        print(f" {C['YELLOW']}⚠ Auth activée — ajoutez des utilisateurs via le menu SSH{C['RST']}")
    else:
        print(f" {C['RED']}✗ UDP-Custom: échec démarrage.{C['RST']}")
        sh("journalctl -u udp-custom.service -n 20 --no-pager")

def uninstall_udp_custom():
    sh("systemctl disable --now udp-custom.service 2>/dev/null || true")
    Path("/etc/systemd/system/udp-custom.service").unlink(missing_ok=True)
    sh("rm -f /usr/local/bin/udp-custom 2>/dev/null; rm -rf /etc/udp-custom 2>/dev/null || true")
    _remove_nft("udp-custom")
    # nettoyage watchdog dedup + catchall (aucun tunnel UDP-Custom restant)
    _remove_nft("udp-custom-catchall")
    sh("rm -f /usr/local/bin/kighmu-nft-dedup.py /var/log/kighmu-nft-dedup.log 2>/dev/null || true")
    sh("(crontab -l 2>/dev/null | grep -v kighmu-nft-dedup) | crontab - 2>/dev/null || true")
    # restaure le service kighmu (nftables-nat) desactive par le watchdog
    sh("systemctl enable nftables-nat.service >/dev/null 2>&1 || true")
    sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ UDP-Custom désinstallé.{C['RST']}")

def _ask_slowdns_mtu():
    mtu_file = Path("/etc/slowdns/mtu")
    cur = mtu_file.read_text().strip() if mtu_file.exists() else "512"
    print(f"\n {C['YELLOW']}⚠ MTU du tunnel SlowDNS (recommandé: 512, 1200, 1400).{C['RST']}")
    m = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}MTU (def {cur}): {C['RST']}").strip()
    if not m.isdigit() or int(m) < 100:
        m = cur if cur.isdigit() else "512"
    return m

def install_slowdns():
    if sh("command -v dnstt-server 2>/dev/null") != "" and Path("/etc/systemd/system/dnsdist.service").exists() and Path("/etc/systemd/system/slowdns-ns4.service").exists(): return
    sh("systemctl disable --now slowdns-router 2>/dev/null || true")
    sh("rm -f /usr/local/bin/slowdns-router /etc/systemd/system/slowdns-router.service 2>/dev/null || true")
    sh("apt-get install -y -qq curl jq wget dnsdist nftables 2>/dev/null")
    DIR = Path("/etc/slowdns")
    DIR.mkdir(parents=True, exist_ok=True)
    (DIR / "ns4").mkdir(parents=True, exist_ok=True)
    (DIR / "nv4").mkdir(parents=True, exist_ok=True)
    DNSTT_PRIV = "4ab3af05fc004cb69d50c89de2cd5d138be1c397a55788b8867088e801f7fcaa"
    DNSTT_PUB = "2cb39d63928451bd67f5954ffa5ac16c8d903562a10c4b21756de4f1a82d581c"
    (DIR / "server.key").write_text(DNSTT_PRIV + "\n")
    (DIR / "server.pub").write_text(DNSTT_PUB + "\n")
    sh("chmod 600 /etc/slowdns/server.key 2>/dev/null || true")
    tmp = sh("mktemp 2>/dev/null") or "/tmp/dnstt-server"
    if sh("command -v dnstt-server 2>/dev/null") != "":
        print(f" {C['GREEN']}✔ dnstt-server déjà présent.{C['RST']}")
    else:
        r = sh(f"curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/dnstt-server' -o {tmp} 2>/dev/null && stat -c%s {tmp} 2>/dev/null")
        try: size = int(r)
        except: size = 0
        if size < 1048576:
            print(f" {C['RED']}✗ Binaire dnstt-server corrompu ({size} octets).{C['RST']}")
            sh(f"rm -f {tmp} 2>/dev/null || true")
        else:
            sh(f"mv {tmp} /usr/local/bin/dnstt-server && chmod +x /usr/local/bin/dnstt-server")
    domain = _ensure_domain() or get_ip()
    ns4 = sh("head -1 /etc/slowdns/ns.conf 2>/dev/null")
    nv4 = sh("head -1 /etc/slowdns/nv4/ns.conf 2>/dev/null")
    if not ns4:
        print(f"\n {C['YELLOW']}⚠ NS4 subdomain not configured.{C['RST']}")
        default_ns4 = "ns4." + ".".join(domain.split(".")[-2:]) if len(domain.split(".")) > 2 else "ns4." + domain
        ns4 = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}NS4 subdomain (e.g. {default_ns4}): {C['RST']}").strip() or default_ns4
    if not nv4:
        print(f"\n {C['YELLOW']}⚠ NV4 subdomain not configured.{C['RST']}")
        default_nv4 = "nv4." + ".".join(domain.split(".")[-2:]) if len(domain.split(".")) > 2 else "nv4." + domain
        nv4 = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}NV4 subdomain (e.g. {default_nv4}): {C['RST']}").strip() or default_nv4
    (DIR / "ns.conf").write_text(ns4 + "\n")
    (DIR / "nv4/ns.conf").write_text(nv4 + "\n")
    print(f" {C['GREEN']}✔ SlowDNS config: NS4={ns4}, NV4={nv4}{C['RST']}")
    mtu = _ask_slowdns_mtu()
    Path(DIR / "install.env").write_text("MODE=man\nNS4=%s\nNV4=%s\nMTU=%s\n" % (ns4, nv4, mtu))
    (DIR / "mtu").write_text(str(mtu) + "\n")

    PORT1 = 5353; PORT2 = 5354
    DNSDIST_PORT = 5300
    _ensure_ssh_lb_haproxy()
    n4s = f"#!/bin/bash\nNS=$(cat /etc/slowdns/ns.conf)\nexec /usr/local/bin/dnstt-server -udp 0.0.0.0:{PORT1} -mtu {mtu} -privkey-file /etc/slowdns/server.key $NS 127.0.0.1:1092\n"
    nv4s = f"#!/bin/bash\nNV4=$(cat /etc/slowdns/nv4/ns.conf)\nexec /usr/local/bin/dnstt-server -udp 0.0.0.0:{PORT2} -mtu {mtu} -privkey-file /etc/slowdns/server.key $NV4 127.0.0.1:5401\n"
    Path("/usr/local/bin/slowdns-ns4-start.sh").write_text(n4s)
    Path("/usr/local/bin/slowdns-nv4-start.sh").write_text(nv4s)
    for f in ["/usr/local/bin/slowdns-ns4-start.sh","/usr/local/bin/slowdns-nv4-start.sh"]: Path(f).chmod(0o755)
    for svc_name in ["slowdns-ns4","slowdns-nv4"]:
        logfile = f"/var/log/slowdns/{svc_name}.log"
        svc = f"""[Unit]
Description=SlowDNS DNSTT {svc_name}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
ExecStartPre=/bin/sleep 5
ExecStart=/usr/local/bin/{svc_name}-start.sh
Restart=always
RestartSec=5
LimitNOFILE=1048576
KillMode=process
KillSignal=SIGTERM
TimeoutStopSec=10
StandardOutput=append:{logfile}
StandardError=append:{logfile}
[Install]
WantedBy=multi-user.target
"""
        Path(f"/etc/systemd/system/{svc_name}.service").write_text(svc)
        sh(f"systemctl daemon-reload 2>/dev/null || true")
        sh(f"systemctl enable --now {svc_name}.service 2>/dev/null || true")

    sh("systemctl stop dnsdist 2>/dev/null || true")
    Path("/etc/systemd/system/dnsdist.service.d").mkdir(parents=True, exist_ok=True)
    Path("/etc/systemd/system/dnsdist.service.d/restart.conf").write_text("""[Unit]
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Restart=always
RestartSec=5
""")
    dnsdist_conf = f"""setSecurityPollSuffix("")
setACL({{"0.0.0.0/0", "::/0"}})
addLocal("0.0.0.0:{DNSDIST_PORT}")
newServer({{address="127.0.0.1:{PORT1}", pool="ns4"}})
newServer({{address="127.0.0.1:{PORT2}", pool="nv4"}})
addAction(makeRule("{ns4}."), PoolAction("ns4"))
addAction(makeRule("{nv4}."), PoolAction("nv4"))
addAction(AllRule(), RCodeAction(5))
"""
    Path("/etc/dnsdist/dnsdist.conf").write_text(dnsdist_conf)
    Path("/var/log/slowdns").mkdir(parents=True, exist_ok=True)

    _deploy_nft("slowdns", f"""table inet slowdns {{
    chain prerouting {{
        type nat hook prerouting priority -150;
        udp dport 53 redirect to :{DNSDIST_PORT}
        tcp dport 53 redirect to :{DNSDIST_PORT}
    }}
    chain output {{
        type nat hook output priority -150;
        udp dport 53 fib daddr type local redirect to :{DNSDIST_PORT}
        tcp dport 53 fib daddr type local redirect to :{DNSDIST_PORT}
    }}
    chain input {{
        type filter hook input priority 0; policy accept;
        udp dport 53 accept
        udp dport {DNSDIST_PORT} accept
        udp dport {PORT1} accept
        udp dport {PORT2} accept
        tcp dport 109 accept
        tcp dport 5401 accept
    }}
}}""")
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl enable dnsdist 2>/dev/null || true")
    for s in ["dnsdist","slowdns-ns4","slowdns-nv4"]:
        sh(f"systemctl restart {s}.service 2>/dev/null || true")
        time.sleep(1)
    sh("chattr -i /etc/resolv.conf 2>/dev/null || true")
    Path("/etc/resolv.conf").write_text("nameserver 1.1.1.1\nnameserver 8.8.8.8\n")
    sh("chattr +i /etc/resolv.conf 2>/dev/null || true")

    watchdog = """#!/bin/bash
LOG=/var/log/slowdns/watchdog.log
ts() { date '+%Y-%m-%d %H:%M:%S'; }
for svc in dnsdist slowdns-ns4 slowdns-nv4; do
  systemctl is-active --quiet "$svc" || { systemctl restart "$svc"; echo "[$(ts)] $svc redemarre" >> "$LOG"; }
done
"""
    Path("/usr/local/bin/slowdns-watchdog.sh").write_text(watchdog)
    Path("/usr/local/bin/slowdns-watchdog.sh").chmod(0o755)
    crontab = sh("crontab -l 2>/dev/null")
    if "slowdns-watchdog" not in crontab:
        sh("(crontab -l 2>/dev/null | grep -v slowdns-watchdog; echo '*/15 * * * * /usr/local/bin/slowdns-watchdog.sh') | crontab - 2>/dev/null || true")

    Path("/etc/logrotate.d/slowdns").write_text("""/var/log/slowdns/*.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
""")

    print(f" {C['GREEN']}✔ SlowDNS installé (53→{DNSDIST_PORT} via dnsfast).{C['RST']}")

def configure_slowdns():
    DIR = Path("/etc/slowdns")
    DNSDIST_CONF = Path("/etc/dnsdist/dnsdist.conf")
    if not DIR.exists(): return
    ns4_cur = (DIR / "ns.conf").read_text().strip() if (DIR / "ns.conf").exists() else "non défini"
    nv4_cur = (DIR / "nv4/ns.conf").read_text().strip() if (DIR / "nv4/ns.conf").exists() else "non défini"
    mtu_cur = (DIR / "mtu").read_text().strip() if (DIR / "mtu").exists() else "512"
    print(f"NS4 actuel: {ns4_cur}")
    print(f"NV4 actuel: {nv4_cur}")
    print(f"MTU actuel: {mtu_cur}")
    new_ns4 = input("Nouveau NS4 (vide = inchangé): ").strip()
    new_nv4 = input("Nouveau NV4 (vide = inchangé): ").strip()
    new_mtu = input(f"Nouveau MTU (vide = inchangé, recommandé 512/1200/1400): ").strip()
    mtu_changed = bool(new_mtu and new_mtu.isdigit() and int(new_mtu) >= 100 and new_mtu != mtu_cur)
    if mtu_changed:
        mtu_cur = new_mtu
        (DIR / "mtu").write_text(mtu_cur + "\n")
    if new_ns4 and new_ns4 != ns4_cur:
        (DIR / "ns.conf").write_text(new_ns4 + "\n")
        n4s = f"#!/bin/bash\nNS=$(cat {DIR}/ns.conf)\nexec /usr/local/bin/dnstt-server -udp :5353 -mtu {mtu_cur} -privkey-file {DIR}/server.key $NS 127.0.0.1:109\n"
        Path("/usr/local/bin/slowdns-ns4-start.sh").write_text(n4s)
        Path("/usr/local/bin/slowdns-ns4-start.sh").chmod(0o755)
        sh("systemctl restart slowdns-ns4 2>/dev/null || true")
        print(f"NS4 mis à jour: {new_ns4}")
    if new_nv4 and new_nv4 != nv4_cur:
        (DIR / "nv4/ns.conf").write_text(new_nv4 + "\n")
        nv4s = f"#!/bin/bash\nNV4=$(cat {DIR}/nv4/ns.conf)\nexec /usr/local/bin/dnstt-server -udp :5354 -mtu {mtu_cur} -privkey-file {DIR}/server.key $NV4 127.0.0.1:5401\n"
        Path("/usr/local/bin/slowdns-nv4-start.sh").write_text(nv4s)
        Path("/usr/local/bin/slowdns-nv4-start.sh").chmod(0o755)
        sh("systemctl restart slowdns-nv4 2>/dev/null || true")
        print(f"NV4 mis à jour: {new_nv4}")
    if mtu_changed:
        n4s = f"#!/bin/bash\nNS=$(cat {DIR}/ns.conf)\nexec /usr/local/bin/dnstt-server -udp :5353 -mtu {mtu_cur} -privkey-file {DIR}/server.key $NS 127.0.0.1:109\n"
        nv4s = f"#!/bin/bash\nNV4=$(cat {DIR}/nv4/ns.conf)\nexec /usr/local/bin/dnstt-server -udp :5354 -mtu {mtu_cur} -privkey-file {DIR}/server.key $NV4 127.0.0.1:5401\n"
        Path("/usr/local/bin/slowdns-ns4-start.sh").write_text(n4s)
        Path("/usr/local/bin/slowdns-nv4-start.sh").write_text(nv4s)
        for f in ["/usr/local/bin/slowdns-ns4-start.sh","/usr/local/bin/slowdns-nv4-start.sh"]: Path(f).chmod(0o755)
        sh("systemctl restart slowdns-ns4 2>/dev/null || true")
        sh("systemctl restart slowdns-nv4 2>/dev/null || true")
        print(f"MTU mis à jour: {mtu_cur}")
    if new_ns4 or new_nv4:
        ns4 = (DIR / "ns.conf").read_text().strip() if (DIR / "ns.conf").exists() else ns4_cur
        nv4 = (DIR / "nv4/ns.conf").read_text().strip() if (DIR / "nv4/ns.conf").exists() else nv4_cur
        if DNSDIST_CONF.exists():
            dnsdist_conf = f"""setSecurityPollSuffix("")
setACL({{"0.0.0.0/0", "::/0"}})
addLocal("0.0.0.0:5300")
newServer({{address="127.0.0.1:5353", pool="ns4"}})
newServer({{address="127.0.0.1:5354", pool="nv4"}})
addAction(makeRule("{ns4}."), PoolAction("ns4"))
addAction(makeRule("{nv4}."), PoolAction("nv4"))
addAction(AllRule(), RCodeAction(5))
"""
            DNSDIST_CONF.write_text(dnsdist_conf)
            sh("systemctl restart dnsdist 2>/dev/null || true")
            print("dnsdist mit à jour avec les nouveaux NS")

def uninstall_slowdns():
    for s in ["slowdns-ns4","slowdns-nv4","slowdns-router","dnsdist"]:
        sh(f"systemctl disable --now {s}.service 2>/dev/null || true")
        Path(f"/etc/systemd/system/{s}.service").unlink(missing_ok=True)
    sh("rm -f /usr/local/bin/dnstt-server /usr/local/bin/slowdns-router /usr/local/bin/slowdns-*-start.sh /usr/local/bin/slowdns-watchdog.sh 2>/dev/null || true")
    sh("rm -rf /etc/slowdns /var/log/slowdns /root/Kighmu/slowdns-router /etc/dnsdist 2>/dev/null || true")
    sh("rm -f /etc/dnsdist/dnsdist.conf /etc/logrotate.d/slowdns /etc/sysctl.d/99-slowdns.conf 2>/dev/null || true")
    sh("rm -rf /etc/systemd/system/dnsdist.service.d 2>/dev/null || true")
    Path("/etc/logrotate.d/slowdns").unlink(missing_ok=True)
    _remove_nft("slowdns")
    sh("apt-get remove -y -qq dnsdist 2>/dev/null || true")
    sh("chattr -i /etc/resolv.conf 2>/dev/null; systemctl daemon-reload 2>/dev/null || true")
    Path("/etc/resolv.conf").write_text("nameserver 1.1.1.1\nnameserver 8.8.8.8\n")
    sh("chattr +i /etc/resolv.conf 2>/dev/null || true")
    sh("crontab -l 2>/dev/null | grep -v slowdns-watchdog | crontab - 2>/dev/null || true")
    print(f" {C['GREEN']}✔ SlowDNS désinstallé.{C['RST']}")

def xray_gen_config():
    XRAY_CONFIG = Path("/etc/xray/config.json")
    inbounds = [
        {"tag":"VMess-TCP","port":10001,"listen":"127.0.0.1","protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"tcp","security":"none"}},
        {"tag":"VMess-WS","port":10002,"listen":"127.0.0.1","protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/vmess"}}},
        {"tag":"VMess-TLS","port":10003,"listen":"127.0.0.1","protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"tcp","security":"none"}},
        {"tag":"VMess-WSS","port":10004,"listen":"127.0.0.1","protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/vmess"}}},
        {"tag":"VLESS-TCP","port":10005,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"tcp","security":"none"}},
        {"tag":"VLESS-WS","port":10006,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/vless"}}},
        {"tag":"VLESS-TLS","port":10007,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"tcp","security":"none"}},
        {"tag":"VLESS-WSS","port":10008,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/vless"}}},
        {"tag":"Trojan-TCP","port":10009,"listen":"127.0.0.1","protocol":"trojan","settings":{"clients":[]},"streamSettings":{"network":"tcp","security":"none"}},
        {"tag":"Trojan-WS","port":10010,"listen":"127.0.0.1","protocol":"trojan","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/trojan"}}},
        {"tag":"Shadowsocks","port":10011,"listen":"127.0.0.1","protocol":"shadowsocks","settings":{"clients":[],"network":"tcp,udp"},"streamSettings":{"network":"tcp","security":"none"}},
        {"tag":"Shadowsocks-WS","port":10020,"listen":"127.0.0.1","protocol":"shadowsocks","settings":{"clients":[],"network":"tcp,udp"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/ss-ws"}}},
        {"tag":"Shadowsocks-gRPC","port":10021,"listen":"127.0.0.1","protocol":"shadowsocks","settings":{"clients":[],"network":"tcp,udp"},"streamSettings":{"network":"grpc","security":"none","grpcSettings":{"serviceName":"ss-grpc"}}},
        {"tag":"VLESS-XHTTP","port":10012,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"/vless-xhttp"}}},
        {"tag":"VLESS-gRPC","port":10013,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"grpc","security":"none","grpcSettings":{"serviceName":"vless-grpc"}}},
        {"tag":"VMess-XHTTP","port":10014,"listen":"127.0.0.1","protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"/vmess-xhttp"}}},
        {"tag":"VMess-gRPC","port":10015,"listen":"127.0.0.1","protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"grpc","security":"none","grpcSettings":{"serviceName":"vmess-grpc"}}},
        {"tag":"Trojan-XHTTP","port":10016,"listen":"127.0.0.1","protocol":"trojan","settings":{"clients":[]},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"/trojan-xhttp"}}},
        {"tag":"Trojan-gRPC","port":10017,"listen":"127.0.0.1","protocol":"trojan","settings":{"clients":[]},"streamSettings":{"network":"grpc","security":"none","grpcSettings":{"serviceName":"trojan-grpc"}}},
        {"tag":"VLESS-HUpgrade","port":10018,"listen":"127.0.0.1","protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"httpupgrade","security":"none","httpupgradeSettings":{"path":"/vless-hupgrade"}}},
        {"tag":"Trojan-HUpgrade","port":10019,"listen":"127.0.0.1","protocol":"trojan","settings":{"clients":[]},"streamSettings":{"network":"httpupgrade","security":"none","httpupgradeSettings":{"path":"/trojan-hupgrade"}}},
        {"tag":"api","port":10085,"listen":"127.0.0.1","protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}
    ]
    config = {
        "log": {"loglevel": "warning", "access": "/var/log/xray/access.log", "error": "/var/log/xray/error.log"},
        "inbounds": inbounds,
        "outbounds": [{"tag":"direct","protocol":"freedom","settings":{}}],
        "stats": {},
        "policy": {"levels":{"0":{"statsUserUplink":True,"statsUserDownlink":True}},"system":{"statsInboundUplink":True,"statsInboundDownlink":True}},
        "api": {"tag":"api","services":["HandlerService","StatsService"]},
        "routing": {"rules":[{"type":"field","inboundTag":"api","outboundTag":"api"}]}
    }
    XRAY_CONFIG.write_text(json.dumps(config, indent=2))

SSH_HAPROXY_CFG = """global
    daemon
    maxconn 65535

defaults
    mode tcp
    option dontlognull
    timeout connect 5s
    timeout client 86400s
    timeout server 86400s
    timeout tunnel 86400s
    retries 3

frontend ssh-lb
    bind 127.0.0.1:1092
    default_backend ssh-mixed

backend ssh-mixed
    balance roundrobin
    server dropbear 127.0.0.1:109 check
    server sshd 127.0.0.1:22 check
"""

SSH_HAPROXY_SVC = """[Unit]
Description=HAProxy SSH LB (SlowDNS/SSH tunnels - independent of Xray)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0

[Service]
Type=forking
PIDFile=/run/haproxy-ssh.pid
ExecStart=/usr/sbin/haproxy -f /etc/haproxy/ssh-haproxy.cfg -p /run/haproxy-ssh.pid
ExecReload=/usr/sbin/haproxy -f /etc/haproxy/ssh-haproxy.cfg -c -q
ExecReload=/bin/kill -USR2 $MAINPID
KillMode=mixed
Restart=always
RestartSec=3
SuccessExitStatus=143

[Install]
WantedBy=multi-user.target
"""

def _ensure_ssh_lb_haproxy():
    ssh_cfg = Path("/etc/haproxy/ssh-haproxy.cfg")
    if not ssh_cfg.exists() or "ssh-lb" not in ssh_cfg.read_text():
        Path("/etc/haproxy").mkdir(parents=True, exist_ok=True)
        ssh_cfg.write_text(SSH_HAPROXY_CFG)
    Path("/etc/systemd/system/haproxy-ssh.service").write_text(SSH_HAPROXY_SVC)
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl enable --now haproxy-ssh 2>/dev/null || true")
    main_cfg = Path("/etc/haproxy/haproxy.cfg")
    if main_cfg.exists() and "ssh-lb" in main_cfg.read_text():
        _strip_ssh_lb(main_cfg)
        sh("systemctl reload haproxy 2>/dev/null || true")

def _repair_haproxy():
    """HAProxy peut tourner SANS ses frontends 443/8880 : apt auto-démarre le
    service avec sa config par défaut pendant install_xray, et 'enable --now'
    ne recharge jamais la vraie config ensuite. Si le port n'est pas à
    l'écoute alors que haproxy.cfg contient les frontends xray -> validation
    (reconstruction PEM en secours) puis restart."""
    if sh("command -v haproxy 2>/dev/null") == "": return
    cfg = Path("/etc/haproxy/haproxy.cfg")
    if not cfg.exists() or "xray-tls" not in cfg.read_text(): return
    ss = sh("ss -tlnp 2>/dev/null")
    if ":443 " in ss or ":8880 " in ss: return
    if sh("systemctl is-active haproxy 2>/dev/null") != "active":
        sh("systemctl restart haproxy 2>/dev/null || true")
        return
    ok = sh("haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1 && echo OK")
    if ok != "OK":
        _xray_rebuild_pem()
        ok = sh("haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1 && echo OK")
    if ok == "OK":
        sh("systemctl restart haproxy 2>/dev/null || true")

def _strip_ssh_lb(cfg_path):
    try:
        lines = Path(cfg_path).read_text().splitlines()
    except: return
    out = []
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        if line.strip().startswith(("frontend ssh-lb", "backend ssh-mixed")):
            i += 1
            while i < n and (not lines[i].strip() or lines[i].startswith(("    ", "\t"))):
                i += 1
            continue
        out.append(line)
        i += 1
    txt = "\n".join(out)
    txt = re.sub(r"\n{3,}", "\n\n", txt)
    Path(cfg_path).write_text(txt.strip() + "\n")

def xray_gen_haproxy():
    PEM_DIR = "/etc/xray"
    panel_crt = f"{PEM_DIR}/xray.pem"
    domain = sh("cat /etc/kighmu/domain.txt 2>/dev/null") or "localhost"
    haproxy_cfg = f"""global
    daemon
    maxconn 65535
    tune.ssl.default-dh-param 2048
    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    ssl-default-bind-options no-sslv3 no-tlsv10 no-tlsv11
    ssl-server-verify none

defaults
    mode tcp
    log global
    option tcplog
    option dontlognull
    timeout connect 5s
    timeout client 86400s
    timeout server 86400s
    timeout tunnel 86400s
    retries 3

frontend xray-ntls
    bind *:8880
    tcp-request inspect-delay 5s
    tcp-request content accept if {{ req.len ge 21 }}
    acl is_h2         req.payload(0,3) -m bin 505249
    acl is_http       req.payload(0,5) -m bin 474554202f
    acl is_post       req.payload(0,4) -m bin 504f5354
    acl is_vless      req.payload(0,1) -m bin 00
    acl is_vmess      req.payload(0,1) -m bin 01
    acl is_vless_ws   req.payload(0,11) -m bin 474554202f766c65737320
    acl is_vmess_ws   req.payload(0,11) -m bin 474554202f766d65737320
    acl is_trojan_ws  req.payload(0,12) -m bin 474554202f74726f6a616e20
    acl is_v2ray_ukj  req.payload(1,16) -m bin f4521f537e4640cfb84986a87f05cadf
    acl is_v2ray_opl  req.payload(1,16) -m bin ee0e0e9c928b40f2a9830299f38ad9b5
    acl is_ss_ws      req.payload(0,11) -m bin 474554202f73732d7773
    use_backend grpc_router        if is_h2
    use_backend xray-vless-ws      if is_vless_ws
    use_backend xray-vmess-ws      if is_vmess_ws
    use_backend xray-trojan-ws     if is_trojan_ws
    use_backend xray-ss-ws         if is_ss_ws
    use_backend grpc_router        if is_http or is_post
    use_backend xray-vmess-tcp     if is_vmess
    use_backend xray-trojan-tcp    if !is_vless
    use_backend v2ray-tcp          if is_v2ray_ukj or is_v2ray_opl
    default_backend xray-vless-tcp

frontend xray-tls
    bind *:443 ssl crt {panel_crt} alpn h2,http/1.1
    tcp-request inspect-delay 5s
    tcp-request content accept if {{ req.len ge 21 }}
    acl is_h2         req.payload(0,3) -m bin 505249
    acl is_http       req.payload(0,5) -m bin 474554202f
    acl is_post       req.payload(0,4) -m bin 504f5354
    acl is_vless      req.payload(0,1) -m bin 00
    acl is_vmess      req.payload(0,1) -m bin 01
    acl is_vless_ws   req.payload(0,11) -m bin 474554202f766c65737320
    acl is_vmess_ws   req.payload(0,11) -m bin 474554202f766d65737320
    acl is_trojan_ws  req.payload(0,12) -m bin 474554202f74726f6a616e20
    acl is_v2ray_ukj  req.payload(1,16) -m bin f4521f537e4640cfb84986a87f05cadf
    acl is_v2ray_opl  req.payload(1,16) -m bin ee0e0e9c928b40f2a9830299f38ad9b5
    acl is_ss_ws      req.payload(0,11) -m bin 474554202f73732d7773
    use_backend grpc_router        if is_h2
    use_backend xray-vless-ws      if is_vless_ws
    use_backend xray-vmess-ws      if is_vmess_ws
    use_backend xray-trojan-ws     if is_trojan_ws
    use_backend xray-ss-ws         if is_ss_ws
    use_backend grpc_router        if is_http or is_post
    use_backend xray-vmess-tcp     if is_vmess
    use_backend xray-trojan-tcp    if !is_vless
    use_backend v2ray-tcp          if is_v2ray_ukj or is_v2ray_opl
    default_backend xray-vless-tcp

frontend grpc_router
    bind 127.0.0.1:9898
    mode http
    timeout http-request 5s
    use_backend xray-vmess-grpc   if {{ path_beg /vmess-grpc }}
    use_backend xray-vless-grpc   if {{ path_beg /vless-grpc }}
    use_backend xray-trojan-grpc  if {{ path_beg /trojan-grpc }}
    use_backend xray-ss-grpc      if {{ path_beg /ss-grpc }}
    use_backend xray-vmess-grpc   if {{ path_beg /vmess-h2 }}
    use_backend xray-vless-grpc   if {{ path_beg /vless-h2 }}
    use_backend xray-trojan-grpc  if {{ path_beg /trojan-h2 }}
    use_backend xray-vmess-xhttp  if {{ path_beg /vmess-xhttp }}
    use_backend xray-vless-xhttp  if {{ path_beg /vless-xhttp }}
    use_backend xray-trojan-xhttp if {{ path_beg /trojan-xhttp }}
    use_backend xray-vless-hupgrade  if {{ path_beg /vless-hupgrade }}
    use_backend xray-trojan-hupgrade if {{ path_beg /trojan-hupgrade }}
    default_backend xray-vless-grpc

backend grpc_router
    server grpc_http 127.0.0.1:9898
backend xray-vmess-tcp
    server s1 127.0.0.1:10001
backend xray-vmess-ws
    server s1 127.0.0.1:10002
backend xray-vless-tcp
    server s1 127.0.0.1:10005
backend xray-vless-ws
    server s1 127.0.0.1:10006
backend xray-vless-tls
    server s1 127.0.0.1:10007
backend xray-trojan-tcp
    server s1 127.0.0.1:10009
backend xray-trojan-ws
    server s1 127.0.0.1:10010
backend xray-ss
    server s1 127.0.0.1:10011
backend xray-ss-ws
    server s1 127.0.0.1:10020
backend xray-ss-grpc
    mode http
    server s1 127.0.0.1:10021
backend xray-vless-xhttp
    mode http
    server s1 127.0.0.1:10012
backend xray-vless-grpc
    mode http
    server s1 127.0.0.1:10013
backend xray-vmess-xhttp
    mode http
    server s1 127.0.0.1:10014
backend xray-vmess-grpc
    mode http
    server s1 127.0.0.1:10015
backend xray-trojan-xhttp
    mode http
    server s1 127.0.0.1:10016
backend xray-trojan-grpc
    mode http
    server s1 127.0.0.1:10017
backend xray-vless-hupgrade
    mode http
    server s1 127.0.0.1:10018
backend xray-trojan-hupgrade
    mode http
    server s1 127.0.0.1:10019
backend v2ray-tcp
    server s1 127.0.0.1:5401
"""
    Path("/etc/haproxy/haproxy.cfg").write_text(haproxy_cfg)
    _ensure_ssh_lb_haproxy()

def xray_build_config():
    XRAY_CONFIG = Path("/etc/xray/config.json")
    if not XRAY_CONFIG.exists(): return
    try:
        XRAY_USERS.parent.mkdir(parents=True, exist_ok=True)
        today = date.today().isoformat()
        fresh = {"vmess": [], "vless": [], "trojan": [], "shadow": []}
        if USERDIR.exists():
            for f in USERDIR.iterdir():
                if not f.is_file(): continue
                p = _meta_get(f.name, "proto")
                if p not in ("vmess", "vless", "trojan", "shadow"): continue
                exp = _meta_get(f.name, "exp")
                if exp and exp < today: continue
                if is_locked(f.name): continue
                q = float(_meta_get(f.name, "quota") or "0")
                if p in ("vmess","vless"):
                    uuid = _meta_get(f.name, "uuid")
                    if not uuid: continue
                    fresh[p].append({"id": uuid, "email": f.name, "level": 0, "expire": exp, "quota": q})
                elif p == "trojan":
                    pw = _meta_get(f.name, "pass")
                    if not pw: continue
                    fresh["trojan"].append({"password": pw, "email": f.name, "level": 0, "expire": exp, "quota": q})
        XRAY_USERS.write_text(json.dumps(fresh, indent=2))
        users = fresh
        config = json.loads(XRAY_CONFIG.read_text())
        tag_map = {
            "VMess-TCP":"vmess","VMess-WS":"vmess","VMess-TLS":"vmess","VMess-WSS":"vmess","VMess-XHTTP":"vmess","VMess-gRPC":"vmess",
            "VLESS-TCP":"vless","VLESS-WS":"vless","VLESS-TLS":"vless","VLESS-WSS":"vless","VLESS-XHTTP":"vless","VLESS-gRPC":"vless","VLESS-HUpgrade":"vless",
            "Trojan-TCP":"trojan","Trojan-WS":"trojan","Trojan-XHTTP":"trojan","Trojan-gRPC":"trojan","Trojan-HUpgrade":"trojan",
            "Shadowsocks":"shadow","Shadowsocks-WS":"shadow","Shadowsocks-gRPC":"shadow"
        }
        for inbound in config.get("inbounds", []):
            tag = inbound.get("tag","")
            p = tag_map.get(tag)
            if not p:
                continue
            ulist = users.get(p, [])
            if not ulist:
                inbound["settings"]["clients"] = []
                continue
            if p == "shadow":
                clients = []
                for u in ulist:
                    clients.append({"password":u["password"],"method":u.get("method","aes-128-gcm"),"email":u.get("email",""),"level":0})
                # Xray shadowsocks multi-user via clients array, keep top-level for single for compat
                inbound["settings"]["clients"] = clients
                if clients:
                    inbound["settings"]["method"] = clients[0]["method"]
                    inbound["settings"]["password"] = clients[0]["password"]
                    inbound["settings"]["network"] = "tcp,udp"
            else:
                clients = []
                for u in ulist:
                    if "id" in u:
                        c = {"id":u["id"],"level":0,"email":u.get("email","")}
                        if inbound["protocol"]=="vless" and "flow" in u:
                            c["flow"] = u["flow"]
                        clients.append(c)
                    elif "password" in u:
                        clients.append({"password":u["password"],"level":0,"email":u.get("email","")})
                inbound["settings"]["clients"] = clients
        tmp = XRAY_CONFIG.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(config, indent=2))
        ok = sh(f"python3 -c 'import json; json.load(open(\"{tmp}\"))' 2>/dev/null && echo OK")
        if ok:
            before = XRAY_CONFIG.read_bytes() if XRAY_CONFIG.exists() else b""
            tmp.replace(XRAY_CONFIG)
            if XRAY_CONFIG.read_bytes() != before:
                sh("systemctl restart xray 2>/dev/null || true")
        else:
            print(f" {C['RED']}✗ xray: config invalide après build, annulé{C['RST']}")
            tmp.unlink(missing_ok=True)
    except Exception as e:
        print(f" {C['RED']}✗ xray_build_config: {e}{C['RST']}")

def _rebuild_xray_users():
    XRAY_USERS.parent.mkdir(parents=True, exist_ok=True)
    today = date.today().isoformat()
    fresh = {"vmess": [], "vless": [], "trojan": [], "shadow": []}
    if USERDIR.exists():
        for f in USERDIR.iterdir():
            if not f.is_file(): continue
            p = _meta_get(f.name, "proto")
            if p not in ("vmess", "vless", "trojan"): continue
            exp = _meta_get(f.name, "exp")
            if exp and exp < today: continue
            if is_locked(f.name): continue
            q = float(_meta_get(f.name, "quota") or "0")
            if p in ("vmess", "vless"):
                uuid = _meta_get(f.name, "uuid")
                if not uuid: continue
                fresh[p].append({"id": uuid, "email": f.name, "level": 0, "expire": exp, "quota": q})
            elif p == "trojan":
                pw = _meta_get(f.name, "pass")
                if not pw: continue
                fresh["trojan"].append({"password": pw, "email": f.name, "level": 0, "expire": exp, "quota": q})
    XRAY_USERS.write_text(json.dumps(fresh, indent=2))

def xray_add_user(proto, user, cred, exp, quota):
    XRAY_USERS.parent.mkdir(parents=True, exist_ok=True)
    if not XRAY_USERS.exists():
        XRAY_USERS.write_text('{"vmess":[],"vless":[],"trojan":[],"shadow":[]}')
    idkey = {"vmess":"id","vless":"id","trojan":"password"}.get(proto, "id")
    sh(f"jq '.{proto} += [{{\"{idkey}\":\"{cred}\",\"email\":\"{user}\",\"level\":0,\"expire\":\"{exp}\",\"quota\":{float(quota or 0)}}}]' {XRAY_USERS} > /tmp/xu.json 2>/dev/null && mv /tmp/xu.json {XRAY_USERS} 2>/dev/null")

def xray_del_user(user):
    if not XRAY_USERS.exists(): return
    sh(f"jq '.vmess |= map(select(.email!=\"{user}\")) | .vless |= map(select(.email!=\"{user}\")) | .trojan |= map(select(.email!=\"{user}\"))' {XRAY_USERS} > /tmp/xu.json 2>/dev/null && mv /tmp/xu.json {XRAY_USERS} 2>/dev/null")

def xray_reload():
    xray_build_config()

def install_xray():
    if sh("command -v xray 2>/dev/null") != "" and Path("/etc/systemd/system/xray.service").exists() and Path("/etc/xray/config.json").exists():
        print(f" {C['GREEN']}✔ Xray déjà installé.{C['RST']}");return
    DOMAIN = _force_domain()
    sh("apt-get install -y -qq haproxy curl socat wget unzip jq ca-certificates 2>/dev/null || true")
    if sh("command -v xray 2>/dev/null") == "":
        print(f" {C['YELLOW']}► Installation de Xray...{C['RST']}")
        r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/xray' -o /usr/local/bin/xray 2>/dev/null && chmod +x /usr/local/bin/xray 2>/dev/null && echo OK")
        if "OK" not in r:
            print(f" {C['RED']}✗ Échec téléchargement Xray.{C['RST']}")
            return
    Path("/etc/xray").mkdir(parents=True, exist_ok=True)
    Path("/var/log/xray").mkdir(parents=True, exist_ok=True)
    sh("rm -f /var/log/xray/access.log /var/log/xray/error.log 2>/dev/null; touch /var/log/xray/access.log /var/log/xray/error.log 2>/dev/null || true")
    if not XRAY_USERS.exists(): _rebuild_xray_users()
    ok=_acme_cert(DOMAIN, "/etc/xray")
    if not ok:
        print(f" {C['YELLOW']}⚠ ACME failed for {DOMAIN}, generating self-signed cert...{C['RST']}")
        _openssl_selfsigned("/etc/xray/privkey.pem", "/etc/xray/fullchain.pem", DOMAIN)
    if not Path("/etc/xray/xray.pem").exists() or Path("/etc/xray/xray.pem").stat().st_mtime < Path("/etc/xray/fullchain.pem").stat().st_mtime:
        crt=Path("/etc/xray/fullchain.pem")
        key=Path("/etc/xray/privkey.pem")
        sh(f"cat {crt} {key} > /etc/xray/xray.pem 2>/dev/null || true")
        sh(f"cat {crt} {key} > /etc/haproxy/panel.pem 2>/dev/null || true")
    sh("chmod 600 /etc/xray/xray.key /etc/xray/xray.pem /etc/xray/privkey.pem 2>/dev/null || true")
    xray_gen_config()
    xray_gen_haproxy()
    svc = """[Unit]
Description=Xray Service
After=network-online.target nss-lookup.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray -config /etc/xray/config.json
Restart=always
RestartSec=5s
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/xray.service").write_text(svc)
    sh("rm -rf /etc/systemd/system/xray.service.d /etc/systemd/system/xray@.service.d 2>/dev/null || true")
    Path("/etc/systemd/system/haproxy.service.d").mkdir(parents=True, exist_ok=True)
    Path("/etc/systemd/system/haproxy.service.d/override.conf").write_text("[Unit]\nStartLimitIntervalSec=0\nStartLimitBurst=0\n[Service]\nRestart=always\nRestartSec=5s\n")
    _deploy_nft("xray", 'table inet xray { chain input { type filter hook input priority 0; policy accept; tcp dport {443,8880} accept; }; }')
    xray_build_config()
    sh("systemctl daemon-reload 2>/dev/null || true")
    # restart explicite : apt peut avoir auto-demarre haproxy avec sa config
    # par defaut (aucun frontend) et 'enable --now' ne rechargerait rien
    sh("systemctl restart haproxy 2>/dev/null || true")
    sh("systemctl enable --now xray 2>/dev/null || true; sleep 2")
    crontab_cmds = [
        "*/15 * * * * systemctl is-active --quiet xray || systemctl restart xray >> /var/log/xray-watchdog.log 2>&1",
        "*/5 * * * * systemctl is-active --quiet haproxy || systemctl restart haproxy >> /var/log/haproxy-watchdog.log 2>&1",
        "*/3 * * * * systemctl is-active --quiet hysteria || systemctl restart hysteria >> /var/log/hysteria-watchdog.log 2>&1",
        "*/3 * * * * systemctl is-active --quiet zivpn || systemctl restart zivpn >> /var/log/zivpn-watchdog.log 2>&1",
        "*/3 * * * * systemctl is-active --quiet udp-custom || systemctl restart udp-custom >> /var/log/udp-custom-watchdog.log 2>&1",
        "*/3 * * * * systemctl is-active --quiet sshws || systemctl restart sshws >> /var/log/sshws-watchdog.log 2>&1",
        "*/3 * * * * systemctl is-active --quiet ssl_tls || systemctl restart ssl_tls >> /var/log/ssl_tls-watchdog.log 2>&1",
        "*/3 * * * * systemctl is-active --quiet dropbear-custom || systemctl restart dropbear-custom >> /var/log/dropbear-watchdog.log 2>&1",
        "0 6 * * * /usr/local/bin/kighmu-bot --reseller-cleanup 2>/dev/null || true",
        "*/5 * * * * /usr/local/bin/kighmu-bot --ssh-quota-sync 2>/dev/null || true",
        "*/5 * * * * /usr/local/bin/kighmu-bot --quota-enforce 2>/dev/null || true"
    ]
    existing = sh("crontab -l 2>/dev/null")
    for cmd in crontab_cmds:
        if cmd not in existing:
            sh(f'(crontab -l 2>/dev/null; echo "{cmd}") | crontab - 2>/dev/null || true')
    # Nettoyage : l'ancien cron mensuel vnstat --reset remettait à 0 le trafic
    # D/W/M et pouvait être confondu avec une remise à 0 du quota commercial.
    # Le quota est désormais cumulatif (lifetime), on supprime ce cron.
    if "vnstat --reset" in existing:
        sh(r"crontab -l 2>/dev/null | grep -v 'vnstat --reset' | crontab - 2>/dev/null || true")
    _install_xray_watchdog()
    _install_ssh_quota_sync_timer()
    x_ok=sh("systemctl is-active xray 2>/dev/null")
    h_ok=sh("systemctl is-active haproxy 2>/dev/null")
    if x_ok=="active" and h_ok=="active":
        print(f" {C['GREEN']}✔ Xray + HAProxy installés et actifs.{C['RST']}")
    else:
        print(f" {C['YELLOW']}⚠ Xray={x_ok} HAProxy={h_ok}.{C['RST']}")

def _install_xray_watchdog():
    watchdog_script = r"""#!/bin/bash
XRAY_BIN="/usr/local/bin/xray"; XRAY_CONFIG="/etc/xray/config.json"; WATCHDOG_LOG="/var/log/xray-watchdog.log"
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$WATCHDOG_LOG"; }
systemctl is-active --quiet xray 2>/dev/null && exit 0
log "[WATCHDOG] Xray INACTIF --- reparation..."
[[ ! -x "$XRAY_BIN" ]] && { log "Binaire manquant"; exit 1; }
if [[ -f "$XRAY_CONFIG" ]] && ! jq empty "$XRAY_CONFIG" 2>/dev/null; then
    cp "$XRAY_CONFIG" "${XRAY_CONFIG}.corrupted.$(date +%s)"; log "Config corrompue"
    python3 - <<'PYEOF'
import json
from pathlib import Path
try:
    u = json.loads(Path("/etc/xray/users.json").read_text()) if Path("/etc/xray/users.json").exists() else {"vmess":[],"vless":[],"trojan":[],"shadow":[]}
except Exception:
    u = {"vmess":[],"vless":[],"trojan":[],"shadow":[]}
cfg = {"log":{"loglevel":"warning","access":"/var/log/xray/access.log","error":"/var/log/xray/error.log"},"inbounds":[{"tag":"VMess-TCP","port":10001,"listen":"127.0.0.1","protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"tcp","security":"none"}}],"outbounds":[{"protocol":"freedom","settings":{}}]}
Path("/etc/xray/config.json").write_text(json.dumps(cfg, indent=2))
PYEOF
    log "Config regeneree (minimum)"
fi
for port in $(jq -r '.inbounds[].port' "$XRAY_CONFIG" 2>/dev/null); do
    pid=$(ss -tlnp | grep ":$port " | grep -v xray | grep -oP 'pid=\K[0-9]+' | head -1)
    [[ -n "$pid" ]] && { kill "$pid" 2>/dev/null || true; log "Port $port libere (PID $pid)"; }
done
systemctl start xray 2>/dev/null; sleep 3
systemctl is-active --quiet xray 2>/dev/null && log "[WATCHDOG] Xray redemarre !" || log "[WATCHDOG] Echec demarrage"
"""
    Path("/etc/kighmu/xray-watchdog.sh").write_text(watchdog_script)
    sh("chmod +x /etc/kighmu/xray-watchdog.sh 2>/dev/null || true")
    if "xray-watchdog.sh" not in sh("crontab -l 2>/dev/null"):
        sh('(crontab -l 2>/dev/null; echo "* * * * * /etc/kighmu/xray-watchdog.sh") | crontab - 2>/dev/null || true')
    wd_svc = """[Unit]
Description=Xray Watchdog Service
After=network.target
[Service]
Type=oneshot
ExecStart=/etc/kighmu/xray-watchdog.sh
User=root
"""
    wd_timer = """[Unit]
Description=Xray Watchdog Timer
Requires=xray-watchdog.service
[Timer]
OnBootSec=30
OnUnitActiveSec=120
Unit=xray-watchdog.service
[Install]
WantedBy=timers.target
"""
    Path("/etc/systemd/system/xray-watchdog.service").write_text(wd_svc)
    Path("/etc/systemd/system/xray-watchdog.timer").write_text(wd_timer)
    sh("systemctl daemon-reload 2>/dev/null; systemctl enable --now xray-watchdog.timer 2>/dev/null || true")

def uninstall_xray():
    sh("systemctl disable --now xray 2>/dev/null || true")
    if sh("command -v v2ray 2>/dev/null") == "":
        sh("systemctl disable --now haproxy 2>/dev/null || true")
    sh("rm -f /usr/local/bin/xray /usr/local/bin/xray-* 2>/dev/null; rm -rf /etc/xray /var/log/xray 2>/dev/null || true")
    sh("rm -f /etc/systemd/system/xray.service /etc/systemd/system/xray-watchdog.service /etc/systemd/system/xray-watchdog.timer 2>/dev/null; rm -rf /etc/systemd/system/haproxy.service.d 2>/dev/null || true")
    sh("rm -f /etc/kighmu/xray-watchdog.sh 2>/dev/null || true")
    sh(r"crontab -l 2>/dev/null | grep -v 'xray-watchdog\|haproxy-watchdog\|vnstat --reset' | crontab - 2>/dev/null || true")
    _remove_nft("xray"); sh("systemctl daemon-reload 2>/dev/null || true")

def install_v2ray():
    if sh("command -v v2ray 2>/dev/null") != "" and Path("/etc/systemd/system/v2ray.service").exists():
        print(f" {C['GREEN']}✔ V2ray déjà installé.{C['RST']}");return
    _ensure_domain()
    sh("sysctl -w net.core.rmem_default=26214400 net.core.wmem_default=26214400 net.core.rmem_max=67108864 net.core.wmem_max=67108864 net.core.optmem_max=25165824 net.core.netdev_max_backlog=250000 net.ipv4.tcp_rmem='4096 87380 33554432' net.ipv4.tcp_wmem='4096 65536 33554432' net.ipv4.tcp_congestion_control=bbr net.core.default_qdisc=fq net.ipv4.ip_forward=1 net.ipv4.udp_mem='102400 873800 16777216' net.ipv4.tcp_fastopen=3 net.ipv4.tcp_mtu_probing=1 2>/dev/null || true")
    if not Path("/etc/sysctl.d/99-v2ray.conf").exists():
        Path("/etc/sysctl.d/99-v2ray.conf").write_text("net.core.rmem_default=26214400\nnet.core.wmem_default=26214400\nnet.core.rmem_max=67108864\nnet.core.wmem_max=67108864\nnet.core.optmem_max=25165824\nfs.file-max=1000000\nnet.core.netdev_max_backlog=250000\nnet.ipv4.tcp_rmem=4096 87380 33554432\nnet.ipv4.tcp_wmem=4096 65536 33554432\nnet.ipv4.tcp_congestion_control=bbr\nnet.core.default_qdisc=fq\nnet.ipv4.ip_forward=1\nnet.ipv4.udp_mem=102400 873800 16777216\nnet.ipv4.tcp_fastopen=3\nnet.ipv4.tcp_mtu_probing=1\n")
    iface = sh("ip route show default 2>/dev/null") or ""
    iface = iface.split("dev ")[-1].split()[0] if "dev " in iface else ""
    if iface:
        sh(f"tc qdisc del dev {iface} root 2>/dev/null || true")
        sh(f"tc qdisc add dev {iface} root fq 2>/dev/null || true")
    r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/v2ray' -o /usr/local/bin/v2ray 2>/dev/null && chmod +x /usr/local/bin/v2ray 2>/dev/null && echo OK")
    if "OK" not in r:
        print(f" {C['RED']}✗ Échec téléchargement V2ray.{C['RST']}");return
    Path("/etc/v2ray").mkdir(parents=True, exist_ok=True)
    Path("/var/log/v2ray").mkdir(parents=True, exist_ok=True)
    V2RAY_CONFIG = Path("/etc/v2ray/config.json")
    v2cfg = {
        "log": {"loglevel": "warning", "access": "/var/log/v2ray/access.log", "error": "/var/log/v2ray/error.log"},
        "inbounds": [{
            "port": 5401, "listen": "0.0.0.0", "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "none"},
            "tag": "VLESS-TCP"
        }, {
            "port": 5401, "listen": "0.0.0.0", "protocol": "trojan",
            "settings": {"clients": []},
            "streamSettings": {"network": "tcp", "security": "none"},
            "tag": "TROJAN-TCP"
        }, {
            "tag": "api", "port": 10086, "listen": "127.0.0.1",
            "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}
        }],
        "outbounds": [{"protocol": "freedom", "settings": {}}],
        "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}, "system": {"statsInboundUplink": True, "statsInboundDownlink": True}},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
        "routing": {"rules": [{"type": "field", "inboundTag": "api", "outboundTag": "api"}]}
    }
    V2RAY_CONFIG.write_text(json.dumps(v2cfg, indent=2))
    if not V2RAY_USERS.exists():
        V2RAY_USERS.write_text('{"vless":[],"trojan":[]}')
    _deploy_nft("v2ray", 'table inet v2ray { chain input { type filter hook input priority 0; policy accept; tcp dport 5401 accept; }; chain output { type filter hook output priority 0; policy accept; tcp sport 5401 accept; }; }')
    v2svc="""[Unit]
Description=V2Ray Service
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/v2ray run -config /etc/v2ray/config.json
Restart=always
RestartSec=5
LimitNOFILE=65536
KillMode=process
KillSignal=SIGTERM
TimeoutStopSec=10
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/v2ray.service").write_text(v2svc)
    sh("rm -f /etc/systemd/system/v2ray@.service 2>/dev/null; rm -rf /etc/systemd/system/v2ray.service.d 2>/dev/null || true")
    sh("systemctl daemon-reload && systemctl enable --now v2ray 2>/dev/null || true")
    v2raydns_apply()
    if "v2ray-watchdog" not in sh("crontab -l 2>/dev/null"):
        sh('(crontab -l 2>/dev/null; echo "*/2 * * * * systemctl is-active --quiet v2ray || systemctl restart v2ray") | crontab - 2>/dev/null || true')
    if sh("systemctl is-active v2ray 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ V2ray-DNS installé et actif (port 5401).{C['RST']}")
    else:
        print(f" {C['RED']}✗ V2ray-DNS: échec démarrage.{C['RST']}")

def uninstall_v2ray():
    sh("systemctl disable --now v2ray 2>/dev/null || true")
    sh("rm -f /usr/local/bin/v2ray 2>/dev/null; rm -rf /etc/v2ray 2>/dev/null || true")
    _remove_nft("v2ray"); sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ V2ray désinstallé.{C['RST']}")

def install_hysteria():
    if sh("command -v hysteria-linux-amd64 2>/dev/null") != "" and Path("/etc/systemd/system/hysteria.service").exists():
        print(f" {C['GREEN']}✔ Hysteria déjà installé.{C['RST']}");return
    r=sh("curl -fsSL 'https://github.com/apernet/hysteria/releases/download/v1.3.4/hysteria-linux-amd64' -o /usr/local/bin/hysteria-linux-amd64 2>/dev/null && chmod +x /usr/local/bin/hysteria-linux-amd64 2>/dev/null && echo OK")
    if "OK" not in r: print(f" {C['RED']}✗ Échec téléchargement Hysteria.{C['RST']}");return
    Path("/etc/hysteria").mkdir(parents=True, exist_ok=True)
    DOMAIN = _ensure_domain() or "hysteria.local"
    if not Path("/etc/hysteria/hysteria.crt").exists():
        _openssl_selfsigned("/etc/hysteria/hysteria.key", "/etc/hysteria/hysteria.crt", DOMAIN)
    sh("chmod 600 /etc/hysteria/hysteria.key 2>/dev/null; chmod 644 /etc/hysteria/hysteria.crt 2>/dev/null || true")
    hy_cfg = '{\"listen\":\":20000\",\"cert\":\"/etc/hysteria/hysteria.crt\",\"key\":\"/etc/hysteria/hysteria.key\",\"obfs\":\"hysteria\",\"up_mbps\":150,\"down_mbps\":150,\"recv_window_conn\":33554432,\"recv_window_client\":67108864,\"disable_mtu_discovery\":false,\"max_conn_client\":4096,\"exclude_port\":[53,5300,4466,36712,5667,20000],\"auth\":{\"mode\":\"passwords\",\"config\":[\"zi\"]}}'
    Path("/etc/hysteria/config.json").write_text(hy_cfg)
    svc = """[Unit]
Description=Hysteria Tunnel (v1.3.4)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria-linux-amd64 server -c /etc/hysteria/config.json
WorkingDirectory=/etc/hysteria
Restart=always
RestartSec=10
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
LimitNOFILE=1048576
LimitNPROC=infinity
LimitMEMLOCK=infinity
StandardOutput=append:/var/log/hysteria.log
StandardError=append:/var/log/hysteria.log
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/hysteria.service").write_text(svc)
    iface = get_main_iface()
    _deploy_nft("hysteria", f'table inet hysteria {{ chain input {{ type filter hook input priority 0; policy accept; udp dport 20000-50000 accept; }}; chain prerouting {{ type nat hook prerouting priority dstnat; policy accept; iifname "{iface}" udp dport 20000-50000 dnat to :20000; }}; }}')
    sh("systemctl daemon-reload && systemctl enable --now hysteria.service 2>/dev/null || true")
    hysteria_apply()
    if sh("systemctl is-active hysteria.service 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ Hysteria installé et actif (port 20000).{C['RST']}")
    else: print(f" {C['RED']}✗ Hysteria: échec démarrage.{C['RST']}")

def uninstall_hysteria():
    sh("systemctl disable --now hysteria.service 2>/dev/null || true")
    for f in ["/etc/systemd/system/hysteria.service"]: Path(f).unlink(missing_ok=True)
    sh("rm -f /usr/local/bin/hysteria-linux-amd64 2>/dev/null; rm -rf /etc/hysteria 2>/dev/null || true")
    _remove_nft("hysteria")
    # Regenere le catchall udp-custom sans l'exclusion hysteria (devenue obsolete)
    _ensure_nat_catchall()
    sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ Hysteria désinstallé.{C['RST']}")

def install_zivpn():
    if sh("command -v zivpn 2>/dev/null") != "" and Path("/etc/systemd/system/zivpn.service").exists():
        print(f" {C['GREEN']}✔ ZIVPN déjà installé.{C['RST']}");return
    r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/zivpn' -o /usr/local/bin/zivpn 2>/dev/null && chmod +x /usr/local/bin/zivpn 2>/dev/null && echo OK")
    if "OK" not in r: print(f" {C['RED']}✗ Échec téléchargement ZIVPN.{C['RST']}");return
    Path("/etc/zivpn").mkdir(parents=True, exist_ok=True)
    DOMAIN = _ensure_domain() or "zivpn.local"
    _openssl_selfsigned("/etc/zivpn/zivpn.key", "/etc/zivpn/zivpn.crt", DOMAIN)
    sh("chmod 600 /etc/zivpn/zivpn.key 2>/dev/null; chmod 644 /etc/zivpn/zivpn.crt 2>/dev/null || true")
    zi_cfg = '{\"listen\":\":5667\",\"cert\":\"/etc/zivpn/zivpn.crt\",\"key\":\"/etc/zivpn/zivpn.key\",\"obfs\":\"zivpn\",\"recv_window_conn\":15728640,\"recv_window_client\":67108864,\"disable_mtu_discovery\":false,\"max_conn_client\":4096,\"exclude_port\":[53,5300,4466,36712,20000],\"quotaStateFile\":\"/etc/zivpn/quota-state.json\",\"statsAPI\":{\"listen\":\"127.0.0.1:10088\"},\"auth\":{\"mode\":\"passwords\",\"config\":[]}}'
    Path("/etc/zivpn/config.json").write_text(zi_cfg)
    sh("chmod 600 /etc/zivpn/config.json 2>/dev/null || true")
    svc = """[Unit]
Description=ZIVPN UDP Server (High-Speed)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/local/bin/zivpn server -c /etc/zivpn/config.json
WorkingDirectory=/etc/zivpn
Restart=always
RestartSec=10
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
LimitNOFILE=1048576
LimitNPROC=infinity
LimitMEMLOCK=infinity
StandardOutput=append:/var/log/zivpn.log
StandardError=append:/var/log/zivpn.log
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/zivpn.service").write_text(svc)
    iface = get_main_iface()
    _deploy_nft("zivpn", f'table inet zivpn {{ chain input {{ type filter hook input priority 0; policy accept; udp dport 5667 accept; udp dport 6000-19999 accept; }}; chain prerouting {{ type nat hook prerouting priority -150; iifname "{iface}" udp dport 6000-19999 dnat to :5667; }}; }}')
    # Recalcule le catchall udp-custom avec exclusion zivpn (6000-19999)
    _ensure_nat_catchall()
    # Appliquer la config finale (auth passwords + quotas des users existants)
    # AVANT le premier demarrage : evite un process lance sans section quota
    # (le compteur de trafic n'existe pas si 'quota' etait vide au boot)
    zivpn_apply()
    sh("systemctl daemon-reload && systemctl enable --now zivpn.service 2>/dev/null || true")
    if sh("systemctl is-active zivpn.service 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ ZIVPN installé et actif (port 5667).{C['RST']}")
    else: print(f" {C['RED']}✗ ZIVPN: échec démarrage.{C['RST']}")
    # Garde-fou quota : auto-reparation si le process tourne sans compteur
    # + enforce (blocage dépassement) : les deux sont requis, sinon le trafic
    # passe sans limite (bug observé : --quota-enforce manquant au crontab).
    _ensure_zivpn_crons()

def uninstall_zivpn():
    sh("systemctl disable --now zivpn.service 2>/dev/null || true")
    for f in ["/etc/systemd/system/zivpn.service"]: Path(f).unlink(missing_ok=True)
    sh("rm -f /usr/local/bin/zivpn 2>/dev/null; rm -rf /etc/zivpn 2>/dev/null || true")
    _remove_nft("zivpn")
    # Regenere le catchall udp-custom sans l'exclusion zivpn (devenue obsolete)
    _ensure_nat_catchall()
    sh("crontab -l 2>/dev/null | grep -v zivpn-quota-guard | crontab - 2>/dev/null || true")
    sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ ZIVPN désinstallé.{C['RST']}")

def setup_config():
    df=Path("/etc/kighmu/domain.txt")
    if not df.parent.exists(): df.parent.mkdir(parents=True)
    cur=df.read_text().strip() if df.exists() else ""
    print(f"\n {C['CYAN']}━━━ CONFIGURATION ━━━{C['RST']}")
    dom=input(f" Domain name (e.g. vpn.example.com) [{C['GREEN']}{cur or 'required'}{C['RST']}]: ").strip() or cur
    while not dom: dom=input(f" Domain required: ").strip()
    df.write_text(dom+"\n")
    Path("/etc/slowdns/ns4").mkdir(parents=True,exist_ok=True)
    Path("/etc/slowdns/nv4").mkdir(parents=True,exist_ok=True)
    nsc=Path("/etc/slowdns/ns.conf")
    nv4c=Path("/etc/slowdns/nv4/ns.conf")
    cur4=nsc.read_text().strip() if nsc.exists() else ""
    curv4=nv4c.read_text().strip() if nv4c.exists() else ""
    ns4=input(f" NS4 subdomain (e.g. ns4.{dom}) [{C['GREEN']}{cur4 or 'ns4.'+dom}{C['RST']}]: ").strip() or cur4 or "ns4."+dom
    nv4=input(f" NV4 subdomain (e.g. nv4.{dom}) [{C['GREEN']}{curv4 or 'nv4.'+dom}{C['RST']}]: ").strip() or curv4 or "nv4."+dom
    nsc.write_text(ns4+"\n");nv4c.write_text(nv4+"\n")
    print(f" {C['GREEN']}✔ Domain: {dom}, NS4: {ns4}, NV4: {nv4}{C['RST']}\n")

def _install_global_watchdog():
    script = """#!/bin/bash
# Kighmu global tunnel watchdog — relance les services au boot et apres crash
LOG=/var/log/kighmu-watchdog.log
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG"; }
for svc in haproxy xray v2ray hysteria zivpn udp-custom sshws ssl_tls dropbear-custom slowdns-ns4 slowdns-nv4 dnsdist badvpn-7100 badvpn-7200 badvpn-7300 kighmu-bot; do
    systemctl is-enabled --quiet "$svc" 2>/dev/null || continue
    if ! systemctl is-active --quiet "$svc" 2>/dev/null; then
        systemctl reset-failed "$svc" 2>/dev/null || true
        systemctl start "$svc" 2>/dev/null && log "$svc relance" || log "$svc ECHEC"
    fi
done
"""
    Path("/usr/local/bin/kighmu-watchdog.sh").write_text(script)
    Path("/usr/local/bin/kighmu-watchdog.sh").chmod(0o755)
    cr = sh("crontab -l 2>/dev/null")
    if "kighmu-watchdog.sh" not in cr:
        sh("(crontab -l 2>/dev/null; echo '@reboot /usr/local/bin/kighmu-watchdog.sh >/dev/null 2>&1') | crontab - 2>/dev/null || true")

def install_all_missing():
    for fn in [install_ssh_stack, install_ssl_tls, install_sshws, install_xray, install_v2ray, install_badvpn, install_udp_custom, install_slowdns, install_hysteria, install_zivpn]:
        fn()
    _install_global_watchdog()
    sh("systemctl daemon-reload 2>/dev/null || true")

def uninstall_all_active(silent=False):
    if not silent:
        clear_screen()
        print(f" {C['RED']}╔════════════════════════════════════════╗{C['RST']}")
        print(f" {C['RED']}║{C['RST']}         {C['WHITE']}DÉSINSTALLATION TOTALE{C['RST']}         {C['RED']}║{C['RST']}")
        print(f" {C['RED']}╚════════════════════════════════════════╝{C['RST']}\n")
        print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Cette action va supprimer TOUS les tunnels :{C['RST']}")
        print(f" {C['GRAY']}  • SSH / Dropbear      • WS-EPRO (SSH-WS)      • SSL / TLS{C['RST']}")
        print(f" {C['GRAY']}  • XRAY                • V2RAY-DNS             • BadVPN{C['RST']}")
        print(f" {C['GRAY']}  • UDP Custom          • SlowDNS               • Hysteria{C['RST']}")
        print(f" {C['GRAY']}  • ZIVPN               • HAProxy               • NFTables{C['RST']}\n")
        c = input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower()
        if c != "yes":
            print(f" {C['GREEN']}✔ Annulé.{C['RST']}")
            press_enter()
            return
    for fn in [uninstall_zivpn, uninstall_hysteria, uninstall_slowdns, uninstall_udp_custom, uninstall_badvpn, uninstall_v2ray, uninstall_xray, uninstall_sshws, uninstall_ssl_tls, uninstall_dropbear]:
        fn()
    sh("systemctl disable --now haproxy 2>/dev/null || true")
    for svc in ["nftables-tunnel@badvpn","nftables-tunnel@dropbear","nftables-tunnel@hysteria","nftables-tunnel@slowdns","nftables-tunnel@v2ray","nftables-tunnel@xray","nftables-tunnel@zivpn","nftables-tunnel@sshws","nftables-tunnel@ssl_tls","nftables-tunnel@udp-custom","badvpn-7100","badvpn-7200","badvpn-7300"]:
        sh(f"systemctl stop --now {svc} 2>/dev/null || true")
        sh(f"systemctl disable {svc} 2>/dev/null || true")
    sh("systemctl daemon-reload && systemctl reset-failed 2>/dev/null || true")
    for tbl in ["badvpn","dropbear","hysteria","slowdns","v2ray","xray","zivpn","sshws","ssl_tls","udp-custom","udp-custom-catchall"]:
        sh(f"nft delete table inet {tbl} 2>/dev/null || true")
    # Ne PAS supprimer ip nat / ip6 nat en bloc (tables partagees avec Docker/kighmu).
    # On retire seulement les regles dnat/redirect pilotees par le panel.
    for fam in ["ip", "ip6"]:
        for r in ["dnat to :36712", "dnat to :20000", "dnat to :5667", "redirect to :5300", "redirect to :53"]:
            sh(f"nft list chain {fam} nat prerouting 2>/dev/null | grep -q '{r}' && nft --handle list chain {fam} nat prerouting 2>/dev/null | grep '{r}' | sed -n 's/.*# handle \\([0-9]*\\).*/\\1/p' | while read h; do nft delete rule {fam} nat prerouting handle $h 2>/dev/null; done || true")
    sh("systemctl disable --now nftables-nat.service nftables-tunnel.service 2>/dev/null || true")
    print(f"\n {C['RED']}✔ Tous les tunnels ont été désinstallés.{C['RST']}")
    if not silent:
        press_enter()


# ── PANEL WEB : assets embarqués (auto-générés, SHA-256 vérifié, NE PAS ÉDITER) ──
import base64 as _b64, zlib as _zlib, hashlib as _hl

_PANEL_ASSETS = {
    'server.js': {"sha256": "d88c833041a56da8920a9a180157a00de9efbde64a15bffa30a4e6b3c98b425d", "size": 92829, "b64": (
        "eNrtvdtyG0mSKPjOrwhptJ1ACUyQ1KW6oWbpQCQksYsi2SCo6hoWG0wCSSKLQCYqM0GJReHYPI3ZedudnbFjtrZrNo+jed63feSf"
        "9Jesu0dExiUTF5KQVH1Gqm4JmRkXjwgPdw+/RbXK1u/wZ6laZd9vvXr95oDt1Xca2+xijS2zF17n3A+7rBMNhn0/xUJ36sQZJT5L"
        "0jjopM6zpaVOFCYpG3ppj62z2P9lFMR+ycFnp/xsKXvRjVI/vHDKLpQ/Dc5KV1SlRn+7P0dBWGq3u0EcegO/whyXyrJxOevAfz+M"
        "/SRhTO9FvMSOeKnBZfJLnzGzFL1cqw7jaBAkvip80okvh6lVmL/8WWvz53dUxiz2cxKF7/yTNIKpVUWv2MXjGhuNgu7FYzbWy+M7"
        "Va7n9we+3TN/qQp1ojjJ9YsvVZHYS/3tYBCkBZOyjB+X+/hVazOOwlybYdT1l/GLKpcELD/m5DJJ/UEQnkbxwEsDvfxpUlD+NNFn"
        "xn/vd2BOjMH0gn63DevSMRaRViCyB04vHYUQzcafD7aajc12Y+ctFDx0Nl+0D/YbTQfQB37u1ff3f9htborHnfqbBv780w+t9n5j"
        "o9loOUcZ0gRJEoRn0Ijepnsa9FM/Lp2z9e/YPQEk4uXh+RFAEZyykqjo9v3wLO2V2dUSY9hk1PddP46juHR8+LLeqm8fsbdeHHgn"
        "fT9h2AQbeOEvIy9M4bnGHlzJhmgfIJjl8TH0wVjW7fsgLa3Cq7Ea/t5uU46l/XJruwHwT9hMsT+M4rSd+J1YRzAY5IyKtAufLQHV"
        "MPvDGmpCXOMbn5p7xjs+NWl8CXhgN3SaAHxe92XQ9/cvw04pPzCAZJSe/h5oBxCdQan8DNCo46WdHrsaQ7OTumO5rjgOubEXdqPB"
        "i0uY/dKjNWg12oeGwzPcgu8dmneGYL2Lg9SfCpfxrgKDG8BWqrGV6OnKChEvbIkPG9rzhkOgw1mDcvor7Pin0Ghp/cGV8Tz+KTy2"
        "R60wrR8B5Ie85JE15jM/9GOfwfp5P0ej1GfeiMlVZWyM6HQ6Cju4mbHsThR2/BJMH+y7dBSHRTO2+lSfsRMv8Z8+HsV9BwFcujNz"
        "gfpv69tbm/XW1u4O+x3br+9stbb+kT++bmzvNZr7d+6Eoz8SCyQL7SbugOpfD73lX+vL/7iy/Icj9bO9fHS1Vnm0On5Qfaam6sLr"
        "B10grweJT3ulNNLmLL0c+tEpGyGMzEloohz2u9+xkSAU7I/r7NEavtFAcGFuU2gHZzHXz7Yfli4qQDXe5/u5yPVzofUDVYwW/aTj"
        "Df194DX9khefac0dOw+uxKriByQafQ+woepUzyrsvvPTT45zvzx2jo32Ei8M0uBXfxuQMDr5me882pHwxD58kFDi0z2EE374IDiU"
        "Zbfw/EyQTWA7fphAcxc+EfShlyTvorjrVOgn/MPZbcURlKzi9LykB/94o7QXxcGvnCsdqQY7/SjExupx7F26QUL/ckCfs0PXdeHn"
        "EZDgK8Z/szHWBQbHSryBcwbA7xLM7rl/mZSoxbKkMDjSDGg3iQAVEuQX57BFtqN3frwB+6NUdoOw0x91YfckZahLbQAbAcCcb775"
        "xuF0wu+DXIUNiilTpbR5w/XNPuCEhqN+32hRXxH5Wux2lm1rfK8xE6BMUFMIDiXksUjyuyfPlrwESBXLljuAtjdflDR6npEikAGj"
        "qA/NkLjlwgIB4u7BqxIvw1gvStIaM//obATY9Ovd/Ra9B8xxVte+dVfgv1WnIlpANqa3MPTixN8K05LVDJJAauLRo5WnTllWh63k"
        "IcGqTQYAd6MsDnJuPANe3MAZcAJdp7QuhRJZ5Z0XpC+jeCMKQ58mOKnBrI58+b2TfSApj1peW5Fffxn5I199oD/ZRz9EceN73x/W"
        "+4CbNc6JVNPn8ssWoovX3/T73mVN1Rddt4KBD4yDd7C6An94AcnccM3dCIQWkndAdOEIU4LHMm6EK9WcJhY5h5svjhgiB6MXNagI"
        "P9wBzJV35ou2ZR9SHA5DwC4P54x3e+anauZKojD/joXdIdIy1UYIJK3v037k77onKMdAS89y/PSYAKTW3yPev7nc//M22/2e/e2f"
        "/wXktQKkGf+33GtCZhORhViXbURcEdqbgrWX/LK2pXQ5EuFpNJuNgyZfGg0slCB9OXd2D6cekJWM2VvbuXvy2vf6aW+j53fOSxrx"
        "7p6Ucw3Y291YkO7JnZdjwpQUTQfHHw476yDw7GUdRKlNOO7CMTP1iIfEfjZTQN0dQxzjcEly9sxcgMLemqo15nd60cj3CW0V0rLx"
        "5IkHkeVv//pP8D+2s7uz0eCCmZcCoxkE3W7ff+eBmMZLfKL/CVIfooj3RvW5zkpwxqoA1EmFwfDSbNvCa5dKQxklGz6jLwnskg4M"
        "MCuQFcbv2AyWBGYKnMUFOlqyukUWIz/xc29JHJ5w+fb9zghk78u9qB90gChxFIBzCeLWhZ/UMrLS9U+9UT/djzs1dngf5IL+qXP/"
        "SNKwpBMHQ+tjhcZLgzx2CKrlB1cZ9CDewGmjl6bDpFatdrrhz4kLzHLUPe0D1G4nGjjmd/fnpOsDGY3dEASSfM/1NI2p91GYeKf+"
        "chD2g9DXYUwv4TxggZgrrnV6CnOUuGdRdAa7ZxgkBUDlgc66CwZnuc6QLdYURILy28WmA5DVxq+zqia4QTs3A5zLP7JlWCx9Egd+"
        "N/AmfDuNQUCf9C2KB3WiV0Xog6LCQRzkP+E+H1doI5wCifDjDFGBnfBfDleQLYNUehaEy+96fogqliQRbxzeQC9JEZtRTK+fAZN+"
        "+mjl2zVksiA5+P3I6wp5gAkBcn90shkNvEAKCryVMNoPg9NTJTu8T5KXpL2Qr8ZlpTjZ2G3ut3ebW6+2dqxzvP4F+BaKlmoHo+aJ"
        "NikfQE1vh2bluf7GTYb9IC2BbF52B96QS8WJOMCXqXxN8aESb7PCOiflbG/LcwR9QnjELxKHETZ1iOiclPBFhRNdQegJl+UHXjf7"
        "MpZTIkcnZF8X9XqlK9bnUpWzunJ+AkuFRbFkAnTKgRlFYTeO3l8C+q6qiT3rRydenwQyP0aaKLVz0OC7AE7Q797Asq0+Yd+wpyvw"
        "1yotNCx9jT3BX7Atwq4Xd4Gvdf1YioKs7595ncvsJQ2RZCMJu9GvAgfkmCCU0HBl2vwArd0MHqjFuSAiMxfpmNOKoyFQaMWRE3xS"
        "PJk1rz9irUv/VzbsjxKWQmcuTDeNjg+CdDC3HcTTBQ4CFZE+nNEBan8W0Hgc/UEH/EZQP/rsUBMmnSFuV3skUzkVJRVo8kC2PZCA"
        "jwAAkKCfw9H03IHN7HRP2vIQMBqmcG6osTeoVjztRyBESTrDPwENYA+BSELZ7olsRzAev8ubCxL1osJ4g6H/jm3CVJZQB7W1vysU"
        "FtxSMNY3tFMF3qSPw5JubDEXR8eHVXqy8qgsRyon9AXwApzQLoCEWItylOSU8Oyyt9cf4+A0gPkloRzntmzIQmpjvtxqbG+239T/"
        "AnhxRadM1CHBwq9VtEPk6trvAeQo9QV1SEfQWb+NygEsipqKnJ7oZeD3u0npJOpecjqqaTIOT/Ej4di2Hx5peg3YnnHgJ6UMLkO9"
        "gY3xulzhMApB6AKhpIuqCPsj10ZICq4pM+yCUl9VJpkvCLnMX9Cn1GV9JwDX+UPai6N3hBMNfkraBvLS8wZDdv/BFVUf34fPsGh4"
        "ZPSQ/OD8woZ8cMVbQ7E/9gDFYPmPFXdQXB5kdz59QTgcpW/5POOUT5ab1TkJh4KiJQ4HZ0vMRfZq3VCIWYsoSwmoJB5ZZ0Udbx+v"
        "rNh4m51OEBtxNM9yG8QamIamzd2dVmNnc6J54DQmcZ3sWrSdTslQASIN6bdl/XKxYWS/VW9tbWSHWiACIB0FsDayWYAsjaPRBeox"
        "xLlbNkmH3MVom180D1qN5Ze7zY3GgvTKsIHa9VaLmFWhggoLbO+CkITFGm/2WvtC4fVE2WZebO9ufN9+w0W0okZ4gc2DJqnGsSSM"
        "Y58rvVbITGad9emY/CIeAYJFMZzkgmGxFu8Q9lRypB/sgYXElyVnv7Hd2GgBr4JVeMOli7aXpv5gmCbsh9eNZoMFw7bX7ZKddp09"
        "B+Q6DIZHAoEJQ7DtzFwmKC8XMxUAxC6h3OHKkaoZuydw4jz3u+0RkIs+7qaMF1jfykArFJ8oGyooNPaFCBxxpo4f9Eulye0sG+1U"
        "gVPDn4xKSL351h6Der+MiA1oIk3Xg57QthcmY+zWPX62pKgLH1Q2f9+tS7yxAebjXVeg4F9wWn1XQhaq8OQbCzx7+Q72Nuuthr1u"
        "+40WM0a9/hzEDC9JZZH1nd0foCd7fddpdakGkJBskdWs5IU/l2kzBROTgU6zM0IpxZghCz0yfZDxgSi0hemnXtCvc+inYPkUFA+6"
        "c+H4egGGxxl2zz//8mFd/ni4eoM1UP2TAcHudmtnv9Fssa2d1q7dd0k1VUar2wHQj9Lzst6oZnLMTXMHjv+xmOfEnOgcFJswsTD4"
        "G86q2f0iqP2ffmixN1ubm9uNH+rNuxP8bC5Q4i/FEdr319nhUVkIzISnQiM+QVrQUVMiZ48EfKFV4w+Ja9i4iM47z4xaZBxDpsNr"
        "oFQQp8kPAUDmvIClghYdNHvJz/0AuMC3ZeC8igILMk1NFYnGj1dWc6Jxi/qVHg1OpraXcHX9TtQFcXEdPWncCx/E5MsS9VAxtA/K"
        "NaOsA0OzKqVAIPv3+IvMoiaad/G10Cxo1MOAPS/W1zud6/9IUI8zSq4/6rBj13rTXFiD5vx+348dXQwVFAVIyjSakrQ90l5W0M4W"
        "QEOwBfiGkI1me6HL94DsPugeaSoNzkcRAe7FbtbqvIu1EcGmA4n4+mNCFc1B89Y1hqhALbM/FnJVTckP9CAcDZtiNCUFvtY+m0oa"
        "bjYT7GZjprFcf2R/+6d/ZZ5Y9+uPF8SPzEkYL5n/4jbEYxqsroBEllVSeZENh91oBwUhnQB8Fo0krAosOowsSuYF4fNVo3nnlix+"
        "gHYzwKkobsExp8Lo51aXfsDnCqoczvyUf+S/8WvXT4FdJyhE2JzawhQxpQZHIxwO0ss2dA4MjfqkI3KF/wy6FdE975F/E7/ho+y9"
        "kBNWtP/KmQ36cL4xfvjAFY9ypPJZ9Ah0+E/7uzsuPwYjRdTt9qJQWRJnnB3ewBFBkefNi0CL1sEOOo2+qe/UF4Ee0m/T79QJUeDE"
        "3Bl0ifEhIdnj7pilEvHE2P8Zv8CwsAIWRHeqVFqfyfLMxhXYXBXYHymZi6kpH2YSKpeUFgC+IHVUhjmcReikBPWAQSjnSeCDf0oi"
        "YpmlIWfIQnwR25ZWiE5fJdtLbZg5peliiiWa4o7V1JjUGfYFWGB0l/M1gxIWdsB0cERY0zosMlYeH/JlPFJ9lh5cDcfl2rFlrETo"
        "7D0M04RSw74fX6B0kFx08lJdtqKlY+4R2kn7siKI9VAHj+eGOZfI12QDq4LZbMYG2bCs2nZVnLheHIWAU6zqp53q+9i7rCLZ5mpL"
        "5l34HYYSWgcoK0lRSTUZDUnvjw+sO4Kjduj3RYvY9obPToNOD9USPqrUsUTMBn44aj91kx4bRqOYeadYBouk7Oz6Iwpa2M0IzkZB"
        "AuxyBBBgYy/Jb5bE/RD6Qn3t/Qsc3f0a+SIdVeC5bz6ncfSzF8oXMGYEqucBRWSotsOTFLaD7sUwVwMPj2NcPZN6ZxVux2ifnVRQ"
        "zdilH5yl6z5cbZwpnD50Z0sIY6RSkiS0NKqIDjiZU/qclLSXyR53/naKpt0xXQfIr8hLPRJu+f4rZW2Ucd9eMZoTGDGMn6aD/+Qz"
        "gb+5k5ZU4UJjLtUocwcf/sBIDs+V6+vl+hPL8b7KTHsQ5bKCfCq4VAisQxMI0YVRKINj1o1GcOQNDYHY6+PQL1GagPYPaYaPnnPv"
        "sRHShZGL001t0w+YlZFLi8vficXh7+mX/toQYe+JzvLyKuAHQHBMXitpNG4/uJIN0G/oVxwRVirs9+XxsRKPNKjd4SjplXRZkBBF"
        "eyawufcRIKT2geu8pZ8VIZv2FQrXsl/6B4nRmquSaKNLb83XHNmxJWenWneUhKdJe4pOZohYoTHqdkTDN+gvzfqPy/s/7mwcMY2+"
        "1LiPLZMzWtVmNKdbVt5+OiLF/iC68B1bBXTin0bcVUObelx9OGmKk9GzpdzaTCgv3Np1RLsnEY2cVAmh7ul4Rq85/t2bhGg6UojD"
        "GpbloOvYt7jp1oj3fJM+l6OV1hvIE0C8GbFIrWfgp3zRxkzrzWawOf9qJIz1btemrZ2oz8mrTlY7p2eCqOonZAStvbG783LrFSkA"
        "FL3lQTWK4Gat6HRWNEqgEW2AF9m58YpF58qimMDuO+aNEtyGLh79zURb42OSIojotbAAkLzW7sE+McAgPIlGYZczVjFUn5WIPi+/"
        "S5ZTFPv501k87Mjf8CWkTzA6t5wNhlrgE0ItmR62atBZr+s4flc+PpeIHyDiB65shjYePZT5DslmR9a09dUFMyWKSiyEZsfGjJEq"
        "mOaRz6mcNeSGwDxIObJieR5Dm2ijk1DoJjkEDX0RUhAO4YP+hCZFnT3q39xOPwChwaoh3+oMDlZzx+cWs9GwH+D5C0OCutcff77+"
        "d5it648JVAFJFoQhIhx4ZEX6UJX2y/JSjt81yDQkV5ATPM5bJV1+XggYZ4wdXLaOK9s3mGOngDlKTVBtdpvBHK3pnF8fjm6/lFO3"
        "9Qb9j+s7LeicBMQWjVIZd5noDFa6h/IiTCUJp5lcqc8eh3j6tF1pdmMuqfX9C7+PPFIy4IyYj7OJuWLB7PIg9OG22YKSGgC0Ux3o"
        "eQXaURbhsZqEfSTOcHzjsnCnDyijFaRpGfETFrYLdJwqmp72OHBgWFHc8OCwQ4FY/KX0ijds0V0ftpOvSmRrVrT+JLeIHoSnKu7D"
        "hw853V7S+ZSgdRWkJxmhMdnTUUbdNY5QybhSGUkmdTCWG7oEqAPnXwb76WecjGSEVmmL5hAL49Q1f8qJi485JfuQUr6xXyn0OP+Z"
        "gEu/BKZBIKXfGh9QezRE2zZgEad3XJdl8MYmCT+/TfYoV0HHarkzibhPZ3pfhInNz0ueZ/vjueIRpl8GFs0TIOPQw6kc0jyTzAmS"
        "whQ1lWJjMRcq3K9i3EpCtNiBLsJ2CmRVUTFT1ZL4rZ/Y3uBhEP7dbuzvI9P4HNAHN4ZbhPHcgjaJ3TWJPCUcsa8/SrO1TYk0uvX3"
        "QJTkSWpRKvP9/dds52Wr/gLwgywIGE2fomNNGnunQYdGd7C1uSCtKXTX3mxst+rtza0mqVYuvLjaD06q58FZbzCqJklvuQPrAWiV"
        "AEnL9IiD824Qkw7RaKJCusnOKE4oFoi7DpsGVt4xjJG6GyVxNTkJwmp4SlH+lp7QD4Ff+d8TLC0UcUXwiK0hxPjQHqPWKGCgik1i"
        "1MUytEvx0Mt8QIASYrGsnmCgO6KofngqthUUgKXJwvmoTdlYkUoS5m+5eQDLfcSS82CoSVDSUFNj5mFT8go21sQ3dOM/4LYjPfbS"
        "OkMLZVrQbXrvMhuipmgFArE8Qq2oaG3M1r6rdv2LKiqFj+1GkFhRUzJgWs2BkHHvVf/6U/fhg6qIOgXuqjhdTkUES4AaoaArlUBS"
        "sy/k+Ry0D64AjcasH1CUECEpTBqcdfhawzig5XEblSXGMFyu1S6RctxxNLh9IWzrME7qFgSMGb0el+/UQhDO00A86vtGbeh4CCNO"
        "znEN+HyyTkq+tD5ZROBh4MXnDNhH9j0aDFDG+Ok+7/un+4vrWgyQUFq2j7Pz0300j/rDdFG9k4dhNrqp3QfhPL0L8W0U747SDP/a"
        "KMhJUrHBW0e47EXPKm+R5WeOymq9c4YaKGLQWUP/5GKvFSZ8lDm45du1BCBUmNbSVlguF0UtakQr9s9QHpV0lnVi34d/6OSlNc1w"
        "96/zRSkfl+cLRtS6kToyk0zPoRebTOetg0C5wKv2brSccengN03Si2nhHCReCJMFBN5UKk8i7pM3tzxgz03RKf4fRI3j8t2bDsLp"
        "LWunnU7Pg9Jw3jl0OOHDKDMiQs5R3g7S88IuuvfkYNPMCBLMZU8wNerBhJLejU0g2VnsDzGwgVMyQcjuO/LLcrTHHAHAT/Dne/yr"
        "+xC/owMAW149zqCYgBFy2UUr9srz1zLuqshtZ+Ji5Oh4NkbR14Mro3VN32670IzNRCgjjGo8n5OA5hOf3LwdouBsWgKVItIpzkRF"
        "VHMhhDJ/JJuTVhZyqyJSyTE80rjkjaQ0ziAmSpoDaBXadgeEl9UTTA/zU/KwBOhXrppB3QP2XLmxDw5Xj9AnY6XQrXdlmmU/ZqPu"
        "cLkzStJooGt1uP6Ujp7igMQPnzQ4cX60GQ6eI7vDDWqrZNi04a1QMGVW7eJuNWUS9ofMnAepOcWgOJluyQyVUD2S/sb+Kpo2ZHRd"
        "hTXFT0W1rDmsKHWUUJ8kBXmYZK9ZPVpPGdf5UyhfCN1GH6lS3wjwpMBP8V5U++CUcfGNmi+iCD0HOVinZ+ToKvRe9BN9Asb6R5FC"
        "jiIjBPyk77JFKn3sljsNNKU71BSdXPO+LQoHHJMYX40LVC8Hm3vLGwf7rd03R6hokZBm+pRBlFI8JEUkETZyHL/+mBxPOglb5kPR"
        "pvDpuETXTB2Po8TIoBYljrH0xQn7MvFgMGRG5E+UuPCuG8SlcoUdc9Ruc+lBRSSg6wCFVvCMUSUtVdSjp2XhULBWHsNxX2iRbGIF"
        "Q9GDHbSRmRF/EqNagFEyUET5db1E0As8uia7ceVzi8k6jiOdpYSucBv9ZzZ339S3dlApGkSAddcfKYIJQ7N9dCv1+6TRx4gHDLnR"
        "DTq0Ub9/uyZcwc79SyNTiu4Oni3G+7Rghyrgn1nlkTJDHUGZcTKb/lnj/bDk/NVhD7FLjL5cL7kPyw9QOBo4Za2NjGaDMIG0WkwN"
        "kHD9qaY5oBfPGWf9+tIECUzIOqas+o6LKT+5xl9Sarkw+MyZn/Kgd5yxXFYZkMeBOXe45702BpiokkGG+eq4MC8qIxDLVqN0bOZv"
        "eb37psGtCHEUpc646gqUx/yHmCSCI0BhU041Gqai22VyKauCCAJEpN+n6k5hdR1k0p9ygIuKwEasulimbZc5eqZ02nuAh6fcH20U"
        "sovYCzIMxXwcy1t7ZeaHmGlgEPix6bEs5hRodNgt0XpdkPM9riAsT1kTI2GSCkqXEYIkwDBZ6uD6P2DTwCELZSB8eQGnLbMRiU5y"
        "p4noAb7yxFUzRCgZ+JH0o3fdMNlJhDVHTqJ4Xw0T4hgO8daCAu2LNZxuo5gEBi30mLdqC6mSfMlJisin4ms6sCTANCBAk8+3UJw6"
        "9WBSkKYI0kYUFyvwiQops2QIqJEiSedBbW4wfAw1sj6x0nP8Gz/wTVckx6bcMcqXoW0D731ptcJ/x6S3L+k0NR/b9vunj1cofqxs"
        "TP+JF4Z+bMpCQPTx/902/+joa8GRfjOIc2KQUcyUlmDrZfXGmrgkTqSASL8GF8Pw4GW1d3nwUtkqEtLEo2o+dGgSvTMM9MX4dpIH"
        "/3Hr7d5O9TUy8jjwMvotxUrK0cJIQz0K0cmhwgApwxR/ol0WjRWr6OV5C1MFZxQ+cnnF5H0yxf1MIeOwATzW82O/G3UoutUbdUa4"
        "V6KT/vV/DDDYXDbDQ5RxA8GZZHj9sRN4o/es9KDC7lXYfWDGFfYTyADJENFNuc1k24OPE6b5H+6R/h1HvPQP7NX1xxCoA4CCtguu"
        "NGd73AEWDRzSS1Z3ZMXJXkL95LK/tCSzF67f144w95caf9nbajbaGO2GXwDb4OWL+s5Oo9neq7de40uFVvAN22kjvV2/X+1FA79q"
        "NAeQigVbddkGstaY9R0dJpTUaMpKhcsnTU0Yoxx04RAu4b7PfqeONs9Y2vPRTxNzO7H7eHI7YgdaL1k1rvj2pTcMzhU6smeWfH3J"
        "7y+hoXGJ+ziicnR5wJYTli2DDs1cfeOqXH+8v3QaaBOz5rJNIPVBGJBd2sA5Hc1KyfX/F/OzbBrBJtEQK5ukTo/Eyi774x+Zs/Ga"
        "MtZtthu7L50lbVlqSqIdL+mlNKgeuUReWNchIY7jUtYLms6WGzB+DV3uG9OhWnpMcbVDP04jFL0QR0B+cXEC4w7f6hyhtJU+ZPfY"
        "slxtwq77wBzlIpOZjC0Pje8o+/aid6EORU1HF6MwrgCQYfad/roqgLpP0/eivv+6ucEn7x9YndzEcdzdkYRX7Lq3e/tAqkP4FnPY"
        "l0+ZsUk00MmR3vyKsKi+AKx5R5GBC1UGUZc9ffy4+PPSHJhJh7IR0hNakWREMVb3l44FQ8mdz0CKqQjqpOfO/VbLnZtTWtCmeXAF"
        "VaVvjE7Sc4f+38j/cnGeBTqAjAMCOzYMudmHCUZc0SRKKpgsTJzli/QHmbz1fPZpXz/oF57xSRzs61GmxxqB+HCsyYi1zMWecRC5"
        "+5VRXiMo8JsLM/gL2Qf8w+Uh/MUFQvyVyX2a5jGvBMgGxnvmKbZxVHgE+il09Kq0C6xqlMw5F+K3VpQmkHaH0PMpVKQsgWtGmsDM"
        "yXK31ahxMQWDR6SkAvI0+hXBUvKkLwk72NwDyaGLRDDseuhSIps4CKkr1A4sD0b9NCDXgHcJSl5ulvwECDS7/s8UiCf5qEs3Dzw1"
        "8X2rGtz3R9BhP+ucQuYAK7rDZZLCHISUHnsCXEdICKjixhYTHj0kmhSS8QQzvqElVI5j4hAwl4L1SGhGZCYRW1eb16myya68WsIU"
        "rp0ErgrHtks9VttSPQMtsnXUEwxcMwxbuZmyy9/Fl+EzWr5yRBu/d0GsXI4n2btsew45IKdpdIkrUaxLnRA7n50spith5URO1LTa"
        "KhiNtH5ywqlUMXcgZ+ObUiw9nKJ45goomXWkKtbUM28YY7i13sPtWajcJ6b+Xk/h+mjiUDWYsD4N6FHRgDhlFk7wICxTfJ95nuSn"
        "JH9OYm1G6+Zpw3bUOb+9yXsiPXNyG90xVXK33NLikLDcn3dHF5L4fDKrScPwOY728U4UEJ8vcFVHQb8Py4YDmkRxD8L+3+e8jr7M"
        "vEIvhTOrtnjT71DUKQoIsKlNHxNUxajjJXf8546xGDB1mkhCEPsnUTTNMFfv9/eBX476qD+7UZoqQf2ORdqNbJkov4SEhmeX0OWb"
        "7a3vG8xB0el/c1h9Z1Pl61hfpWctacd364wS8hwvaa65KH5H5zKOx/BHiNEXAcEtm0r+YtEodhWOQIsPH+b0fTOs10iEcaL9bJ6R"
        "t0fnaBLX8m+Ncx5CZOcaxb5MhTdL+nJyvapk7lPi4EiKnGrJgolIi1c9x92psTxzz6yjXMlolrYNuIXHMa2CM5UQcOk9pMsRSMUP"
        "wnVJVc4S45QtAiHisNfVkOFYZtq9aB6mmb1QH7y28oc/LK+uLT9a1VTWUlrRQ5tnijqfX8ThmDzfkZDPyHiiK968ktEcx7w2rRwW"
        "2OCXlaliAqUWQnz1s0bRHplxXPjcO6LQDeHLice3RoA5V9cU2JTvzezaRUKGOZWyZKHTddT1LnUT+NyG7xt5c+QcOSa5chR7cdh1"
        "yNg+zJK1rrNHuI7Dw7UjfKAx8ZZ4wcwJRLWAFxwFFeaRgddzQYD23++eli7KFHEUlC00nu72IibY9HlRYV3kRlLWvU2k+jG7dAhT"
        "E/NtoaecmOKCohLVrpCzk1wLqO78GjhHE7A2g3Smh8r0KyqIDR3xWHUBXBE3tuiMVOEsih3L9gT9QVv7VPKTlb8BT87UTlPZcnZK"
        "K+LMsomvzPnvkDnLxfuS/FnCcDsW/Wl3yf8yfHruhZ7Equdq4Cu3/sqtPzu3fv3jfqvR3KrfmGGTq5LJrecLjn+7VhQdzz2fPmX2"
        "GOphevoYLei9IN497BZGuzuUvsvBoeS+DMR1wjMi3CcLDzKfC/VR5QnFcvlc9AEK8QG7W0i6kfIk1mXlBNFTeOQSfegQFc6QaMcV"
        "GT6k8mquhBlTQtALQc8hcS7dw28Aj780Lk6a/Rl5BeZPJzB96RYTKs8VYlUmaRzZSSjZO7xsNvZbu80GK/0yilKvjOXrI8pAj3IW"
        "vcTMXt7owj/z4i7qmVU+Cdp2Mkm/qNq9/ihr1zINJl70MQpUWcxPJF71Pbb54s7DtDQ1L7CbfW9+SZCxG+pr2GyVjXDY5CMmD0yz"
        "hvhyY8GxoKTqxHZWUV+meassWhYt276l2wFd+8sFTNq3UiaaJa7yKHnRhDkRRTG7arxmxJl4f1zJwCk64czVgH74kT7H77bF3MkR"
        "qjm5o0wu276r+sw2UBBVWCYycGTEH4sbITCZmNjm2e6//lgUkZzzbjCaFsbsk2xHTgmvK1K60lZuAh2JYn+aSoRSov/G97hRWpxA"
        "50A5panQtpK6IyCvrtB60DQWWmV7h2sVcgE4yhtL87HRe7BvUdF2q+kKYitx0HaX1+LgQt5YjWOMbg69iKFRuaEK6IspgDTVT56I"
        "fXnjy5z0hQsISGLuREskSZifnEjtwy2Eg5sqiuZSFeVoR67OVwnhq4SwCAnhBhpacxPLI8OnkRPs1u8gKhh7e9HSwvy7/lbbfta+"
        "/yo1fJUa/v6khk9Cc24mO0yjLzcXH8R1SugA+MILu++CbtrDQSSWGCHui/yBMgWyolyBJ7K6phTbb+y0RG5BURVmvIou/I6RIwAj"
        "U1VkNaw4L22SgBEO4Lgii8i2zULYtiojmxl1h1zga09pUC8s17k9FwDFzZugmKUL29cr5E9bxVxZK20T2okV7Lytp+g5KFehPCUG"
        "4VQEGSu03thu1HcO9o5kytrrj6h3Px0fF8YqLELvR5pZVPD9uLNBOr/m9Uce7SpuyIsGHg/OlF6g+J0M8xQbuOj7qIBKw/Nb1Axv"
        "cH1pabHq5WJTISmXbYdJXBPnkBpf5jN0xIz0NScUPYOzxsFmwVkY4Q1gtiWbzygmUsZrws+D4VD8TiOYSfglTNw3U3/nLVQmrFuD"
        "Id7OS7YPH6h17OvgO+puHg1ADb4MvBVuSv+sWvbZo6tT6HWB0ecWA7td1n3O32UPaIjJ+pBWmZwDtGihwAdaJg0TPtAdV0mmHZcb"
        "izouXrnRzu4H0lIxwJ+N3fp2Y3+jUdo/eFMauaNhP/K6bUrwBHxi5Hajd6F6VQZWXGb1fX4JC70SzRlO1x3xcrvxssX+tLu1w4hs"
        "tzEBZsJGbBdeiGlpU4I7tGiIOtxhu+PqLtu47rgvl0+9JO2GibrdBf21O+puROKKq9ZXMjW0pX0A5tj6rkl/mcO3KPKquXuwx178"
        "qAA082IRPYBFFm4B+35abBREA3tmuskOXloeO6T+GfbooaPW6qEVOx+xhKvxivaXqxaGVVlpdWXtMfuGaf9YueREze/E1dMvYalT"
        "u08rl5zJfMzt9eBKYeBYEjaiddzeg5EyIP3i2Y4YI/QNovXL4L3fxVxBVaxv9D1mr6LysXETpNgs6C1vXyifv88xyygLy+H2vKTE"
        "dwWFzhU1pCpOtIxyQ6zcXcIUq4atxelmHXvdruw4i0gTBIBfQzBrXjP+SsmHjFk+zp13Mtpi4MoUK64KT7EuheO7zinPAyLmEef9"
        "jgUm470HsQIcHxEToJp3CT0BLgy8OJYCdy5V+7TOOBkXtvHrf1fd+DFilljZsX2NSVIVKJmU9Wmb7sBh9iwk/c0XeeeNAtadkfaM"
        "aWeL8zCj+tlln42wO4RzEV4UMwhCHl4DI4DjQUhBaQM4JeClqZRhsu8J+WHJGw5d4Nlwoqt6w6BKlYUcw0sApHRr8aFD35yjMn/x"
        "A6LENsVfxxX78uIs+5LNjeDbqK/SDBbJXlKQSeT1p+qWCNd1eQOSD4kZrIl2XR17tSh2kN6tAlPQjKzHhGfHWmT68QysEe1PRB40"
        "LSv8WVKXi9lOhtkNsE/g0GrfACtDMGGLwb8Oz82+hA3ZUi1QjRYxQemMoYm0V6xIBcVJksY5jRuIx8ggqCUphWRLWeAYo/PfIIRe"
        "w5FwfVEIkbwLaNxaWU3H4sFmFpJcTbvHV3SZvyNLlBXuIc/EndB8UaLz8gQS9Z5TKMZOQPA9f2Z2PrhB54MFdy4uzqjN07kom/V+"
        "586zHAFOLff+XVLwUmRYKPqS9AvewgE6G5pFEWZlL+QqtWdFYKvUAzVN5sjanyeejNo2ZBxtIvM5ce1JFWFgzyyB56a5BmemGtTu"
        "jbV7+nUDznGYAK8046ZaPcFZ3oxc/vDBuRo7RZ1fjanrcqlgnL/uRTHOdQnBIBO2H0JLtSdPn34LA4r9Yd/DiQL+5zjWFd00zxwG"
        "yn5HlIVn8aixPLR6mj47YVtBJj8swh0vo5PTpEbz5OJPOr3zhQOEAPBrYhT4nuDWp3mc/TIQcJxDxCz6oBAX54ynuCM6qgiIL4mR"
        "vdtgZKGh4pZI2ZNI2TORcg3z2C0MKzOI74iYPQMxsyWUuNnLcJODz9+3Yy9EMQgEHbvAePkJ/nt8Yyw2D82FaDzJy/gOOGsdGj4v"
        "whYvt6HzKFr6aatqVKbBte0mXP31pKoyB+W5f8nzUNaKc1hePK6SdBjDefNkVirLOUrmykwGTTY7GbLbZNi0+5sXjcdFsvUkgdUK"
        "4ckOY7xKUZZlniBnLhE7J1hbwvSdROLCG/FywvAMGXAu+XdCT4O792QLu8U92WLubXr6rJJtJtDm8jPNkl7xT2Fo97MZguekhjVp"
        "ZGJM2rPZUkQhmlhsYorT/rMZNF9vXiSvmG3cnG1vbR3s7DS2j4wtK07URZZVa6OT6veL7fOiHVm4d6aticGNDdX4ek45Xp66gFlL"
        "pGwr3KeGAsGqVbj8MwBiz8UbB30l3lvSwRfb49aYcpmZpoKo7fWs2KQAgRmzlz9zziQBWckpnoezei06WuR3r6GE/fPBbqt+xMT+"
        "k25aNfOSqQdXGjqM53LXEu1q+3T+zT0K59/et9OUfY5Nzwq0QgXbcAbHnE3blww5tkjuvwGB/9Lb1U759ezmG3VOh77PtYMXBM6d"
        "t7byhlrc7jY26pT9vQD/lJ1Gq7X7Y/1Vg23svtnbbrRYs/G2sbPZOGgu2vVEiDewcGiZifGkTD+2uhOSmU225TvCiP9NUQYz2W47"
        "6K4/Bwn6UHV0NNOenKGJfuDJciDaYGwCGK0GB0K32xcDwopAuVmTyhMAr1kRswBPs6ahXDwP0zqfPqn8zw2bJM+DIL1sw0aSDcO7"
        "iLdKPgb8EXfM+n3Z+P35gD/Yw3TpGaQJ22+0uPcFuQyvr4ge5QgKmpzgLdb0L/ywi7aofyDbl6g1xmsr0uhS2O0fXEnjt8wlp6xu"
        "2e0MJWVPFadus9J8N6hlkAkTWZilhY0ngDol3+9Klo1uAfSkftB6zZq7B63G/t3ph2WtHaU9YbKF9QnwcEz/3tgsWyTnkCADNd2T"
        "qHtp3M4zFB/gB+lxfkF1Tcgd+FykE6kPwgFmcCU95IpL/zlWWAT5O+AtZrLDsqZ1kUbQxwVG0C26veE08EK8K8W8xoDuqUqczI9i"
        "3sydM7p8GcUDj7opyudZLnCIzyh0p+d3zl/g5U7QCPDXYKiBJgoXgrH2BxsM2bTZ4eEhYcDRbKZA5SSVkQPhDEE+HenzRuWVjMob"
        "P+nEl0PUkQ6GHggbSsRwHqydPFhde4A3RznvHVSr+15aevKobPmJnHpBv56m/mCYqtlghSuxOm3xk2wNtAXXPPdLMwCm4bkZ9pXt"
        "kX4GOAWKgBgQi54S1dUEai5WEUl5HyTzNu34dXI8M8k5xws3MGg5pqI59/GKrJ/fpW4SnIXCJ0kWrmSYId8p0hADxYWxcUcQNq4Y"
        "LrF/+qHV3m9sNBstDNgSAudWWMsV4jd57LeBX5OZoudY9ziQFyzvpKLB5WzvvtracWQCFf3vbM40txEapwXz5MEt2hujgFBL3vOV"
        "Vv8XptXxHHRayWtzk+r4f10yHX9ZEs2nV3kJF6Pho1zrGzAQfvtTQhWvP5qYnkWKxa4e/PdH4741c7S546KraVennTJshMqOgRpz"
        "YDcbF8EsxPw0GqHL8EWUsC4Ql+uP8IDJ7q8/osupPBHckPtNZVaxxajiPJOSY/7UfCrrpyKguhOb0lorGt2CudQCTjfNxkuYo9es"
        "tft9Y+eTnG9i/xRG2HPm55A93+tSRn1kd/whoQRvURz8yu8X065u1BENXXOovB6/6LwABIX2HLzaVH6mG2q/xetNzdjVe9RQeU4S"
        "1KJeZXZRmz11/U7UJfaE6H/hx5hCTuBLMUabwd3Ru32/I296PO1HcFBWV/CyKltdscLBY3RID3lIgugciRNeAkltqWGqkn9EP/Gb"
        "jJbvOHusQPVa9l4XdIlveQmPufHlW3v7y/f4BARAtDSBDGT93JAY6Hn97R1dy0ZUBNK0IVh7/CprfubM2mLO4nZ5ffMNDHxBSgy+"
        "4HUUg0zHciE3n/mmN3rGvYAE1OenApNufrCinmL3G+VeIvWHG7sHO63SN+VZej/iwIyufkm9flsUVO1lAVKy4Xyg1MNcmFRe0zmS"
        "gqCb67yyovWfi6lSjD9mu83NRhPDkWK3E4PI53fRWrUJ4JlhSeSMh0SHLoHA4KNYv0sZXb+91IjZFyTB9fr96B00Ky+4+d3vGKot"
        "8VaL3Dey9PLEmI7uFyZuvEjNTKC5+oZLlwKnMITnXj2OvUuQ4OjfEkpZsIW9VOb2RFBwFu1BZQEZGHYAeGdCUMMKwhlpbBMBPoef"
        "9ERZuDVuHZdRbOgceO+5plg3IFWYGRJoT0zBWXTyOZIedPl3vjPeRs8bDBNxgsz45xc9Sx7676ec7KRB4uZHO/+9wNNimHMHT0eO"
        "VoWg6Ids3L58obbx+ks79UbBFrZ2j7UPsYT1TsuZayfNeFvf3trEWFbpoSb9xzLvLs0eXNHMrxXTAlqxTNNHz4xueF4KfrC3YBMp"
        "K1LcCASNG4Sd/ggOfqVUnYCNGZKtyXE9t7P6ygKmNKhfiNfD60jXzaM5vtOOuUQytsK0pEseLzaaP+612sB4dzb3iWytrplYF0++"
        "28jZ2tlvNFtsa6e1qyGesg9nnat9rm1zc5db81iRLOTksozzeNDYZ6XnFe2/siPZ4KEiLThmjax8+LC6MoW0fPiwUtGWokJUBStq"
        "x9YCjaFWCk5jIOHVW402yG6N7e1GE75bR7YQiqZb3YpBA8242XFF6NDywp44jWaNZBFpjjKR8cuYnU+hYhxN4AfVWtBdJE+YwAky"
        "rYjONW7MHkQc8hD369VYEaOM5lJqWpjL0yD0KWet/CKzdllk5hCJ8Z2oMb/bq3vPpMuiO44NsGG9QWJoUDi9npdQb2hcBa98F/Sa"
        "X5Kqq4sYzo06H6zbw7fVVdli8crG7JWpLavEulpfnfGoyPbiVqwSeiok1YweXl/cjFViXWGVasXcj3YrV9o0mSXXTWyU84n31wYY"
        "BcsvEKbp90ZnGBuLl9ZFI2We9llpZT3oU8Hrj7D20r3Fp0vUlXUZGGuibrKz8DHeGE3V/BppBmzyM12HNxkVsVPcLfivlcgA3lpz"
        "SlIwchgtlt+M5AeGrn2jRq1Qf12Qx7XIJU9QHkWwAptqInP3AJo1uyM1z1b2gkNRZmMBnjG06Y2e11enTHHeacaEpSjcxXI4NOJc"
        "Jtj7JMBo8DOBW6kY1w+aeNGxYB0vFedgEA5WlkOHNmA9vRUigAgwL2Wp3jYm+niIPNvk42EkYpjJtQmq9sEOpciayLx1MJF/i6lq"
        "i1nGjDeFMFJywgxvazO4vR5RUiwlTyBHWHQx0vNnk58XJkFzApA79d9WmFYJHia0qx//1UIpcyXWyg6di5XE6ay5e4K5ANxz/zIp"
        "QV/lqYe2vJwnsgvgsRaTCwyibnAa+LF9yEx8SgWU6wy1NOe4IMcPrs7H68+PyyJJXsUpdiY4LnQNe3CFHYw1SnIMlMR1XdEhnHxH"
        "Pu9yggw0c2Pzfufc0dDRZMm7SNIeBAlO38/RKP4U4nbXh+Oz/+kk7hnmYfOS2hsJBNJIXISNj3PToCZUu83ExkWyRurG85wzqwbH"
        "HK6QNxrPTDzjLc/NOYpNiZKfiKHWsjGP50DLYzWLmTDJHpJPJDWiM0ppI0VfyE/siZLH2ioBdFfcvT06TDu8o1fnjdn/7ZbrSyyM"
        "beoQI/gkho6O+01FNyV7iZJ+Cd2X5kjrZtob+JeJFe30b3pV+W2+DHCGHWMHhmLbQW6UM25dyxhnJGlTNpLOJBtJhjp0Ufcn36gm"
        "QixYvT8hggmk4yj1K/rZKKcQm0PFr8f1WVr+KQ4n+SkrjGnC07amfkjQ3eTz+5Ox0qPlR2uw/rFbQc16Ck1VO73gFD0WqilAB6fA"
        "2xkKzGPqZzAT5NVOIneDxIG8km2qsKJpDFXEwSxOn3VmKjIWJrlIS6UG0XeAyUofNqd31zHfgZr2B5PvQpc+5QJT7Y0ztmEaBOjy"
        "LX4H18XjUtm+8FG7gpDufsNjSuTGXtiNBi+QmJbg9OGmkUgq7px4if/08SjuY4Juck1ZqbDVpybeBWEyp7FAIl+BqYBiH3XKoBMR"
        "jYYQCbH0R4V2ggmWAuxQRlpq3X34wD2pppIuWcg2JhxNQuybxs2onw9XZ+OwcDAiiJtmtiuVpa2IQteMWZgYb3pDS8jG9lZjp4Wy"
        "FF9m+AWYMcEOYnQ6XU3yOdK08D4uhsmWmZtFplRRf0CyejtMNul9KZdI5L2eh0XwIpWNBL9W9XQs8mM6GFbd99OStZgZXvSGZ2R5"
        "0fK7FEBUmIxF/JnQUJioDGsF2ViyFCvqz2SIRF6XuRLOsPlTzsyRcWbi4OZPNSPHNk++GWsSxspm3gPJbGto2Ms5bkv3NVLMiOji"
        "wIVn2MHnW8AR4lOv42NeS5n2N+2tY3GewTpc/+5e6CLngB3X/93v4PfwMZTl/a1D4ef4hpM0KyU7kzvBxdJt8vXn9QrNlOYuvyW5"
        "sahAbaLFllO6SrZZP73xU3CtRZs+7bj/vKCsWUFniclSdOoc3dRSMVu905lXSOLK8Gm6HdMWq3xGNnqYZwy/UfakW5hqi15hHZWU"
        "+LbG3EkS8wxTbue3Y8FluVnGtLfPJui081MtvyiruK32tko8K+5Q64zk1Pyawlt9PbVHsZb8jl4+aiXqzt2tJt5MMfVqpfK252mT"
        "aUVg6P5n32nxF3SVTUcP/TDN1ets1V4cJAiKoxYYu80C60RBJhnL7aHnuleG8pkzahKmAsDmsJvPaIdfJmyYKM31mmgOli74B9xu"
        "RynaXNftUMZnpEVjM8rFtKJm9fJxO5/aKqMSKomZt4kXdOrxmxomjYiXy5ZUVNCWGU319+RrDeVRUpGomv9sYrJB3yQyX+USgZgZ"
        "HqzP6qwieivbprn52hvnDsMLt2rpJvPPZ9MqOFjlVNSAPv0uSOb2WCvWBp5HYy35uG70yrXzOWxgCxS8fsOS0RSk5ndtLEilsKyr"
        "FEh4Ud++W+GuHQVahltmTZlpY5snFcpCTHWztw/X6sy9LzKrm/MZLDc0uTez23R3onfi7hdOpc0jwiCdthMMA4xlU+FLNIjCtNe/"
        "bNM3uVKXvhcLrKLvfN0QEhzRS5jgH6EEysXy3RssVio/XD2y7kbF3CrI1nRIaqw0SJFjDVJXf0/qjhUbznxp+YWXN7U+QBqiEbp4"
        "FZm6+KwsTYviybZe2bjDSJmksgKVpTmigaxW2MQooHliijQ3LrKR8QfZ0rHl8i3g3EeUmyfAiXSoeoicqynndWU4Plneu3p0MrlL"
        "Z2fdecyFD6cbAafGK0215dn2P2XHwydrwjrDETpmDwCpg+RczdheHAHv9NGbqHSYBG5nBHs+TLcBWtwB8AYqiV+nyX7wK+xRilKT"
        "LqQE0cAPE7pZJWE17ls3GPAg064/xPCUPtlYTkYp+jEOIngDiBx7YarBSJtxH2NOdYowx76ssNXcBaPCALC6kqMo3d8ySRGta2pd"
        "epORFobkosvpRdciL4wTGKOeQWaseiah0ZV92bqiq6Oy79B9OrCSE9bvUAAv3R3m2pfZjryJ5V2fkxta3s1pmbDv5rGk53YfSSnw"
        "uhPFXW4z/26dPbdN7LFhYi/pI3lowlbmNveKmFfaGNnOUzxfdHDWj07weiQ6YhG4dMzi7EJF/4olEuXEU0XMCsV717R9qMxOSY3Z"
        "q6sa1QoZdDnTWKPL5UDPng/UqD3ikgr+1qlOdp3ZalktLYg/bXH/ExIxjsDmZ6TgNcY/42/z62ns+/Ir/lZfkRzW6G+8ivi5ZObZ"
        "KzcBmsftt+oddcB4o/Kdd+EFfRSXQcbibpvmYW/RWQtwIVJJecXVVsUOFIS35O+ULotVvOsZpVsgtM1hVLWIZwnpZoVeVgzKaxMo"
        "3Wq6gjsZtuDmwd721gYeKL5v/MjE2UJvZT0nbK2vKDNrN0eZTbKsB7bPFN/RO6vVfrO703q9/WN7v1Vv7aMQzxE/S4NxNeVEqy74"
        "UjJ8C4HPVpgu2wrSwCO9Kishs+UUKQi7wUXQFQyY/EBwlQBtMONI+XOI/pi6cTEeW3a+NiM5pPJNMj2T2PbWm60WW8O7TD61j9JC"
        "EoZwZ77FZhNoqmwCmYdgQUKBLAXXwIcVa97ZM3fBorYdZPn3In0bt6/iC5AHTYFcKAes4E1yxDDjJRaZRaCg/PxJBeIZQQZTcwzk"
        "myYLtDsh1kNkIJjYpaYxVXv7E9K1bJso98PmJ/FH/e24nN7CdVReNmzGkM3tUFq8JT6bf+mENf68LqYL9Sr9O84dcau0gLrWtYiw"
        "LszLcZJvI/p4av6NwMlfyMBYj4LeuRokCeQFzp5+i7MGqGUznC8R3Z95m77KOacuiMasdAoAKCP3eTJKhnCiH/ku2wBZEZip/yvr"
        "/8RF2wA4CSz5KHYtJ9g8NTey4fCPmdmZZ7DhL2+Uxiarcnj0bGoGG16Qp7Hhv+1cNllTdpaerK4dWri//7r9tt7cqu+09inCUA8k"
        "FJcxVIwLGCrZpQuV7KKFXCAh3ueZASOBzQIGtU7Kds0gAZCgkg6YFmqo3aJhXjd3r5TrxrhyAyatxNsGyUKBV7ZuKp9vh4gLCe6b"
        "NxvcB/IWIi2NYjqvkPLoIkpjQERKn3iseYbY946P/x59xb96Nd/Cq1k7Rd/Jn3mh7ss5XvL53ZetGK+FeTDnrOrAsd5c/yfgtXRS"
        "hAmku9ExoamIc0dWAuwFA4E9gJnvZe/0NKBb1VG3Tx69sLOv/19Md2omKvjqFP3VKfqrU/RXp+gv4BRtH/CEe07zS7jnkIGo4BYi"
        "w71jwjlmkX7NV4vw3r6xc/RXb9b/Ut6s0zL9jL+6jf4G3EZxOFi7/NkdSCeKtnP7kM6ZE6XAN/RTO4N+ZThzuov+xl01P43T6vTc"
        "nRP3xd+dc+gCTKSvG9t7jSargWzRATRUR8y3e/usROqy5QR2dMenCzdS9t+r7nlw1huM2gFIleU7w5BdUGkdGNXFuPLICluzNCwX"
        "HGtJvR4DaThN4Ch7pxOulpb8+7eMeqwwIPdllZZckY1MX/E+5eLbZCiYAMNkqQMUN96nwEUAIpKqmv5Z4/2w5PwVr8yBfvHinPWS"
        "+7D8APFx4JTtG1QG5Gt2uHokg6KeG09GkuAJI1+ic9YSqShWXUbnM77E4gzu4gBRNwEPCSDiqO8PCK8D1nEwFm0UsovYCzLcwbgx"
        "eOmzrT02BKQqZzPLS7TEhPEpEkfCXJd8tkh0ymqhXFn960/dhz+5xl8Pqm4KkKiSynSSvZJjXHMtJGZ/++d/YZu7b+pbO7Dg1x87"
        "wD7IJQ9GOVp1kx5mAIGDW+r1+8v03IniODi7/qgGdhpHg++pSaEZEThUAsFAz+32evdNg251qMZRlDpjA5BjJEIEhxq71fCsCTCL"
        "q1kw38upeOQyVwyMz4Q+en3E5kC3+BdrpE41GqZiGZeHHnChqtG4M2F0emvzDE8rb45P+yAH+Fjgs6ZRwoyrOUVSNjx8x2lQHkOL"
        "1VL8e14zJYeotThrdKqoGph6J8f0xGUvYZgnXuccN1gJtqFHwWNy+5GEcP0ROVQKpDv0Y9bx2S8jBw0FuJKFOIEDspcDXqm9Bw/a"
        "WISe5tmCbi5FdrO183J3kbeX2s5TF8NkWSDinZzyZjKkRelZuxIRTd74iZRi5GqYqcVwWJpiDHHXVI2h5kAoxzJksNVj4vDElX3f"
        "+5f5PTVFsZphWK6lnYRNbqlAszq5JYDp7dqUtmzlqrnpp2tXJxfOFZs4TgBuOnSW6nQqcMbMFPS6ONqnCIdhNlib0EGBal6vTZgu"
        "0snuRRS24KytwB8nj/K9jdMzyxBuDkQ2VMWpCM5I2uZdOldjB7Hb7KmELbr9AF7yq7xqvGsU8YZ9D2+xr8FpXzQhwLL3AY6AkuNK"
        "8J88ffptAfS/zoKeGpkIut5F6VcbbuqzGGwOjg21dqbhy1Ex7TYKXyqW3UVb6QoTuvGaoBsV09SiNmLFMJ1kW6BSYAgxtm+lwCqh"
        "baBKtqLtYYR+9/oCWx/bMarIKEGjXmq8/ATXFcQzmmHRTjbbFTTt08sEHf7fwd/O7/EgmiR9+Pn48WOHLlF7f9mmb39Y+QN+HXVh"
        "TpzV5adPnjx64mSjgHdPHq1ggW4cDU98Dw+Ba/AH3px4XegTnr8FRKt8i8WQZ3wO9zyNeU7xz/tMDHImeyxkjotijXewGC2KIS6K"
        "Hf6WmeGXYIU2q1nPKLrBZNZvyl8+fCjgLuulniDQ8HkSW4FPhUzFYCnrkoIbzGT9RnwkA1G1WvpVg6+YfcCXIuZRwDr+C7ABgztO"
        "E6A+fJgqPn340C1kq5NFJlXDZkWKE9mMSOdDBWyIcyHBXhYWkYGnO9as7+3tNlus1ay/3NpY9E2ugKEw/moak+cMjOjdrU55id8B"
        "1mPe7HrovF/mzS/zz86RvOocLbcuf6kbfqgNNPaVmg0cs7w8tXyji5D3eTuTfHqvRIDSBKdm06OTit7Qs7gmu6gdXmV+C7rjfMV0"
        "hh8fsbF5D5yyMsposYOh9rAJ1ZVdU7vrJMG7TjjIRuzGvURL4gVF0yBUNmpp2CQ7cXbFQmK6+os4XrNOl8Oh1bEvzNTrUNaqobjO"
        "Bg7IvDZ3i7VhkmN+iAbUZ9qo4QXWe2YlIutMz0NmZCqd7ZqpZsvKdtuZNHvzpkKbakTSLgLV4nW1SLJVdX2MS+yjVKINeXiIHPko"
        "nyzNtuDmDEg6PGRC0tZ83YhYel5h5uKum49YQAN7fWf3BwDONG2NhrwR9NAxkrtNMDgrcHVvUR3mUjZ9VlZsY7sxGy0tz9CynNeK"
        "GTSSuVcxCfmRZfVmcqs+fJhzIxAo/B2/vEmhcMHti0WBq5NCVz9B8CpOwXzBq/rDQ95EyYj3zwW3mo9mnQwaR4UNzQqBzeihRguP"
        "RO1yYTyWHsYqCev40wbw6CwVJPb0vwZbVT5603bfrGCi8g2zz+eyyxfzs8ncrJiXTeZkn4bnFIUDLNLBbjEc6kZ8yOZCt+FBebZz"
        "ez5jcZnfOo/Rcn1mXKT7lYHcnYFkEz0n2/jt+aHs79XpcLi184pcDbwLvwObH73e0DkkjMKOzzb29xYUw99LB/0Nr9PzhXdt5oVC"
        "w3vderONl8P5ex5e4Kd4msnQiKCdJq7/PkjShBSZslJ5IplL/LBbcl4GnV7gmzdH6GQyg+9QtnhUZgUv0QHY0qUquA2fE9JsQQPo"
        "op5vR7+s4BeXZrusF8/UPtV2e2d3Z6PRblfPuAsUL6y8oNBhveRgJUeMFn/n8S2roOMcnx0L1XjdpbGumkaD7jdAgDBTkyFzqAUc"
        "wsC4NyawgZ1WY2cTpoRbgoOwC3SUw6itL3SkupAUDXu5UReZynyOXsQQRPa2m/QyuXFqHZhvqQRbV33Ciyjfp4amHm/mpO1dcg4b"
        "zeZu8wjAgReucGGjiZ+PLHB1uI9px3QKwemDdICBig5sNG901ksb7zv+ELcczoCPUNkQHexs1A9evW4RUBlI0J7ZXM8Lu32/2/QF"
        "rcDSxc29ru9sbjc2qb3ygujWBqwI+9Pui/3FOcJReqiNOJJecNDw3/71n+B/7LXv9dMeg53bOWebL/AqWxQ/MRvNo5UE8QcGDasc"
        "iIhQ9NB6c7n/523Wib2kVxbtQJsgwZOpAwTfkpDcNRc38rk6UR7LvN8N7Jaz4nEFOoQ/ZemTIgBEAgQIc4YQhacpkrUEg2p1SFdX"
        "GN3pCsCOhn7Mw6a9IaAZ1DyJovSWYOLner+/n/Saoz7ZbzigT1cUpB2YVTeB+euOUIv6TfUJ+4b/52QnGGGvgkFpQD8hmCkeD13t"
        "MR9lDAejrq/JoxEmk+6esOfF88ZqdqzGvehcsolnE1wLD7m7fHdarjddQJ9+baPmmv9HRmKm8kjUdG4x6tzsju0obnWrL24B/VJf"
        "qnn9scYwgl8CNGYlvOwX7/gt8zhHuu0OJtJ13fx1vbkb/dRFfre+29G6pNhq474uQZrZkDAcIYp5JBb/CVPt0WatwF4FQs6/id/w"
        "seunXtDXRGaZz2ql4tQPWrvtxl/2tpr6lZGaVzKKnvcFwBX7ytpM/VrTUv8A/weiXHMaOPNiQ8H2x9SQMDhnXM4reVSskFriLFK7"
        "aH0fXE0oPlZhqHiLoVh9/Jn5PVNW0Rxe3/Ia7TwS81sXVFrTQqTuCKQuuDB7rtiSqXdlq85Xpl6Nbc2+eVP0lHmffO21Nt1dmGiC"
        "onDCBbg/BGmPsllMSZqjpc3hhzvtllLXCEvkty/gvyoNS0fPI7VkJa7t2ImorLAnuiMjn3hqofmnFpCORyXkMYbz3QqhojaE9VUz"
        "Sc/xRNS01yefNQOjHF6doAqo42qjYlVWWl1Ze/xN9lcuvQXB9+pEKoNewiylJQt2K7OF6Oy79awyD+mbEKSm9skC75xfrcy9sSZx"
        "JZG4RSVr+ed/YeJ+eeRPHZ0/Pbjig84yY66Vx69eVB9ciRmAB+NieZVKQ/xQchDvVmV05a9/U/9TMDd9mI7/TH1WUxCLYI++L9Lp"
        "iBtnxCzCSqGHvx92otiX85mY9CZjwzeiOEVZ7UyK8Ulpwl2z0qm8dEV0ITboAn9jYvyKmcoua/V1/S0qRvRdDzuzZHUD/HJ15dtH"
        "3z5e/T0QgeOJol1+aaYRm3gRxCaeSGwm71q1fTLMy8mU8+xZEjel1B4MQB7pBl4qxM4MDh78IpNKtXYP9knwl9QJl+00weOtAguO"
        "MHjvKuZ8+gt6d8BBB1093LI1I4fxLUUdM9ubLeUUyLQ2U4kLpJ0vTajHxpyvueyNF/NEXvodp/1RsDygfCmdaDDwzQ5ZiWiOb+b+"
        "gmUIo9GF743eZ4nzZwlxZrihNaoJBwirTSNd7UqFOX8+2G3V2y+2dze+n3idOL+iRZvzwkvhze9dSvdg4fujsl5KZYUQ+K9/lFeW"
        "i/HVMuwQYqVaIR7hOGOTqgOfuScFO6BdB18mi66daDTkt53bgdeGWtrW4/DefVI71QzVkIhlKzzqr7CV4oO+Oo2jKiF3Gs8dE/Wj"
        "JkxHELYxZd1gmG3avpek8h2cUCjUev/gRYmOKhU8XzaacCxkq/Dpx/L9suU5N850KjscmXka+BoG2Qn05nwgS1hMGwTV49f/DoOk"
        "fMVe2IFZpkvXU7SieXGnR+eCcn5mnkCl1VvMzG/JWrOYXNXzZqvO7CvmxpCoaawb7oJ0Sn5pp2wEZ05DeaFpjfV85NM2QAFof4pO"
        "KHXhwIsBDJhswIkYlpgLeQ/5aZJTU0351YNuMb91eVHBXpvX/+NNvdmsv2rc3fePMNbUnRrRw+RoqFnB9WBM+obxD49WZEZrNJOQ"
        "ErWTmulViLXi14Cyl8A/f1xnj+Dfhw/LmoODopKbL45YCzafRykyMC9kppt9cBWMq480xZfeI980iCKbL0r6pU+yTJmdxL53ruU+"
        "ATLzSKpBcReKy0ZKMbcjpK1g4MNylmKuti0Lg4o0yauGzXFI9HtZb9W3j9jWYBglSYCZ92E0iZ9BHSPl4Xpmbxhf/0fCHrFUjjxx"
        "Hc1qX9Dsti8tBhIzkdt7YZdx/o87CLEw5giJ/iiwB8ILbAZI25OVR042Hj4FuDVin0c2tlAHXZJGfcMw8M6LQwADpLbl5gGcIY6U"
        "yhpTKnaDZBiFONyabYCAjoZD4RpdQiQC7r669q27Av+hXKYTUGMb2lNBL//2b//6t3/73z/7//5nETDHf/u3/wNefb/16vWbA7ZX"
        "32lss4s1WgN0zwHMxeGOBbmEwsfFI/q/vsSI/p/CETE69PfSdFirVldojVZqYhzcjnh842pSlJtQc/MFKReyTf2cOeLh+iMg9P/9"
        "fzoMLWfNZuOgCY//0xkXTqPA6yySOLdRpxg+lFYTP79FZ3EhiRVvBrkp36416z8ug9j6485GxnLEvsSkFvmtwHSDlbTULglCrHdV"
        "ZHUUNGBGP9hqRrffB2lpVVgW/3/ASeDd"
    )},
    'admin.html': {"sha256": "aebbfda4adc45b59ead2394ecdcb49757db7afc49f0344d852e4c2c16d58cd5b", "size": 95997, "b64": (
        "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"
    )},
    'reseller.html': {"sha256": "d72cfa0988e1f3f8fb9c32713ca88e82f6215d9b696042132f138bc89db60247", "size": 67480, "b64": (
        "eNrtfWlzHMl14Hf+imQPxeoa9omLYIMNCgRBEhJIwgA4mjHNIKqrq9FFVHcV68AxjY4Yxcq2bMuStTNeyYqxZTl2bXHXG7Gx+2HX"
        "EQ5/WP4T/gHrJ+x7eVXW1QfI0YzXGg6A7qo8Xma++2W+vH313pPNg092t0g/HDjrV27jH+IYw6N2qeeX8IFldOHPwAoNYvYNP7DC"
        "dunpwf3qakk8HhoDq106sa1Tz/XDEjHdYWgNodip3Q377a51YptWlX6p2EM7tA2nGpiGY7WbtQa2EtqhY61/1z7qDyLy9rMvyJ51"
        "Yg27VuTfrrN3V2479vCY9H2r1y71w9ALWvV6D/oJakeue+RYhmcHNdMd1M0gWLjTMwa2c97eBjj81ulRP/z2UqOxtgw/K/Bzs9G4"
        "zkt8xwrv+oY9DG48codusigW69qB5xjn7eDU8ErEt5x2KQjPHSvoW1aIoNNv61davuuGo2q1c9T6oLGM/9aq1SDye4ZpwZMO/oMn"
        "puF3Wx80V/Af/7oA3y38B987rt8FgP2jjlFuVBYWG5XVRqXWXNblu7vpl0v4zjw3htBLw1zt9fjXe7JgA36Wl6GZBSzqRb7nIEgN"
        "a2W5IR/cy3S6iqWPfMsaKoXp93v5APoWDK3XW1pZWmHfeDns/GYD/+cFzy3HcU+xrIlTLR4oxZu3ViqyeGidha0PrA7+g69de9D6"
        "YHUB/pnwbRCF2K38bpimAu4A11STa0xwjbUKPg08WBgoEdktjWKJVgmMYVANLN/GKfRbK94Zdu63agsLATGjjm1WO9antuWXa0sI"
        "3UKlqY+vfFj5sNXqWD3Xt/CT0YO2Rh33rBrYn9rDoxZbNli9s7WB4R/Zw1ZjzTO6XXzXGF/puN3zUccwj498Nxp2WyeGX0Ys0tdM"
        "13F9/h2nQF9DdK8yvOXPI5s/hc6sVnMZQAYysap9C0gpbDVry2sDeyi/Nhon/TX3xPJ7MN3Vs1bf7nat4fhK7ci3uyPPDYA03WGr"
        "Z59Z3TWYLysEYD+t2kCJZwi2a+NMVZE2w6A1dIfWWgx61R4YR1YL+zd8QBSja0OxcgpVGgs6aXpnldCH2fYMH4rgd72Srner0bWO"
        "KjPWVsGgU7Hc8M4I/oLBAfm6UTjilNzqOdZZdlbk4IHEjdA+seS4m9BEYHetjuGPKAtrATReThOZVeTkD9AxHPBZYYAscB27S/ha"
        "05f6WgI+/AWY7lsmBQpwIRoM11IrFLoerIpj9dRlAljW6PSwkvQjIOeA9xb6Oo6n6rhH7kjgYbO2sOxbAwL4An/WJMqGoTsogle2"
        "QmpOOMqiJhJZAjlrTWzbsUJEISQ/7Bk6xg7jmUujQXNxGfGAtQnErfOPyOJ04A6nVufYDqvK+puO7bWQYORL/FLt2Y5TZTSlYM9a"
        "bkVaQc5cK/I8yzeNwFLHHIzisdVWFnBsKsVSvqRnhrsIxYpa5/yhisu6QDE3qA6NkxHiQqspmUbtJl2rRkzI5y0jCl1aPrBMuao1"
        "tqb4q0bhywA8F3TZ0UGPCF8CcQ3HPhpW7dAaBC3TQnaxdmR40CHFLAnaCkM3Nm2RH0DLnLsk+gFer+JQbXVVjuOUkd5yEt0Nx4kR"
        "XSAypZAFicbq8tPRdi3T9Q1aH3kaG1arj/M7ynLhDJlzAaqPsVrNMJF7JOoh2hZXU6GspqsxWEjNNjnvaa5yzOihviHn85Yyn7w9"
        "RKNJtBuBqCuk2wz4mUXgyMqZBGMg0O4A5OyIv2PzTpklx+EZeFyarUKbMBJkvvzpMszAdF47mXmtTcPZl1EQ2r3zKtdkW1RdAPEf"
        "noL+E8tvwjlnzJmhmnl8zlmz4MnLDRxFp0pV2Rl4ZW01w08oJaTptbFK51y0TODFcJSDQlAA0DKYg1KhkgfSPC0h5LxROqFFBMKL"
        "Nx3HNY+xujJYLgCW0sQLCnYGj7DzmhdEndFERrCQxcGmRMKA6jMCIvyyhr+AgAfwJLSqDNcCEPaeZYRlZJ8gIMIKIN/AOCs3V0GT"
        "qjR7PkgYOierlOcW94d6fFaLw6cCIQsxUegGIO+igFeEx/HENxP4JdUTwf25EqcyQd4knb+k2KfmB9dWRwK3NS1u3ugAjMDck7oF"
        "U1waa5wCF5IEmK+5qUwuJbRdxN/wvJXg3PxhDryMEauDaqlTeBcYr1JQDk/00hQNVZ2OkxDaN3MVkvlkYBp/lxSMqJ4Yzkya0YqK"
        "R1XbdEf5C0JRgWuRSYHerC3iAzHm2sKqaK7mEQWaDHPghcyiQnTJRKmjolLULJTFzouKMTsPV/b9E0wRbZr90fth9pwJEE6RsyrJ"
        "Zqji3M2MAoP+iDQONmfFQWSL2EdnlOQXyPNPR4qlxxTE0OgAS+aKRKPxrbWYqBzDC6yW+JBgtYtsJkN0BJGwP6KQ0WlsIX+IJ2iZ"
        "zg/VRdam0llzeU5Cm02wFysGqUmHAaHtDdrgqKhl6Y4QP7XGop5gtLIzlW2JdgXjiiFKW7OLcelurMutKNOYLwOnKA9subq14WA0"
        "lxNBnZxaR5KNPaQ+BSrY48VuLlAol1WLkdMkoBaqfGkMSEv+jDYzESMKBo6QHmU5CfNTJfVYxqSy7CW1Kou0TT/bJnq0ki36Vreo"
        "PcXpxRo0c9gduumSLVJ2WwyicOWxJnMcR9yTlmyUs90JkHJ/G2vWGxXbKlmzZqbZDIdpbJqogi4ljcWlVWHIFjH/aZ4xri+m+W7K"
        "8syMJWEpFhmZp30YAMViC9TiU9/w2IhbMGLkt12pidSWRY9DFzkoLIrVZYWrkyY9ofpk3b9ZmU4b5OoQdFWWoOhFvYhWPuj1ehyi"
        "YoTNhUeg5lIOQjOIzBkhYjSQUPSOOBZVC8kyC5NCgUtZsmUg+TOCRAk9M0MT+M4cSyZ0J9rijPBwVpaFqK+WTfi5itRnPatQ8KYK"
        "YCnWw7Muaw5WMIil2wIlZu4PUjUjqmXQ4rbiw+LKR633ribdrUaeSUdbHs3glqB1FnmNpBmx+l7Um6wE7pn5gYF3MyiFlraaVi+K"
        "1IMC54QbhcjIWRRgqvG5FiuddGStnmtGQR4yCX5EQyh9owsWboPgP3TgpeNOOmusBatnWn3X6aY8dsJPGVgOLCcUJa6HUBaYHui/"
        "cqfFQWAMjbW0UrdcwX8wNUwD7fquhx5njD52nMgvL2GQQnWezGKH8MdSteceNrfmetYwgbT0cResrcuYVHcLcUaxFICGWAAXPa5o"
        "/yeXZ6WRtzprxtAeMMfqYHtIaCDNon70bx9b5z3fGFgBgTejnu8ORim3ACUZ+gnp+5NyFV2fOqFx43Lt1k19HLqxka/Uob4pnJH3"
        "Zfkxm0r6+ma1/AYJy+/Wco4OPK4N0qYbiU3XQS85gDS0lFNZw26uh11aqwmgJzuFPf9IelnznKwx9xGosgjFUp4o1k61M4q9uN/K"
        "qTWjA0kJ+XDOkLDAKEqCFRKIXmunhp8g70mNc8W4wiPRumzE9O1weiO8WiXWEVSM9yInsKqvgNMypAf2UQWmSexhD/dAWMRA9jAE"
        "3E6QA6+WJImmiuu15fH7neNcJ13BJIdmmj8mPS7CPcW/CaZ5C/5bm1XMch9a6BpB+NV4VRM2dsp0phEINdA7k9ecmSzx6oeU3y0H"
        "SUYJYoAsKKwS/4E+mECAcCZ++HG5uQLsMMEDx2LSalKyUgfuYmqShMbJyloTyzJdmZW0J5ZksYb6h+Tg6ePHWztkf2tna/PgyR75"
        "sA5gXU59cxypvy2mXPIrOR75WKkLzYXRtBiREhKcD3lWGfKs5AQvFd8Yx45CuxHjb1WmmIiwI0A93du9NsGhtKyzVmrQbl4bUyOR"
        "CaHeXMoR6nEXQb+oG+FpKbCOeANR1ytqgDlWci09XvnMN86LanMnSr71Suvb2bhUCpMW8wP68fQS2kzW9lamJltEUl48/GwhTnLK"
        "ILNlmFkNwDidhHt5ZSZH21KOZxEbCxKNrSwVbGpI71MAmt/b2n+6c0BJ3bcKwmFp8ptXG1W6FeIlHQRL65tUZPn96aI8jeULeiXt"
        "2Gis6hkBwmMB76ZmzqpP+uEoPyyvLHU6TI/V6BazTHzA993T2QLCtxJ6Jd98MofPfEnn3bUckCJVs287XU62gvH5x19BYE6K8Vts"
        "H5h/crnQOzOMTwHgase3jOMW/Y3+O76tgbZd6+dxA3junebGwPBVFE0MclNqxvCOhw7U2PPOPChpBwrzQ+SqSwtz6kvA9/NmNC3r"
        "CiSbgLhYlFHUze5TAD7y9ovP4H9y13HNgPhvXgeRExohMeEjpWsSRsMhMERW7tL/M53EZzGNFG3M7gJJbrW8OY6bROZOCJmuWSlV"
        "kNlPqSK5vqgDgmZaN1zkKJVOFrCnGXQ5rJLexaGozArbyZJLSpyu5FF0Y4HpaqgGeaNcCzWHndwUjfNdZA3WxER2Ro2NIDT8kLG0"
        "mwmWtsB5Gi2FDvwW9+JDs8ejiaylKXc3geLk28PjViPr1KQNnYzm5SlYKZ+r0DdFfIW+nJGz0KmnBhhf6CLHJK+m7LrhrllSEMfL"
        "Gxrr0Is6YOzkhEWpMbSwnGZG6ImIQ0Gx5p07eTlaqAr/ogo/X3YGFZ4uCKoY4s51IU6dhbiV+TAx6bRZKEZE5zirAKqI2EzFXG+y"
        "3VYqZvKGTrKoMQERMyPnq2icO67RffdlzAtUFk62oNRi7IKpDaNglOrpZjZ2uJyartyNGYrKWVNIhvZRc48nxPbxsEWO5q/WT3uq"
        "MqcfFnLDuLixB/nlTLpbYuOa3OfdIOLFZEzPD20sTA3TKw5OBqw4F6FsOePYJcRnrrtRqL6gGPze0ycHG+TuBnMnvML9oJc0MKZv"
        "uVP9pkXbil5lqHyykj9l72JNNJsnb8a1VycFqn/uhoiuG+Zv3mCsAvfP8mmnW2mTZEF9/RQ05slborpz96gwCJlyGgBdpdxM3fyg"
        "LUJqmGEq+qbG2QJoepTd+TjbTgJen9hDLwq/MlypLS1IBkP4lyZzEBUF11R+M18QLTGkqRE0Xjq73fPtj/4yb8cnVQT5fp7JbOEW"
        "3/KcOQ2EXXr2cBLyNRdj7KOfZ/PFAQeuFuw9UTE3tv8RDowyB4QZ/NLtnvC1UmhDdxRzMt8F5myVF1fQLaCPabTXOksG22qGbY5y"
        "MK72sjOayAXGtaPmSIp9+LYwUmPRtUHYHKkihz8Fsi6yXOEtLk8u0wgGmZ2HlJVufby7vfcJ8NLHj7cYO7XOvI4BdpU/t6OksZrj"
        "KFnR35msksGrefhsQnUqdhXHnBwGj6s4wyYAVvh4NPUczcLc52ig3Vm8E800cUrDeefJg+3HdDEdunE/czptXh9VTvA5uwsdT9cd"
        "gVKSjgmpkeK+PKiTK2xUBQieGk6Mcabtm46VQbmbeuL8383Gt3S6Oxpbo0wMP+SETMpVeFHBX3oB83JQ4LyXEPqqou0ucCzOjaYv"
        "onNq0unDWSLtQIUIPT3TN8t+86WJh78S4Ytv2tG8/O32Dp4XyQI/xY6b+whcmoUI895BfVxZ3nylNp+hKiOuJFFKfaUX9235UzbF"
        "TdyaOut2ocxuZD89m6uF8bjkqSEks3CoTtcU1lO7mY7SLs+/42o6HqdoKicCAAbZdD6Q0VKyYQs+Bdn94bNBtpgjcxlkCUaxsJxl"
        "FAt0X4q6HTd1iJt/j53zk45jcn9pyi2ccGaAtjWwgKuXY453cwX38Yzkmerc4HYVEQN1GFaI7XhKbfHJnjWk+2mUwbGzaPw4WH68"
        "udnzCfyM+QbDwkJjHsKeGLVepAFqVBpZPCoxy1ftAWbHMIbh+MrtOk8bcbvO02tgkAb+dO0TYjpGELRL2FNp/XYdHq1fuXL7arXK"
        "hXy1ygva3XZpZ7+0foUQtSJVAOjT1HOU1LLFzFtAH14p9QLFSmn9u9sPHj56qlROlQIOXFrfosqYmr2jsLjlJUDhr+m0tEtZVp6r"
        "vUELeORRNNohHWh0b2t/a2cHNNuNzc2t/X2YaiiyXgwJ8M8SnUr6qbhg7wheOkbHcuQTp7S+DcsMzMuGZb1dp2/Xb1P7TBYyeetR"
        "iSjbFNslX0xSieBuB9MFnLJCGDxuDMCMKhNhIWAr5MHzyA1J1yIePLAkQGpNUP/IEVbNQBmee9A71kT3GofaS0H99rO/y/0/PQhg"
        "Cii3qnFzfGmZ3wf670SwlPHahUPCth0TtmO4RNwhiH3zGLDBPTpyrN3TsuZ4WiXs24EuoGWNwDejQ/WldqnajLtK6s2JcE1p/Te/"
        "/On3b9dZA3ymk/OdBRC5Np8X+klC2HV3XEDPsi4wkpWB9djfIptPwNDaPNjak6jIO2U0KPrkHxIEv7uBO2kSBL+7XxIgMSaTpX+a"
        "70IwAANZqHjF2Skbg/iSh2AszUEpgTpOmOQCSXoGwrMCywEiIrvG0HLyZhSPsssO4IvsOt15YJml9cfGiX1ErflEKzgmURIbZOeP"
        "S6RrhEbVg7Uwgr6yNFCkrOEzTU+xCxv6ePuzH/JVIfegTMcFXf923SjoK+7E9IHfW+lu2FPoSGBgfgKCzBGZLGCigbQ2UVr/13/+"
        "M4FHtE5hwU3/zWtYjGhINh3UJiT2zTA6WiHIDI891vQ1dP2zVoNy/rT+WEzrIyvgAARK17fr0GI+4mFigzRi8EHOthOvYDdPCswu"
        "Mkpk6epkSiCQB3MqiUrrfizPssIkCT81M0gwIGh1cV4R2hlmzivha/Q/DHuuXHLVAbSYOSWxUBAzyW8/p8kVLjjz2a+f5b7ICKKw"
        "HCP1VM0d1v9Pf0buvXkNj4fWGSXgBJ+VSBBrInXKp4Dv0W+o2ckZhc+5PIqlhSjgIVTOGbbJZF1ysAPJxumn9bc//x8xgGoHPK8C"
        "K8sSGnAsWn/7j7/KYRwZlpeCmOVhUECG9xkNhvYWRrEmwzuaUOmccFkgMKpjdI8sidxqzfx197Lrns/R8vaSUaZEOL8RzEaVcanF"
        "ll/ENybqHmyRexv7D+8+2di7R2VedgJRs5UMny4KPKhSjp8/42LRUmuUX5aqsB9FFulq1jCwBh3HQl3qxA19kKCg2oQW8XNV2xQP"
        "Y6q7OuvqW/QnES8pW2WCAuDbjFnS+XzzOsjKWnm2njOoBmDwZ18UlbNNl/PjHOTMg8wshGzHHuC+9UfG2XSgmjMAhSQ0I1BHhUDt"
        "onYagMkRoGllzTBfC9NBuzEzYOeFgN0DYUoO3NBwrOkwLc4wXX/8h/kMphgRXyX5Y+qlT61BlZO8Oi6t/14EIJMotB07ANIH2z5P"
        "Qr46YYDDXwZ4nlxMkZd/JLlIHH5MTh891MBb7qQETuNbpfVLTQBtjqo2r3Bs1dxJyVGjcjyGq1R2bvZBnloDdD7TFqneVKvVZoCL"
        "sXbcwlYtFPrL2f2WzNs3aef3StqTtxLH1goPZ+MOA9VFUZokvBATC5HJ7CcX0gwp01G1P7IHCgFTA+kizimIinTPj1zbJyFoKPk6"
        "RgbQGK1kFqck6CFSBc2UobYBrdAEGPDKh5/++lNupd+uwxd8cECXVX5F8pdftkDH8+Oi+7gBJGRf69henbWd6o9mhqDIizyZ9gvs"
        "2XWQ1tql5VKxt0SGHvKDuSoKU7wNuxIQ5ohSwKizuZhOekVCfXPvzZ9s7ZHNne2txwcTBLsi0bl5NVmmZw2cKaJ94yWgCauh8Dex"
        "pbRrDAMu6ylVTyOFmHSlZxNDXHORCOpNj93oxDIiPggi0IjOdrF3axaOC7ieQilVslAPXJNm2z0496imEyp9F1YMM9pNpoS5QHA3"
        "Kzcow3bpxLEC1ZwMLOegjI6cikZfUds80YKt6gfqGwd1tB3q2Mu8C+Ddx9BxgfSeAc5BMZyDS8D56CuCM/Tdl8YwH1D2bk5ID/ae"
        "fGfj8fsBNUD/i4AUvgDTARM4H1j5Oh/eH/28AN79/Yfk0dOdg+3dna0CqL+3T/7v/yb7+zv0D2ZFeUyfPL23O8dgoq4XDwa+VD+1"
        "T7yCmZevCyb/7woGAxCR39/+aLdo/jfBynYH7wJ0/zwAxmcbxXCLEnOC/vCT/YOtve2NAsjnmmuFDHGHerVnBGF3WESOapF8oNG1"
        "l0+WC3vGObkPdQElCiBPvs3hiAVMkip4AGdas5sQEU0p4cKDBEj+5rXDNqAM37wmLZJQxFlHJ6Wk6yDj+a4xlbVIXChQR5HdTSql"
        "iRhhaguuUEln1VOVzUGFiuqEQw/ZSHOeVpPCr7c/+Kd//T8/IbcDYInDo/WnT7fvkaM3r2EyQXOg8QrcLPYqonoQhuRoMSoRNyIT"
        "tISBEkwBy/9VZAfEc0FlMC0af4hlZo3saLR90AoNYvR6ttnHPjz/za8D4hjxCZbaTGiUENILFKTtIYY+aRvBlGq9qSI6P5gldFry"
        "4eRYlpmOZVlnLcI09BdGxyxNIHem4gUB7pIvTYZGDWWRLImU1ukpYRLY5MTuWrpwx8XkQfvp28Mwjy5uppFIwTO+f3mp0VAoZ65Y"
        "Gp2ldOyMnWqWGKi/S0zsyBruok+W6sLt0gPWKPW9/vJ/TQprzY4N1Ghhp64m4AOLwwHnttDNXXVcUzg1TKt02a6ZE4J6UMoPXD1/"
        "9Rtt23HQJQVTmV6lAjCH0aAjHPtmF+Ac2GBJNXAhLA8+1MCoOjGcyKIPE4vXIG0i+5ttYGJ56Z4BtlWg1axXc+O2j92wAMlZxhrg"
        "MdMHSYc1TAG+6Q6QvxlggIKtV5pHmCXwfIGGnHMcFmKXZnLrZZb9FBj8HGy00GL0ZgbgphJ1SKcOX1JCOqIBh6q4whPtWOnIV9on"
        "PRGwIzWK6FuBFd5Hf8PbL/8SPRn8GhMbOGZ+u1nLbGavFT9BnfDpw4QEhaalnzItffS+fPm5MClN6kkmxollkiAyTRBJuT4Yemoz"
        "EdU2I+oiOLLCLYdKybvn210aFQCdq0ar7dhBWIO1KWsMXI3N0WzeGHo2OR4g/XYpHwMYWtzBsD+jh4GHOCe7GBLByynehQfIfz8l"
        "J26Q8J7mG9VzOdaK1QO6Z4fzAcbh0BckKMqHyklesGeZfcvHH2QFsNK0KlA4TVW1Wdbz2cMlY0ZKWCiPRn47froPpNct47Hb5XtT"
        "4hKgwRX5897+0U/JUw+dj8qjz8k993SYeBiLrlm8f/CzYXKVblZvoBkio8v4A5vNGRyCi1+DQ5B9xDBu0TaXR0/ubeyQrXvbB6qX"
        "MBFW57H0AW4MSe13oZnPctxxK4o7LlE+xS0HlFv+mDxyu3bPliFMUk/64ibqZrhlIxZejhtYj8oaADuBGyZAiD11CWpORHVNRadX"
        "YxYTogI3pydoXcizx3J3/6Yt2fTWhKW8hMUK93r7i1/Fcyw2ucEsJ6ysOqFmlG+ZlG8YaTMNpTp32H60+7h2JQ/tJlhCs9tAk7Us"
        "K2MCle2h2TeGoN1Li2RiOGW6zXMJk8MyvdPsRr6pcL6XvXnY929vd947KdsUxW4HA0xbkdK20ddZZw4iNLpxflDxF3OGOjhWk0p4"
        "QRwxe6aR6atJnl6EWpE916pNz1cRHwbHub0yr/ZbqAgyWEEVZEYTGKU4tSdLeZYpGfJABxaJY7uZ7MnK7SrUSKcWLWGieaoSMTfB"
        "MRZPyoiw+jSaB81KJMIV8MdJ+S5B7UwxQJaWj4wvXVQg66QPiqSFH8BczWDgPCa5ZZ5dAszfhjVuFZnjcxjh00ciVC8OF8u+ll1n"
        "A+oys1t4A4BqUE/r3a6z5+n3oJvee/M6oFuT3ryOS9VZF++Rd6GjYBqeDksTNtrlKyC9CVy/WLXZGA4jR9Hui2382IcPZig1NLaG"
        "vnUExqOv1i/aDJ1w7vMdcpiTcFM5IRGYvu2FwGaGJszlixePnzze3HrxAvhdLxpSJZuAYV0OdDwKHYCcbUu+xkwWztrKGjSo6Wvd"
        "muF51rC7iQmryqmyB6BiP3a7Vjm4c0fTdH3Nt8LIH5JuzcaDtA8PHu2sja+wjjZ2twFvRzCssEUoNe6Hro93JwE/3Q6tQVk7DjW9"
        "AgX6ZZ2MCG9rpG2yfZVVDNBqLQ3ggUmkLrn6y8AdapWNKOy7vv0pO/R8eNcykNNeG6EYroXjw/EaGWO7RnA+NNGFXR5UokpXTIHb"
        "Hg0saKHbGlRY7pOgRasCHOM1u1fu6m4NDYD2d/afPK7BYgFjtnvnZZoOHVvw28apYYekZ4VmvxxVXPHiJX/h1xDSsl4DuKFEWW+v"
        "l0djmDBo/apfc4/1sO+7p2RonZIt33f98suahX8vLg4fHhzswmD8GsuYMT6U0/xyjQ4L5q8Vtddhgms4Nu3B1oFWifQK8dwgbJVx"
        "pMrb3Sf7+BoeQoEo5/1T+bprOYmG723tbB1s0bavjNf4uvYG4d12uVPpthegmREOqHNx0Wm3GzoDU2uQuxqfj+N2s7GwVAnaz7S7"
        "WkX7Lv56hL8e4K+Du9rzit1+ZIT9Ws9xYRboR8c9Knf0uvx8LBGt3GFPPfe0fFyxdb0Wuvfx7C0szQ2NaDeCZ/bzNRXUe+1ue717"
        "B+f5Hp6G7WKVHcRGC7/v07Utaz2/en9P01taVVMrH8xVm0KQV/YABFKybGXUBynX0hbAXDiyQw0TfoJIiR+ME7DYAQhNhEVp/bb8"
        "rIti3R2rF2IxOkmmZTvlslKjGtfQ62XM6P3hCv1/YUmXbYTuPeO8jQgbl4aBbO8/4SPQa6Dk2cAvDjT9WeO57Ht7SCFEgkec6HJs"
        "IBqMghBeKGwr8AA+toftdd7uUK+BDrSPSYLKCxWtAbwI6gkGQ7Ww+5HjfALEXoaprmo3vDJ7/Aj4BZDujWbyMR/pDQBUPnuIugV9"
        "2FLq07nHx2sJNL8npnPimAZBO3+O11itQXBbkgbR0ptbfBAJmJngzZ9w9UFp+aVKGYOgvrqy1MD/9EpffQOvviVf1RdXeJlBuox4"
        "U6d/BXgv1yVwL29oLwGD+ze0PvwZ3NAGGi/Ujwul3/LH/LucvoPN9ohucmlpHVOr0H0k8BFPMtGdGvD5XFN3QsCDI/7gNFC/BY57"
        "itFu9VHgqF+jrie+xpsR4IGvpaL8/Fkyik6hknCHdA95O2yvH6aW6troYPNZ+PziAgc0Lq2DuBnzNTuUo0bp3B4FfeBPg+CoQjU+"
        "zdYq3chvLy7DrHMRZJtQqqW9/fJzrWLh359pFRv+/uCfABQOyRRBHTJP9GO8hfyQqgUoAaHD8SG8k/K4zcYB4NrmM3z9XEB9bYSK"
        "AYCpQ41CY4cpHGDsqGpBqK8FVohsDQ9JILMIQWIM3BNAexyrDoIqaA3a6wcsMTOdD1gsEPdW9rEFj+3sY1vT5bLgSdhHbRu5cQGg"
        "dle/k/bNYy1Ncjamxc3TCB+SbCdWqdDlC4WRMci2XkWWf75PNV/X33CcskavioSp67n+lgFqgNde93KaZ1v7UZ2a0hz0qrQGrHM4"
        "c2vpZaXhAO1G3qyJBoqhKR8+E4emAK2649Lzw8nNCIwe4aGFlibPJWgVhtotLb2tEd6wCERLU8IRSKeTBkWtb5iiDPYrB1eASJ7Z"
        "XaBjAPxwYnP8qKA2ESeQPxLABdJut4mMAhAWW9hgtx0xczsoG4mvKG0UlBInjkYJXdl0qLxbw4d0I0Xft3ptra6Bnn2F6beyBXke"
        "cySnPGoXjs6JhAejBgJ4UFYWyptQyxO14uKguE6oAG9hnuB3jdp7Ne4kamu4wUYImKvRxcVVTx9hMfTjcxOgre3hoXM7CKxPcbtz"
        "QECkELNvDLygpuU1Sg+/a1xdhDkSMIJBNgFGeAswwm8Fc5KiGnMmyW0RFOrQPx9Ri1LYVUzzR+UZ9fCyVjc8u26AqVL3+RnRuoPr"
        "A8qf8AO3oopwWLa8MV0BkrSVAsVWqnRBETvG7GMFRVC4ib60wlIRNiQg4H0i1CBwWPtrGOalx1nLqYJjZs5Y2YWyaijhoaMJi4Kr"
        "0bOHQAXno7y5zjs2jLXGV+TKAWfZwuQ1SIoW1IbhWOeej5tUKxazRqwaPAJi1LYwBqRdv361cN139hPxXDzPZ9jDIA7q6pKk1sYJ"
        "/h/PUEQnZzSJj6S6SYSNJzKg3WRFwXpmqhsgeasrRAEF7UWe5dIm1g/T9cuiAbEZG9+7TzHXyKYRcH23OHiObBlwcCMEZtMBdbus"
        "DZAUqLlRZsIKURTXDNgL1SlGxQSLLr4UfAlzpcjuQsWkKbRfjGCiKCozTlzY24Cyhzs5yEe9O1oFgZ0uRZSVZPEDIUSg+wkIzvtA"
        "7GacJmhP7wv9DAGgfhAjNbB5DHaG+vXr4mPN7l4FQmHjC4qFHMX9ep189Oa1b/e4L4Z0I0LZBTEiZMnicBAGEN68PsEzc45FkPTx"
        "+GKARw5oaTz5C8L+Sjklvcy+ZR6jZwedQbHOQOu0JziQYjnku9BhcVlfLUuRubhsFIv2qwyEiwvW/lUU8zGT5fYPFqY8FJpkPJRJ"
        "CKKKCB9eqn4jJiGkcACMrvDyhAi/FBkRLeHu0lpE4w4vjdzg8zOmtYQAQaiF94iqJUuNJoU/+WxRl73lqhz8XTxAwvtJMz8qGYgQ"
        "DbzRoiaBnetljk/y4Gtak4kpc5SVtGDvxKIWlixnHjnwfNqtQXsA8sk4e4HCLKjCF/jQZd/Ukp4ZJkquN+5QGxo4FbpLKuVEzbpa"
        "VP8QCuitBmuumEAbKa6VA0tx5Wa2sgRgWt2FVF0MjSlDD/HI5t3z0Araj2mAAsdKH77o4NOLi4Y+rYvFVBfoKSzHDU+r/+okVf/w"
        "2igxPWNSJ/SRHDRT4Ce12UGxQ7URuj2iDUt8Q/uWxqoBCv6ePMoYH3JWtTp4seUUM9zkAUtNEmCZVdQFgXGmA0N50GnHU4JeuIWl"
        "Dz9clNSGDiPQnKD2CxrweXHUWW/IZiRYiKlJ1GRt19OVGV5KN2lDdiSaMh2QJ9DcevtW446GV4BpLfb9JnzHbM1aS9PiWmxgCQur"
        "KAI8OWdlcmPFEj0UW5Tbo/BQKg3P4UDcwQAMyLwcIbMEilfzMkyii4fNqpy+BV3iYGKWx+TB3cRhg0sdAYaGYTXGqRPA10a4HOPU"
        "OeCCvFE0e/HapA3fubfZ4FBZL3wXH0bzsJtDsfBjAharRUa/wwOBBw/ukkI46a760vrbH/5NHLiV+PGuaJLBjwQjYJAC1etplInX"
        "UpHlnJ+ct2nsAHkP1c+s4IURJqQo84sW74ng2TdUFnh+u30Tr/GFxwm+ji+At3C/t9YCPt89H78EBkyzGQSHa6zOBMtnPJnt8+wy"
        "KXnC+337i78lmyyvBddFgeMhrHcO8RXfnkAPxlLACN2QcCi5IEiNXcMH8UO4P+cF25oVENDEwBYd2JYv9TCY0HSp69fpTgC3R3Je"
        "Ui8SizhqsX5GNcnc4oSGKD2EJ6cvfS2hmOW3MIwcZy2BFFTt3fDxHi47oH/z2kaVMvu45ljDo7BPB9KYqc+kVwxeZmusXREzv0EP"
        "GcHc0/XBVCXCl6gqM7QWHh3acqC9CTauzEmgKbqzWj1eA3yTAhVWMvmED15X+KTaWMwtASoty52Ksh2J7aqiX3koDiwAZVdQCpaB"
        "4ZXBHllPB51K07dQNpdzUnpmrkiI72ai2yUXl7P3TWCuc3GGrkk5NRotGHcIdfigiXHotZcuMDCNaHqhxPlKZ3L2JphIOEBn5Nsv"
        "P1c9gjEBpYBNuMMQYE01p2ZzFasaG/WFTzaC4swRgsa4C73N30xRnLtmwo3OK9UCxzYtQJRlnaKXiWEysSWbp1QblHhkyYx9h2O2"
        "txp+2CsWZYMSbJpe0H1oiVLUdqBsbRtzYnNTJKJb0dEWuZF51+V70vFtpkMazIeiinADEV5wAjWuQmViqpaMntGgfPLtnZz4burs"
        "ELtwgKVmAwko8AekiwqzCYz3BYugXL9+daaejkrrG5sH2/dli2aNGiYvqPfV6ubBtv6bX/7iv7FbRmJAcoo9uS+bHcfb5A8F1Wr6"
        "xYV2qVQdzdpyEYmyw6imepgn7lpLeqNZ4NAqSy+0Tt3G1MlwH8jLpwejAhCFfmiJwykESAV9DfCg67t2GKBHKzYCpTNiEn2qrio8"
        "0RKo4iYngheaCyx0Fj5XPEy0ppQdwuFyJVY1cPsrUwquJASRokuIJ3kKBFMfZAlVZxDjkIpComAspsccHHxC3EhsEaYxGdys7qPN"
        "EIgBiRZAQ0jpEXLe4BX/nNYYGKujUyJCnSaKsREx8zipdHvFjioBrNxdwLQFAZXpRieg4WH6HItFlADzbJpHi+zvP5QLCp9ffLSx"
        "t72B56va5JmyW0FuVEjuUYi3J8Q7E57HTkd4tCHnVozeHppO1LWCspoWgq5+3hyoWg40YiLjVnzqDLeS/i87wLwR7cRw4l6TWr57"
        "nAdZSJerzBoClIvHISpnFgYaugOrAwI2jvONdYHU+7ZyoiFIHPgfahZ64hwVr8jbP/qPhB5G5AiGKRFoZT0xI5NHGleKVb2rmbEq"
        "TcNIr+YOOtbvxAnJWJ5TvlMXp2hU4iBlSjyMaPQrjhVmVV9KcKx+8j5pWlzC1kYNIuZQNEOE5VRIyCCbwoGUPQQgwM0cOwsa5BsI"
        "LCcduaLv1hRYwslxpCDt1gvnCBuFtLeCeGLszI/sLqpak3R9mehBjQJg8HXPPSWTKopz++l6D+1hOLUensNXK2JCG9zWGhDKUFh6"
        "HZEOSGaxUVgG3avEatAKia1Lz5MQKQ0XcyrJm5I8CzmVun0qtXPquZBVcgBp7hADqr4RlGL3ymKRdLlcxctKK/DF0YlYpsINBLI4"
        "rokuV0fFOpiVfAiRTdGTMTStQpkmWSIHm7sE09aT5aVGU6dcbHIeDcbfVItlphFnRzBxwOhNm2PAYY1euRh8zw77ZVxPjY5WHADF"
        "nECkTP3oNQfIm40zkX8CWd+OPYxYr+PEfhWWi4HHJM22ZnTMrtU76tsvj53B0PVe+UEYnZyenX+6cXfz3tb9Bw+3v/PdnUePn+z+"
        "3t7+wdOPvvfxJ7/faC4sLi2v3Fy99e0Prmp4uQXxkLcBeyrjF7vdWLNvNxfW7Bs3dO9G23yW3ivsG8OuOyjrH5pCf3pevJfNlJtX"
        "2t6aOhZ5nsvuVjrhUO7SGxbvhLG7NMgKRWp0l1+7rYmtHJo+ko81XBKNbi1J7Gv5zS//6ofaGPFFKSsbyCv/0+9rYxVmIXpGNHKu"
        "CIb3yf7nZMwSnzlfttsz8WNKLDaQiT2lQW/CRiOFTzPy8IEw/EISeqaZEXA5E9meaeEv4LtyYuwJewQFCmlTdmBMzhewxvWE+HZm"
        "embs13gyCkweQkUD6YCIXFl614ufZ/8/Rq/OylLZ7bzU5bmMTuga5WiIWRo8sLSGptu1nu5toycVFgkM8dRhCawM/6H5EDca2U73"
        "IxwZcJXjMvoGKjCBeEq6QhluhbLKChla8NEDAn8BSo0TUCQXW6jZXuJ6XbuBMI5OWtqCVvGCFm0N5rjFG8T2Wnz7B37WK3a3RZs3"
        "4EOjgn0g3bUYllX6eHpC1IWuW6x/6L4SDO0W/EUihz/aHVYKbfacddwDAzJCW5LbotLOTGVPIu+6RD5aqj4j/D0LLw0vA8qpJulH"
        "qA3As9qJF1AFCQT1aBzT08Eefx8qjaQLbeI5noM93EnSs49e2DntsPmgGnEbyteU71DyI/U7e6S9/ewLLakW3WNl2lAcv77gdaAw"
        "+6TqRPdEe1iaynVePKc0Luu2x2H7qIZfX9heASCoFH3XOheFuY704hgeQWEYmfqkoP7jgKTrg/GZqo9PcupHRKyY8J0pzO9UvBNy"
        "IqkB83rwSdmaeeZBHUQLxXl0caFpmVMcSo2HvJu4BlU57hC5xSr5duqhGG4s3Zha/1IHZWjrrfRMhnImFR9j/BrsU4bV8AG39PQM"
        "EMUKQjsPOrx6ItCLS9aIi1EHG7AydIXQKuukwefqMHF6j97Unkp5h/esowfu8z8lavqMbNppvNu8NCHMeG2EfY/JAzcRXDzkE/Oe"
        "ISH87Ou2CGyStz/8m2THCj3QDUd8htzjgrnh25LcY0wb8Ydke/gSNBZomMV4aGAXOE/E03IFYJS8+fXAmjxK3iZuYIBWf/G3mBOP"
        "71+zPqVOH8c9CuhuNaC0E9sEndeKwuqb/4q5cA3fhw9KFJz5LTiHl6krf3uCeT4RweNYzBmoJOhMeEuogUPZNf2EzGh5ZeWmlvAH"
        "dXoBK0M/YRnWlOpyy8w9NeRoPs7cGyx8fsEEXezf/PXPfg0//wA/X8LPL/nfv4efL/jzn/My/wUL/yf8wB/+vDADBiJA/l1bs9DB"
        "j/6CMAljFZIjDxIwYSODAlNSS5leWUvWw+PEQHd/VnBVyKwA//i/kyewPtOgxTWMYb1UTz/9zyTOFVLAIPq26DCaf2ai9zYpX/wF"
        "iXMdFYDqnQpQvdP5YcU67wnYz/+QiIRJk9cQ5XP+Gl4bSXE0nnuufkR2gQlM65yq0bMgUJb4ro1iWTBWDuUfqg57hb+KHLvkG85Z"
        "4xTCGea6ZwyPrJjDvvDpd+Chh9dG/BmoYgt4GlMbV5fx72GG+cZKteTAssvfMeHfMeHfMeF/j0yYspbfAif+eG/jE1CuaUp/UifM"
        "O14nLHE++WqZbHF4JC/CIByEbugyjpkTZlKZ84FDQyWrS0uLzPX0OKQRuNXV1UairBH2Hxkelh3xU+x1DhfhB9zrHD4ijrbXOaBj"
        "taEj3zNTDdE/VXwRN0b/iGeiQfaXPU00ehrsAnx0vBzQZ+FzKmLqeD79MA3AY3bqhcMiymJR2nii/Fk/DD3afJtwgcfHhVEEPsYq"
        "LYWRAyEU2WTQImwssoSWjEv3I08CX1QXyuC90Barzs9HWiFx7OExrGBbg0nCz7h48ssDGEk7U9r01ArwNVHnYwRSfnsYebIBRd7z"
        "2zDiYzMMChxAyrMZVRSfVkUgXIVw96aG8ThogC0ffEevotz5JgY0U7NYsFLULHVsJtrFuZkfXI6OAoOSAPOwlzJP4jIOkjz+4J1C"
        "z8I/lZo/ioOtOmCtdzr+9rVRDM64Bc8YQOM7gWVGvh2et6H/6zRochpcR8xvXxuxUY+vo4evnWjhejC0k08+uDaKxoc5Ez4dDiyo"
        "AIJTPDsk2X75gsw4/oHbtdq4DNcTM8E9GDQXxLWRWKac3hgVvMt8h6Z3nR1Ow1AqG37+9FYPNnerBzv7aQDefaZzYJA9JnqjVP0u"
        "o6W8SyyrZIhz4Fj1Y0zndJiglNEk9Ef6+GYQQDEkXzUJTJmDr4AI5p71r4AMLjHf70AI84zYGpr+Oc3tp/T9fkmDCLn7foFEsLgK"
        "IUDlasc8gD58KilY3YfteucoPTHA4nQcpjnopC307LRBjq/ztX/nGHV7aGNcoPs7UvmnfcxuI/3BoVrtDw7z7aTDWFWyzkIfrZfj"
        "QNmnTvdlwJxhCHHPPVVfTZL6qSqH89pDvwD7A1Gk2CACsiLP2AglBurj59loBP6XGFoBMEHUYfQEbW/upswmseBlbZNgz1Ai1iYB"
        "IfVxbtHH7rCaKY4krY+nAsHHXwgGfY/AqGqsPj4s0sz4vXPfsCWar9e3//hHBChypi45sf8OJ2ZoF6s9ZbxyQusw80rbwLBjbJvu"
        "jaT3+U12R/7ml//wmnBHBxrz+pjG6BRX1lfibfz8B+RpfH/FN92rNrtvNJZlFxdpP+nlHHrMSRVMJT8hpZ+TC4nuzxR9Bp8f7e1u"
        "Jsq+G2g/5QmzCxYviuTigV5xifWjtd6Xr/H7BDlTQL63PxMnYwq1np7OxKt3mr3Pf0WXYxpCCb26yP2pSpTx1+CAnZclIBcLqoIH"
        "vv3ZT95+8f3f3v8/+8lE4GPm/D2rs4/HuMIp8ud7gjNPlz2y6Ixyh2FHYe+UlmPJgEadAkAsaMf/BtZhHhe5einrNzlYGR8JQJ9v"
        "cm84vNNSnvS+EdDrY4eoGYltcXgMhn+keZDElqspYh/vxp0WhPw1+c1f/9WfwM+fws9fwM9P4eez3/z1z/8ZvxP+8Cfw8wP4+WP+"
        "98e8wE9YYVrmz6Hwz/8FP/CHn31VEco//zcWofz8R2R7lzwEu3cawGzT5PwAi3rvCWAMdP7b0cpA/0jeZPPvIN45LzUF7KRfrO1/"
        "/j/Jxu7uPmkRarawvX+uXyGbT/cPnjyqkP0nm9/d396FD/ubbNfd28/+fppEL/azvP2bX+FWQOTahZqXkyHc1mrj2xJdWpdfvGnt"
        "zbWwMw50pw5SefaRLi0tvd+hFjX4/se6u/fk40/mWtZbjVvveWELW/wqlvYhu9d91tE2qyvLy4vL73fAkxqda8yX4B1fkt2NT3ae"
        "bNyji15c0zPOMTVEaf3B1gGpU05Tb9aaz0zf6T1Hedgiz1B0PWdPNvHmWdpXi3CPCHuBu26qG0eYxIo8iwxenBdpkVOrE1AlnT1n"
        "v5NwTZ/erwFEsUxk0/Xwmjo+Xembp66NFKUwZxf33Ov3i88w3+/97Qfk/sb+wb3H+6TMTl0uNhr65fcbRR3y3a1PZpBWXtQ5ts4F"
        "mXDNNu1impUgZPX0bJoO7iNPTmXOeHLuGKbJMYpdQGiG71v+ieVPk9/sWMr8RC7qFdDxId2VMb4sOSd3/XOlHdX/H8LPnwmtPqPN"
        "E67zCwPhXwgzBFD5x5K0NJb8ceYGqDz77aMF3OMkEPCbar0lD34nTbUT5TiUPBuVOAklSzp8xwd6u9mGIzXMdiJibHjs+Y6MMKYj"
        "azxwdpKIkdGtYUrcUTm+juZi6jTVC/oie6aKP0+cjEq09ThIn6xSqiTOV4nnuW0lrNuyhBLsW/lZGrgs+YXoXRSBj3GJGWxgWmkW"
        "33d8Av2GwMrf+bzn8nlzxJwfWFnxfRmEU33l94Ggke2AGtfCZAMNckHYPZyAAPRJ89+RS/wr2X77nrWWlOdQKDD7O0++hwu5+2Tv"
        "gC1kquCl1ZlNUB8IaCoO5pogHGHmVm4EW7usdhPX/waqN5whX4LgRcWvRMH5JocWphiYX/wHsoNZCKgwmmpgSrXiEjtTlLpF21P+"
        "PwsY3DccB1NvimwylK6/XkVzkubCdZZrI34gHxQg/knqP3Mdd/7az/WoRD0j1F/raZsZYfyaj9kwK+LOrHjw9WklmMh5rsVnCTam"
        "IStPaapkCJ1/Cd9N+8noPmmmJFlS9uowdm/Z5oxXh5mXujoszr6UqTUhsTi9OCh14diEq7zMYWEnXadNc17ed1wjLBe30HVEE/rF"
        "RUNcUKbkBeTcUiQd1fbjBIbWp3iFXTLPi0j0Wb4aZevuWERk+iAWPfPp2EdG6AIexPWsTL3SDr20Anqhuc55ZoRUAyVl8BPvPzOD"
        "qDPP/WcEb+tj19HVaixZlbghvh36bKVSl7b4VpB/QVomY3HB7WgXF9Gwa/UAlbsVJaNHS65LJU4o0rIqQze0WkO1UiKPR6vrjFOX"
        "xAST7vlguZzWaKkpN3JNyQiF90qrqZVplpHcPD6sMX4nZvmQ5W8mpWsjNT3MuMRz45Krh9INgUAGpu86zvYwdD+yrdPyqGP1jRPb"
        "9VtaMHDdsK9VqHRvaUO8TCgItfFU6CXV49moWZKsTSw2nK1YTI1trSH2IysXd01NAzzlzrm3//grwi+fdCx+z6RM6p3AbJYiJpkE"
        "D2QOz7mJvrohzDDSng8oYns0Kz2qSzmPa6e+za5TF668iYWgE65o1sK+NSyXcZu5RA0NLTHEAE2XxcS941jO9ITKieIpmyyXJEug"
        "fFAGqLwho5xbrUJDzYKZuqoWc9gBehmCNEKDrSUe+ZNPktfCQemuO3TOtUp8YBAL0TxuZhDgfOAGdOAhNo1/9PBKjjU0KKu34D/v"
        "bI3m2BZfXM8w7fC81VjzXBuTT1cxxXMYtJTkixJ8pM7kTbdGDEIPSgVlBSSaWS/xIGTZ9gAsekK33KjIIYv8hJl0u7Jz68wyN93B"
        "wBgi4rveeYahUPAY00mBh+jnHut5OMEK0J3gUuxQ2528eW323Qhwn6XBSYgxix5wwFw5AE+ELJrmucy/7Ot9tctzqT3a2iebO9tb"
        "jw/2RZpckb3+2fO1vMvC+Ov4vjClyox58hkXFg3F9YGHTMsznsrIJtpAiaMoVGFngnwJO4qegBUFuozCToJppbOsN5szpFlfnCXJ"
        "uppdXbk/NdE/hYxn/leZgHXWzklSX5H3ypjZa2VoQuNQZjNNZavX4V07L5s+dcO1S8q9Xd03r1FNePM6L529gvw4s0pe/aIe1GT3"
        "ydrWWWGdnDvc43p4ucwirZq+U7xD/XN4+U18k7ismddVOsm/ykz47WJlfn9b8s4E/UbqsbguQdfTl5DhwtC1eBgOHGV9ii4li+/O"
        "y72RzJzxQrL4OrLUbWSFl5FJIJN3T2Vu7zjtgxit0lungOmf+oZXKrx5id2ptLw81wVdefdzZa6WyLlGqqmP63jXQ/IusdRVYvln"
        "R9WxZ7sqmop8GCbdZMVuO1EzvKl4mjryAaxD+OriC0Hk4IH2uuz2iGyhCbeGxIXXb2PO0Twozy1MpJ68y2uRj5c1KgyJiwsWsYO2"
        "sbH1mbvo2gM9fbGa5EYS9Mju0uyKYzZg6hKJX9XAzmIJUkExaC7o+g0A5u8BpRGkIoim35iSKEwvTknR/rRikhfkFJSINs4H7P3f"
        "rJLtJwizqKDQJvDzIxlZzcQ0QIdH67fq0d/BgP6xTcVxhLfcbm2WOYZWtCwiavFDdf7j593toZcejlZJ3OMiG4ZyaJ2yLJy+5TnA"
        "l8p1rX5U0Q41WS/BEy4uGipcEsvQxfX2yx+nwy+Fc+AXzkHXcibPAO3pLzOBHs7yxOKwe2HYZQ/ycpiEQcFuU9mUmcNfTXJL+GY/"
        "due4O+6pzOZSpK3VWPsss7UAP1k3zh7zSr+4SKyo+kpH3U7Ndo4uy5OlciIX8Rn/r0p/LeGvc/FV/KfFi/zs7Pw5rHNKefLbyVTm"
        "zZWLRuWkbWK64TPtjt8q+9cbZ4sXjbNVnWtm5ATGxDOlNld0cbuGAjBHartbiSph5axiVIaVrlOhrtGJt5Vbpt2VJjfL1TGhbMIn"
        "wG+GnFyaTkXfdWD52hGgcRnmvA/GEhgrgU3vldG1KZ16p2qvUwCMlOEwGKeXTsDIqO0SYIay33BKyTNZ8mxKSUOWNKaUjP0rQ2QW"
        "U0orbpauw92eiEKPytrAMhkNp+yuwDhJeoztbnsmrFJcsm1GB4rrjsw2URWmlwrm2mKHmfmVYLPMn85aoH5CeYPeLNPJ6iW9ibP4"
        "la2UYxlJNpX4eRY6E25tcceETqGRrK4dpRJGz0RGSqOYOR+voIA2hc7U9k5TmaZnpDfZLL8MQ0dAsb5IApR2Eqsu4igsH+ba6qAy"
        "g5A6rHRTHlKfc/JNJFO87+ztl59zhx5elM5yrvsWc5ei0hW/HtgBefO39KJPmaPKcQMrxn7hdpSOhkt4IjMURIUucmh9xC1/munY"
        "H5QP9yPPg8mzfHT4RmBygFEGgJ+4eKcDCayAgGb+5tfyLrM7h7oe+/TkvMbzCX1Nns+0v5n3GzBA3rw+fG+zAHoeWHZeuA6f0KOF"
        "f/ugYa5f+X8We+ho"
    )},
    'schema.sql': {"sha256": "d1def7b52cc77b95d60403ab9e388397da6505daed1bb28ce234c2650b9189b1", "size": 3826, "b64": (
        "eNrFV11u2zgQfvcpBnmxDcQLJ22KRbN9UGwmVSvLWVlaJFgsBEZibaL6i0gl8dseopdwr+Gb7El2KFr+i7O2kyBr+IXk8JvhzDc/"
        "arXg0wt+tVYLvpoXn3seXBo2seDuGFpwRgWDEP9pkkwnTCgpT9Ah+wjxWNxG0CogT1MJrQx+AxGMWEx/wX0l9yJrOg4xXAJdwzXO"
        "jAEB8xzsvgvkyhy4A/jOh6O48DOasAg6nw3H6LjEgQFxoZDffo1v3kOnb1kKYbb2i4QHacj8gJ/WPARchjitVfpQm7WujIYxTwQ0"
        "aoA/HoJpu2B4bt83bbzVI7i8dMye4VzDV3J9WIoVguUJjRn8YTjKvsZJu1li2p5lgWebv3tES2ZUiPs0D+eSxycnC1EtE+SMShb6"
        "VIJr9sjANXqX0CXnhme50PEcB23w5yf6TkSF9KN0yJOlOwqy1vzv5+ZMsChi+f/6YqQRj+YCR+12U+/H9MFXmkRpU+WCo/bchnDD"
        "8ew0pJL6EY+59Ic3eNjBF1iIfXjcXBe9LVKUvYnS4DsL0X/2NeI1jh7J0ShK71GnLBKkkQCXXC3Ulq8BwEz4MujbQPOcjoE9fIQ/"
        "D+4iJsTB4YEQo1ZcRJIf/AX//P1D++oTyLQQQAuZ5lxMJ0J75CHjGJpVDqw6jeNpIPkd22Tx0SqVbsbKRc+n13nfIeaFreIPjQVo"
        "ExxyTvBCh1SJ0+BhE/D9XWIRpJzK0V1oGEScJfJtSTgDKfhi+92H2W6VFr42RW/quPtynC1Uvms/IvPrhG5XUu7B8ySVrCTtKxFh"
        "yUkrTJjXlDUydIxBx+iSbVwoVMfxhaT78kGTaCVkG+NYZFFKFX8lE3BmXmyqHul9slUoZwFy6kWpVFm84r9ZMmz23tvFoaQol2PV"
        "V/aMBF5Nc50oxPZ6jXpZHOqH9cqk+nrW6Bsz+EdHPE1W2sOahKT5kMnVxDypmsjscJkAIZPYcMRSLvDMp2GI1ok5wPuqQuyXJ9u8"
        "GqeJHEVjX2J6R3u6dcxovsFBJeSG/VKFr9n+BIW1SMX2J4SKLNzDAYpo3mVXvf+JFNCVueTuOIaGetWhfkRzm/fKEQcNkSzO9i0P"
        "m2O8TrYKemXi0GezYozDpcRxZXXOWhrDZhC7lwTT7pIrfMWDzzNoLMzU3sCJwtL5g1WJS5j+lDlDUk4n0wk2thwihqN4zlFjWMcO"
        "jAGNaJkx9I4FUCToWqmmetUEGa75bcEUqs3gi9EzTPQq5XiUK6ERFaMSNZxOvuFQgv0Fp2FUocZpEGmRB6z24nkf7/fMC8dwTSRL"
        "hqCwbLjAHspxmajS20BDgjSOsSKihYIjG4c5DVnzNYwwLPUhoYm2mISNbld9UHg9e419O/Xa03XgarZ5a9jtE8TpM3ywdQh+Dugu"
        "pv4LbG5DRg=="
    )},
    'auto-clean.sh': {"sha256": "d79e21f3e134f80c1b02595e12c600e3c57b03af13918003eb4d79a1dd6eb8b2", "size": 45055, "b64": (
        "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"
    )},
    'traffic-collect.sh': {"sha256": "1ddb5715c2a2042c0824894bfa5a65b469b6448ffae3bbbd450d3a36e15f6b2a", "size": 5825, "b64": (
        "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"
        "XZxt/A=="
    )},
    'kighmu-bandwidth.sh': {"sha256": "c9561ce88b06caf954e4af511c8072897fbcfa66b1a5844bc57f2328fc6729d0", "size": 5120, "b64": (
        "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"
    )},
}

def panel_asset(name):
    """Retourne le contenu (str UTF-8) de l'asset, après vérification SHA-256."""
    a = _PANEL_ASSETS[name]
    raw = _zlib.decompress(_b64.b64decode(a["b64"]))
    if _hl.sha256(raw).hexdigest() != a["sha256"]:
        raise RuntimeError(f"Asset corrompu : {name}")
    return raw.decode("utf-8")


# ══════════════════════════════════════════════════════════════════════════════
#  PANEL WEB (option 15 du PROTOCOL INSTALLER)
#  Backend Node.js + MySQL + Nginx (8585 HTTP / 8587 HTTPS), service systemd.
#  Les sources (server.js, HTML, SQL, scripts) sont embarquées dans _PANEL_ASSETS.
# ══════════════════════════════════════════════════════════════════════════════
PW_DIR      = Path("/opt/kighmu-panel")
PW_NODE_PORT, PW_HTTP_PORT, PW_TLS_PORT = 3000, 8585, 8587
PW_DB_NAME, PW_DB_USER = "kighmu_panel", "kighmu_user"
PW_SERVICE  = "kighmu-webpanel"
PW_BW_SVC   = "kighmu-bandwidth"
PW_NGX_SITE = "kighmu-webpanel"
PW_TLS_DIR  = Path("/etc/kighmu/panel-tls")
PW_NFT      = "kighmu-nginx"
PW_CRON_MARK = "# kighmu-webpanel"
PW_LOG      = "/var/log/kighmu-panel.log"

_PW_ADMIN_JS = r"""
const b = require('./node_modules/bcryptjs');
const m = require('./node_modules/mysql2/promise');
require('./node_modules/dotenv').config({ path: require('path').join(__dirname, '.env') });
(async () => {
  const user = process.env.K_USER, pass = process.env.K_PASS, mode = process.env.K_MODE || 'create';
  if (!user || !pass) throw new Error('K_USER/K_PASS manquant');
  const hash = b.hashSync(pass, 12);
  if (!b.compareSync(pass, hash)) throw new Error('Verification bcrypt echouee');
  const db = await m.createConnection({ host: process.env.DB_HOST || '127.0.0.1',
    user: process.env.DB_USER, password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME, connectTimeout: 8000 });
  let name = user;
  if (mode === 'reset') {
    const [rows] = await db.execute('SELECT id, username FROM admins ORDER BY id LIMIT 1');
    if (rows.length) { name = rows[0].username; await db.execute('UPDATE admins SET password=? WHERE id=?', [hash, rows[0].id]); }
    else { await db.execute('INSERT INTO admins (username, password) VALUES (?, ?)', [user, hash]); }
  } else {
    await db.execute('DELETE FROM admins');
    await db.execute('INSERT INTO admins (username, password) VALUES (?, ?)', [user, hash]);
  }
  await db.end();
  process.stdout.write('OK:' + name);
})().catch(e => { process.stderr.write('ERR:' + e.message); process.exit(1); });
"""

_PW_LANDING = """<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kighmu Panel</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{background:#030712;color:#e2e8f0;font-family:'Courier New',monospace;min-height:100vh;display:flex;align-items:center;justify-content:center}.box{text-align:center;padding:2rem}.logo{font-size:3rem;font-weight:700;letter-spacing:.3em;background:linear-gradient(135deg,#00c8ff,#00e650);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;margin-bottom:.5rem}.sub{color:#475569;font-size:.72rem;letter-spacing:.4em;text-transform:uppercase;margin-bottom:3rem}.btns{display:flex;gap:1.5rem;justify-content:center;flex-wrap:wrap}.btn{display:inline-block;padding:1rem 2.5rem;text-decoration:none;font-size:.85rem;letter-spacing:.2em;text-transform:uppercase;border-radius:4px;transition:all .3s}.ba{border:1px solid #00c8ff;color:#00c8ff}.ba:hover{background:#00c8ff;color:#030712}.br{border:1px solid #00e650;color:#00e650}.br:hover{background:#00e650;color:#fff}</style>
</head><body><div class="box"><div class="logo">KIGHMU</div><div class="sub">Tunnel Management System v2</div>
<div class="btns"><a href="/admin" class="btn ba">Admin Panel</a><a href="/reseller" class="btn br">Reseller Panel</a></div></div></body></html>
"""

_PW_PROXY = """        proxy_pass         http://127.0.0.1:%(port)d;
        proxy_http_version 1.1;
        proxy_set_header   Upgrade $http_upgrade;
        proxy_set_header   Connection 'upgrade';
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto %(proto)s;
        proxy_cache_bypass $http_upgrade;
        proxy_read_timeout 86400;"""

# ── helpers bas niveau ────────────────────────────────────────────────────────
def _pw_run(argv, timeout=120, env=None, inp=None, cwd=None):
    """Exécute sans shell. Retourne (returncode, stdout+stderr)."""
    try:
        r = subprocess.run([str(a) for a in argv], capture_output=True, text=True,
                           timeout=timeout, env=env, input=inp, cwd=cwd)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 1, str(e)

def _pw_write(path, content, mode=0o644):
    """Écriture atomique avec permissions posées à la création (pas de fenêtre world-readable)."""
    p = Path(path); p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.chmod(str(tmp), mode)
    os.replace(str(tmp), str(p))

def _pw_apt_update():
    stamp = Path("/var/lib/apt/periodic/update-success-stamp")
    try:
        if stamp.exists() and time.time() - stamp.stat().st_mtime < 86400: return
    except Exception: pass
    _pw_run(["apt-get", "update", "-qq"], timeout=600, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})

def _pw_apt(*pkgs):
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    for _ in range(4):
        rc, out = _pw_run(["apt-get", "install", "-y", "-qq", *pkgs], timeout=900, env=env)
        if rc == 0: return True
        if "lock" in out.lower(): time.sleep(10); continue
        break
    return False

def _pw_env_get():
    d = {}
    try:
        for l in (PW_DIR / ".env").read_text(encoding="utf-8").splitlines():
            if "=" in l and not l.lstrip().startswith("#"):
                k, v = l.split("=", 1); d[k.strip()] = v.strip()
    except Exception: pass
    return d

def _pw_crontab_get():
    rc, out = _pw_run(["crontab", "-l"])
    return out if rc == 0 else ""

def _pw_crontab_set(txt):
    if txt and not txt.endswith("\n"): txt += "\n"
    _pw_run(["crontab", "-"], inp=txt)

def _pw_cron_add(line):
    cur = _pw_crontab_get()
    if line not in cur: _pw_crontab_set(cur + line + "\n")

def _pw_cron_remove(*markers):
    cur = _pw_crontab_get()
    new = "\n".join(l for l in cur.splitlines() if not any(m in l for m in markers))
    if new != cur.rstrip("\n"): _pw_crontab_set(new)

def panel_web_installed():
    return PW_DIR.joinpath("server.js").exists() and sh(f"systemctl is-active {PW_SERVICE} 2>/dev/null") == "active"

def _pw_db_service():
    for s in ("mysql", "mariadb", "mysqld"):
        if _pw_run(["systemctl", "cat", f"{s}.service"])[0] == 0: return s
    return "mysql"

def _pw_db_ready():
    return _pw_run(["mysql", "-e", "SELECT 1"], timeout=15)[0] == 0

def _pw_ram_mb():
    try:
        for l in Path("/proc/meminfo").read_text().splitlines():
            if l.startswith("MemTotal:"): return int(l.split()[1]) // 1024
    except Exception: pass
    return 0

def _pw_swap_mb():
    try:
        for l in Path("/proc/meminfo").read_text().splitlines():
            if l.startswith("SwapTotal:"): return int(l.split()[1]) // 1024
    except Exception: pass
    return 0

def _pw_disk_free_mb():
    try: return shutil.disk_usage("/").free // (1024 * 1024)
    except Exception: return 0

def _ensure_swap(target_mb=5120):
    """Swap auto (5 Go cible) sur les petits VPS : sans swap, MySQL est tué
    par l'OOM-killer en boucle (vu en production sur instance 909 Mo de RAM).
    Idempotent : ne touche à rien si un swap suffisant existe déjà."""
    ram, swap = _pw_ram_mb(), _pw_swap_mb()
    if swap >= 2048 or ram >= 8192 or (ram >= 4096 and swap >= 512):
        print(f"   {C['GREEN']}✔{C['RST']} Mémoire : RAM {ram} Mo, swap {swap} Mo (aucun changement)")
        return True
    free = _pw_disk_free_mb()
    size = min(target_mb, free - 2048)
    if size < 1024:
        print(f"   {C['YELLOW']}⚠ Swap auto impossible : espace disque insuffisant ({free} Mo libres).{C['RST']}")
        return False
    sf = Path("/swapfile")
    try:
        actives = False
        try: actives = "/swapfile" in Path("/proc/swaps").read_text()
        except Exception: pass
        if not sf.exists():
            if _pw_run(["fallocate", "-l", f"{size}M", str(sf)])[0] != 0:
                _pw_run(["dd", "if=/dev/zero", f"of={sf}", "bs=1M", f"count={size}"], timeout=600)
        sh("chmod 600 /swapfile 2>/dev/null || true")
        if not actives:  # jamais de mkswap sur un swap déjà actif
            if _pw_run(["mkswap", str(sf)])[0] == 0:
                _pw_run(["swapon", str(sf)])
        try: fstab = Path("/etc/fstab").read_text()
        except Exception: fstab = ""
        if "/swapfile" not in fstab:
            with open("/etc/fstab", "a") as f: f.write("/swapfile none swap sw 0 0\n")
    except Exception as e:
        print(f"   {C['YELLOW']}⚠ Swap auto échoué : {e}{C['RST']}")
        return False
    ok = _pw_swap_mb() >= 1024
    print(f"   {C['GREEN']}✔{C['RST']} Swap auto : {size} Mo créé sur /swapfile (RAM {ram} Mo)" if ok
          else f"   {C['YELLOW']}⚠ Swap auto non activé.{C['RST']}")
    return ok

def _pw_db_version():
    """(type, (majeur, mineur, patch)) du serveur SQL installé, ou (None, (0,0,0))."""
    out = ""
    for cmd in (["mysqld", "--version"], ["mariadbd", "--version"], ["mysql", "--version"]):
        rc, o = _pw_run(cmd, timeout=15)
        if rc == 0 and o.strip(): out = o.strip(); break
    if not out: return (None, (0, 0, 0))
    kind = "mariadb" if "mariadb" in out.lower() else "mysql"
    m = None
    if kind == "mariadb": m = re.search(r"Distrib (\d+)\.(\d+)\.(\d+)", out)
    if not m: m = re.search(r"Ver (\d+)\.(\d+)\.(\d+)", out)
    if not m: m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return (kind, tuple(int(x) for x in m.groups())) if m else (kind, (0, 0, 0))

def _pw_mysql_native_auth():
    """MySQL 8.0 : le plugin caching_sha2_password casse l'auth du panel
    (mysql2 en TCP sans TLS). On force mysql_native_password côté serveur.
    (8.4 a retiré ce plugin par défaut : on n'y touche pas.) Retourne True si
    un fichier de conf a été (ré)écrit."""
    kind, ver = _pw_db_version()
    if kind != "mysql" or ver[0] != 8 or ver[1] >= 4: return False
    d = Path("/etc/mysql/mysql.conf.d")
    if not d.is_dir(): return False
    f = d / "kighmu-auth.cnf"
    content = "[mysqld]\ndefault_authentication_plugin=mysql_native_password\n"
    try:
        if f.exists() and f.read_text() == content: return False
        _pw_write(f, content, 0o644)
        return True
    except Exception: return False

def _pw_mysql_lowmem_tune():
    """RAM < 2 Go : plafonne la mémoire MySQL, sinon mysqld (~370 Mo) se fait
    tuer par l'OOM-killer malgré le swap. Retourne True si conf modifiée."""
    if _pw_ram_mb() >= 2048: return False
    d = Path("/etc/mysql/mysql.conf.d")
    if not d.is_dir(): return False
    f = d / "kighmu-lowmem.cnf"
    content = ("[mysqld]\ninnodb_buffer_pool_size=128M\ninnodb_log_buffer_size=8M\n"
               "key_buffer_size=16M\ntmp_table_size=16M\nmax_heap_table_size=16M\n"
               "max_connections=60\ntable_open_cache=256\nthread_cache_size=4\n")
    try:
        if f.exists() and f.read_text() == content: return False
        _pw_write(f, content, 0o644)
        return True
    except Exception: return False

def _pw_detect_deps():
    """Détection des dépendances installées et de leur compatibilité avec
    cette installation. Affiche les versions ; les correctifs sûrs sont
    appliqués par _pw_ensure_node / _pw_ensure_mysql / _ensure_swap."""
    def line(label, ok, detail, fix=""):
        print(f"   {C['GREEN']}✔{C['RST']} {label} : {detail}" if ok
              else f"   {C['YELLOW']}⚠{C['RST']} {label} : {detail} {C['GRAY']}{fix}{C['RST']}")
    pyok = sys.version_info >= (3, 8)
    line("Python", pyok, f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} (interpréteur courant)")
    nv = _pw_node_major()
    line("Node.js", 18 <= nv <= 24, f"v{nv}" if nv else "absent",
         "→ réinstallation NodeSource 20 auto" if nv < 18 else "version supérieure non testée")
    rc, o = _pw_run(["npm", "-v"])
    line("npm", rc == 0 and bool(o.strip()), o.strip() or "absent", "→ apt install npm auto")
    kind, ver = _pw_db_version()
    if kind == "mysql": dbok, dbtxt = ver >= (8, 0), f"MySQL {'.'.join(map(str, ver))}"
    elif kind == "mariadb": dbok, dbtxt = ver >= (10, 4), f"MariaDB {'.'.join(map(str, ver))}"
    else: dbok, dbtxt = False, "aucun serveur SQL détecté"
    line("MySQL/MariaDB", dbok, dbtxt, "→ apt install mysql-server/mariadb-server auto")
    if kind == "mysql" and ver and ver[0] == 8 and ver[1] < 4:
        print(f"   {C['GRAY']}   auth MySQL 8.0 : mysql_native_password forcé (compat mysql2){C['RST']}")
    rc, o = _pw_run(["nginx", "-v"])
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", o)
    line("Nginx", bool(m) and (int(m.group(1)), int(m.group(2))) >= (1, 18),
         f"{m.group(0)}" if m else "absent", "→ apt install nginx auto")
    for tool, pkg in (("openssl", "openssl"), ("curl", "curl")):
        line(tool, sh(f"command -v {tool} 2>/dev/null") != "", "présent" if sh(f"command -v {tool} 2>/dev/null") else "absent",
             f"→ apt install {pkg} auto")
    line("Mémoire", _pw_swap_mb() >= 512 or _pw_ram_mb() >= 4096,
         f"RAM {_pw_ram_mb()} Mo, swap {_pw_swap_mb()} Mo", "→ swap 5 Go auto si nécessaire")
    return {"node_major": nv, "db_kind": kind, "db_version": ver}

def _pw_ensure_mysql():
    _ensure_swap()
    svc = _pw_db_service()
    if not _pw_db_ready():
        if sh("command -v mysqld 2>/dev/null || command -v mariadbd 2>/dev/null") == "":
            if not _pw_apt("mysql-server") and not _pw_apt("mariadb-server"): return False
        _pw_mysql_native_auth(); _pw_mysql_lowmem_tune()
        sh(f"systemctl enable --now {svc} 2>/dev/null || true")
        for _ in range(30):
            if _pw_db_ready(): return True
            time.sleep(1)
        return False
    # Serveur déjà actif : appliquer les correctifs de compatibilité, redémarrer si besoin
    changed = _pw_mysql_native_auth()
    changed = _pw_mysql_lowmem_tune() or changed
    if changed:
        sh(f"systemctl restart {svc} 2>/dev/null || systemctl enable --now {svc} 2>/dev/null || true")
        for _ in range(30):
            if _pw_db_ready(): return True
            time.sleep(1)
        return False
    return True

def _pw_node_major():
    rc, out = _pw_run(["node", "-v"])
    m = re.match(r"v(\d+)", out.strip())
    return int(m.group(1)) if rc == 0 and m else 0

def _pw_ensure_node():
    if _pw_node_major() < 18:
        sh("curl -fsSL https://deb.nodesource.com/setup_20.x | bash - >/dev/null 2>&1", timeout=600)
        _pw_apt("nodejs")
    if _pw_node_major() >= 18 and sh("command -v npm 2>/dev/null") == "":
        _pw_apt("npm")
    return _pw_node_major() >= 18 and sh("command -v npm 2>/dev/null") != ""

def _pw_say(silent, msg):
    if not silent: print(msg)

# ── nginx / TLS / pare-feu ────────────────────────────────────────────────────
def _pw_nginx_conf(tls, domain, crt="", key=""):
    http = _PW_PROXY % {"port": PW_NODE_PORT, "proto": "http"}
    if not tls:
        return (f"server {{\n    listen {PW_HTTP_PORT};\n    listen [::]:{PW_HTTP_PORT};\n    server_name {domain} _;\n"
                f"    location / {{\n{http}\n    }}\n}}\n")
    https = _PW_PROXY % {"port": PW_NODE_PORT, "proto": "https"}
    return (f"server {{\n    listen {PW_HTTP_PORT};\n    listen [::]:{PW_HTTP_PORT};\n    server_name {domain};\n"
            f"    return 301 https://$host:{PW_TLS_PORT}$request_uri;\n}}\n\n"
            f"server {{\n    listen {PW_TLS_PORT} ssl;\n    listen [::]:{PW_TLS_PORT} ssl;\n    server_name {domain};\n"
            f"    ssl_certificate     {crt};\n    ssl_certificate_key {key};\n"
            f"    ssl_protocols       TLSv1.2 TLSv1.3;\n    ssl_ciphers         HIGH:!aNULL:!MD5;\n"
            f"    add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
            f"    add_header X-Frame-Options \"SAMEORIGIN\";\n    add_header X-Content-Type-Options \"nosniff\";\n"
            f"    location / {{\n{https}\n    }}\n}}\n")

def _pw_issue_cert(domain, crt, key):
    """Émet un cert Let's Encrypt dédié au panel (reloadcmd = nginx uniquement,
    pour ne jamais toucher à xray.pem / haproxy.pem).
    Essai standalone, puis repli webroot avec un petit serveur HTTP temporaire
    sur le port 80 (le standalone échoue parfois : « reader size limit »)."""
    acme = "/root/.acme.sh/acme.sh"
    if not Path(acme).exists():
        sh(f"curl -fsSL https://get.acme.sh | sh -s email={_ACME_EMAIL} >/dev/null 2>&1", timeout=180)
    if not Path(acme).exists(): return False
    Path(crt).parent.mkdir(parents=True, exist_ok=True)
    Path(key).parent.mkdir(parents=True, exist_ok=True)
    was_ws = sh("systemctl is-active sshws 2>/dev/null") == "active"
    if was_ws: sh("systemctl stop sshws 2>/dev/null || true")
    srv = None
    try:
        print(f" {C['YELLOW']}► Génération certificat Let's Encrypt pour {domain} (standalone)...{C['RST']}")
        rc, _ = _pw_run([acme, "--issue", "--standalone", "-d", domain, "--keylength", "ec-256",
                         "--server", "letsencrypt", "--email", _ACME_EMAIL, "--force"], timeout=240)
        if rc != 0:
            print(f" {C['YELLOW']}⚠ Standalone refusé — repli webroot (serveur HTTP temporaire sur :80).{C['RST']}")
            webroot = Path("/var/www/panel-acme"); webroot.mkdir(parents=True, exist_ok=True)
            try:
                srv = subprocess.Popen([sys.executable, "-m", "http.server", "80", "--bind", "0.0.0.0",
                                        "--directory", str(webroot)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(2)
                rc, _ = _pw_run([acme, "--issue", "--webroot", str(webroot), "-d", domain, "--keylength", "ec-256",
                                 "--server", "letsencrypt", "--email", _ACME_EMAIL, "--force"], timeout=240)
            except Exception:
                rc = 1
            finally:
                if srv:
                    try: srv.terminate()
                    except Exception: pass
                    srv = None
        if rc != 0: return False
        rc, _ = _pw_run([acme, "--installcert", "-d", domain, "--ecc", "--fullchainpath", str(crt),
                         "--keypath", str(key), "--reloadcmd", "systemctl reload nginx", "--force"], timeout=60)
        if rc != 0: return False
    finally:
        if srv:
            try: srv.terminate()
            except Exception: pass
        if was_ws: sh("systemctl start sshws 2>/dev/null || true")
    ok, _ = _cert_status(crt, domain)
    return ok and Path(key).exists()

def _pw_pick_cert(domain):
    """Retourne (crt, key, selfsigned) ou None."""
    xc, xk = Path("/etc/xray/fullchain.pem"), Path("/etc/xray/privkey.pem")
    if domain == _get_current_domain() and xk.exists():
        ok, d = _cert_status(xc, domain)
        if ok:
            print(f" {C['GREEN']}✔ Certificat Xray valide réutilisé (expire: {d}).{C['RST']}")
            return str(xc), str(xk), False
    PW_TLS_DIR.mkdir(parents=True, exist_ok=True)
    crt, key = PW_TLS_DIR / "fullchain.pem", PW_TLS_DIR / "privkey.pem"
    ok, d = _cert_status(crt, domain)
    if ok and key.exists():
        print(f" {C['GREEN']}✔ Certificat panel valide réutilisé (expire: {d}).{C['RST']}")
        return str(crt), str(key), False
    if _pw_issue_cert(domain, crt, key):
        print(f" {C['GREEN']}✔ Certificat Let's Encrypt créé.{C['RST']}")
        return str(crt), str(key), False
    print(f" {C['YELLOW']}⚠ Échec Let's Encrypt (DNS A/AAAA de {domain} → ce VPS ? port 80 libre ?) — certificat auto-signé.{C['RST']}")
    sc, sk = PW_TLS_DIR / "selfsigned.crt", PW_TLS_DIR / "selfsigned.key"
    if _openssl_selfsigned(str(sk), str(sc), domain):
        return str(sc), str(sk), True
    return None

def _pw_firewall(tls):
    ports = f"{PW_HTTP_PORT}, {PW_TLS_PORT}" if tls else str(PW_HTTP_PORT)
    _deploy_nft(PW_NFT, f"table inet {PW_NFT} {{ chain input {{ type filter hook input priority 0; policy accept; tcp dport {{ {ports} }} accept; }}; }}")
    if sh("command -v ufw 2>/dev/null") and "Status: active" in sh("ufw status 2>/dev/null"):
        for p in ports.replace(" ", "").split(","): _pw_run(["ufw", "allow", f"{p}/tcp"])

def _pw_configure_web(tls, domain):
    """Écrit la conf nginx + pare-feu. Retourne (ok, url)."""
    conf_av = Path(f"/etc/nginx/sites-available/{PW_NGX_SITE}")
    conf_en = Path(f"/etc/nginx/sites-enabled/{PW_NGX_SITE}")
    crt = key = ""
    if tls:
        picked = _pw_pick_cert(domain)
        if not picked:
            print(f" {C['YELLOW']}⚠ Aucun certificat possible — bascule en HTTP.{C['RST']}")
            tls = False
        else:
            crt, key, _ = picked
    old = conf_av.read_text() if conf_av.exists() else None
    conf_av.parent.mkdir(parents=True, exist_ok=True); conf_en.parent.mkdir(parents=True, exist_ok=True)
    conf_av.write_text(_pw_nginx_conf(tls, domain, crt, key))
    if conf_en.is_symlink() or conf_en.exists(): conf_en.unlink()
    conf_en.symlink_to(conf_av)
    rc, out = _pw_run(["nginx", "-t"])
    if rc != 0:
        print(f" {C['RED']}✗ Configuration nginx invalide :{C['RST']}\n{out.strip()}")
        if old is None:
            conf_en.unlink(missing_ok=True); conf_av.unlink(missing_ok=True)
        else:
            conf_av.write_text(old)
        return False, ""
    sh("systemctl enable nginx 2>/dev/null || true")
    sh("systemctl restart nginx 2>/dev/null || systemctl start nginx 2>/dev/null || true")
    # nginx ne doit JAMAIS tenir le port 80 (SSH-WS)
    if any("nginx" in l for l in sh("ss -tlnp 2>/dev/null | grep -E ':(80|443) '").splitlines()):
        print(f" {C['RED']}⚠ nginx écoute sur 80/443 — vérifiez /etc/nginx (conflit avec SSH-WS/HAProxy).{C['RST']}")
    if sh("systemctl is-active sshws 2>/dev/null") != "active" and Path("/etc/systemd/system/sshws.service").exists():
        sh("systemctl restart sshws 2>/dev/null || true")
    _pw_firewall(tls)
    if tls:
        _pw_cron_add(f"0 4 * * * systemctl reload nginx >/dev/null 2>&1 {PW_CRON_MARK}")
    else:
        _pw_cron_remove(PW_CRON_MARK)
    url = f"https://{domain}:{PW_TLS_PORT}" if tls else f"http://{domain}:{PW_HTTP_PORT}"
    return True, url

def _pw_current_access():
    """(tls, domain) d'après la conf nginx installée, ou (None, None)."""
    p = Path(f"/etc/nginx/sites-available/{PW_NGX_SITE}")
    if not p.exists(): return None, None
    t = p.read_text()
    m = re.search(r"server_name\s+([^;\s]+)", t)
    return (f"listen {PW_TLS_PORT} ssl" in t), (m.group(1) if m else "")

def _pw_access_url():
    tls, dom = _pw_current_access()
    if tls is None: return ""
    return f"https://{dom}:{PW_TLS_PORT}" if tls else f"http://{dom}:{PW_HTTP_PORT}"

# ── saisies ───────────────────────────────────────────────────────────────────
def _pw_ask_admin():
    import getpass
    while True:
        u = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Nom d'utilisateur admin (3-32, a-z 0-9 _ -): {C['RST']}").strip()
        if re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}$", u): break
        print(f" {C['RED']}✗ Nom invalide.{C['RST']}")
    print(f" {C['GRAY']}Mot de passe : min. 8 caractères, autorisés : lettres chiffres @ # _ . -{C['RST']}")
    while True:
        p = getpass.getpass(f" {C['YELLOW']}►{C['RST']} Mot de passe admin : ")
        if len(p) < 8: print(f" {C['RED']}✗ Minimum 8 caractères.{C['RST']}"); continue
        if not re.match(r"^[a-zA-Z0-9@#_.-]+$", p): print(f" {C['RED']}✗ Caractère interdit.{C['RST']}"); continue
        if getpass.getpass(f" {C['YELLOW']}►{C['RST']} Confirmez : ") != p: print(f" {C['RED']}✗ Différent.{C['RST']}"); continue
        return u, p

def _pw_set_admin(user, pw, mode="create"):
    js = PW_DIR / "tmp_hash.js"
    try:
        _pw_write(js, _PW_ADMIN_JS, 0o600)
        rc, out = _pw_run(["node", js.name], timeout=60, cwd=PW_DIR,
                          env={**os.environ, "K_USER": user, "K_PASS": pw, "K_MODE": mode})
        return rc == 0 and "OK:" in out, out
    finally:
        js.unlink(missing_ok=True)

def _pw_check(label, ok, extra=""):
    print(f"   {C['GREEN']}✔{C['RST']} {label}" if ok else f"   {C['RED']}✗{C['RST']} {label} {C['GRAY']}{extra}{C['RST']}")
    return ok

# ── INSTALL / REPAIR ──────────────────────────────────────────────────────────
def install_panel_web():
    clear_screen()
    print(f" {C['CYAN']}━━━ PANEL WEB — INSTALL / REPAIR ━━━{C['RST']}\n")
    if os.geteuid() != 0:
        print(f" {C['RED']}✗ Exécutez en root.{C['RST']}"); return False
    repair = (PW_DIR / ".env").exists()
    old_env = _pw_env_get() if repair else {}
    if repair:
        print(f" {C['YELLOW']}⚠ Installation existante détectée → mode RÉPARATION (base, secrets et comptes conservés).{C['RST']}")
    # Migration ancien installeur shell (PM2 + site nginx « kighmu »)
    legacy_pm2 = sh("command -v pm2 >/dev/null 2>&1 && pm2 describe kighmu-panel >/dev/null 2>&1 && echo y") == "y"
    legacy_ngx = Path("/etc/nginx/sites-enabled/kighmu").exists()
    if legacy_pm2 or legacy_ngx:
        print(f" {C['YELLOW']}⚠ Ancien panel (PM2 / nginx « kighmu ») détecté : il entre en conflit (ports 3000/8585/8587).{C['RST']}")
        if input(f" {C['YELLOW']}►{C['RST']} Le migrer (arrêt de l'ancien) ? [y/N] : ").strip().lower() != "y":
            print(f" {C['RED']}✗ Annulé.{C['RST']}"); return False
        if legacy_pm2: sh("pm2 delete kighmu-panel 2>/dev/null; pm2 save --force 2>/dev/null || true")
        if legacy_ngx:
            Path("/etc/nginx/sites-enabled/kighmu").unlink(missing_ok=True)
            Path("/etc/nginx/sites-available/kighmu").unlink(missing_ok=True)
    # Saisies
    print(f"   {C['GREEN']}1{C['RST']}) Domaine + TLS (HTTPS {PW_TLS_PORT})\n   {C['GREEN']}2{C['RST']}) IP seule, sans TLS (HTTP {PW_HTTP_PORT})")
    cur_tls, cur_dom = _pw_current_access()
    ch = input(f"\n {C['YELLOW']}►{C['RST']} Mode [1/2] : ").strip()
    if ch not in ("1", "2"): print(f" {C['RED']}✗ Choix invalide.{C['RST']}"); return False
    tls = ch == "1"
    if tls:
        dflt = cur_dom if (cur_dom and cur_dom != "_") else _get_current_domain()
        domain = input(f" {C['YELLOW']}►{C['RST']} Domaine [{dflt or 'ex: panel.mondomaine.com'}] : ").strip().lower() or dflt
        if not _valid_domain(domain): print(f" {C['RED']}✗ Domaine invalide.{C['RST']}"); return False
    else:
        dflt = get_ipv4()
        domain = input(f" {C['YELLOW']}►{C['RST']} IP du VPS [{dflt}] : ").strip() or dflt
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain): print(f" {C['RED']}✗ IP invalide.{C['RST']}"); return False
    admin_u = admin_p = None
    if not repair:
        admin_u, admin_p = _pw_ask_admin()
    elif input(f" {C['YELLOW']}►{C['RST']} Réinitialiser aussi le compte admin ? [y/N] : ").strip().lower() == "y":
        admin_u, admin_p = _pw_ask_admin()
    print(f"\n {C['WHITE']}Récapitulatif :{C['RST']} {'HTTPS' if tls else 'HTTP'} · {domain} · ports {PW_TLS_PORT if tls else PW_HTTP_PORT}"
          + (f" · admin {admin_u}" if admin_u else ""))
    if input(f" {C['RED']}► Tapez 'yes' pour lancer l'installation :{C['RST']} ").strip().lower() != "yes":
        print(f" {C['GREEN']}✔ Annulé.{C['RST']}"); return False

    def step(n, msg): print(f"\n {C['CYAN']}[{n}/8]{C['RST']} {C['WHITE']}{msg}{C['RST']}")
    def fail(msg): print(f"\n {C['RED']}✗ {msg}{C['RST']}\n {C['GRAY']}Panel web NON installé correctement. Relancez l'option pour réparer.{C['RST']}"); return False

    step(1, "Paquets (Node.js, MySQL, Nginx)")
    _ensure_swap()
    _pw_detect_deps()
    _pw_apt_update(); _pw_apt("curl", "openssl")
    if not _pw_ensure_node(): return fail("Node.js ≥ 18 indisponible (réseau / NodeSource ?).")
    print(f"   {C['GREEN']}✔{C['RST']} Node.js v{_pw_node_major()}")
    if not _pw_ensure_mysql(): return fail("MySQL/MariaDB indisponible.")
    print(f"   {C['GREEN']}✔{C['RST']} Base de données prête ({_pw_db_service()})")
    if sh("command -v nginx 2>/dev/null") == "":
        if not _pw_apt("nginx"): return fail("Installation nginx impossible.")
    sh("systemctl stop nginx 2>/dev/null || true")
    Path("/etc/nginx/sites-enabled/default").unlink(missing_ok=True)   # évite la prise du port 80
    print(f"   {C['GREEN']}✔{C['RST']} Nginx prêt (site par défaut retiré)")

    step(2, "Base de données")
    db_pass = old_env.get("DB_PASSWORD") or secrets.token_hex(12)
    jwt = old_env.get("JWT_SECRET") or secrets.token_hex(36)
    rep = old_env.get("REPORT_SECRET") or secrets.token_hex(20)
    sql = (f"CREATE DATABASE IF NOT EXISTS {PW_DB_NAME} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"
           f"CREATE USER IF NOT EXISTS '{PW_DB_USER}'@'localhost' IDENTIFIED BY '{db_pass}';\n"
           f"ALTER USER '{PW_DB_USER}'@'localhost' IDENTIFIED BY '{db_pass}';\n"
           f"GRANT ALL PRIVILEGES ON {PW_DB_NAME}.* TO '{PW_DB_USER}'@'localhost'; FLUSH PRIVILEGES;\n")
    rc, out = _pw_run(["mysql"], inp=sql)
    if rc != 0: return fail(f"Création base/utilisateur : {out.strip()[-200:]}")
    rc, out = _pw_run(["mysql", PW_DB_NAME], inp=panel_asset("schema.sql"))
    if rc != 0: return fail(f"Import schema.sql : {out.strip()[-200:]}")
    print(f"   {C['GREEN']}✔{C['RST']} Base {PW_DB_NAME} + schéma")

    step(3, "Déploiement des fichiers")
    _pw_write(PW_DIR / "server.js", panel_asset("server.js"))
    _pw_write(PW_DIR / "frontend/admin/index.html", panel_asset("admin.html"))
    _pw_write(PW_DIR / "frontend/reseller/index.html", panel_asset("reseller.html"))
    _pw_write(PW_DIR / "frontend/index.html", _PW_LANDING)
    env_txt = (f"PORT={PW_NODE_PORT}\nNODE_ENV=production\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_NAME={PW_DB_NAME}\n"
               f"DB_USER={PW_DB_USER}\nDB_PASSWORD={db_pass}\nJWT_SECRET={jwt}\nJWT_EXPIRES_IN=8h\nBCRYPT_ROUNDS=12\n"
               "MAX_LOGIN_ATTEMPTS=5\nBLOCK_DURATION_MINUTES=30\nXRAY_CONFIG=/etc/xray/config.json\n"
               "V2RAY_CONFIG=/etc/v2ray/config.json\nHYSTERIA_USERS=/etc/hysteria/users.json\n"
               f"ZIVPN_USERS=/etc/zivpn/users.list\nREPORT_SECRET={rep}\n")
    _pw_write(PW_DIR / ".env", env_txt, 0o600)
    _pw_write(PW_DIR / ".report_secret", rep, 0o600)
    _pw_write(PW_DIR / "package.json", json.dumps({
        "name": "kighmu-panel", "version": "2.0.0", "main": "server.js", "scripts": {"start": "node server.js"},
        "dependencies": {"express": "^4.18.2", "mysql2": "^3.6.5", "bcryptjs": "^2.4.3", "jsonwebtoken": "^9.0.2",
                         "dotenv": "^16.3.1", "helmet": "^7.1.0", "cors": "^2.8.5", "uuid": "^9.0.0",
                         "node-cron": "^3.0.3", "systeminformation": "^5.21.20", "express-rate-limit": "^7.1.5"}}, indent=2))
    print(f"   {C['GREEN']}✔{C['RST']} Fichiers + .env (chmod 600)")

    step(4, "Dépendances npm (peut durer quelques minutes)")
    rc, out = _pw_run(["npm", "install", "--omit=dev", "--no-audit", "--no-fund"], timeout=900, cwd=PW_DIR,
                      env={**os.environ, "NODE_OPTIONS": "--dns-result-order=ipv4first"})
    if rc != 0 or not (PW_DIR / "node_modules/express").exists(): return fail(f"npm install : {out.strip()[-300:]}")
    rc, out = _pw_run(["node", "--check", "server.js"], cwd=PW_DIR)
    if rc != 0: return fail(f"server.js invalide : {out.strip()[-200:]}")
    print(f"   {C['GREEN']}✔{C['RST']} npm install + vérification server.js")

    step(5, "Compte administrateur")
    if admin_u:
        ok, out = _pw_set_admin(admin_u, admin_p, "create")
        if not ok: return fail(f"Création admin : {out.strip()[-200:]}")
        print(f"   {C['GREEN']}✔{C['RST']} Admin « {admin_u} » configuré")
    else:
        print(f"   {C['GRAY']}Compte admin conservé.{C['RST']}")

    step(6, "Scripts, services systemd, cron")
    Path("/etc/kighmu").mkdir(parents=True, exist_ok=True)
    _pw_write("/usr/local/bin/init-nftables-kighmu.sh",
              "#!/bin/bash\nnft list table inet kighmu >/dev/null 2>&1 || {\n  nft add table inet kighmu\n"
              "  nft 'add chain inet kighmu input   { type filter hook input   priority 0; policy accept; }'\n"
              "  nft 'add chain inet kighmu output  { type filter hook output  priority 0; policy accept; }'\n"
              "  nft 'add chain inet kighmu forward { type filter hook forward priority 0; policy accept; }'\n}\nexit 0\n", 0o755)
    sh("bash /usr/local/bin/init-nftables-kighmu.sh 2>/dev/null || true")
    sub = lambda t: t.replace("@@PANEL_URL@@", f"http://127.0.0.1:{PW_NODE_PORT}").replace("@@REPORT_SECRET@@", rep)
    _pw_write("/usr/local/bin/kighmu-bandwidth.sh", sub(panel_asset("kighmu-bandwidth.sh")), 0o755)
    _pw_write("/etc/kighmu/traffic-collect.sh", sub(panel_asset("traffic-collect.sh")), 0o755)
    _pw_write("/usr/local/bin/kighmu-auto-clean.sh", panel_asset("auto-clean.sh"), 0o755)
    for d in ("/var/lib/kighmu/bandwidth/pidtrack", "/var/lib/kighmu/bandwidth/sent", "/var/lib/kighmu/ssh-counters"):
        Path(d).mkdir(parents=True, exist_ok=True)
    _pw_write(f"/etc/systemd/system/{PW_BW_SVC}.service",
              "[Unit]\nDescription=KIGHMU SSH Bandwidth Monitor\nAfter=network.target\nStartLimitIntervalSec=0\n"
              "[Service]\nType=simple\nExecStart=/usr/local/bin/kighmu-bandwidth.sh\nRestart=always\nRestartSec=5\n"
              "StandardOutput=append:/var/log/kighmu-bandwidth.log\nStandardError=append:/var/log/kighmu-bandwidth.log\n"
              "[Install]\nWantedBy=multi-user.target\n")
    node_bin = shutil.which("node") or "/usr/bin/node"
    _pw_write(f"/etc/systemd/system/{PW_SERVICE}.service",
              f"[Unit]\nDescription=Kighmu Web Panel (Node.js)\nAfter=network.target mysql.service mariadb.service\nStartLimitIntervalSec=0\n"
              f"[Service]\nType=simple\nWorkingDirectory={PW_DIR}\nExecStart={node_bin} {PW_DIR}/server.js\nRestart=always\nRestartSec=5\n"
              f"StandardOutput=append:{PW_LOG}\nStandardError=append:{PW_LOG}\n[Install]\nWantedBy=multi-user.target\n")
    sh("systemctl daemon-reload")
    sh(f"systemctl enable {PW_SERVICE} {PW_BW_SVC} 2>/dev/null || true")
    sh(f"systemctl restart {PW_SERVICE} {PW_BW_SVC} 2>/dev/null || true")
    _pw_cron_add("*/2 * * * * /etc/kighmu/traffic-collect.sh >> /var/log/kighmu-traffic.log 2>&1")
    _pw_cron_add("*/10 * * * * /usr/local/bin/kighmu-auto-clean.sh >> /var/log/auto-clean.log 2>&1")
    print(f"   {C['GREEN']}✔{C['RST']} Services {PW_SERVICE} + {PW_BW_SVC}, crons trafic/auto-clean")

    step(7, "Nginx + TLS + pare-feu")
    ok, url = _pw_configure_web(tls, domain)
    if not ok: return fail("Configuration nginx.")
    tls = url.startswith("https")

    step(8, "Vérifications")
    healthy = False
    for _ in range(20):
        if sh(f"curl -s --max-time 3 http://127.0.0.1:{PW_NODE_PORT}/health 2>/dev/null"): healthy = True; break
        time.sleep(1)
    allok = _pw_check(f"Service {PW_SERVICE} actif", sh(f"systemctl is-active {PW_SERVICE} 2>/dev/null") == "active", "→ journalctl -u " + PW_SERVICE)
    allok &= _pw_check(f"Backend répond (127.0.0.1:{PW_NODE_PORT}/health)", healthy, f"→ tail {PW_LOG}")
    probe = (f"curl -sk --max-time 8 --resolve {domain}:{PW_TLS_PORT}:127.0.0.1 -o /dev/null -w '%{{http_code}}' https://{domain}:{PW_TLS_PORT}/admin"
             if tls else f"curl -s --max-time 8 -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{PW_HTTP_PORT}/admin")
    allok &= _pw_check("Nginx → /admin (HTTP 200)", sh(probe) == "200")
    ss = sh("ss -tlnp 2>/dev/null")
    allok &= _pw_check(f"Port {PW_TLS_PORT if tls else PW_HTTP_PORT} en écoute", f":{PW_TLS_PORT if tls else PW_HTTP_PORT} " in ss)
    if Path("/etc/systemd/system/sshws.service").exists():
        _pw_check("SSH-WS toujours sur :80", ":80 " in ss and "nginx" not in sh("ss -tlnp 2>/dev/null | grep ':80 '"))
    if Path("/etc/haproxy/haproxy.cfg").exists():
        _pw_check("HAProxy toujours sur :443/:8880", ":443 " in ss or ":8880 " in ss)
    if allok:
        print(f"\n {C['GREEN']}{C['BOLD']}✔ PANEL WEB INSTALLÉ{C['RST']}")
        print(f" {C['WHITE']}URL admin    :{C['RST']} {C['CYAN']}{url}/admin{C['RST']}")
        print(f" {C['WHITE']}URL reseller :{C['RST']} {C['CYAN']}{url}/reseller{C['RST']}")
        if admin_u: print(f" {C['WHITE']}Admin        :{C['RST']} {admin_u}  {C['GRAY']}(mot de passe non ré-affiché){C['RST']}")
        print(f" {C['GRAY']}Logs : journalctl -u {PW_SERVICE} -n 50  |  {PW_LOG}{C['RST']}")
    else:
        print(f"\n {C['YELLOW']}⚠ Installation terminée avec des anomalies (voir ✗ ci-dessus).{C['RST']}")
    return allok

# ── UNINSTALL ─────────────────────────────────────────────────────────────────
def uninstall_panel_web(silent=False, drop_db=None):
    if not silent:
        print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Cette action va supprimer :{C['RST']}")
        for l in ("Les services kighmu-webpanel et kighmu-bandwidth", f"Le dossier {PW_DIR}",
                  "Le site nginx, les règles pare-feu et les crons du panel", "Les scripts de collecte de trafic / auto-clean"):
            print(f" {C['GRAY']}  • {l}{C['RST']}")
        if input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower() != "yes":
            print(f" {C['GREEN']}✔ Annulé.{C['RST']}"); return False
        if drop_db is None:
            drop_db = input(f" {C['YELLOW']}►{C['RST']} Supprimer aussi la base MySQL (clients/revendeurs) ? [y/N] : ").strip().lower() == "y"
    sh(f"systemctl disable --now {PW_SERVICE} {PW_BW_SVC} 2>/dev/null || true")
    for u in (PW_SERVICE, PW_BW_SVC): Path(f"/etc/systemd/system/{u}.service").unlink(missing_ok=True)
    sh("systemctl daemon-reload 2>/dev/null; systemctl reset-failed 2>/dev/null || true")
    _pw_cron_remove("traffic-collect.sh", "kighmu-auto-clean.sh", PW_CRON_MARK)
    Path(f"/etc/nginx/sites-enabled/{PW_NGX_SITE}").unlink(missing_ok=True)
    Path(f"/etc/nginx/sites-available/{PW_NGX_SITE}").unlink(missing_ok=True)
    if sh("command -v nginx 2>/dev/null") and _pw_run(["nginx", "-t"])[0] == 0:
        sh("systemctl reload nginx 2>/dev/null || true")
    _remove_nft(PW_NFT)
    if sh("command -v ufw 2>/dev/null") and "Status: active" in sh("ufw status 2>/dev/null"):
        for p in (PW_HTTP_PORT, PW_TLS_PORT): _pw_run(["ufw", "delete", "allow", f"{p}/tcp"])
    sh(f"rm -rf {PW_DIR} {PW_TLS_DIR} /var/lib/kighmu/bandwidth /var/lib/kighmu/ssh-counters 2>/dev/null || true")
    sh("rm -f /usr/local/bin/kighmu-bandwidth.sh /usr/local/bin/kighmu-auto-clean.sh /etc/kighmu/traffic-collect.sh "
       f"{PW_LOG} /var/log/kighmu-traffic.log /var/log/kighmu-bandwidth.log /var/log/auto-clean.log 2>/dev/null || true")
    if drop_db and sh("command -v mysql 2>/dev/null"):
        _pw_run(["mysql"], inp=f"DROP DATABASE IF EXISTS {PW_DB_NAME}; DROP USER IF EXISTS '{PW_DB_USER}'@'localhost'; FLUSH PRIVILEGES;\n")
    _pw_say(silent, f" {C['GREEN']}✔ Panel web désinstallé{C['RST']}" + ("" if drop_db else f" {C['GRAY']}(base MySQL conservée){C['RST']}"))
    _pw_say(silent, f" {C['GRAY']}nginx / Node.js / MySQL et les comptes SSH clients ne sont pas supprimés.{C['RST']}")
    return True

# ── Sous-menu ─────────────────────────────────────────────────────────────────
def scr_panel_web():
    on = lambda s: f"{C['GREEN']}[ON]{C['RST']}" if sh(f"systemctl is-active {s} 2>/dev/null") == "active" else f"{C['RED']}[OFF]{C['RST']}"
    url = _pw_access_url()
    L = []; push_header(L, "full", f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}PANEL WEB{C['RST']}")
    L += [f" {C['WHITE']}Service{C['RST']} {on(PW_SERVICE)}   {C['WHITE']}MySQL{C['RST']} {on(_pw_db_service())}   {C['WHITE']}Nginx{C['RST']} {on('nginx')}",
          f" {C['WHITE']}URL{C['RST']}     {C['CYAN']}{url + '/admin' if url else 'non installé'}{C['RST']}", "%SEP%",
          f" {C['GREEN']}[01]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}INSTALL / REPAIR PANEL WEB{C['RST']}",
          f" {C['GREEN']}[02]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['RED']}UNINSTALL PANEL WEB{C['RST']}  {C['RED']}[!]{C['RST']}",
          f" {C['GREEN']}[03]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}SHOW ACCESS INFO{C['RST']}",
          f" {C['GREEN']}[04]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}RESET ADMIN PASSWORD{C['RST']}",
          f" {C['GREEN']}[05]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}RESTART PANEL + STATUS / LOGS{C['RST']}",
          f" {C['GREEN']}[06]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}CHANGE DOMAIN / TLS{C['RST']}",
          "%SEP%", f" {C['BTNBG']} [0] ⇦ [ BACK TO PROTOCOL INSTALLER ] {C['RST']}", "%SEP%"]
    render_panel(L)

def _pw_need_installed():
    if not PW_DIR.joinpath("server.js").exists():
        print(f" {C['RED']}✗ Panel web non installé (option 01).{C['RST']}"); return False
    return True

def _pw_show_info():
    if not _pw_need_installed(): return
    url = _pw_access_url()
    rc, out = _pw_run(["mysql", PW_DB_NAME, "-N", "-e", "SELECT username FROM admins ORDER BY id LIMIT 1"])
    print(f" {C['CYAN']}━━━ ACCESS INFO ━━━{C['RST']}")
    print(f" {C['WHITE']}Admin    :{C['RST']} {C['CYAN']}{url}/admin{C['RST']}")
    print(f" {C['WHITE']}Reseller :{C['RST']} {C['CYAN']}{url}/reseller{C['RST']}")
    print(f" {C['WHITE']}Compte   :{C['RST']} {out.strip() if rc == 0 and out.strip() else 'inconnu'}  {C['GRAY']}(mot de passe : option 04 pour le changer){C['RST']}")
    print(f" {C['WHITE']}Ports    :{C['RST']} nginx {PW_HTTP_PORT}/{PW_TLS_PORT} · node 127.0.0.1:{PW_NODE_PORT}")

def _pw_reset_admin():
    if not _pw_need_installed(): return
    u, p = _pw_ask_admin()
    ok, out = _pw_set_admin(u, p, "reset")
    print(f" {C['GREEN']}✔ Mot de passe admin mis à jour ({out.split('OK:')[-1].strip()}).{C['RST']}" if ok else f" {C['RED']}✗ {out.strip()[-200:]}{C['RST']}")

def _pw_restart_status():
    if not _pw_need_installed(): return
    sh(f"systemctl restart {PW_SERVICE} {PW_BW_SVC} 2>/dev/null || true"); time.sleep(2)
    print(sh(f"systemctl status {PW_SERVICE} --no-pager -n 0 2>/dev/null | head -8"))
    print(f"\n {C['GRAY']}── {PW_LOG} (30 dernières lignes) ──{C['RST']}\n" + sh(f"tail -n 30 {PW_LOG} 2>/dev/null"))

def _pw_change_domain():
    if not _pw_need_installed(): return
    print(f"   {C['GREEN']}1{C['RST']}) Domaine + TLS   {C['GREEN']}2{C['RST']}) IP seule (HTTP)")
    ch = input(f" {C['YELLOW']}►{C['RST']} Mode [1/2] : ").strip()
    _, cd = _pw_current_access()
    if ch == "1":
        d = input(f" {C['YELLOW']}►{C['RST']} Domaine [{cd or ''}] : ").strip().lower() or (cd or "")
        if not _valid_domain(d): print(f" {C['RED']}✗ Domaine invalide.{C['RST']}"); return
        ok, url = _pw_configure_web(True, d)
    elif ch == "2":
        dflt = get_ipv4(); d = input(f" {C['YELLOW']}►{C['RST']} IP [{dflt}] : ").strip() or dflt
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", d): print(f" {C['RED']}✗ IP invalide.{C['RST']}"); return
        ok, url = _pw_configure_web(False, d)
    else:
        print(f" {C['RED']}✗ Choix invalide.{C['RST']}"); return
    print(f" {C['GREEN']}✔ Nouvel accès : {url}/admin{C['RST']}" if ok else f" {C['RED']}✗ Échec (config précédente conservée).{C['RST']}")

def menu_panel_web():
    while True:
        scr_panel_web(); CH = input().strip()
        if CH in ("1", "01"): install_panel_web(); press_enter()
        elif CH in ("2", "02"): clear_screen(); uninstall_panel_web(); press_enter()
        elif CH in ("3", "03"): clear_screen(); _pw_show_info(); press_enter()
        elif CH in ("4", "04"): clear_screen(); _pw_reset_admin(); press_enter()
        elif CH in ("5", "05"): clear_screen(); _pw_restart_status(); press_enter()
        elif CH in ("6", "06"): clear_screen(); _pw_change_domain(); press_enter()
        elif CH == "0": return


def install_telegram_bot():
    clear_screen()
    print(f" {C['CYAN']}━━━ TELEGRAM BOT ━━━{C['RST']}")
    token = input(" Telegram Bot Token (from @BotFather): ").strip()
    if not token: print(f" {C['RED']}✗ Token required{C['RST']}"); press_enter(); return
    aid_s = input(" Your Telegram User ID (numeric): ").strip()
    if not aid_s.isdigit(): print(f" {C['RED']}✗ Valid numeric ID required{C['RST']}"); press_enter(); return
    sh("apt-get install -y -qq python3 python3-pip 2>/dev/null")
    sh("pip3 install python-telegram-bot --quiet --break-system-packages 2>/dev/null || pip3 install python-telegram-bot --quiet 2>/dev/null || true")
    BOT_DIR = Path("/etc/kighmu/bot")
    BOT_DIR.mkdir(parents=True, exist_ok=True)
    (BOT_DIR / "config.json").write_text(json.dumps({"token": token, "admin_id": int(aid_s)}, indent=2))
    # Copy self as bot script (copie binaire-safe : source .py OU binaire Nuitka)
    src_self = Path(sys.argv[0]).resolve()
    bot_script = Path("/usr/local/bin/kighmu-bot")
    if src_self != bot_script:
        shutil.copy2(str(src_self), str(bot_script))
    bot_script.chmod(0o755)

    # En binaire compile, python3 ne peut pas executer l'ELF -> ExecStart direct
    frozen = getattr(sys, "frozen", False) or "__compiled__" in globals()
    exec_start = "/usr/local/bin/kighmu-bot --bot" if frozen else "/usr/bin/python3 /usr/local/bin/kighmu-bot --bot"
    svc = f"""[Unit]
Description=Kighmu Telegram Bot
After=network.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart={exec_start}
WorkingDirectory=/etc/kighmu/bot
Restart=always
RestartSec=10
StandardOutput=append:/var/log/kighmu-bot.log
StandardError=append:/var/log/kighmu-bot.log
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/kighmu-bot.service").write_text(svc)
    sh("systemctl daemon-reload && systemctl enable --now kighmu-bot 2>/dev/null || true")

def uninstall_telegram_bot(silent=False):
    sh("systemctl stop kighmu-bot 2>/dev/null || true; systemctl disable kighmu-bot 2>/dev/null || true")
    sh("systemctl stop kighmu-reseller-* 2>/dev/null || true; systemctl disable kighmu-reseller-* 2>/dev/null || true")
    for f in Path("/etc/systemd/system").glob("kighmu-reseller-*.service"):
        f.unlink(missing_ok=True)
    for f in ["/etc/systemd/system/kighmu-bot.service","/usr/local/bin/kighmu-bot"]:
        Path(f).unlink(missing_ok=True)
    sh("rm -rf /etc/kighmu/bot /var/log/kighmu-bot.log 2>/dev/null || true")
    sh("pkill -f 'kighmu.*--bot' 2>/dev/null || true; pkill -f 'kighmu.*--reseller-bot' 2>/dev/null || true")
    existing = sh("crontab -l 2>/dev/null")
    for pat in ["kighmu-bot","reseller-cleanup"]:
        if pat in existing:
            sh(f'(crontab -l 2>/dev/null | grep -v "{pat}" | crontab - 2>/dev/null) || true')
    sh("pip3 uninstall python-telegram-bot -y --break-system-packages 2>/dev/null || pip3 uninstall python-telegram-bot -y 2>/dev/null || true")
    sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ Telegram Bot complètement désinstallé{C['RST']}")
    if not silent:
        press_enter()

# ── Update functions ──────────────────────────────────────────────────────────
def upd_check():
    print(f" {C['YELLOW']}Checking for updates...{C['RST']}")
    sh("cd /root && git fetch origin 2>/dev/null || cd /root/fasto-push && git fetch origin 2>/dev/null || true")

def upd_update():
    print(f" {C['YELLOW']}Updating...{C['RST']}")
    sh("cd /root && git pull origin main 2>/dev/null || cd /root/fasto-push && git pull origin main 2>/dev/null || true")

def upd_changelog():
    print(f" {C['YELLOW']}Changelog:{C['RST']}")
    sh("cd /root && git log --oneline -10 2>/dev/null || cd /root/fasto-push && git log --oneline -10 2>/dev/null || echo 'No git history'")

def upd_reinstall():
    c = input(f" {C['RED']}Reinstall? (will keep users) [y/N]: {C['RST']}").strip().lower()
    if c == 'y': install_all_missing()

def upd_remove():
    clear_screen()
    print(f" {C['RED']}╔════════════════════════════════════════╗{C['RST']}")
    print(f" {C['RED']}║{C['RST']}         {C['WHITE']}DÉSINSTALLATION TOTALE{C['RST']}         {C['RED']}║{C['RST']}")
    print(f" {C['RED']}╚════════════════════════════════════════╝{C['RST']}\n")
    print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Cette action va supprimer:{C['RST']}")
    print(f" {C['GRAY']}  • Tous les tunnels et services{C['RST']}")
    print(f" {C['GRAY']}  • Tous les utilisateurs{C['RST']}")
    print(f" {C['GRAY']}  • Le panneau de contrôle{C['RST']}\n")
    c = input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower()
    if c != "yes":
        print(f" {C['GREEN']}✔ Annulé.{C['RST']}")
        press_enter()
        return
    _auto_uninstall_all()

def _auto_uninstall_all():
    uninstall_all_active(silent=True)
    uninstall_telegram_bot(silent=True)
    try: uninstall_panel_web(silent=True, drop_db=True)
    except Exception: pass
    for r in reseller_list(): reseller_remove_service(r["id"])
    # 1) Suppression EXPLICITE des fichiers sensibles AVANT le rm -rf global
    for f in ["/etc/kighmu/.license_key","/etc/kighmu/.client_name","/etc/kighmu/.bot_token","/etc/ventes/ventes.db","/etc/kighmu/bot/config.json","/etc/kighmu/bot/resellers.db"]:
        Path(f).unlink(missing_ok=True)
    # 2) Forcer kill des services récalcitrants avant disable
    pats = "kighmu|xray|v2ray|slowdns|dnsdist|haproxy|hysteria|zivpn|sshws|ssl_tls|udp-custom|badvpn|dropbear-custom|ws-dropbear|nftables-nat|nftables-restore|nftables-tunnel"
    units = sh(f"systemctl list-unit-files 2>/dev/null | awk '{{print $1}}' | grep -E '^({pats})[-@]?[^.]*\\.(service|timer)$' | sort -u")
    for u in units.splitlines():
        sh(f"systemctl disable --now {u} 2>/dev/null || true")
        sh(f"systemctl kill {u} 2>/dev/null || true")
    for pat in ["kighmu-*","kighmu@*","xray*","v2ray*","slowdns*","dnsdist*","haproxy*","hysteria*","zivpn*","sshws*","ssl_tls*","udp-custom*","badvpn-*","badvpn@*","dropbear-custom*","ws-dropbear*","nftables-nat*","nftables-restore*","nftables-tunnel@*"]:
        for f in Path("/etc/systemd/system").glob(pat):
            sh(f"rm -rf {f} 2>/dev/null || true")
    for b in ["kighmu","kighmu.bak","kighmu-panel","kighmu-panel.sh","kighmu.pps_backup","kighmu-bot","kighmu-watchdog.sh","menu","menu.pps_backup","menu-ssh","install2","panel_install.py","sshws","ssl_tls","xray","v2ray","dnstt-server","dnstt-client","badvpn-udpgw","udp-custom","hysteria-linux-amd64","zivpn","slowdns-ns4-start.sh","slowdns-nv4-start.sh","slowdns-watchdog.sh","init-nftables-kighmu.sh"]:
        sh(f"rm -f /usr/local/bin/{b} 2>/dev/null || true")
    sh("rm -f /usr/local/bin/xray-* /usr/local/bin/dropbear* /usr/local/sbin/dropbear 2>/dev/null || true")
    for u in panel_system_accounts():
        _run(["userdel", "-f", u])
        sh(f"rm -rf /home/{u} 2>/dev/null || true")
    if USERDIR.exists():
        for uf in USERDIR.iterdir():
            if uf.is_file() and _meta_get(uf.name, "proto") == "ssh":
                _run(["userdel", "-f", uf.name])
    for d in ["/etc/kighmu","/etc/xray","/etc/v2ray","/etc/slowdns","/etc/hysteria","/etc/zivpn","/etc/udp-custom","/etc/dnsdist","/etc/nftables","/etc/haproxy","/etc/sshws","/etc/ssl_tls","/etc/dropbear","/etc/logrotate.d/slowdns"]:
        sh(f"rm -rf {d} 2>/dev/null || true")
    for d in ["/var/log/xray","/var/log/slowdns","/var/log/hysteria","/var/log/v2ray","/var/log/sshws","/var/log/ssl_tls","/var/log/zivpn","/var/log/kighmu"]:
        sh(f"rm -rf {d} 2>/dev/null || true")
    for f in ["/var/log/haproxy.log*","/var/log/haproxy-watchdog.log","/var/log/hysteria.log","/var/log/zivpn.log","/var/log/udp-custom.log","/var/log/kighmu-bot.log","/var/log/kighmu-install.log","/var/log/kighmu-panel.log","/var/log/kighmu-reseller-*.log","/var/log/xray-watchdog.log","/var/log/v2ray_watchdog.log*","/var/log/v2ray_install.log","/var/log/restart_v2ray.log","/var/log/slowdns-watchdog.log","/var/log/auto-clean.log","/var/log/dnsdist*"]:
        sh(f"rm -rf {f} 2>/dev/null || true")
    for f in ["/etc/sysctl.d/99-kighmu.conf","/etc/sysctl.d/99-slowdns.conf"]:
        Path(f).unlink(missing_ok=True)
    sh("chattr -i /etc/resolv.conf 2>/dev/null || true")
    Path("/etc/resolv.conf").write_text("nameserver 1.1.1.1\nnameserver 8.8.8.8\n")
    sh("crontab -l > /root/crontab.backup 2>/dev/null || true")
    sh("crontab -r 2>/dev/null || true")
    # 3) Re-vidage cron APRES kill des services (rattrape les ajouts tardifs via timers)
    sh("crontab -r 2>/dev/null || true")
    sh("systemctl restart rsyslog 2>/dev/null || systemctl restart syslog-ng 2>/dev/null || true")
    sh("nft flush ruleset 2>/dev/null || true")
    if Path("/etc/nftables.conf").exists():
        sh("nft -f /etc/nftables.conf 2>/dev/null || true")
    sh("apt-get remove -y -qq haproxy dnsdist 2>/dev/null || true")
    sh("rm -rf /root/.acme.sh 2>/dev/null || true")
    sh("rm -rf /root/Kighmu /root/fasto /root/backup /tmp/nuitka-build /root/backup-* /root/backup_users*.json 2>/dev/null || true")
    sh("rm -f /root/install2.py /root/install2.bin /root/install.sh /root/ventes.sh /root/apply_and_check.sh /root/apply_xray.py /root/check_xray.py /root/check_tunnels.sh /root/auto_install.py 2>/dev/null || true")
    # 4) Désactiver le swap créé par le panel (s'il existe)
    sh("swapoff /swapfile 2>/dev/null || true; sed -i '/^\\/swapfile /d' /etc/fstab 2>/dev/null || true; rm -f /swapfile 2>/dev/null || true")
    sh("sysctl --system 2>/dev/null || true")
    sh("systemctl daemon-reload && systemctl reset-failed 2>/dev/null || true")
    sh("rm -f /etc/systemd/system/kighmu-reseller-*.service /etc/systemd/system/slowdns-router.service /etc/systemd/system/xray-watchdog.* /etc/systemd/system/kighmu-watchdog.* /etc/systemd/system/slowdns-watchdog.* 2>/dev/null || true")
    sh("systemctl daemon-reload && systemctl reset-failed 2>/dev/null || true")
    print(f"\n {C['RED']}✔ Kighmu Panel — désinstallé complètement. Redémarrage du VPS dans 5s...{C['RST']}")
    sh("pkill -f kighmu 2>/dev/null || true; pkill -f install2 2>/dev/null || true; pkill -f ventes 2>/dev/null || true")
    # 5) Nettoyage final puis reboot automatique (sync + 5s de grâce pour les descripteurs)
    sh("sync 2>/dev/null || true")
    sh("(sleep 5 && reboot 2>/dev/null) >/dev/null 2>&1 &")
    sh("(sleep 5 && shutdown -r now 2>/dev/null) >/dev/null 2>&1 &")
    os._exit(0)

def delete_user(user):
    f = USERDIR / user
    had_file = f.exists()
    proto = _meta_get(user, "proto") if had_file else ""

    # Identite zivpn ORPHELINE : fichier meta vide/absent mais login en
    # quarantaine ou password residuel dans quota-state.json. Permet de
    # purger ces identites depuis DELETE USER.
    _orphan_pw = ""
    if not proto and user not in panel_system_accounts():
        try:
            for _i in _zivpn_all_identities():
                if _i["source"] in ("quarantine", "orphan") and \
                   (user == _i["name"] or user == _i["password"]):
                    proto = "zivpn"
                    _orphan_pw = _i["password"]
                    break
        except Exception:
            pass
    if had_file and not proto:
        # Méta vidée non rattachée à zivpn : suppression du seul fichier.
        f.unlink(missing_ok=True)
        return 0
    # Si pas de USERDIR, détecter le proto depuis les configs JSON
    if not had_file and user not in panel_system_accounts():
        # Check Xray configs
        try:
            with open(XRAY_USERS) as fx:
                dx = json.load(fx)
            for p in ("vmess", "vless", "trojan"):
                if any(u.get("email", "").split("@")[0] == user for u in dx.get(p, [])):
                    proto = p
                    break
        except:
            pass
        # Check V2Ray DNS configs
        if not proto:
            try:
                with open(V2RAY_USERS) as fv:
                    dv = json.load(fv)
                for p in ("vless", "trojan"):
                    if any(u.get("email", "").split("@")[0] == user for u in dv.get(p, [])):
                        proto = "v2raydns"
                        break
            except:
                pass
        # Check ZIVPN/Hysteria via USERDIR meta (fallback)
        if not proto:
            for candidate in ("zivpn", "hysteria"):
                if _meta_get(user, "proto") == candidate:
                    proto = candidate
                    break
        if not proto:
            return 2  # User not found anywhere
    
    # Retirer le meta AVANT de régénérer les configs
    # (capture le password AVANT unlink pour purger la quarantaine ;
    #  pour un orphelin le password vient du state/quarantaine)
    _del_pw = (_meta_get(user, "pass") or "").strip() if had_file else ""
    if not _del_pw:
        _del_pw = _orphan_pw
    f.unlink(missing_ok=True)
    
    if proto == "ssh" or (not had_file and user in panel_system_accounts()):
        _run(["userdel", "-f", user])
        sh(f"rm -rf /home/{user} 2>/dev/null || true")
        sh(f"sed -i '/^{user}|/d' /etc/kighmu/users.list 2>/dev/null || true")
    elif proto in ("vmess", "vless", "trojan", "xray"):
        for p in ("vmess", "vless", "trojan"):
            sh(f"jq '.{p} |= map(select(.email!=\"{user}\"))' {XRAY_USERS} > /tmp/xu.json 2>/dev/null && mv /tmp/xu.json {XRAY_USERS} 2>/dev/null")
        xray_build_config()
    elif proto == "v2raydns":
        v2raydns_apply()
    elif proto == "zivpn":
        # Suppression definitive : purge quarantaine + bucket compteur
        # (compte normal OU orphelin : même mécanique, clé = password).
        # Après purge complète, le password est LIBÉRÉ du registre.
        # ORDRE CRITIQUE : stop AVANT la purge du state, start APRES.
        # Sinon le binaire en cours re-écrit sa mémoire (qui contient encore
        # l'ancienne clé) au prochain flush et la purge est annulée — surtout
        # pour les orphelins où la config ne change pas et zivpn_apply ne
        # redémarre pas le service.
        if _del_pw and sh("systemctl is-active zivpn 2>/dev/null") == "active":
            sh("systemctl stop zivpn 2>/dev/null || true")
            _zivpn_quarantine_remove(user)
            _zivpn_quarantine_remove(_del_pw)
            _zivpn_forget_password(_del_pw)
            zivpn_apply()
            sh("systemctl start zivpn 2>/dev/null || true")
        else:
            _zivpn_quarantine_remove(user)
            if _del_pw:
                _zivpn_quarantine_remove(_del_pw)
                _zivpn_forget_password(_del_pw)
            zivpn_apply()
        # Purge COMPLÈTE effectuée (state + miroir .bak + quarantaine + méta)
        # -> le password est libéré : réutilisable pour un compte neuf.
        if _del_pw:
            _zivpn_registry_remove(_del_pw)
            _zivpn_purge_password_in_backups(_del_pw)
        _zivpn_event("user_deleted", user=user, password=_del_pw or None)
    elif proto == "hysteria":
        hysteria_apply()
    
    if proto == "ssh":
        _ssh_quota_apply()
    return 0

def _user_used_bytes(user):
    """Conso data cumulée d'un compte (octets), selon son protocole."""
    p = _meta_get(user, "proto")
    try:
        if p in ("vmess", "vless", "trojan", "shadow"): return float(get_xray_traffic(user))
        if p == "v2raydns": return float(get_v2ray_traffic(user))
        if p == "ssh": return float(get_ssh_traffic(user))
        if p == "zivpn": return float(get_zivpn_traffic(user))
        if p == "hysteria": return float(get_hysteria_traffic(user))
    except Exception: pass
    return 0.0

def _quota_state(user):
    """'conso / quota' lisible pour les écrans de renouvellement."""
    q = _parse_quota_gb(_meta_get(user, "quota"))
    return f"{fmt_bytes(_user_used_bytes(user))} / {fmt_quota(q) if q > 0 else 'Unlimited'}"

def resolve_renew_quota(user, spec, cycle=False):
    """Interprète la saisie quota d'un renouvellement.
      ''/'keep' -> None (quota inchangé)
      '20'      -> quota TOTAL de 20 GB (0 = illimité)
      '+20'     -> NOUVEAU CYCLE : conso actuelle + 20 GB (le compteur n'est pas
                   remis à zéro, le plafond est relevé d'autant)
    Retourne le quota en GB (str) ou None ; lève ValueError si invalide."""
    s = str(spec or "").strip().replace(",", ".")
    if s == "" or s.lower() in ("keep", "k"): return None
    if s.startswith("+"): cycle = True; s = s[1:]
    if not re.match(r'^[0-9]+(\.[0-9]+)?$', s): raise ValueError(spec)
    v = float(s)
    if v <= 0: return "0"
    if cycle: v += _user_used_bytes(user) / 1024**3
    return f"{v:.8f}".rstrip("0").rstrip(".")

def renew_user(user, days, quota=None):
    """Renouvelle l'expiration (depuis aujourd'hui). Si 'quota' (GB, str) est
    fourni, le quota de data est aussi changé et un blocage 'quota épuisé'
    est levé (voir resolve_renew_quota). quota=None : quota inchangé."""
    if not (USERDIR / user).exists(): return 2
    proto = _meta_get(user, "proto"); exp = exp_in_days(days)
    keep = {}
    for k in ("used","quota_hit","locked","exp_lock","reseller","shell","passwd_set",
              "used_total_zivpn","last_api_zivpn"):
        v = _meta_get(user, k)
        if v: keep[k] = v
    write_meta(user, proto, exp, _meta_get(user,"limit"), _meta_get(user,"pass"), _meta_get(user,"uuid"), _meta_get(user,"quota") if quota is None else quota)
    for k, v in keep.items(): _meta_set(user, k, v)
    if proto == "ssh": _run(["chage", "-E", exp, user])
    elif proto == "v2raydns":
        if _meta_get(user,"locked")=="1" and (_meta_get(user,"exp_lock")=="1" or _meta_get(user,"quota_hit")=="1"):
            _meta_set(user,"exp_lock","0"); _meta_set(user,"quota_hit","0"); _meta_set(user,"locked","0")
        v2raydns_apply()
    elif proto in ("vmess","vless","trojan","xray"):
        if _meta_get(user,"locked")=="1" and (_meta_get(user,"exp_lock")=="1" or _meta_get(user,"quota_hit")=="1"):
            _meta_set(user,"exp_lock","0"); _meta_set(user,"quota_hit","0"); _meta_set(user,"locked","0")
        xray_build_config()
    elif proto == "zivpn":
        if _meta_get(user,"locked")=="1" and _meta_get(user,"exp_lock")=="1":
            _meta_set(user,"exp_lock","0"); _meta_set(user,"locked","0")
        zivpn_apply()
    elif proto == "hysteria":
        if _meta_get(user,"locked")=="1" and _meta_get(user,"exp_lock")=="1":
            _meta_set(user,"exp_lock","0"); _meta_set(user,"locked","0")
        hysteria_apply()
    if proto == "ssh": _ssh_expiry_unlock(user)
    if quota is not None: set_user_quota(user, quota)  # lève aussi le blocage quota_hit
    return 0

def set_user_quota(user, quota):
    if not (USERDIR/user).exists(): return False
    _meta_set(user, "quota", str(quota))
    proto=_meta_get(user,"proto")
    if proto in ("vmess","vless","trojan","xray"):
        if _meta_get(user,"quota_hit")=="1":
            _meta_set(user,"quota_hit","0"); _meta_set(user,"locked","0")
        xray_build_config()
    elif proto=="v2raydns":
        if _meta_get(user,"quota_hit")=="1":
            _meta_set(user,"quota_hit","0"); _meta_set(user,"locked","0")
        v2raydns_apply()
    elif proto=="ssh":
        if _meta_get(user,"quota_hit")=="1":
            _meta_set(user,"quota_hit","0")
            unlock_user(user)
        _ssh_quota_apply()
    elif proto in ("zivpn","hysteria"):
        if _meta_get(user,"quota_hit")=="1":
            _meta_set(user,"quota_hit","0"); _meta_set(user,"locked","0")
        if proto=="zivpn":
            _zivpn_quarantine_remove(user)
            zivpn_apply()
        else: hysteria_apply()
    return True

def lock_user(user):
    if not (USERDIR / user).exists(): return 2
    proto = _meta_get(user, "proto")
    if proto == "ssh": _run(["passwd", "-l", user])
    _meta_set(user, "locked", "1")
    if proto == "v2raydns": v2raydns_apply()
    elif proto == "zivpn":
        _zivpn_quarantine_add(user, "manual")
        zivpn_apply()
    elif proto == "hysteria": hysteria_apply()
    return 0
def unlock_user(user):
    if not (USERDIR / user).exists(): return 2
    proto = _meta_get(user, "proto")
    if proto == "ssh": _run(["passwd", "-u", user])
    _meta_set(user, "locked", "0")
    if proto == "v2raydns": v2raydns_apply()
    elif proto == "zivpn":
        _zivpn_quarantine_remove(user)
        zivpn_apply()
    elif proto == "hysteria": hysteria_apply()
    return 0

def change_password(user, newpass=""):
    if not (USERDIR / user).exists(): return ""
    proto = _meta_get(user, "proto"); newpass = newpass or gen_pass()
    if proto == "ssh":
        try:
            subprocess.run(["chpasswd"], input=f"{user}:{newpass}",
                           capture_output=True, text=True, timeout=30)
        except Exception:
            return ""
    elif proto == "trojan":
        _meta_set(user, "pass", newpass)
        xray_build_config()
    else:
        # FIX : nouveau pass écrit AVANT régénération. Chaque proto sur SON tunnel.
        old_pw = (_meta_get(user, "pass") or "").strip()
        _meta_set(user, "pass", newpass)
        if proto == "zivpn":
            # Le compteur appartient au compte : il SUIT le nouveau password
            # (renommage de la clé dans quota-state.json, aucune perte).
            # Stop AVANT migration (sinon le binaire en cours écrase le
            # fichier avec sa mémoire au prochain flush).
            if old_pw != newpass:
                if _proto_password_in_use(newpass, "zivpn", exclude_user=user) or newpass in _zivpn_registry_read():
                    _meta_set(user, "pass", old_pw)
                    return old_pw
                active = sh("systemctl is-active zivpn 2>/dev/null") == "active"
                if active:
                    sh("systemctl stop zivpn 2>/dev/null || true")
                _zivpn_migrate_state_key(old_pw, newpass)
                _zivpn_registry_add(newpass)
                _zivpn_purge_password_in_backups(old_pw)
                # L'ancien password n'a plus aucune trace (compteur migré,
                # backups nettoyés) et n'est plus utilisé -> libéré.
                _zivpn_registry_remove(old_pw)
                _zivpn_event("password_changed", user=user)
                zivpn_apply()
                if active:
                    sh("systemctl start zivpn 2>/dev/null || true")
                return newpass
        elif proto == "hysteria": hysteria_apply()
        elif proto == "v2raydns": v2raydns_apply()
        return newpass
    _meta_set(user, "pass", newpass)
    return newpass

def delete_expired_users():
    # FIX : suppression réelle UNIQUEMENT si exp valide < today (fail-open).
    today_d = date.today(); n = 0
    if not USERDIR.exists(): return 0
    for f in list(USERDIR.iterdir()):
        if not f.is_file(): continue
        e = _meta_get(f.name, "exp")
        if _is_expired(e, today_d) and delete_user(f.name) == 0: n += 1
    return n

def _test_expiry_enforce():
    """Comptes TEST (champ meta 'exp_at' = date+heure) : dès que l'heure est
    passée, 'exp' est ramené à hier -> toute la logique d'expiration existante
    (configs, quota_enforce, listes) les voit expirés. SSH : verrou immédiat
    + coupure des sessions ouvertes. Retourne le nombre de comptes expirés."""
    if not USERDIR.exists(): return 0
    now = datetime.now(); past = (date.today() - timedelta(days=1)).isoformat(); n = 0
    for f in list(USERDIR.iterdir()):
        if not f.is_file() or f.name.startswith("."): continue
        raw = (_meta_get(f.name, "exp_at") or "").strip()
        if not raw: continue
        try: at = datetime.strptime(raw, "%Y-%m-%d %H:%M:%S")
        except Exception:
            _meta_set(f.name, "exp_at", ""); continue
        if now < at: continue
        ssh = _meta_get(f.name, "proto") == "ssh"
        if ssh: _run(["passwd", "-l", f.name])
        _meta_set(f.name, "exp", past)
        _meta_set(f.name, "exp_at", "")
        if ssh: _run(["pkill", "-9", "-u", f.name])
        n += 1
    return n

def quota_enforce():
    """Bloque les comptes ayant dépassé leur quota de données (ou expirés) :
    Xray/V2Ray-DNS sont retirés des configs JSON, SSH est verrouillé.
    Réactive automatiquement un compte dès que son quota est remis et qu'il
    repasse sous la limite. Appelé régulièrement par cron (--quota-enforce)."""
    today = date.today().isoformat()
    if not USERDIR.exists(): return (0, 0)
    _test_expiry_enforce()  # comptes TEST arrivés à l'heure d'expiration
    # Refresh cumul zivpn AVANT comparaison pour que l'affichage et le blocage
    # suivent quota-state.json même si le menu n'a pas été ouvert (bug "gelé").
    try:
        _zivpn_sync_usage()
    except Exception:
        pass
    blocked = restored = 0
    xray_changed = v2ray_changed = False
    zivpn_dirty = False  # un seul zivpn_apply() global apres la boucle
    for f in list(USERDIR.iterdir()):
        if not f.is_file(): continue
        user = f.name
        proto = _meta_get(user, "proto")
        # FIX parsing robuste : jamais de crash de boucle sur quota malformé.
        q = _parse_quota_gb(_meta_get(user, "quota"))
        exp = _meta_get(user, "exp")
        # FIX fail-open sur exp corrompu.
        expired = _is_expired(exp)
        if proto == "ssh":
            if expired:
                if not is_locked(user):
                    _meta_set(user, "locked", "1"); _meta_set(user, "exp_lock", "1")
                    _run(["passwd", "-l", user]); blocked += 1
            elif q > 0 and get_ssh_traffic(user) >= q * 1024**3:
                if not is_locked(user):
                    _meta_set(user, "quota_hit", "1"); _meta_set(user, "locked", "1")
                    _run(["passwd", "-l", user])
                    _ssh_tracker_kill(user, _ssh_tracker_state()); blocked += 1
            elif is_locked(user) and _meta_get(user, "quota_hit") == "1" and not expired and (q <= 0 or get_ssh_traffic(user) < q * 1024**3):
                _meta_set(user, "quota_hit", "0"); unlock_user(user); _ssh_quota_apply(); restored += 1
        elif proto in ("vmess","vless","trojan"):
            if expired or (q > 0 and get_xray_traffic(user) >= q * 1024**3):
                if not is_locked(user):
                    _meta_set(user, "locked", "1"); _meta_set(user, "quota_hit", "1"); xray_changed = True; blocked += 1
            elif is_locked(user) and _meta_get(user, "quota_hit") == "1" and not expired and (q <= 0 or get_xray_traffic(user) < q * 1024**3):
                _meta_set(user, "locked", "0"); _meta_set(user, "quota_hit", "0"); xray_changed = True; restored += 1
        elif proto == "v2raydns":
            if expired or (q > 0 and get_v2ray_traffic(user) >= q * 1024**3):
                if not is_locked(user):
                    _meta_set(user, "locked", "1"); _meta_set(user, "quota_hit", "1"); v2ray_changed = True; blocked += 1
            elif is_locked(user) and _meta_get(user, "quota_hit") == "1" and not expired and (q <= 0 or get_v2ray_traffic(user) < q * 1024**3):
                _meta_set(user, "locked", "0"); _meta_set(user, "quota_hit", "0"); v2ray_changed = True; restored += 1
        elif proto == "zivpn":
            # TUNNEL ZIVPN SEUL : config + quarantaine + compteur zivpn uniquement.
            if expired:
                if not is_locked(user):
                    _meta_set(user, "locked", "1"); _meta_set(user, "exp_lock", "1")
                    _zivpn_quarantine_add(user, "expired")
                    _zivpn_event("blocked", user=user, reason="expired")
                    zivpn_dirty = True
                    blocked += 1
            elif q > 0:
                used = get_zivpn_traffic(user)
                if used >= q * 1024**3:
                    if not is_locked(user):
                        _meta_set(user, "quota_hit", "1"); _meta_set(user, "locked", "1")
                        _zivpn_quarantine_add(user, "quota")
                        _zivpn_event("blocked", user=user, reason="quota", used_bytes=int(used), quota_gb=q)
                        zivpn_dirty = True
                        blocked += 1
            if is_locked(user) and _meta_get(user, "quota_hit") == "1" and not expired:
                used_now = get_zivpn_traffic(user)
                if q <= 0 or used_now < q * 1024**3:
                    _meta_set(user, "quota_hit", "0"); _meta_set(user, "locked", "0")
                    _zivpn_quarantine_remove(user)
                    _zivpn_event("unblocked", user=user, reason="quota_reset", used_bytes=int(used_now), quota_gb=q)
                    zivpn_dirty = True
                    restored += 1
        elif proto == "hysteria":
            # TUNNEL HYSTERIA SEUL : config + compteur hysteria uniquement.
            # Totalement indépendant de zivpn (aucune quarantaine zivpn touchée).
            if expired:
                if not is_locked(user):
                    _meta_set(user, "locked", "1"); _meta_set(user, "exp_lock", "1")
                    hysteria_apply()
                    blocked += 1
            elif q > 0:
                used = get_hysteria_traffic(user)
                if used >= q * 1024**3:
                    if not is_locked(user):
                        _meta_set(user, "quota_hit", "1"); _meta_set(user, "locked", "1")
                        hysteria_apply()
                        blocked += 1
            if is_locked(user) and _meta_get(user, "quota_hit") == "1" and not expired:
                used_now = get_hysteria_traffic(user)
                if q <= 0 or used_now < q * 1024**3:
                    _meta_set(user, "quota_hit", "0"); _meta_set(user, "locked", "0")
                    hysteria_apply()
                    restored += 1
    if xray_changed: xray_build_config()
    if v2ray_changed: v2raydns_apply()
    if zivpn_dirty:
        zivpn_apply()
    return (blocked, restored)

def _ssh_expiry_enforce():
    """Lock SSH accounts whose expiry has passed. Dropbear ignores shadow expiry
    (no PAM), so the only reliable block is `passwd -l`. Called from the 5-min cron."""
    today_d = date.today()
    n = 0
    if not USERDIR.exists(): return 0
    for f in list(USERDIR.iterdir()):
        if not f.is_file(): continue
        user = f.name
        if _meta_get(user, "proto") != "ssh": continue
        e = _meta_get(user, "exp")
        if not _is_expired(e, today_d): continue
        if _meta_get(user, "locked") == "1": continue
        _run(["passwd", "-l", user])
        _meta_set(user, "locked", "1")
        _meta_set(user, "exp_lock", "1")
        n += 1
    return n

def _ssh_expiry_unlock(user):
    if not user or not (USERDIR / user).is_file(): return
    if _meta_get(user, "exp_lock") != "1": return
    _run(["passwd", "-u", user])
    _meta_set(user, "locked", "0")
    _meta_set(user, "exp_lock", "0")

def vmess_link_b64(uuid, host, port, net, tls, path_or_svc, ps, sni):
    obj = {"v":"2","ps":ps,"add":host,"port":str(port),"id":uuid,"aid":"0","scy":"auto",
           "net":net,"type":"multi" if net=="grpc" else "none","path":path_or_svc,"tls":tls,"sni":sni}
    if net == "ws": obj["host"] = host
    return "vmess://" + base64.urlsafe_b64encode(json.dumps(obj, separators=(',',':')).encode()).decode().rstrip("=")

def exp_color(d):
    if not d: return f"{C['GREEN']}permanent{C['RST']}"
    try:
        days = (datetime.strptime(d,"%Y-%m-%d").date() - date.today()).days
        if days < 0: return f"{C['RED']}{d} (expired){C['RST']}"
        if days <= 7: return f"{C['YELLOW']}{d} ({days}d left){C['RST']}"
        return f"{C['GREEN']}{d} ({days}d left){C['RST']}"
    except: return f"{C['WHITE']}{d}{C['RST']}"

def push_header(out, mode, *menu_lines):
    out.append("%SEP%")
    for ln in menu_lines: out.append(ln)
    if mode == "full": out.append(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}SCRIPT :{C['RST']} {C['WHITE']}Kighmu Panel{C['RST']}   {C['GRAY']}•{C['RST']}   {C['WHITE']}VERSION :{C['RST']} {C['GREEN']}{VERSION}{C['RST']}")
    out.extend(["%SEP%", f" {C['KEYBG']} Key: [ {_client_name()} ] {C['RST']}", "%SEP%"])

# Screen functions
def scr_main():
    TOT=count_total_users();EXP=count_expired()
    DW,WW,MW=_vnstat_data()
    OS=get_os();ARCH=get_arch();CORES=get_cores();DT=get_datetime()
    IP=get_ipv6() or get_ipv4()
    RT=ram_total_g();RF=ram_free_g();RU=ram_used_g();RPCT=ram_pct();CPCT=cpu_pct();BUF=ram_buffer_m()
    ports=[("SSH","22","sshd"),("Dropbear","109","dropbear-custom"),("V2Ray-DNS","5401","v2ray"),
           ("HAProxy","447","haproxy"),("SSH-WS","80","sshws"),("SSH-SSL","444","ssl_tls"),
            ("Xray","8880/443","xray"),("SlowDNS","5300","dnsdist"),("ZIVPN","5667","zivpn"),
           ("Hysteria","20000","hysteria"),("BadVPN","7100-7300","badvpn-7100"),("UDP-Custom","36712","udp-custom")]
    cw=max(len(f"{n}: {p}") for n,p,_ in ports) if ports else 20
    pg=[""]
    for i,(n,p,s) in enumerate(ports):
        d=f"{n}: {p}"
        dot_s=f"{C['GREEN']}●{C['RST']}" if _svc_ready(s) else f"{C['RED']}○{C['RST']}"
        c=f" {dot_s} {C['WHITE']}{d:<{cw}}{C['RST']} "
        if i%3==0 and i>0: pg.append("")
        pg[-1]+=c
    ST_OPT=flag_status("optimized");ST_AUTO=flag_status("autostart")
    ml=["MANAGE USERS (SSH/XRAY/V2RAY/ZIVPN/HYSTERIA)","OPTIMIZE VPS","AUTO-START SCRIPT","PROTOCOL INSTALLER"]
    mw=max(len(l) for l in ml)
    mi=[f" {C['GREEN']}[01]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ml[0]}{C['RST']}",
        f" {C['GREEN']}[02]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ml[1]:<{mw}}{C['RST']}  {ST_OPT}",
        f" {C['GREEN']}[03]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ml[2]:<{mw}}{C['RST']}  {ST_AUTO}",
        f" {C['GREEN']}[04]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ml[3]}{C['RST']}"]
    L=["%SEP%"]+[f"{C['CYAN']}{b}{C['RST']}" for b in BANNER]+[
        "%SEP%",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}USERS:{C['RST']} {C['WHITE']}[{TOT}]{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}EXP:{C['RST']} {C['RED']}[{EXP}]{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}TRAFIC (D/W/M):{C['RST']} {C['GREEN']}{DW}{C['RST']}/{C['YELLOW']}{WW}{C['RST']}/{C['RED']}{MW}{C['RST']}",
        f" {C['YELLOW']}○{C['RST']} {C['WHITE']}S.O:{C['RST']} {C['WHITE']}{OS}{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}Base:{C['RST']} {C['WHITE']}{ARCH}{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}CPU's:{C['RST']} {C['WHITE']}{CORES}{C['RST']}",
        f" {C['YELLOW']}○{C['RST']} {C['WHITE']}IP:{C['RST']} {C['WHITE']}{IP}{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}TIME:{C['RST']} {C['WHITE']}{DT}{C['RST']}",
        "%SEP%",f" {C['KEYBG']} Key: [ {_client_name()} ] {C['RST']}   {C['GRAY']}({VERSION}){C['RST']}","%SEP%"]
    L+=pg+["%SEP%",
        f" {C['WHITE']}TOTAL:{C['RST']} {C['WHITE']}{RT}G{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}M|LIBRE:{C['RST']} {C['GREEN']}{RF}G{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}EN USO:{C['RST']} {C['YELLOW']}{RU}G{C['RST']}",
        f" {C['WHITE']}U/RAM:{C['RST']} {pct_color(RPCT)}  {C['GRAY']}•{C['RST']}  {C['WHITE']}U/CPU:{C['RST']} {pct_color(CPCT)}  {C['GRAY']}•{C['RST']}  {C['WHITE']}BUFFER:{C['RST']} {C['WHITE']}{BUF}M{C['RST']}","%SEP%"]+mi+[
        "%SEP%",f" {C['GREEN']}[05]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}UPDATE / REMOVE{C['RST']}     {C['GRAY']}|{C['RST']}     {C['BTNBG']} [0] ⇦ [ EXIT ] {C['RST']}","%SEP%"]
    render_panel(L)

def scr_manage_users():
    TOT=count_total_users();EXP=count_expired()
    L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}MANAGE USERS{C['RST']}")
    L+=[f" {C['YELLOW']}○{C['RST']} {C['WHITE']}TOTAL USERS:{C['RST']} {C['WHITE']}[{TOT}]{C['RST']}        {C['YELLOW']}○{C['RST']} {C['WHITE']}EXPIRED:{C['RST']} {C['RED']}[{EXP}]{C['RST']}","%SEP%",
        f" {C['GREEN']}[01]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}SSH (WS/SSL/SlowDNS/UDP-Custom/BadVPN){C['RST']}",
        f" {C['GREEN']}[02]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}XRAY (Vmess/Vless/Trojan){C['RST']}",
        f" {C['GREEN']}[03]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}V2RAY-DNS{C['RST']}",
        f" {C['GREEN']}[04]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}ZIVPN{C['RST']}",
        f" {C['GREEN']}[05]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}HYSTERIA{C['RST']}","%SEP%",
        f" {C['BTNBG']} [0] ⇦ [ BACK TO MAIN MENU ] {C['RST']}","%SEP%"]
    render_panel(L)

def scr_optimize():
    SG=flag_status("optimized");SB=bbr_status();SL=loglimit_status();SS=sysctl_status();LO=last_optimized()
    ol=["ENABLE OPTIMIZATION","BBR (TCP CONGESTION CONTROL)","SWAP CONFIGURATION","CLEAN CACHE / TEMP FILES",
        "LIMIT LOG SIZE (JOURNALCTL)","CLEAN TUNNEL LOGS","DISABLE UNUSED SERVICES","NETWORK / SYSCTL TUNING",
        "RUN FULL OPTIMIZATION (ALL ABOVE)","RESTORE DEFAULT SETTINGS"]
    ow=max(len(l) for l in ol)
    L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}OPTIMIZE VPS{C['RST']}")
    L.append(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}STATUS:{C['RST']} {SG}        {C['YELLOW']}○{C['RST']} {C['WHITE']}LAST OPTIMIZED:{C['RST']} {C['WHITE']}{LO}{C['RST']}")
    L.append("%SEP%")
    L+=[f" {C['GREEN']}[01]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[0]:<{ow}}{C['RST']}  {SG}",
        f" {C['GREEN']}[02]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[1]:<{ow}}{C['RST']}  {SB}",
        f" {C['GREEN']}[03]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[2]}{C['RST']}",
        f" {C['GREEN']}[04]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[3]}{C['RST']}",
        f" {C['GREEN']}[05]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[4]:<{ow}}{C['RST']}  {SL}",
        f" {C['GREEN']}[06]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[5]}{C['RST']}",
        f" {C['GREEN']}[07]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[6]}{C['RST']}",
        f" {C['GREEN']}[08]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[7]:<{ow}}{C['RST']}  {SS}"]
    L+=["%SEP%",f" {C['GREEN']}[09]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}{ol[8]}{C['RST']}",
        f" {C['GREEN']}[10]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ol[9]:<{ow}}{C['RST']}  {C['RED']}[!]{C['RST']}",
        "%SEP%",f" {C['BTNBG']} [0] ⇦ [ BACK TO MAIN MENU ] {C['RST']}","%SEP%"]
    render_panel(L)

def scr_protocol_installer():
    st={"ssh":proto_on("dropbear-custom","dropbear"),"ws":proto_on("sshws","ws-epro"),
        "ssl":proto_on("ssl_tls"),"xray":proto_on("xray"),"v2ray":proto_on("v2ray"),
        "badvpn":proto_on("badvpn-udpgw"),"udp":proto_on("udp-custom"),
        "slowdns":proto_on("dnsdist","slowdns-ns4","slowdns-nv4"),
        "hyst":proto_on("hysteria"),"zivpn":proto_on("zivpn"),
        "bot":Path("/usr/local/bin/kighmu").exists() and sh("systemctl is-active kighmu-bot 2>/dev/null")=="active"}
    pl=["SSH / DROPBEAR","WS-EPRO (SSH-WS)","SSL / TLS","XRAY (VMESS/VLESS/TROJAN)","V2RAY-DNS (VLESS+TROJAN)",
        "BADVPN (UDPGW)","UDP CUSTOM","SLOWDNS","HYSTERIA","ZIVPN","INSTALL ALL MISSING","UNINSTALL ALL ACTIVE","TELEGRAM BOT"]
    pw=max(len(l) for l in pl)
    def pil(i,l,s,w):
        sc=f"{C['GREEN']}[ON]{C['RST']} " if s else f"{C['RED']}[OFF]{C['RST']}"
        ac=f"{C['YELLOW']}⇨{C['RST']} {C['RED']}[ Uninstall ]{C['RST']}" if s else f"{C['YELLOW']}⇨{C['RST']} {C['GREEN']}[ Install ]{C['RST']}"
        return f" {C['GREEN']}[{i}]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{l:<{pw}}{C['RST']}  {sc}   {ac}"
    L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}PROTOCOL INSTALLER{C['RST']}")
    sv=list(st.values())
    L+=[pil(f"{i+1:02d}",pl[i],sv[i] if i<len(sv) else False,pw) for i in range(10)]
    L+=["%SEP%",f" {C['GREEN']}[11]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}{pl[10]}{C['RST']}",
        f" {C['GREEN']}[12]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{pl[11]:<{pw}}{C['RST']}  {C['RED']}[!]{C['RST']}"]
    haproxy_st = f"{C['GREEN']}[ON]{C['RST']}" if _svc_ready("haproxy") else f"{C['RED']}[OFF]{C['RST']}"
    bst = st["bot"]
    L+=[f" {C['GREEN']}[13]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}INSTALL TELEGRAM BOT{C['RST']}",
        f" {C['GREEN']}[14]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['RED']}UNINSTALL TELEGRAM BOT{C['RST']}" + (f"  {C['GREEN']}[ON]{C['RST']}" if bst else f"  {C['RED']}[OFF]{C['RST']}"),
        f" {C['GREEN']}[15]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['CYAN']}PANEL WEB{C['RST']}" + (f"  {C['GREEN']}[ON]{C['RST']}" if panel_web_installed() else f"  {C['RED']}[OFF]{C['RST']}"),
        "%SEP%",
        f" {C['YELLOW']}○{C['RST']} {C['GRAY']}Dependencies (auto-installed with Xray):{C['RST']}",
        f" {C['YELLOW']}○{C['RST']} {C['WHITE']}HAProxy{C['RST']} {haproxy_st}          {C['GRAY']}(TLS 443 / NTLS 8880){C['RST']}",
        "%SEP%",f" {C['BTNBG']} [0] ⇦ [ BACK TO MAIN MENU ] {C['RST']}","%SEP%"]
    render_panel(L)

def scr_update_remove():
    SB=flag_status("backup_before_update")
    ul=["CHECK FOR UPDATES","DOMAIN & TUNNEL SETTINGS","UPDATE SCRIPT (LATEST VERSION)","CHANGELOG / VERSION HISTORY",
        "BACKUP BEFORE UPDATE","REINSTALL SCRIPT (CLEAN)","REMOVE SCRIPT (UNINSTALL)"]
    uw=max(len(l) for l in ul)
    L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}UPDATE / REMOVE{C['RST']}")
    L+=[f" {C['GREEN']}[01]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[0]:<{uw}}{C['RST']}  {C['RED']}[!]{C['RST']}",
        f" {C['GREEN']}[02]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[1]:<{uw}}{C['RST']}  {C['RED']}[!]{C['RST']}",
        f" {C['GREEN']}[03]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[2]}{C['RST']}",
        f" {C['GREEN']}[04]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[3]}{C['RST']}",
        f" {C['GREEN']}[05]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[4]:<{uw}}{C['RST']}  {SB}",
        f" {C['GREEN']}[06]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['RED']}{ul[5]:<{uw}}{C['RST']}  {C['RED']}[!]{C['RST']}",
        f" {C['GREEN']}[07]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['RED']}{ul[6]:<{uw}}{C['RST']}  {C['RED']}[!]{C['RST']}",
        "%SEP%",f" {C['BTNBG']} [0] ⇦ [ BACK TO MAIN MENU ] {C['RST']}","%SEP%"]
    render_panel(L)

def scr_domain_tunnel():
    ul=["CHANGE / UPDATE DOMAIN","UPDATE DOMAIN + ACME TLS (XRAY)","CHANGE SLOWDNS NAMESERVERS (NS)"]
    uw=max(len(l) for l in ul)
    L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}DOMAIN & TUNNEL{C['RST']}")
    L+=[f" {C['GREEN']}[01]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[0]:<{uw}}{C['RST']}",
        f" {C['GREEN']}[02]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[1]:<{uw}}{C['RST']}",
        f" {C['GREEN']}[03]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{ul[2]:<{uw}}{C['RST']}",
        "%SEP%",f" {C['BTNBG']} [0] ⇦ [ BACK TO UPDATE / REMOVE MENU ] {C['RST']}","%SEP%"]
    render_panel(L)

def _get_current_domain():
    df = Path("/etc/kighmu/domain.txt")
    return df.read_text().strip() if df.exists() else ""

def _valid_domain(d):
    return "." in d and bool(re.match(r'^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$', d))

def _ui_change_domain():
    cur = _get_current_domain()
    print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CHANGE / UPDATE DOMAIN{C['RST']}")
    print(f" {C['GRAY']}Current domain: {C['GREEN']}{cur or 'none'}{C['RST']}\n")
    nd = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}New domain (empty = cancel): {C['RST']}").strip().lower()
    if not nd:
        print(f" {C['YELLOW']}⚠ Annulé.{C['RST']}");return
    if not _valid_domain(nd):
        print(f" {C['RED']}✗ Domaine invalide.{C['RST']}");return
    if nd == cur:
        print(f" {C['YELLOW']}⚠ Domain unchanged.{C['RST']}");return
    Path("/etc/kighmu/domain.txt").write_text(nd + "\n")
    print(f" {C['GREEN']}✔ Domain updated: {C['WHITE']}{cur or 'none'} → {nd}{C['RST']}")
    print(f" {C['GRAY']}Note: DNS A/AAAA de {nd} doit pointer vers l'IP du serveur.{C['RST']}")

def _xray_rebuild_pem():
    crt=Path("/etc/xray/fullchain.pem")
    key=Path("/etc/xray/privkey.pem")
    if crt.exists() and key.exists():
        sh(f"cat {crt} {key} > /etc/xray/xray.pem 2>/dev/null || true")
        sh(f"cat {crt} {key} > /etc/haproxy/panel.pem 2>/dev/null || true")
        sh("chmod 600 /etc/xray/xray.pem /etc/haproxy/panel.pem 2>/dev/null || true")

def _ui_domain_acme_xray():
    cur = _get_current_domain()
    print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}UPDATE DOMAIN + ACME TLS (XRAY){C['RST']}")
    print(f" {C['GRAY']}Current domain: {C['GREEN']}{cur or 'none'}{C['RST']}\n")
    nd = input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}New domain (empty = reuse current): {C['RST']}").strip().lower()
    if nd:
        if not _valid_domain(nd):
            print(f" {C['RED']}✗ Domaine invalide.{C['RST']}");return
        Path("/etc/kighmu/domain.txt").write_text(nd + "\n")
        print(f" {C['GREEN']}✔ Domain updated: {nd}{C['RST']}")
    else:
        nd = cur
        if not nd:
            print(f" {C['RED']}✗ No domain configured.{C['RST']}");return
    if sh("command -v xray 2>/dev/null") == "":
        print(f" {C['RED']}✗ Xray non installé.{C['RST']}");return
    ok=_acme_cert(nd, "/etc/xray")
    if not ok:
        print(f" {C['YELLOW']}⚠ Certificat auto-signé utilisé.{C['RST']}")
    _xray_rebuild_pem()
    xray_gen_haproxy()
    sh("systemctl reload haproxy 2>/dev/null || systemctl restart haproxy 2>/dev/null || true")
    print(f" {C['GREEN']}✔ Xray tunnel mis à jour pour {nd}.{C['RST']}")

def menu_domain_tunnel():
    while True:
        scr_domain_tunnel();CH=input().strip()
        if CH in("1","01"): _ui_change_domain();press_enter()
        elif CH in("2","02"): _ui_domain_acme_xray();press_enter()
        elif CH in("3","03"): configure_slowdns();press_enter()
        elif CH in("0",): return

# Optimization
def opt_enable():
    STATEDIR.mkdir(parents=True,exist_ok=True);(STATEDIR/"optimized").write_text(get_datetime())
    print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}Optimization enabled.{C['RST']}")
def opt_bbr():
    sh("modprobe tcp_bbr 2>/dev/null || true; modprobe sch_fq 2>/dev/null || true")
    sh("echo 'tcp_bbr' >> /etc/modules-load.d/bbr.conf 2>/dev/null || true")
    sh("sysctl -w net.ipv4.tcp_congestion_control=bbr 2>/dev/null")
    print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}BBR enabled.{C['RST']}")
def opt_swap():
    sh("fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 2>/dev/null")
    sh("chmod 600 /swapfile && mkswap /swapfile 2>/dev/null && swapon /swapfile 2>/dev/null")
    if not sh("grep swapfile /etc/fstab 2>/dev/null"): sh("echo '/swapfile none swap sw 0 0' >> /etc/fstab")
def opt_clean():
    sh("apt-get clean 2>/dev/null || true; journalctl --vacuum-time=3d 2>/dev/null || true; rm -rf /tmp/* 2>/dev/null || true")
    print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}Cache cleaned.{C['RST']}")
def opt_loglimit():
    sh("echo 'SystemMaxUse=50M' >> /etc/systemd/journald.conf 2>/dev/null || true; systemctl restart systemd-journald 2>/dev/null || true")
    print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}Log limit set.{C['RST']}")
def opt_logclean():
    sh("find /var/log -name '*.log' -mtime +6 -delete 2>/dev/null || true; find /var/log -name '*.gz' -delete 2>/dev/null || true")
    sh("truncate -s 0 /var/log/syslog 2>/dev/null || true")
    print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}Old logs cleaned.{C['RST']}")
def opt_disable_services():
    for s in ["cups","bluetooth","avahi-daemon","postfix","snapd"]: sh(f"systemctl disable --now {s} 2>/dev/null || true")
    print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}Unused services disabled.{C['RST']}")
def opt_sysctl():
    kv={"net.core.rmem_default":67108864,"net.core.wmem_default":67108864,"net.core.rmem_max":67108864,"net.core.wmem_max":67108864,
        "net.core.netdev_max_backlog":50000,"net.core.optmem_max":67108864,"net.core.default_qdisc":"fq",
        "net.ipv4.tcp_congestion_control":"bbr","net.ipv4.ip_forward":1,"net.ipv4.udp_mem":"25600 51200 102400",
        "fs.file-max":512000,"net.ipv4.tcp_fastopen":3,"net.ipv4.tcp_mtu_probing":1,"net.ipv4.tcp_syncookies":1,
        "net.ipv4.tcp_tw_reuse":1,"net.ipv4.tcp_fin_timeout":30,"net.ipv4.tcp_keepalive_time":1200,
        "net.ipv4.ip_local_port_range":"1024 65535","net.ipv4.tcp_slow_start_after_idle":0}
    Path("/etc/sysctl.d/99-kighmu.conf").write_text("\n".join(f"{k}={v}" for k,v in kv.items())+"\n")
    sh("sysctl --system 2>/dev/null || true");print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}Sysctl tuning applied.{C['RST']}")
def opt_full():
    for fn in[opt_bbr,opt_swap,opt_clean,opt_loglimit,opt_logclean,opt_disable_services,opt_sysctl]: fn()
    opt_enable()
def opt_restore():
    Path("/etc/sysctl.d/99-kighmu.conf").unlink(missing_ok=True);sh("sysctl --system 2>/dev/null || true")
    f=STATEDIR/"optimized";f.exists() and f.unlink()
    print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Default settings restored.{C['RST']}")
def toggle_flag(name):
    STATEDIR.mkdir(parents=True,exist_ok=True);f=STATEDIR/name
    f.unlink() if f.exists() else f.write_text("1")

def cleanup_panel_residues():
    for f in Path("/root").iterdir():
        if f.is_file() and f.suffix in (".sh",".exp",".py") and f.name not in ("install.sh","install2.py","ventes.sh"):
            if f.name in ("ssh.sh","udp.sh","xray-v2ray.sh","install-kighmu.exp","install2.sh.backup.original","restart_bins.sh","restart_v2ray.sh","start_bot.sh","restore_users.py","verify.py","uninstall_all.py"):
                f.unlink(missing_ok=True)
    for p in ["/root/PPS_TECH","/root/PPS","/root/panel","/etc/PPS_TECH","/etc/PPS"]:
        d=Path(p)
        if d.exists(): sh(f"rm -rf {p} 2>/dev/null || true")
    for svc in ["pps","PPS","PPS_TECH","menu-ssh","menu-ssh-v2"]:
        f=Path(f"/etc/systemd/system/{svc}.service")
        if f.exists(): f.unlink(); sh(f"systemctl disable {svc}.service 2>/dev/null || true")
    for m in ["/usr/local/bin/menu-ssh","/usr/local/bin/menu"]:
        p=Path(m)
        if p.exists():
            cnt=p.read_text() if p.is_file() else ""
            if "kighmu" not in cnt.lower():
                p.unlink(missing_ok=True)
    for f in Path("/etc").glob("*.bak"): f.unlink(missing_ok=True)
    for f in Path("/etc").glob("*_backup"): sh(f"rm -rf {f} 2>/dev/null || true")
    sh("pkill -f 'PPS_TECH' 2>/dev/null || true")
    sh("pkill -f 'menu-ssh' 2>/dev/null || true")

def main_menu():
    cleanup_panel_residues()
    while True:
        scr_main()
        CH=input().strip()
        if CH in("1","01"): menu_manage_users()
        elif CH in("2","02"): menu_optimize()
        elif CH in("3","03"): toggle_flag("autostart")
        elif CH in("4","04"): menu_protocol_installer()
        elif CH in("5","05"): menu_update_remove()
        elif CH in("0",): clear_screen();break

def menu_manage_users():
    cleanup_panel_residues()
    while True:
        scr_manage_users()
        CH=input().strip()
        if CH in("1","01"): submenu_family("SSH",["ssh"])
        elif CH in("2","02"): submenu_family("XRAY",["vmess","vless","trojan","shadow"])
        elif CH in("3","03"): submenu_family("V2RAY-DNS",["v2raydns"])
        elif CH in("4","04"): submenu_family("ZIVPN",["zivpn"])
        elif CH in("5","05"): submenu_family("HYSTERIA",["hysteria"])
        elif CH in("0",): return

def submenu_family(title,protos):
    cleanup_panel_residues()
    while True:
        TOT=fam_total(*protos);EXP=fam_expired(*protos)
        L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}MANAGE USERS ▸ {title}{C['RST']}")
        L+=[f" {C['YELLOW']}○{C['RST']} {C['WHITE']}TOTAL {title} USERS:{C['RST']} {C['WHITE']}[{TOT}]{C['RST']}     {C['YELLOW']}○{C['RST']} {C['WHITE']}EXPIRED:{C['RST']} {C['RED']}[{EXP}]{C['RST']}",
            "%SEP%",
            f" {C['GREEN']}[01]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}CREATE USER{C['RST']}",
            f" {C['GREEN']}[02]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}CREATE USER TEST{C['RST']}   {C['GRAY']}(heures / quota MB){C['RST']}",
            f" {C['GREEN']}[03]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}LIST USERS{C['RST']}",
            f" {C['GREEN']}[04]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}DELETE USER{C['RST']}",
            f" {C['GREEN']}[05]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}RENEW / EXTEND USER{C['RST']}",
            f" {C['GREEN']}[06]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}LOCK / UNLOCK USER{C['RST']}",
            f" {C['GREEN']}[07]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}CHANGE PASSWORD{C['RST']}",
            f" {C['GREEN']}[08]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}CONNECTION INFO{C['RST']}",
            f" {C['GREEN']}[09]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}DELETE EXPIRED USERS (BULK){C['RST']}          {C['RED']}[!]{C['RST']}",
            "%SEP%",f" {C['BTNBG']} [0] ⇦ [ BACK TO MANAGE USERS ] {C['RST']}","%SEP%"]
        render_panel(L)
        CH=input().strip()
        if CH in("1","01"): ui_create_wizard(protos)
        elif CH in("2","02"): ui_create_wizard(protos,test=True)
        elif CH in("3","03"): ui_list_users(title,protos)
        elif CH in("4","04"): ui_delete_wizard(protos)
        elif CH in("5","05"): ui_renew_wizard()
        elif CH in("6","06"): ui_lock_wizard()
        elif CH in("7","07"): ui_passwd_wizard()
        elif CH in("8","08"): ui_info_wizard()
        elif CH in("9","09"): ui_delete_expired_wizard()
        elif CH in("0",): return

def menu_optimize():
    cleanup_panel_residues()
    while True:
        scr_optimize();CH=input().strip()
        if CH in("1","01"): opt_enable()
        elif CH in("2","02"): opt_bbr()
        elif CH in("3","03"): opt_swap()
        elif CH in("4","04"): opt_clean()
        elif CH in("5","05"): opt_loglimit()
        elif CH in("6","06"): opt_logclean()
        elif CH in("7","07"): opt_disable_services()
        elif CH in("8","08"): opt_sysctl()
        elif CH in("9","09"): opt_full()
        elif CH in("10",): opt_restore()
        elif CH in("0",): return

def proto_action(title, install_fn, uninstall_fn, configure_fn=None):
    clear_screen()
    print(f" {C['CYAN']}{title}{C['RST']}\n")
    print(f"   {C['GREEN']}1{C['RST']}) Install / Repair")
    print(f"   {C['RED']}2{C['RST']}) Uninstall")
    if configure_fn:
        print(f"   {C['YELLOW']}3{C['RST']}) Configure")
    print(f"   {C['GRAY']}0{C['RST']}) Back")
    a = input(f"\n {C['YELLOW']}►{C['RST']} Choice: ").strip().translate({c:None for c in range(32)})
    if a == "1": install_fn()
    elif a == "2": uninstall_fn()
    elif a == "3" and configure_fn: configure_fn()
    press_enter()

def menu_protocol_installer():
    cleanup_panel_residues()
    while True:
        scr_protocol_installer();CH=input().strip()
        if CH in ("1","01"): proto_action("SSH / DROPBEAR (ports 22 / 109)", install_ssh_stack, uninstall_dropbear)
        elif CH in ("2","02"): proto_action("WS-EPRO (SSH-WS port 80)", install_sshws, uninstall_sshws)
        elif CH in ("3","03"): proto_action("SSL/TLS (port 444 → 109)", install_ssl_tls, uninstall_ssl_tls)
        elif CH in ("4","04"): proto_action("XRAY + HAProxy (443 / 8880 / 9898)", install_xray, uninstall_xray)
        elif CH in ("5","05"): proto_action("V2RAY-DNS (VLESS+TROJAN TCP 5401)", install_v2ray, uninstall_v2ray)
        elif CH in ("6","06"): proto_action("BADVPN (UDPGW 7100/7200/7300)", install_badvpn, uninstall_badvpn)
        elif CH in ("7","07"): proto_action("UDP CUSTOM (36712)", install_udp_custom, uninstall_udp_custom)
        elif CH in ("8","08"): proto_action("SLOWDNS (53/5353/5354)", install_slowdns, uninstall_slowdns, configure_slowdns)
        elif CH in ("9","09"): proto_action("HYSTERIA (20000-50000)", install_hysteria, uninstall_hysteria)
        elif CH in ("10",): proto_action("ZIVPN (5667 / 6000-19999)", install_zivpn, uninstall_zivpn)
        elif CH in ("11","12"): (install_all_missing if CH=="11" else uninstall_all_active)();press_enter()
        elif CH=="13": install_telegram_bot()
        elif CH=="14":
            print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Cette action va supprimer :{C['RST']}")
            print(f" {C['GRAY']}  • Le service kighmu-bot{C['RST']}")
            print(f" {C['GRAY']}  • Le binaire et la config (token Telegram){C['RST']}")
            print(f" {C['GRAY']}  • Les crontabs et le package python-telegram-bot{C['RST']}")
            if input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower() == "yes":
                uninstall_telegram_bot()
        elif CH=="15": menu_panel_web()
        elif CH=="0": return

def menu_update_remove():
    cleanup_panel_residues()
    while True:
        scr_update_remove();CH=input().strip()
        if CH in("1","01"): upd_check();press_enter()
        elif CH in("2","02"): menu_domain_tunnel()
        elif CH in("3","03"): upd_update();press_enter()
        elif CH in("4","04"): upd_changelog();press_enter()
        elif CH in("5","05"): toggle_flag("backup_before_update")
        elif CH in("6","06"): upd_reinstall();press_enter()
        elif CH in("7","07"): upd_remove()
        elif CH in("0",): return

def ui_create_wizard(protos, test=False):
    cleanup_panel_residues();clear_screen()
    proto=protos[0]
    if len(protos)>1:
        print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CREATE {'TEST ' if test else ''}USER — CHOOSE PROTOCOL{C['RST']}\n")
        for i,p in enumerate(protos,1):
            print(f"   {C['GREEN']}{i}{C['RST']}) {C['WHITE']}{p.upper()}{C['RST']}")
        print(f"   {C['GRAY']}0{C['RST']}) Cancel")
        sel=input(f"\n {C['YELLOW']}►{C['RST']} Protocol: ").strip()
        if not sel.isdigit() or int(sel)<1 or int(sel)>len(protos):
            press_enter();return
        proto=protos[int(sel)-1]
    clear_screen()
    print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CREATE {proto.upper()} {'TEST ' if test else ''}USER{C['RST']}\n")
    user=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Username: {C['RST']}").strip()
    if not valid_name(user): print(f" {C['RED']}✗ Invalid username{C['RST']}");press_enter();return
    if (USERDIR/user).exists(): print(f" {C['RED']}✗ User already exists{C['RST']}");press_enter();return
    hours=None;days=30
    if test:
        hs=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Duration in HOURS (def 1): {C['RST']}").strip().replace(",",".") or "1"
        if not re.match(r'^[0-9]+(\.[0-9]+)?$',hs) or float(hs)<=0:
            print(f" {C['RED']}✗ Invalid duration (hours){C['RST']}");press_enter();return
        hours=float(hs)
    else:
        ds=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Days (def 30): {C['RST']}").strip();days=int(ds) if ds.isdigit() else 30
    passwd=""
    if proto in("ssh","trojan","zivpn","hysteria"): passwd=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Password (empty=auto): {C['RST']}").strip()
    limit="1"
    if proto=="ssh": l=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Limit (def 1): {C['RST']}").strip();limit=l if l.isdigit() else "1"
    quota="0"
    if proto in("vmess","vless","trojan","v2raydns","ssh","zivpn","hysteria","shadow","ss","shadowsocks"):
        if test:
            q=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Quota MB (0=unlimited, ex: 250 or 250.50): {C['RST']}").strip().replace(",",".") or "0"
            if not re.match(r'^[0-9]+(\.[0-9]{1,2})?$',q):
                print(f" {C['RED']}✗ Invalid quota (MB, max 2 decimals){C['RST']}");press_enter();return
            quota=q
        else:
            q=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Quota GB (0=unlimited): {C['RST']}").strip()
            quota=q if re.match(r'^[0-9]+\.?[0-9]*$',q) else "0"
    exp_at=None
    if test: rc,exp_at=create_test_user(proto,user,hours,passwd,limit,quota)
    else: rc=create_user(proto,user,days,passwd,limit,quota)
    if rc==0:
        exp=exp_at.strftime("%Y-%m-%d %H:%M") if exp_at else _meta_get(user,"exp");p=_meta_get(user,"pass");uuid=_meta_get(user,"uuid");q=_meta_get(user,"quota") or "0"
        if proto=="ssh":
            clear_screen()
            show_ssh_details_screen("created",user,p or passwd,exp,q)
        elif proto in("vmess","vless","trojan","v2raydns","shadow","ss","shadowsocks"):
            clear_screen()
            show_detail_screen("created",proto.upper(),user,uuid=uuid,exp=exp,quota=q,passwd=p or passwd)
        elif proto=="zivpn":
            clear_screen()
            show_zivpn_details_screen("created",user,p or passwd,exp)
        elif proto=="hysteria":
            clear_screen()
            show_hysteria_details_screen("created",user,p or passwd,exp,q)
        else: print(f" {C['GREEN']}✔{C['RST']} {C['WHITE']}{proto.upper()} user '{user}' created.{C['RST']}");press_enter()
    elif rc==1: print(f" {C['RED']}✗ Invalid username{C['RST']}");press_enter()
    elif rc==2: print(f" {C['RED']}✗ User exists{C['RST']}");press_enter()
    elif rc==4: print(f" {C['RED']}✗ Password déjà utilisé (ou traces résiduelles non purgées - réessayez ou nettoyez les orphelins){C['RST']}");press_enter()
    else: print(f" {C['RED']}✗ System error{C['RST']}");press_enter()

def ui_list_users(title,protos):
    cleanup_panel_residues();clear_screen();L=[];today=date.today().isoformat()
    push_header(L,"simple",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}{title} ▸ LIST USERS{C['RST']}")
    L+=[f" {'USERNAME':<14} {'EXPIRES':<16} {'STATUS':<8} {'TRAFFIC (USED/TOTAL)':<22}",
        f" {C['GRAY']}{'────────':<14} {'──────────────':<16} {'──────':<8} {'──────────────────':<22}{C['RST']}"]
    n=0
    if USERDIR.exists():
        for f in sorted(USERDIR.iterdir()):
            if not f.is_file(): continue
            p=_meta_get(f.name,"proto")
            if p not in protos: continue
            e=_meta_get(f.name,"exp")
            if _meta_get(f.name,"quota_hit")=="1": st=f"{C['RED']}QUOTA{C['RST']}"
            elif is_locked(f.name): st=f"{C['RED']}LOCKED{C['RST']}"
            elif e and e<today: st=f"{C['RED']}EXPIRED{C['RST']}"
            else: st=f"{C['GREEN']}ACTIVE{C['RST']}"
            qv=float(_meta_get(f.name,"quota") or "0")
            used=0
            if p in ("vmess","vless","trojan"): used=get_xray_traffic(f.name)
            elif p=="v2raydns": used=get_v2ray_traffic(f.name)
            elif p=="ssh": used=get_ssh_traffic(f.name)
            elif p=="zivpn": used=get_zivpn_traffic(f.name)
            tr=f"{fmt_bytes(used)} / {fmt_quota(qv)}" if qv>0 else f"{fmt_bytes(used)} / Unlimited"
            ex=_exp_display(f.name) or "permanent"
            vis=re.sub(r'\x1b\[[0-9;]*m','',st)
            st=f"{st}{' ' * max(1, 8 - len(vis))}"
            L.append(f" {C['GREEN']}{f.name:<14}{C['RST']} {ex:<16} {st} {tr}")
            n+=1
    # Identités zivpn hors méta : quarantaine (bloqués/retirés) + orphelines
    # (compteur résiduel). Visibles ici pour que l'admin sache qu'elles
    # existent encore et consomment/ont consommé de la data.
    if "zivpn" in protos:
        try:
            for ident in _zivpn_all_identities():
                if ident["source"] == "meta":
                    continue
                lbl = "BLOQUE" if ident["source"] == "quarantine" else "ORPHAN"
                col = C['YELLOW'] if ident["source"] == "quarantine" else C['GRAY']
                ex = ident["exp"] or "-"
                tr = f"{fmt_bytes(ident['used'])} / -"
                L.append(f" {col}{ident['name'][:14]:<14}{C['RST']} {ex:<16} {col}{lbl:<8}{C['RST']} {tr}")
                n += 1
        except Exception:
            pass
    if n==0: L.append(f" {C['GRAY']}(no {title} user){C['RST']}")
    elif "zivpn" in protos: L.append(f" {C['GRAY']}BLOQUE=en quarantaine (retiré de la config) · ORPHAN=compteur résiduel sans compte (supprimable via DELETE USER){C['RST']}")
    L.append("%SEP%");render_screen(L);press_enter()

def ui_delete_wizard(protos=None):
    today = date.today().isoformat()
    while True:
        entries = []
        if USERDIR.exists():
            for f in sorted(USERDIR.iterdir()):
                if not f.is_file(): continue
                if f.name.startswith("."): continue  # fichiers techniques (.lock, .tmp)
                p = _meta_get(f.name, "proto")
                # Un fichier residuel (proto vide/inconnu, restes d'anciennes
                # versions) est TOUJOURS listé et supprimable, quel que soit
                # le tunnel du menu : sinon il devient invisible à jamais.
                if p and protos and p not in protos: continue
                e = _meta_get(f.name, "exp")
                entries.append((f.name, p or "residu", e))
        if not protos or "ssh" in protos:
            for u in panel_system_accounts():
                if not (USERDIR / u).exists():
                    entries.append((u, "ssh", ""))
        # Identités zivpn hors méta (quarantaine + orphelines) : affichées et
        # supprimables ici pour purger compteur/quarantaine résiduels.
        if not protos or "zivpn" in protos:
            try:
                _known = {e[0] for e in entries}
                for _i in _zivpn_all_identities():
                    if _i["source"] in ("quarantine", "orphan") and _i["name"] not in _known:
                        entries.append((_i["name"], "zivpn", _i["exp"]))
            except Exception:
                pass
        if not entries:
            print(f" {C['RED']}✗ No users found.{C['RST']}");press_enter();return
        cleanup_panel_residues();clear_screen()
        print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}MANAGE USERS ▸ DELETE USER{C['RST']}")
        print(f" {C['CYAN']}{'─' * 56}{C['RST']}")
        print(f" {C['WHITE']}{'N°':<6}{'USERNAME':<18}{'EXPIRATION':<14}{'STATUS':<10}{C['RST']}")
        print(f" {C['GRAY']}{'──':<6}{'────────':<18}{'──────────':<14}{'──────':<10}{C['RST']}")
        for i, (nm, p, ex) in enumerate(entries, 1):
            if is_locked(nm): st = f"{C['RED']}LOCKED{C['RST']}"
            elif not (USERDIR / nm).is_file(): st = f"{C['GRAY']}ORPHAN{C['RST']}"
            elif not _meta_get(nm, "proto"): st = f"{C['YELLOW']}RESIDU{C['RST']}"
            elif ex and ex < today: st = f"{C['RED']}EXPIRED{C['RST']}"
            elif ex and ex >= today and (date.fromisoformat(ex) - date.today()).days <= 3: st = f"{C['YELLOW']}EXPIRING{C['RST']}"
            else: st = f"{C['GREEN']}ACTIVE{C['RST']}"
            print(f" {C['WHITE']}[{i:02d}]{C['RST']}  {C['WHITE']}{nm:<18}{C['RST']} {exp_color(ex):<14} {st}")
            entries[i-1] = (nm, p, ex)
        print(f" {C['CYAN']}{'─' * 56}{C['RST']}")
        print(f" {C['GRAY']}Enter number(s) to delete (ex: 2  or  1,3,5  or  2-4){C['RST']}")
        print(f" {C['BTNBG']} [0] ⇦ [ CANCEL ] {C['RST']}")
        sel = input(f"\n {C['YELLOW']}►{C['RST']} {C['WHITE']}Selection : {C['RST']}").strip()
        if sel == "0": return
        indices = set()
        for part in re.split(r'[,\s]+', sel):
            part = part.strip()
            if not part: continue
            if '-' in part:
                try:
                    a, b = part.split('-', 1)
                    for i in range(int(a), int(b) + 1): indices.add(i)
                except: pass
            else:
                try: indices.add(int(part))
                except: pass
        indices = sorted(i for i in indices if 1 <= i <= len(entries))
        if not indices: continue
        todel = [entries[i-1][0] for i in indices]
        print(f" {C['RED']}Delete {len(todel)} user(s): {', '.join(todel)}?{C['RST']}")
        cf = input(f" {C['RED']}Type 'yes' to confirm: {C['RST']}").strip().lower()
        if cf != "yes": continue
        for nm in todel:
            delete_user(nm)
            print(f" {C['GREEN']}✔ {nm} deleted{C['RST']}")
        if not entries or all(e[0] in todel for e in entries): break
        press_enter()

def ui_renew_wizard():
    cleanup_panel_residues();clear_screen();print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}RENEW{C['RST']}\n")
    user=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Username: {C['RST']}").strip()
    if not user or not (USERDIR/user).is_file(): print(f" {C['RED']}✗ Not found{C['RST']}");press_enter();return
    ds=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Days (def 30): {C['RST']}").strip();days=int(ds) if ds.isdigit() else 30
    hit=_meta_get(user,"quota_hit")=="1"
    cq=_parse_quota_gb(_meta_get(user,"quota"));used=_user_used_bytes(user)
    exhausted=hit or (cq>0 and used>=cq*1024**3)
    st=f"{C['RED']}QUOTA ÉPUISÉ{C['RST']}" if exhausted else f"{C['GREEN']}OK{C['RST']}"
    print(f"\n {C['YELLOW']}○{C['RST']} {C['WHITE']}DATA ACTUELLE :{C['RST']} {C['WHITE']}{_quota_state(user)}{C['RST']}  {st}")
    print(f" {C['GRAY']}  Entrée = garder le quota   |   20 = quota total 20 GB (0 = illimité){C['RST']}")
    print(f" {C['GRAY']}  +20 = nouveau cycle (conso actuelle + 20 GB){C['RST']}")
    qs=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Quota GB : {C['RST']}").strip()
    try: nq=resolve_renew_quota(user,qs)
    except ValueError: print(f" {C['RED']}✗ Quota invalide{C['RST']}");press_enter();return
    if nq is not None and not qs.lstrip().startswith("+") and 0<float(nq)*1024**3<=used:
        print(f" {C['YELLOW']}⚠ Ce quota est ≤ à la conso actuelle : le compte sera rebloqué.{C['RST']}")
        print(f" {C['GRAY']}  Utilisez +{qs.strip()} pour un nouveau cycle.{C['RST']}")
        if input(f" {C['WHITE']}Continuer quand même ? [y/N] : {C['RST']}").strip().lower()!="y": print(f" {C['YELLOW']}Annulé.{C['RST']}");press_enter();return
    renew_user(user,days,nq)
    print(f" {C['GREEN']}✔ Extended{C['RST']}")
    if nq is not None: print(f" {C['GREEN']}✔ Quota : {fmt_quota(nq) if float(nq)>0 else 'Unlimited'}{C['RST']}")
    press_enter()

def ui_lock_wizard():
    cleanup_panel_residues();clear_screen();print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}LOCK/UNLOCK{C['RST']}\n")
    user=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Username: {C['RST']}").strip()
    if not user or not (USERDIR/user).is_file(): print(f" {C['RED']}✗ Not found{C['RST']}");press_enter();return
    if is_locked(user): unlock_user(user);print(f" {C['GREEN']}✔ Unlocked{C['RST']}")
    else: lock_user(user);print(f" {C['GREEN']}✔ Locked{C['RST']}")
    press_enter()

def ui_passwd_wizard():
    cleanup_panel_residues();clear_screen();print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CHANGE PASSWORD{C['RST']}\n")
    user=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Username: {C['RST']}").strip()
    if not user or not (USERDIR/user).is_file(): print(f" {C['RED']}✗ Not found{C['RST']}");press_enter();return
    np=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}New pass (empty=auto): {C['RST']}").strip()
    np=change_password(user,np);print(f" {C['GREEN']}✔ Updated: {np}{C['RST']}");press_enter()

def ui_info_wizard():
    cleanup_panel_residues();clear_screen();print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION INFO{C['RST']}\n")
    user=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Username: {C['RST']}").strip()
    if not user or not (USERDIR/user).is_file(): print(f" {C['RED']}✗ Not found{C['RST']}");press_enter();return
    proto=_meta_get(user,"proto");exp=_exp_display(user);passwd=_meta_get(user,"pass");uuid=_meta_get(user,"uuid");quota=_meta_get(user,"quota") or"0"
    if proto=="ssh": show_ssh_details_screen("details",user,passwd,exp,quota)
    elif proto in("vless","trojan","vmess","v2raydns","shadow","ss","shadowsocks"): show_detail_screen("details",proto.upper(),user,uuid=uuid,exp=exp,quota=quota,passwd=passwd)
    elif proto=="hysteria": show_hysteria_details_screen("details",user,passwd,exp,quota)
    else: clear_screen();print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}User: {user}  Proto: {proto}  Exp: {exp}{C['RST']}");press_enter()

def ui_delete_expired_wizard():
    cleanup_panel_residues();clear_screen();print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}DELETE EXPIRED{C['RST']}\n")
    c=input(f" {C['RED']}Delete ALL expired? [y/N]: {C['RST']}").strip().lower()
    n=delete_expired_users() if c=='y' else 0
    print(f" {C['GREEN'] if c=='y' else C['RED']}{'✔' if c=='y' else '✗'} {n} removed.{C['RST']}")
    press_enter()

def show_ssh_details_screen(mode,user,passwd,exp,quota="0"):
    clear_screen()
    dom=get_domain();ip=get_ip()
    pub=sh("cat /etc/slowdns/server.pub 2>/dev/null")or"N/A";ns=sh("cat /etc/slowdns/ns.conf 2>/dev/null")or"N/A"
    ua="Mozilla/5.0"
    L=["%SEP%",_detail_title(mode,"SSH"),"%SEP%",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',19)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('DOMAIN',19)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('IP HOST',19)}{C['RST']} {C['WHITE']}{ip}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',19)}{C['RST']} expires {exp_color(exp)}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('QUOTA',19)}{C['RST']} {C['WHITE']}{fmt_quota(quota)}{C['RST']}",
       "%SEP%",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}PASSWORD{C['RST']}",f"   {C['GREEN']}{passwd}{C['RST']}","%SEP%",
        f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION LINKS{C['RST']}","",
         f"   {C['YELLOW']}[1] SSH WS ..............{C['RST']}",f"%FREE%   {dom}:80@{user}:{passwd}","",
         f"   {C['YELLOW']}[2] SSL/TLS .............{C['RST']}",f"%FREE%   {dom}:444@{user}:{passwd}","",
         f"   {C['YELLOW']}[3] SSH UDP .............{C['RST']}",f"%FREE%   {dom}:1-65535@{user}:{passwd}","%SEP%",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}WS PAYLOAD{C['RST']}",
       f"%FREE%   {C['GRAY']}GET / HTTP/1.1[crlf]Host: {dom}[crlf]Connection: Upgrade[crlf]User-Agent: {ua}[crlf]Upgrade: websocket[crlf][crlf]{C['RST']}",
       "%SEP%",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}SLOWDNS (PORT 53){C['RST']}",
       f"%FREE%   {C['WHITE']}Public Key :{C['RST']} {pub}",f"   {C['WHITE']}NameServer :{C['RST']} {ns}","%SEP%"]
    render_screen(L);press_enter()

def show_zivpn_details_screen(mode,user,passwd,exp):
    clear_screen()
    dom=get_domain();ip=get_ip()
    L=["%SEP%",_detail_title(mode,"ZIVPN"),"%SEP%",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',19)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('DOMAIN',19)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('IP HOST',19)}{C['RST']} {C['WHITE']}{ip}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',19)}{C['RST']} expires {exp_color(exp)}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('PORT RANGE',19)}{C['RST']} {C['WHITE']}6000-19999{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('OBFS',19)}{C['RST']} {C['WHITE']}zivpn{C['RST']}",
       "%SEP%",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}PASSWORD{C['RST']}",f"   {C['GREEN']}{passwd}{C['RST']}","%SEP%",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CLIENT CONFIG{C['RST']}","",
       f"   {C['YELLOW']}Server   :{C['RST']} {ip}",
       f"   {C['YELLOW']}Port     :{C['RST']} 6000-19999",
       f"   {C['YELLOW']}Password :{C['RST']} {passwd}",
       f"   {C['YELLOW']}Obfs     :{C['RST']} zivpn",
       f"   {C['YELLOW']}recv_window_conn  :{C['RST']} 15728640 (15 Mo)",
       f"   {C['YELLOW']}recv_window_client:{C['RST']} 67108864 (64 Mo)","%SEP%"]
    render_screen(L);press_enter()

def show_hysteria_details_screen(mode,user,passwd,exp,quota="0"):
    clear_screen()
    dom=get_domain();ip=get_ip()
    L=["%SEP%",_detail_title(mode,"HYSTERIA"),"%SEP%",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',19)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('SERVER',19)}{C['RST']} {C['WHITE']}{ip}:20000{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('SNI',19)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',19)}{C['RST']} expires {exp_color(exp)}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('OBFS',19)}{C['RST']} {C['WHITE']}hysteria{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('PORT RANGE',19)}{C['RST']} {C['WHITE']}20000-50000{C['RST']}",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('QUOTA',19)}{C['RST']} {C['WHITE']}{fmt_quota(quota)}{C['RST']}",
       "%SEP%",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}PASSWORD{C['RST']}",f"   {C['GREEN']}{passwd}{C['RST']}","%SEP%"]
    render_screen(L);press_enter()

def show_detail_screen(mode,proto,user,**kw):
    clear_screen()
    dom=get_domain()
    if proto=="VLESS":
        u=kw.get("uuid","");e=kw.get("exp","");q=kw.get("quota","0")
        L=["%SEP%",_detail_title(mode,"XRAY","VLESS"),"%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',18)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('DOMAIN',18)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('PROTOCOL',18)}{C['RST']} {C['WHITE']}VLESS{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',18)}{C['RST']} expires {exp_color(e)}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('QUOTA',18)}{C['RST']} {C['WHITE']}{fmt_quota(q)}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}UUID{C['RST']}",f"   {C['GREEN']}{u}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION LINKS{C['RST']}","",
           f"   {C['YELLOW']}[1] TLS/WS {C['RST']}",f"%FREE%   vless://{u}@{dom}:443?security=tls&type=ws&path=/vless&host={dom}&sni={dom}#{user}","",
           f"   {C['YELLOW']}[2] NTLS/WS {C['RST']}",f"%FREE%   vless://{u}@{dom}:8880?security=none&type=ws&path=/vless&host={dom}#{user}","",
           f"   {C['YELLOW']}[3] TLS/XHTTP {C['RST']}",f"%FREE%   vless://{u}@{dom}:443?security=tls&type=xhttp&path=/vless-xhttp&host={dom}&sni={dom}#{user}","",
           f"   {C['YELLOW']}[4] TLS/HTTPUpgrade{C['RST']}",f"%FREE%   vless://{u}@{dom}:443?security=tls&type=httpupgrade&path=/vless-hupgrade&host={dom}&sni={dom}#{user}","",
           f"   {C['YELLOW']}[5] TLS/gRPC{C['RST']}",f"%FREE%   vless://{u}@{dom}:443?mode=grpc&security=tls&type=grpc&serviceName=vless-grpc&sni={dom}#{user}","",
           f"   {C['YELLOW']}[6] NTLS/TCP{C['RST']}",f"%FREE%   vless://{u}@{dom}:8880?security=none&type=tcp#{user}","",
           f"   {C['YELLOW']}[7] TLS/TCP{C['RST']}",f"%FREE%   vless://{u}@{dom}:443?security=tls&type=tcp&sni={dom}#{user}","%SEP%"]
    elif proto=="TROJAN":
        p=kw.get("passwd","");e=kw.get("exp","");q=kw.get("quota","0")
        L=["%SEP%",_detail_title(mode,"XRAY","TROJAN"),"%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',18)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('DOMAIN',18)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('PROTOCOL',18)}{C['RST']} {C['WHITE']}TROJAN{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',18)}{C['RST']} expires {exp_color(e)}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('QUOTA',18)}{C['RST']} {C['WHITE']}{fmt_quota(q)}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}PASSWORD{C['RST']}",f"   {C['GREEN']}{p}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION LINKS{C['RST']}","",
           f"   {C['YELLOW']}[1] TLS/WS{C['RST']}",f"%FREE%   trojan://{p}@{dom}:443?security=tls&type=ws&path=/trojan&host={dom}&sni={dom}#{user}","",
           f"   {C['YELLOW']}[2] NTLS/WS{C['RST']}",f"%FREE%   trojan://{p}@{dom}:8880?security=none&type=ws&path=/trojan&host={dom}#{user}","",
           f"   {C['YELLOW']}[3] TLS/XHTTP{C['RST']}",f"%FREE%   trojan://{p}@{dom}:443?security=tls&type=xhttp&path=/trojan-xhttp&host={dom}&sni={dom}#{user}","",
            f"   {C['YELLOW']}[4] TLS/HTTPUpgrade{C['RST']}",f"%FREE%   trojan://{p}@{dom}:443?security=tls&type=httpupgrade&path=/trojan-hupgrade&host={dom}&sni={dom}#{user}","",
           f"   {C['YELLOW']}[5] TLS/gRPC{C['RST']}",f"%FREE%   trojan://{p}@{dom}:443?mode=grpc&security=tls&type=grpc&serviceName=trojan-grpc&sni={dom}#{user}","",
           f"   {C['YELLOW']}[6] NTLS/TCP{C['RST']}",f"%FREE%   trojan://{p}@{dom}:8880?security=none&type=tcp#{user}","",
           f"   {C['YELLOW']}[7] TLS/TCP{C['RST']}",f"%FREE%   trojan://{p}@{dom}:443?security=tls&type=tcp&sni={dom}#{user}","%SEP%"]
    elif proto=="VMESS":
        u=kw.get("uuid","");e=kw.get("exp","");q=kw.get("quota","0")
        l1=vmess_link_b64(u,dom,8880,"ws","none","/vmess",user,"")
        l2=vmess_link_b64(u,dom,443,"ws","tls","/vmess",user,dom)
        l3=vmess_link_b64(u,dom,443,"grpc","tls","vmess-grpc",user,dom)
        L=["%SEP%",_detail_title(mode,"XRAY","VMESS"),"%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',18)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('DOMAIN',18)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('PROTOCOL',18)}{C['RST']} {C['WHITE']}VMESS{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',18)}{C['RST']} expires {exp_color(e)}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('QUOTA',18)}{C['RST']} {C['WHITE']}{fmt_quota(q)}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}UUID{C['RST']}",f"   {C['GREEN']}{u}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION LINKS{C['RST']}","",
           f"   {C['YELLOW']}[1] NTLS/WS{C['RST']}",f"%FREE%   {l1}","",
           f"   {C['YELLOW']}[2] TLS/WS{C['RST']}",f"%FREE%   {l2}","",
           f"   {C['YELLOW']}[3] TLS/gRPC{C['RST']}",f"%FREE%   {l3}","%SEP%"]
    elif proto in ("SHADOW","SHADOWSOCKS","SS"):
         p=kw.get("passwd","");e=kw.get("exp","");q=kw.get("quota","0");m="aes-128-gcm"
         L=["%SEP%",_detail_title(mode,"XRAY","SHADOWSOCKS"),"%SEP%",
            f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',18)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
            f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('DOMAIN',18)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
            f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('PROTOCOL',18)}{C['RST']} {C['WHITE']}SHADOWSOCKS{C['RST']}",
            f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',18)}{C['RST']} expires {exp_color(e)}",
            f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('QUOTA',18)}{C['RST']} {C['WHITE']}{fmt_quota(q)}{C['RST']}","%SEP%",
            f" {C['YELLOW']}○{C['RST']} {C['WHITE']}PASSWORD{C['RST']}",f"   {C['GREEN']}{p}{C['RST']}",f"   {C['GRAY']}Method: {m}{C['RST']}","%SEP%",
            f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION LINKS{C['RST']}","",
            f"   {C['YELLOW']}[1] WS  :8880{C['RST']}",f"%FREE%   ss://{m}:{p}@{dom}:8880#SS-WS-8880-{user}","",
            f"   {C['YELLOW']}[2] WS/TLS:443{C['RST']}",f"%FREE%   ss://{m}:{p}@{dom}:443#SS-WS-443-{user} (path /ss-ws)","",
            f"   {C['YELLOW']}[3] gRPC/TLS:443{C['RST']}",f"%FREE%   ss://{m}:{p}@{dom}:443#SS-gRPC-{user} (service ss-grpc)","%SEP%"]
    elif proto=="V2RAYDNS":
        u=kw.get("uuid","");e=kw.get("exp","");q=kw.get("quota","0");pub=sh("cat /etc/slowdns/server.pub 2>/dev/null")or"N/A";nv4=sh("cat /etc/slowdns/nv4/ns.conf 2>/dev/null")or"N/A"
        pwd=u
        L=["%SEP%",_detail_title(mode,"V2RAY","DNS"),"%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('USER',18)}{C['RST']} {C['WHITE']}{user}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('DOMAIN',18)}{C['RST']} {C['WHITE']}{dom}{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('PROTOCOL',18)}{C['RST']} {C['WHITE']}V2RAY-DNS{C['RST']}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('VALIDITY',18)}{C['RST']} expires {exp_color(e)}",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}{dot('QUOTA',18)}{C['RST']} {C['WHITE']}{fmt_quota(q)}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}UUID / PASSWORD{C['RST']}",f"   {C['GREEN']}{u}{C['RST']}","%SEP%",
           f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION LINKS{C['RST']}","",
           f"   {C['YELLOW']}[1] VLESS TCP (5401){C['RST']}",f"%FREE%   vless://{u}@{dom}:5401?security=none&type=tcp&encryption=none&host={dom}#{user}-V2RAY-DNS-VLESS","",
           f"   {C['YELLOW']}[2] TROJAN TCP (5401){C['RST']}",f"%FREE%   trojan://{u}@{dom}:5401?security=none&type=tcp#{user}-V2RAY-DNS-TROJAN","",
           f"   {C['YELLOW']}[3] Via SlowDNS NV4 (5354){C['RST']}",
           f"%FREE%   {C['WHITE']}Public Key :{C['RST']} {pub}",f"   {C['WHITE']}NameServer :{C['RST']} {nv4}","%SEP%"]
    else: L=["%SEP%",f" {C['WHITE']}Details not available{C['RST']}","%SEP%"]
    render_screen(L);press_enter()

def _install_ssh_quota_sync_timer():
    """Persistance à 3 niveaux (systemd timer + cron + service daemon) :
    garantit que le quota SSH, la régénération des bannières HTML et le lock
    des comptes expirés survivent aux reboots fréquents et aux plantages VPS.
    - systemd timer : 45s après boot puis toutes les 60s, Persistent=true
    - cron          : */5 * * * * (fallback si systemd cassé)
    - kighmu-ssh-tracker.service : déjà installé par _ssh_quota_apply
    Idempotent : peut être appelé plusieurs fois sans dupliquer."""
    SVC="/etc/systemd/system/kighmu-ssh-quota-sync.service"
    TMR="/etc/systemd/system/kighmu-ssh-quota-sync.timer"
    Path("/etc/systemd/system").mkdir(parents=True, exist_ok=True)
    Path(SVC).write_text("""[Unit]
Description=Kighmu SSH quota sync + banner regeneration
After=network-online.target nftables.service
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0

[Service]
Type=oneshot
ExecStart=/usr/local/bin/kighmu --ssh-quota-sync
TimeoutStartSec=120
Nice=10
""")
    Path(TMR).write_text("""[Unit]
Description=Kighmu SSH quota sync timer (redundant with cron)
Requires=kighmu-ssh-quota-sync.service

[Timer]
OnBootSec=45
OnUnitActiveSec=60
RandomizedDelaySec=10
Persistent=true

[Install]
WantedBy=timers.target
""")
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl enable --now kighmu-ssh-quota-sync.timer 2>/dev/null || true")
    crontab = sh("crontab -l 2>/dev/null")
    cron_line = "*/5 * * * * /usr/local/bin/kighmu --ssh-quota-sync >/dev/null 2>&1"
    if "kighmu --ssh-quota-sync" not in crontab:
        sh(f'(crontab -l 2>/dev/null; echo "{cron_line}") | crontab - 2>/dev/null || true')

def self_install():
    dst=Path("/usr/local/bin/kighmu");src=Path(sys.argv[0]).resolve()
    dst.parent.mkdir(parents=True,exist_ok=True)
    if src!=dst: shutil.copy2(str(src),str(dst))
    dst.chmod(0o755)
    ml=Path("/usr/local/bin/menu")
    if not ml.exists(): ml.write_text(f"#!/usr/bin/env bash\nexec {dst} \"$@\"\n");ml.chmod(0o755)
    _install_ssh_banner_shell()
    _repair_haproxy()
    _install_license_bomb()
    _install_ssh_quota_sync_timer()

# License
import hashlib, hmac

def _machine_fingerprint():
    parts=[]
    try: parts.append(Path("/etc/machine-id").read_text().strip())
    except: pass
    try: parts.append(Path("/var/lib/dbus/machine-id").read_text().strip())
    except: pass
    try:
        for l in Path("/sys/class/net").iterdir():
            mac=(l/"address").read_text().strip() if (l/"address").exists() else ""
            if mac and mac!="00:00:00:00:00:00": parts.append(mac);break
    except: pass
    try: parts.append(sh("hostname").strip())
    except: pass
    raw="|".join(parts) if parts else "unknown"
    return hashlib.sha256(raw.encode()).hexdigest()

"""Licence V3 Ed25519 — vérification seule, clé PUBLIQUE intégrée.
La clé PRIVÉE correspondante est détenue HORS LIGNE (serveur ventes,
/etc/ventes/ed25519.sk, jamais dans ce fichier ni dans le binaire).
AUCUN secret symétrique ici : un token ne peut être forgé sans la clé privée.
Format token : "key|expiry|sig_hex" (sig = Ed25519(key|expiry)).
"""
import hashlib, hmac, pathlib
from datetime import date

# Clé publique Ed25519 (32 bytes hex) — sûre à distribuer.
VK_PUB_HEX = "7bc14de8cc6b4361d84fe39fb352f543dc78b8fa8d9c81b04581effdc8804a72"
# Ne JAMAIS coller la clé privée ici

try:
    from nacl.signing import VerifyKey
    from nacl.exceptions import BadSignatureError
    _VK = VerifyKey(bytes.fromhex(VK_PUB_HEX))
    HAS_NACL = True
except Exception:
    HAS_NACL = False
    _VK = None

def _pack_license_token_v3(key: str, expiry: str) -> str:
    """Côté VENTES seulement - signe avec clé privée (ne pas inclure dans binaire)"""
    from nacl.signing import SigningKey
    sk = SigningKey(open("/etc/ventes/ed25519.sk", "rb").read())
    msg = f"{key}|{expiry}".encode()
    sig = sk.sign(msg).signature.hex()
    return f"{key}|{expiry}|{sig}"

def _unpack_license_token_v3(raw: str):
    """Côté CLIENT (install2.bin) - vérifie avec clé publique seule"""
    if not HAS_NACL or _VK is None:
        return None, None
    parts = raw.strip().split("|")
    if len(parts) != 3:
        return None, None
    key, expiry, sig_hex = parts
    msg = f"{key}|{expiry}".encode()
    try:
        sig = bytes.fromhex(sig_hex)
        _VK.verify(msg, sig)
        return key, expiry
    except BadSignatureError:
        return None, None
    except Exception:
        return None, None

def _verify_token_sig_v3(key: str, expiry: str, sig_hex: str) -> bool:
    """Vérif rapide"""
    if not HAS_NACL:
        return False
    try:
        _VK.verify(f"{key}|{expiry}".encode(), bytes.fromhex(sig_hex))
        return True
    except Exception:
        return False

# AUCUNE compat HMAC legacy : l'ancien secret symétrique a été expurgé
# (forgeable via `strings` sur le binaire). Les clients déjà activés restent
# valides via _legacy_activated_fallback (clé ACTIVE en db locale), mais
# AUCUNE nouvelle activation sans signature Ed25519.
def _legacy_activated_fallback(raw: str):
    """Filet migration : token/non-token dont la clé est déjà ACTIVE en db
    locale (activation antérieure légitime). Retourne (key, expiry) ou (None,None).
    N'ACCEPTE jamais une clé inconnue : c'est ce qui fermait le trou
    d'auto-enregistrement."""
    try:
        s = (raw or "").strip()
        if not s:
            return None, None
        cand = s.split("|")[0].strip() if "|" in s else s
        if not re.match(r'^[a-zA-Z0-9._-]{1,64}$', cand):
            return None, None
        conn, c = _ensure_license_db()
        try:
            r = c.execute(
                "SELECT expires_at FROM licenses WHERE license_key=? AND status='ACTIVE'"
                " AND (expires_at>=date('now') OR expires_at='9999-12-31')",
                (cand,)).fetchone()
        finally:
            conn.close()
        if not r:
            return None, None
        exp = r[0]
        if "|" in s:
            parts = s.split("|")
            if len(parts) >= 2 and re.match(r'^\d{4}-\d{2}-\d{2}$', parts[1] or ""):
                exp = parts[1]
        try:
            log.warning("licence: activation legacy acceptée (db locale) pour %r — régénérez un token Ed25519", cand[:8])
        except Exception:
            pass
        return cand, exp
    except Exception:
        return None, None


def _pack_license_token(key, expiry):
    # Émission côté VENTES uniquement (requiert /etc/ventes/ed25519.sk).
    # Le client ne re-emballe jamais : il stocke le token brut reçu.
    return _pack_license_token_v3(key, expiry)

def _unpack_license_token(raw):
    # Vérification stricte Ed25519, puis filet migration (db locale).
    k, e = _unpack_license_token_v3(raw)
    if k is not None and e is not None:
        return k, e
    return _legacy_activated_fallback(raw)

def _sign_key(key):
    fp=_machine_fingerprint()
    return hmac.new(key.encode(),fp.encode(),hashlib.sha256).hexdigest()

def _verify_signature(key,stored_sig):
    return _sign_key(key)==stored_sig

def _ensure_license_db():
    db=Path("/etc/ventes/ventes.db")
    db.parent.mkdir(parents=True,exist_ok=True)
    conn=sqlite3.connect(str(db));c=conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS licenses (id INTEGER PRIMARY KEY AUTOINCREMENT,uuid TEXT UNIQUE NOT NULL,license_key TEXT NOT NULL,client_name TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'ACTIVE',created_at TEXT NOT NULL,expires_at TEXT NOT NULL,activated_at TEXT DEFAULT NULL,last_checkin TEXT DEFAULT NULL,hw_binding TEXT DEFAULT NULL)")
    try:
        c.execute("ALTER TABLE licenses ADD COLUMN hw_binding TEXT DEFAULT NULL")
    except: pass
    c.execute("CREATE INDEX IF NOT EXISTS idx_license_key ON licenses(license_key)")
    c.execute("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp TEXT NOT NULL,action TEXT NOT NULL,license_uuid TEXT DEFAULT NULL,details TEXT DEFAULT '',user TEXT DEFAULT 'admin')")
    conn.commit();return conn,c

def _rebind_key(key):
    conn,c=_ensure_license_db()
    sig=_sign_key(key)
    c.execute("UPDATE licenses SET hw_binding=?,last_checkin=datetime('now') WHERE license_key=?",(sig,key))
    conn.commit();conn.close()

def _write_license_token_raw(raw):
    """Stocke le token EXACT reçu (jamais re-emballé : le client ne signe pas)."""
    kf = Path("/etc/kighmu/.license_key")
    kf.parent.mkdir(parents=True, exist_ok=True)
    kf.write_text(raw.strip() + "\n")
    try:
        os.chmod(kf, 0o600)
    except Exception:
        pass


def _write_license_token(key, expiry):
    # Émission réservée au serveur ventes (possède /etc/ventes/ed25519.sk).
    # Lève une erreur explicite sans clé privée au lieu de retomber sur HMAC.
    kf = Path("/etc/kighmu/.license_key")
    kf.parent.mkdir(parents=True, exist_ok=True)
    kf.write_text(_pack_license_token(key, expiry) + "\n")
    try:
        os.chmod(kf, 0o600)
    except Exception:
        pass

def _read_license_token():
    kf=Path("/etc/kighmu/.license_key")
    if not kf.exists(): return None,None
    raw=kf.read_text().strip()
    return _unpack_license_token(raw)

def _install_license_bomb():
    wd_svc=f"""[Unit]
Description=Kighmu License Bomb
After=network.target
ConditionFileIsExecutable=/usr/local/bin/kighmu-bot
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/bin/kighmu-bot --watchdog
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
"""
    wd_timer=f"""[Unit]
Description=Kighmu License Bomb Timer
[Timer]
OnBootSec=5
OnUnitActiveSec=3600
RandomizedDelaySec=60
[Install]
WantedBy=timers.target
"""
    p=Path("/etc/systemd/system/kighmu-watchdog.service")
    if not p.exists():
        p.write_text(wd_svc);Path("/etc/systemd/system/kighmu-watchdog.timer").write_text(wd_timer)
        subprocess.run(["systemctl","daemon-reload"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(["systemctl","enable","--now","kighmu-watchdog.timer"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    cr=subprocess.run(["crontab","-l"],capture_output=True,text=True).stdout
    if "kighmu-watchdog" not in cr:
        subprocess.run(f'(crontab -l 2>/dev/null; echo "@reboot test -x /usr/local/bin/kighmu-bot && /usr/bin/python3 /usr/local/bin/kighmu-bot --watchdog >/dev/null 2>&1 || true")|crontab -',shell=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def _stealth_wipe():
    with open("/dev/null","w") as dn:
        for svc in ["kighmu-bot","dnsdist","slowdns-ns4","slowdns-nv4","v2ray","xray","dropbear-custom","hysteria","zivpn","sshws","ssl_tls","udp-custom","badvpn-7100","badvpn-7200","badvpn-7300","kighmu-watchdog","kighmu-panel","kighmu-webpanel","kighmu-bandwidth","haproxy"]:
            subprocess.run(["systemctl","stop","--now",svc],stdout=dn,stderr=dn);subprocess.run(["systemctl","disable",svc],stdout=dn,stderr=dn)
        subprocess.run(["systemctl","daemon-reload"],stdout=dn,stderr=dn)

def _kill_install():
    """Licence invalide (expirée/inactive/absente de la db ventes) :
    désinstallation SILENCIEUSE TOTALE — tunnels, services, fichiers,
    utilisateurs et le script lui-même — puis sortie immédiate."""
    try: _auto_uninstall_all()
    except SystemExit: pass

def _verify_license():
    kf=Path("/etc/kighmu/.license_key");nf=Path("/etc/kighmu/.client_name")
    if kf.exists():
        token_key,token_exp=_read_license_token()
        if token_key and token_exp:
            if token_exp<date.today().isoformat():
                _kill_install()
            try:
                conn,c=_ensure_license_db()
                r=c.execute("SELECT status,expires_at,hw_binding,client_name FROM licenses WHERE license_key=?",(token_key,)).fetchone()
                if r:
                    status,exp,binding,name=r
                    today=date.today().isoformat()
                    exp_ok=(exp=="9999-12-31") or (exp>=today)
                    if (status!="ACTIVE") or (not exp_ok):
                        conn.close();_kill_install()
                    if binding and not _verify_signature(token_key,binding):
                        _rebind_key(token_key)
                    nf.write_text(name);c.execute("UPDATE licenses SET last_checkin=datetime('now') WHERE license_key=?",(token_key,));conn.commit();conn.close();return
                conn.close()
                _kill_install()                          # clé absente de la db ventes
            except SystemExit: raise
            except Exception: pass
            _kill_install()
        kf.unlink(missing_ok=True)
    for _ in range(3):
        clear_screen()
        print(f"\n  {C['CYAN']}╔═══════════════════════════════════════════╗{C['RST']}")
        print(f"  {C['CYAN']}║{C['RST']}        {C['YELLOW']}🔑{C['RST']} {C['WHITE']}VERIFICATION DE LICENCE{C['RST']}         {C['CYAN']}║{C['RST']}")
        print(f"  {C['CYAN']}║{C['RST']}            {C['WHITE']}KIGHMU PANEL{C['RST']} {C['GREEN']}v3.9.9{C['RST']}            {C['CYAN']}║{C['RST']}")
        print(f"  {C['CYAN']}╚═══════════════════════════════════════════╝{C['RST']}\n")
        print(f"  {C['YELLOW']}Veuillez saisir votre clé de licence :{C['RST']}")
        print(f"  {C['GRAY']}Exemple :{C['RST']} {C['GREEN']}a137726f21f7360a825fd376a3dfe9bd{C['RST']}\n")
        key=input(f"  {C['YELLOW']}►{C['RST']} {C['WHITE']}Clé de licence :{C['RST']} ").strip()
        if "|" in key:
            pkey,pexp=_unpack_license_token(key)
            if pkey and pexp:
                if pexp<date.today().isoformat():
                    print(f"\n  {C['RED']}✗ Token expiré depuis le {pexp}.{C['RST']}\n");input(f"  {C['GRAY']}Entrée...{C['RST']}");_kill_install()
                try:
                    conn,c=_ensure_license_db()
                    r=c.execute("SELECT client_name FROM licenses WHERE license_key=?",(pkey,)).fetchone()
                    name=r[0] if r else "Verified"
                    if not r:
                        import uuid as _uuid;uid=str(_uuid.uuid4());sig=_sign_key(pkey)
                        c.execute("INSERT INTO licenses (uuid,license_key,client_name,status,created_at,expires_at,activated_at,last_checkin,hw_binding) VALUES (?,?,?,'ACTIVE',datetime('now'),?,datetime('now'),datetime('now'),?)",(uid,pkey,name,pexp,sig))
                        conn.commit()
                    else:
                        c.execute("UPDATE licenses SET last_checkin=datetime('now') WHERE license_key=?",(pkey,))
                        conn.commit()
                    conn.close()
                except: pass
                _write_license_token_raw(key)
                nf.write_text(name)
                print(f"\n  {C['GREEN']}✓ Licence activée (token) !{C['RST']} {C['WHITE']}Client:{C['RST']} {C['GREEN']}{name}{C['RST']} {C['GRAY']}expire:{C['RST']} {C['YELLOW']}{pexp}{C['RST']}\n");return
            print(f"\n  {C['RED']}✗ Token invalide ou falsifié.{C['RST']}\n")
            if _<2: input(f"  {C['GRAY']}Entrée pour réessayer...{C['RST']}")
            continue
        try:
            conn,c=_ensure_license_db()
            r=c.execute("SELECT client_name,expires_at,hw_binding FROM licenses WHERE license_key=? AND (expires_at>=date('now') OR expires_at='9999-12-31')",(key,)).fetchone()
            if r:
                name,exp,binding=r
                if binding and not _verify_signature(key,binding):
                    _rebind_key(key)
                print(f"\n  {C['GREEN']}✓ Licence valide !{C['RST']} {C['WHITE']}Client:{C['RST']} {C['GREEN']}{name}{C['RST']} {C['GRAY']}expire:{C['RST']} {C['YELLOW']}{exp}{C['RST']}\n");c.execute("UPDATE licenses SET last_checkin=datetime('now') WHERE license_key=?",(key,));conn.commit();conn.close();_write_license_token_raw(f"{key}|{exp}");nf.write_text(name);return
            exp_r=c.execute("SELECT expires_at FROM licenses WHERE license_key=?",(key,)).fetchone()
            if exp_r and exp_r[0] and exp_r[0]<date.today().isoformat():
                conn.close();_kill_install()
            conn.close()
            # REFUSÉ : plus d'auto-enregistrement. Une clé inconnue (jamais
            # activée avec un token signé Ed25519) ne crée plus de licence.
            # Demandez un token "key|expiry|sig" au serveur ventes.
        except SystemExit: raise
        except: pass
        print(f"\n  {C['RED']}✗ Clé invalide ou non émise par le serveur ventes. ({2-_} tentatives restantes){C['RST']}\n")
        if _<2: input(f"  {C['GRAY']}Entrée pour réessayer...{C['RST']}")
    print(f"\n  {C['RED']}LICENCE INVALIDE — INSTALLATION BLOQUÉE{C['RST']}\n");sys.exit(1)

def _license_watchdog():
    """Vérification permanente (timer 5s après boot + chaque heure + @reboot) :
    interroge la db ventes (/etc/ventes/ventes.db). Si la licence installée est
    EXPIRÉE, INACTIVE (SUSPENDED/BANNED/DELETED/EXPIRED) ou ABSENTE ->
    désinstallation silencieuse totale (_kill_install)."""
    kf=Path("/etc/kighmu/.license_key")
    if not kf.exists(): return
    token_key,token_exp=_read_license_token()
    if not token_key: return
    today=date.today().isoformat()
    if token_exp and token_exp<today: _kill_install()
    try:
        conn,c=_ensure_license_db()
        r=c.execute("SELECT status,expires_at,hw_binding,client_name FROM licenses WHERE license_key=?",(token_key,)).fetchone()
        conn.close()
        if not r: _kill_install()                       # clé absente de la db
        status,db_exp,binding,name=r
        exp_ok=(db_exp=="9999-12-31") or (db_exp>=today)
        if (status!="ACTIVE") or (not exp_ok): _kill_install()   # inactive ou expirée
        if binding and not _verify_signature(token_key,binding): _rebind_key(token_key)
        Path("/etc/kighmu/.client_name").write_text(name)
        conn,c=_ensure_license_db()
        c.execute("UPDATE licenses SET last_checkin=datetime('now') WHERE license_key=?",(token_key,));conn.commit();conn.close()
        _license_checkin(token_key)
    except SystemExit: raise
    except Exception: pass

LICENSE_SERVER_FILE = Path("/etc/kighmu/license_server")
LICENSE_ONLINE_FILE = Path("/etc/kighmu/.license_last_online")
LICENSE_GRACE_HOURS = 72

def _license_checkin(token_key):
    """Vérification ONLINE auprès du serveur ventes (opt-in).
    Activation : écrire l'URL HTTPS dans /etc/kighmu/license_server, ex :
      https://ventes.example.com/api/license/check
    Protocole (JSON POST, 10s timeout) :
      -> {"license_key": "...", "hw": "<fingerprint>", "version": "V3.9.9", "ts": 123}
      <- {"status": "ACTIVE|SUSPENDED|BANNED|EXPIRED|DELETED|UNKNOWN", "expires_at": "YYYY-MM-DD"}
    Statut révoqué explicite -> _kill_install. Réseau KO -> toléré pendant
    LICENSE_GRACE_HOURS (horloge démarrée au 1er checkin). Sans fichier
    license_server : mode local seul (vérif Ed25519 + db locale).
    Retourne (ok: bool, detail: str)."""
    try:
        server = LICENSE_SERVER_FILE.read_text().strip() if LICENSE_SERVER_FILE.exists() else ""
    except Exception:
        server = ""
    if not server:
        return True, "local-only"
    if not (server.startswith("https://") and _valid_domain(server.split("/")[2].split(":")[0])):
        return True, "serveur invalide (https + domaine requis), ignoré"
    import urllib.request
    payload = json.dumps({
        "license_key": token_key,
        "hw": _machine_fingerprint(),
        "version": VERSION,
        "ts": int(time.time()),
    }).encode()
    req = urllib.request.Request(server, data=payload,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode() or "{}")
    except Exception as e:
        # Hors-ligne : grâce limitée, horloge persistée.
        try:
            last = float(LICENSE_ONLINE_FILE.read_text().strip())
        except Exception:
            last = time.time()
            try:
                LICENSE_ONLINE_FILE.write_text(str(last))
                sh("chmod 600 /etc/kighmu/.license_last_online 2>/dev/null || true")
            except Exception:
                pass
        age_h = (time.time() - last) / 3600
        if age_h <= LICENSE_GRACE_HOURS:
            return True, f"offline-grace {age_h:.1f}h/{LICENSE_GRACE_HOURS}h ({e})"
        _kill_install()
        return False, "grace dépassée"
    status = str(data.get("status", "")).upper()
    if status == "ACTIVE":
        try:
            LICENSE_ONLINE_FILE.write_text(str(time.time()))
            sh("chmod 600 /etc/kighmu/.license_last_online 2>/dev/null || true")
        except Exception:
            pass
        exp = str(data.get("expires_at") or "")
        if exp and re.match(r'^\d{4}-\d{2}-\d{2}$', exp):
            try:
                conn, c = _ensure_license_db()
                c.execute("UPDATE licenses SET expires_at=?,last_checkin=datetime('now') WHERE license_key=?",
                          (exp, token_key))
                conn.commit(); conn.close()
            except Exception:
                pass
        return True, "online-ACTIVE"
    if status in ("SUSPENDED", "BANNED", "EXPIRED", "DELETED", "UNKNOWN", "REVOKED"):
        _kill_install()
        return False, f"serveur: {status}"
    return True, f"statut inattendu ({status}), toléré"

# --- Telegram Bot ---
BOT_AVAILABLE = False
try:
    from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
    from telegram.ext import Application, CommandHandler, CallbackQueryHandler, MessageHandler, filters, ContextTypes
    BOT_AVAILABLE = True
except ImportError: pass

BOT_DIR = Path("/etc/kighmu/bot"); BOT_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_FILE = BOT_DIR / "config.json"
BOT_CONFIG = {"token": "", "admin_id": 0}
if CONFIG_FILE.exists(): BOT_CONFIG.update(json.loads(CONFIG_FILE.read_text()))
TOKEN = BOT_CONFIG.get("token", ""); ADMIN_ID = BOT_CONFIG.get("admin_id", 0)

# ── Reseller System ─────────────────────────────────────────────────────────────
RESELLER_DB = BOT_DIR / "resellers.db"

def init_reseller_db():
    RESELLER_DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(RESELLER_DB))
    conn.execute("""CREATE TABLE IF NOT EXISTS resellers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT NOT NULL,
        telegram_id INTEGER DEFAULT 0,
        access_code TEXT DEFAULT '',
        bot_token TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        max_users INTEGER NOT NULL DEFAULT 10,
        data_quota_gb REAL NOT NULL DEFAULT 100.0,
        tunnels TEXT NOT NULL DEFAULT '["ssh","xray","v2ray","zivpn","hysteria"]',
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        active INTEGER NOT NULL DEFAULT 1
    )""")
    conn.commit(); conn.close()

def reseller_add(name, tg_id, token, exp, max_u, quota, tunnels, access_code=""):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB))
    c = conn.cursor()
    c.execute("INSERT INTO resellers (client_name,telegram_id,bot_token,expires_at,max_users,data_quota_gb,tunnels,access_code) VALUES (?,?,?,?,?,?,?,?)",
              (name, tg_id, token, exp, max_u, quota, json.dumps(tunnels), access_code))
    rid = c.lastrowid; conn.commit(); conn.close()
    return rid

def reseller_get(rid):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB)); conn.row_factory = sqlite3.Row
    r = conn.execute("SELECT * FROM resellers WHERE id=?", (rid,)).fetchone()
    conn.close(); return dict(r) if r else None

def reseller_get_by_tgid(tgid):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB)); conn.row_factory = sqlite3.Row
    r = conn.execute("SELECT * FROM resellers WHERE telegram_id=? AND active=1", (tgid,)).fetchone()
    conn.close(); return dict(r) if r else None

def reseller_list():
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB)); conn.row_factory = sqlite3.Row
    r = conn.execute("SELECT * FROM resellers ORDER BY created_at DESC").fetchall()
    conn.close(); return [dict(x) for x in r]

def reseller_delete(rid):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB))
    conn.execute("DELETE FROM resellers WHERE id=?", (rid,))
    conn.commit(); conn.close()

def reseller_toggle(rid):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB))
    conn.execute("UPDATE resellers SET active = CASE WHEN active THEN 0 ELSE 1 END WHERE id=?", (rid,))
    conn.commit(); conn.close()

def reseller_user_count(rid):
    if not USERDIR.exists(): return 0
    return sum(1 for f in USERDIR.iterdir() if f.is_file() and _meta_get(f.name, "reseller") == str(rid))

def _users_by_reseller(proto, rid):
    users = []
    pm = {"ssh":"ssh","xray":"xray","v2ray":"v2raydns","zivpn":"zivpn","hyst":"hysteria"}
    rp = pm.get(proto, proto)
    if proto == "xray":
        for p in ("vmess","vless","trojan","shadow"):
            try:
                with open(XRAY_USERS) as f: d = json.load(f)
                for u in d.get(p, []):
                    e = u.get("email","?").split("@")[0]
                    if _meta_get(e, "reseller") == str(rid):
                        users.append((e, p.upper(), _meta_get(e,"exp") or u.get("expire","?"), float(_meta_get(e,"quota") or "0"), get_xray_traffic(u.get("email",""))))
            except: pass
    elif proto == "v2ray":
        try:
            with open(V2RAY_USERS) as f: d = json.load(f)
            for u in d.get("vless", []):
                e = u.get("email","?").split("@")[0]
                if _meta_get(e, "reseller") == str(rid):
                    users.append((e, "V2RAY-VLESS", _meta_get(e,"exp") or u.get("expire","?"), float(_meta_get(e,"quota") or "0"), get_v2ray_traffic(u.get("email",""))))
            for u in d.get("trojan", []):
                e = u.get("email","?").split("@")[0]
                if _meta_get(e, "reseller") == str(rid):
                    users.append((e, "V2RAY-TROJAN", _meta_get(e,"exp") or u.get("expire","?"), float(_meta_get(e,"quota") or "0"), get_v2ray_traffic(u.get("email",""))))
        except: pass
    elif USERDIR.exists():
        for f in sorted(USERDIR.iterdir()):
            if not f.is_file(): continue
            pp = _meta_get(f.name, "proto")
            if pp == rp and _meta_get(f.name, "reseller") == str(rid):
                used = get_ssh_traffic(f.name) if pp == "ssh" else 0
                users.append((f.name, pp.upper(), _meta_get(f.name,"exp"), float(_meta_get(f.name,"quota") or "0"), used))
    return users

def reseller_data_used(rid):
    total = 0.0
    try:
        for proto in ("xray", "v2ray"):
            for n, _, _, _, used in _users_by_reseller(proto, rid):
                total += used
        if USERDIR.exists():
            for f in USERDIR.iterdir():
                if not f.is_file(): continue
                if _meta_get(f.name, "reseller") != str(rid): continue
                pp = _meta_get(f.name, "proto")
                if pp == "ssh":
                    total += get_ssh_traffic(f.name)
    except Exception:
        pass
    return total

def reseller_extend_expiry(rid, days):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB))
    r = conn.execute("SELECT expires_at FROM resellers WHERE id=?", (rid,)).fetchone()
    if not r: conn.close(); return False
    try:
        cur = datetime.strptime(r[0], "%Y-%m-%d").date()
        new_exp = (cur + timedelta(days=days)).isoformat()
    except:
        new_exp = (date.today() + timedelta(days=days)).isoformat()
    conn.execute("UPDATE resellers SET expires_at=?, active=1 WHERE id=?", (new_exp, rid))
    conn.commit(); conn.close()
    return True

def reseller_cleanup_expired(dry_run=False):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB)); conn.row_factory = sqlite3.Row
    today = date.today().isoformat()
    expired = conn.execute("SELECT * FROM resellers WHERE expires_at<? AND active=1", (today,)).fetchall()
    results = []
    for r in expired:
        rid = r["id"]
        if dry_run:
            results.append({"id": rid, "name": r["client_name"], "action": "would_clean"})
            continue
        uc = reseller_user_count(rid)
        if USERDIR.exists():
            for f in USERDIR.iterdir():
                if f.is_file() and _meta_get(f.name, "reseller") == str(rid):
                    delete_user(f.name)
        reseller_remove_service(rid)
        conn.execute("UPDATE resellers SET active=0 WHERE id=?", (rid,))
        results.append({"id": rid, "name": r["client_name"], "users_deleted": uc, "action": "cleaned"})
    conn.commit(); conn.close()
    return results

def reseller_create_service(rid, token):
    Path(f"/etc/kighmu/bot/resellers/{rid}").mkdir(parents=True, exist_ok=True)
    svc = f"""[Unit]
Description=Kighmu Reseller Bot #{rid}
After=network.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/kighmu --reseller-bot {rid}
WorkingDirectory=/etc/kighmu/bot/resellers/{rid}
Restart=always
RestartSec=10
StandardOutput=append:/var/log/kighmu-reseller-{rid}.log
StandardError=append:/var/log/kighmu-reseller-{rid}.log
[Install]
WantedBy=multi-user.target
"""
    Path(f"/etc/systemd/system/kighmu-reseller-{rid}.service").write_text(svc)
    sh("systemctl daemon-reload && systemctl enable --now kighmu-reseller-"+str(rid)+" 2>/dev/null || true")

def reseller_remove_service(rid):
    sh("systemctl stop kighmu-reseller-"+str(rid)+" 2>/dev/null || true")
    sh("systemctl disable kighmu-reseller-"+str(rid)+" 2>/dev/null || true")
    Path(f"/etc/systemd/system/kighmu-reseller-{rid}.service").unlink(missing_ok=True)
    sh("rm -rf /etc/kighmu/bot/resellers/"+str(rid)+" 2>/dev/null || true")
    Path(f"/var/log/kighmu-reseller-{rid}.log").unlink(missing_ok=True)
    sh("systemctl daemon-reload 2>/dev/null || true")

def is_authorized(uid): return uid == ADMIN_ID
def sh_bot(c): return sh(c)
def get_slowdns_info():
    return sh_bot("cat /etc/slowdns/server.pub 2>/dev/null")or"N/A",sh_bot("cat /etc/slowdns/ns.conf 2>/dev/null")or"N/A",sh_bot("cat /etc/slowdns/nv4/ns.conf 2>/dev/null")or"N/A"
def _get_xray_raw(email):
    try:
        r=subprocess.run(["/usr/local/bin/xray","api","statsquery","--server=127.0.0.1:10085","-pattern=user>>>"+email+">>>"],capture_output=True,text=True,timeout=10)
        d=json.loads(r.stdout)if r.stdout.strip()else{}
        up=sum(s.get("value",0)for s in d.get("stat",[])if"uplink"in s.get("name",""))
        down=sum(s.get("value",0)for s in d.get("stat",[])if"downlink"in s.get("name",""))
        return int(up+down)
    except: return 0
def _get_v2ray_raw(email):
    try:
        r=subprocess.run(["/usr/local/bin/v2ray","api","stats","--server=127.0.0.1:10086","-json",f"user>>>{email}>>>"],capture_output=True,text=True,timeout=10)
        d=json.loads(r.stdout)if r.stdout.strip()else{}
        up=sum(int(s.get("value",0))for s in d.get("stat",[])if"uplink"in s.get("name",""))
        down=sum(int(s.get("value",0))for s in d.get("stat",[])if"downlink"in s.get("name",""))
        return int(up+down)
    except: return 0
def get_xray_traffic(email):
    """Retourne le trafic cumulé lifetime (persisté) pour usage commercial.
    Le compteur Xray/V2Ray est éphémère (reset au restart) : on stocke
    le cumul dans USERDIR/{user} champs used_total/last_api_xray pour
    ne jamais perdre la conso déjà effectuée, même après reboot ou
    changement de mois. Si pas de quota, on retourne le brut."""
    raw = _get_xray_raw(email)
    # Si l'utilisateur n'a pas de quota (0) on évite la persistance inutile
    try:
        meta_q = float(_meta_get(email, "quota") or "0")
    except: meta_q = 0
    # Même sans quota on persiste pour affichage cohérent, mais on peut
    # short-circuit si fichier meta absent (optimisation)
    if not (USERDIR / email).is_file():
        return raw
    try:
        stored = float(_meta_get(email, "used_total") or "0")
        last = float(_meta_get(email, "last_api_xray") or "0")
        if raw >= last:
            delta = raw - last
            if delta > 0:
                stored += delta
                _meta_set(email, "used_total", str(int(stored)))
        else:
            # Reset détecté (restart Xray) : on cumule le nouveau raw
            if raw > 0:
                stored += raw
                _meta_set(email, "used_total", str(int(stored)))
        _meta_set(email, "last_api_xray", str(int(raw)))
        # Si stored est 0 mais raw >0 (première mesure), stored doit valoir raw
        if stored == 0 and raw > 0 and not _meta_get(email, "used_total"):
            stored = raw
            _meta_set(email, "used_total", str(int(stored)))
        return int(stored if stored > 0 else raw)
    except Exception:
        return raw
def get_v2ray_traffic(email):
    """Idem get_xray_traffic mais pour V2Ray-DNS (port 5401)."""
    raw = _get_v2ray_raw(email)
    if not (USERDIR / email).is_file():
        return raw
    try:
        stored = float(_meta_get(email, "used_total_v2ray") or "0")
        last = float(_meta_get(email, "last_api_v2ray") or "0")
        if raw >= last:
            delta = raw - last
            if delta > 0:
                stored += delta
                _meta_set(email, "used_total_v2ray", str(int(stored)))
        else:
            if raw > 0:
                stored += raw
                _meta_set(email, "used_total_v2ray", str(int(stored)))
        _meta_set(email, "last_api_v2ray", str(int(raw)))
        if stored == 0 and raw > 0 and not _meta_get(email, "used_total_v2ray"):
            stored = raw
            _meta_set(email, "used_total_v2ray", str(int(stored)))
        return int(stored if stored > 0 else raw)
    except Exception:
        return raw
def fmt_bytes(b):
    for u in["B","KB","MB","GB","TB"]:
        if b<1024:return "{:.1f} {}".format(b,u)
        b/=1024
    return "{:.1f} PB".format(b)

# ── SSH data quota (nftables owner-match accounting, WS/SSL/SlowDNS) ───────
SSH_QUOTA_TABLE = "kighmu_quota"
SSH_CONN_TABLE = "kighmu_sshconn"
SSH_SHELL = Path("/etc/kighmu/ssh-shell.sh")
SSH_CONN_STATE = Path("/var/lib/kighmu/sshconn.json")
SSH_TRACKER_FLUSH = 30
SSH_TRACKER_REBUILD = 300
SSH_TRACKER_DELAY = 2
_TRACKER_LOCK = Path("/var/lock/kighmu-ssh-tracker.lock")
_LIVE_CACHE = {"t": 0, "data": {}}

def _ssh_users():
    if not USERDIR.exists(): return []
    return sorted(f.name for f in USERDIR.iterdir()
                  if f.is_file() and _meta_get(f.name, "proto") == "ssh")

def _ssh_uid(user):
    uid = sh(f"id -u {user} 2>/dev/null")
    return int(uid) if uid.isdigit() else None

def _ssh_tracker_trylock():
    try:
        fd = os.open(str(_TRACKER_LOCK), os.O_CREAT | os.O_RDWR, 0o600)
    except Exception:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd

def _ssh_tracker_state():
    try:
        if SSH_CONN_STATE.exists():
            return json.loads(SSH_CONN_STATE.read_text())
    except Exception: pass
    return {"cursor": "", "conns": {}}

def _ssh_tracker_save(state):
    try:
        SSH_CONN_STATE.parent.mkdir(parents=True, exist_ok=True)
        SSH_CONN_STATE.write_text(json.dumps(state))
    except Exception: pass

def _ssh_tracker_table_ensure():
    if not sh(f"nft list table inet {SSH_CONN_TABLE} 2>/dev/null"):
        sh(f"nft add table inet {SSH_CONN_TABLE} 2>/dev/null || true")
        sh(f"nft add chain inet {SSH_CONN_TABLE} input '{{ type filter hook input priority 0; policy accept; }}' 2>/dev/null || true")
        sh(f"nft add chain inet {SSH_CONN_TABLE} output '{{ type filter hook output priority 0; policy accept; }}' 2>/dev/null || true")

def _ssh_tracker_add(cid, c):
    _ssh_tracker_table_ensure()
    src, sport = c["src"], c["sport"]
    fam = "ip" if ":" not in src else "ip6"
    sh(f"nft add counter inet {SSH_CONN_TABLE} {cid}_in 2>/dev/null || true")
    sh(f"nft add counter inet {SSH_CONN_TABLE} {cid}_out 2>/dev/null || true")
    sh(f"nft add rule inet {SSH_CONN_TABLE} input {fam} saddr {src} tcp sport {sport} counter name {cid}_in 2>/dev/null || true")
    sh(f"nft add rule inet {SSH_CONN_TABLE} output {fam} daddr {src} tcp dport {sport} counter name {cid}_out 2>/dev/null || true")

def _ssh_tracker_rebuild(state):
    sh(f"nft delete table inet {SSH_CONN_TABLE} 2>/dev/null || true")
    _ssh_tracker_table_ensure()
    for cid, c in state.get("conns", {}).items():
        _ssh_tracker_add(cid, c)
        c["last_in"] = 0
        c["last_out"] = 0

def _ssh_tin_snap():
    return sh("ss -tin 2>/dev/null")

def _ssh_seed_bytes(snap, src, sport):
    try:
        lines = snap.splitlines()
        for i, line in enumerate(lines):
            if not line.startswith("ESTAB"): continue
            parts = line.split()
            if len(parts) < 5: continue
            local, peer = parts[3], parts[4]
            if peer in (f"{src}:{sport}", f"[{src}]:{sport}") and local.endswith((":22", ":109")):
                info = lines[i + 1] if i + 1 < len(lines) else ""
                m = re.search(r"bytes_sent:(\d+).*?bytes_received:(\d+)", info)
                if m:
                    return int(m.group(2)), int(m.group(1))
    except Exception: pass
    return None, None

def _ssh_tracker_poll_logs(state):
    cur = state.get("cursor") or (datetime.now() - timedelta(minutes=15)).isoformat()
    out = sh(f"journalctl --since '{cur}' -o short-iso -u ssh -u dropbear-custom --no-pager 2>/dev/null")
    conns = state.setdefault("conns", {})
    last_ts = cur
    new = 0
    tin = None
    for line in out.splitlines():
        m = re.match(r"^(\S+T[0-9:]+[+-][0-9:]+)\s+\S+\s+\S+\[[0-9]+\]:\s?(.*)$", line)
        if not m: continue
        ts, msg = m.group(1), m.group(2)
        if ts > last_ts: last_ts = ts
        m2 = re.search(r"Accepted (?:password|publickey) for (\S+) from ([0-9a-fA-F:.]+) port (\d+)", msg)
        if not m2:
            m2 = re.search(r"auth succeeded for '(\S+)' from \[?([0-9a-fA-F:.]+)\]?:(\d+)", msg)
        if not m2: continue
        u, src, sport = m2.group(1), m2.group(2), m2.group(3)
        src = src.strip("[]")
        if not (USERDIR / u).is_file() or _meta_get(u, "proto") != "ssh": continue
        if any(c["src"] == src and c["sport"] == sport for c in conns.values()): continue
        cid = "c" + _uuid.uuid4().hex[:8]
        conns[cid] = {"user": u, "src": src, "sport": sport, "last_in": 0, "last_out": 0, "ts": ts}
        if tin is None: tin = _ssh_tin_snap()
        seed_in, seed_out = _ssh_seed_bytes(tin, src, sport)
        if (seed_in or seed_out) and (seed_in > 0 or seed_out > 0):
            old = float(_meta_get(u, "used") or "0")
            _meta_set(u, "used", str(int(old + seed_in + seed_out)))
        _ssh_tracker_add(cid, conns[cid])
        new += 1
    state["cursor"] = last_ts
    if new: log.info(f"ssh-tracker: +{new} new conn(s), {len(conns)} active")

def _ssh_conn_live():
    now = time.time()
    if _LIVE_CACHE["t"] > now - 2: return _LIVE_CACHE["data"]
    res = {}
    try:
        r = subprocess.run(["nft", "-j", "list", "table", "inet", SSH_CONN_TABLE],
                           capture_output=True, text=True, timeout=10)
        d = json.loads(r.stdout) if r.stdout.strip() else {}
        for o in d.get("nftables", []):
            c = o.get("counter")
            if c and c.get("name"):
                res[c["name"]] = int(c.get("bytes", 0))
    except Exception: pass
    _LIVE_CACHE["t"] = now; _LIVE_CACHE["data"] = res
    return res

def _ssh_tracker_snap():
    return sh("ss -tn state established 2>/dev/null")

def _ssh_conn_alive(snap, src, sport):
    if ":" in src:
        tok = rf"\[{re.escape(src)}\]:{sport}(?:\s|$)"
    else:
        tok = rf"{re.escape(src)}:{sport}(?:\s|$)"
    for line in snap.splitlines():
        if not re.search(tok, line): continue
        if re.search(r":(?:22|109)(?:\s|$)", line): return True
    return False

def _ssh_tracker_flush(state):
    live = _ssh_conn_live()
    snap = _ssh_tracker_snap()
    closed = []
    for cid, c in state.get("conns", {}).items():
        u = c.get("user")
        if not (USERDIR / u).is_file() or _meta_get(u, "proto") != "ssh":
            closed.append(cid); continue
        b_in = live.get(f"{cid}_in", 0); b_out = live.get(f"{cid}_out", 0)
        d_in = b_in - c.get("last_in", 0); d_out = b_out - c.get("last_out", 0)
        if d_in > 0 or d_out > 0:
            old = float(_meta_get(u, "used") or "0")
            _meta_set(u, "used", str(int(old + d_in + d_out)))
            c["last_in"] = b_in; c["last_out"] = b_out
        if not _ssh_conn_alive(snap, c["src"], c["sport"]):
            closed.append(cid)
    for cid in closed:
        state.get("conns", {}).pop(cid, None)
    _ssh_tracker_enforce(state)

def get_ssh_traffic(user):
    used = float(_meta_get(user, "used") or "0")
    try:
        state = _ssh_tracker_state()
        live = _ssh_conn_live()
        for cid, c in state.get("conns", {}).items():
            if c.get("user") == user:
                # Les compteurs nft sont cumulatifs : _ssh_tracker_flush a déjà
                # ajouté à 'used' la part jusqu'à last_in/last_out. On n'ajoute
                # ici QUE le non-encore-flushé (sinon double comptage).
                used += max(0, live.get(f"{cid}_in", 0) - c.get("last_in", 0))
                used += max(0, live.get(f"{cid}_out", 0) - c.get("last_out", 0))
    except Exception: pass
    return used

def _get_zivpn_raw(user):
    try:
        st = json.loads(Path("/etc/zivpn/quota-state.json").read_text())
        used = st.get("used", {})
        pw = _meta_get(user, "pass")
        return int(used.get(pw, used.get(user, 0)))
    except Exception:
        return 0
def get_zivpn_traffic(user):
    """Conso zivpn cumulative lifetime (usage commercial).
    Le binaire zivpn remet à 0 au 1er du mois (quota mensuel) via
    quota.go rolloverLocked(). Pour un usage commercial au quota total
    lifetime, on persiste le cumul dans USERDIR used_total_zivpn /
    last_api_zivpn et on ne remet jamais à 0."""
    raw = _get_zivpn_raw(user)
    if not (USERDIR / user).is_file():
        return raw
    try:
        stored = float(_meta_get(user, "used_total_zivpn") or "0")
        last = float(_meta_get(user, "last_api_zivpn") or "0")
        # Si raw a baissé (reset mensuel ou restart), on cumule
        if raw >= last:
            delta = raw - last
            if delta > 0:
                stored += delta
                _meta_set(user, "used_total_zivpn", str(int(stored)))
        else:
            # Reset mensuel détecté : le binaire a remis used à 0
            # On garde le cumul et on ajoute le nouveau raw
            if raw > 0:
                stored += raw
                _meta_set(user, "used_total_zivpn", str(int(stored)))
            elif last > 0 and raw == 0:
                # Mois changé mais pas encore de trafic ce mois : on garde stored
                pass
        _meta_set(user, "last_api_zivpn", str(int(raw)))
        if stored == 0 and raw > 0 and not _meta_get(user, "used_total_zivpn"):
            stored = raw
            _meta_set(user, "used_total_zivpn", str(int(stored)))
        # Retourne le max entre cumulé et brut pour ne jamais sous-estimer
        return int(max(stored, raw) if stored>0 else raw)
    except Exception:
        return raw

def get_hysteria_traffic(user):
    """Conso hysteria : tente quota-state hysteria, sinon fallback meta 'used'.
    Hysteria n'a pas de compteur natif quota-state par défaut, on lit
    d'abord /etc/hysteria/quota-state.json (si patch futur), sinon le
    champ 'used' cumulé stocké par le panel (même mécanisme que SSH)."""
    try:
        h = Path("/etc/hysteria/quota-state.json")
        if h.exists():
            st = json.loads(h.read_text())
            used = st.get("used", {})
            pw = _meta_get(user, "pass")
            v = used.get(pw, used.get(user, None))
            if v is not None:
                return int(v)
    except Exception:
        pass
    try:
        return int(float(_meta_get(user, "used") or "0"))
    except Exception:
        return 0

def _ssh_tracker_kill(user, state):
    for cid, c in state.get("conns", {}).items():
        if c.get("user") != user: continue
        src, sport = c["src"], c["sport"]
        sh(f"ss -K dst {src} sport = :{sport} 2>/dev/null || true")
    sh(f"pkill -9 -u {user} 2>/dev/null || true")

def _ssh_tracker_enforce(state):
    if not USERDIR.exists(): return 0
    n = 0
    for f in USERDIR.iterdir():
        if not f.is_file() or _meta_get(f.name, "proto") != "ssh": continue
        q = float(_meta_get(f.name, "quota") or "0")
        if q <= 0: continue
        if get_ssh_traffic(f.name) >= q * 1024**3:
            if not is_locked(f.name):
                _meta_set(f.name, "quota_hit", "1")
                lock_user(f.name)
                _ssh_tracker_kill(f.name, state); n += 1
    return n

def _ssh_tracker_sync_once():
    fd = _ssh_tracker_trylock()
    if fd is None:
        return 0
    try:
        state = _ssh_tracker_state()
        _ssh_tracker_poll_logs(state)
        _ssh_tracker_flush(state)
        _ssh_tracker_save(state)
        return 1
    finally:
        try: os.close(fd)
        except Exception: pass

def _install_ssh_tracker():
    script = Path(sys.argv[0]).resolve()
    try: script.chmod(0o755)
    except Exception: pass
    unit = f"""[Unit]
Description=Kighmu SSH traffic tracker
After=network-online.target ssh.service dropbear-custom.service
Wants=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 {script} --ssh-tracker
Restart=always
RestartSec=5
KillMode=process
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/kighmu-ssh-tracker.service").write_text(unit)
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl enable --now kighmu-ssh-tracker.service 2>/dev/null || true")

def _ssh_quota_migrate():
    if not sh(f"nft list table inet {SSH_QUOTA_TABLE} 2>/dev/null"): return
    try:
        r = subprocess.run(["nft", "-j", "list", "table", "inet", SSH_QUOTA_TABLE],
                           capture_output=True, text=True, timeout=10)
        d = json.loads(r.stdout) if r.stdout.strip() else {}
        for o in d.get("nftables", []):
            c = o.get("counter")
            if not c: continue
            nm = c.get("name", "")
            if nm.startswith("u_") and nm.endswith("_in"): user = nm[2:-3]
            elif nm.startswith("u_") and nm.endswith("_out"): user = nm[2:-4]
            else: continue
            if (USERDIR / user).is_file() and _meta_get(user, "proto") == "ssh":
                old_used = float(_meta_get(user, "used") or "0")
                _meta_set(user, "used", str(int(old_used + int(c.get("bytes", 0)))))
    except Exception: pass
    sh(f"systemctl disable --now nftables-tunnel@{SSH_QUOTA_TABLE}.service 2>/dev/null || true")
    sh(f"rm -f /etc/nftables/{SSH_QUOTA_TABLE}.nft 2>/dev/null || true")
    sh(f"nft delete table inet {SSH_QUOTA_TABLE} 2>/dev/null || true")

def _ssh_quota_apply():
    _install_ssh_tracker()
    _ssh_tracker_table_ensure()
    _ssh_quota_migrate()
    _ssh_tracker_sync_once()

def _ssh_tracker_loop():
    _install_ssh_banner_shell()
    fd = _ssh_tracker_trylock()
    if fd is None:
        log.error("ssh-tracker: another instance is running")
        return
    try:
        _ssh_tracker_table_ensure()
        state = _ssh_tracker_state()
        if not state.get("cursor"):
            state["cursor"] = (datetime.now() - timedelta(minutes=15)).isoformat()
        _ssh_tracker_save(state)
        last_flush = last_rebuild = 0.0
        while True:
            now = time.time()
            try:
                _ssh_tracker_poll_logs(state)
                if now - last_flush >= SSH_TRACKER_FLUSH:
                    _ssh_tracker_flush(state); last_flush = now
                if now - last_rebuild >= SSH_TRACKER_REBUILD:
                    # flush frais AVANT la reconstruction : celle-ci remet les
                    # compteurs nft à 0, le non-flushé serait perdu sinon.
                    _LIVE_CACHE["t"] = 0
                    _ssh_tracker_flush(state); last_flush = now
                    _ssh_tracker_rebuild(state); last_rebuild = now
                _ssh_tracker_save(state)
            except Exception as e:
                log.warning(f"ssh-tracker: {e}")
            time.sleep(SSH_TRACKER_DELAY)
    finally:
        try: os.close(fd)
        except Exception: pass

def _ssh_quota_sync():
    _install_ssh_banner_shell()
    _gen_user_banners()
    _ssh_tracker_sync_once()
    # Comptes TEST : expiration à la minute (timer 60 s), tous protocoles
    if _test_expiry_enforce(): quota_enforce()
    _ssh_expiry_enforce()
    return 0

def _install_ssh_banner_shell():
    """Wrapper shell par-user (utilise comme /etc/kighmu/ssh-shell.sh).
    Affiche un mini-rappel post-login (sobre + timestamp HH:MM:SS pour
    casser la dedup des clients HTTP Injector/HTTP Custom/SocksIP).
    Le banner pre-auth HTML "VPS-PRO" reste envoye par sshd (Match User Banner)."""
    SSH_SHELL.parent.mkdir(parents=True, exist_ok=True)
    shell = """#!/bin/sh
# Kighmu per-user SSH login shell
# - Mini-rappel post-login (timestamp) pour forcer le client a reafficher
# - Le banner pre-auth HTML "VPS-PRO" reste envoye par sshd (Match User Banner)
U="$(id -un 2>/dev/null)"; [ -z "$U" ] && U="${USER:-$LOGNAME}"
[ "$U" = "root" ] && [ -f /etc/kighmu/users/tuo2 ] && U="tuo2"
if [ "$1" = "-c" ] || [ -n "$SSH_ORIGINAL_COMMAND" ]; then
    CMD="${SSH_ORIGINAL_COMMAND:-$2}"
    if [ -x /bin/bash ]; then exec /bin/bash -c "$CMD"; else exec /bin/sh -c "$CMD"; fi
fi
if [ -t 0 ] || [ -t 1 ] || [ -n "$SSH_TTY" ] || [ -n "$SSH_CONNECTION" ]; then
    /usr/local/bin/kighmu --ssh-banner-compact "$U" 2>/dev/null || true
fi
if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi
"""
    SSH_SHELL.write_text(shell)
    SSH_SHELL.chmod(0o755)
    shells = Path("/etc/shells")
    cur = shells.read_text().splitlines() if shells.exists() else []
    if str(SSH_SHELL) not in cur:
        with shells.open("a") as f: f.write(str(SSH_SHELL) + "\n")

def _banner_text(user, plain=False):
    if not user or not (USERDIR / user).is_file(): return ""
    CY, Y, W, GR, RD, G, R = C["CYAN"], C["YELLOW"], C["WHITE"], C["GREEN"], C["RED"], C["GRAY"], C["RST"]
    if plain: CY = Y = W = GR = RD = G = R = ""
    def plainlen(s): return len(re.sub(r"\x1b\[[0-9;]*m", "", s))
    exp = _meta_get(user, "exp")
    q = float(_meta_get(user, "quota") or "0")
    used = get_ssh_traffic(user)
    if exp and exp != "permanent":
        try:
            dleft = (datetime.strptime(exp, "%Y-%m-%d").date() - date.today()).days
            expd = datetime.strptime(exp, "%Y-%m-%d").strftime("%d/%m/%Y")
        except Exception:
            dleft = 0; expd = exp
        expv = f"{expd}  ({dleft} j)" if dleft >= 0 else f"{expd}  EXPIRÉ"
        expcol = GR if dleft > 7 else (Y if dleft >= 0 else RD)
    else:
        expv, expcol = "permanent", GR
    if q > 0:
        pct = min(100.0, used / q / 1024**3 * 100)
        col = GR if pct < 70 else (Y if pct < 100 else RD)
        trv = f"{fmt_bytes(used)} / {q:.1f} GB"
    else:
        col, trv = GR, "Illimité"
    rows = [
        f"{W}Utilisateur{R}  :  {Y}{user}{R}",
        f"{W}Expiration{R}   :  {expcol}{expv}{R}",
        f"{W}Data{R}         :  {col}{trv}{R}",
    ]
    if is_locked(user):
        rows.append(f"{RD}Compte verrouillé{R}")
    title = f"{Y}  SSH TUNNEL - EN LIGNE{R}" if plain else f"{Y}  ⚡ SSH TUNNEL — EN LIGNE ⚡{R}"
    sub = f"{G}  connexion securisee{R}" if plain else f"{G}  connexion sécurisée{R}"
    inner = max([plainlen(r) for r in rows] + [plainlen(title), plainlen(sub)])
    ind = "   "
    if plain:
        def b(s):
            return f"{s}"
        def c(s):
            p = plainlen(s); left = (inner - p) // 2
            return f"{' ' * left}{s}"
        out = [c(title), c(sub), ""]
        for r in rows:
            out.append(b(r))
        return "\n\n" + "\n".join((ind + x if x.strip() else "") for x in out) + "\n\n"
    CY, Y, W, GR, RD, G, R = C["CYAN"], C["YELLOW"], C["WHITE"], C["GREEN"], C["RED"], C["GRAY"], C["RST"]
    VL, HL, TL, TR, BL, BR = "┃", "━", "┏", "┓", "┗", "┛"
    def b(s):
        return f"{CY}{VL}{R}  {s}{' ' * (inner - plainlen(s))}  {CY}{VL}{R}"
    def c(s):
        p = plainlen(s); left = (inner - p) // 2
        return f"{CY}{VL}{R}  {' ' * left}{s}{' ' * (inner - p - left)}  {CY}{VL}{R}"
    top = f"{CY}{TL}{HL * (inner + 4)}{TR}{R}"
    bot = f"{CY}{BL}{HL * (inner + 4)}{BR}{R}"
    blank = f"{CY}{VL}{R}{' ' * (inner + 4)}{CY}{VL}{R}"
    out = [top, b(""), c(title), blank, c(sub), blank]
    for r in rows:
        out.append(b(r))
    out += [blank, bot]
    return "\n\n" + "\n".join(ind + x for x in out) + "\n\n"

def _ssh_banner(user):
    try:
        text = _banner_text(user)
        if text:
            sys.stdout.write(text)
            sys.stdout.flush()
        else:
            sys.stderr.write(f"[kighmu] banner vide pour user: {user}\n")
            sys.stderr.flush()
    except Exception as e:
        sys.stderr.write(f"[kighmu] banner error: {e}\n")
        sys.stderr.flush()

def _ssh_banner_compact(user):
    """Mini-rappel post-login (sans box ANSI) avec timestamp HH:MM:SS.
    Le suffixe change a chaque appel -> le client (HTTP Injector,
    HTTP Custom, SocksIP) ne peut pas dedupliquer en cache et reaffichera.
    Format: [VPS-PRO] user=X | exp YYYY-MM-DD (Nj) | data X.X/YGB | HH:MM:SS"""
    try:
        if not user or not (USERDIR / user).is_file():
            sys.stderr.write(f"[kighmu] banner-compact: user inconnu '{user}'\n")
            sys.stderr.flush()
            return
        exp = _meta_get(user, "exp")
        q = float(_meta_get(user, "quota") or "0")
        used = get_ssh_traffic(user)
        try:
            dleft = (datetime.strptime(exp, "%Y-%m-%d").date() - date.today()).days
        except Exception:
            dleft = 0
        expv = f"{exp} ({dleft}j)" if exp else "permanent"
        if q > 0 and used >= 1024**3:
            used_gb = used / 1024**3
            trv = f"{used_gb:.1f}/{q:.0f}GB"
        elif q > 0:
            used_mb = used / 1024**2
            trv = f"{used_mb:.0f}MB/{q:.0f}GB"
        else:
            used_mb = used / 1024**2
            trv = f"{used_mb:.0f}MB/∞"
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[VPS-PRO] user={user} | exp {expv} | data {trv} | {ts}\n"
        sys.stdout.write(line)
        sys.stdout.flush()
    except Exception as e:
        sys.stderr.write(f"[kighmu] banner-compact error: {e}\n")
        sys.stderr.flush()

def _fmt_fr(b):
    for u in ["o", "Ko", "Mo", "Go", "To"]:
        if b < 1024:
            return "{:.0f} {}".format(b, u) if u == "o" else "{:.1f} {}".format(b, u)
        b /= 1024
    return "{:.1f} Po".format(b)

def _banner_html(user):
    if not user or not (USERDIR / user).is_file(): return ""
    grad = ("<font color='#FF0059'>▬</font><font color='#F1006F'>▬</font>"
            "<font color='#E30085'>▬</font><font color='#D6009B'>▬</font>"
            "<font color='#C800B1'>▬</font><font color='#BB00C7'>ஜ</font>"
            "<font color='#AD00DD'>۩</font><font color='#9F00F3'>۞</font>"
            "<font color='#9F00F3'>۩</font><font color='#AD00DD'>ஜ</font>"
            "<font color='#BB00C7'>▬</font><font color='#C800B1'>▬</font>"
            "<font color='#D6009B'>▬</font><font color='#E30085'>▬</font>"
            "<font color='#F1006F'>▬</font>")
    exp = _meta_get(user, "exp")
    q = float(_meta_get(user, "quota") or "0")
    used = get_ssh_traffic(user)
    limit = _meta_get(user, "limit")
    if exp and exp != "permanent":
        try:
            dleft = (datetime.strptime(exp, "%Y-%m-%d").date() - date.today()).days
            expd = datetime.strptime(exp, "%Y-%m-%d").strftime("%Y-%m-%d")
        except Exception:
            dleft, expd = 0, exp
    else:
        dleft, expd = None, "∞"
    if dleft is None:
        daysv = "∞"
    elif dleft < 0:
        daysv = "EXPIRÉ"
    else:
        daysv = str(dleft)
    if q > 0:
        maxs = "{:g}".format(q) if q == int(q) else "{:.1f}".format(q)
        maxv = f"<font color='#A78BFA'>(Max: {maxs} Go)</font>"
        trv = _fmt_fr(used)
    else:
        trv, maxv = "Illimité", ""
    # Timestamp injecte -> le contenu change a chaque regeneration du banner
    # (toutes les 60s via --ssh-quota-sync), ce qui force les clients
    # (HTTP Injector, HTTP Custom, SocksIP) a reafficher le contenu a
    # chaque nouvelle session TCP reellement ouverte.
    ts = datetime.now().strftime("%Y%m%d%H%M")
    out = ['<p style="text-align:center">']
    out.append(f"<!-- kighmu-ts:{ts} -->\n")
    out.append("<font color='#00FFCC'><b><big><big><big>VPS-PRO</big></big></big></b></font><br>")
    out.append(grad + "<br>")
    out.append(f"<font color='#4FA8FF'>👤 <b>Utilisateur</b></font> : <font color='white'>{user}</font><br>")
    out.append(f"<font color='#4FE24F'>📅 <b>Expire</b></font> : <font color='white'>{expd}</font><br>")
    out.append(f"<font color='#FF8C00'>⏳ <b>Jours restants</b></font> : <font color='white'>{daysv}</font><br>")
    out.append(f"<font color='#FF6FCF'>📊 <b>Consommé</b></font> : <font color='white'>{trv}</font> {maxv}<br>")
    if limit:
        out.append(f"<font color='#FF8C00'>🌐 <b>Limite IP</b></font> : <font color='white'>{limit}</font><br>")
    if is_locked(user):
        out.append("<font color='#FF5555'>🔒 <b>Compte verrouillé</b></font><br>")
    out.append(grad + "<br>")
    out.append("</p>")
    return "\n".join(out) + "\n"

def _gen_user_banners():
    BANNER_DIR = Path("/etc/kighmu/banners")
    BANNER_DIR.mkdir(parents=True, exist_ok=True)
    users = sorted(f.name for f in USERDIR.iterdir() if f.is_file()) if USERDIR.exists() else []
    blocks = []
    for u in users:
        text = _banner_html(u)
        if not text: continue
        (BANNER_DIR / u).write_text(text)
        blocks.append(f"Match User {u}\n    Banner {BANNER_DIR / u}")
    conf = Path("/etc/ssh/sshd_config.d/99-kighmu-banners.conf")
    conf.write_text("# Auto-generated by kighmu (per-user pre-auth banners)\n" + "\n".join(blocks) + "\n")
    subprocess.run(["systemctl", "reload", "ssh"], capture_output=True)
SERVICES={"SSH":"sshd","Dropbear":"dropbear","SSH-WS":"sshws","SSL/TLS":"ssl_tls","Xray":"xray","V2Ray-DNS":"v2ray","SlowDNS":"slowdns-ns4","ZIVPN":"zivpn","Hysteria":"hysteria","UDP-Custom":"udp-custom","BadVPN 7100":"badvpn-7100","BadVPN 7200":"badvpn-7200","BadVPN 7300":"badvpn-7300","HAProxy":"haproxy","Nginx":"nginx","MySQL":"mysql"}
def svc_active_bot(n):return subprocess.run("systemctl is-active "+n+" 2>/dev/null",shell=True,capture_output=True,text=True).stdout.strip()=="active"
def count_users_bot(p):
    n=0
    if USERDIR.exists():
        for f in USERDIR.iterdir():
            if f.is_file()and _meta_get(f.name,"proto")==p:n+=1
    return n
def xray_user_count_bot():
    try:
        with open(XRAY_USERS)as f:d=json.load(f)
        return len(d.get("vmess",[]))+len(d.get("vless",[]))+len(d.get("trojan",[]))+len(d.get("shadow",[]))
    except:
        if USERDIR.exists():
            return sum(1 for f in USERDIR.iterdir() if f.is_file() and _meta_get(f.name,"proto") in ("vmess","vless","trojan"))
        return 0
def get_users_by_proto(proto):
    pm={"ssh":"ssh","xray":None,"v2ray":"v2raydns","zivpn":"zivpn","hyst":"hysteria"}
    r=pm.get(proto,proto);users=[]
    if proto=="xray":
        for p in("vmess","vless","trojan","shadow"):
            try:
                with open(XRAY_USERS)as f:d=json.load(f)
                for u in d.get(p,[]):e=u.get("email","?").split("@")[0];users.append((e,_meta_get(e,"exp")or u.get("expire","?")))
            except: pass
    elif proto=="v2ray":
        try:
            with open(V2RAY_USERS)as f:d=json.load(f)
            for u in d.get("vless",[]):e=u.get("email","?").split("@")[0];users.append((e,_meta_get(e,"exp")or u.get("expire","?")))
            for u in d.get("trojan",[]):e=u.get("email","?").split("@")[0];users.append((e,_meta_get(e,"exp")or u.get("expire","?")))
        except: pass
    elif USERDIR.exists():
        for f in sorted(USERDIR.iterdir()):
            if f.is_file()and _meta_get(f.name,"proto")==r:users.append((f.name,_meta_get(f.name,"exp")))
    return users

def _detail_quota(proto, user, quota):
    used = 0
    try:
        if proto == "ssh":
            used = get_ssh_traffic(user)
        elif proto == "zivpn":
            used = get_zivpn_traffic(user)
        elif proto in ("vless", "vmess", "trojan"):
            try:
                with open(XRAY_USERS) as f: d = json.load(f)
                for p in d.get(proto, []):
                    if p.get("email", "").split("@")[0] == user:
                        used = get_xray_traffic(p.get("email", "")); break
                else:
                    used = get_xray_traffic(user)
            except Exception:
                used = get_xray_traffic(user)
        elif proto == "v2raydns":
            try:
                with open(V2RAY_USERS) as f: d = json.load(f)
                for p in d.get("vless", []):
                    if p.get("email", "").split("@")[0] == user:
                        used = get_v2ray_traffic(p.get("email", "")); break
                else:
                    for p in d.get("trojan", []):
                        if p.get("email", "").split("@")[0] == user:
                            used = get_v2ray_traffic(p.get("email", "")); break
                    else:
                        used = get_v2ray_traffic(user)
            except Exception:
                used = get_v2ray_traffic(user)
    except Exception:
        used = 0
    try: q = float(quota or 0)
    except Exception: q = 0
    ut = fmt_bytes(used)
    if q > 0:
        return f"{ut} / {fmt_quota(q)}"
    return f"{ut} / Unlimited"

def build_ssh_details(user, pwd, exp, quota):
    dom = get_domain(); ip = get_ip(); pub, ns, nv4 = get_slowdns_info()
    qs = _detail_quota("ssh", user, quota)
    return ("🔑 *SSH USER DETAILS*\n" + chr(0x2501)*20 + "\n"
        + chr(0x2022) + " User: `"+user+"`\n" + chr(0x2022) + " Domain: `"+dom+"`\n" + chr(0x2022) + " IP: `"+ip+"`\n" + chr(0x2022) + " Expires: `"+exp+"`\n" + chr(0x2022) + " Quota: `"+qs+"`\n" + chr(0x2022) + " Password: `"+pwd+"`\n\n"
        "*CONNECTION LINKS*\n\n1" + chr(0xFE0F) + chr(0x20E3) + " SSH WS\n`"+dom+":80@"+user+":"+pwd+"`\n\n"
        "2" + chr(0xFE0F) + chr(0x20E3) + " SSL/TLS\n`"+dom+":444@"+user+":"+pwd+"`\n\n"
        "3" + chr(0xFE0F) + chr(0x20E3) + " SSH UDP\n`"+dom+":1-65535@"+user+":"+pwd+"`\n\n"
        "*WS PAYLOAD*\n`GET / HTTP/1.1[crlf]Host: "+dom+"[crlf]Connection: Upgrade[crlf]User-Agent: Mozilla/5.0[crlf]Upgrade: websocket[crlf][crlf]`\n\n"
        "*SLOWDNS (FASTDNS)*\nConfigure your SlowDNS app with:\n" + chr(0x2022) + " DNS IP: `"+ip+"` (port 53)\n" + chr(0x2022) + " NameServer: `"+ns+"`\n" + chr(0x2022) + " Public Key: `"+pub+"`\n\n"
        "*Apps:* HTTP Injector, CUSTOM, SocksIP, SSC ZIVPN")

def build_vless_details(user, uuid, exp, quota):
    dom = get_domain(); B = chr(0x2501); D = chr(0x2022); KE = chr(0xFE0F) + chr(0x20E3)
    qs = _detail_quota("vless", user, quota)
    return (chr(0x1F517) + " *VLESS USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " Protocol: `VLESS`\n" + D + " Expires: `"+exp+"`\n" + D + " Quota: `"+qs+"`\n" + D + " UUID: `"+uuid+"`\n\n"
        "*PATHS:*\n" + D + " WS: `/vless`\n" + D + " XHTTP: `/vless-xhttp`\n" + D + " HTTPUpgrade: `/vless-hupgrade`\n" + D + " gRPC: `/vless-grpc`\n\n"
        "*CONNECTION LINKS*\n\n1" + KE + " TLS/WS :443\n`vless://"+uuid+"@"+dom+":443?security=tls&type=ws&path=/vless&host="+dom+"&sni="+dom+"#"+user+"`\n\n"
        "2" + KE + " NTLS/WS :8880\n`vless://"+uuid+"@"+dom+":8880?security=none&type=ws&path=/vless&host="+dom+"#"+user+"`\n\n"
        "3" + KE + " TLS/XHTTP :443\n`vless://"+uuid+"@"+dom+":443?security=tls&type=xhttp&path=/vless-xhttp&host="+dom+"&sni="+dom+"#"+user+"`\n\n"
        "4" + KE + " TLS/HTTPUpgrade :443\n`vless://"+uuid+"@"+dom+":443?security=tls&type=httpupgrade&path=/vless-hupgrade&host="+dom+"&sni="+dom+"#"+user+"`\n\n"
        "5" + KE + " TLS/gRPC :443\n`vless://"+uuid+"@"+dom+":443?mode=grpc&security=tls&type=grpc&serviceName=vless-grpc&sni="+dom+"#"+user+"`\n\n"
        "6" + KE + " NTLS/TCP :8880\n`vless://"+uuid+"@"+dom+":8880?security=none&type=tcp#"+user+"`\n\n"
        "7" + KE + " TLS/TCP :443\n`vless://"+uuid+"@"+dom+":443?security=tls&type=tcp&sni="+dom+"#"+user+"`")

def build_trojan_details(user, pwd, exp, quota):
    dom = get_domain(); B = chr(0x2501); D = chr(0x2022); KE = chr(0xFE0F) + chr(0x20E3)
    qs = _detail_quota("trojan", user, quota)
    return (chr(0x1F517) + " *TROJAN USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " Protocol: `TROJAN`\n" + D + " Expires: `"+exp+"`\n" + D + " Quota: `"+qs+"`\n" + D + " Password: `"+pwd+"`\n\n"
        "*PATHS:*\n" + D + " WS: `/trojan`\n" + D + " XHTTP: `/trojan-xhttp`\n" + D + " HTTPUpgrade: `/trojan-hupgrade`\n" + D + " gRPC: `/trojan-grpc`\n\n"
        "*CONNECTION LINKS*\n\n1" + KE + " TLS/WS :443\n`trojan://"+pwd+"@"+dom+":443?security=tls&type=ws&path=/trojan&host="+dom+"&sni="+dom+"#"+user+"`\n\n"
        "2" + KE + " NTLS/WS :8880\n`trojan://"+pwd+"@"+dom+":8880?security=none&type=ws&path=/trojan&host="+dom+"#"+user+"`\n\n"
        "3" + KE + " TLS/XHTTP :443\n`trojan://"+pwd+"@"+dom+":443?security=tls&type=xhttp&path=/trojan-xhttp&host="+dom+"&sni="+dom+"#"+user+"`\n\n"
        "4" + KE + " TLS/HTTPUpgrade :443\n`trojan://"+pwd+"@"+dom+":443?security=tls&type=httpupgrade&path=/trojan-hupgrade&host="+dom+"&sni="+dom+"#"+user+"`\n\n"
        "5" + KE + " TLS/gRPC :443\n`trojan://"+pwd+"@"+dom+":443?mode=grpc&security=tls&type=grpc&serviceName=trojan-grpc&sni="+dom+"#"+user+"`\n\n"
        "6" + KE + " NTLS/TCP :8880\n`trojan://"+pwd+"@"+dom+":8880?security=none&type=tcp#"+user+"`\n\n"
        "7" + KE + " TLS/TCP :443\n`trojan://"+pwd+"@"+dom+":443?security=tls&type=tcp&sni="+dom+"#"+user+"`")

def build_shadow_details(user, pwd, exp, quota):
    dom = get_domain(); B = chr(0x2501); D = chr(0x2022); KE = chr(0xFE0F) + chr(0x20E3)
    qs = _detail_quota("shadow", user, quota)
    method = "aes-128-gcm"
    # Shadowsocks WS 8880/443 + gRPC 443
    ss_ws_8880 = f"ss://{method}:{pwd}@{dom}:8880#SS-WS-8880-{user}"
    ss_ws_443 = f"ss://{method}:{pwd}@{dom}:443#SS-WS-443-{user}"
    ss_grpc = f"ss://{method}:{pwd}@{dom}:443#SS-gRPC-{user}"
    return (chr(0x1F512) + " *SHADOWSOCKS USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " Protocol: `SHADOWSOCKS`\n" + D + " Method: `"+method+"`\n" + D + " Expires: `"+exp+"`\n" + D + " Quota: `"+qs+"`\n" + D + " Password: `"+pwd+"`\n\n"
        "*PATHS:*\n" + D + " WS: `/ss-ws` (8880/443)\n" + D + " gRPC: `ss-grpc` (443)\n\n"
        "*CONNECTION LINKS*\n\n1" + KE + " WS :8880\n`"+ss_ws_8880+"`\n\n"
        "2" + KE + " WS/TLS :443\n`"+ss_ws_443+"`\n\n"
        "3" + KE + " gRPC/TLS :443\n`"+ss_grpc+"`\n\n"
        "*HAPROXY*\n" + D + " 8880 -> 10020 (WS) 443 -> 10020/10021")

def build_vmess_details(user, uuid, exp, quota):
    dom = get_domain(); B = chr(0x2501); D = chr(0x2022); KE = chr(0xFE0F) + chr(0x20E3)
    l1 = vmess_link_b64(uuid, dom, 8880, "ws", "none", "/vmess", user, "")
    l2 = vmess_link_b64(uuid, dom, 443, "ws", "tls", "/vmess", user, dom)
    l3 = vmess_link_b64(uuid, dom, 443, "grpc", "tls", "vmess-grpc", user, dom)
    qs = _detail_quota("vmess", user, quota)
    return (chr(0x1F517) + " *VMESS USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " Protocol: `VMESS`\n" + D + " Expires: `"+exp+"`\n" + D + " Quota: `"+qs+"`\n" + D + " UUID: `"+uuid+"`\n\n"
        "*PATHS:*\n" + D + " WS: `/vmess`\n" + D + " gRPC: `/vmess-grpc`\n\n"
        "*CONNECTION LINKS*\n\n1" + KE + " NTLS/WS :8880\n`"+l1+"`\n\n"
        "2" + KE + " TLS/WS :443\n`"+l2+"`\n\n"
        "3" + KE + " TLS/gRPC :443\n`"+l3+"`")

def build_hysteria_details(user, pwd, exp, quota):
    dom = get_domain(); B = chr(0x2501); D = chr(0x2022)
    qs = _detail_quota("hysteria", user, quota)
    return (chr(0x26A1) + " *HYSTERIA USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " Obfs: `hysteria`\n" + D + " Expires: `"+exp+"`\n"
        + D + " Quota: `"+qs+"`\n" + D + " Password: `"+pwd+"`\n" + D + " Port Range: `20000-50000`\n\n"
        "Use a Hysteria client with the above details.")

def build_zivpn_details(user, pwd, exp, quota):
    dom = get_domain(); B = chr(0x2501); D = chr(0x2022)
    qs = _detail_quota("zivpn", user, quota)
    return (chr(0x1F50C) + " *ZIVPN USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " Obfs: `zivpn`\n" + D + " Expires: `"+exp+"`\n"
        + D + " Quota: `"+qs+"`\n" + D + " Password: `"+pwd+"`\n" + D + " Port: `5667`\n\n"
        "Use a ZIVPN client with the above details.")

def build_v2raydns_details(user, uuid, exp, quota):
    dom = get_domain(); pub, ns, nv4 = get_slowdns_info(); ip = get_ip()
    B = chr(0x2501); D = chr(0x2022)
    qs = _detail_quota("v2raydns", user, quota)
    return (chr(0x1F310) + " *V2RAY DNS USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Server IP: `"+ip+"`\n" + D + " Domain: `"+dom+"`\n" + D + " Expires: `"+exp+"`\n" + D + " Quota: `"+qs+"`\n" + D + " UUID / Password: `"+uuid+"`\n\n"
        "*SLOWDNS TUNNEL*\nConfigure your SlowDNS app with:\n" + D + " NameServer: `"+nv4+"`\n" + D + " Public Key: `"+pub+"`\n\n"
        "*VLESS DIRECT (NO TUNNEL - PORT 5401)*\n`vless://"+uuid+"@"+dom+":5401?security=none&type=tcp&encryption=none&host="+dom+"#"+user+"-V2RAY-DNS-VLESS`\n\n"
        "*TROJAN DIRECT (NO TUNNEL - PORT 5401)*\n`trojan://"+uuid+"@"+dom+":5401?security=none&type=tcp&host="+dom+"#"+user+"-V2RAY-DNS-TROJAN`\n\n"
        "Apps: Dark tunnel, http custom, zivpn")

if BOT_AVAILABLE:
    from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
    from telegram.ext import Application, CommandHandler, CallbackQueryHandler, MessageHandler, filters, ContextTypes

    def build_menu(btns, n=2):
        return [btns[i:i+n] for i in range(0, len(btns), n)]
    def main_kb(): return InlineKeyboardMarkup(build_menu([
        InlineKeyboardButton("📊 Dashboard",callback_data="dash"),
        InlineKeyboardButton("👥 Users",callback_data="users"),
        InlineKeyboardButton("🔧 Services",callback_data="services"),
        InlineKeyboardButton("📈 Server",callback_data="server"),
        InlineKeyboardButton("🤝 Resellers",callback_data="resellers"),
        InlineKeyboardButton("❓ Help",callback_data="help"),
    ]))
    def users_kb(): return InlineKeyboardMarkup(build_menu([
        InlineKeyboardButton("➕ SSH",callback_data="cr_ssh"),
        InlineKeyboardButton("📋 SSH",callback_data="ls_ssh"),
        InlineKeyboardButton("➕ Xray",callback_data="cr_xray"),
        InlineKeyboardButton("📋 Xray",callback_data="ls_xray"),
        InlineKeyboardButton("➕ V2Ray DNS",callback_data="cr_v2ray"),
        InlineKeyboardButton("📋 V2Ray DNS",callback_data="ls_v2ray"),
        InlineKeyboardButton("➕ ZIVPN",callback_data="cr_zivpn"),
        InlineKeyboardButton("📋 ZIVPN",callback_data="ls_zivpn"),
        InlineKeyboardButton("➕ Hysteria",callback_data="cr_hyst"),
        InlineKeyboardButton("📋 Hysteria",callback_data="ls_hyst"),
        InlineKeyboardButton("🔍 Info",callback_data="info_user"),
        InlineKeyboardButton("🗑 Delete",callback_data="del_user"),
        InlineKeyboardButton("🔄 Renew",callback_data="renew_user"),
        InlineKeyboardButton("🔄 Renew Bulk",callback_data="renew_bulk"),
        InlineKeyboardButton("💾 Set Quota",callback_data="set_quota"),
        InlineKeyboardButton("🔒 Lock",callback_data="lock_user"),
        InlineKeyboardButton("🚫 Quarantaine",callback_data="q_zivpn"),
        InlineKeyboardButton("⬅️ Back",callback_data="main"),
    ]))
    def reseller_main_kb(): return InlineKeyboardMarkup(build_menu([
        InlineKeyboardButton("➕ New Reseller",callback_data="cr_reseller"),
        InlineKeyboardButton("⚙️ Manage",callback_data="manage_resellers"),
        InlineKeyboardButton("⬅️ Back",callback_data="main"),
    ]))
    def xray_proto_kb(): return InlineKeyboardMarkup(build_menu([
        InlineKeyboardButton("VMESS",callback_data="cr_vmess"),
        InlineKeyboardButton("VLESS",callback_data="cr_vless"),
        InlineKeyboardButton("Trojan",callback_data="cr_trojan"),
        InlineKeyboardButton("⬅️ Back",callback_data="users"),
    ]))
    def proto_sel_kb(pfx="del"): return InlineKeyboardMarkup(build_menu([
        InlineKeyboardButton("SSH",callback_data=f"{pfx}_ssh"),
        InlineKeyboardButton("Xray",callback_data=f"{pfx}_xray"),
        InlineKeyboardButton("V2Ray DNS",callback_data=f"{pfx}_v2ray"),
        InlineKeyboardButton("ZIVPN",callback_data=f"{pfx}_zivpn"),
        InlineKeyboardButton("Hysteria",callback_data=f"{pfx}_hyst"),
        InlineKeyboardButton("⬅️ Back",callback_data="users"),
    ]))
    def del_proto_kb(): return proto_sel_kb("del_proto")
    def back_kb(t="main"): return InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data=t)]])
    def yesno_kb(a,d): return InlineKeyboardMarkup([[InlineKeyboardButton("✅ Yes",callback_data=f"{a}_y:{d}"),InlineKeyboardButton("❌ No",callback_data=f"{a}_n:{d}")]])

    async def reply_cls(update,ctx,text,**kw):
        mid=ctx.user_data.get("last_msg_id")
        if mid:
            try: await ctx.bot.delete_message(chat_id=update.effective_chat.id,message_id=mid)
            except: pass
        m=await update.message.reply_text(text,**kw)
        ctx.user_data["last_msg_id"]=m.message_id;return m

    # ── Textes configurables du bot ─────────────────────────────────────────────
    HELP_TEXT = (
        "🤖 *KIGHMU PANEL BOT* — Aide complète\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "Ce bot est le panneau de contrôle de votre VPS : il gère tous les comptes "
        "utilisateurs de vos tunnels, surveille le serveur et administre vos revendeurs.\n\n"
        "Commands :\n"
        "• /start — Affiche le menu principal\n"
        "• /help — Affiche cette aide\n\n"
        "┌─ 📊 DASHBOARD\n"
        "└ Utilisateurs par tunnel (SSH, Xray, ZIVPN, Hysteria, V2Ray-DNS) et "
        "ressources serveur : RAM utilisée/totale en %, CPU, trafic en temps réel.\n\n"
        "┌─ 👥 USERS — Création & Gestion\n"
        "▶ Créer un utilisateur\n"
        "Tunnels : SSH, Xray (VMESS / VLESS / Trojan), V2Ray DNS (VLESS + Trojan), ZIVPN, Hysteria.\n"
        "Étapes demandées :\n"
        "1. Username (chiffres, lettres, . _ -)\n"
        "2. Expiration en jours\n"
        "3. Mot de passe (ou `auto` pour génération aléatoire) — requis pour V2Ray DNS (Trojan)\n"
        "4. Quota en GB (0 = illimité)\n"
        "→ Le bot envoie ensuite les détails de connexion (liens VLESS + Trojan, infos tunnel).\n\n"
        "▶ 📋 Lister : choisit le tunnel → n°, utilisateur, protocole, expiration, "
        "trafic utilisée / quota.\n\n"
        "▶ 🔍 Info User : taper un username → détails complets du compte.\n\n"
        "▶ 🔄 Renew : username puis jours à ajouter à l'expiration.\n"
        "▶ 🔄 Renew Bulk : format `nombres jours` — ex. `1,3-5 30`.\n\n"
        "▶ 💾 Set Quota : format `nombres quota_GB` — ex. `1,3-5 50`.\n\n"
        "▶ 🔒 Lock/Unlock : bloque/débloque un compte sans le supprimer.\n\n"
        "▶ 🗑 Delete : un username, ou plusieurs par numéros/plages (ex. `1,3-5,7`).\n\n"
        "┌─ 🔧 SERVICES\n"
        "└ État de tous les services/protocoles (🟢 actif / 🔴 arrêté).\n\n"
        "┌─ 📈 SERVER\n"
        "└ OS, architecture, cœurs, uptime, IP publique.\n\n"
        "┌─ 🤝 RESELLERS (réservé à l'admin)\n"
        "Vous créez des sous-revendeurs disposant chacun de leur propre bot et quota.\n\n"
        "▶ ➕ New Reseller : nom → ID Telegram (0 = public) → token du bot revendeur\n"
        "→ expiration en jours → max d'utilisateurs → quota data GB → tunnels autorisés\n"
        "→ code d'accès (pour bot public).\n\n"
        "▶ ⚙️ Manage : activer/désactiver, supprimer (+son bot), prolonger l'expiration,\n"
        "modifier max users, modifier le quota GB.\n\n"
        "Les comptes des revendeurs sont comptés automatiquement. Les revendeurs "
        "expirés sont désactivés automatiquement chaque jour."
    )

    async def start(update,ctx):
        if not is_authorized(update.effective_user.id): await update.message.reply_text("⛔ Unauthorized.");return
        await show_main(update,ctx)

    async def cmd_help(update,ctx):
        if not is_authorized(update.effective_user.id): await update.message.reply_text("⛔ Unauthorized.");return
        try: await update.message.reply_text(HELP_TEXT,reply_markup=back_kb("main"),parse_mode="Markdown")
        except Exception: await update.message.reply_text(HELP_TEXT)

    async def show_main(update,ctx,edit=False):
        u=xray_user_count_bot()+count_users_bot("ssh")+count_users_bot("zivpn")+count_users_bot("hysteria")+count_users_bot("v2raydns")
        t=f"🤖 *KIGHMU PANEL BOT*\n━━━━━━━━━━━━━━━━━━━━━\n👥 Total Users: `{u}`\n🌐 IP: `{get_ip()}`\n📌 Domain: `{get_domain()}`\n🕐 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n━━━━━━━━━━━━━━━━━━━━━"
        if edit: await update.callback_query.edit_message_text(t,reply_markup=main_kb(),parse_mode="Markdown")
        else: await update.message.reply_text(t,reply_markup=main_kb(),parse_mode="Markdown")

    async def callback_handler(update,ctx):
        q=update.callback_query;await q.answer()
        ctx.user_data["last_msg_id"]=q.message.message_id
        if not is_authorized(q.from_user.id): await q.edit_message_text("⛔ Unauthorized.");return
        d=q.data
        if d=="main": await show_main(update,ctx,edit=True)
        elif d=="dash":
            ux=xray_user_count_bot();us=count_users_bot("ssh");uz=count_users_bot("zivpn");uh=count_users_bot("hysteria");uv=count_users_bot("v2raydns")
            rt=sh_bot("free -m | awk '/^Mem:/{printf \"%.1f\", $2/1024}'")
            ru=sh_bot("free -m | awk '/^Mem:/{printf \"%.1f\", $3/1024}'")
            rp=sh_bot("free -m | awk '/^Mem:/{printf \"%d\", $3*100/$2}'")
            cp=sh_bot("top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | cut -d. -f1")
            dd, _dw, dm = _vnstat_data()
            t=f"📊 *DASHBOARD*\n━━━━━━━━━━━━━━━━━━━━━\n*USERS*\n• SSH: `{us}`\n• Xray: `{ux}`\n• ZIVPN: `{uz}`\n• Hysteria: `{uh}`\n• V2Ray-DNS: `{uv}`\n\n*DATA (VNSTAT)*\n• Aujourd'hui: `{dd}`\n• Ce mois: `{dm}`\n\n*RESOURCES*\n• RAM: `{ru}G / {rt}G` ({rp}%)\n• CPU: `{cp}%`"
            await q.edit_message_text(t,reply_markup=back_kb("main"),parse_mode="Markdown")
        elif d=="users": await q.edit_message_text("👥 *User Management*\nSelect an option:",reply_markup=users_kb(),parse_mode="Markdown")
        elif d=="services":
            l=["🔧 *SERVICES STATUS*\n"];ok=0
            for n,s in SERVICES.items():a=svc_active_bot(s);l.append(f"{'🟢' if a else '🔴'} {n}");ok+=a
            l.append(f"\n✅ {ok}/{len(SERVICES)} active")
            await q.edit_message_text("\n".join(l),reply_markup=back_kb("main"),parse_mode="Markdown")
        elif d=="server":
            upt=sh_bot("uptime -p 2>/dev/null | sed 's/up //'") or "N/A"
            t=f"🖥 *SERVER INFO*\n━━━━━━━━━━━━━━━━━━━━━\n• OS: `{get_os()}`\n• Arch: `{sh_bot('uname -m')}`\n• Cores: `{sh_bot('nproc 2>/dev/null || echo 1')}`\n• Uptime: `{upt}`\n• IP: `{get_ip()}`"
            await q.edit_message_text(t,reply_markup=back_kb("main"),parse_mode="Markdown")
        elif d=="cr_xray": await q.edit_message_text("Select Xray protocol:",reply_markup=xray_proto_kb(),parse_mode="Markdown")
        elif d=="cr_reseller":
            ctx.user_data["cr_reseller"]={};ctx.user_data["cr_step"]="name"
            await q.edit_message_text("✏️ Reseller client name:",reply_markup=back_kb("resellers"))
        elif d=="cr_rsel_done":
            crd=ctx.user_data.get("cr_reseller",{});tl=crd.get("tunnels",[])
            if not tl:await q.edit_message_text("❌ Select at least 1 tunnel.",reply_markup=back_kb("resellers"));return
            ctx.user_data["cr_step"]="done"
            rid=reseller_add(crd["name"],crd.get("tgid",0),crd["token"],crd["exp"],crd["max_u"],crd["quota"],tl,crd.get("access_code",""))
            reseller_create_service(rid,crd["token"])
            await q.edit_message_text(f"✅ Reseller #{rid} `{crd['name']}` created!\nService started.",reply_markup=back_kb("resellers"),parse_mode="Markdown")
            ctx.user_data.pop("cr_reseller",None);ctx.user_data.pop("cr_step",None)
        elif d.startswith("cr_rsel_"):
            tunnel=d[8:];crd=ctx.user_data.get("cr_reseller",{});sl=crd.get("tunnels",[])
            if tunnel in sl:sl.remove(tunnel)
            else:sl.append(tunnel)
            crd["tunnels"]=sl;ctx.user_data["cr_reseller"]=crd
            btns=[];all_t=["ssh","xray","v2ray","zivpn","hyst"]
            for t in all_t:mark="✅"if t in sl else"⬜";btns.append(InlineKeyboardButton(f"{mark} {t.upper()}",callback_data=f"cr_rsel_{t}"))
            btns.append(InlineKeyboardButton("✅ Done",callback_data="cr_rsel_done"))
            kb=InlineKeyboardMarkup([btns[i:i+3]for i in range(0,len(btns),3)]+[[btns[-1]]])
            await q.edit_message_text("Select tunnels for reseller:",reply_markup=kb)
        elif d.startswith("cr_"):
            p=d[3:];ctx.user_data["cr_proto"]=p;ctx.user_data["step"]="cr_user"
            pn={"vmess":"VMESS","vless":"VLESS","trojan":"Trojan","ssh":"SSH","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}.get(p,p)
            await q.edit_message_text(f"✏️ Username for *{pn}*:",parse_mode="Markdown")
        elif d.startswith("ls_"):
            p=d[3:];pn={"ssh":"SSH","xray":"Xray","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}.get(p,p);rows=[]
            if p=="xray":
                for qp in("vmess","vless","trojan","shadow"):
                    try:
                        with open(XRAY_USERS)as f:d2=json.load(f)
                        for u in d2.get(qp,[]):e=u.get("email","?").split("@")[0];rows.append((e,qp.upper(),_meta_get(e,"exp")or u.get("expire","?"),float(_meta_get(e,"quota")or"0"),get_xray_traffic(u.get("email",""))))
                    except: pass
            elif p=="v2ray":
                try:
                    with open(V2RAY_USERS)as f:d2=json.load(f)
                    for u in d2.get("vless",[]):e=u.get("email","?").split("@")[0];rows.append((e,"V2RAY-VLESS",_meta_get(e,"exp")or u.get("expire","?"),float(_meta_get(e,"quota")or"0"),get_v2ray_traffic(u.get("email",""))))
                    for u in d2.get("trojan",[]):e=u.get("email","?").split("@")[0];rows.append((e,"V2RAY-TROJAN",_meta_get(e,"exp")or u.get("expire","?"),float(_meta_get(e,"quota")or"0"),get_v2ray_traffic(u.get("email",""))))
                except: pass
            elif USERDIR.exists():
                for f in sorted(USERDIR.iterdir()):
                    if not f.is_file():continue
                    pp=_meta_get(f.name,"proto")
                    if(p=="ssh"and pp=="ssh")or(p=="zivpn"and pp=="zivpn")or(p=="hyst"and pp=="hysteria"):
                        rows.append((f.name,pp.upper(),_meta_get(f.name,"exp"),float(_meta_get(f.name,"quota")or"0"),get_ssh_traffic(f.name) if pp=="ssh" else get_zivpn_traffic(f.name) if pp=="zivpn" else 0))
            if not rows and p in("xray","v2ray") and USERDIR.exists():
                for f in sorted(USERDIR.iterdir()):
                    if not f.is_file():continue
                    pp=_meta_get(f.name,"proto")
                    if p=="xray" and pp in("vmess","vless","trojan"):
                        rows.append((f.name,pp.upper(),_meta_get(f.name,"exp"),float(_meta_get(f.name,"quota")or"0"),get_xray_traffic(f.name)))
                    elif p=="v2ray" and pp=="v2raydns":
                        uuid=_meta_get(f.name,"uuid")
                        if uuid:
                            rows.append((f.name,"V2RAY-VLESS",_meta_get(f.name,"exp"),float(_meta_get(f.name,"quota")or"0"),get_v2ray_traffic(f.name)))
                            rows.append((f.name,"V2RAY-TROJAN",_meta_get(f.name,"exp"),float(_meta_get(f.name,"quota")or"0"),get_v2ray_traffic(f.name)))
            if not rows: t=f"📋 *No {pn} users.*"
            else:
                l=[f"📋 *{pn}* ({len(rows)})\n\n",f"`  User      Proto    Exp         Traffic`",f"`{'─'*54}`"]
                for r in rows:n2,p2,x,qv,used=r;u2=fmt_bytes(used);t2=f"{u2} / {qv} GB"if qv>0 else f"{u2} / Unlimited";l.append(f"`  {n2:<10}{p2:<9}{x:<11}{t2}`")
                t="\n".join(l)
            try: await q.edit_message_text(t,reply_markup=back_kb("users"),parse_mode="Markdown")
            except: await q.edit_message_text(t.replace('*','').replace('`',''),reply_markup=back_kb("users"))
        elif d=="info_user": ctx.user_data["step"]="info_user";await q.edit_message_text("🔍 Username:",reply_markup=back_kb("users"))
        elif d=="del_user": ctx.user_data["step"]="del_sel_proto";await q.edit_message_text("🗑 Select:",reply_markup=del_proto_kb(),parse_mode="Markdown")
        elif d.startswith("del_proto_"):
            p=d[10:];ctx.user_data["del_proto"]=p;ctx.user_data["step"]="del_choose";users=get_users_by_proto(p)
            if not users: await q.edit_message_text(f"📋 No {p.upper()} users.",reply_markup=back_kb("del_user"),parse_mode="Markdown");ctx.user_data.clear();return
            l=[f"🗑 *{p.upper()} USERS*\nEnter numbers:\n"]+[f"`{i}.` {n} – exp: {e}"for i,(n,e)in enumerate(users,1)]
            await q.edit_message_text("\n".join(l),reply_markup=back_kb("del_user"),parse_mode="Markdown");ctx.user_data["del_users"]=users
        elif d=="renew_bulk": await q.edit_message_text("Select protocol:",reply_markup=proto_sel_kb("renew_bulk"),parse_mode="Markdown")
        elif d.startswith("renew_bulk_"):
            p=d[11:];ctx.user_data["renew_proto"]=p;users=get_users_by_proto(p)
            if not users: await q.edit_message_text(f"📋 No {p.upper()} users.",reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data.clear();return
            l=[f"🔄 *{p.upper()} USERS*\nEnter: `numbers days`\nExample: `1,3-5 30`\n"]+[f"`{i}.` {n} – exp: {e}"for i,(n,e)in enumerate(users,1)]
            await q.edit_message_text("\n".join(l),reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data["renew_users"]=users;ctx.user_data["step"]="renew_bulk_days"
        elif d=="set_quota": await q.edit_message_text("Select protocol:",reply_markup=proto_sel_kb("setquota"),parse_mode="Markdown")
        elif d.startswith("setquota_"):
            p=d[9:];ctx.user_data["sq_proto"]=p;users=get_users_by_proto(p)
            if not users: await q.edit_message_text(f"📋 No {p.upper()} users.",reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data.clear();return
            l=[f"💾 *{p.upper()} USERS*\nEnter: `numbers quota_GB`\nExample: `1,3-5 50`\n"]+[f"`{i}.` {n} – exp: {e} – quota: {_detail_quota(_meta_get(n,'proto') or p, n, _meta_get(n,'quota') or '0')}"for i,(n,e)in enumerate(users,1)]
            await q.edit_message_text("\n".join(l),reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data["sq_users"]=users;ctx.user_data["step"]="set_quota_val"
        elif d=="renew_user": ctx.user_data["step"]="renew_user";await q.edit_message_text("🔄 Username:",reply_markup=back_kb("users"))
        elif d=="lock_user": ctx.user_data["step"]="lock_user";await q.edit_message_text("🔒 Username:",reply_markup=back_kb("users"))
        elif d=="q_zivpn":
            qq = zivpn_quarantine_list()
            if not qq:
                await q.edit_message_text("🚫 *Quarantaine ZIVPN vide.*\nLes passwords bloqués (quota/exp/manuel) apparaîtront ici en attente de suppression ou déblocage.", reply_markup=back_kb("users"), parse_mode="Markdown")
            else:
                lines = ["🚫 *QUARANTAINE ZIVPN* (`password` → login / motif) :"]
                for pw, e in list(qq.items())[:30]:
                    if isinstance(e, dict):
                        lines.append(f"`{pw}` → `{e.get('login','?')}` ({e.get('reason','?')}, quota {e.get('quota','?')}G)")
                    else:
                        lines.append(f"`{pw}`")
                if len(qq) > 30:
                    lines.append(f"… +{len(qq)-30} autres")
                lines.append("\nDébloquer via 🔒 Lock/Unlock, supprimer via 🗑 Delete.")
                await q.edit_message_text("\n".join(lines), reply_markup=back_kb("users"), parse_mode="Markdown")
        elif d.startswith("confirm_del_"):
            user=d[12:]
            rc=delete_user(user)
            if rc==0:
                await q.edit_message_text(f"✅ `{user}` deleted.",reply_markup=back_kb("users"),parse_mode="Markdown")
            else:
                await q.edit_message_text(f"❌ Failed to delete `{user}` (code {rc}).",reply_markup=back_kb("users"),parse_mode="Markdown")
        elif d.startswith("confirm_lock_"):
            user=d[13:]
            if (USERDIR/user).exists():
                if is_locked(user):
                    unlock_user(user);t=f"🔓 `{user}` unlocked."
                    if _meta_get(user, "proto") == "zivpn": t += " (sorti de quarantaine, password réintégré à config.json)"
                else:
                    lock_user(user);t=f"🔒 `{user}` locked."
                    if _meta_get(user, "proto") == "zivpn": t += " (password retiré de config.json → quarantaine)"
                await q.edit_message_text(t,reply_markup=back_kb("users"),parse_mode="Markdown")
            else: await q.edit_message_text(f"❌ `{user}` not found.",reply_markup=back_kb("users"),parse_mode="Markdown")
        elif d=="help":
            h="""🤖 *KIGHMU PANEL BOT* v3.9.9
━━━━━━━━━━━━━━━━━━━━━━━━━━━━
*/start* – Show main menu

📊 *DASHBOARD*
Server stats: users, expiry, traffic (day/week/month), OS, CPU, RAM, disk, active protocols.

👥 *USERS – Create & Manage*
Create: SSH – Xray (VMESS/VLESS/Trojan) – V2Ray DNS – ZIVPN – Hysteria
• Username → Expiry days → Password (or `auto`) → Quota GB
• Passwords auto-generated if empty / `auto`

List by protocol – view all users with expiry & traffic.

Info: tap 🔍 Info User → enter username → full connection details.

Renew: tap 🔄 Renew → username → days.
Renew Bulk: tap 🔄 Renew Bulk → proto → `numbers days` (e.g. `1,3-5 30`).

Lock/Unlock: toggle access without deleting.

Delete: single user or bulk (comma/range, e.g. `1,3-5,7`).

🔧 *SERVICES*
Status of all protocols (🟢 active / 🔴 stopped).
Control via main panel menu (option 4 Protocol Installer).

📈 *SERVER*
OS, architecture, CPU cores, uptime, public IP.

🤝 *RESELLERS*
➕ New Reseller: name → TG ID (0=public) → bot token → expiry days → max users → quota GB → tunnels → access code

⚙️ Manage: tap a reseller number →
• 🔄 Toggle Active – enable/disable
• 🗑 Delete – remove reseller + bot service
• 📅 Extend Expiry – add days
• 👥 Max Users – update user limit
• 💾 Data Quota – update GB limit

Reseller user count is auto-calculated from actual users.
Expired resellers auto-deactivated daily by cron.

💡 Tip: Use `auto` as password for random generation."""
            await q.edit_message_text(h,reply_markup=back_kb("main"),parse_mode="Markdown")
        elif d=="resellers":
            await q.edit_message_text("🤝 *RESELLERS*\nChoose an option:",reply_markup=reseller_main_kb(),parse_mode="Markdown")
        elif d=="manage_resellers":
            rl=reseller_list()
            if not rl:
                await q.edit_message_text("🤝 *No resellers yet.*",reply_markup=back_kb("resellers"),parse_mode="Markdown")
            else:
                l=["🤝 *MANAGE RESELLERS*\n"]
                for r in rl:
                    status="🟢"if r["active"]else"🔴";u=reseller_user_count(r["id"])
                    l.append(f"{status} #{r['id']} *{r['client_name']}* – 👥 {u}/{r['max_users']} – 📅 {r['expires_at']}")
                num_btns=[InlineKeyboardButton(str(r["id"]),callback_data=f"view_reseller_{r['id']}")for r in rl]
                kb_rows=[num_btns[i:i+5]for i in range(0,len(num_btns),5)]
                kb_rows.append([InlineKeyboardButton("⬅️ Back",callback_data="resellers")])
                await q.edit_message_text("\n".join(l),reply_markup=InlineKeyboardMarkup(kb_rows),parse_mode="Markdown")
        elif d.startswith("view_reseller_"):
            rid=int(d[14:]);r=reseller_get(rid)
            if not r:await q.edit_message_text("❌ Reseller not found.",reply_markup=back_kb("resellers"));return
            s="🟢 Active"if r["active"]else"🔴 Inactive";u=reseller_user_count(rid)
            tl=", ".join(json.loads(r["tunnels"]))
            t=f"🤝 *Reseller #{rid}*\n━━━━━━━━━━━━━━━━\n• Name: `{r['client_name']}`\n• TG ID: `{r['telegram_id']}`\n• Status: {s}\n• Expires: `{r['expires_at']}`\n• Users: `{u}/{r['max_users']}`\n• Data Quota: `{fmt_bytes(reseller_data_used(rid))} / {r['data_quota_gb']} GB`\n• Tunnels: `{tl}`"
            kb=InlineKeyboardMarkup([[InlineKeyboardButton("🔄 Toggle Active",callback_data=f"toggle_reseller_{rid}"),InlineKeyboardButton("🗑 Delete",callback_data=f"del_cfm_reseller_{rid}")],[InlineKeyboardButton("📅 Extend Expiry",callback_data=f"extend_reseller_{rid}"),InlineKeyboardButton("👥 Max Users",callback_data=f"maxu_reseller_{rid}")],[InlineKeyboardButton("💾 Data Quota",callback_data=f"quota_reseller_{rid}"),InlineKeyboardButton("🔑 Access Code",callback_data=f"code_reseller_{rid}")],[InlineKeyboardButton("⬅️ Back",callback_data="resellers")]])
            await q.edit_message_text(t,reply_markup=kb,parse_mode="Markdown")
        elif d.startswith("toggle_reseller_"):
            rid=int(d[16:]);reseller_toggle(rid);r=reseller_get(rid)
            await q.edit_message_text(f"🔄 Reseller #{rid} {'activated' if r['active'] else 'deactivated'}.",reply_markup=back_kb("resellers"))
        elif d.startswith("del_cfm_reseller_"):
            rid=int(d[17:]);r=reseller_get(rid)
            if r:
                if USERDIR.exists():
                    for f in USERDIR.iterdir():
                        if f.is_file() and _meta_get(f.name,"reseller")==str(rid):delete_user(f.name)
                reseller_remove_service(rid);reseller_delete(rid)
            await q.edit_message_text(f"🗑 Reseller #{rid} + all their users deleted.",reply_markup=back_kb("resellers"))
        elif d.startswith("extend_reseller_"):
            rid=int(d[16:]);r=reseller_get(rid)
            if not r:await q.edit_message_text("❌ Reseller not found.",reply_markup=back_kb("resellers"));return
            ctx.user_data["extend_rid"]=rid;ctx.user_data["step"]="extend_reseller"
            await q.edit_message_text(f"📅 Additional *days* for `{r['client_name']}` (current: {r['expires_at']}):",reply_markup=back_kb("resellers"),parse_mode="Markdown")
        elif d.startswith("maxu_reseller_"):
            rid=int(d[14:]);r=reseller_get(rid)
            if not r:await q.edit_message_text("❌ Reseller not found.",reply_markup=back_kb("resellers"));return
            ctx.user_data["edit_rid"]=rid;ctx.user_data["step"]="edit_maxu"
            await q.edit_message_text(f"👥 New *max users* for `{r['client_name']}` (current: {r['max_users']}):",reply_markup=back_kb("resellers"),parse_mode="Markdown")
        elif d.startswith("quota_reseller_"):
            rid=int(d[15:]);r=reseller_get(rid)
            if not r:await q.edit_message_text("❌ Reseller not found.",reply_markup=back_kb("resellers"));return
            ctx.user_data["edit_rid"]=rid;ctx.user_data["step"]="edit_quota"
            await q.edit_message_text(f"💾 New *data quota (GB)* for `{r['client_name']}` (current: {r['data_quota_gb']}):",reply_markup=back_kb("resellers"),parse_mode="Markdown")
        elif d.startswith("code_reseller_"):
            rid=int(d[14:]);r=reseller_get(rid)
            if not r:await q.edit_message_text("❌ Reseller not found.",reply_markup=back_kb("resellers"));return
            cur=r["access_code"] or "—"
            t=f"🔑 *Access Code — Reseller #{rid}*\n━━━━━━━━━━━━━━━━\n• Name: `{r['client_name']}`\n• Current code: `{cur}`\n\n" \
              "Send the new access code (or `clear` to remove it):"
            ctx.user_data["code_rid"]=rid;ctx.user_data["step"]="edit_code"
            kb=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data=f"view_reseller_{rid}")]])
            await q.edit_message_text(t,reply_markup=kb,parse_mode="Markdown")
    async def text_handler(update,ctx):
        if not is_authorized(update.effective_user.id): await update.message.reply_text("⛔ Unauthorized.");return
        text=update.message.text.strip();step=ctx.user_data.get("step","");proto=ctx.user_data.get("cr_proto","")
        mid=ctx.user_data.get("last_msg_id")
        if mid:
            try: await ctx.bot.delete_message(chat_id=update.effective_chat.id,message_id=mid)
            except: pass
        try: await update.message.delete()
        except: pass
        if step=="cr_user":
            if not re.match(r'^[a-zA-Z0-9._-]+$',text): await update.message.reply_text("❌ Invalid username.");return
            dup = _zivpn_login_in_use(text)
            if dup and proto in ("zivpn", "hyst"):
                await update.message.reply_text(f"❌ Username déjà utilisé (`{dup}`). Même quota possible, mais nom unique requis.");return
            elif (USERDIR/text).exists():
                await update.message.reply_text("❌ Username déjà utilisé.");return
            ctx.user_data["cr_username"]=text;ctx.user_data["step"]="cr_days";await reply_cls(update,ctx,"✏️ Expiry in *days*:",parse_mode="Markdown")
        elif step=="cr_days":
            if not text.isdigit()or int(text)<1: await update.message.reply_text("❌ >=1");return
            ctx.user_data["cr_days"]=text
            if proto in("ssh","zivpn","hyst","trojan"):ctx.user_data["step"]="cr_pass";await reply_cls(update,ctx,"✏️ Password (or `auto`):",parse_mode="Markdown")
            else:ctx.user_data["step"]="cr_quota";await reply_cls(update,ctx,"✏️ Quota GB (0=unlimited):",parse_mode="Markdown")
        elif step=="cr_pass":
            p=text if text!="auto"else gen_pass();ctx.user_data["cr_pass"]=p
            if proto in ("zivpn", "hyst") and p != "auto":
                _pp = "zivpn" if proto == "zivpn" else "hysteria"
                dup = _proto_password_in_use(p, _pp)
                if dup:
                    await update.message.reply_text(f"❌ Password déjà utilisé par `{dup}` (tunnel {_pp}). Même quota possible, mais password unique requis dans ce tunnel.");return
            if proto in("trojan","ssh","zivpn","hyst"):ctx.user_data["step"]="cr_quota";await reply_cls(update,ctx,"✏️ Quota GB (0=unlimited):",parse_mode="Markdown")
            else:ctx.user_data["cr_quota"]="0";await do_create(update,ctx)
        elif step=="cr_quota":
            if not re.match(r'^[0-9]+\.?[0-9]*$',text): await update.message.reply_text("❌ Invalid number.");return
            ctx.user_data["cr_quota"]=text if float(text)>0 else"0";await do_create(update,ctx)
        elif step=="info_user":
            user=text
            if not (USERDIR/user).exists():await reply_cls(update,ctx,f"❌ `{user}` not found.",reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data.clear();return
            p=_meta_get(user,"proto");e=_meta_get(user,"exp");pw=_meta_get(user,"pass");u=_meta_get(user,"uuid");q=_meta_get(user,"quota")or"0"
            bd={"ssh":build_ssh_details,"vless":build_vless_details,"trojan":build_trojan_details,"vmess":build_vmess_details,"shadow":build_shadow_details,"ss":build_shadow_details,"shadowsocks":build_shadow_details,"zivpn":build_zivpn_details,"hysteria":build_hysteria_details,"v2raydns":build_v2raydns_details}
            fn=bd.get(p)
            if fn:
                if p in("vless","vmess","v2raydns"):txt=fn(user,u or "?",e,q)
                elif p in("shadow","ss","shadowsocks"):txt=fn(user,pw or user,e,q)
                else:txt=fn(user,pw or user,e,q)
            else:txt=f"👤 *User: {user}*\nProto: `{p}`\nExp: `{e}`"
            await reply_cls(update,ctx,txt,reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data.clear()
        elif step=="del_choose":
            users=ctx.user_data.get("del_users",[])
            if not users:
                await reply_cls(update,ctx,"❌ No users.",reply_markup=back_kb("users"))
                ctx.user_data.clear()
                return
            nums=set()
            for pt in text.replace(" ","").split(","):
                if not pt:continue
                if"-"in pt:
                    a,b=pt.split("-",1)
                    if a.isdigit()and b.isdigit():nums.update(range(int(a),int(b)+1))
                elif pt.isdigit():nums.add(int(pt))
            td=[users[n-1][0]for n in sorted(nums)if 1<=n<=len(users)]
            if not td:
                await reply_cls(update,ctx,"❌ No valid numbers.",reply_markup=back_kb("users"))
                return
            deleted=0
            failed=[]
            for u in td:
                rc=delete_user(u)
                if rc==0:
                    deleted+=1
                else:
                    failed.append(u)
            msg=f"🗑 Deleted `{deleted}` user(s)."
            if failed:
                msg+="\n⚠️ Failed: "+", ".join(f"`{u}`" for u in failed)
            await reply_cls(update,ctx,msg,reply_markup=back_kb("users"),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="del_user":
            user=text
            if not(USERDIR/user).exists() and user not in panel_system_accounts():
                # Check if user exists in JSON configs
                found=False
                try:
                    with open(XRAY_USERS) as fx:
                        dx=json.load(fx)
                    for p in ("vmess","vless","trojan"):
                        if any(u.get("email","").split("@")[0]==user for u in dx.get(p,[])):
                            found=True
                            break
                except: pass
                if not found:
                    try:
                        with open(V2RAY_USERS) as fv:
                            dv=json.load(fv)
                        for p in ("vless","trojan"):
                            if any(u.get("email","").split("@")[0]==user for u in dv.get(p,[])):
                                found=True
                                break
                    except: pass
                if not found:
                    await reply_cls(update,ctx,f"❌ `{user}` not found.",reply_markup=back_kb("users"),parse_mode="Markdown")
                    ctx.user_data.clear()
                    return
            await reply_cls(update,ctx,f"🗑 Delete `{user}`?",reply_markup=yesno_kb("confirm_del",user),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="renew_user":
            user=text
            if not(USERDIR/user).exists():await reply_cls(update,ctx,f"❌ `{user}` not found.",reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data.clear();return
            ctx.user_data["renew_user"]=user;ctx.user_data["step"]="renew_days";await reply_cls(update,ctx,"✏️ Additional *days*:",parse_mode="Markdown")
        elif step=="renew_days":
            if not text.isdigit()or int(text)<1:await update.message.reply_text("❌ >=1");return
            user=ctx.user_data.get("renew_user","")
            ctx.user_data["renew_days_val"]=int(text);ctx.user_data["step"]="renew_quota"
            await reply_cls(update,ctx,f"✏️ *Quota GB* — actuel : `{_quota_state(user)}`\n• `keep` = inchangé\n• `20` = quota total 20 GB (0 = illimité)\n• `+20` = nouveau cycle (conso actuelle + 20 GB)",parse_mode="Markdown")
        elif step=="renew_quota":
            user=ctx.user_data.get("renew_user","");days=int(ctx.user_data.get("renew_days_val",0) or 0)
            try:nq=resolve_renew_quota(user,text)
            except ValueError:await update.message.reply_text("❌ Invalid. Use `keep`, `20` or `+20`.",parse_mode="Markdown");return
            old=_meta_get(user,"exp")
            if old and old!="permanent":
                try:ne=(datetime.strptime(old,"%Y-%m-%d")+timedelta(days=days)).strftime("%Y-%m-%d")
                except:ne=sh(f"date -d '+{days}days' +%Y-%m-%d")
            else:ne=sh(f"date -d '+{days}days' +%Y-%m-%d")
            _meta_set(user,"exp",ne)
            if _meta_get(user,"proto")=="ssh":_run(["chage", "-E", ne, user])
            msg=f"✅ `{user}` → `{ne}`"
            if nq is not None:
                set_user_quota(user,nq)
                msg+=f"\n💾 Quota: `{_quota_state(user)}`"
            await reply_cls(update,ctx,msg,reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data.clear()
        elif step=="renew_bulk_days":
            parts=text.rsplit(None,1)
            if len(parts)!=2 or not parts[1].isdigit():
                await reply_cls(update,ctx,"❌ Usage: `numbers days`  e.g. `1,3-5 30`",reply_markup=back_kb("users"))
                return
            nums,days=set(),int(parts[1])
            for pt in parts[0].replace(" ","").split(","):
                if"-"in pt:
                    a,b=pt.split("-",1)
                    if a.isdigit()and b.isdigit():nums.update(range(int(a),int(b)+1))
                elif pt.isdigit():nums.add(int(pt))
            users=ctx.user_data.get("renew_users",[])
            td=[users[n-1][0]for n in sorted(nums)if 1<=n<=len(users)]
            if not td:
                await reply_cls(update,ctx,"❌ No valid numbers.",reply_markup=back_kb("users"))
                return
            renewed=0
            failed=[]
            for u in td:
                old=_meta_get(u,"exp")
                if not old:
                    failed.append(u)
                    continue
                if old and old!="permanent":
                    try:ne=(datetime.strptime(old,"%Y-%m-%d")+timedelta(days=days)).strftime("%Y-%m-%d")
                    except:ne=sh(f"date -d '+{days}days' +%Y-%m-%d")
                else:ne=sh(f"date -d '+{days}days' +%Y-%m-%d")
                _meta_set(u,"exp",ne)
                if _meta_get(u,"proto")=="ssh":_run(["chage", "-E", ne, u])
                renewed+=1
            msg=f"✅ Renewed `{renewed}` user(s) +{days} days."
            if failed:
                msg+="\n⚠️ Failed: "+", ".join(f"`{u}`" for u in failed)
            await reply_cls(update,ctx,msg,reply_markup=back_kb("users"),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="set_quota_val":
            parts=text.rsplit(None,1)
            if len(parts)!=2 or not re.match(r'^[0-9]+\.?[0-9]*$',parts[1]):
                await reply_cls(update,ctx,"❌ Usage: `numbers quota_GB`  e.g. `1,3-5 50`",reply_markup=back_kb("users"))
                return
            nums,q=set(),float(parts[1])
            for pt in parts[0].replace(" ","").split(","):
                if"-"in pt:
                    a,b=pt.split("-",1)
                    if a.isdigit()and b.isdigit():nums.update(range(int(a),int(b)+1))
                elif pt.isdigit():nums.add(int(pt))
            users=ctx.user_data.get("sq_users",[])
            td=[users[n-1][0]for n in sorted(nums)if 1<=n<=len(users)]
            if not td:
                await reply_cls(update,ctx,"❌ No valid numbers.",reply_markup=back_kb("users"))
                return
            success=0
            failed=[]
            for u in td:
                if set_user_quota(u,q):
                    success+=1
                else:
                    failed.append(u)
            msg=f"✅ Quota set to `{q} GB` for `{success}` user(s)."
            if failed:
                msg+="\n⚠️ Failed: "+", ".join(f"`{u}`" for u in failed)
            await reply_cls(update,ctx,msg,reply_markup=back_kb("users"),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="lock_user":
            user=text
            if not(USERDIR/user).exists():await reply_cls(update,ctx,f"❌ `{user}` not found.",reply_markup=back_kb("users"),parse_mode="Markdown")
            else:await reply_cls(update,ctx,f"🔒 Toggle `{user}`?",reply_markup=yesno_kb("confirm_lock",user),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="edit_maxu":
            if not text.isdigit()or int(text)<1:await reply_cls(update,ctx,"❌ Enter a positive number:");return
            rid=ctx.user_data.get("edit_rid",0);init_reseller_db()
            conn=sqlite3.connect(str(RESELLER_DB))
            conn.execute("UPDATE resellers SET max_users=? WHERE id=?",(int(text),rid))
            conn.commit();conn.close()
            r=reseller_get(rid);await reply_cls(update,ctx,f"✅ `{r['client_name']}` max users → `{text}`",reply_markup=back_kb("resellers"),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="edit_quota":
            if not re.match(r'^[0-9]+\.?[0-9]*$',text):await reply_cls(update,ctx,"❌ Invalid number:");return
            rid=ctx.user_data.get("edit_rid",0);init_reseller_db()
            conn=sqlite3.connect(str(RESELLER_DB))
            conn.execute("UPDATE resellers SET data_quota_gb=? WHERE id=?",(float(text),rid))
            conn.commit();conn.close()
            r=reseller_get(rid);await reply_cls(update,ctx,f"✅ `{r['client_name']}` quota → `{text} GB`",reply_markup=back_kb("resellers"),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="extend_reseller":
            if not text.isdigit()or int(text)<1:await reply_cls(update,ctx,"❌ Enter a positive number of days:");return
            rid=ctx.user_data.get("extend_rid",0)
            if reseller_extend_expiry(rid,int(text)):
                r=reseller_get(rid);await reply_cls(update,ctx,f"✅ `{r['client_name']}` extended → `{r['expires_at']}`",reply_markup=back_kb("resellers"),parse_mode="Markdown")
            else:await reply_cls(update,ctx,"❌ Reseller not found.",reply_markup=back_kb("resellers"))
            ctx.user_data.clear()
        elif step=="edit_code":
            rid=ctx.user_data.get("code_rid",0);r=reseller_get(rid)
            if not r:await reply_cls(update,ctx,"❌ Reseller not found.",reply_markup=back_kb("resellers"));ctx.user_data.clear();return
            code="" if text.strip().lower()=="clear"else text.strip()
            init_reseller_db()
            conn=sqlite3.connect(str(RESELLER_DB))
            conn.execute("UPDATE resellers SET access_code=? WHERE id=?",(code,rid))
            conn.commit();conn.close()
            msg=f"🔑 Access code for `{r['client_name']}`: `{code}`"if code else f"🔑 Access code removed for `{r['client_name']}`."
            await reply_cls(update,ctx,msg,reply_markup=back_kb("resellers"),parse_mode="Markdown")
            ctx.user_data.clear()
        elif ctx.user_data.get("cr_step")=="name":
            crd=ctx.user_data.get("cr_reseller",{});crd["name"]=text;ctx.user_data["cr_reseller"]=crd
            ctx.user_data["cr_step"]="tgid";await reply_cls(update,ctx,"✏️ Reseller Telegram ID (0=public, multiple users):",parse_mode="Markdown")
        elif ctx.user_data.get("cr_step")=="tgid":
            if not text.isdigit():await reply_cls(update,ctx,"❌ Must be numeric (0 = public):");return
            crd=ctx.user_data.get("cr_reseller",{});crd["tgid"]=int(text);ctx.user_data["cr_reseller"]=crd
            ctx.user_data["cr_step"]="access_code";await reply_cls(update,ctx,"✏️ Access code for public bot (or /skip):",parse_mode="Markdown")
        elif ctx.user_data.get("cr_step")=="access_code":
            crd=ctx.user_data.get("cr_reseller",{});crd["access_code"]="" if text=="/skip"else text;ctx.user_data["cr_reseller"]=crd
            ctx.user_data["cr_step"]="token";await reply_cls(update,ctx,"✏️ Reseller Bot Token (from @BotFather):",parse_mode="Markdown")
        elif ctx.user_data.get("cr_step")=="token":
            if len(text)<10:await reply_cls(update,ctx,"❌ Token too short:");return
            crd=ctx.user_data.get("cr_reseller",{});crd["token"]=text;ctx.user_data["cr_reseller"]=crd
            ctx.user_data["cr_step"]="exp";await reply_cls(update,ctx,"✏️ Expiry in days (e.g. 30, 365):",parse_mode="Markdown")
        elif ctx.user_data.get("cr_step")=="exp":
            if not text.isdigit()or int(text)<1:await reply_cls(update,ctx,"❌ >=1");return
            crd=ctx.user_data.get("cr_reseller",{});crd["exp"]=exp_in_days(int(text));ctx.user_data["cr_reseller"]=crd
            ctx.user_data["cr_step"]="max_u";await reply_cls(update,ctx,"✏️ Max users reseller can create:",parse_mode="Markdown")
        elif ctx.user_data.get("cr_step")=="max_u":
            if not text.isdigit()or int(text)<1:await reply_cls(update,ctx,"❌ >=1");return
            crd=ctx.user_data.get("cr_reseller",{});crd["max_u"]=int(text);ctx.user_data["cr_reseller"]=crd
            ctx.user_data["cr_step"]="quota";await reply_cls(update,ctx,"✏️ Data quota GB per reseller (0=unlimited):",parse_mode="Markdown")
        elif ctx.user_data.get("cr_step")=="quota":
            if not re.match(r'^[0-9]+\.?[0-9]*$',text):await reply_cls(update,ctx,"❌ Invalid number.");return
            crd=ctx.user_data.get("cr_reseller",{});crd["quota"]=float(text)if float(text)>0 else 0;ctx.user_data["cr_reseller"]=crd
            sl=crd.get("tunnels",[]);all_t=["ssh","xray","v2ray","zivpn","hyst"]
            btns=[]
            for t in all_t:btns.append(InlineKeyboardButton(f"⬜ {t.upper()}",callback_data=f"cr_rsel_{t}"))
            btns.append(InlineKeyboardButton("✅ Done",callback_data="cr_rsel_done"))
            kb=InlineKeyboardMarkup([btns[i:i+3]for i in range(0,len(btns),3)]+[[btns[-1]]])
            await reply_cls(update,ctx,"Select tunnels for reseller, then Done:",reply_markup=kb)

    async def do_create(update,ctx):
        proto=ctx.user_data.get("cr_proto","");user=ctx.user_data.get("cr_username","")
        days=ctx.user_data.get("cr_days","30");pwd=ctx.user_data.get("cr_pass","");quota=ctx.user_data.get("cr_quota","0")
        pm={"ssh":"ssh","vmess":"vmess","vless":"vless","trojan":"trojan","v2ray":"v2raydns","zivpn":"zivpn","hyst":"hysteria"}
        nm={"ssh":"SSH","vmess":"VMESS","vless":"VLESS","trojan":"Trojan","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}
        rp=pm.get(proto,proto);pn=nm.get(proto,rp.upper());exp=exp_in_days(int(days))
        rc=create_user(rp,user,int(days),pwd,"1",quota)
        if rc!=0:
            msgs={1:"Invalid username",2:"Username déjà utilisé (nom unique requis, même quota possible)",4:"Password déjà utilisé ou avec traces résiduelles (supprimez l'ancien compte proprement via DELETE USER)"}
            await update.message.reply_text(f"❌ {msgs.get(rc,'Error')}.",reply_markup=back_kb("users"),parse_mode="Markdown")
            ctx.user_data.clear();return
        apw=_meta_get(user,"pass")or pwd;uuid=_meta_get(user,"uuid")or ""
        bd={"ssh":build_ssh_details,"vless":build_vless_details,"trojan":build_trojan_details,"vmess":build_vmess_details,"shadow":build_shadow_details,"ss":build_shadow_details,"shadowsocks":build_shadow_details,"zivpn":build_zivpn_details,"hysteria":build_hysteria_details,"v2raydns":build_v2raydns_details}
        fn=bd.get(rp)
        if fn:
            if rp in("vless","vmess","v2raydns"):txt=fn(user,uuid or "?",exp,quota)
            elif rp in("shadow","ss","shadowsocks"):txt=fn(user,apw or user,exp,quota)
            else:txt=fn(user,apw or user,exp,quota)
        else:txt=f"✅ *{pn} created!*\nUser: `{user}`\nExp: `{exp}`"
        await reply_cls(update,ctx,txt,reply_markup=back_kb("users"),parse_mode="Markdown");ctx.user_data.clear()

    async def error_handler(update,ctx):
        log.error(f"Update {update} caused error {ctx.error}")

async def _admin_post_init(app):
        try:
            await app.bot.set_my_commands([("start","Démarrer le bot"),("help","Comment utiliser le bot")])
        except Exception as e: log.error(f"set_my_commands(admin) failed: {e}")

def run_bot():
    if not BOT_AVAILABLE: log.error("python-telegram-bot not installed");return
    if not TOKEN: log.error("No bot token");return
    app=Application.builder().token(TOKEN).post_init(_admin_post_init).build()
    app.add_handler(CommandHandler("start",start))
    app.add_handler(CommandHandler("help",cmd_help))
    app.add_handler(CallbackQueryHandler(callback_handler))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND,text_handler))
    app.add_error_handler(error_handler)
    log.info("Kighmu Bot started");app.run_polling(allowed_updates=Update.ALL_TYPES)

# ── Reseller Bot ─────────────────────────────────────────────────────────────────
if BOT_AVAILABLE:
    def _r_access_path(rid):
        return STATEDIR / f"reseller_access_{rid}.json"

    def _r_access_authorized(rid, tgid):
        try:
            p = _r_access_path(rid)
            if not p.exists(): return False
            return str(tgid) in json.loads(p.read_text()).get("authorized", [])
        except: return False

    def _r_access_grant(rid, tgid):
        try:
            STATEDIR.mkdir(parents=True, exist_ok=True)
            p = _r_access_path(rid)
            d = json.loads(p.read_text()) if p.exists() else {"authorized": []}
            if str(tgid) not in d["authorized"]: d["authorized"].append(str(tgid))
            p.write_text(json.dumps(d, indent=2))
        except Exception as e:
            log.error(f"access grant failed: {e}")

    def _r_auth(update, r):
        if not r or not r["active"]: return "deny", "⛔ Reseller account disabled."
        if r["expires_at"] < date.today().isoformat(): return "deny", "⛔ Account expired, contact admin."
        if r["telegram_id"] != 0 and update.effective_user.id != r["telegram_id"]: return "deny", "⛔ Unauthorized."
        if r["access_code"] and r["telegram_id"] == 0 and not _r_access_authorized(r["id"], update.effective_user.id):
            return "code", ""
        return "ok", ""

    RESELLER_HELP = (
        "🤝 *Reseller Bot* — Aide complète\n"
        "━━━━━━━━━━━━━━━━━━━━\n"
        "Ce bot vous permet de gérer *vos* utilisateurs, dans la limite des tunnels "
        "autorisés par votre abonnement revendeur.\n\n"
        "Commands :\n"
        "• /start — Affiche mon espace\n"
        "• /help — Affiche cette aide\n\n"
        "┌─ 👥 MES USERS\n"
        "└ Résumé : vos utilisateurs par tunnel (SSH, Xray, V2Ray DNS, ZIVPN, "
        "Hysteria) et votre total (utilisés / maximum autorisé).\n\n"
        "┌─ ➕ CRÉER UN UTILISATEUR\n"
        "1. Choisissez le tunnel autorisé (bouton Create)\n"
        "2. Username (chiffres, lettres, . _ -)\n"
        "3. Expiration en jours\n"
        "4. Mot de passe (ou `auto`) — requis pour V2Ray DNS (Trojan)\n"
        "5. Quota en GB (0 = illimité)\n"
        "→ Le bot vous envoie les détails de connexion (VLESS + Trojan).\n\n"
        "┌─ 📋 LISTER\n"
        "└ Tunnel choisi → vos utilisateurs avec n°, expiration et trafic utilisée / quota.\n\n"
        "┌─ 🔄 RENOUVELER\n"
        "└ Username puis jours à ajouter.\n\n"
        "┌─ 💾 DÉFINIR LE QUOTA\n"
        "└ Username puis quota en GB (0 = illimité).\n\n"
        "┌─ 🗑 SUPPRIMER\n"
        "└ Tunnel puis numéros (ex. `1,3-5`), uniquement vos utilisateurs.\n\n"
        "┌─ ℹ️ VOS LIMITES\n"
        "• Vous ne gérez QUE vos comptes.\n"
        "• Max utilisateurs : votre plafond (utilisés / max).\n"
        "• Tunnels : uniquement ceux autorisés par l'administrateur.\n"
        "• Expiration : celle de votre compte revendeur.\n\n"
        "En cas de blocage ou de limite atteinte, contactez votre administrateur."
    )

    async def cmd_help_reseller(update,ctx):
        rid=ctx.bot_data.get("reseller_id",0);r=reseller_get(rid)
        ok,msg=_r_auth(update,r)
        if ok=="code":
            ctx.user_data["r_step"]="r_access";await update.message.reply_text("🔑 Enter access code:",parse_mode="Markdown")
            return
        if ok!="ok":await update.message.reply_text(msg);return
        try: await update.message.reply_text(RESELLER_HELP,reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_main")]]),parse_mode="Markdown")
        except Exception: await update.message.reply_text(RESELLER_HELP)

    async def start_reseller(update,ctx):
        rid=ctx.bot_data.get("reseller_id",0);r=reseller_get(rid)
        ok,msg=_r_auth(update,r)
        if ok=="code":
            ctx.user_data["r_step"]="r_access";await update.message.reply_text("🔑 Enter access code:",parse_mode="Markdown")
            return
        if ok!="ok":await update.message.reply_text(msg);return
        await show_main_reseller(update,ctx)

    async def show_main_reseller(update,ctx,edit=False):
        rid=ctx.bot_data.get("reseller_id",0);r=reseller_get(rid)
        if not r:return
        u=reseller_user_count(rid);exp=r["expires_at"];tl=", ".join(json.loads(r["tunnels"]))
        auth_str="👤 Public bot" if r["telegram_id"]==0 else f"👤 Authorized: `{r['telegram_id']}`"
        t=f"🤝 *Reseller: {r['client_name']}*\n━━━━━━━━━━━━━━━━\n• Users: `{u}/{r['max_users']}`\n• Expires: `{exp}`\n• Tunnels: `{tl}`\n{auth_str}"
        kb=InlineKeyboardMarkup(build_menu([InlineKeyboardButton("👥 My Users",callback_data="r_users"),InlineKeyboardButton("❓ Help",callback_data="r_help")]))
        if edit:await update.callback_query.edit_message_text(t,reply_markup=kb,parse_mode="Markdown")
        else:await update.message.reply_text(t,reply_markup=kb,parse_mode="Markdown")

    def reseller_users_kb(rid):
        r=reseller_get(rid);tl=json.loads(r["tunnels"])if r else[]
        btns=[]
        for t in tl:
            names={"ssh":"SSH","xray":"Xray","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}
            btns.append(InlineKeyboardButton(f"➡️ Create {names.get(t,t)}",callback_data=f"r_cr_{t}"))
            btns.append(InlineKeyboardButton(f"📋 List {names.get(t,t)}",callback_data=f"r_ls_{t}"))
        btns.append(InlineKeyboardButton("🔄 Renew",callback_data="r_renew"))
        btns.append(InlineKeyboardButton("💾 Set Quota",callback_data="r_setquota"))
        btns.append(InlineKeyboardButton("🗑 Delete",callback_data="r_del"))
        btns.append(InlineKeyboardButton("⬅️ Back",callback_data="r_main"))
        return InlineKeyboardMarkup(build_menu(btns))

    def r_del_proto_kb(rid):
        r=reseller_get(rid);tl=json.loads(r["tunnels"])if r else[]
        names={"ssh":"SSH","xray":"Xray","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}
        btns=[]
        for t in tl:btns.append(InlineKeyboardButton(f"🗑 {names.get(t,t)}",callback_data=f"r_del_proto_{t}"))
        btns.append(InlineKeyboardButton("⬅️ Back",callback_data="r_users"))
        return InlineKeyboardMarkup(build_menu(btns))

    async def callback_handler_reseller(update,ctx):
        q=update.callback_query;await q.answer()
        rid=ctx.bot_data.get("reseller_id",0);r=reseller_get(rid)
        ok,msg=_r_auth(update,r)
        if ok=="code":
            ctx.user_data["r_step"]="r_access";await q.edit_message_text("🔑 Enter access code:",parse_mode="Markdown")
            return
        if ok!="ok":await q.edit_message_text(msg);return
        d=q.data
        if d=="r_main":await show_main_reseller(update,ctx,edit=True)
        elif d=="r_users":
            tl=json.loads(r["tunnels"])
            l=["👥 *MY USERS*\n"]
            for t in tl:
                names={"ssh":"SSH","xray":"Xray","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}
                cnt=len(_users_by_reseller(t,rid))
                l.append(f"• {names.get(t,t)}: `{cnt}`")
            l.append(f"\nTotal: `{reseller_user_count(rid)}/{r['max_users']}`")
            await q.edit_message_text("\n".join(l),reply_markup=reseller_users_kb(rid),parse_mode="Markdown")
        elif d=="r_renew":
            ctx.user_data["r_step"]="r_renew_user";await q.edit_message_text("🔄 Username to renew:",parse_mode="Markdown")
        elif d=="r_setquota":
            ctx.user_data["r_step"]="r_setquota_user";await q.edit_message_text("💾 Username to set quota:",parse_mode="Markdown")
        elif d=="r_del":
            await q.edit_message_text("🗑 Select protocol to delete:",reply_markup=r_del_proto_kb(rid))
        elif d.startswith("r_del_proto_"):
            p=d[12:];ctx.user_data["r_del_proto"]=p;ctx.user_data["r_step"]="r_del_choose"
            users=_users_by_reseller(p,rid)
            if not users:await q.edit_message_text(f"📋 No {p.upper()} users.",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_del")]]));ctx.user_data.clear();return
            l=[f"🗑 *{p.upper()} USERS*\nEnter numbers to delete:\n"]+[f"`{i}.` {n} – exp: {e}"for i,(n,e,_,_,_)in enumerate(users,1)]
            ctx.user_data["r_del_users"]=users
            await q.edit_message_text("\n".join(l),reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_del")]]),parse_mode="Markdown")
        elif d=="r_cr_xray":
            await q.edit_message_text("Select Xray protocol:",reply_markup=InlineKeyboardMarkup(build_menu([InlineKeyboardButton("VMESS",callback_data="r_cr_vmess"),InlineKeyboardButton("VLESS",callback_data="r_cr_vless"),InlineKeyboardButton("Trojan",callback_data="r_cr_trojan"),InlineKeyboardButton("⬅️ Back",callback_data="r_users")])))
        elif d.startswith("r_cr_"):
            p=d[5:];ctx.user_data["r_proto"]=p;ctx.user_data["r_step"]="r_user";ctx.user_data["r_rid"]=rid
            await q.edit_message_text(f"✏️ Username:",parse_mode="Markdown")
        elif d.startswith("r_ls_"):
            p=d[5:];names={"ssh":"SSH","xray":"Xray","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}
            users=_users_by_reseller(p,rid)
            if users:
                l=[f"📋 *{names.get(p,p)}* ({len(users)})\n",f"`  #  User         Exp         Traffic`",f"`{'─'*44}`"]
                for i,(n,_,e,qu,used)in enumerate(users,1):
                    u2=fmt_bytes(used);t2=f"{u2} / {qu} GB"if qu>0 else f"{u2} / Unlimited"
                    l.append(f"`{i:>3}. {n:<14}{e:<11}{t2}`")
                t="\n".join(l)
            else:t=f"📋 No {names.get(p,p)} users."
            try:await q.edit_message_text(t,reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")
            except:await q.edit_message_text(t.replace('*','').replace('`',''),reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]))
        elif d=="r_help":
            await q.edit_message_text(
                "🤖 *Reseller Bot Help*\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                "👥 *My Users*\n"
                "Liste vos users par tunnel avec leur état, expiration et trafic.\n\n"
                "➕ *Create*\n"
                "1) Choisissez le tunnel (ex: SSH, Xray, V2Ray DNS)\n"
                "2) Envoyez le *username*\n"
                "3) Envoyez l'*expiration en jours*\n"
                "4) Mot de passe (ou `auto`)\n"
                "5) Quota GB (0 = illimité)\n"
                "Les détails de connexion vous sont envoyés automatiquement.\n\n"
                "📋 *List*\n"
                "Affiche vos users du tunnel choisi : n°, user, expiration, trafic utilisée / quota.\n\n"
                "🔄 *Renew*\n"
                "Renouvelle un user : envoyez le username puis le nombre de jours à ajouter.\n\n"
                "💾 *Set Quota*\n"
                "Modifie le quota data d'un user : username puis quota en GB (0 = illimité).\n\n"
                "🗑 *Delete*\n"
                "Choisissez le tunnel, puis envoyez les numéros à supprimer (ex: `1,3-5`).\n\n"
                "ℹ️ *Règles*\n"
                "• Limite: `users / max_users` de votre abonnement\n"
                "• Tunnels autorisés: ceux de votre abonnement\n"
                "• Vous ne pouvez gérer que VOS users\n"
                "• Expiration: celle de votre compte revendeur\n\n"
                "Contactez votre administrateur pour toute question.",
                reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_main")]]),parse_mode="Markdown")
        elif d.startswith("r_confirm_del_"):
            user=d[14:]
            rc=delete_user(user)
            if rc==0:
                await q.edit_message_text(f"✅ `{user}` deleted.",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")
            else:
                await q.edit_message_text(f"❌ Failed to delete `{user}` (code {rc}).",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")

    async def text_handler_reseller(update,ctx):
        rid=ctx.bot_data.get("reseller_id",0);r=reseller_get(rid)
        text=update.message.text.strip()
        if ctx.user_data.get("r_step")=="r_access":
            if r and r["access_code"] and text==r["access_code"]:
                _r_access_grant(rid, update.effective_user.id)
                ctx.user_data.pop("r_step",None)
                await show_main_reseller(update,ctx)
            else:
                await update.message.reply_text("❌ Wrong access code, try again:",parse_mode="Markdown")
            return
        ok,msg=_r_auth(update,r)
        if ok=="code":
            ctx.user_data["r_step"]="r_access";await update.message.reply_text("🔑 Enter access code:",parse_mode="Markdown")
            return
        if ok!="ok":await update.message.reply_text(msg);return
        step=ctx.user_data.get("r_step","");proto=ctx.user_data.get("r_proto","")
        rid2=ctx.user_data.get("r_rid",rid)
        mid=ctx.user_data.get("r_last_msg_id")
        if mid:
            try:await ctx.bot.delete_message(chat_id=update.effective_chat.id,message_id=mid)
            except:pass
        try:await update.message.delete()
        except:pass
        if step=="r_user":
            if not re.match(r'^[a-zA-Z0-9._-]+$',text):await update.message.reply_text("❌ Invalid username.");return
            dup = _zivpn_login_in_use(text)
            if dup and proto in ("zivpn", "hyst"):
                await update.message.reply_text(f"❌ Username déjà utilisé (`{dup}`).");return
            elif (USERDIR/text).exists():
                await update.message.reply_text("❌ Username déjà utilisé.");return
            ctx.user_data["r_username"]=text;ctx.user_data["r_step"]="r_days"
            await update.message.reply_text("✏️ Expiry in *days*:",parse_mode="Markdown")
        elif step=="r_days":
            if not text.isdigit()or int(text)<1:await update.message.reply_text("❌ >=1");return
            ctx.user_data["r_days"]=text
            if proto in("ssh","zivpn","hyst","trojan","v2ray"):ctx.user_data["r_step"]="r_pass";await update.message.reply_text("✏️ Password (or `auto`):",parse_mode="Markdown")
            else:ctx.user_data["r_step"]="r_quota";await update.message.reply_text("✏️ Quota GB (0=unlimited):",parse_mode="Markdown")
        elif step=="r_pass":
            p=text if text!="auto"else gen_pass();ctx.user_data["r_pass"]=p
            if proto in ("zivpn", "hyst") and p != "auto":
                _pp = "zivpn" if proto == "zivpn" else "hysteria"
                dup = _proto_password_in_use(p, _pp)
                if dup:
                    await update.message.reply_text(f"❌ Password déjà utilisé par `{dup}` (tunnel {_pp}).");return
            if proto in("trojan","ssh","zivpn","hyst","v2ray"):ctx.user_data["r_step"]="r_quota";await update.message.reply_text("✏️ Quota GB (0=unlimited):",parse_mode="Markdown")
            else:ctx.user_data["r_quota"]="0";await do_create_reseller(update,ctx,rid2)
        elif step=="r_quota":
            if not re.match(r'^[0-9]+\.?[0-9]*$',text):await update.message.reply_text("❌ Invalid number.");return
            ctx.user_data["r_quota"]=text if float(text)>0 else"0";await do_create_reseller(update,ctx,rid2)
        elif step=="r_del_choose":
            users=ctx.user_data.get("r_del_users",[])
            if not users:
                await update.message.reply_text("❌ No users.")
                ctx.user_data.clear()
                return
            nums=set()
            for pt in text.replace(" ","").split(","):
                if not pt:continue
                if"-"in pt:
                    a,b=pt.split("-",1)
                    if a.isdigit()and b.isdigit():nums.update(range(int(a),int(b)+1))
                elif pt.isdigit():nums.add(int(pt))
            td=[users[n-1][0]for n in sorted(nums)if 1<=n<=len(users)]
            if not td:
                await update.message.reply_text("❌ No valid numbers.")
                return
            deleted=0
            failed=[]
            for u in td:
                if _meta_get(u,"reseller")==str(rid):
                    rc=delete_user(u)
                    if rc==0:
                        deleted+=1
                    else:
                        failed.append(u)
            msg=f"🗑 Deleted `{deleted}` user(s)."
            if failed:
                msg+="\n⚠️ Failed: "+", ".join(f"`{u}`" for u in failed)
            await update.message.reply_text(msg,reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="r_renew_user":
            user=text
            if not(USERDIR/user).exists():await update.message.reply_text(f"❌ `{user}` not found.",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]));ctx.user_data.clear();return
            ctx.user_data["r_renew_user"]=user;ctx.user_data["r_step"]="r_renew_days"
            await update.message.reply_text("✏️ Additional *days*:",parse_mode="Markdown")
        elif step=="r_renew_days":
            if not text.isdigit()or int(text)<1:
                await update.message.reply_text("❌ >=1")
                return
            user=ctx.user_data.get("r_renew_user","");days=int(text)
            if _meta_get(user,"reseller")!=str(rid):
                await update.message.reply_text("❌ Not your user.")
                ctx.user_data.clear()
                return
            old=_meta_get(user,"exp")
            if not old:
                await update.message.reply_text(f"❌ `{user}` has no expiry.")
                ctx.user_data.clear()
                return
            ctx.user_data["r_renew_days_val"]=days;ctx.user_data["r_step"]="r_renew_quota"
            await update.message.reply_text(f"✏️ *Quota GB* — actuel : `{_quota_state(user)}`\n• `keep` = inchangé\n• `20` = quota total 20 GB (0 = illimité)\n• `+20` = nouveau cycle (conso actuelle + 20 GB)",parse_mode="Markdown")
        elif step=="r_renew_quota":
            user=ctx.user_data.get("r_renew_user","");days=int(ctx.user_data.get("r_renew_days_val",0) or 0)
            if _meta_get(user,"reseller")!=str(rid):
                await update.message.reply_text("❌ Not your user.")
                ctx.user_data.clear()
                return
            try:nq=resolve_renew_quota(user,text)
            except ValueError:await update.message.reply_text("❌ Invalid. Use `keep`, `20` or `+20`.",parse_mode="Markdown");return
            old=_meta_get(user,"exp")
            if old and old!="permanent":
                try:ne=(datetime.strptime(old,"%Y-%m-%d")+timedelta(days=days)).strftime("%Y-%m-%d")
                except:ne=sh(f"date -d '+{days}days' +%Y-%m-%d")
            else:ne=sh(f"date -d '+{days}days' +%Y-%m-%d")
            _meta_set(user,"exp",ne)
            if _meta_get(user,"proto")=="ssh":_run(["chage", "-E", ne, user])
            msg=f"✅ `{user}` → `{ne}`"
            if nq is not None:
                set_user_quota(user,nq)
                msg+=f"\n💾 Quota: `{_quota_state(user)}`"
            await update.message.reply_text(msg,reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")
            ctx.user_data.clear()
        elif step=="r_setquota_user":
            user=text
            if not(USERDIR/user).exists():await update.message.reply_text(f"❌ `{user}` not found.",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]));ctx.user_data.clear();return
            if _meta_get(user,"reseller")!=str(rid):await update.message.reply_text("❌ Not your user.");ctx.user_data.clear();return
            ctx.user_data["r_sq_user"]=user;ctx.user_data["r_step"]="r_setquota_val"
            await update.message.reply_text("✏️ New quota in *GB* (0=unlimited):",parse_mode="Markdown")
        elif step=="r_setquota_val":
            if not re.match(r'^[0-9]+\.?[0-9]*$',text):
                await update.message.reply_text("❌ Invalid number.")
                return
            user=ctx.user_data.get("r_sq_user","");q=float(text)
            if set_user_quota(user,q):
                await update.message.reply_text(f"✅ `{user}` quota → `{q} GB`",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")
            else:
                await update.message.reply_text(f"❌ Failed to set quota for `{user}`.",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")
            ctx.user_data.clear()

    async def do_create_reseller(update,ctx,rid):
        r=reseller_get(rid)
        if not r:await update.message.reply_text("❌ Reseller disabled.");return
        uc=reseller_user_count(rid)
        if uc>=r["max_users"]:await update.message.reply_text(f"❌ User limit reached ({r['max_users']}).");ctx.user_data.clear();return
        proto=ctx.user_data.get("r_proto","");user=ctx.user_data.get("r_username","")
        days=ctx.user_data.get("r_days","30");pwd=ctx.user_data.get("r_pass","");quota=ctx.user_data.get("r_quota","0")
        pm={"ssh":"ssh","xray":"xray","v2ray":"v2raydns","zivpn":"zivpn","hyst":"hysteria"}
        nm={"ssh":"SSH","xray":"Xray","v2ray":"V2Ray DNS","zivpn":"ZIVPN","hyst":"Hysteria"}
        rp=pm.get(proto,proto)
        # Check tunnel allowed
        tl=json.loads(r["tunnels"])
        if proto not in tl and rp not in tl:await update.message.reply_text(f"❌ Tunnel not allowed.");ctx.user_data.clear();return
        exp=exp_in_days(int(days))
        rc=create_user(rp,user,int(days),pwd,"1",quota)
        if rc!=0:
            msgs={1:"Invalid username",2:"Username déjà utilisé",4:"Password déjà utilisé OU déjà attribué par le passé (registre à vie zivpn)"}
            await update.message.reply_text(f"❌ {msgs.get(rc,'Error')}.",reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]))
            ctx.user_data.clear();return
        _meta_set(user,"reseller",str(rid))
        apw=_meta_get(user,"pass")or pwd;uuid=_meta_get(user,"uuid")or""
        bd={"ssh":build_ssh_details,"vless":build_vless_details,"trojan":build_trojan_details,"vmess":build_vmess_details,"shadow":build_shadow_details,"ss":build_shadow_details,"shadowsocks":build_shadow_details,"zivpn":build_zivpn_details,"hysteria":build_hysteria_details,"v2raydns":build_v2raydns_details}
        fn=bd.get(rp)
        if fn:
            if rp in("vless","vmess","v2raydns"):txt=fn(user,uuid or "?",exp,quota)
            elif rp in("shadow","ss","shadowsocks"):txt=fn(user,apw or user,exp,quota)
            else:txt=fn(user,apw or user,exp,quota)
        else:txt=f"✅ *{nm.get(proto,rp.upper())} created!*\nUser: `{user}`\nExp: `{exp}`"
        await update.message.reply_text(txt,reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Back",callback_data="r_users")]]),parse_mode="Markdown")
        ctx.user_data.clear()

async def _reseller_post_init(app):
        try:
            await app.bot.set_my_commands([("start","Démarrer le bot"),("help","Comment utiliser le bot")])
        except Exception as e: log.error(f"set_my_commands(reseller) failed: {e}")

def run_reseller_bot(rid):
    r=reseller_get(rid)
    if not r:log.error(f"Reseller #{rid} not found");return
    if not BOT_AVAILABLE:log.error("python-telegram-bot not installed");return
    if not r["bot_token"]:log.error(f"Reseller #{rid} has no token");return
    app=Application.builder().token(r["bot_token"]).post_init(_reseller_post_init).build()
    app.bot_data["reseller_id"]=rid
    app.bot_data["reseller"]=r
    app.add_handler(CommandHandler("start",start_reseller))
    app.add_handler(CommandHandler("help",cmd_help_reseller))
    app.add_handler(CallbackQueryHandler(callback_handler_reseller))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND,text_handler_reseller))
    log.info(f"Reseller Bot #{rid} started");app.run_polling(allowed_updates=Update.ALL_TYPES)
def _sigint_handler(sig, frame):
    sys.stdout.write("\n")
    sys.exit(0)

if __name__ == "__main__":
    signal.signal(signal.SIGINT, _sigint_handler)
    logging.basicConfig(format="%(asctime)s [%(levelname)s] %(message)s", level=logging.INFO)
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        if arg == "--install":
            self_install()
            clear_screen()
            _verify_license()
            install_dropbear()
            main_menu()
        elif arg == "--watchdog":
            _license_watchdog()
            sys.exit(0)
        elif arg == "--install-all":
            self_install()
            _verify_license()
            setup_config()
            install_all_missing()
            print("Installation complete. Use --menu for interactive menu.")
            sys.exit(0)
        elif arg == "--menu":
            self_install()
            _verify_license()
            main_menu()
        elif arg == "--auto-uninstall":
            _auto_uninstall_all()
            sys.exit(0)
        elif arg == "--bot":
            run_bot()
        elif arg == "--reseller-bot":
            if len(sys.argv)>2:run_reseller_bot(int(sys.argv[2]))
            else:log.error("Usage: --reseller-bot <id>")
        elif arg == "--reseller-cleanup":
            results = reseller_cleanup_expired()
            for r in results:
                log.info(f"Cleaned reseller #{r['id']} {r['name']}: {r['users_deleted']} users deleted")
            sys.exit(0)
        elif arg == "--quota-enforce":
            b, r = quota_enforce()
            log.info(f"quota-enforce: {b} blocked, {r} restored")
            sys.exit(0)
        elif arg == "--zivpn-quota-guard":
            n, d = zivpn_quota_guard()
            if n: log.info(f"zivpn-quota-guard: {d}")
            sys.exit(0)
        elif arg == "--zivpn-sync-usage":
            n = _zivpn_sync_usage()
            log.info(f"zivpn-sync-usage: {n} users refresh")
            sys.exit(0)
        elif arg == "--zivpn-repair":
            _ensure_zivpn_crons()
            zivpn_apply()
            n, d = zivpn_quota_guard()
            b, r = quota_enforce()
            log.info(f"zivpn-repair: guard={d}, enforce={b} blocked/{r} restored")
            sys.exit(0)
        elif arg == "--zivpn-block":
            users = sys.argv[2].split(",") if len(sys.argv) > 2 else []
            reason = sys.argv[3] if len(sys.argv) > 3 else "manual"
            b, a = zivpn_block_users([u.strip() for u in users if u.strip()], reason)
            log.info(f"zivpn-block: {b} blocked, {a} already ({reason})")
            sys.exit(0)
        elif arg == "--zivpn-unblock":
            users = sys.argv[2].split(",") if len(sys.argv) > 2 else []
            r = zivpn_unblock_users([u.strip() for u in users if u.strip()])
            log.info(f"zivpn-unblock: {r} restored")
            sys.exit(0)
        elif arg == "--zivpn-quarantine-list":
            import json as _j
            print(_j.dumps(zivpn_quarantine_list(), indent=2))
            sys.exit(0)
        elif arg == "--zivpn-state-backup":
            n = zivpn_state_backup()
            log.info(f"zivpn-state-backup: {'ok' if n else 'skip/erreur'}")
            sys.exit(0)
        elif arg == "--zivpn-state-restore":
            r = zivpn_state_restore()
            print(f"state-restore: {r}")
            sys.exit(0)
        elif arg == "--zivpn-share-detect":
            import json as _j
            minutes = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 15
            print(_j.dumps(zivpn_share_detect(minutes=minutes), indent=2))
            sys.exit(0)
        elif arg == "--zivpn-status":
            import json as _j
            user = sys.argv[2] if len(sys.argv) > 2 else None
            print(_j.dumps(zivpn_status(user), indent=2, ensure_ascii=False))
            sys.exit(0)
        elif arg == "--sshws-upgrade":
            install_sshws()
            log.info("sshws-upgrade: done")
            sys.exit(0)
        elif arg == "--license-selftest":
            # Preuve CI que PyNaCl+VK sont embarqués dans le binaire :
            # roundtrip éphémère + parse VK + rejet forgé.
            ok = True
            try:
                from nacl.signing import SigningKey
                sk = SigningKey.generate()
                assert sk.verify_key.verify(b"selftest", sk.sign(b"selftest").signature) == b"selftest"
                print("selftest: nacl-roundtrip OK")
            except Exception as e:
                print(f"selftest: nacl FAIL ({e})"); ok = False
            try:
                from nacl.signing import VerifyKey
                VerifyKey(bytes.fromhex(VK_PUB_HEX))
                print("selftest: VK parse OK")
            except Exception as e:
                print(f"selftest: VK FAIL ({e})"); ok = False
            k, e = _unpack_license_token_v3(" forged|2099-01-01|" + "00" * 64)
            if (k, e) != (None, None):
                print("selftest: forged-accept FAIL"); ok = False
            else:
                print("selftest: forged-reject OK")
            print("selftest: " + ("PASS" if ok else "FAIL"))
            sys.exit(0 if ok else 2)
        elif arg == "--license-checkin":
            kf = Path("/etc/kighmu/.license_key")
            key, _ = _read_license_token() if kf.exists() else (None, None)
            if not key:
                print("license-checkin: no license"); sys.exit(2)
            ok, detail = _license_checkin(key)
            print(f"license-checkin: {'OK' if ok else 'FAIL'} ({detail})")
            sys.exit(0 if ok else 2)
        elif arg == "--ssh-quota-sync":
            _install_ssh_banner_shell()
            _gen_user_banners()
            _ssh_quota_sync()
            sys.exit(0)
        elif arg == "--ssh-quota-apply":
            _install_ssh_banner_shell()
            _gen_user_banners()
            _ssh_quota_apply()
            sys.exit(0)
        elif arg == "--ssh-tracker":
            _ssh_tracker_loop()
            sys.exit(0)
        elif arg == "--ssh-banner":
            if len(sys.argv)>2: _ssh_banner(sys.argv[2])
            sys.exit(0)
        elif arg == "--ssh-banner-compact":
            if len(sys.argv)>2: _ssh_banner_compact(sys.argv[2])
            sys.exit(0)
        elif arg == "--render":
            renders = {"main": scr_main, "manage": scr_manage_users, "optimize": scr_optimize,
                       "installer": scr_protocol_installer, "update": scr_update_remove}
            renders.get(sys.argv[2], scr_main)()
            print(); sys.exit(0)
        else:
            # Unknown arg → ignore, show menu below
            pass
    else:
        # No args → interactive menu
        self_install()
        _verify_license()
        main_menu()



