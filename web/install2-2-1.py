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
def _disk_usage_g():
    try:
        u = shutil.disk_usage("/")
        return u.total/1073741824, u.free/1073741824, u.used/1073741824
    except Exception:
        return 0.0, 0.0, 0.0
def disk_total_g(): return f"{_disk_usage_g()[0]:.1f}"
def disk_free_g(): return f"{_disk_usage_g()[1]:.1f}"
def disk_used_g(): return f"{_disk_usage_g()[2]:.1f}"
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
    # FIX ghosts : les fichiers .user.pid.tmp (écritures tuées avant rename)
    # ne sont pas des users — sinon ils s'affichent comme comptes distincts.
    if not user or user.startswith("."): return ""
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
    if not user or user.startswith("."): return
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
    """Ecrit (ou met à jour) le méta d'un user tout en PRÉSERVANT les champs
    existants (used, used_total_*, last_api_*, locked, quota_hit, created, …).
    Ainsi un appel sur un user existant ne détruit jamais la conso cumulée."""
    USERDIR.mkdir(parents=True, exist_ok=True)
    f = USERDIR / user
    fields = {}
    try:
        if f.is_file():
            for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    fields[k] = v
    except Exception:
        pass
    fields["proto"] = proto
    fields["exp"] = exp
    fields.setdefault("created", date.today().isoformat())
    if limit:
        fields["limit"] = limit
    if passwd:
        fields["pass"] = passwd
    if uuid:
        fields["uuid"] = uuid
    if quota:
        fields["quota"] = quota
    order = ["proto", "exp", "created", "limit", "pass", "uuid", "quota",
             "used", "quota_hit", "locked", "exp_lock", "reseller", "shell",
             "passwd_set", "used_total", "last_api_xray", "used_total_v2ray",
             "last_api_v2ray", "used_total_zivpn", "last_api_zivpn"]
    lines = []
    for k in order:
        v = fields.get(k)
        if v:
            lines.append(f"{k}={v}")
    for k, v in fields.items():
        if k not in order and v:
            lines.append(f"{k}={v}")
    tmp = USERDIR / f".{user}.{os.getpid()}.meta.tmp"
    try:
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.rename(str(tmp), str(f))
        try:
            os.chmod(str(f), 0o600)
        except Exception:
            pass
    except Exception:
        try:
            f.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except Exception:
            pass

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
    # Auth mot de passe requise pour les comptes SSH du panel. Le drop-in
    # 00- passe AVANT 60-cloudimg-settings.conf (premier gagne) qui, sur les
    # images AWS/Ubuntu cloud, force PasswordAuthentication no et rendait
    # OpenSSH muet alors que Dropbear (shadow direct) acceptait les comptes.
    try:
        Path("/etc/ssh/sshd_config.d/00-kighmu-ssh.conf").write_text(
            "# Comptes SSH panel : auth par mot de passe (prioritaire sur 60-cloudimg)\n"
            "PasswordAuthentication yes\nKbdInteractiveAuthentication yes\nPermitRootLogin prohibit-password\n")
        sh("chmod 644 /etc/ssh/sshd_config.d/00-kighmu-ssh.conf 2>/dev/null || true")
    except Exception:
        pass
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

def _port80_holders():
    """Liste [(pid, unité systemd ou '')] des processus écoutant sur TCP :80."""
    out = sh("ss -tlnp 2>/dev/null | grep -E ':80 ' || true")
    holders, seen = [], set()
    for m in re.finditer(r"pid=(\d+)", out):
        pid = m.group(1)
        if pid in seen: continue
        seen.add(pid)
        unit = ""
        try:
            cg = Path(f"/proc/{pid}/cgroup").read_text()
            mm = re.search(r"([A-Za-z0-9_.@-]+\.service)", cg)
            if mm: unit = mm.group(1)
        except Exception: pass
        if not unit:
            comm = sh(f"ps -o comm= -p {pid} 2>/dev/null").strip()
            if comm:
                for cand in (f"{comm}.service", comm):
                    if sh(f"systemctl cat {cand} >/dev/null 2>&1 && echo y") == "y":
                        unit = cand if cand.endswith(".service") else cand + ".service"; break
        holders.append((pid, unit))
    return holders

def _port80_acquire():
    """Libère le port 80 le temps d'une opération qui en a besoin (validation
    ACME standalone/webroot, installation d'un service sur un autre port…) :
    arrête temporairement les services qui le tiennent (sshws, nginx,
    haproxy…), termine les processus sans unité. Retourne la liste des
    unités arrêtées, à relancer via _port80_release() — à appeler dans un
    try/finally pour garantir la relance même en cas d'échec."""
    stopped = []
    try:
        holders = _port80_holders()
    except Exception:
        return stopped
    for pid, unit in holders:
        if unit and unit not in stopped and sh(f"systemctl is-active {unit} 2>/dev/null") == "active":
            print(f" {C['YELLOW']}⚠ Port 80 occupé par {unit} — arrêt temporaire (relancé automatiquement ensuite).{C['RST']}")
            sh(f"systemctl stop {unit} 2>/dev/null || true")
            stopped.append(unit)
    for pid, unit in holders:
        if not unit and Path(f"/proc/{pid}").exists():
            print(f" {C['YELLOW']}⚠ Port 80 tenu par le processus {pid} (sans service systemd) — arrêt temporaire.{C['RST']}")
            sh(f"kill -TERM {pid} 2>/dev/null || true")
    for _ in range(25):
        if not _port80_holders(): break
        time.sleep(0.2)
    for pid, unit in holders:
        if not unit and Path(f"/proc/{pid}").exists():
            sh(f"kill -KILL {pid} 2>/dev/null || true")
    return stopped

def _port80_release(stopped):
    """Relance les services arrêtés par _port80_acquire (ordre inverse) et
    attend que le port 80 soit de nouveau lié par son service d'origine."""
    for unit in reversed(stopped or []):
        sh(f"systemctl start {unit} 2>/dev/null || systemctl restart {unit} 2>/dev/null || true")
    if stopped:
        for _ in range(50):
            if _port80_holders(): break
            time.sleep(0.3)
        print(f" {C['GREEN']}✔ Services du port 80 relancés : {', '.join(stopped)}{C['RST']}")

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
    # Port 80 libre le temps de la validation ACME, quel que soit son détenteur
    # (sshws, nginx, haproxy…) — relance garantie en fin, succès ou échec.
    stopped80 = _port80_acquire()
    acme = sh("which acme.sh 2>/dev/null || echo ~/.acme.sh/acme.sh")
    acme = acme.strip() or "/root/.acme.sh/acme.sh"
    cmd = f"{acme} --issue --standalone -d {domain} --keylength ec-256 --server letsencrypt --email {_ACME_EMAIL} --force 2>&1"
    r = sh(cmd, timeout=120)
    if "success" in r.lower():
        reloadcmd = f"cat {fullchain} {privkey} > /etc/xray/xray.pem && cat {fullchain} {privkey} > /etc/haproxy/panel.pem && chmod 600 /etc/xray/xray.pem /etc/haproxy/panel.pem && systemctl reload haproxy"
        sh(f"{acme} --installcert -d {domain} --fullchainpath {fullchain} --keypath {privkey} --reloadcmd '{reloadcmd}' --force 2>/dev/null || true")
    ok, detail = _cert_status(fullchain, domain)
    _port80_release(stopped80)
    if ok and privkey.exists():
        print(f" {C['GREEN']}✔ Certificat TLS valide créé (expire: {detail}).{C['RST']}")
        return True
    print(f" {C['RED']}✗ Échec ACME ({detail}) — certificat auto-signé utilisé.{C['RST']}")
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
                if p in ("ss", "shadowsocks"): p = "shadow"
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
                elif p == "shadow":
                    # FIX : shadow n'était jamais ajouté au fresh build ->
                    # tout rebuild (quota_enforce, create...) vidait sa config.
                    pw = _meta_get(f.name, "pass")
                    if not pw: continue
                    fresh["shadow"].append({"password": pw, "method": "aes-128-gcm", "email": f.name, "level": 0, "expire": exp, "quota": q})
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
            if p in ("ss", "shadowsocks"): p = "shadow"
            if p not in ("vmess", "vless", "trojan", "shadow"): continue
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
            elif p == "shadow":
                pw = _meta_get(f.name, "pass")
                if not pw: continue
                fresh["shadow"].append({"password": pw, "method": "aes-128-gcm", "email": f.name, "level": 0, "expire": exp, "quota": q})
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
    'server.js': {"sha256": "9126da28b6218cbe29843aa4349cfd4715ee99ece6c20b5d8c5cf80a7dbe5430", "size": 107079, "b64": (
        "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"
        "56Gi+urKhUbSG8K5CJMXD+KEh9fACOB4kFB42ABOCVG/Hw1w1P1QyA/3wuEwAJ4NJ7rFcBgvUmUhx/AS0FP0jfEPPfrmHdX4C7qM"
        "YptimTN4Q8KIn0U/4u3nuUrVUUreFOWjfqFYUZXsJQUZnqbQNzOXBkHAAUg+JGZwVcANTOw1IsJBencKTEEzsh4Tnh0bUd7HM7BG"
        "wJ+IPGha1vhj3NbtOhnmeHQuRrn/BA6tcgq4xw/zZDAkbDH41+P5Au9RtgBHqgWq0SYmKJ0xuEirHUJgLuX9jDpR8ZQrsAy3kuvK"
        "/AWcpJkXpZiqEbyxh8OUUoxChQrHGpN/xwleLz8SrjMaofK3Mc1b6bZiwrYQiIGQBFeZTqIimiznfVd38opbwviN73xR8dr3ahL3"
        "jlM4xk5AcL54Zjc+uEXjgztuXCSDXZ2ncVFWtf7Rjat4fW+19P5tXvFSZDuo+pL3K97CAVwNzaEosxJQcZXcs6pu6zQAq4bMouDP"
        "E49GsC0ZyZhIUw6qnlQRRvbMEZhum9hqZl4rUrfqixXNln7agHMgZlsS6ZbstgznTDObTtkMXfv5Z+967FU1jpc5Q9M1v2KcP+2n"
        "Gd03id0gE3iUAKTVJ0+ffmVcYu0B//TseRLzzPtAqZaIsvCMGqus3FszJ5SbHagibRRdAUmOm+nJab5K8xTgTzr984UDhIDur4pR"
        "4HvqtznNY/XLQsBxCRFV9EIlLs4Zj/GR6KgjKH5JjDz/EIysNHR8IFKeS6Q8t5FyBZMm3RlWqh5/JGKeW4ipllDi5rnCTd59/r6T"
        "hQmKUSAouQXGC0/w3+NbY7F96K5E40leyh+Bs86h4/MibPVyWzqTqqWftqpWZRpcxwURmK8nVZUJzy6iK570bLU6Ydrl40WSLvG2"
        "+ZNZedPmKFkqM7lrEuzknn1IOje3vXnReFwlm08SWJ0QIBNv0R5mYPCkO9KvGVcxreKlzeJoIJPWUu2qbJs8UU6VnF+S00vSuSOR"
        "f5RcXXlVREminiFIziVET2hp8PEtuRJzdUuurPwhLX1W8VhJxaU8TbNEYPxTGV/+bIb0OgmwIdJMDIx7NlsUqUQTh9dMiRx4NoNx"
        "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"
        "grWYLVXZUQVVmzFzCFVxondx4S8LW+n/DyUc54Q="
    )},
    'admin.html': {"sha256": "5bf3e0db0f02a29e0eebd8d809ec061246bf0f83d924ac7137a831fd1958cad4", "size": 95835, "b64": (
        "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"
        "+zUW"
    )},
    'reseller.html': {"sha256": "eff37761b551a1a6f6add1703fbce2c2e06c10635a8571069533c440a0000e7e", "size": 67521, "b64": (
        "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"
        "z2rXOXxEnNKuc0DHakNHgW+mGqJ/qvgiboz+Ec9Eg+wve5po9DTcBfjoeDmgz6LndIup41HrwzQAePAZynJYRFksShtPlD/D4ym0"
        "+TbhGx4fF3oR+BirtBR6DsSmyCaDFmFjkSW0pF+6P/Ql8EV1oQzeH22x6vxEnhURx3aPYQXbGkwSfsbFk18ewEjamdKmr1aAr4k6"
        "HyOQ8tvDoS8bUPZ7fmeG9P5yKHAAKcvmsKLYtCoC4SqEmzc19MdBA2z54DtaFWXkmxjQTM1iwUpRs9SwmWgX52Z+cDk6CgxKAszd"
        "Xso8iSs7SPL4g38KPQv7VGr+KA626oC1/un429dGMTjjFjxjAI3vhJY5DOzovA39X6dOk9PwOmJ++9qIjXp8HS187UQL10PXTj75"
        "4NpoOD7MmfDpcGBBBRCc4tkhyfbLF2TG8Q+8rtXGZbiemAluwaBpDa6NxDLl9Mao4F3mOzL96yw9EbpS2fDzp7d6sLlbPdjZTwPw"
        "7jOdA4PsMdEbpep3GS3lXWJZJUOcA8eqH2NuosMEpYwmoT/SxzeDAIoh+apJYMocfAVEMPesfwVkcIn5fgdCmGfElmsG5zT/n9L3"
        "+yUNIvbd9wskgsVFCAEqFzvmAfThU0nBahy255/j7okOFqfjMMlBJ20hZ6cVcnydL/07xyjbQxvjAtnfkcI/7WN2HekPDtVqf3CY"
        "rycdxqKSdRYFqL0ch0qcOo3LgDlDF+Ked6q+mrTrp6oczqsP/QL0D0SRYoUIyIo8YyOUGKiPn2e9EfhfYmgFwITDDqMnaHtzN6U2"
        "iQUva5sEe4YSsTQJCKmPc4s+9txqpjiStD6eCgQffyEY9D0Co4qx+viwSDLjt9N9w5Zovl7f/uMfEaDImbrkxP47nJihXaz2lPHK"
        "Ca3DzCttA8OOsW26NZLe+jfZHPmbX/7Da8INHajM62Pqo1NMWV+JtfHzH5Cn8SUX33Sr2uy20Xgvu7hI20kvZ9BjRqpwKvmJXfo5"
        "uZDo/kyRZ/D50d7uZqLsu4H2U55Vu2DxhkO5eCBXXGL9aK33ZWv8PkHOFJLv7c/EyZhAraenM/HqnWbv81/R5ZiGUEKuLjJ/qjvK"
        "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"
        "h+9tFkDOA83Oj9bhE1q08G8fJMz1K/8PQw8B9A=="
    )},
    'schema.sql': {"sha256": "a8e3624857ec2287305172be6463097d64589a511116495d78bbbb0990069e70", "size": 4362, "b64": (
        "eNrFV11O40gQfs8pSrzgSMkKGBiNhp0HkxjGM45hHXsFWq2sxm6SFv7D3Q7kbQ+xl2CvkZvsSbbaP4ljAkkAsREPuLuqurrq+6qq"
        "u1349oZfq9uFn/rZ94EDF6qpGTA5gC6cEE7Bx784imaPlEsph5MR/QrhlN8F0M0gjWMB3QR+Be6NaUh+wXUp9yZvepam2hr0VVs9"
        "UYca6KdgntugXepDewi3bDQOMzchEQ2g91211J6tWTDUbMjEzZfw+hB654YhLZTfbhYxL/ap67HjloMG6yaOW9V5eJrRPIz4IYs4"
        "KC3AH/NBN21QHfvc1U3UGmj4eWHpA9W6gp/aVScXyzhNIxJS+F21pH/K0V47t2k6hgGOqf/maIVkQji/j1N/LnlwdLQQLWS8lBJB"
        "fZcIsPWBNrTVwQX0tVPVMWzoOZaFPrjznUInIFy4QTxiUU1Hmmy1X75uSjkNApr+rzdGGLFgLrC/t9cu1kPy4MqTeO5TFYL9vbkP"
        "/ortctcngrgBC5lwR9e42cMbGGi7c9Buit5lMcpeB7F3S32Mn3mF9pT9J3IkCOJ7PFNkEcKIg61dLo7NbwOATPgxPDeBpCmZAn34"
        "Cn/sTALK+U5nh/NxN8wCwXb+hH//+ruI1TcQccaBZCJOGZ898iIiDwnD1CxjYDloDHc9wSZ0lcf7y1C6nsoQvR5ep+eWpp+ZMv+g"
        "LIy2wdJONVToaRVxFOa3Ae/f1wwNISc5ugkMvYDRSHwsCEsjGVssf/pcrla0cAtXisUi766YJosjP+09AfP7pG5TUG6B8ygWNAft"
        "OwGhFqQlJMxrSgMMPXXYU/vaOixksuO4XJBt8VCAaCllK/OYJUFMJH4F5XCin62qHvF9tFYopR5i6k1Uqjxeil9JhtXR+7g85BBl"
        "Yir7ypaZQNU4LYiimc5A2c2Lw25nt3IJ/+VTLmi426RPoVqe82SLxdFSn2hICJKOqFhm6FHVTcrNOhJ8KrDz8BopWOIS30c3+dzA"
        "YVUqtiPMuvCGcSTGwdQVyPNgy/hOKUlXBCg3uWI9P8ItYP8MlguRCvbPCGWJv0UAJOKci768/zNcKEp0DuJpCIq8Vae4RHtd9PJZ"
        "Bx1BCCXb1onVOW6CrTK9NHoUe2VVxilT4NyyPHDV5rHSxOa1QTf72iXe4sFlCSgLN9dGg6MQUmPLOPB65zt4pnUSz4vxni+S+SmH"
        "C52VLE7pDSqO3THh43yaVz4fNg28xMIN+mtKJ/FtE6f17SQg3nwsaqYtnyufUX1Nz1xktYwLKPWgdmrhajc1ymDJGr+IWgEHnDSN"
        "IhXYrZiA2T8ipejg7HH2iANPCgHFJ1rKEID+Lk5myO+A5AWUTKgHWYRME/K1J4cjit/sLqPSqknhhzpQdSQZYbiVSqE8W9KqP3u8"
        "wWEV5w6EGx4hn1nA4yz1aOvN70DUH+hnlmrrWDsSNAp1xznmnuFnJFuygo54cRhip0QPOcPiNEqJT9vv4YRqyAdmwbTFC0nt9+VD"
        "0xmYDfptNIMdNw1XM+9Hm10/WR6/IgZrH0evMbqJq/8Bk+Hfzw=="
    )},
    'auto-clean.sh': {"sha256": "5970d57590a76fc22d0e99a071ab6695d6382f0c9bce33b20e56a0ed8c95ed73", "size": 41521, "b64": (
        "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"
        "+wf0XFpZaMxW03MkxBEWqP8PbKf3/Q=="
    )},
    'traffic-collect.sh': {"sha256": "260160ac74041f67ffff4236d690aed89fb4d724f3c2989a2799994a0ac287cd", "size": 3630, "b64": (
        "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"
        "AUOTYFDWnP0/woh21g=="
    )},
    'kighmu-bandwidth.sh': {"sha256": "86d92ad09b30c94f1cbe511108b84b24bf8d78de79ae49d98568205261e0a50c", "size": 3698, "b64": (
        "eNqtV9tOG0kQfZ+vKAYT46DxEJTsClhHCjcFKWER3ihaIWI1Mz24l7mlL3YSwyofkQ/YV973D/iTfMlWd88MbWPM3mwwM9NVp6pP"
        "nao2y0vhOcvDcyKG3jL0/uMLIS7ZxTBTwTnJ4zGL5bArhvD96zfYLbJSkgsKkpOERdDvvwZJs1IAv72hKXq+vb2JSM5ERoHFNJfs"
        "o6Jw+wccME7HJE0PSBoVeZjRXHVNtjuFilIELJSkAlL8fQGCok2MlyNG8IaPWERBfBYYKv4/Nviuv38yODh8s9/zQyqj0G43VBhK"
        "dFMmpO/tvB/sHZ7g+ojwMGXntU1Die8dH+5Zm5Y1Dkt8zkl06Xv9/aNfptcEcuF7XnYZMw5BCfWCj1cVkL6sHdF0GU5u/0RmtoBE"
        "kcpUSrmhx1wL6CqhC5EqASXhQJQsAiSS5LpWqzQfFQwXcpp2ugj1SkUqB/sUM6CRBBYxxNaIZt9ARjSCSBeYKrzNEwmiyCVwWhZc"
        "3t6YOAilS4+1D6IiTRHHhItpKol26RiZzIYyqIRJSF3lIFZM1SdICiYgJrmuPnxUBSLFRH8ou4Gu59FoWIB/2lrFBQrttZVfg5Us"
        "WIlh5fXWytutlX67c3ZPtI1y4tubjHBUqGH1+7ev+AM7P7/bfbMPxyeHR7uHx6/wUmc+X4bW5e/8eOMhM5tUdBviwgN8nZ7CEgQJ"
        "VrfRnQ9nZ/DkCUxApJSW8GIbOcJmybXbtWfcLNLhQb/XvmpjFUgMATe1ygl214BTIZsYVZzgC0apTeogNbLXWGqLgWJxr7XKEFVN"
        "OW28DGM6CnOVph24uprjbrpcDouYwjOUUHmBEmkWsQkE4pqHs9BCDGMXH66QKWh7bcB3Z26ADQwgcKJAWPIiCp+GaXGB2WDaq4IK"
        "wQqUzft+2O+/CftpMd476oNUOaoG55HoNIhJwaEEVsOcrgebZ3dYUzROl6y8x6Jrl1oSIyKtqcvdLKCpjXbwNav1Za8H/vONzeeb"
        "P/y4sfliYTDEqL2WehWvA3O7wAnLMcAuxCTx0whHJ9q5Z5OrDG3wBKG1kXWcMY306t2OrU2I/Z0t3rzfiqwEdOZaBouT1sAjkmIg"
        "Mr6Edvjh+JjFW+Gk5AwnUmvjuu1EF5JIJR6LX2Nayp89RpromQACWhU7fmMRF7nTDJXe7YQyLn4la/1GaV/hGOVSt8IV2KYYQftD"
        "q/2Q+M1cT7D37w6P1qTuoWs79u+Sqc4GHItxb715yhKjuMSopILTO94GOaT51F5dgLqujs8iUpfQ1HFHZn+HD6a11loVvfPTS5g3"
        "m+qXhry5WfLM7qY6Kl1GBgP/aTclQrq5Tot2tsZufHN0DSSeOqmboZ4XOGRwYpi05k2IOueFUmLFwNbSDh5tH7LCn85PcSe0QwrH"
        "ABXAA7wYbqIh4XetYm5ne6VBceu5XbtOrE+wfn0PfDwNPv4H4JXrZPwguN54a3XVpgFr1gM600LDYs30ZtUcc7XQmqDBtdGDP4/S"
        "xNbsEUpLTkfulHukF5x+0J7zGsEgrt/zslnhdFTch+CCNggPpjarWc2fc48sIhYEJuAslfpFU0H/JegctJnizNxWQ9Fs7qXD5AOj"
        "dBmOqJTFZ/yii7UVkOHcFFMtmeiGXDwFFpzlycJOTUpzljtHINobyM4cu4n+szyVwPWcsDHUjZ84k6KeZsnDTLxFJrj5z+m3Aqk3"
        "U7RZzunYKZQzY7FQbtmcglWlaDxtQe4GvWeD6zTgp6mvqtVK9UXV80ymfwFf1xLK"
    )},
    'kighmu-privd.py': {"sha256": "19fb87de59d9e56a14c5bf57e2de9bb80109a6e7c1dfe4631c4a0c07cffef33f", "size": 8780, "b64": (
        "eNrFWuFy3LYR/n9PgSB1TY7vqLNsq6ky147HkWPVseSxbM+0knpDkbg7RCRAA+CdFFUzeYg+Q6fqa+hN8iTdBcgjeOJJduxMNJMz"
        "CGAXu4vdD4tFvv5qo9Rq44SLDSbmpDg3Myke9Silp3w6y8tBofg8Jb/8/G+SxiyXgmAHz66vpvz6iqQlKWLBMrJgJ+Tl7vcvXr2L"
        "er0fWNW7J1NGjCyVYIQJUhqecR0bVioiVlkxQ2BWwUpDiqzUhJ1dXyWlYaoHPBKZ57FImSb6XJvr/+YsIrsZ8JxLzgj2K/ahvP6f"
        "gdbfDvb3SFAis1iRjE8FC4mGJTPW0zI5hYXeCX5GNlQpNjwtN/AnwhkkGG5tDftkqmRZMFLPQZXCqPeMVaboE81KFIIoKU2fzOOM"
        "g6zaKJ4YljNhSDKLP5SMyOL6SsWGo84lb3TrZSBvoxtwitV0TvT1FYh+faVJoGMBOs9YhivDrvR4XkhlQLSibv6opajbmZxOuZjW"
        "n1LXrWKR1k3F6pae4Y4sv6xtNFNzsHndV54USiZMLxmB/XsTJXOwgWGG54xUA/V3r3ew/+wlGcHiEewPV1JEU2YC+vLFq/HrN7vv"
        "xzhO+4Su3wAa9r5/s//uNXChvvVpb+/5W+y0TqvRa8XE0N67g5034zc7MKJYBPYseMYCRf95GA9+ejr4x3Dw5+OmGY0HxxfD/qOH"
        "l3+AdZ7tv9t7202t9Wx8lD4YB3/d5uJfsjQhEnz39O1O1+yj9OLx5QB+N6tfnAxyvd99tnMAsy/omYrPUe/5ZtX4ic8LgY0ZODVT"
        "PMZ2mRaDpNRG5vSy16s2NDqJNU+eSTHh0yBjc5aN6pHdvef7fTKRKo/NiB6eznIXs8fkXpDDxsVTFmoQBeaDFDUV7MgP0GQqoEsK"
        "mNSDYJsQ2JcAHbFPuChGe1IwaE2FVGw8iXk2eh5nmoXbPQJ/Cpg2XhK1SEszgt8+SeLClEAMJsS+t6oEhoadLZvgNjA22nwSWp4c"
        "RIgUAxqRIIJ8NSJDAiECoGF8QZwEVoqYa0belAJZ7SglVTChdWARCLaZLK+vGAku7pP70Y+SOykPtzePw8tffv5PuE0uAhVpkzKl"
        "iFTEtnHLIwznIghh6nB4fEmdhE44oiqD2cgflxA7QVnbxc3gmgttYpGwoOwjNIRWkRMps6Dy2gg2LpkBYbjUsYRVY2X0gptZQKPl"
        "xoCzj7ngJqgW0QnIZpYBkckkziyW46QBzI5PAGEGLoQiPaOWyqjzxnLauFCFBU3g+IXLQdgIbWBoXPKUjOpdCFxfjlvzRzKUw83N"
        "0I42XK0FwBUOqRUHvHcGvu3YH7edCV0gbBNa09kudpYwUHD/wO5pw7+IAZGWiwAoQODEaYrxY3XGBhfM4L9Oe7p2WQgdxGkOeD6T"
        "8rSPx5IE9yVBQK0TO2ZVY0jDPgmoc2XsaFo41FLk5l9AYbVFrKykXhNIQ8+bbyhl5etQql9LTi/oytrUnBfMm4C60VpFijoqbhCG"
        "sAk9395gUMiMJxao4gS3gbpZhF52G9P5aCIhCpkan5zDYRyIOPeRwtMMMgHLsZrfqRxSr9233EGwZrGC8FHULnikHwSA2SEQ1yGM"
        "4UzbccuFCfLIHu/BQ4g78POcMAA1Mqy0kMVYMRuEAWQWdbjNE7vmB3eg4VHJE+trdAlcOMfClCA1+K/C1Ps4KyuQqnnYdCguDewJ"
        "HP61sDaAMOFheWIyXKeSCWNpnhy3dLqgsL/bBO1z2SiBZxj4kKdE6auAkIVG9nQoFv4EDLSFdE5aTWBnhT8DPrlaMQIaoAMTu01Q"
        "ywAmcxlUm4+HoMWiglCp7BCIKjGtEzASkr+Qh5vfYEcszoMENwDGbXBjmx6pI3F0NoRIu02YHNimzOLLOoGqBKCCbbSGc7Db2GJy"
        "RNL71lYuD1zhXWdPeNwU2EDGYNN7fx/cywf30mpaC7ohp8MtKBZgPbDxsp+dQWgxAGzrDD6OvmTnK0DazLWHuq9nNbQCS3a7KlQa"
        "5PZX22TOw/ny2HfgZGadKLWgAfnEhF6Ul9sXxeLySND2RMhVLMcd+LX615xmEvxjRCZ0A1sbwMAdZXBw5fEpS7nSAY70ndRjeeoB"
        "BUqlMHKDpSr0a/J0MuF2RbzEnMRCMEVeWuAh718fkFexgDHwGdoQgWEOyWBCNphJNiCy8L90XNEef0vMjIkWAf4ksekkaE2c8PrT"
        "iYwHP4QveDZoWMRm5nIWpyKNnEZ4EtEFhbRBk0mzTZNoAcjOAjepDmrF0AJdLgMrQHq0qLnbqVGxwDPf+5rydGX6HZJ9FB/IIe7i"
        "M5Rbjx9/JNKlLPsEpPtSQNXEBaxv/VfZIFh3cLlrV6RyoxgLfJ9eUjBcUXs0d6oOud8p6t4n2PpdLFCFORogo8gbJXHHKh2Ut5rk"
        "VvUw6/20M+xL6dXk2zfR16bEqwFV+fvtmNuxvlcYqQscmKRAgjK36Wy1fjy1IIj7fQHLVCBoIU9/enYFQAwcL/Fatj47BlM6/v6F"
        "bHkVqIZcouVpeGM7XaIMH+300BchtDKunQJD4eWanP+jtQw/gwEIsJZelZ13jtb1QJ/CllGbwQTQ8u8KNHEz4A5m2Qi2sFLZ3jxW"
        "p3bUsl5SE3u/ZQI7Qb7fTrTGNFWU+RZtXQ4+V6DlJaul+KcJ5a5Jd8j0m7lnC7N+n9PoS4FUByLfgkHeNoPazLnxZ4PPr+aKsXrn"
        "fd/e8b0ocO7nG72NqQNbn1si6+1X8lurHDPATiz9jsjhcZO34V0GmFmxVi6vkS4ybnBUB2G7zAJ+M7lfeTlx6tP7yANnb9+oR6ze"
        "mp0o3rUZycIbZHhD3u4sblS6RHEB6WrqX6tbms1QpGpuR51odZPXgsSynGFZYUHj1ycVlSd5QWoDyovT7hhtasbVJdCS3X0LFFg2"
        "t48ZhT3qV7OoLliyKHMDdWxZpdYm5bqwYjR6yNYVXRZtHXB01BQTbgT9SvFjhaxOijy6lTzpNvxo+FSlic7l/bJFBxnm2evIatTt"
        "IMN8dC1dk0C3kh+PvBQfycDVxzvMtk5dP8PtIFunrn/IdJDVQLmO1Hf/XrfHeg9XHFI/IUpmi9FJBrk+eWFjUAX+y1F0ALeaOH/D"
        "PpTgQtWMyivRWV3cBpplEy9W8DNC/izBxQCeTPUoEDwaNk7VOtvwz+LlyJGrCc8YZKlxir3B1pMnj7bCVajE8O0GRq/q3HR9AOb4"
        "vhZlMk51gJRRyjAHxqR9MvjGpW344EfD9mI3ZHUcNUZmK2Jbk6rzeMf+g2aHu32HsJmcRotYCS6muEmje9o+crBkm9zDcowf+pC4"
        "dAB6JUkVn9ZjQRV774RvzLlYeLj9CN88WrTW1AtraldmCKx90jIvdIBMQ/KAUKzsRMxeFoLQr0zdqV1Ls/pRl/AMjl0ON6ENcFrw"
        "SVbpyT7C5rdKvEZ/b+Uaoy9vU6xLuZuS2FeLOngObLi0Y+ftDN0XVH/Fz3bxfdkfxEdrF1yOtA4q+xY9NpZU10U/dzLkcFbW+ULq"
        "3nlsqSXlNnUM8CV2iRxepc8vq6WdNbVOay9LQ0AzeIjv5wV64RQXC+yDbgjZQVMCatFhKSjFcs+fngzXe0x7weUzUEsUYAdQzcWp"
        "p1/F5zl4wZ40zwH50nVPSlrNwVTV9iCHfg10YedaTmU38WO0Xq/SUoSlQRzXodzaqmyC4cHFRAaUCQx5QEhm/+cGGw6Nvu03PjWP"
        "rBONIRNjqFa4kvyfyFilu3gaqLIwKxL1euAd4zF6zHhsT5fxGD1rPK6OFudmvf8DP+Je+A=="
    )},
    'kighmu-backup.sh': {"sha256": "e0b2c48051070deb304c5339ed3de31ac20c2dd972536cf6e8fb75e720b53dae", "size": 1014, "b64": (
        "eNptU9tu00AQffdXTN2YJrRruykUEUglVIoSVVWrpCBVgNDGHjtL7F13LxateOCVv+CV78iPMXZSlFR92tucMzPnzO7uRDMhoxk3"
        "c28XptzVmHOdItw6ZUUqUEqEZC6yTC//ItBDwYGiERYin5fuW8UlFtBNtJKglbIHEB8NjuJe2NApbQXCAKKaa8qRLFxlohUw2sSz"
        "tym3eBKa2yLM70OUCXTj4zg+gMMX8F05bVq+CRrLneZWULIBXQCoCqUxBTQQlgLjaFj/5TFLZnSuZos069PKjYFMFDiI0CYPBazq"
        "CRd4B19aLgAmJHwYn47GZ5O2iJ+QO3kvKtqUd1TcVtOEWf6CREmDukYNo8vJFFIHn66mpIeqqPNUUMHSYg8qagKM07WoNcLyTyNj"
        "hdpig2gJnA49gxaYWy0KKlFhxkXhvR9Phk9I6J2f3Qyf7sgrF6nQ1Dn4HUL7XjIvVQqv4vjhYnr97uJq2Ok2wsN+cBOUQcqCUXAR"
        "THve5cfrYRu37VKnBW245HvXROJ3KD60ZeV7IoOdlVSpKytgzAiZF8is5tLwpDWOMa2cFRINba0WeY662WKN0prtueqfRCnWkXRF"
        "QSY1FpEljSHs9f/z1ghs+W94YR9Ngd+OQYeU80liZ0kOasHfTPQG7BwlkWMyV+B/Xqn6FZa/T0dnp7CWjI1Nz4eTZ30K1CWwbM3U"
        "4H4IC4deJtaqH7eqt49l/ZCwFc2nIJmuLQEmeYmwtyX58w2194CVVlDIPv0KlmKBFr1HRV6eQ0MM3U6XRo+6TwKzztUDlVi0VLb3"
        "DzqzQBw="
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
PW_USER     = "kighmu-panel"
PW_PRIV_SVC = "kighmu-privd"
PW_PRIV_SOCK = "/run/kighmu-priv/priv.sock"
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
    database: process.env.DB_NAME, connectTimeout: 8000, allowPublicKeyRetrieval: true });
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
<title>VPS-PRO Panel</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{background:#050505;color:#ebebeb;font-family:'Courier New',monospace;min-height:100vh;display:flex;align-items:center;justify-content:center}.box{text-align:center;padding:2rem}.logo{font-size:3rem;font-weight:700;letter-spacing:.3em;background:linear-gradient(135deg,#00c8ff,#00e650);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;margin-bottom:.5rem}.sub{color:#82828c;font-size:.72rem;letter-spacing:.4em;text-transform:uppercase;margin-bottom:3rem}.btns{display:flex;gap:1.5rem;justify-content:center;flex-wrap:wrap}.btn{display:inline-block;padding:1rem 2.5rem;text-decoration:none;font-size:.85rem;letter-spacing:.2em;text-transform:uppercase;border-radius:4px;transition:all .3s}.ba{border:1px solid #00c8ff;color:#00c8ff}.ba:hover{background:#00c8ff;color:#050505}.br{border:1px solid #00e650;color:#00e650}.br:hover{background:#00e650;color:#fff}</style>
</head><body><div class="box"><div class="logo">VPS-PRO</div><div class="sub">Tunnel Management System v2</div>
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
    # VPS vierge / installation précédente coupée : un dpkg interrompu bloque
    # tout install ultérieur. Réparation silencieuse avant de continuer.
    _pw_run(["dpkg", "--configure", "-a"], timeout=180, env=env)
    updated = False
    for _ in range(4):
        rc, out = _pw_run(["apt-get", "install", "-y", "-qq", *pkgs], timeout=900, env=env)
        if rc == 0: return True
        if "lock" in out.lower(): time.sleep(10); continue
        if not updated:
            # Listes absentes/périmées (image cloud fraîche) : forcer un
            # apt-get update puis réessayer, au lieu d'abandonner.
            updated = True
            _pw_run(["apt-get", "update", "-qq"], timeout=600, env=env); continue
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

def _plan_swap(ram_mb, swap_mb, disk_free_mb):
    """Planification AVANT activation : décide, à partir de la RAM détectée,
    si un swap est nécessaire et quelle taille viser. Les VPS avec assez de
    RAM (>= 4 Go) n'ont pas besoin de swap : on ne crée rien chez eux.
    Retourne {"needed": bool, "size_mb": int, "satisfied": bool, "reason": str}."""
    if swap_mb >= 2048:
        return {"needed": False, "size_mb": 0, "satisfied": True,
                "reason": f"swap déjà suffisant ({swap_mb} Mo)"}
    if ram_mb >= 4096:
        return {"needed": False, "size_mb": 0, "satisfied": True,
                "reason": f"RAM suffisante ({ram_mb} Mo ≥ 4096 Mo), swap non requis"}
    if ram_mb < 1024: target = 5120
    elif ram_mb < 2048: target = 4096
    else: target = 2048  # 2048 Mo <= RAM < 4096 Mo
    size = min(target, disk_free_mb - 2048)
    if size < 1024:
        return {"needed": False, "size_mb": 0, "satisfied": False,
                "reason": f"RAM faible ({ram_mb} Mo) mais disque insuffisant ({disk_free_mb} Mo libres)"}
    return {"needed": True, "size_mb": size, "satisfied": False,
            "reason": f"RAM faible ({ram_mb} Mo) et swap insuffisant ({swap_mb} Mo) → swap de {size} Mo requis"}

def _ensure_swap():
    """Exécute le plan de _plan_swap : détection d'abord, activation ensuite
    uniquement si le plan le prévoit. Idempotent."""
    ram, swap, free = _pw_ram_mb(), _pw_swap_mb(), _pw_disk_free_mb()
    plan = _plan_swap(ram, swap, free)
    print(f"   {C['CYAN']}Plan swap :{C['RST']} RAM détectée {ram} Mo, swap actuel {swap} Mo, disque libre {free} Mo")
    if not plan["needed"]:
        mark = C['GREEN'] + "✔" if plan["satisfied"] else C['YELLOW'] + "⚠"
        print(f"   {mark}{C['RST']} Décision : {plan['reason']} (aucune activation)")
        return plan["satisfied"]
    print(f"   {C['YELLOW']} Décision : {plan['reason']}{C['RST']}")
    size = plan["size_mb"]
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
    print(f"   {C['GREEN']}✔{C['RST']} Swap activé : {size} Mo sur /swapfile (RAM {ram} Mo)" if ok
          else f"   {C['YELLOW']}⚠ Swap non activé malgré le plan.{C['RST']}")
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
    _plan = _plan_swap(_pw_ram_mb(), _pw_swap_mb(), _pw_disk_free_mb())
    line("Mémoire (plan swap)", _plan["satisfied"],
         f"RAM {_pw_ram_mb()} Mo, swap {_pw_swap_mb()} Mo — {_plan['reason']}",
         "→ activation selon le plan" if _plan["needed"] else "")
    return {"node_major": nv, "db_kind": kind, "db_version": ver}

def _pw_ensure_mysql():
    _ensure_swap()
    svc = _pw_db_service()
    if not _pw_db_ready():
        if sh("command -v mysqld 2>/dev/null || command -v mariadbd 2>/dev/null") == "":
            if not _pw_apt("mysql-server") and not _pw_apt("mariadb-server"): return False
            svc = _pw_db_service()  # re-détecter : l'unité peut être mariadb, pas mysql
        _pw_mysql_native_auth(); _pw_mysql_lowmem_tune()
        sh(f"systemctl enable --now {svc} 2>/dev/null || true")
        sh(f"service {svc} start 2>/dev/null || true")
        for _ in range(90):
            if _pw_db_ready(): return True
            time.sleep(1)
        return False
    # Serveur déjà actif : appliquer les correctifs de compatibilité, redémarrer si besoin
    changed = _pw_mysql_native_auth()
    changed = _pw_mysql_lowmem_tune() or changed
    if changed:
        sh(f"systemctl restart {svc} 2>/dev/null || systemctl enable --now {svc} 2>/dev/null || true")
        for _ in range(90):
            if _pw_db_ready(): return True
            time.sleep(1)
        return False
    return True

def _pw_node_major():
    rc, out = _pw_run(["node", "-v"])
    m = re.match(r"v(\d+)", out.strip())
    return int(m.group(1)) if rc == 0 and m else 0

def _pw_node_tarball():
    """Dernier recours VPS vierge : binaire officiel nodejs.org dans
    /opt/node20 (+ liens /usr/local/bin), quand NodeSource et apt échouent
    ou livrent un Node < 18 / un npm cassé. npm est celui livré avec Node."""
    import platform
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    if not arch: return False
    ver = "v20.19.5"
    url = f"https://nodejs.org/dist/{ver}/node-{ver}-linux-{arch}.tar.gz"
    dest = Path("/opt/node20")
    sh(f"curl -fsSL {url} -o /tmp/node20.tar.gz 2>/dev/null && rm -rf {dest} && mkdir -p {dest} && tar -xzf /tmp/node20.tar.gz -C {dest} --strip-components=1", timeout=600)
    for name in ("node", "npm", "npx", "corepack"):
        src = dest / "bin" / name
        if not src.exists(): continue
        try: os.chmod(src, 0o755)
        except Exception: pass
        link = Path("/usr/local/bin") / name
        try:
            if link.is_symlink() or link.exists(): link.unlink()
            link.symlink_to(src)
        except Exception: pass
    return _pw_node_major() >= 18

def _pw_ensure_node():
    if _pw_node_major() < 18:
        sh("curl -fsSL https://deb.nodesource.com/setup_20.x | bash - >/dev/null 2>&1", timeout=600)
        _pw_apt("nodejs")
    if _pw_node_major() >= 18 and _pw_run(["npm", "-v"], timeout=30)[0] != 0:
        _pw_apt("npm")
    if _pw_node_major() < 18 or _pw_run(["npm", "-v"], timeout=30)[0] != 0:
        _pw_node_tarball()
    return _pw_node_major() >= 18 and _pw_run(["npm", "-v"], timeout=30)[0] == 0

def _pw_say(silent, msg):
    if not silent: print(msg)

# ── nginx / TLS / pare-feu ────────────────────────────────────────────────────
def _pw_nginx_conf(tls, domain, crt="", key=""):
    http = _PW_PROXY % {"port": PW_NODE_PORT, "proto": "http"}
    sensitive = ("    location = /.env { return 404; }\n"
                 "    location = /.report_secret { return 404; }\n"
                 "    location = /server.js { return 404; }\n"
                 "    location = /package.json { return 404; }\n")
    def _locs(proxy):
        return (sensitive +
                f"    location /api/report/ {{\n        allow 127.0.0.1;\n        allow ::1;\n        deny all;\n{proxy}\n    }}\n"
                f"    location /api/auth/ {{\n        limit_req zone=panel_auth burst=5 nodelay;\n{proxy}\n    }}\n"
                f"    location / {{\n{proxy}\n    }}\n")
    if not tls:
        return (f"server {{\n    listen {PW_HTTP_PORT};\n    listen [::]:{PW_HTTP_PORT};\n    server_name {domain} _;\n"
                f"{_locs(http)}}}\n")
    https = _PW_PROXY % {"port": PW_NODE_PORT, "proto": "https"}
    # Accès par IP brute (Host = IP, pas le domaine) : le certificat TLS n'est
    # valable que pour le domaine, une redirection vers https://IP:8587 est
    # donc refusée par le navigateur (erreur certificat). Le bloc
    # default_server ci-dessous sert le panel en HTTP sur IP:8585, tandis que
    # le Host « domaine » reste redirigé vers le HTTPS :8587.
    return (f"server {{\n    listen {PW_HTTP_PORT} default_server;\n    listen [::]:{PW_HTTP_PORT} default_server;\n    server_name _;\n"
            f"{_locs(http)}}}\n\n"
            f"server {{\n    listen {PW_HTTP_PORT};\n    listen [::]:{PW_HTTP_PORT};\n    server_name {domain};\n"
            f"    return 301 https://$host:{PW_TLS_PORT}$request_uri;\n}}\n\n"
            f"server {{\n    listen {PW_TLS_PORT} ssl;\n    listen [::]:{PW_TLS_PORT} ssl;\n    server_name {domain};\n"
            f"    ssl_certificate     {crt};\n    ssl_certificate_key {key};\n"
            f"    ssl_protocols       TLSv1.2 TLSv1.3;\n    ssl_ciphers         HIGH:!aNULL:!MD5;\n"
            f"    add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
            f"    add_header X-Frame-Options \"SAMEORIGIN\";\n    add_header X-Content-Type-Options \"nosniff\";\n"
            f"{_locs(https)}}}\n")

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
    # Port 80 libre le temps de la validation ACME, quel que soit son détenteur
    # — relance garantie dans le finally, succès ou échec.
    stopped80 = _port80_acquire()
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
        _port80_release(stopped80)
    ok, _ = _cert_status(crt, domain)
    return ok and Path(key).exists()

def _pw_domain_resolves(domain):
    """True si le domaine se résout (au moins un enregistrement). Sur un VPS
    vierge, un domaine pas encore pointé ferait échouer puis attendre ~8 min
    deux tentatives Let's Encrypt : on bascule alors directement en
    auto-signé au lieu de perdre du temps et risquer l'abandon."""
    try:
        import socket
        socket.getaddrinfo(domain, 80, proto=socket.IPPROTO_TCP)
        return True
    except Exception:
        return False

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
    if _pw_domain_resolves(domain) and _pw_issue_cert(domain, crt, key):
        print(f" {C['GREEN']}✔ Certificat Let's Encrypt créé.{C['RST']}")
        return str(crt), str(key), False
    if not _pw_domain_resolves(domain):
        print(f" {C['YELLOW']}⚠ {domain} ne se résout pas encore (DNS pas propagé ?) — certificat auto-signé immédiat, sans tentative Let's Encrypt.{C['RST']}")
    else:
        print(f" {C['YELLOW']}⚠ Échec Let's Encrypt (port 80 libre ? domaine → ce VPS ?) — certificat auto-signé.{C['RST']}")
    if sh("command -v openssl 2>/dev/null") == "":
        _pw_apt("openssl")
    sc, sk = PW_TLS_DIR / "selfsigned.crt", PW_TLS_DIR / "selfsigned.key"
    if _openssl_selfsigned(str(sk), str(sc), domain):
        return str(sc), str(sk), True
    return None

def _pw_firewall(tls):
    """Best-effort : nftables absent ou en échec ne bloque jamais le panel."""
    try:
        ports = f"{PW_HTTP_PORT}, {PW_TLS_PORT}" if tls else str(PW_HTTP_PORT)
        _deploy_nft(PW_NFT, f"table inet {PW_NFT} {{ chain input {{ type filter hook input priority 0; policy accept; tcp dport {{ {ports} }} accept; }}; }}")
        if sh("command -v ufw 2>/dev/null") and "Status: active" in sh("ufw status 2>/dev/null"):
            for p in ports.replace(" ", "").split(","): _pw_run(["ufw", "allow", f"{p}/tcp"])
    except Exception:
        pass

def _pw_panel_permissions():
    """Propriétaires/permission du panel non-privilégié : groupe kighmu-panel
    en écriture sur les configs tunnels uniquement, secrets en 600."""
    sh("chown -R kighmu-panel:kighmu-panel /opt/kighmu-panel 2>/dev/null || true")
    sh("chmod 600 /opt/kighmu-panel/.env /opt/kighmu-panel/.report_secret 2>/dev/null || true")
    for d in ("/etc/xray", "/etc/v2ray", "/etc/hysteria", "/etc/zivpn", "/etc/udp-custom"):
        Path(d).mkdir(parents=True, exist_ok=True)
    for d in ("/etc/xray", "/etc/v2ray", "/etc/hysteria", "/etc/zivpn", "/etc/kighmu",
              "/etc/udp-custom", "/var/lib/kighmu", "/var/lib/kighmu/ssh-counters",
              "/var/lib/kighmu/bandwidth", "/var/lib/kighmu/bandwidth/pidtrack",
              "/var/lib/kighmu/bandwidth/sent"):
        if Path(d).exists():
            sh(f"chgrp kighmu-panel {d} 2>/dev/null || true")
            sh(f"chmod 2770 {d} 2>/dev/null || true")
    for f in ("/etc/xray/config.json", "/etc/xray/users.json", "/etc/v2ray/config.json",
              "/etc/hysteria/config.json", "/etc/hysteria/users.json", "/etc/hysteria/users.txt",
              "/etc/zivpn/users.list", "/etc/kighmu/users.list", "/etc/udp-custom/config.json"):
        if Path(f).exists():
            sh(f"chgrp kighmu-panel {f} 2>/dev/null || true")
            sh(f"chmod 0660 {f} 2>/dev/null || true")
    # users.list est édité en place par le panel (append + chmod) : doit être
    # détenu par l'utilisateur panel, pas seulement par son groupe.
    if Path("/etc/kighmu/users.list").exists():
        sh("chown kighmu-panel:kighmu-panel /etc/kighmu/users.list 2>/dev/null || true")
    if USERDIR.exists():
        sh("chgrp kighmu-panel /etc/kighmu/users 2>/dev/null || true")
        sh("chmod 2770 /etc/kighmu/users 2>/dev/null || true")
        # Les métas créées par le panneau terminal sont en 600 root : le panel
        # ne peut pas les RELIRE (created/limit/clés annexes perdus au resync).
        # Groupe panel + 660 sur chaque fichier : lecture panel, écriture terminal (root) inchangée.
        for _mf in USERDIR.iterdir():
            if _mf.is_file():
                sh(f"chgrp kighmu-panel {_mf} 2>/dev/null || true")
                sh(f"chmod 0660 {_mf} 2>/dev/null || true")
    sh(f"touch {PW_LOG} 2>/dev/null || true")
    sh(f"chown kighmu-panel:kighmu-panel {PW_LOG} 2>/dev/null || true")
    sh(f"chmod 0640 {PW_LOG} 2>/dev/null || true")

def _pw_fail2ban():
    """fail2ban : jails sshd + échecs d'auth panel (nginx access.log).
    Best-effort : un échec ici ne doit JAMAIS compromettre le panel."""
    try:
        if not _pw_apt("fail2ban"): return
    except Exception:
        return
    try:
        _pw_write("/etc/fail2ban/filter.d/panel-auth.conf",
                  "[Definition]\n"
                  "failregex = ^<HOST> - - \\[.*\\] \"(POST|GET) /api/auth/[^\\\"]*\" 401 .*\n"
                  "ignoreregex =\n", 0o644)
        _pw_write("/etc/fail2ban/jail.d/kighmu-panel.conf",
                  "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1\nbantime = 1h\nfindtime = 10m\n"
                  "[sshd]\nenabled = true\nmaxretry = 5\n"
                  "[panel-auth]\nenabled = true\nfilter = panel-auth\nlogpath = /var/log/nginx/access.log\nmaxretry = 10\n", 0o644)
        sh("systemctl enable fail2ban 2>/dev/null || true")
        sh("systemctl restart fail2ban 2>/dev/null || systemctl start fail2ban 2>/dev/null || true")
    except Exception:
        pass

def _pw_fix_port80_conflict():
    """VPS où le terminal est déjà installé : le binaire sshws écoute
    directement sur :80 ET un site nginx (ex. sshws-ws) déclare aussi
    `listen 80`. Le master nginx échoue alors au bind et ne démarre jamais
    — le panel (8585/8587) devient inaccessible. Si :80 est tenu par un
    processus non-nginx, on désactive ces sites nginx concurrents
    (lien déplacé dans /etc/nginx/disabled-by-kighmu-panel/, réversible)."""
    holders = sh("ss -tlnp 2>/dev/null | grep -E ':80 ' || true")
    if not holders or "nginx" in holders: return
    enabled = Path("/etc/nginx/sites-enabled")
    if not enabled.is_dir(): return
    for link in sorted(enabled.glob("*")):
        if "kighmu-webpanel" in link.name or link.name.endswith(".off-kighmu-panel"): continue
        try: txt = link.resolve().read_text()
        except Exception: continue
        if re.search(r"listen\s+(\[::\]:)?80\b", txt):
            try:
                # Hors de sites-enabled/ : nginx charge TOUS les fichiers du
                # dossier, un simple renommage sur place ne désactive rien.
                dest_dir = Path("/etc/nginx/disabled-by-kighmu-panel")
                dest_dir.mkdir(parents=True, exist_ok=True)
                link.rename(dest_dir / link.name)
                print(f" {C['YELLOW']}⚠ Site nginx « {link.name} » désactivé (conflit :80 avec sshws) : déplacé dans /etc/nginx/disabled-by-kighmu-panel/{C['RST']}")
            except Exception:
                pass

def _pw_tls_renew_setup(domain, crt, key):
    """Renouvellement automatique du certificat TLS du panel, en cron quotidien :
    1) `acme.sh --cron` renouvelle les certificats échus (ses reloadcmd
       enregistrés — nginx pour le panel, haproxy/xray — tournent aussi),
    2) si le certificat servi par nginx est une COPIE (panel-tls/fullchain.pem
       ou /etc/xray/fullchain.pem), il est re-synchronisé depuis le dépôt
       acme.sh dès qu'il diffère,
    3) nginx est reloadé pour prendre le nouveau certificat sans coupure.
    Best-effort : un échec ici ne doit jamais casser la configuration web."""
    try:
        sync = ""
        if Path(crt).name == "fullchain.pem":
            sync = ('for cand in "/root/.acme.sh/__DOMAIN___ecc" "/root/.acme.sh/__DOMAIN__"; do\n'
                    '  if [ -f "$cand/fullchain.cer" ] && [ -f "$cand/__DOMAIN__.key" ]; then\n'
                    '    if ! cmp -s "$cand/fullchain.cer" "$CRT" 2>/dev/null; then\n'
                    '      cp "$cand/fullchain.cer" "$CRT" 2>/dev/null && cp "$cand/__DOMAIN__.key" "$KEY" 2>/dev/null && chmod 600 "$KEY" 2>/dev/null && chmod 644 "$CRT" 2>/dev/null\n'
                    '    fi\n'
                    '    break\n'
                    '  fi\n'
                    'done\n')
        script = ("#!/bin/bash\n"
                  f"# Renouvellement auto TLS panel web {domain} — généré par kighmu, ne pas éditer\n"
                  "ACME=/root/.acme.sh/acme.sh\n"
                  "[ -x \"$ACME\" ] && \"$ACME\" --cron >/dev/null 2>&1\n"
                  f"CRT=\"{crt}\"; KEY=\"{key}\"\n"
                  + sync.replace("__DOMAIN__", domain)
                  + "systemctl reload nginx >/dev/null 2>&1 || systemctl restart nginx >/dev/null 2>&1\n"
                  "exit 0\n")
        _pw_write("/usr/local/bin/kighmu-tls-renew.sh", script, 0o755)
        _pw_cron_add(f"23 4 * * * /usr/local/bin/kighmu-tls-renew.sh >> /var/log/kighmu-tls-renew.log 2>&1 {PW_CRON_MARK}")
    except Exception as e:
        print(f" {C['YELLOW']}⚠ Cron de renouvellement TLS non installé : {e}{C['RST']}")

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
            crt, key, _ss = picked
            if _ss:
                print(f" {C['YELLOW']}⚠ Certificat auto-signé pour {domain} : le navigateur affichera un avertissement. Pointez le DNS vers ce VPS puis relancez « Modifier domaine/TLS » pour obtenir un vrai certificat.{C['RST']}")
    old = conf_av.read_text() if conf_av.exists() else None
    conf_av.parent.mkdir(parents=True, exist_ok=True); conf_en.parent.mkdir(parents=True, exist_ok=True)
    conf_av.write_text(_pw_nginx_conf(tls, domain, crt, key))
    _pw_write("/etc/nginx/conf.d/kighmu-panel-limit.conf",
              "limit_req_zone $binary_remote_addr zone=panel_auth:10m rate=10r/m;\n", 0o644)
    if conf_en.is_symlink() or conf_en.exists(): conf_en.unlink()
    conf_en.symlink_to(conf_av)
    _pw_fix_port80_conflict()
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
    _pw_fail2ban()
    if tls:
        # Ancien simple reload quotidien remplacé par le vrai renouvellement
        _pw_cron_remove("0 4 * * * systemctl reload nginx")
        _pw_tls_renew_setup(domain, crt, key)
    else:
        _pw_cron_remove(PW_CRON_MARK)
    url = f"https://{domain}:{PW_TLS_PORT}" if tls else f"http://{domain}:{PW_HTTP_PORT}"
    return True, url

def _pw_current_access():
    """(tls, domain) d'après la conf nginx installée, ou (None, None)."""
    p = Path(f"/etc/nginx/sites-available/{PW_NGX_SITE}")
    if not p.exists(): return None, None
    t = p.read_text()
    names = [n for n in re.findall(r"server_name\s+([^;\s]+)", t) if n != "_"]
    return (f"listen {PW_TLS_PORT} ssl" in t), (names[0] if names else "")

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
    print(f" {C['GRAY']}Mot de passe : min. 12 caractères, autorisés : lettres chiffres @ # _ . -{C['RST']}")
    while True:
        p = getpass.getpass(f" {C['YELLOW']}►{C['RST']} Mot de passe admin : ")
        if len(p) < 12: print(f" {C['RED']}✗ Minimum 12 caractères.{C['RST']}"); continue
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
    if repair and not admin_u:
        # Installation interrompue avant l'étape admin (ou base recréée) :
        # sans aucun compte admin, le panel installé serait inutilisable.
        _cnt, _out = _pw_run(["mysql", "-N", "-s", PW_DB_NAME, "-e", "SELECT COUNT(*) FROM admins"])
        if _cnt != 0 or _out.strip() in ("", "0"):
            print(f" {C['YELLOW']}⚠ Aucun compte admin détecté — saisie obligatoire.{C['RST']}")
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
    pwd_key = old_env.get("CLIENT_PWD_KEY") or ""
    if not re.match(r"^[0-9a-fA-F]{64}$", pwd_key): pwd_key = secrets.token_hex(32)
    _pw_run(["mysql"], inp=f"REVOKE ALL PRIVILEGES ON {PW_DB_NAME}.* FROM '{PW_DB_USER}'@'localhost'; FLUSH PRIVILEGES;\n")
    sql = (f"CREATE DATABASE IF NOT EXISTS {PW_DB_NAME} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"
           f"CREATE USER IF NOT EXISTS '{PW_DB_USER}'@'localhost' IDENTIFIED WITH caching_sha2_password BY '{db_pass}';\n"
           f"ALTER USER '{PW_DB_USER}'@'localhost' IDENTIFIED WITH caching_sha2_password BY '{db_pass}';\n")
    rc, out = _pw_run(["mysql"], inp=sql)
    if rc != 0: return fail(f"Création base/utilisateur : {out.strip()[-200:]}")
    # Schéma AVANT les grants par table : sur une base vierge, un GRANT sur
    # une table inexistante échoue (ERROR 1146) et avorte toute l'installation.
    rc, out = _pw_run(["mysql", PW_DB_NAME], inp=panel_asset("schema.sql"))
    if rc != 0: return fail(f"Import schema.sql : {out.strip()[-200:]}")
    grants = ""
    for _t in ("admins", "resellers", "clients", "usage_stats", "monthly_totals", "login_attempts", "sessions"):
        grants += f"GRANT SELECT,INSERT,UPDATE,DELETE ON {PW_DB_NAME}.{_t} TO '{PW_DB_USER}'@'localhost';\n"
    grants += f"GRANT SELECT,INSERT ON {PW_DB_NAME}.activity_logs TO '{PW_DB_USER}'@'localhost'; FLUSH PRIVILEGES;\n"
    rc, out = _pw_run(["mysql"], inp=grants)
    if rc != 0: return fail(f"Grants base : {out.strip()[-200:]}")
    print(f"   {C['GREEN']}✔{C['RST']} Base {PW_DB_NAME} + schéma")

    step(3, "Déploiement des fichiers")
    _pw_write(PW_DIR / "server.js", panel_asset("server.js"))
    _pw_write(PW_DIR / "frontend/admin/index.html", panel_asset("admin.html"))
    _pw_write(PW_DIR / "frontend/reseller/index.html", panel_asset("reseller.html"))
    _pw_write(PW_DIR / "frontend/index.html", _PW_LANDING)
    env_txt = (f"PORT={PW_NODE_PORT}\nNODE_ENV=production\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_NAME={PW_DB_NAME}\n"
               f"DB_USER={PW_DB_USER}\nDB_PASSWORD={db_pass}\nJWT_SECRET={jwt}\nJWT_EXPIRES_IN=15m\nBCRYPT_ROUNDS=12\n"
               "MAX_LOGIN_ATTEMPTS=5\nBLOCK_DURATION_MINUTES=30\nXRAY_CONFIG=/etc/xray/config.json\n"
               "V2RAY_CONFIG=/etc/v2ray/config.json\nHYSTERIA_USERS=/etc/hysteria/users.json\n"
               f"CLIENT_PWD_KEY={pwd_key}\nZIVPN_USERS=/etc/zivpn/users.list\nREPORT_SECRET={rep}\n")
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
    USERDIR.mkdir(parents=True, exist_ok=True)
    try: USERDIR.chmod(0o700)
    except Exception: pass
    # Utilisateur système dédié : le panel Node ne tourne plus en root.
    # Les actions privilégiées passent par kighmu-privd (socket Unix root).
    if sh("id -u kighmu-panel >/dev/null 2>&1") == "":
        sh("groupadd --system kighmu-panel 2>/dev/null || true")
        sh("useradd --system --gid kighmu-panel --home-dir /opt/kighmu-panel --no-create-home --shell /usr/sbin/nologin kighmu-panel 2>/dev/null || true")
    _pw_write("/usr/local/libexec/kighmu-privd.py", panel_asset("kighmu-privd.py"), 0o755)
    _pw_write(f"/etc/systemd/system/{PW_PRIV_SVC}.service",
              "[Unit]\nDescription=Kighmu Privileged Helper (panel web)\nAfter=network.target\nStartLimitIntervalSec=0\n"
              "[Service]\nType=simple\nExecStart=/usr/bin/python3 /usr/local/libexec/kighmu-privd.py\nRestart=always\nRestartSec=3\n"
              "RuntimeDirectory=kighmu-priv\nRuntimeDirectoryMode=0750\nRuntimeDirectoryPreserve=yes\n"
              "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n"
              "ReadWritePaths=/etc /home\nLimitNOFILE=4096\n"
              "[Install]\nWantedBy=multi-user.target\n", 0o644)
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
              f"[Unit]\nDescription=Kighmu Web Panel (Node.js)\nAfter=network.target mysql.service mariadb.service kighmu-privd.service\nStartLimitIntervalSec=0\n"
              f"[Service]\nType=simple\nUser={PW_USER}\nGroup={PW_USER}\nUMask=0027\nWorkingDirectory={PW_DIR}\nExecStart={node_bin} {PW_DIR}/server.js\nRestart=always\nRestartSec=5\n"
              f"NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n"
              f"ReadWritePaths=/etc/xray /etc/v2ray /etc/hysteria /etc/zivpn /etc/kighmu /etc/udp-custom /var/lib/kighmu /opt/kighmu-panel\n"
              f"StandardOutput=append:{PW_LOG}\nStandardError=append:{PW_LOG}\n[Install]\nWantedBy=multi-user.target\n")
    _pw_panel_permissions()
    _pw_write("/etc/logrotate.d/kighmu-panel",
              f"{PW_LOG} {{\n    weekly\n    rotate 8\n    compress\n    missingok\n    notifempty\n    create 0640 {PW_USER} {PW_USER}\n}}\n", 0o644)
    _pw_write("/usr/local/bin/kighmu-backup.sh", panel_asset("kighmu-backup.sh"), 0o755)
    _bk = Path("/etc/kighmu/backup.key")
    if not _bk.exists(): _pw_write(_bk, secrets.token_hex(32) + "\n", 0o600)
    sh("systemctl daemon-reload")
    sh(f"systemctl enable {PW_PRIV_SVC} {PW_SERVICE} {PW_BW_SVC} 2>/dev/null || true")
    sh(f"systemctl restart {PW_PRIV_SVC} 2>/dev/null || true")
    for _ in range(50):
        if Path(PW_PRIV_SOCK).exists(): break
        time.sleep(0.3)
    sh(f"systemctl restart {PW_SERVICE} {PW_BW_SVC} 2>/dev/null || true")
    _pw_cron_add("*/2 * * * * /etc/kighmu/traffic-collect.sh >> /var/log/kighmu-traffic.log 2>&1")
    _pw_cron_add("*/10 * * * * /usr/local/bin/kighmu-auto-clean.sh >> /var/log/auto-clean.log 2>&1")
    _pw_cron_add("30 3 * * * /usr/local/bin/kighmu-backup.sh >> /var/log/kighmu-backup.log 2>&1")
    print(f"   {C['GREEN']}✔{C['RST']} Services {PW_SERVICE} + {PW_BW_SVC}, crons trafic/auto-clean")

    step(7, "Nginx + TLS + pare-feu")
    # Un échec nginx/certificat (DNS pas prêt, port 80 pris, conf invalide…)
    # ne doit PAS faire échouer une installation par ailleurs complète :
    # dégradation automatique en HTTP sur IP, le panel reste installé et
    # l'accès TLS se configure ensuite via « Modifier domaine/TLS ».
    web_ok, url, degraded = False, "", ""
    try:
        web_ok, url = _pw_configure_web(tls, domain)
    except Exception as e:
        print(f" {C['YELLOW']}⚠ Configuration web en échec : {e}{C['RST']}")
        web_ok = False
    if not web_ok:
        ip = get_ipv4()
        print(f" {C['YELLOW']}⚠ Basculement automatique en HTTP sur IP ({ip}:{PW_HTTP_PORT})…{C['RST']}")
        try:
            web_ok, url = _pw_configure_web(False, ip)
        except Exception as e:
            print(f" {C['YELLOW']}⚠ HTTP sur IP également en échec : {e}{C['RST']}")
            web_ok = False
        if web_ok:
            degraded = f"Mode dégradé HTTP/IP ({url}) : certificat ou domaine indisponible pendant cette installation."
        tls = False
    elif tls and url.startswith("http://"):
        degraded = "Mode HTTP seulement (certificat indisponible) : relancez « Modifier domaine/TLS » une fois le DNS prêt."

    step(8, "Vérifications")
    healthy = False
    for _ in range(60):
        if sh(f"curl -s --max-time 3 http://127.0.0.1:{PW_NODE_PORT}/health 2>/dev/null"): healthy = True; break
        time.sleep(1)
    allok = _pw_check(f"Service {PW_SERVICE} actif", sh(f"systemctl is-active {PW_SERVICE} 2>/dev/null") == "active", "→ journalctl -u " + PW_SERVICE)
    allok &= _pw_check(f"Backend répond (127.0.0.1:{PW_NODE_PORT}/health)", healthy, f"→ tail {PW_LOG}")
    use_tls = url.startswith("https://")
    if web_ok:
        probe = (f"curl -sk --max-time 8 --resolve {domain}:{PW_TLS_PORT}:127.0.0.1 -o /dev/null -w '%{{http_code}}' https://{domain}:{PW_TLS_PORT}/admin"
                 if use_tls else f"curl -s --max-time 8 -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{PW_HTTP_PORT}/admin")
        allok &= _pw_check("Nginx → /admin (HTTP 200)", sh(probe) == "200")
        allok &= _pw_check(f"Port {PW_TLS_PORT if use_tls else PW_HTTP_PORT} en écoute", f":{PW_TLS_PORT if use_tls else PW_HTTP_PORT} " in sh("ss -tlnp 2>/dev/null"))
    else:
        print(f" {C['YELLOW']}⚠ Nginx non configuré : panel joignable en local sur 127.0.0.1:{PW_NODE_PORT} (tunnel SSH). Relancez « Modifier domaine/TLS » pour rétablir l'accès web.{C['RST']}")
    ss = sh("ss -tlnp 2>/dev/null")
    if Path("/etc/systemd/system/sshws.service").exists():
        _pw_check("SSH-WS toujours sur :80", ":80 " in ss and "nginx" not in sh("ss -tlnp 2>/dev/null | grep ':80 '"))
    if Path("/etc/haproxy/haproxy.cfg").exists():
        _pw_check("HAProxy toujours sur :443/:8880", ":443 " in ss or ":8880 " in ss)
    if allok:
        print(f"\n {C['GREEN']}{C['BOLD']}✔ PANEL WEB INSTALLÉ{C['RST']}")
        if degraded: print(f" {C['YELLOW']}⚠ {degraded}{C['RST']}")
        if web_ok:
            print(f" {C['WHITE']}URL admin    :{C['RST']} {C['CYAN']}{url}/admin{C['RST']}")
            print(f" {C['WHITE']}URL reseller :{C['RST']} {C['CYAN']}{url}/reseller{C['RST']}")
        else:
            print(f" {C['WHITE']}Accès local  :{C['RST']} {C['CYAN']}http://127.0.0.1:{PW_NODE_PORT}/admin{C['RST']} {C['GRAY']}(via tunnel SSH, en attendant la config nginx){C['RST']}")
        if use_tls: print(f" {C['GRAY']}Via l'IP brute : http://{get_ipv4()}:{PW_HTTP_PORT}/admin (le HTTPS :{PW_TLS_PORT} exige le domaine, certificat){C['RST']}")
        if admin_u: print(f" {C['WHITE']}Admin        :{C['RST']} {admin_u}  {C['GRAY']}(mot de passe non ré-affiché){C['RST']}")
        print(f" {C['GRAY']}Logs : journalctl -u {PW_SERVICE} -n 50  |  {PW_LOG}{C['RST']}")
    else:
        print(f"\n {C['YELLOW']}⚠ Installation terminée avec des anomalies (voir ✗ ci-dessus).{C['RST']}")
    return allok

# ── UNINSTALL ─────────────────────────────────────────────────────────────────
def _uninstall_export(tag=""):
    """Export pre-desinstallation : dump MySQL + comptes (metas/users.list/bot/
    cle backup) + crontab, dans /root/kighmu-uninstall-backup-<ts> (0700/0600).
    Retourne le chemin cree ('' si rien a exporter). Best-effort."""
    try:
        ts = time.strftime("%Y%m%d-%H%M%S")
        dest = Path(f"/root/kighmu-uninstall-backup-{ts}")
        dest.mkdir(parents=True, exist_ok=True)
        sh(f"chmod 700 {dest} 2>/dev/null || true")
        made = False
        if sh("command -v mysqldump 2>/dev/null") and sh("command -v mysql 2>/dev/null"):
            if _pw_run(["mysql", "-N", "-e", f"SHOW DATABASES LIKE '{PW_DB_NAME}';"])[0] == 0:
                dump = dest / f"{PW_DB_NAME}.sql.gz"
                sh(f"mysqldump {PW_DB_NAME} 2>/dev/null | gzip -c > {dump}")
                if dump.exists() and dump.stat().st_size > 0:
                    sh(f"chmod 600 {dump} 2>/dev/null || true"); made = True
        items = [p for p in ("users", "users.list", "bot", "backup.key") if (Path("/etc/kighmu") / p).exists()]
        if items:
            arc = dest / "comptes-etc-kighmu.tar.gz"
            sh("tar -czf " + str(arc) + " -C /etc/kighmu " + " ".join(items) + " 2>/dev/null || true")
            if arc.exists() and arc.stat().st_size > 0:
                sh(f"chmod 600 {arc} 2>/dev/null || true"); made = True
        if Path("/var/backups/kighmu").exists():
            arc2 = dest / "backups-var.tar.gz"
            sh(f"tar -czf {arc2} -C /var/backups kighmu 2>/dev/null || true")
            if arc2.exists() and arc2.stat().st_size > 0:
                sh(f"chmod 600 {arc2} 2>/dev/null || true"); made = True
        cron = sh("crontab -l 2>/dev/null")
        if cron.strip():
            (dest / "crontab-root.txt").write_text(cron + "\n")
            sh(f"chmod 600 {dest}/crontab-root.txt 2>/dev/null || true"); made = True
        return str(dest) if made else ""
    except Exception:
        return ""

def uninstall_panel_web(silent=False, drop_db=None):
    if not silent:
        print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Cette action va supprimer :{C['RST']}")
        for l in ("Les services kighmu-webpanel et kighmu-bandwidth", f"Le dossier {PW_DIR}",
                  "Le site nginx, les règles pare-feu et les crons du panel", "Les scripts de collecte de trafic / auto-clean",
                  "Le dump MySQL + les comptes seront exportés dans /root avant suppression éventuelle de la base"):
            print(f" {C['GRAY']}  • {l}{C['RST']}")
        if input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower() != "yes":
            print(f" {C['GREEN']}✔ Annulé.{C['RST']}"); return False
        if drop_db is None:
            drop_db = input(f" {C['YELLOW']}►{C['RST']} Supprimer aussi la base MySQL (clients/revendeurs) ? [y/N] : ").strip().lower() == "y"
    sh(f"systemctl disable --now {PW_SERVICE} {PW_BW_SVC} {PW_PRIV_SVC} 2>/dev/null || true")
    Path(f"/etc/systemd/system/{PW_PRIV_SVC}.service").unlink(missing_ok=True)
    Path("/usr/local/libexec/kighmu-privd.py").unlink(missing_ok=True)
    for u in (PW_SERVICE, PW_BW_SVC): Path(f"/etc/systemd/system/{u}.service").unlink(missing_ok=True)
    sh("systemctl daemon-reload 2>/dev/null; systemctl reset-failed 2>/dev/null || true")
    _pw_cron_remove("traffic-collect.sh", "kighmu-auto-clean.sh", "kighmu-backup.sh", PW_CRON_MARK)
    Path(f"/etc/nginx/sites-enabled/{PW_NGX_SITE}").unlink(missing_ok=True)
    Path(f"/etc/nginx/sites-available/{PW_NGX_SITE}").unlink(missing_ok=True)
    Path("/etc/nginx/conf.d/kighmu-panel-limit.conf").unlink(missing_ok=True)
    # Residus durcissement : jail fail2ban panel + logrotate panel + socket privd
    Path("/etc/fail2ban/filter.d/panel-auth.conf").unlink(missing_ok=True)
    Path("/etc/fail2ban/jail.d/kighmu-panel.conf").unlink(missing_ok=True)
    if sh("systemctl is-active fail2ban >/dev/null 2>&1; echo $?") == "0":
        sh("systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban 2>/dev/null || true")
    Path("/etc/logrotate.d/kighmu-panel").unlink(missing_ok=True)
    sh("rm -rf /run/kighmu-priv 2>/dev/null || true")
    if sh("command -v nginx 2>/dev/null") and _pw_run(["nginx", "-t"])[0] == 0:
        sh("systemctl reload nginx 2>/dev/null || true")
    _remove_nft(PW_NFT)
    if sh("command -v ufw 2>/dev/null") and "Status: active" in sh("ufw status 2>/dev/null"):
        for p in (PW_HTTP_PORT, PW_TLS_PORT): _pw_run(["ufw", "delete", "allow", f"{p}/tcp"])
    sh(f"rm -rf {PW_DIR} {PW_TLS_DIR} /var/lib/kighmu/bandwidth /var/lib/kighmu/ssh-counters 2>/dev/null || true")
    sh("rm -f /usr/local/bin/kighmu-bandwidth.sh /usr/local/bin/kighmu-auto-clean.sh /usr/local/bin/kighmu-backup.sh /usr/local/bin/kighmu-tls-renew.sh /usr/local/bin/init-nftables-kighmu.sh /etc/kighmu/traffic-collect.sh "
       f"{PW_LOG} /var/log/kighmu-traffic.log /var/log/kighmu-bandwidth.log /var/log/auto-clean.log 2>/dev/null || true")
    if drop_db and sh("command -v mysql 2>/dev/null"):
        # Sauvegarde AVANT destruction : dump horodaté conservé dans /root (0600 session).
        _bkp = _uninstall_export("panelweb")
        _pw_say(silent, f" {C['GRAY']}Sauvegarde pré-suppression : {_bkp or 'aucune (dump impossible)'}{C['RST']}")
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
    if url.startswith("https"): print(f" {C['GRAY']}Via l'IP brute : http://{get_ip()}:{PW_HTTP_PORT}/admin (le HTTPS :{PW_TLS_PORT} exige le domaine, certificat){C['RST']}")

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
    _bkp = _uninstall_export("auto")
    if _bkp: print(f"Export pre-desinstallation : {_bkp}")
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
    # Retrait cible des lignes kighmu uniquement (les autres jobs cron root sont conserves)
    sh("crontab -l 2>/dev/null | grep -vE 'kighmu|xray|v2ray|slowdns|hysteria|zivpn|udp-custom|dropbear|sshws|ssl_tls|badvpn|bandwidth|auto-clean|traffic-collect|nftables' | crontab - 2>/dev/null || true")
    # 3) Re-vidage cron APRES kill des services (rattrape les ajouts tardifs via timers)
    sh("crontab -l 2>/dev/null | grep -vE 'kighmu|xray|v2ray|slowdns|hysteria|zivpn|udp-custom|dropbear|sshws|ssl_tls|badvpn|bandwidth|auto-clean|traffic-collect|nftables' | crontab - 2>/dev/null || true")
    sh("systemctl restart rsyslog 2>/dev/null || systemctl restart syslog-ng 2>/dev/null || true")
    # Pas de nft flush global : les tables panel sont supprimees une a une (uninstall_all_active)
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
    # Residus durcissement panel web : user systeme dedie, etat lib, drop-ins sshd panel
    sh("userdel kighmu-panel 2>/dev/null || true; groupdel kighmu-panel 2>/dev/null || true")
    sh("rm -rf /var/lib/kighmu 2>/dev/null || true")
    for f in ("/etc/ssh/sshd_config.d/00-kighmu-ssh.conf", "/etc/ssh/sshd_config.d/99-kighmu-banners.conf"):
        Path(f).unlink(missing_ok=True)
    if sh("/usr/sbin/sshd -t 2>/dev/null; echo $?") == "0":
        sh("systemctl restart ssh 2>/dev/null || true")
    print(f"\n {C['RED']}✔ Kighmu Panel — désinstallé complètement. Redémarrage du VPS dans 5s...{C['RST']}")
    if _bkp: print(f" {C['GRAY']}Export de secours conserve : {_bkp}{C['RST']}")
    sh("pkill -f kighmu 2>/dev/null || true; pkill -f install2 2>/dev/null || true; pkill -f ventes 2>/dev/null || true")
    # 5) Nettoyage final puis reboot automatique (sync + 5s de grâce pour les descripteurs)
    sh("sync 2>/dev/null || true")
    sh("(sleep 5 && reboot 2>/dev/null) >/dev/null 2>&1 &")
    sh("(sleep 5 && shutdown -r now 2>/dev/null) >/dev/null 2>&1 &")
    os._exit(0)

def _panel_db_delete_client(user):
    """Suppression terminal -> panel web : retire la ligne `clients` MySQL
    (et ses stats, decrement du compteur revendeur), exactement comme le
    DELETE du panel web. Best-effort : ne bloque jamais la suppression
    terminal si le panel web n'est pas installe ou la DB inaccessible."""
    try:
        if not user or not re.match(r'^[A-Za-z0-9._-]{1,32}$', user):
            return
        if not shutil.which("mysql"):
            return
        q = f"SELECT id,reseller_id FROM clients WHERE username='{user}';"
        out = subprocess.run(["mysql", "-N", "-s", PW_DB_NAME, "-e", q],
                             capture_output=True, text=True, timeout=10)
        if out.returncode != 0 or not out.stdout.strip():
            return
        parts = out.stdout.strip().split("\t")
        cid = int(parts[0]); rid = parts[1] if len(parts) > 1 else "NULL"
        stmts = ""
        if rid and rid != "NULL":
            stmts += f"UPDATE resellers SET used_users=used_users-1 WHERE id={int(rid)} AND used_users>0;"
        stmts += f"DELETE FROM usage_stats WHERE client_id={cid};"
        stmts += f"DELETE FROM clients WHERE id={cid};"
        subprocess.run(["mysql", PW_DB_NAME, "-e", stmts],
                       capture_output=True, text=True, timeout=15)
    except Exception:
        pass

def _panel_db_sync_client(user, exp=None, quota=None, unblock_quota=False):
    """Renouvellement/quota terminal -> panel web : met a jour expires_at /
    data_limit_gb (+ levee du blocage quota) dans MySQL, comme le PUT web.
    Best-effort, meme garde-fous que _panel_db_delete_client."""
    try:
        if not user or not re.match(r'^[A-Za-z0-9._-]{1,32}$', user):
            return
        if not shutil.which("mysql"):
            return
        sets = []
        if exp and re.match(r'^\d{4}-\d{2}-\d{2}$', str(exp)):
            # Meme semantique que les metas terminal : valide jusqu'a la fin du jour d'expiration
            sets.append(f"expires_at='{exp} 23:59:59'")
        if quota is not None and re.match(r'^\d+(\.\d+)?$', str(quota)):
            sets.append(f"data_limit_gb={float(str(quota)):.8f}")
        if unblock_quota:
            sets.append("quota_blocked=0")
        if not sets:
            return
        q = f"UPDATE clients SET {','.join(sets)} WHERE username='{user}';"
        subprocess.run(["mysql", PW_DB_NAME, "-e", q],
                       capture_output=True, text=True, timeout=15)
    except Exception:
        pass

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
        _panel_db_delete_client(user)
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
    _panel_db_delete_client(user)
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
    _panel_db_sync_client(user, exp=exp, quota=quota, unblock_quota=(quota is not None))
    return 0

def set_user_quota(user, quota):
    if not (USERDIR/user).exists(): return False
    _meta_set(user, "quota", str(quota))
    _panel_db_sync_client(user, quota=str(quota), unblock_quota=True)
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
    if proto == "ssh":
        _run(["passwd", "-l", user])
        _run(["pkill", "-9", "-u", user])  # coupe aussi les sessions ouvertes
    _meta_set(user, "locked", "1")
    if proto == "v2raydns": v2raydns_apply()
    elif proto in ("vmess", "vless", "trojan", "shadow", "ss", "shadowsocks"): xray_build_config()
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
    elif proto in ("vmess", "vless", "trojan", "shadow", "ss", "shadowsocks"): xray_build_config()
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
            r = subprocess.run(["chpasswd"], input=f"{user}:{newpass}",
                               capture_output=True, text=True, timeout=30)
            if r.returncode != 0: return ""
        except Exception:
            return ""
        _meta_set(user, "pass", newpass)
        return newpass
    elif proto in ("vmess", "vless"):
        # Le credential est l'UUID : une rotation du "pass" seul serait sans
        # effet. On fait pivoter l'UUID et on rend le nouvel UUID au wizard.
        new_uuid = gen_uuid()
        _meta_set(user, "uuid", new_uuid); _meta_set(user, "pass", new_uuid)
        xray_build_config()
        return new_uuid
    elif proto == "v2raydns":
        # Credential = UUID (pass == uuid, cf. v2raydns_apply) : rotation UUID.
        new_uuid = gen_uuid()
        _meta_set(user, "uuid", new_uuid); _meta_set(user, "pass", new_uuid)
        v2raydns_apply()
        return new_uuid
    elif proto == "trojan":
        _meta_set(user, "pass", newpass)
        xray_build_config()
        return newpass
    elif proto in ("shadow", "ss", "shadowsocks"):
        _meta_set(user, "pass", newpass)
        xray_build_config()
        return newpass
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
    # Sweep des metas temporaires orphelins (.user.pid.tmp) : un process tue
    # avant le rename atomique laissait un fichier relu ensuite comme un vrai
    # user (ghosts "coco" affichant >120 GB). On ne supprime que les >120 s.
    try:
        _now = time.time()
        for _f in list(USERDIR.iterdir()):
            if _f.is_file() and _f.name.startswith(".") and _f.name.endswith(".tmp"):
                try:
                    if _now - _f.stat().st_mtime > 120: _f.unlink(missing_ok=True)
                except Exception:
                    pass
    except Exception:
        pass
    blocked = restored = 0
    xray_changed = v2ray_changed = False
    zivpn_dirty = False  # un seul zivpn_apply() global apres la boucle
    for f in list(USERDIR.iterdir()):
        if not f.is_file(): continue
        user = f.name
        if user.startswith("."): continue  # tmp/.lock : jamais des users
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
        elif proto in ("vmess","vless","trojan","shadow","ss","shadowsocks"):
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
    DTOT=disk_total_g();DFREE=disk_free_g();DUSED=disk_used_g()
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
        f" {C['WHITE']}U/RAM:{C['RST']} {pct_color(RPCT)}  {C['GRAY']}•{C['RST']}  {C['WHITE']}U/CPU:{C['RST']} {pct_color(CPCT)}  {C['GRAY']}•{C['RST']}  {C['WHITE']}BUFFER:{C['RST']} {C['WHITE']}{BUF}M{C['RST']}",
        f" {C['WHITE']}DISK:{C['RST']} {C['WHITE']}{DTOT}G{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}M|LIBRE:{C['RST']} {C['GREEN']}{DFREE}G{C['RST']}  {C['GRAY']}•{C['RST']}  {C['WHITE']}EN USO:{C['RST']} {C['YELLOW']}{DUSED}G{C['RST']}","%SEP%"]+mi+[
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
    np=change_password(user,np)
    if np: print(f" {C['GREEN']}✔ Updated: {np}{C['RST']}")
    else: print(f" {C['RED']}✗ Échec du changement de mot de passe{C['RST']}")
    press_enter()

def ui_info_wizard():
    cleanup_panel_residues();clear_screen();print(f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONNECTION INFO{C['RST']}\n")
    user=input(f" {C['YELLOW']}►{C['RST']} {C['WHITE']}Username: {C['RST']}").strip()
    if not user or not (USERDIR/user).is_file(): print(f" {C['RED']}✗ Not found{C['RST']}");press_enter();return
    proto=_meta_get(user,"proto");exp=_exp_display(user);passwd=_meta_get(user,"pass");uuid=_meta_get(user,"uuid");quota=_meta_get(user,"quota") or"0"
    if proto=="ssh": show_ssh_details_screen("details",user,passwd,exp,quota)
    elif proto in("vless","trojan","vmess","v2raydns","shadow","ss","shadowsocks"): show_detail_screen("details",proto.upper(),user,uuid=uuid,exp=exp,quota=quota,passwd=passwd)
    elif proto=="zivpn": show_zivpn_details_screen("details",user,passwd,exp)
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
    # FIX : le fallback meta 'used' n'est alimente par personne pour hysteria
    # (ni server.js ni le tracker terminal) -> quota hysteria jamais enforce.
    # On lit le compteur accumule par le collecteur auto-clean
    # (/var/lib/kighmu/bandwidth/udp_hysteria_<user>.usage), max avec le meta.
    used_meta = 0
    try: used_meta = int(float(_meta_get(user, "used") or "0"))
    except Exception: pass
    try:
        uf = Path(f"/var/lib/kighmu/bandwidth/udp_hysteria_{user}.usage")
        if uf.is_file():
            return max(used_meta, int(float(uf.read_text().strip() or "0")))
    except Exception:
        pass
    return used_meta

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
        elif arg == "--delete-user":
            if len(sys.argv) > 2:
                rc = delete_user(sys.argv[2].strip())
                log.info(f"delete-user {sys.argv[2].strip()}: rc={rc}")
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



