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
    if not user or user.startswith("."): return None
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


def _cfg_group_perms(path):
    # Le panel (user kighmu-panel, non-root) doit pouvoir RELIRE les metas
    # ecrites par le terminal et LIRE/ECRIRE les configs tunnels synchronisees
    # panel<->terminal (zivpn/hysteria config.json). En 0600 root, le sync
    # panel echoue silencieusement (EACCES) et les metas terminales deviennent
    # invisibles au panel (cles annexes perdues aux resyncs). 0660 + groupe.
    try: os.chmod(str(path), 0o660)
    except Exception: pass
    try: shutil.chown(str(path), group="kighmu-panel")
    except Exception: pass

def _meta_write_lines(user, lines):
    # FIX anti-corruption v2 : tmp UNIQUE par PID (avant: nom fixe share entre
    # processus concurrents -> corruption/croisement des contenus, ex. meta
    # Barnet5 reduit a 2 champs dynamiques). fsync + rename atomique.
    f = USERDIR / user
    if not f.is_file(): return False
    tmp = USERDIR / f".{user}.{os.getpid()}.tmp"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o660)
        try:
            data = ("\n".join(lines) + "\n").encode()
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        _cfg_group_perms(tmp)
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
        _cfg_group_perms(f)
    except Exception:
        try:
            f.write_text("\n".join(lines) + "\n", encoding="utf-8")
            _cfg_group_perms(f)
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
    elif proto in ("openvptcp","openvpnudp"):
        write_meta(user, proto, exp, "", "", "", quota)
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
        _cfg_group_perms(tmp)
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
        _cfg_group_perms(tmp)
        ok = sh(f"python3 -c 'import json; json.load(open(\"{tmp}\"))' 2>/dev/null && echo OK")
        if ok:
            before = cfg.read_bytes() if cfg.exists() else b""
            tmp.replace(cfg)
            _cfg_group_perms(cfg)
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
    if Path("/etc/openvpn/openvpnudp.conf").exists():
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
    sh("systemctl restart nftables-tunnel@udp-custom-catchall.service 2>/dev/null || true")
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
    src = None
    for _cand in [Path(__file__).parent / "ssl_tls.go", Path("ssl_tls.go")]:
        if _cand.exists():
            src = str(_cand); break
    ok = False
    if src is not None and sh("command -v go 2>/dev/null") != "":
        sh(f"go build -o /usr/local/bin/ssl_tls {src} 2>/dev/null || true")
        ok = Path("/usr/local/bin/ssl_tls").exists()
    if not ok:
        r=sh("curl -fsSL 'https://github.com/kinf744/fasto/releases/download/v1.0.0-zivpn/ssl_tls' -o /usr/local/bin/ssl_tls 2>/dev/null && chmod +x /usr/local/bin/ssl_tls 2>/dev/null && echo OK")
        if "OK" not in r: print(f" {C['RED']}✗ Échec téléchargement ssl_tls.{C['RST']}");return
        if subprocess.run(["/usr/local/bin/ssl_tls", "--help"], capture_output=True, timeout=5).returncode != 0:
            print(f" {C['RED']}✗ Binaire ssl_tls ne s'exécute pas.{C['RST']}");return
    if "ELF" not in sh("file /usr/local/bin/ssl_tls 2>/dev/null"):
        print(f" {C['RED']}✗ Binaire ssl_tls invalide (pas un ELF).{C['RST']}");return
    svc = """[Unit]
Description=Tunnel SSL/TLS (ssl_tls)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/local/bin/ssl_tls -listen 444 -target-host 127.0.0.1 -target-port 22 -target-port 109 -target-port 8443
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

def _install_sshws_server():
    """Installe le serveur sshws (WebSocket RAW + TCP RAW) en Python."""
    server = r'''#!/usr/bin/env python3
# sshws — TCP RAW Injector + WebSocket → SSH (portage Python de sshws.go)
import argparse, base64, hashlib, os, socket, sys, threading, datetime

wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
logDir = "/var/log/sshws"
logFile = "/var/log/sshws/sshws.log"

def setup_logging():
    os.makedirs(logDir, exist_ok=True)
    open(logFile, "a").close()

def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = ts + " " + msg
    try:
        with open(logFile, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass
    print(line, flush=True)

def acceptKey(key):
    h = hashlib.sha1((key + wsGUID).encode()).digest()
    return base64.b64encode(h).decode()

def ensure_systemd(listen, host, port):
    servicePath = "/etc/systemd/system/sshws.service"
    if os.path.exists(servicePath):
        return
    unit = (
        "[Unit]\n"
        "Description=SSHWS WS + TCP RAW Tunnel\n"
        "After=network.target\n"
        "Wants=network.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "User=root\n"
        "ExecStart=/usr/local/bin/sshws -listen " + listen + " -target-host " + host + " -target-port " + port + "\n"
        "Restart=always\n"
        "RestartSec=1\n"
        "LimitNOFILE=1048576\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    with open(servicePath, "w") as f:
        f.write(unit)

def pump(src, dst):
    try:
        while True:
            b = src.recv(65536)
            if not b:
                break
            dst.sendall(b)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def tunnel(c, target):
    try:
        remote = socket.create_connection(target)
    except OSError as e:
        log("dial target failed: %s" % e)
        try:
            c.close()
        except OSError:
            pass
        return
    t1 = threading.Thread(target=pump, args=(c, remote), daemon=True)
    t2 = threading.Thread(target=pump, args=(remote, c), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    try:
        remote.close()
    except OSError:
        pass
    try:
        c.close()
    except OSError:
        pass

def handleWebSocket(client, first, target):
    req = first.decode("utf-8", "replace")
    key = ""
    for line in req.split("\n"):
        if line.lower().startswith("sec-websocket-key"):
            key = line.split(":", 1)[1].strip()
    if key == "":
        key = "dGhlIHNhbXBsZSBub25jZQ=="
    resp = ("HTTP/1.1 101 KIGHMU-KIAJE\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n")
    client.sendall(resp.encode())
    tunnel(client, target)

def handleTCP(client, target):
    client.sendall(b"HTTP/1.1 200 OK KIGHMU-KIAJE\r\nConnection: keep-alive\r\n\r\n")
    tunnel(client, target)

def handleClient(client, addr, target):
    try:
        buf = client.recv(4096)
    except OSError:
        try:
            client.close()
        except OSError:
            pass
        return
    if not buf:
        try:
            client.close()
        except OSError:
            pass
        return
    data = buf.lower()
    if b"upgrade: websocket" in data:
        log("[WS] " + str(addr))
        handleWebSocket(client, buf, target)
    else:
        log("[TCP] " + str(addr))
        handleTCP(client, target)

def main():
    listen = "80"
    targetHost = "127.0.0.1"
    targetPorts = []
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "-listen":
            listen = args[i+1]; i += 2
        elif args[i] == "-target-host":
            targetHost = args[i+1]; i += 2
        elif args[i] == "-target-port":
            targetPorts.append(args[i+1]); i += 2
        else:
            i += 1
    if not targetPorts:
        targetPorts = ["22"]
    setup_logging()
    ensure_systemd(listen, targetHost, targetPorts[0])
    target = (targetHost, int(targetPorts[0]))
    ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        ln.bind(("", int(listen)))
    except OSError as e:
        log("bind failed: %s" % e)
        sys.exit(1)
    ln.listen(128)
    log("SSHWS WS + TCP RAW actif sur : %s" % listen)
    while True:
        try:
            client, addr = ln.accept()
        except OSError:
            continue
        threading.Thread(target=handleClient, args=(client, addr, target), daemon=True).start()

if __name__ == "__main__":
    main()

'''
    Path("/usr/local/bin/sshws").write_text(server)
    Path("/usr/local/bin/sshws").chmod(0o755)

def install_sshws():
    # sshws d'origine : WS + TCP RAW port 80 direct (serveur Python).
    # Le WSS via HAProxy (backend ssh-wss, path /ssh-wss) est supprime :
    # l'unite est reecrite en version d'origine (migration v2 -> v1),
    # car le binaire v1 ne connait pas les flags -mode/-paths.
    _install_sshws_server()
    svc = """[Unit]
Description=SSHWS Slipstream Tunnel
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/sshws -listen 80 -target-host 127.0.0.1 -target-port 22 -target-port 109 -target-port 8443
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
        r=sh("curl -fsSL 'https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-64.zip' -o /tmp/xray.zip && unzip -o /tmp/xray.zip xray -d /tmp/xraynew >/dev/null 2>&1 && cp /tmp/xraynew/xray /usr/local/bin/xray && chmod +x /usr/local/bin/xray 2>/dev/null && echo OK")
        if "OK" not in r:
            print(f" {C['RED']}✗ Échec téléchargement Xray v26.10.31.{C['RST']}")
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



def _install_openvpn_ssl_material():
    Path("/etc/openvpn").mkdir(parents=True, exist_ok=True)
    ca_key = Path("/etc/openvpn/ca.key")
    ca_crt = Path("/etc/openvpn/ca.crt")
    srv_key = Path("/etc/openvpn/server.key")
    srv_crt = Path("/etc/openvpn/server.crt")
    if not ca_crt.exists():
        sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/openvpn/ca.key -out /etc/openvpn/ca.crt -subj /CN=OpenVPN-CA -days 3650 2>/dev/null || true")
    if not srv_crt.exists():
        sh("openssl req -newkey rsa:2048 -nodes -keyout /etc/openvpn/server.key -out /tmp/oasn.csr -subj /CN=localhost 2>/dev/null || true")
        sh("openssl x509 -req -in /tmp/oasn.csr -CA /etc/openvpn/ca.crt -CAkey /etc/openvpn/ca.key -CAcreateserial -out /etc/openvpn/server.crt -days 3650 2>/dev/null || true")
    sh("chmod 600 /etc/openvpn/ca.key /etc/openvpn/server.key 2>/dev/null || true")

def _install_openvpn_ssl_configs():
    Path("/etc/openvpn/openvptcp-ssl.conf").write_text("port 8443\nproto tcp-server\ndev tun\nkeepalive 10 120\ncipher AES-256-CBC\ndh /etc/openvpn/dh.pem\nca /etc/openvpn/ca.crt\ncert /etc/openvpn/server.crt\nkey /etc/openvpn/server.key\ntls-server\n")
    Path("/etc/openvpn/openvpnudp-ssl.conf").write_text("port 8443\nproto udp\ndev tun\nkeepalive 10 120\ncipher AES-256-CBC\ndh /etc/openvpn/dh.pem\nca /etc/openvpn/ca.crt\ncert /etc/openvpn/server.crt\nkey /etc/openvpn/server.key\ntls-server\n")

def install_openvptcp():
    if sh("systemctl is-active openvptcp 2>/dev/null")=="active" and Path("/etc/openvpn/openvptcp.conf").exists():
        print(f" {C['GREEN']}✔ OpenVPN TCP déjà installé (port 2096).{C['RST']}");return
    if sh("command -v openvpn 2>/dev/null") == "":
        sh("apt-get update -qq 2>/dev/null || true")
        sh("apt-get install -y -qq openvpn 2>/dev/null || true")
    if sh("command -v openvpn 2>/dev/null") == "":
        print(f" {C['RED']}✗ OpenVPN (paquet apt) requis pour TCP 2096.{C['RST']}");return
    Path("/etc/openvpn").mkdir(parents=True, exist_ok=True)
    dh_path = Path("/etc/openvpn/dh.pem")
    if not dh_path.exists():
        sh("openssl dhparam -out /etc/openvpn/dh.pem 2048 2>/dev/null || true")
    static_key_path = Path("/etc/openvpn/static.key")
    if not static_key_path.exists():
        sh("openvpn --genkey > /etc/openvpn/static.key 2>/dev/null || true")
    sh("chmod 600 /etc/openvpn/static.key /etc/openvpn/dh.pem 2>/dev/null || true")
    Path("/etc/openvpn/openvptcp.conf").write_text("port 2096\nproto tcp-server\ndev tun\nkeepalive 10 120\ncipher AES-256-CBC\ndh /etc/openvpn/dh.pem\nsecret /etc/openvpn/static.key\n")
    svc = """[Unit]
Description=OpenVPN TCP (port 2096)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/sbin/openvpn --config /etc/openvpn/openvptcp.conf
Restart=always
RestartSec=2
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/openvptcp.service").write_text(svc)
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl enable --now openvptcp.service 2>/dev/null || true")
    if sh("systemctl is-active openvptcp 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ OpenVPN TCP installé et actif (port 2096).{C['RST']}")
    else: print(f" {C['RED']}✗ OpenVPN TCP: échec démarrage.{C['RST']}")

def uninstall_openvptcp():
    sh("systemctl disable --now openvptcp 2>/dev/null || true")
    Path("/etc/systemd/system/openvptcp.service").unlink(missing_ok=True)
    Path("/etc/openvpn/openvptcp.conf").unlink(missing_ok=True)
    sh("systemctl daemon-reload 2>/dev/null || true")
    print(f" {C['GREEN']}✔ OpenVPN TCP désinstallé.{C['RST']}")

def install_openvpnudp():
    if sh("systemctl is-active openvpnudp 2>/dev/null")=="active" and Path("/etc/openvpn/openvpnudp.conf").exists():
        print(f" {C['GREEN']}✔ OpenVPN UDP déjà installé (port 1194).{C['RST']}");return
    if sh("command -v openvpn 2>/dev/null") == "":
        sh("apt-get update -qq 2>/dev/null || true")
        sh("apt-get install -y -qq openvpn 2>/dev/null || true")
    if sh("command -v openvpn 2>/dev/null") == "":
        print(f" {C['RED']}✗ OpenVPN (paquet apt) requis pour UDP 1194.{C['RST']}");return
    Path("/etc/openvpn").mkdir(parents=True, exist_ok=True)
    dh_path = Path("/etc/openvpn/dh.pem")
    if not dh_path.exists():
        sh("openssl dhparam -out /etc/openvpn/dh.pem 2048 2>/dev/null || true")
    static_key_path = Path("/etc/openvpn/static.key")
    if not static_key_path.exists():
        sh("openvpn --genkey > /etc/openvpn/static.key 2>/dev/null || true")
    sh("chmod 600 /etc/openvpn/static.key /etc/openvpn/dh.pem 2>/dev/null || true")
    Path("/etc/openvpn/openvpnudp.conf").write_text("port 1194\nproto udp\ndev tun\nkeepalive 10 120\ncipher AES-256-CBC\ndh /etc/openvpn/dh.pem\nsecret /etc/openvpn/static.key\n")
    svc = """[Unit]
Description=OpenVPN UDP (port 1194)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
StartLimitBurst=0
[Service]
Type=simple
ExecStart=/usr/sbin/openvpn --config /etc/openvpn/openvpnudp.conf
Restart=always
RestartSec=2
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/openvpnudp.service").write_text(svc)
    sh("systemctl daemon-reload 2>/dev/null || true")
    sh("systemctl enable --now openvpnudp.service 2>/dev/null || true")
    _ensure_nat_catchall()
    if sh("systemctl is-active openvpnudp 2>/dev/null")=="active":
        print(f" {C['GREEN']}✔ OpenVPN UDP installé et actif (port 1194).{C['RST']}")
    else: print(f" {C['RED']}✗ OpenVPN UDP: échec démarrage.{C['RST']}")

def uninstall_openvpnudp():
    sh("systemctl disable --now openvpnudp 2>/dev/null || true")
    Path("/etc/systemd/system/openvpnudp.service").unlink(missing_ok=True)
    Path("/etc/openvpn/openvpnudp.conf").unlink(missing_ok=True)
    sh("systemctl daemon-reload 2>/dev/null || true")
    _ensure_nat_catchall()
    print(f" {C['GREEN']}✔ OpenVPN UDP désinstallé.{C['RST']}")

def install_openvpn():
    install_openvptcp()
    install_openvpnudp()
    _install_openvpn_ssl_material()
    _install_openvpn_ssl_configs()

def uninstall_openvpn():
    uninstall_openvptcp()
    uninstall_openvpnudp()
    sh("rm -rf /etc/openvpn 2>/dev/null || true")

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
    sh("chmod 660 /etc/zivpn/config.json 2>/dev/null; chgrp kighmu-panel /etc/zivpn/config.json 2>/dev/null || true")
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
    for fn in [install_ssh_stack, install_ssl_tls, install_sshws, install_xray, install_v2ray, install_badvpn, install_udp_custom, install_slowdns, install_hysteria, install_zivpn, install_openvpn]:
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
    for fn in [uninstall_zivpn, uninstall_hysteria, uninstall_slowdns, uninstall_udp_custom, uninstall_badvpn, uninstall_v2ray, uninstall_xray, uninstall_sshws, uninstall_ssl_tls, uninstall_dropbear, uninstall_openvpn]:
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
    'server.js': {"sha256": "29185746e62f085473cdae99d7c451de7ec54d192084a32f28816b512485482e", "size": 114214, "b64": (
        "eJztvdtyG0mSKPiurwhpdTqBEpi86FLdVFE6EAlJ7OKtAVA1NWwOmASSZBaBTFRmgiKLhbV5GrOz"
        "T7uzM3bM1nbN5ml31M/zB/yT/pJ197hHJi6UKFX1TFEyEsiM8Lh5uHv4LRYX2don/NxbXGTfbr55"
        "u73P9uo7jS12scIW2Kugex7GPdZNBsN+mGOhT2rEG2Uhy/I06ube83v3ukmc5WwY5GdsjaXhj6Mo"
        "DSsefveqz++pB70kD+MLr+pD+ZPotHJNVVbpt/9DEsWVTqcXpXEwCGvM86ksG1dVA+HlMA2zjDGz"
        "FfEQG+KlBlfZj33G7FL0cGVxmCaDKAt14eNuejXMncL84Q8GzB/eUxm72A9ZEr8Pj/MEplYXvWYX"
        "T1bZaBT1Lp6wsVken+lyZ2F/ELot84e6UDdJs0K7+FAXSYM83IoGUV4yKQv4cqGPbw2YaRIXYMZJ"
        "L1zAN7pcFrHimLOrLA8HUXySpIMgj8zyJ1lJ+ROjp3FYMomxNVyc98QdLj30NBo0G3/a32w2NjqN"
        "nXdQ8MDbeNXZbzWaHiANfNyrt1rf7TY3xNed+nYDP/7xu3an1VhvNtreoUKVKMui+BSAmDD9k6if"
        "h2nlnK29YPcBZbowlYiNB+eH0IvohFVERb8fxqf5WZVd32MMQSb90A/TNEkrRwev6+361iF7F6RR"
        "cNwPM4Yg2CCIfxwFcQ7fV9nDawmIsB+7WR0fQRuMqWYvo7yyDI/Gevh7u005ls7rza0G9H/CFkrD"
        "YZLmnSzspuY8wyBnVKS99xzpRCsZpd2QjeLox1EIfe6H7CTqnkVhymzwrLL0bGmpxoIRDIn1RwA6"
        "ZTjurJtGwzxDYL0QpqnfD7t5WPXZVsjnJAZaEqY5wwagBEDtR4h+RlMh9Do4zsI49+8BAbMnAYbh"
        "ARnK0yvYfe6bkwy6GfReR/2wdRV3K8Xpg/GO8pPfA10CgjaoVJ/Dtu0GefeMXY9pte9bdaqFJgwU"
        "8e13P/9MPSsDgijjAuKo7qdB3EsGr64ASSqPV6BbSQt6Fp8ifbj0CD34WGFs79MoD6cOznpWg1oD"
        "2OurbCmB1ULqqkZbCaFXDhp7B7zeIbv5AMuYj9LQXfZoMExgxQHFVwGBQ38AUxGchgjY2BX95NQA"
        "Zg/89OZDfPMhvfnAekGcsSLWju+djOIukhvGHzZgD/WzSlBjx3wmaT7uIeUQ1DXQ0wkVgAy+DbIz"
        "oF9nwcrTZ7DUo2EPHlbExAbs5UtYqWrV70WngGsVmmQF7PhWwI4nAIN+j9JYAsqBKsenreAkpMFU"
        "zmAwZ8dUVKGfrHICgw1xPoEIqJk4DeOdJO6GlaouWIJAy89MBDoOsvDZk1Ha92h9PlkQgPrv6lub"
        "G/X25u4O+x1r1Xc225t/z7++bWztNZqtT26ErwKSeCTmnSbSrcV/OAgWfqov/P3Swh8O9cfOwuH1"
        "Su3x8vjh4nM9VRdBP8IV2gcygxSuMjLmLL8ahskJG2EfmZfRRHnsd79jI0He2Tdr7PEKPjG64Oe4"
        "siOaRRjfn0ZJHgD6wq/Km6QKdLIHGyYaBH12829shQEVOzkBlgz0/xIIpf/0aY19DX+qNbYEo4n6"
        "xKRvPvgsHvX7SPyimHod+noYP2Ijb15VLjjOI1W5oF6P4l54EsVhDwkOf0Rg1DfARjncpef3JF7H"
        "0PLOaHAMvO6CEI/oFH/iR9nrKAbaUomrCCdm30BP6cMLtryEPwoktoXVxddtZClpAp2qxOwrLFxl"
        "i/jH2shyTbbCuHJRw3kprslFYU0ujDWBKjj7CmKYdYNh2AIZql8J0lMD3JH38FrudHiBBKYfwM5Z"
        "9BZPa+yB9+c/e96D6tg7suBlAYw/+incAtKVHP+gJ/0+fMOpEL3Eb/exn/ABOJueaviuJxt4Vwbg"
        "LkISWYZBlr1P0p5Xo4/wh4uRNU9QvZp3BjQG/gSj/CxJo5+4tHWoAXb7SYzA6mkaXMFy0V/e0Zfs"
        "wPd9+HgIiHjN+Gc2xroguLEKB3DOoPO71Gf/PLzKKgSxWhWEFEeqOu1nCWybDCWicyAnW8n7MF0H"
        "WlKp+lHc7Y96QGmyKtQlGCAoIU/+6quvPE76QqBfBFBMmS5lzBuur3pxX+CwBdFcEfmYU0yNffSc"
        "xCXYln/9l3+E/2yd774BiA8gnqCAkWQgacBuTHL8wHANQpaP4hh6CvPTj6Bo5stVqgpACLLeaC0A"
        "1V94s75dg8aAaa1vbTZ22p297zY63za+Z5VnT0C4v6wJZoYCDheMzlCYRwLMekC3ERY9wX70RoNh"
        "xlp/2gKp6DWJ1rBwYdxdvVhe/Sa6eLH6TR6cwu9uNDwDSSm8zF+wiqLlVR+BbQGcIO5Cz2P4BNsr"
        "HAH0EGckiFIYNEjuMP5+RLwa3gBOJjEKwafAerHyCInWIAA8OgWyw5HEGdwaqwC/ASy4Vnh45khA"
        "Tg0hAqn1AcINdDpYOKkvvD68fvYEKDWnpWeIt69GJydAfE7gnFY5A8GMBB6YC05ixtWKEMDv261U"
        "lZzxPkhBkD5Yb36/1949dLvPRchwURJXgGyjgFh5FsP+5zT75gMdYRRVGL5vxMRmTTJ8vzjo+xcG"
        "ibjgBEISMqTLfpYHaZ59F+UgSYilBplBTtOF3ujRRblouLxSNaiBK6KsE6pEFxUvCDPC2NPuAAQ0"
        "u6c1gG5CwVOkWAN4AmJI5aArxZsLJSgD4sMhKQappcr3n6SzYhwPr6OLcqFjDO+6/mmY14GstYPT"
        "ygThhMrlE94dWYxk+H4jvIMFuT/Xirhy5kGN4RS+qjHYoPC7m79CQgWw4AyTV7xVz5Ike+4qQdfn"
        "XCdzZ1CD5pSIRnp+pmfWrMA7V1JDjM1Z8p5cchMGDM0BASROo4GxVhxJTEm2/GghNymKSgaFllQX"
        "jxxnyejmg3uuUAtCEnGQwcmHKXRAcoboTxt5T4DKKgZq9I5pvV0KwqGWLnKavM9wWYP3QQSLeOzD"
        "STW9qnitxlZjvc2iXk31+XVzd1tRke/eNkBYVe82W2xnt8129re2WH1nQ7345sWDB9YDKra1+W2D"
        "PRB4+N8eSEQyGHiKDBz7Vi30bH8PRPKG6kgLTlkS+NpL0a8IPsLMHmiKlmqOV2MgAvYORaM4b9iQ"
        "UniYx7ojtZAPr41CYyStIBS4xBUfSdKKnyVDProFxvBFpt0vV7h4+CwRNuvdLsilCi0qQ44WttQ5"
        "LEidQyl1vlhjyyvWk2/wye/x0f3Fgz+nf45/PhT8bGgqbYIhQJUKTGRipMXoHT+fgL77OIpWHuTZ"
        "628F7gKL31bDXmUjLNHJsAgqUHoJrP+wP8pYNhoO02gQpiByZsDuT1EcqIyG/SToLfaS9zF+4PBQ"
        "9JAoIqoBu6uyiyhgcH7bAPQGJFqvt9brGw2fJIzX33KpAaYsSkPU7kQcFo4sJL1WJeueoRwB3Rqd"
        "YN9Q2gByR2gAsorahh+z5x6IPbe+u9NqN+ubsIPxRMb3naGX7EAnwkHgw9burO9u7W/vdPZb9TcN"
        "gfvt+qutRqe1/raxXV+DrVJ/VW81YKJxF/J3CHXNM2bZo5duu9+8YN5ec3O73vwejhDlW5S2DtKc"
        "g0MlXbPClq1vtRtN3ri1uBvN3T32erfZ2Hyzw5CXHXnsEexOtyePmHckicR45k7a3nzTpFP6odXY"
        "62/L9pGDo3gu3HhVKde8DJOkD8tGCnfB5PbgUUUO+yzJ8lVm/5ji48arztvdVpueo+y4vPK1vwT/"
        "lr2agIDKIRPCMEizcBMIiwMGVUwE4vHjpWcgtIjqeEhHLrY6uQM4n7L4KAvTGf1FtYDqnCAtU6BL"
        "BbWsgngAQv96AoI7TXC2CrM6CuX7rnpBen6CvLIk3wL2jEL9gn7UyzBG1fO3YTis9+EURyVM0Ofy"
        "zSYerIL+RtgPrlZ1fTxWJMnwOOieCw0wcehVINo5HEqBpvcD2MTd0TAUhKlHj7r9kDVbdViqUapB"
        "dQOg+/FpB/VmHcXrAqQcUt0hgIyobMgqfFPQBEM7x0mSEwGh/dPvJ+/3Rsf9qPtteNUMgVyHAKN0"
        "7tpAD5ORmCHSXvACY7FfEGn9BA4OtD1gB3CMr8BXddoR4KxdtAHSHmI3owe0ddJUbx6rDWnRiWNF"
        "1ahZEIb10ktdIX+Phf0hylQaRuynYT+ko7cQ+lA7iZD4V64Z5vVLmcksha9BGXCjlyl1mcP/cRpo"
        "DJe4ettXcJBlu9+yv/7TP4NIULK3xv+98Jj2vL3fhSVEs2dY14KIcK+4LLw/jWazsd/kCGB0C40u"
        "ajhuC1zPSvoE4NwO1esdvw2Dfn62fhZ2z215sloA4FJFa9mB5n/qok+YkrLp4FjK+w6CF3Seva5v"
        "bjU22AJDjUBASinYxHKmfN+XfMREJkn1Z+EPttbU0FiIQnxYahyYMPFacbOzu7PeQE03khfgqoOo"
        "1+uHcMYPRYnP9F9aLFG/vq3bXANWHv6IlCirgWBzmSviAI99Kg1ltGKeH41BIE66MEBVQBXG9wgG"
        "S45BFBwOfWA3FadZlBblK24grgjtCy5fC6hvGuVXewkQQqDdHAV6IJx1cWGzVUW8euFJMOrnrbS7"
        "yg4eeFnYP/EeHEpKya109kvUjY7iLDgJF6K4H8VhWfl6nqdUZ2LJ/KofzgSMyp48H2ari4snCSrf"
        "TpPkFHB+GGVwLh14Clw0OC0AQ56+qlsUVH/CSBG8C8FtG6WhqGs3zNWUsiYskjnIQdiLggnvTtJg"
        "EE56BwJrnahAWVdRTtlPo7JXoyHQ9h4w7gwRIGyGwJyzPOOqspqWAmuEg3CKT8NU4QjwC/7J404c"
        "C8DMT6N44f1ZGKMbQJaJJx4HcEaQr1HlXj8FMeLZ46WvV5CLotiP5wnBdZlQBrdGxxvJIIikKMOh"
        "xEkrhnOf5tCXWfaabO3y0biqzfzru81WZ7e5+WZzx9UwGm/QIkG6QSTFxgtOn+W2QZeJyjXjY1o1"
        "QUtFTc2r+oNgyFXcmbAEo/cJbk2uv5aHsJu/DEIBKrSlIoSLk92/+ZDffIDz16jPX6Ex25NV0Jbd"
        "DzmwtwlqhYQY9ePo5i956LPKFh6VuudAKLkHSIz0+eb/oyNekJmFuZIZTmT3hITV75Ow1lOtrZpE"
        "cxDEo7DvV42pmUTRJOficATVOgsB5dLM5w+1boB/12cbzf40oBHAiMP3bL+5Jcs/V0UQyMjHswEd"
        "vs228GHVgMZJahbmb6kAHJy6iBkLwE/zNOkv1FEuXNjl6FtjhaYK9d8F6RW6Xogq04qWNrUd5mdJ"
        "L0MQbxrt2h5IMrW9/XaNH59ru3soTLVuD5e/JLjrnNYvtK+GYa1uWYQMsGPxyXBf0I9JhQPTOqDe"
        "chWH6hqZyqb1aDu4XICdj335/bMnS0ueVsNRRSCXo6yysvSkCju0V1H8XXI3LgaPNSMTqhAfnahg"
        "Z/b5AcZbXjo/9viuw5LQoYoHpAHPlWlyicu0rCnEaT85Dvp09glTxFDpCgUA30dxL3m/DfRn+Sn7"
        "ij1b4pbIJbI0rrKn+Al6HfeCtCcmWtKwfngadK/UQ5JNqPuy71a7ujsgC0ex7A1jt+vQyu36A7W4"
        "JIVUmR8+mNdOkyESEyXVZdzhRsp1rIl2niy4Cn/iqqIcGvNhuml0fBDkT/Kxg3h2h4NAChfmgFsg"
        "TM7qNNpIvzM7fqteP/7ivSZMOkXcXjwjuRzwWtFhQ6ZU24Pvr1U8671kXnLuAVn3escdflzle8sU"
        "E71FkJtMoA5xd88txh5+uvS4KpuVo3tFRkuyW8ZkKiTzGBey4LvP3t18SKOTCAZLpyzfE6deJdzq"
        "XfJ6s7G10dmu/x0s0jVpV9AjA1ZhpWYoT5ZXfg9dTvJQbFVumu2ghhaLoi27oNx9HYX9XlY5TnpX"
        "nF8YeriDE3xJC74VxoeG5Rv2ShqFWUX1yzKAIzBel5uktafF737H3JfcXi05lWHudgtK3TLp0fMo"
        "5oe4kjaV3ll03OSD+VmavCeO2uDHXpAaumfBYMgePLym6uMHWjMcIC0gNXyKbocEDflEGnRhw4TZ"
        "keIjY6MrBIbzCuWxgCN3VN1Gj6vTuuhBFwdJri0CZvf4eSZK8W0GO5rEItReszhiD35+4Dk9HIvj"
        "ojCSxsNR/k6rkCYf1bRsIlkidh9HJVZLPVqznDocNJOlRK8MRmedjo2dBWzT3VnqQMwd8cxDoNzC"
        "zsCMjdTc3Wk3djYmOnGepDSj5HNMG/6E3ElBlCdfQVm/Wu6+2mrX25vrSo8CtAe9/AB7JFjoGYgG"
        "owvUMApVjwRJepW78S571dxvNxZe7zbXG3fkRwZbvFNvt4m3laqOscDWLpwNsFhje6/dYlwV/VR7"
        "0L7a2l3/trPNjyZlQHiBjX2uSsOSMI4WV0cvkTOzo14izcyrdAQIlqTdsBINy/Xrs4yRX3FTCAkj"
        "nSDPw8FQWSKjYSfo9ciHfo2R7S8amia++5aNz/Hukh0g7grlDpYODeOgf9xPuudhrzMCgtbH3YTb"
        "fgONyM67KlAz9c4gF9IlO8bOkQ9ZN4z6lcpkOAsWnEVg7OiVJqmE9EnY3GNQD45LyKgMCYhOTuiB"
        "HWdjbNY/eu6Ky76avxdrEm/cDvPxrumu4C8/Tt5XquyRgSdfOd2bYLF11g0Nt9ao116CVBJkuSyy"
        "trP7HbTkri+37FINICFqkfWsFGVFnxkzBROjuk6zM0KhxpohBz0KTqv0osx8dBJE/Trv/RQsn2pv"
        "nwvH10owPFXYPf/8yy9r8sOj5VusgW6flAhus5s7rUazzTZ32rtu2xUNqopetvtAPyovqyZQ46RX"
        "mOZuPwxSMc+ZPdGFXghL7y1n1W7+Lqj9H79rs+3NjY2txnf1Jpo0W41WC4+oKMcl5yCnMVTU7cb9"
        "K2DtNx8uki7FVsCXJOf8kXz06PDKyKUSEGqU5qwCoj+gMQUl9G4+nICAATiAPO3mA7rojigIATgc"
        "aqxj7qZH8Q9piH67ZwJYMgwwSoG3Bvj0NfuhSlQFe8KNo4PBzYdeBESASb94/5OnRjs7Ia9Z51OB"
        "Iojm3TlLRui9de26eUKVHOVd4Z1jqlb4nHIXvarUhD33qlVrL0acx+U+HKPCy92TirfmGVsqAnq+"
        "VMXWD6hU1o+AfYHMHsmACtzKvbCb9ML95uZ6MhgmMfqBGKUjWOplWdz16ATIlsMX7zXpvUM9B+ok"
        "86PPNaI4rOKYD7zLBZic93AcC3sLwLHzxDsUM8AFPtIEe07QAXlVGfMuBMuAEK0mkcRcDeRixZ7C"
        "6e054w/oDOdJE4GhemmF+QJvCncazfPR+RnsyLWH17zB8XO2BwxyDUXExefsrdgSABkVzXACXmuR"
        "Wvc5E3qbtT8sLT28zsZHNQUuRXCi3xY8PEzPB/TZ0pPfG3AP7UgNTn9Kpu1zz9KtJ6dkaj5uQibO"
        "BY8UOQsvyUfRidaYI6TkQgeTiBggy1H9x/5GXukZkHt+nmy2dkXtqt6Ty3/Q3u9eG9V5jANzmQf1"
        "qcUJoo3w6EBFekj5ZRPO1fIcj4S4H1orHBlOj5MDU1RkkxAyBdWdIybKDGlR9cPL4USZ7GuQxUiJ"
        "KcUxIXKAIFgidBBWWGxasAl0dIp6NTEJpJpQX+C5GEEH3fhr0J0IvgF21kqZek39qwo3lwOEPXG6"
        "NT5JylMTWAAtoe8eELxoKI0jh8YoOQGBYf7wHogvHK/hMBr1VievZY1WcFyzLDA6mJL39pqJEW7G"
        "q4WCjb/b22w2Wh1urfGWn6J7a9A/TdIoPxvA9n7bQpwXKqO5aa3hd3zN5GyZJWpypTZhfLC4wL8w"
        "zHCzh9qjAsan4QVweInxAM+w8NM3x1dtkgCpsANFRw60h1TJlBEzdL0kdzJdgLxD97e2kJpl5Hk5"
        "VbrjFYU/o+h1VinHl2mS3y16bWK66L7G96njKe9WYYhGaFvORbg2Cl2unNOVZ25TDvKJ9j8XK9ZV"
        "p9euRn0uATiWLCu8phCswEtZjuGvgKsBFA+5lHxN1PVrI05BDwXhV3Af4Z47OLRkFeFkNNEAZ1rR"
        "+BC4ELpWNkGmBvE+lSvT7j5ZWi5odwmGCkz2lMOSclon0a0naMZFmEYnVxVqYSJRQESTGzxbZQdi"
        "ix8asLlLcT+U+gZyoeUPVESRaNknnlJVasWyYRWV1jBBN/+eITEYgYzvOU3fl7CNvT1rosQ2U6F5"
        "xak6OMCNdDjl7Ko3iMEU+MFL7UGDSODuMXp6aI8BayDO4l/f2HpI9yXry3gUuWyqyr4xtSZT53Ty"
        "DNDRiysKkhGn/fDZnWNz+bhsHfQGaGEt2IYPDoJpkyYP/FQ9c9zXZSvm7Ij5CeZdWTyUoDH95kMW"
        "oNuMjS/jqWNCv+d+P0xLh5VOHRYsCDnp1JiLCxLoLQabUlQDBm4KqHczeA7dUMJNxCXLRi982eAM"
        "EI+GTTGaiu6+ZQ2fpo643UzMi8hizAJz2V//8V+QLxG9kKhtT8LYwQXkISgoqaNtT5bVloAyV8V5"
        "O8iJsopT07tMd4sMIHelZ9/affOm0fxkSI6Ugu6hgFNJKlk/fNwkSQ1fY9BUCqyMv+Sf8W0vzIOo"
        "n6Hi0tUOlgnnjnhOOBzlVx1oHGR0alNK5/iRZHZqnrfI34nP8FK2PkNQ16I6QwFnnjH+/DP5ZqmR"
        "yu+iRRAo/tja3fG5cRCZrBnvKgpVpZSBs8MBHFIvivrAu0CL9v4OJhHaru/U7wI9KEwVhLc47IMs"
        "A9sgxIwBLRAjYMn64SllRYEXsDUDcba9yvKbfx+ErIK7DRYEpKSTvIaQeC6abt7/6z/+v1VhUET1"
        "3nl0ejYYLSDMHpzRUHmes/04uoTzTJLDwqSnFxhKnMExCkhLVYa67jU333Vau+vfOu5m377d7uh3"
        "KCIupqN40WhmEX/52JJnRorCw/Wg368Mgyv0kbNkP6SbezwbEbpgZUkf2UAaorGx4IOFkOk4m/vC"
        "6l5RHRLEAMOJjkcnIhWKrppTJNAaHquEE7wM4BUHAoTtg7CVp8mVnftE9KZi2G/NqV0l2AAQgwnx"
        "gLhi2DcIKrTZiIE2OkGB4i2624vRoKcCdYpekAtKxdkKag4fMe/PsYpfVJDQAxTA9PjQcCYeAWV+"
        "roilKogGUdmcEq5RVSWnh2ZMUf4yTzacT+oenUIq0JjQXBJyXI89h3mmfnKOzJgWuZIab8kkUJjm"
        "lBthCZo94xgRGXbV6G2ry/TFAtYxhN6HlGuC1NJ83TgrKcySiIMI+XyWTZBskZy5DRcvqcAJen/M"
        "MNPUGsMwOwPjxA4wZtDN0TNUkcYmQjqGJeR9vK3OaTp8Q2omB7e1TpinkoJyXhUdb05RwaFnCOkR"
        "vkg7p1FvWosUf244StEIcYCAeVbLhcw8UMLBaKRkRMdXcJSqWvdskPRklaXk2TPYUoRFYpRVXih5"
        "H6tCNTkD9vYVH8u89I8OOGE/1MOoPLwejqurR46XPs5yUfdAB+JWmF7gwTe76BY1DIr4XbNkuEpS"
        "MtbxUClD1VYZ1CO3BzOWgecMmhhdoPst4LGH1wBm7Ha7JG+ODioQ6fG2G+06cJvFMO8KWr6ILCZb"
        "/Ab/vDBSPnCWFYeYIIH86fL05j9A/H+3ByJBHqYDjIFGTw3oUr+/srCysOwPr6qYagFlzBwzLqF3"
        "FAZCIrwuCZ8Z29/Z/NN+Y7ux00bfnFGUMeA5MuUViC4Y9rSx2YTlHQDz7wDeLvJPQFhlzgfBTN+H"
        "xzrS8uYDrsAPwSCIkJ+OYtEivQJpF8M7oftUxwuGsAehYAZ1KEVXAktN7kLIIft66DBan+3GIhEU"
        "OiEPbj5Q0htebvvmf9tuMB6AiVFpCIywi/oMG7M3UrDkpLEKWWAWQbZd5Crn3iK5gi4iO1/EjHmL"
        "lPVGMWm+eB0xNcjuCgto8uAOf7GHrVQMJzJDuWc9dYzagodCM0LbbBa286BI1VNuaYuy7GzBI76Q"
        "i6ji7EwniKFvqiIvMOoNF36KLoaxZ9TiD3Q9/r2k5hnKRGkUmJXVM11fPXJAXKykwdXCSZDlvTgz"
        "YdALfKZhqEcSxoF30cdMjEC8LwbiA0gVPwSxd6h1OrnOqJAbmraC4oywZh3Pj5bNRBpERI4tncqH"
        "PNIOH2FCH8+xjxAocqHCBFAVqd+25DEzn5SPWaSWa49XVG4SXQW1VPKbtdK+k6iMGm0CV3PaE24u"
        "wZDbapWXPVdNHhwqBbMpxF3mJZnsjh5e27thvPjwWjY2PlI8lLN2wyKMATdoEQaw0uhLIpWjbES7"
        "LxYtsftalt9rJvMJifJFCzDnYOc0e/AnQnXjEBqkYfvDUXZWOYdC8JAn+jHAcNPwc9Ppz3RvVxYA"
        "qFsT0zguLgR5B9dzkLe7FW3fEL6f5sJwxz/5hkJCKgfnNXZxSPwd5vx8vPbw+mJ8VBVJG3HqhFRK"
        "lneodN6LUloie31qhMbdUZpRLC53MZbZ+L7m2fjusTJRwIVDxW31ucKVAWJWCW74BnL4Ov5yGPXG"
        "GBQQ+FDzyMa+ghQDRWo0RSV5BGWNNMQmdPEZaGpFGlqDnonf1LQ7C0WViwI9wlCzc9kzt6J0V1Vx"
        "iAqDOA/Zlmgk0kMBtqF/DO5iV0tBfIWXIqUc/+hrQuCGPSpnMlFCMxy3qtxQup1J1G1yK8RzoQmL"
        "OYqGDAaHXRdPqYbZKH8wsQXajqssQZdrsSexvSJJNCuBENAM3qM4LVo1lKIF3+vyIpT1buJb4AuC"
        "er10ptfUaa6yCvQbHwm3EKePqO3EToruIkmLsp1ghxuZ+YGGv6tWdXtKTypeuQZ6TobbXvVgCZO2"
        "GdxPVhBFGBXRh34Sj/TKiAHhcbhDklTn9Hji7BVLORNYLIBuMtSkRlEa8ms4neelrZP0I/UCKhEc"
        "TjGHY3VOA1cFjIrynbdk6TgEsVbsU6fcI2MZTn0rdHJ6DslZqoKUXRzceDrFwlRdWPMi8kaRE/x9"
        "hO+fBRnwLuSC9DXo9YiVSQZCvA0ZiCXPHMqjFXYIulLxuCdSjZk7TQHEfM5eASg9rTmoQtjJ8Vbq"
        "xQm+kK4xIA4mVnyzDEVTUdLY+4J6aGH2mrfA00xz+PSZW/ux33yElOfQSNclaYtKsgciHVbGB4rh"
        "K4QxmuXSJYI3H5LsqXpDybZrEo/xmwSPn6eCFzKrAiU67oByej9/57UkPRW+AezWA7r+lBmnqrTT"
        "oC4/fOnFR5bnc39kd+NyJKBXHueNoqC79fW+kcVJrCa84ZDX3E1YEWlKxQCoVx3hF83d9pYRHexS"
        "hiEMSyxV3T4ScrrCMWXFJJ5VdXp7LgCcE47L1JNsHgGTF7x1HgtUUZiZl/mBW6ZFC1nl4bWQMjTJ"
        "VgKSq8sxu2DlWyiRc5rhILkInZOLeyoZaRag5BbhSjpTSCmVTmwRrVz8m5UUpCxncskAkR/oZToP"
        "QaC9CPqjLzXSOaUkEy4/KjmxGQWQRVZIecZ4plhzqssRXh4A+WkNdw1MDRKqqeyMJg5ZmmhHa/LU"
        "vp9WX2wmuZ10/MV9hFd16+JalbU+YS/e0SbMQtQ1QuNjtf9w+91+txV1qfD9W4WYExLLgHQBxcIe"
        "5mZiOVC/PnziAsR8YUEK2SXxryHbqBnivumkaAlwNe2nYBFeK9chp6SIbLyj0BPKNG0gWlenK+Qz"
        "vbjoHq0o1iLucbWjYKwqg20l6uOLNFwIeb7CEDWZEpLKYkhJpxiIJoukJVuUuq4qe86tfl3ydegm"
        "PVioGmpHOcOXgIJRijOYieSCRH4DjBLg9xkwnYOXbbzyteBNNFjLA/BNnjE0w52UYtSot2bya11T"
        "U4LCaRTq8zl/9IgjmZueiWNwkzCtqO+mlEgcAFJYK4Mj1xtjlkYsAMfjOMooa+OR435J1RVmGjCE"
        "h4KbQW6ASdw01mftZONY5zncpNdaS7zwwlBzr5KWm7PC4mAqXMeNGZBJy80BGjpszEd5QUmS49xK"
        "gLjxCtN08AzBWY1jEcZ69CmMfnRpQbpkFwkxXt6Xv8C+Z6M86kcZiNKjNPPZqzDLF8ITwP+8xqJe"
        "CEPK6fqKss3N54O2N9/UuJFwu2a2TlA9E7rAcj2Tq9noi1sasIWSfUnsDLYmwTaDn+9LRlem7HRj"
        "l0siTEs5uND6uNWxj8ANTWVQhfijwxO5aqOguqHWsTSqW+Cv0Fg4jdjqD1VM98DUfqwZkY+l5x67"
        "MKn6B6N+Hrk5z42KUo/vVNU6/8lVDS1+SW1LoT/z4OEAsLX+UyBMPnc5D9URym7JmG2Cb69O0d31"
        "ILycwyvQzrYrGd3aS7a1ub3ZZsvoLYZPbOfJ8BJJdHhpprS1QvEdpZQg5og0WjVkiX9FHdHiP/y5"
        "d/1kvAC/V8RvaVEQWh32UrawyryVpT/8YWF5ZeHxsleACBIlV+sK6GO28nj16R/g/5EsiwhssBGN"
        "vfwVHRntxyVo7SyktkSVoeKkVdcOE3RZEu4z5KSaJcpHKuSLWfxP5iOeVFp5P5SPwzxiq54UJHmE"
        "SnMCg1BdLF1WkZ6oKqdwpL0vbq+eKEwNAbWnhk70ampEqxPeu3PBx0mCWgFxuf5sCura+r41DUZr"
        "OQ1tn3xbRTQuew5IvWQ3AKKkPOPTpBsHfk9j/bQgWbnbK7eTaCfIsDVHVVnq6FfjQbf8rKhao3Wx"
        "MpPUxEatGcN8CRx9lS3bj5YZyfH2bKOW1CBRgl9zmU5OoC3TLWxuY47bQzEnog5eo8S9CZSJHiU8"
        "4rt4ZDE6PK7K0/S0lI5OY5hJDkQjko8E2ILXyD0rgFPLN9pfVfhitJRYGXJh7hK2LhflyCOWBRdh"
        "V7s1UHbcRUpVLZ3luVcByIbaX2PdvjdMXEU2CONR55mfnfGuBydYBovkeAEVxnT0XSEOgYnrOPjB"
        "ZET3qTygHf5glW5ZOazB9779nRNC+YDfELR+RpHDeBhF1Q3C4QgUDgIM0ufYlQenNaYOXsjMevSB"
        "Y7Jl1MaZwulDNUNGHjxaoUGER2Io96Q0jZw0v3v8ukavbNo92w5IOoSAVO/Sr6uiYJB+/5rRnMCI"
        "Yfw0Hfwjnwn8LLXdXPgFYD7VqPKEzPwLM/QWRrm+Wa4/sRxvq8qML6KcKiicStd4LELPoMd4kZVI"
        "YpSyXjIC+hBblCvo49DRNozwD2iGD1/ye3FGaEEYcUpOukvBVkY+LS5/ZiiORj438hmP7cAO0ViR"
        "fwF+cDGA2h93DA0EfoZ2tfX993RThqxv9JprUjRoxhHF+E7d5tmiASGNFzxXE1WRyGa8hcKr6pP5"
        "QmK0kVpawOjRU/sxR3aE5O0s1j31xvTH135rChE5QTXK2BTz75r17xda3++sHzKDvqyy4AcMnJcz"
        "WmabVhmHNLs3ESklZannuk8ch3DGIkuhMfUiC7wQOiV4s0B5eXElpYlo9yWi0VVlhFD3TTyjxxz/"
        "7k9CNBMpxHkdy/Kum9h3d9NtEO/5Jn0uJZ3RWoPzJ1I4GC1XMHgeF23Mpqvt7Fv2kDDWez2XtnaT"
        "PievVmDiyakgqqb7OHats76783rzDXceV/S2S9fgaoKroJh0VgBV/mX34YGhOUjOdVq6DHbfEQdK"
        "/bYyNKEMIGCNj8irk4heGwsAyWvv7reIAUbxMV7dxhmrGGrIKkSfF95nCzkGZvBvp+mwKz/Dm5he"
        "wegov6h91paQij5zMn2XaHUNx+/Lry8l4keI+JEvwdDGE0d82iFqdmRNV1NeMlOiqMRCADu2Zowc"
        "G2ke+ZzKWUNuCMyjVJcCMFGVInthaVPgIbrEwyHzFF6Y31TajpKSvhB47RryqcngYDV3Qu66ORr2"
        "MS1tihqt3s2HH27+DWbr5gOqthhK8JxwYFAR0odFpWU0tCSCBTVInSNX0DrniW36srRjnDF2cdlM"
        "5abBHLslzFH6S6zOhhnNAc3k/OZwzMO+nDou3tZ32tA4CYhtGmXNPJlSY7DSZygv4l1yKJwqudKc"
        "PSGRT522ayPfIZfU+uFF2KejgWDAipiP1cTwcP0Z5TG+HrYNBr4XD6b8SKLtq2M9CS11dwyJ3H1A"
        "GaMgTcuIe+4jXKDjVNG+QxAHDgwrSRtB94xfoswfyvv+LMtuL4TtFOoSas3K1p/kFtEC3y60D6Xe"
        "+57JpwStqyE9UYTGZk+HirobHKGmuFIVSSY1MJYbGjXhAzhZwX76gawMdAZyaA6xME5di6ectPyY"
        "U3EPKfLKwVvkrGe3OBNw6Ze6aRFImcWbD6jDs5Bgegiid/z0ZvFGx1L8q2KPchVMrJY7k4j7dKb3"
        "izCx+XnJS7U/XmoeUdTJT9PPcf6P56RVl8wJksI0NZViYzkXKt2vYtxaQnTYgSnCdktkVVFR6ShU"
        "GnbR+XfbeBiEv1uNVguZxpfofXTrfgttyEfQJrG7JpEndWeXTGboUiKDbv0tECV5krqroOZW6y3b"
        "eU1XarUoxpvsmZhuNU+Dk6hLo9vf3LijzKLQXGejsdWud2RoykWQLvajY2miRBMRJT/hUSrKMVk7"
        "jFsgSvzFrQvbr4uG1TAGlhRyw2obpVhhVC0PyopP8g5e6+Kp7Ow2NOjvzklOGfbMM1Cpu3Pxjm3t"
        "iFzUKMI4F5r7sCyHLDuPhoakI0PeV5l9KJQ03biAiEdiTh4a8riaIUNpH3Xbq/3o4bU179Z51E9G"
        "OZwRZSY5/ModWj8OWhQDMA0tii1gNh0wJikNT5FPxWI16Do9+COUsM7hefZx2YAsj8v2Us9xRJ6M"
        "KzO8xz4dXRgnFLfHmsm4AnKojSu+CJ4kou9ccWR0R9S1bzdyYxpsr7YZuFYSl3BrOIBlAMaFMwu7"
        "5M2RnwuxitxsTtzqoLgnoaxzAlqZ7Jg4nSoIAuxxlbuiCjJW2D/GHHO0K0v9CpcK8aQWI0VjfHeU"
        "5cnAlF/5SbHgreJjhKg0XLj7CTlmb7hOsCqW9h6eClFa6e/LmzXEZmwPSRQOtSxokrqiQvkcRw7d"
        "Ikmq7lsBumrmSDOF9SmR3hqyEfKtBW95uWtJ9JtsVdWjVTTj2fgDIcX1cR/3pU2Vv8LgLvFcVPvZ"
        "qx4sH9o1XyUJOhryboFYjxm9hIRPH9H6MTZf+kIFt6b7T5K9yyjMsTux4QDKjA6/VxofZdYvDYXi"
        "e8CJ1vY0qniSyImo+XGJLLq/sbewvt9q727j9b5qQOYdv8b16aaXWHY0SaZw9KnKoEp6/yv0bkB0"
        "L9nYTlZHo/y02AXT94dQCFemJE3A5CwEKoqxQA08T8bIiyPJFprpNna365s7ePaKMAcayOeYPh/v"
        "wwoxD0PYJ8UBptvGfO+m3oh2ybfvVkRSAfK+NRJVlGWjKA8OHTrhn7r8AD10L3PAflx6nMxmeNq4"
        "HFa8f8CLZaFJjGZcq/iPqg/RSX5gpJtQZHKAR58B7BWZ+eKl9W1VZSEpoaA0Z/xkZC5NlMGErLEL"
        "HC86zjz6s2/9kp4zF1Ycz2mY85vGcMYKd3WiG+co7XI3OmMMMFEViwby1fFhXvRFsUytRuXIvq/y"
        "7e52QySCSZLcGy/6HEwHLyDGwFuOAKWgvMVkmC+amScWfZE5gKp7pdXNLtMxjXe4rEg+GC76WKbj"
        "ljmUSwJ4ugd4eMLN3qOYXaRBpDAU7x9c2NxDx2u83m0QhfIOV7GAYk7x7vdehdbrQjiIbO5hqlrV"
        "Jbo2oaR0FXuQRXEiGrj5d9g0IMChvIAPL0CSs4FIdJI7Tbir8JUnlqYQwY7zyvrJ+16c7WRCaSQn"
        "UTxfjDMi1zxGv6RAh5yJ7GKyM2gIwNvJNodG2h1OUoRnZUjaBU6Hs8iH70DpzjdR/jgJYFKQpgjS"
        "RkwFK/CJinGi7seAGjkSSn6jgh8Nn0AN1SZWeom/8QXfdGUyX87tr2iLpHsVBsFlZbnGP6ekHqiY"
        "NLV4sYLKllu1pp8j8UaUFmQKKzzPFj0wglrWGxuyhzBVA2KQz9n+68Wzq/3XxrXkdIDHE33s0aQE"
        "p/LGcxKu/n7z3d7O4lvhmqbo8bp0G9GZpNAx2M4R5WSEqtmX1GTiDmPE2bwX0R3H3TNiWz3WvfkP"
        "8rgJQLaNq3QzchdzyVMXh0lfXGgccE+V4yA786ecRIA5OqfWAn+EIw6ywXFV8xwhhxZEyl/Jf70t"
        "pBKuKGEqlKhWbYWIejFBGSJA4lbEpAFCUiyTThVBeTlbljTFyFIJkuhd3/SJPjKONT8fGURwVbmq"
        "MN5FbsawymvJCj/z3YqfYKXxD9/w+IlTPPykCJthMS+KmGpgvOVCxgI7z5UjX6rKpdKleRxcKbsI"
        "GPaqOgVq3KST8orlLKasl7vtxirfyOiVJfcyhmJwV33uupYxEEphg/VuPgzDGLYW0EwJYj+mpphy"
        "xiad2/sMaZOvrpvaq7fYzV9yYDrk/CH1pygncNldA2yFo35GNgLTldnM0gI9dVKvcB8ytDIgRJHv"
        "KDP3/STFmnUU1RYZwfbmOn4fCglbXtzknuSnxCkVbeTG/VRT9D4z9D2FIbvlDcv3rdVCn0UhhGT4"
        "tgohmveJqiCyzed5coVzWX74LpBJh3tOP7XLGZx4NHePDQa1/Oy0UB8fPoFC3ZrmmJ5G5TNXQots"
        "ljpBtcOCYYq5Ys0WPp4ryg1iK3zMa9YfTxyq0SesTwN6XDYgTluFf0iejMj11ZaZuIUknJPc2qlG"
        "i0RhK+mef7wKeCJF8go73JPHyMl7GR2vyywBpYS2eIPfpK4IT+g+XtEMwt0Frswo6vdh6rFTk8jl"
        "ftz/Fc3NKP4ys9MLy+dHb7Zm2CXXaGS2sL1sgwcK/sTKAHcz4Z3Crbfo1XeSyS2ZhsdwJJ+iU633"
        "+y1gWaM+nr5udcOeoENHTkRtWRCSKStsbX7b4NFh/82jOxJUKMLaMn03stS8WGN048IRtWWkdk3O"
        "pbOZ5SKQuiG1DkmxxYxUpxF6DhAfPSpKdNPtBEgOcaJDNc/IXpPzQtyoa64iHeQoDeU9o7MkGa/Q"
        "Ks+L7U131iSJbKp2ESYinxDj7/JZHj1cYLNKsc2PtHZpV/deetYxKnhTtzOXhGO6cYAURBhzriur"
        "Kxuqnq1JE8ECa3rITgIiMQ8zchAV49HMU5bpfz9T6PjywgbH5PnOW3xG1Dnqo2WUjzlDdWgpsew6"
        "4Y5RQ+DYnVBjU5Av2zTzJfz4PFuEokvSZLj33gpPNBVpZZHABi0ToXSkk5axghqkfFTU4o8nbVET"
        "hedYopps7CU74J8O6dg/wWsBdvKd7AVL0TmIKPcGwOYKRGnYmrVRaO6wLm4s3nlz7igRo2kcM9uU"
        "25o3qjs4zwb96F32KctRkFu1iZlkA7p4ahJQETJIuijht0ThWuFlngYbeJ+qvuGHVBEAdwEYcRpS"
        "zgIVk8bTAscexqahJqIfsCwEeURoysk2hEzz3V6LQzrFC7qFJ1aO4rvIiwAPK4WDTdVHJQiwZ5C0"
        "eioSUORBwHZ0bNxFFHe5uKUNrSj3ExzRFrALH1a7m1R9DuKEMjKs8euwdbpiWCNh9gTZZoQ3dsAT"
        "DoILOxmvLn8WmGREBgS6fRaePNJzihebBaMTdGQ3koLYsBiF+YVxF+NtSBwkHS+qYbEH6PEuHA7x"
        "ykkkgoNRPgpQR0OjcmRvmxRIKmwat/V1TL3gyrRIzm2HFLhELnFmijqFZXvvrecGSZx42Nf4iUpU"
        "LSSeoJDoJIywymrVAB+/D8c8mejhWKboKgbIM2sUlKjuREefLei6MhajYIoclhku1V3m5n47qbrG"
        "WIMqPbf6P0QLvjGN1DF6WK5JsAwliC91wtfpsy/sT1FaqpZRGpmSLBvOQvTKVuA2eTdkJWstMF2Z"
        "OC0WS09mqVZ8mJ1Uw8oVqjJnyItT72tP5vLeFWO9J/eMW/mnZ1qQORyGPInDkH3DN+NkqMP3Euis"
        "QP8hMECNBxx93s+DPEQaAWHsDY0cyHl4C8nZTNtsoM98UkMBsZTkMHmaoJ/9yXtLRgnCQfUxTj3f"
        "bLC9Vg7xGSeIL/VMrMrhVyduQ1tknO4upHix6SukHf/J/aZqeunILMWe4nCYQ5EYlRmULJof4Xau"
        "p2lw5UcZ/a04Tj3o6OD6+WgDj3nrMi4WAORJBAlNhzx36E8R4L6cID4rxSyEVF0j4ZwVNNETuQsN"
        "NEaSgCm3xXpMhaO5r+79x8KS669HwEN+VIWi2xRGzcvScmZdaVFhwkzPqempDR5eg0AwPuThoqIH"
        "XNdQyGlgiYtzCKFlcuEcYqZ5WDrWuSq5vqAmtAKeAb5qR+VIO9Rd6UEkPHHOQxeZqcc8Vf4WyhCd"
        "3GiaPkQpqstUIhLEb1qR/wxaEbmav6RiRPbh43Qjd7htfvUKknlW6zcdyZfUkXzaikxRk8wH+JNY"
        "n9oJBvdTDAI+v/2+1W40N+tTeCA57dkMcL5o1HcrZeGo3Afwk+NRp6RroBam52swokxLAkwBm8vC"
        "S430fIU3FA2uOzoppHQyP5YJFKiNRZ7Bp5BAwRyg4Mh0d8xdxPdXJxH/rh2Eb8bMFyLrzR6VzpDM"
        "rC1C6qUhbq4I9Skxn6VdLyBxIb76V4DHvzQuTpr9GYG888fvTl+6u4lN5ca9RSapGXlfvNrCK0YX"
        "WbPRau82G4yn0qti+fqIjncoqfA0fquoGL0IT4O0F1oJk2nbSeWbqNq7+SBrryprrNQOy7KYEESn"
        "jtt49cnDdIxMr7CZVjC/LMVc49EsU1OhQlGYsvSv5Lu8VnrkmnhisdWspq+qqbCc7KxKuThhHFtc"
        "GLGTzM48M9y185bSxhhd4rLFrSQkkSJTwCh6m8E5a0v0WUK/nSg0QxyS8Gf7j+llLfYW4yICCmfq"
        "R6extthU8KZHtMJoIwy6egt7zRq3MiirjC+glQXrTJfTXZWpLa8bK+Qc22QZ+VmqTY2jqk4FV+ry"
        "4UyIaeooC3DWmG7HnYrnRzXVWS3JWhd7zQYgToZzmvxK46eJxC4QTT003UC5nQk1B4pmKlJ686Fa"
        "4qJSUBtZoIW/4bEib1MiXMuM70QXm0CUkzScprKh66l+5QTTKi0OxHOs961Jo9GCQR2Nyi5pNCoU"
        "4vqkrt2KsDZbeD6bdpQrmdCpq6hlwoW8tZqJTSEAZXobS+NzSxXVL6agMlRTRQryK/TKmZPgcPEL"
        "ac4nERdJI+anL/Lc/BGi120VWXOpsgrEpFDnN/nrv6789ZvEdGcS0y0U6DYNk+fRzyM3udA/QXSy"
        "SNtdS0/zE72PonqzyN5vUtRvUtR/AinqsxCh28lS0wjO7cWpLmaCGQ3RyepVEPfeR738DAeRlV7y"
        "/uo7SgTHylLBHcvqhgq21dhpi9RxoioswSIGkhqFhngTQRrrjBaAAry0TRNGOICjmiwiYduFELYu"
        "I8GMekMuAHemADQLy3WeVl53oBy83RW7dCl8s0LxOFrOI43SLuWdWMFNy0nulHIVpt0xfiKSO2i0"
        "Xt9q1Hf29w5lRtKbD2jlORkXcn4R1t2FlpnsAKhO/n5nnTTMzZsPUYzpehGdg1GeDIIcU0Wr+Cl8"
        "T54VlLngk/tQet3hO7RDrHPtfOVujRnlHrxkynBDjXBNvAMCvsBn6JAZ4MRVcDRrvNssOo0TmCBJ"
        "E/X1JjSj4nZGjEcelt7UODbHOdvYUgz5tPuKt+RlWUSWNtRYpqHZfU8Z1s0OGv1T3Vvirg9f1KYz"
        "e3R1zKPBSkyMHzGwj0uqLi7OEy2g2U+1IW2AhdBBAaEkevBISAMierDra1G163PTZNe+ON28EgN+"
        "1nfrW43WeqPS2t+ujPzRsJ8EvQ7PVveIjfxe8j7Wj6rAlaus3uJ3bNAjAc4KV+yKh1uN1232x93N"
        "HUZkuwMUAN6O2C48ENPSoey6aD8TdXioY9efepucGgNGOnb1nczEFZedt/b1ojDHzntDHFShkqLI"
        "m+bu/h579b3u4FHVlKWJHsAiG264pbZCzAmnDIXKD8O5xFRhjxRb6QJQe/XYC1wA9zSLq/GG9pev"
        "F4Ytssry0soT9hUz/jiHW1HzxZp505bTpuXw68pU9vZ6eK0xcCwJG9E6bl3EaG8Qh9Utt9A2yNqv"
        "o8uwV1mpohThtD1mb5LqkdFpJjcLxpkW3Y1lRnvzDje5SORgyncFORiVAdIVJ9rhudlf7i5h+NfD"
        "NtLHqIbRk1U0rBQrggBMuonLnlfFXynpmzXLR4UDkKItFq5M8RnAn/Ksfty/ojpPFzFNNG93LDAZ"
        "09qnuuP4FTEBqgVX0BLgwiBIUylwFzJxT2uMk3HhiXHzb7oZNKs9vBYrO3ZvqcgWBUpmVXPapsn6"
        "LgMRkv7GKydq2LmZTEyFIu2KaavFeaSovrq9rBH3hnBQwntABlHMA9PxTuF+GFNihQGcEjAGakBX"
        "xAZCfrgXDIc+8Gw44i0Gw2iRKgs5hpeAnqIrdOXAo3feYZU/oJt+tygtUApPSBippOGPNYSsst4V"
        "8qCG2aifK1ZUJntJQYZn/K6YlwD4vs8BSD4kZnBVwPVN7FXb+iVK706BKWhGvgqEZ0cKxCo7moE1"
        "Av5E5EFHBo0/HHtKzoo4bGR0o6zyFM6vcgq4+zfzZBoR2GLw1+Opt+9R4i1HqgWq0SYmKF1/uEir"
        "3Y9gLvm3mnHnh3HPM3cwUtewmE5M16WpwMrvHpTMEbWlHKaUYhQqlLhxmfw7iqHVeCQctTRCZe8j"
        "mjejrKG0CYAYCElwVVF/1WTxCiVRVjgzPefEUCxqcl6dQOIuOYVj7BgE5/PnduODWzQ+uOPGxb0K"
        "q/M0Lsqq1j+5cX3t8Grh+fus5KFIHFb2JuuXPIUDuBqaQ1Fm5XLlOrrnZd3WCbRWDZlFwZ8nkwPB"
        "tmQkYyJNOah8UkUCBlNgkWTzNjliZ6aIJf0rTxLrtvTTOpwDMSxNZC612zLioMzElEU7ffXnn73r"
        "sVfW+PWYmq5WSsb50x5esg6tYzfIRyCMAdLq02fPvoYBpeGwH+BEAf/07HkS88z7QFlLibLw5HSr"
        "rNhbM72qm2izJAMrxT5SDE9yfJKt0jz5+JFO/zISBq8UXRWjwOfUb3Oax+qThYDjAiIq7+JSXJwz"
        "oOYT0VGHwPySGHn2MRhZavn4SKQ8k0h5ZiPlCuYfvTOsVD3+RMQ8sxDTcFLnuHmmcJN3nz/vpEGM"
        "YhQISm6B8cJT/Ht0ayy2D92laDzJJ/4TcNY5dHxZhC1fbktnUrb001bVqkyD67ggfPPxpKoyd/B5"
        "eMXzB9tdULmHL54sknSZwnn1eFYK4jlKFspM7poEO7lnH5MZ2W1vXjQunu2mCKxOyJaJt2ggMzCY"
        "r/V2mAd0gKpIGfyacRUTCL9LnjgayPsfqHZZ4nqeYrJMzi/I6QXp3JHIP0muLr11rSBRzxAk5xKi"
        "J7Q0+PSWXIm5vCVXVv6Ylr6oeKyk4kKG01kiMP6UJmKaNGopvU4CbIg0EwMZJ8E2RJFSNHF4zZQ4"
        "lUktSMZhghfRf7MtrLz4HHt72Ss99rsm4vb+zk5j69Da4FNiwB2yQNrqX4wqlO3f0p02bQUtAcDS"
        "5q8V9PnVqcutIJF+sHRXWzoLp1YpsszoEHspnnjo73HpCCS/GEVwxlRIiDq1iwZlUMUmRdDMmL3i"
        "MXcmwVAlpziPzmq17DRT2Ou32cKulvlP+7vt+iETu1U6plnZnlFTaCDPeC4HNQHX2NXzk4JRPJEY"
        "/EpUgV+CxLAStVfJpp/BzWfzHdXcxIPNLZjPL00c3JzAswSGErIwpwvkl6IXd9SduyIkS5qQ6NJo"
        "BTbkTW5+PotyjDJf8uagO9oX7e5Ij0VFphCfO/AO2mm027vf19802Pru9t5Wo82ajXeNnY3GfvOu"
        "HX+EXAdYgXaxFM9r9GGzNyEJ82RPCk+4UHxVlnlZwu1EvbWXsI4HuiGZeWqyNV/hoHnSg/nWGCPE"
        "ma6ZSdm8SUB3cgM62W7M00X+U9JR2ZuL5Dysd+newhbPNp9VPFncqzFjLnlFvIcsFIkXo/yqA6hL"
        "ObgBVBj3yKiFOd7Xd3dajea7m//RYpUhJaXsecGoB21Gg8EIQ/irfunY9vc26m09kIy1Gm3uaELu"
        "0mtLYqRygCVjm+AY11Q9/F/IzCdqjfFmpDy5Ei4KD6+lnV8mnNYGRnVhUEWbjsXZ3q5U2JBWv+Sm"
        "VD0T1sBY3eKQTujqlAs2+I2Sd7R56/vtt6y5u99utD59szqG6VF+JqzTsD4RHsHp760t0GUSC4kk"
        "UNM/TnpXpotONBQvoiFXOf2ImqWY+yr6uCnzENg8XrhAKtMln/6ZkULKtQNvqdQylNbtSHvvkxJ7"
        "72YPsCM6iYIYr+Oy74CCzoyiTPOQeZP0z2jydZIOAmpG9dxI3W85MGmvKL4bu2dh9/wV3h8IQIBT"
        "RkOja6JwaTdW/uB2Q4K2Gzw4IAw4nE2BqZykbnIgnPrKb4fmvFF5LW1y4Mck//p4Q3cAYoMWFryH"
        "K8cPl1ce4uWE3qWHFoAwyCtPH+vQJA7hJIj69TwPByBGq9mQL8nZkztV1NCRz9vafbO503ld39zy"
        "ZMI4/vvayA1SYwagsiVdnoZFmVpMA3OM8IfKjJFTd/VRoOpO2d/SgAXSghSQii5nus8T+IvAK2Qu"
        "fZD6O0SD1sjrz2YwHFP9yOGcXZAT81CwTEWsYCrktMhq8pMhC/IiFjhrRnVVPrHOnPLfaoCGg00K"
        "3GVVd0E2uep04a4dVkoIvORZv9H4/8I0Pp2Dvms5b24Sn/4S5N0QiX95gjcXhU8/ibr/+sabagfv"
        "8u3xuAB9HSYFTx43HzKqePPB3oEq6i/1zUDOb6wrSu2ZK5w1fUPLPO2c5iK6OkMarKV81iaOi/os"
        "ji15MkJv74sEDmNA9G4+wBc8h918QG9hecL5KN45kdWZx0RiV6nJ5dTbIqMrVPw4PmeA0awu/Vxs"
        "7g6OVc3G62aj9Za1d79t7AD7S3J+hesjRNFcBE716B5vfs8jva7W2HajxmCK4ED2WY5jaXgC83Lm"
        "3cb9l2owETGwniTnUZhhvap/ftZJc5Ne87Llm7ZIEpoCdJ6ch/oeIpedHRxkgJBzMJhMaDWUgoSg"
        "d86C7IxvwOwsWHn67Cy8rMiOWtwG639c14ucGAEiPJ/rXXoqbFzvj3KNDFUK+EOh6bYeFWgQbrPZ"
        "lWDjESp2mo39VqN0+3F5Svv+E6GgRJtqxTmm3I7ui5Ehpl+QjjMso/mKDFO/J5Po27UpyKbRooxq"
        "J6qxJkeeUGh8YRb1UvISaDYUEr0Tag6n3GkIqlosHnQlc3DWS/MJftadd+TT+CAzRx4o4imWohiM"
        "MVOwUyxAseuaYTOaygunDzclqdwQA8graB4W/rGzhL7+AlsmTFjqTphBoiSFnM5F59mlmqsiyk0/"
        "2Cp6h0dbTWf40RbbJB9HjA5be+lMP3XYFwA2e6Ijeh3M6/+mt0tHalLaypanN3VYDPB32H3hDklV"
        "XJX+aMJsnGNPQ4sxDkI3asYUbCiCZgLDLEgrSEhxCL49GuOFXmUMLVOPI36wmnjUBlIPst8teDef"
        "hDUGYwU+A0vQxgfEuzVto0LuzY+8Pp4hf3if+xdhirciUMmaFVT9x+/anVZjvdlo4wEh6J8maZSf"
        "DbJVduC9bQG39Q5JsjJZntwZPT8j+2pJYhzr0XROlBajjvQs3oWCfGN7c+euNOR8WutIKuwArSJS"
        "kt5ckU9Y9Pr86z7p7lEnejj1v9JulhXxcH13f6dd+ao6y+ZExyFG1wDnQb8jCmp4KtBYAi4GHD8q"
        "hBvzRu3gYaEt8AuN15aM9guxyZrzpGy3udFoYlhv6nPijNSKbUD37PBeknAR6ekaUgziTeUUS+Eh"
        "yK1kOEI88IN+P3kPYOVlx7/7HUMKj/eqFt6RHMHvGvFM/2hBdLEB00XerW+5NuvulIbC3revoUF+"
        "CZw0yOUFPNgVnEV3UFInp31LSIzeHUQ5RTliVF8rOOG+Z6kjEF6r1zXm9H0VmxLuvGP3tMdn/7Mq"
        "LEs31UdHRpZ70gyCS27AND0UaswOyncnpkTVOVlNSV9MGWg+FeL6WTAYZkJBqY5bv5Cq0mpLHIL2"
        "xPgqWp01Z5PbtgZWmlRX2fIKYFIKQt7NvwMIvGQhGowGeBsgyC8ZLL1O0xtH7MHPD9zTJ49jX+N/"
        "37yq2JHyeiyi3BrfR/P2+088Sh5gqinC+HXo+JL/9GmNfQ1/SOmzQoHB0YCuawQMqxZOyeHlFEkd"
        "JIuP1MGGl/LevdIhFTTEnsQbHU5rasORhHKU34oym+pgayVk1KFgDi3EEs4zdbmYGQ3PJ+ldfWtz"
        "A/NySEd36YaunMQN162a4SlVs52Vao4X2aFNN3nSLa6Bd/om8nHlSFKoN34Ud/ujHkg1uVZVWzMk"
        "oclxvXQvq5IFMJm0nk7zfIK0WyGHUCPjM0OHTMR3M84rpnT3ar35/V67A8LPzkaLWMfyio116eQb"
        "zr1N9Atps82d9q6BeNpVSjWuKaZBMG166cxjTbLx46sqzuN+o8UqL2vGv6onRZEDTaRxzAaB/vnn"
        "5SWbSNMurhnzXzOlc9suaBnyjFJwbgB5GA5KnWYDtt9Wo+kVNKgxFM3x3GWyEGvEq4LyjB3FjCHu"
        "0tnBgKUi6z3t/9KFA60+0t4pWx1N4KqLq1HvLjnrBH6qdQ4G7701kxX5VIa4V6/HmhApzkUXOsBc"
        "nkRxSDc9WG9wu+FDkTpQsUp1QaJNf0Z4GJtQ1lKAFJlwfLfsV2t4gG98EuOgpDpR775gITHHVyAn"
        "wSDzXc1OeDkvG1k3uo/38gpuwpXljpJm2NOWAFwtV7moMKi4mvYrzrrtNRuMAObOaHAMZFuVtleL"
        "vwUeBfQzPMVyIyKWUPUbZELzrdtOMjhOQ+wRrl2XVFRZ6dLhgHXH16Add8SGGs4asp1ryJAhKfVW"
        "thPsVMryY86Ne1iR9f7sUV1u8Zg0AKNtM0OnOxKtAnQGgjD0yzVND4BBLqMApTeznVFp0ozML+/9"
        "0hIfn0B7VKLHssDiImtFmDOGCvAtFIxOMZPMzYcQtZ3KwxHaX1qL+lTw5gNeNSvckfGScVOaBtEt"
        "g76Ik76rKF4fTdUVW0m5HEI9w2w6mZxgoxSsCX+dtF/w1FihJcRv/vWFmfmKKjrJr8wjOc5zIZ3Y"
        "c/UaZnlDT1aejDK6B10qTeyapuesgiCmT5RZvwNvZaLHVstry1OmsejIbPelLIDbiVCxIrcn6Ixl"
        "h1FlbHduyWDla8vO2nedvo6tiSv40zt+v8aAzYSvdP0KT7lUUdmQ1ye6Aqf8niNyBbZSk80UA6lX"
        "nf0dSho7URo0u4kCoZiqjphljDso7SOlS58pLxYzprtC0RQGcTdnry92+rqz8xff+AW93ccexbR1"
        "bQJcU4GnF0p7pVlM+1etNOEzpxRVd3vmNFyEdo8xj5d/Hl5lFWixOlVJURy6yAyGCjFMDDZIetFJ"
        "FKauUiULKY1noTHUDJ8jCh09vD4fr708qoqM1zXbBUYr3ktjHR5eYwNjg+Yd1ejaatEgrPQo5E1O"
        "kKrpqGJMeHWqb8FEsjPvuZaPYk5KBv2afHYtO6sOogwX44dklH6OA6u4MPyznVnnNJZ/hLAjfSHL"
        "cPtJiQVUTqhxi6aL2eTcZvqIFgKrJqHHLX3eysYzE8845Lk5ZplLWE3xUTHUVTXmKSoVhZZHehaV"
        "oMweUcgQATEFBOlyh6FCn9nhuoi1i9ShT8Xdj0eHaVowDHq6tdjzccv1SyyMa6wVI/gsptqu/5Xp"
        "dIl2TyX1E7oX7a5Fe6ttMeVvJlZ0E0GbVeU70946ORe0ZYndgaG4ltxCjWnZo9eM3NFWumZt5e1O"
        "svIq1LHtuxVusSwPpU/NKPpq9fNvbxuN7tg4OSHAH84SSR7qGFDyRbLP6PMYKM0kG46N0jYRzxDP"
        "SkP+Uf9gKI0o9vTLB1uwyuOFxyQf+zW0ZuUAarF7Fp2g29FiDr2DM/N/biOirXz4AibEotJX5OqS"
        "uFp0x5wqihkWBR1uPEuOUY25vop3JJdJTxKjRy/Q61DrnEvbKYQMHHFKYRzo8JIRaDKknMca3lgx"
        "RdtYSFda85utL55ULPxAOkKO4NoPgYhk4qdB3EsGr5BVVOC85ueJMHN4x0EWPnsySvt4M1EfszEs"
        "1djyMxvvoriMB5YZEiXylZgRKYWJScFMYmfQOiJ19hYstyFOsCIO3zdizhvofjiZO8Vo+eefuWPx"
        "VGorC9GmP5yE2LcNmtcfH7nKtBIcFm6C1M2mnZVXZ6Mu4ySr9GlG2phJJs1bmlHXtzYbO22UH/ni"
        "wyfAlwlGVKsrc1lUv0SuSd7GxTDbtBNMyryQ+geEynfDbIOeVwrZEC/NZJKCoeqUivh20cwpKV/m"
        "g+Gib9Qtplm001SagGekqjSSVJb0qDSjpPiZACjOdJrokpSSKk+k/pncI5Gccq6smWz+vJlzpM2c"
        "OLj582XKsc2TNNOZhLF2tjkD8XJzaDnamB6+MddwiQxCkQ/fYXufoyEzPQm6ISb3l3ef5GdrWJxf"
        "4xOvvbgf+8hWYOP1f/c7+Dx8AmV5e2tQ+CU+4USu4OMrdoKPpTsUzcvrlfo42Jv9TmlRzaJ9NbVD"
        "P7+7hOBjd+0s4Sb0Kor4ht/ELAFfClPdOYKvbKFwtjqrO6/YxI0e03RZtveG9jBbP8MMyfiO8r7e"
        "xrnDuCnRfYR1jMQ9BclzPn+KSTK0401ht11j3V/Go8Luhu2lpmcZXe9dRb0SFQtTLd9oVxnXdOCU"
        "eF7eoNEYSa7FNYWn5noaX8VajugEwUethd+5m53tbDHT32HaZDoBcqbf7wsj9olu9eyakdOuh8Sy"
        "uzhIEDQbLfGvsAusEQXR28i8havoVTHZQWP2jNqEqQB5rkP1L3egnuKdMd8YcSmda8xsXJrokiDD"
        "fva57ViliiSPfaSTKpV2mSVf1fvy9jadM1ZgRcF1bogqnd6UEfFyCt1EBQMF0SXkvnxsuz6pbVR8"
        "be8yi/bKwhY/MXnD1IxvBiC5Y7XFvDyFnPNaH9FET7TN347mnAHPNDx/quGzaJF0qbo+PSsdq1Vh"
        "ugXVdCT5dPspRurTfVZnaRJHMGO0kWG9MkE7lARVw7BOSmERoOtDMETLOJ92M7tdStC+Veteqfok"
        "Q8qbMOY++wpTa8nZt2A5gZ3U78GpyV2tmkNn5zGkSHHLtMUW4HwJ0+wdyse/YgF2yracTTv4dZF3"
        "pC1aMLVFJIXqdy+WuC9WiQJp/nyVd2IRnr0dSnIZTMNzZdz9HB4HroGQDFq3Mw/2dpL3bM1gQPbJ"
        "bJBPw2zLzueY7vgSDZI4P+tfdeidXKmrMEgFDtB7vm7YExzRa5jg76EEHkfks20sVqk+Wrb1imTG"
        "I45t9mSVVQZ0xcYg983npFpacvtZLC3f8PK2hg22Onq8lGYLOeKzInheebir2iimfgnxU1o+VYHa"
        "VDgqGSybAMcJl50n+NbwkiRTLP8iIdmBrErX20KUmycS2E3qYxgKxIue/uaEWZgJGSi8RakY5rFK"
        "F6OA5w/snWoyds3M2lyM35wJ6w5HGEEzAKSOsnM9Y3tpArwwRKe9ykEW+d0R7Pk434Le4g6AJ1BJ"
        "fDrJWtFPsEcpnFuIF7QAADjO6CrPDA4R5Lo6GAQiB9AQozH7ZOw6Rte6Eew6eAKInAZxbvSRNmML"
        "81qbFGGOfVljy2iR2WztCqOMtsQsLxUoSu/XTFIEdEOFTk8UaWFILnhkR95zyAvjBMaqZ5EZp55N"
        "aEzFqlpX9CTWhja6wBVWcsL6HYjOS6+aufal2pG3cfAw5+SWDh72tEzYd/M4bBR2H8kU8LgLQj53"
        "zXixxl66nhyp5clRMUfyyO5blbt21MS80sZQO0/zfNHAaT85xvt46fRI3aUTJGcXIBqbWNG/EuXE"
        "t5qYFcopv2rsQ230y1aZu7oaqFHIosvKOoCezQPzujWgRp0Rl1Tws0l11P3Zy1W9tCD+dMSFw0jE"
        "OALbr5GC4/7A1/jZfnuShqF8i5/1WySHq/T7YOmQvZTMXD3yM6B53JCun1EDjAOVz4KLIOqj+Asy"
        "FveOto+fdyp+8YMd5ubklFfcpVzucUN4S251+YJYxU89c/RKhLY5rNsO8awg3azRw5pFeV0CZZqv"
        "l3Anwxbc2N/b2lxH8f/bxvdMnARMKGsFYWttSdu7ewXKbJNlKjev+I5OgO3O9u5O++3W951Wu95u"
        "oRDPEV9lI7ueckLVN0prGb6NnVcrTLc7R3g+j+jCeWS2nCJFcS+6iHqCAZPjEK4SoA3mSax+CdEf"
        "c+ffjWOgmzXbys6vXeBsBzi2tbm92WYrS+o+CssV7q633qfm3JE+o3ebdqep0+4oR9SSzDvyHU8J"
        "1fxkB/A7FrXdSPi/FelbABERaz6pGWyBXCgHnGB78oixQ2DuMt1OSfn5s++UVZ47GU8RNFn73adO"
        "qp6JTRo6XL23PyNdU9tE+6veZq/M7/Z8G8H383o2f4SHMkd32+X55fx+y+Vb4lfuxjwBM76sJ/Od"
        "Oi/PaeX6VSVY+hvzPP6oFPKmTrmMbdyZM+0kF1oai3ajBTnllYycDyj3ClfyZJFYCJoqmApE45sP"
        "RkcdY+98ycHF9Ic6D7gCTbOuO4AJJQQVy0bZMIxBGPbZOkjCICqEP7H+n7ngHgGfBNQcpb7ja13k"
        "VZKRUlI8/lL5MvBEdvzhrbLZqSoHh8+n8U5RkGez45/dlHYKlJusT9U1jtuEg63W2867enOzvtNu"
        "UZiyGY0sru6rWdf11dQVfTV1LV8hGhle1FVnZGdV1LHRSNWtGWXQJcwYY3TMiFc27lzUNcWFAW4z"
        "1gWNMGkVDhvkJt09O/XBnBnqj8QNcw/sq+oeABmOkeYnKZ3GSDV2keSpzGxyZLgbMUdcMi3RfzMh"
        "Cb85z3+a87yhLri92/ydeskXeMmvxUveCZ+8M0f5gmcA8LHtm78Atkt/WJhW5GgpXj0hUmcggwGm"
        "g3H7AYyE7/Dg5CTqnvHEMdxjHPb7zX/gxRR27pPfnO7Zb073vznd/+Z0/4Wc7t0zqfAr+qRz6cf6"
        "FZElzFIIFPxiStNO3rXf/PVdRAfc2vn+N2/pkuq/eUv/Et7S07KZ6ab/5tySf/MmLnoT8/uY0CPr"
        "V+ZXfKeuxBMPCHN7E8+ZtKnES/hzuwX/xsHvzHH4Tp12P4+z8fSs2xPx/G/OTfgOjOVvG1t7jSaw"
        "2z7QplGqD97v9lqsQqrFhQx2aDekCyNz9r8u+hxHOhGI3dVP7sPJKOb3GTrHaNxpxjk/okvWKsNq"
        "yWGfTCYpbPWTDA74n3TuN25y+fYdoxZrDHhOVd/kosmA0u1c5ly+ndwLJrph8/UBymOXObAypMzI"
        "kJvhaeNyWPH+Aa+ihXbxQtq1iv+o+hDxceBpXi16PyCvw4PlQxmV+NL6ZuX0nzDye3T6vEd8Z9ln"
        "dGrlSyw0Ez4OEGUw+JIBIo764YDwOmJdL+SZyS/SIFK4g9o5eBiyzT02BKSqqpnlJdpiwvgUiYNy"
        "oUk+WyS/qVooeC/+w597j/7sW78eLvo59ESX1OYw9UiOccV3kJj99Z/+mW3sbtc3d2DBQcoEdkDO"
        "mTDK0bKfnWHyIDjO5kG/v0Dfu0maRqc3H/TATtJkwLmt0BcJHKqAdGImqHy7u92gW6UX0yTJvbHV"
        "kSMkQtQPPXYH8KwJsIvrWbCfy6l47DNfDIzPhDl6c8T2QDf5G2ek3mIyzMUyLgwD4CqLFnBvwuhM"
        "aPMMzyhvj894IQf4ROCzoWfD9NUF9ZoaHj7jNKiIoeXKOv6+qK+TQzQgzhqdLqoHpp/JMT312WsY"
        "5nHQPccNVoFtGFCEpNx+xPFvPiCHyoF0x2HKuiGcijw0quBKluIEDshdDnik9x58McYitFfP743v"
        "hA8hu9nceb17V05bZW50F8NsQSDiJ7lnzmRId6V97klEtHnjZ1IVktOpUhbisAx1IeKurTBE1YpQ"
        "GSpkcJWG4gTHVaDfhlfFPTVF3awwrABpJ2OTIZXomydDgj69W5kCy1U525t+us55cuFCsYnjhM5N"
        "752jUJ7aOWtmSlq9O9qnCYdlTFmZ0ECJwcKsTZgu8nfvJRTA4q0swY9XRPmz9ZNTx2nAHogEtIhT"
        "EZ2StM2b9K7HHmK33VIFIfr9CB4S0fNWedMo4tEVqRVv1at5AoTolrsPcASUjVx2/+mzZ1+X9P6n"
        "Wb0nIBO7bjZR+cntN7VZ3m3enSlXq/LlqNnWLI0vNccaZax0jQmLwaqgGzXbAKU3Ys0yKKktUCsx"
        "D1nbt1ZiqzE2UE2taGeYYASGucDOy06KejrKCGuWGi88xXUF8YxmWMBRs11DNwh6mGHox3v47f0e"
        "D6JZ1oePT5488eje08urDr37w9If8O2oB3PiLS88e/r08VNPjQKePX28hAV6aTI8DgM8BK7ADzw5"
        "DnrQJnz/GhCt9jUWQ57xJRw1DeY5xVPzCzHImeyxlDneFWv8BDvaXTHEu2KHv2Zm+EuwQpfVrCmK"
        "bjGZtdvyl59/LuEua5UzQaDh9SS2Aq9KmYrFUtYkBbeYyZRelvAR1UUNtfKT0b9y9gFvyphHCev4"
        "L8AGLO44TYD6+eep4tPPP/dK2epkkUnXcFmR5kQuIzL5UAkb4lxIsJc7i83B0x1r1vf2dptt1m7W"
        "X2+u38lZz/Igx/Ev5in5E8GI3n/UKS8Lu8B6hOH6DGY+TLMD73KBg1/gr6XDJunm+aPGj6Ogn1X4"
        "F2CWDRyquOa8Oi2TddFFt8W7MMk9+1pEqE3wT7edXqnoLZ3EV2UTqwfXyonDjJyo2dEQ40M2tm9r"
        "1RZOGS64PzS+bEB1bVM17pLK8C4p3mX7/prMSJAERfMo1rZ7aVRlTGql8HqYzI714PTeyXnV4/0w"
        "6rhXi5t1uF1RXA0G52Jem3sOu32SY36ExtvnxqjhAdaz+zHDpOQkCp7tvapny8k73Z00e/OmIDRD"
        "WESYiopgeWlcmW4EbBuhhMv6ei7LLHlwgIz4sJik0LUeF+xGZn/IcmSs+ZoVsvayxuzFXbO/YgGj"
        "22s7u99B52yL1mjIgaAh1kqqOMHYrbtrOtSafa6o6XPy6Fvbjblo6TjPVuW81uyoIeVrxmTPjS5r"
        "Zwfcqo8eFVwYBAq/4BfhaRQuuSO5LHJ5UuzyZ4heximYL3rZ/PKIg6hYCR8K0c32V7uO6o2n48Zm"
        "xUAremjQwkNR23IjMUyXKuR5icKiibMgEwUuquKgRTS0Ir1zhUWrwp83tMtkzCD35/+pmbN2e5y2"
        "h2dFl83LsVUwl3urRTlXnMwTyzniZH74eThXWdzFXbov3g2fuxU3c3nZx3CyIvP6eG7l8KpfO6cy"
        "MvUqXtT7jQ19OhtSE13GfEq4xa/PiaW1V6eT5ebOG/JTCC7CLmx+dLdDz5I4ibshW2/t3VEqiLN8"
        "0F8Pumeh8F1WLiw0vLft7S28yjPcC/CaVc3KbD5GBO0k88PLKMsz0oLKShNOaUDmsjDuVbzXUfcs"
        "Cu2bYEwyqfp3ICEeVlnJQ3SvdhSxut+WwwqpxQAAev0X4eimkY/RbFfN4kpntNjp7OzurDc6ncVT"
        "LpXwwlowwRiAioeVPDFa/FzEN1XBxDk+Ow6q8br3xqZeG63BXwEBgh9b1NALOISBcX9SYAM77cbO"
        "BkwJNyNHcQ/oKO+jsb7QkG5CUjRs5VZNKH37HK2IIfCfW7UyGThBB+ZbqcDW1a/wuuDL3FLz4/3J"
        "tL0r3kGj2dxtHkJ34IEv/N9o4ucjC1yXHmL2OpNCcPogvWegogcbLRidnuWNy244xC2HMxBir9we"
        "7e+s1/ffvG1Tp1SXAJ4N7iyIe/2w1wwFrcDS5eDe1nc2thobBK96R3RrHVaE/XH31ae7O2gShJnF"
        "1tNEutAB4L/+yz/Cf/Y2DPr5GYOd2z1nG6/wwnEUP9G3+PFShvgDg4ZVjkToLbp3bV+1/rTFummQ"
        "nVUFHIAJgjvZSUDwrQiB3fCPI4etY+0qzdtdx2Y5K4YDyWPUo1alQ4voIBIgQJhT7FF8kiNZyzB6"
        "2ezp8hKjm7ehs6NhmPL4dO4DnYbHSZJ/ZDfxdb3fb2VnzVGfjD+8o8+WdE+7MKt+BvPXG6EK9qvF"
        "p+wr/s9TBxdh7IJBGZ1+Sn2mEEcMFsC0pimch3qhIY8mmG69d8xels8bW3UjYe4n55JNGHZkW5fD"
        "vcR701IGmgL69EtmjeCCbxiJmdqd0dDcpai5cxt2w+X13eu4Bcyr16nmzYdVhqkSZIfGrIJXsuNN"
        "7FUeOkp3c8JE+r5fvFS9cP+ovna0TNCd6yZa5yp5B8YDU4K0k2phQEWS8uA2/hGmOqDNWoO9CoSc"
        "vxOf4WUvzIOob4jMMi3aUs2r77d3O42/29tsmhfcGi7NKHo+EB2uuReMKyXuqpFBCvg/EOVVr4Ez"
        "LzYUbH/MMAqD88bVoqpIR2LpJVYh8WXr+/B6QvExU5G9eOeqWH38qJymKTltAa/Fbfa39b8vIjG/"
        "M0Vnxy1F6q5A6nWZmfeW0TGFQ54ZMKIbX3Kwzr6wxZl90ZfZ824XNK+4Naa7BxNNvSidcNHd76L8"
        "jAK2puReMrIv8cOdcaeyb0V68rtT8K/Oy9M105EpiJJyuPnMnMAtuuGmmL9M/NxNGrM7yOqk8zpZ"
        "w3mxRKhoDGFt2c71dDQRNd31KaYnwRCJN8eoAur6xqjYIqssL608+Ur9KuQRof69OZbKoNcwS3nF"
        "6buTQkQ09mJNVeYBkxPC7PQ+KYulm3sfWdDXlmtzbyw5Vnf3iNhEnRXnn/4Ze/jjiPOnrsmfHl7z"
        "QasEqyvV8ZtXiw+vxQzAl6rJqXTOEvFBy0G8WZ0YmD/+Vf3XfW6GMB1/yUO2qnssIkX6oYgbFfdF"
        "iVmElcLwgDDuJmko5zOz6Y1iw7eiOGXJEW2K8VlpwqcmN9TpDcvoQmrRBf7ExvglOyOigvq2/g4V"
        "I+auh51ZcZoBfrm89PXjr58s/x6IQCmpIdGuuDTTiE16F8QmnUhsJu9avX0U5hVkynn2LImbUmqP"
        "BiCP9KIgF2Kn6gePnJHZu9q7+y0S/CV1wmU7yfB4q7sFRxi87xmTa/0duobAQQf9RPyqMyMH6UeK"
        "OnbSQFfKKZFpXaaSlkg7vzShHltzvuKz7SDlGdPMO4v7o2hhQClouslgENoNsgrRnNBOsgbLECej"
        "izAYXar7F2YJcXasojOqCQcIB6aV9RiNen/a323XO6+2dte/NQR8ZgUt8pt7jDlXYn1pynfG4yMx"
        "g4aD74+rZimdaEPgv/lSzIkc36rCDiFW6hXiFsgZm1Qf+Ow9KdgB7Tp4M1l07SajIUmuR458bKul"
        "XT0Obz0ktdOqpRoSgXClR/0ltlR+0NencVQlFE7jhWOiedSE6YjiDuYGHAzVpu0HWS6fwQmF4q5b"
        "+68qdFSp4fmy0YRjIVuGV99XH1Qdt7ux0qnscGTmtwmsYoSeQG/OB1Tea9ogqB6/+TcYJKW9DuIu"
        "zDIqVND1L2dB2j2jc0G1ODNPodLyR8zMr8laczcpz+dNeq7sK/bGkKhprRvuAnu57DTl8qwqcGAa"
        "ygtNa2qmtZ+2AUq69sfkmHJEDoIUugGTDTiRwhJzIe8RP01yamoov86gWUyTXr2rSLGNm/+xXW82"
        "628an+44SBhr606t0GPyUjSs4GYkJ73D4InHSzIxOppJSInaze3kNcRa8W1EuWHgzzdr7DH8ffSo"
        "avg1aCq58eqQtWHzBZTkAxNwKt3sw+tovPjYUHyZLfJNgyiy8UpuJbrpS5apsuM0DM71G+gKeyzV"
        "oLgLxZ01PCswYEs7GoSwnJWUq21F8t970iSvAdvjkOj3ut6ubx2yzcEwybIIL3CA0WSh6nWKlIfr"
        "mYNhevPvGXvMcjnyzPf0IMvAboXSYiAxE7l9EPcY5/+4gxALU46Q6IYCeyC+QDBA2p4uPfbUePgU"
        "4NZIQx4W2UYdtMqcYRkG3gdpDN0AqW2huQ9niEOtssbclb0oGyYxDnfVNUBAQ8Oh8KuuIBIBd19e"
        "+dpfgn8ol5kE1NqG7lTQw7/+67/89V//9y/+/3+Wdebor//6f8CjbzffvN3eZ3v1ncYWu1ihNUCv"
        "HMBcHO5YkEsofFQ+ov/rlxjR/1M6IkaH/rM8H64uLi7RGi2tinFwO2LZGKZXk6LchJobr0i5oDb1"
        "S+aJLzcfAKH/7//TY2g5azYb+034+j+9cek0CrxWYciFjTrF8GEnkXmHnuZCEivfDHJTvltp1r9f"
        "ALH1+511xXLEvsSMGMWtIFsaRKeYOpi3sifUgTNaW29+v9fePRR1SYifp6mJmXFKG9lutOsm90SG"
        "MVcz0QBxXjeTtZON49ltLWxuI5aoJjkYoGYf8qC0NcPgJy3d9wQjM9sqs9oKGjpjnRCq4nuXUV5Z"
        "FpbZ/x9nrrOB"
    )},
    'admin.html': {"sha256": "540e6ed2a397bd394010066df1bc89ce3d1502935746f4911670517f7f536f27", "size": 96564, "b64": (
        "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"
        "aB0+4e5S/N2PBu76jf8fuvYpag=="
    )},
    'reseller.html': {"sha256": "04feb72303c31f9a9c47432b928a24269cbfc1213b6fefdf02c03bac36f2d353", "size": 67540, "b64": (
        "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"
        "BZDzQLPzo3X4hBYt/NsHCXP90v8HnLoHfA=="
    )},
    'schema.sql': {"sha256": "4b58361073d04178cf7bceddbec2e08353e9e02b9170ab78e9fc424aa8e47c63", "size": 4218, "b64": (
        "eJzFV11O40gQfs8pSrzgSMkKGBiNhp0HkzSMZxzDOPYKtFpZjd0kLfyHux3I2x5iL8FcIzfZk2y1"
        "nR/HBJIAmo14wN1V1VVffVVd3W7Dlzf8Gu02fDfOvvZcuNAtYsLoANpwQgWDAP+SOJ48MqGkXEEH"
        "7DNEY3EXQjuHLEkktFP4HYQ/ZBH9DdeV3Ju86dhEdwh0dUc/0fsEjFOwzh0gl0bf6cMtHwyj3Etp"
        "zELofNVtveMQG/rEgVzefIquD6FzbprKwvTby2PuJwHzfH7ccNFg1cRxY3YenmbWD6NBxGMBWgPw"
        "xwMwLAd01zn3DAu1egQ/L2yjp9tX8J1ctQqxXLAsphGDP3Rb+acd7TULm5ZrmuBaxg+XlJIpFeI+"
        "yYK55MHR0UK0lPEzRiULPCrBMXqk7+i9C+iSU901Hei4to0+ePOdUiekQnphMuBxRUeZbDRfDjdj"
        "goUhy/7XiJFGPJwL7O/tNcv1iD546iRR+DSDYH9v7kOwYnu6G1BJvZBHXHqDa9zsYAQm2m4dNOui"
        "d3mCstdh4t+yAPGzrtCetv9EjoZhco9nyjxGGglwyOXi2CIaAKyEb/1zC2iW0TGwh8/w584oZELs"
        "tHaEGLajPJR85y/49+9/Sqy+gExyATSXScbF5FGUiDykHFOzzIFl0Dju+pKP2CqP95epdD1WEL2e"
        "XqfnNjHOLJV/0BZGm2CTU4IKHTIrHI0HTcD4u8QkSDlVo5vQ0A85i+WvJeHUSM4Xyx8+TldnZeGV"
        "rpSLZd49OU4XR37Ye0Lm90ndpqTcgudxIllB2nciQgWkJSbMe0qNDB2939G7ZB0XcnXjeELSbflQ"
        "kmgpZSvzmKdhQhV/JRNwYpyt6h7JfbxWKGM+cmpjBNfFXVCCy7Hq41tGjqpJVhKTWG5P2y2Kcbe1"
        "O4sf/xVjIVm0W6drqTo958kWT+KlvlyTkDQbMLlcEUez7j3drCIfMImdXlRIyFOPBgG6KeYGDmel"
        "uR1B18EbJbEchmNPYl2FW+I7ZjRbAVBhcsV6cYRX0uwZ7pQiM5o9I5SnwRYAqEpzL7oq/meqt2yJ"
        "RfGOI9BUVK0yiOY69IrZAh1BCqXb1uXqHNfJNjO9dNWXe9MuiFOdxDlhecCpzD9TE5t3M8PqkkuM"
        "4sHjKWgLN9eiIVAIS2NLHET1pjl45qqivp9gnC8W89MaLnVWVnHGblBx6A2pGBbTs/bxsG7gpSrc"
        "4D7L2Ci5rfO0up2G1J+PIfW0FXPcM6qvuaMWWZ3iAloV1FYFrmZdYwqWutsWqJV0wMnOLFOBtwOX"
        "MPkpM4YOTh4njzhgZBAyfBJlHAkY7OIkhPUd0qKB0hHzIY+x0qR6XalhhOE3v8uZsmox+Kb3dAOL"
        "jHLcypRQkS1lNZg83uBwiPc80g2PUM8aEEme+azx5ncX6veMM1t3DOwdKRqFquMCc8/xM1ZXoIaO"
        "+EkU4Q2LHgqOzWmQ0YA138MJ3VQPurLSFi8SvdtVDzu3Z9XKb6OZ57hueDZj/mqz6ye5JzY3wGDt"
        "Y+Q1Rjdx9T/Xmba7"
    )},
    'auto-clean.sh': {"sha256": "5e674b8a16556391d70d29f71eee01e169632c807f0f136dddb700158bc36c56", "size": 42704, "b64": (
        "eJztfdtWG0my6DtfkV3ILalBQuBL90CL2WCwzW4bGMB9GUxrFaoCqi2V1HXBdmP22k/nA87aH3Ae"
        "x+fh/AR/Ml9yIiIvlZmVJQlM9+y9VmumjVSVGRkZGfeMypr/Yuk0ipdO/fRibp51Z/5A4408G7X6"
        "g9CP2QLrjwaDsJ+FLEv8s6gPV37NR5nPAj/zoe33Kwf+h0X2953v93cX2Y8J/njxIc3CJPLZl+zw"
        "8MXtRk/DjLXCfMTG0Tg886PB3NzLvaff9Z7tvNzuekvZcLzkK/Tag1H/rTcXvg/7bKXTWfdqqq03"
        "d4Y3WSvGO+zjR3bFwv7FiHnHtQbgHrL6woOfWg+GrQcBe/Bi9cGr1QeH9eaJPvkg/MVnYQwkyJOU"
        "/fM//4v5p34cjGJvjYXvo4x11tg14vdconfpJ0uD0bmJ4rk3d7S3tfFTVwysxm3OHR02moBYJT4I"
        "v3923huHyTBtNK9Y/+I8GbO30fnFMG+N/TgcMK+27LGV9aUgvFyK88EA55olebgGjYejgHWePOlM"
        "aAQTmGf//K//hP+zp6P4LDpnHG5jkAMFxnmUsnYYXzZFo/v9/9z+xu72y9727vdAvdE4W9KntoTj"
        "eqLJ64OXXe8iy8arS0vLK1+3O/C/5dWHnU7HmzvY3t87OOodbj892D7qeh7MaC8JkhDwZ+MkGiUR"
        "0HeVpsHWWTsJx6Mk66VhPwFuWyfOBtZuCVZvg8REZ+z4mLXOgHAKQ4+dnKyx7CKM5xh8emNY0HOA"
        "xeo/4/DdOis+RjeD7qyfA4cHXQC+wnAR4Aere3W5Ik0OPC2Am7Orfz5wnFkMUHpjnBL78ks2icS1"
        "q9742jM7prKjRXm8M3cWSfL9Bm2NFjYJk9S57MYCFUPjakAX99i1xrf8bvM2CGR9QCDM+gKBpTIr"
        "8OE1foA+FhS+YCvFiqmlEq1da4SrQqukr4xJ5JVqKq9wtGCm8P/KmWJfpfa2Dw5OTEgsirNklF/6"
        "p4NQqrRlp0Z49eHwby//II2wtdl7sXcI01QsCLjBRZIx7+HDzhP+e3fjFahcvm49YhwP+74+3D7o"
        "Pd3bfQZ6gPfbODyUF2aRazm+Wk15of4Zks3XoJhRUw5Fs9KH0lTJ5wxFdFKjEK30UejC549iUF+N"
        "ViyBPiRe/awhCzExVtUgHlz9Ye9gi0Tv7mOATM29+glYvrf3XbeDTNMfDYdg+lnrkg0/pL8O2Jca"
        "RJAyKbT67C2+Aii8a+uC2iFPeay1Tz9w1eFHbkNojfltOVuPvVGKohUyD5qy2pVY0Os1Y6aWhlIT"
        "WtZUB2HU+zUPkw/oidCde8Zyl7VSThnE0SO0LW9kDlSOcs6ODsELm91j7HY9tr7O0PV7Ljw/E9RW"
        "eArrHYdZNvrgn4fVLq0H2FqQCkW4dfMpyMeDqO9n0Shmlyvg6QIg1I7tX1K4cp8qMAhhrB6NoVYF"
        "vFl/wMAZBP1/BV73xk9E6p3nqy0yYNR6ScOosNlfcIUHfaVRALOaJ7EGF/zqNfwHpGn4NguH46Z2"
        "8zQ8G4Ez5Z+BV0+X+QVo+8uvrH7cjuLTUR4H6fEJiFMaIm0b7XEyykZAaVify0GYgtUeJcy4OsSr"
        "TejSBqc/i+LztN0fRGGcpWxpiRGwQRifZxf4zQ8CvNqpy4lo7MNxRVzoi8KHfeyyoT9uKF4EEbwF"
        "YijvZdQMmaLhSk1g2IbRBD8JrGk/ZG2Yl5+yWt/RBD9XXhqGcS8KUm8VaLDI+O9wCKGQupSEaT7I"
        "6Nf1mhMMzVRCAvJFcRC+b9T67ShoNtkXXUaKa5Q4O8MHm9KYqi1SQ4DkyOhQ6UoBuOkEi5Rjbeet"
        "cJCGVaiwYh4LXXZMcwCOmNJc4Ag9GkALNRvC4Vj+PKGBkdXCOGhOgskpLhA4cc8hDkrXibt5X+Ne"
        "QSBCoK06NxV/oyICgTT1JDaB6QCrg4hmH2QTzRatrH+5bCl+ktt/mbDacyimPryUt/mU15gKdcUV"
        "Q3AbUg+t8xmxZnOtLI2m7j/e2t56vd8idXnCao2GANHiIIBjg1F+OhjFjbTJ0nwMweLw5hP+aNRE"
        "03/+r//Narx1ydDoA6eY9Bj2swFIepr5SSZshCPoVv3AAEseUNeSIdfWSBhpqK91izB3q4SKI8Uy"
        "z77fONjZ2Hy5fciev9zb3MAvt03UOOBu/tDb2jmQWZDoVMZUmDN5FwUZhFLkM4hciRZ15WmYpO1B"
        "lEKwN3wbROCRjYEEHKB3uwlDY4hujnb2dlkHYv6nlq1vrfP0xu1gzqUgoD1Y1iy1DDJa2i76M9o1"
        "YIAx/cQvIHj9PBmgE9RqDf33rSwahmy5w1o/sn1wrmCeVyr8vl7yx9ESD39lLGo4Uy+YByFZBnLX"
        "OvowDleZP1ZOyRLiYrd+3+LQWjyYXgVv0YgBr40OAWLDnQdDZg3OtUTs6GDj2bOdpydI2toVTnkV"
        "4vgUcy84dJyG1yXB0UPMjt+mvCEl2ISfjdma93gNyMGI7OSi3trJglGejZKhnyE2KZAhCvlYK0/a"
        "72GMfz/c24U2V/AfRCU4EBpV+gWmmHmxPwzhiocMur6+ztn10V/gq1gc+IZeYfzWA7N86Q9yar68"
        "8vDRY49dL94OUjB6F5dgPfn6m790ABaBOoF/8dvu3tE2oA+qmkktnPpxyriRG+XMvwz74pcXhGc+"
        "ugvgA7Pzm0/xzT8S6AFQxCoRfeFHwhA5WgboBn0y8ItD1r/w6Q+Nw/woY3ksQHepB06tPSec6h4u"
        "W0/MyZKV0whF5epH9F03d3bBcc1TzJfCPcpVY9drXZBg9VWHjf2d1VaRlVrudL55bLi474HDAIrD"
        "xdWCN7CBX5oK+aowxSZf/0g2Azr4pynOnOgyHI/SNDod8NSinyDBcBWIhpX2QcMFOF9TFP47+jUP"
        "qgEEJ8xgTZNwCH9pZUdg40NMPd/8H9Bl/ji5+UfKkMg52KXGzadLTGsiKmjDwha1hwiHW1iADapH"
        "kMQSoxZog+QSnAKvBnc8Nbot8hreMscEYEuZJZNiG3k/jzlX2QRZExDXJBnm2b6kIcki51ug+SoL"
        "3wMTRTDRPI4A6yEugaK0kiNPgNk5j8FYJxqzNwTDAtU+taIYug0GN5+4mEiuZXAvFB5JEPYHProG"
        "GwwsLYQN3UbpBgqovEX33l1EgPnOs8Nu/WMdJucDkyWMQJMAr0EXI7GHJCRVIGgI8Ro4UyBeMIc4"
        "JIlM30ZjcII4gG5HdVeqDPsXmuRo47lLHemuEwwsR+3+B/sZO75Zx/81jn9+s36y0OS/BAxxKx9/"
        "xOk2EVqtnO8smBhYDoV0c+PwRe9g+9XG0dMXx8snoPPBjpdurJxcm24T4QYgALWutnomdYwe82xb"
        "sgbQXi2lSEzCJYDGGmdEq1VGPmxPturleRR807Tghe9XGbm9vW/+kuejXuA/PvXDJ0/I96NLjmkj"
        "SOOyJDSfDND52G/9drLQa7QXmr3jTusvfuvs5Oqb6wpi4gdhOmlpuriuYEl0pcFhSmfA7ad+/+0q"
        "y7MIHCsuYkgZ1BKD0AxHhB9qThD4D3EhNlxtdVzrBivM1y0fY/KELxqXnmOvhih5J6CEGuAXWFcR"
        "IPRYwFHAkZ8AGplQ8oOUPxt46TqBLwEX0wxGIGnfsm8bXH1xlfYRtQ7Ibr2NCub45K9adET8JUNb"
        "uO694deaH+EL0QejHa/jNb26GerYjmL9yuOWYvW4DugkaSazcSNhfaMYwhSB2NUXgmr/dnINs/xC"
        "TfPfULwoc1nH/72J64gtuDeslTcNnSN4dYwrKYARiYhCIKJkkBVc7ZaCAATOx0DLIMbl6AA9nZIJ"
        "i1ajCbFW+Cs04wuGk17oeosFOHHl6o0nZfKNt/qGr9sbbxEujwcjP+idfsjCFG7V8jFcJM/IuBzE"
        "Go6ckh21unPaSCg92haOhaQliE6Dth1fjoT5bLfblUa+CBHgNrni5eCu2mDK+ISYoHF58ymJzqLw"
        "N/LAdDcP6K78r64koTsypcBR87NP23y33na0eZyqXIS7ZzJd3jYf8TF4240M95n8nGVg2sMmWyWP"
        "dmfrR/j3cOfv24gyZojp8kP4b+XJSvsvD7/bhKXjOQuwbml64XSZqdMj+G+58037yePJnbiJnJuH"
        "Ti9VYAgBMJrfNGRA5wh9ZHI50C3mc2gEo7ejIByOWsEIpBWDKvb4UWcZjMTKSrMNwJ4CTeWMQcWA"
        "jMT+zf/LyKrjGsrlSmmwKA6iyyjIgUEs2HPkC5yhq00ueh1c8QvE6kxEes1F4AN0XgC7LMpItfNZ"
        "AOEHdTFzCGhw+3Ke3Xz6NY+I+jQl+A9sZzbKC6w4Rn4fhkgJb9B7N59Sdhn5rA9tc7gywCnuj/KE"
        "28rWmZ9mQZwual5ZOhIU41zMg4QAPS6NhZtFrECcNzlY4JluV7RAnV3hAu/iiBeezBgvzLPvhfwl"
        "XP7qAIzIPRJpuhSC+SwejK2NJdqIav2KqhtwmZ//ahX19IQYQySmEHwMKxpEKQxB4UUKdObO+d1j"
        "iluGFBPChnLEcC8Bg5z+HSMG7uNxfQLT9EiXcFVCW02iw9NRDJhnEY/UMuBJ/BvGjIwJa2wusu/g"
        "v1fw3/NN7i2Ay0g3FU8W9OVu0XKxEFLpAQJSY3kYgntSFfFfjx+1Ox15p73y8NVm2UcH2Nx1bKC/"
        "eLLwpv1X+vJVs3H83avnRyd/3WxO9MXjfOj2xSGIyqY7430/xc05bOyBfio5mZtNxvx3b5m3uf18"
        "Z5ddjZMozs7YG+9BALab1WB4GGutvCXxHfSc0pF9Bbp75ZG7/6sZ+z/65vHXT9wgns8I4uuHXz9a"
        "/qYKka+aUoY7pfth6veNvL4jMd3RnRZdeOfZRr+fD/MBsLZmkaQqb5C65qoa9/hAEeWpvkcHqr6H"
        "xrDboa/g8XWq4JL6ttX0vQTBKgIG+2rGvpqQ2MZ9FvNeFhUcQYRZx6vp2O+HqycnX3Gx0a4s2JKk"
        "5Mho1IZ1nSBWafRbCK6dOzajeHy6bAmrhlpljf8BPSv1DExIjuEJqhaUM/jAcBTMuMmK9CF2moGw"
        "1cGo4qgaoWiFoLcZTKQkJg8FHOsYCEyxya1F4gP3ElDNT8x+OJH9D3b7FEg18kU64DPSIPi5r5Ca"
        "c1SzvAl7f4G1cwgti2BE2t9+K9yA2cJhobaOCiVoOt4QsIwG4GhiBoj82d29XeULs6gfyQx2mGYC"
        "VnDz6RdweMj7uflEzFQu9GONwjuKzzJiym/zKFhvos2GPgKYdF7xvoDCGu089c/DRaGhKckooSGw"
        "Zpu9rPtxHxxgEZ3OF+471pMgSikwOnwXPdH77yu/Hv2jlXDpITo9Udq2iGRq9D8TCv9tEwrC4f39"
        "Mgq6Ry14Z6bcQL9NkraqthcCjBbQb0i1zCrGABEwpajWVRu7k1IGPMiu6oly5wsHBV1yLD1KeVqe"
        "B458D3hJ7TORnAFMrcIeQAxoV0rbJwCkB/iQgkI9gP4Yz4VEegyH6vQ1BEhiR9gh2Mr/n2dbO4e4"
        "Zb5FNGJ8UzWKz4lsoGmYn0LINkG5DG8+AUJjUA8RLGmchc22gAyagVPAJ3XBp4iRfInMcR1HGg/Q"
        "FaS0Lo6HEfkgFHPgEGHZIZis8x2iBEP9zN4k4jstZUQ5UjzoYh1NYc+wdV80nqEUoGh8uL17xJuL"
        "Hf8l3G+zq9fU+I6AXasZkMBmMzbswk97+CQLyPqEDR21ydDD2g7npo5sUrl1Mc9ek20guuu2oTA0"
        "FKojX2Hqxc1HGrgGZ3GEEL73+1mT7J7YREpCPkRCKRzOUm1LifdgzDX6F6x9BBPNjXnYsX1pRqD/"
        "cHBce3xEJs7I2oBo8cWm9FOvdoUDXPeABT1j69VRqISf0ihYi2sZH5zMGaxTwTBgiwTe13yunr5A"
        "goNUv9IaWQMU4lhUdGnXsKLDz0yAzgInGtqraV1FxEIhSa2KU8BAal2cRlJjg5e0EeZzBYdpS8xQ"
        "IGuhevsAirRQcOYsUcgEFaXQGHQshLDoM/BTfCwjzrR9SVlPL+FJ6hZtJb2KFpPIpfq5iKUjoBFh"
        "a5K2t+ZAYkP+rU7lVgFa92uhFRezbyevwqGfX4bnfhJgZsq3l8Cy1iZHrOuUsVnxwh+cEa4ciyW2"
        "omPH24xAiBKtUYt6Ybt7c6YKtnC6VFc44LXTrboi7K4rfCv8KBW8XOXUgIk9YUozsQWdHiLnA7N9"
        "tQkePJJ1ldmLazZz75aIXUHd0MzZbh/+FF6fxJoIujzV8aMp/H5uH4HnTl88Ak7EXRYVP83kAAZt"
        "9nprn/09uhzjU5/qEc5VNgxTdAhl8igik4ObCdxG0T7I1H2h/SSC6Gccil2fFnuKPl7C3cwi7BoN"
        "h2j7ygM0MABKbv5xDsJ9Phid+uTxJHx7vylgvhQ1AdL3E2GqVAu6jpQpb95xC0xYEp3mgJBzr6TY"
        "JilvkWBcGbLhaMhrqhAcrvMHgCUVLxHNUdlHO1D7cCEFMnPKw6fLisesyNP6De/olf1o+rE8a5U9"
        "fvLka1y3pig0o49auy4++trprD7Gf1lDtPs9Htr6b/j/ubkeum894KWe8E6sHSaRtxOp/MmuTK3k"
        "E6ntntE+q3NGe/Pdm2CheDqqwyVsJ4YQ35c1GAa7SzYPQqb8cpTChj8eh1itRNsiYT7gYX9zLgJY"
        "vTwY92RXNSVrcwwbtmSjFp8Fuo/a9ImtesiPXQ/5yHrQsYL1SopO+JK/jdfwHzBD4w/ZxSh+yFp9"
        "5mG9HEgv9gSvuYt/22gfGqNxGDfq7jHqWNhN6flG0D4Ps0Yd1yWM64v1VUS03mwPUF7HjfoqtK32"
        "JrwaYOTyIvSpUxupEh2qFdbjhISUP+MOa5VRPTFW0hZwyiWupZ3ENJJ5qEhyxM0nSfOJ3IcLzoeC"
        "sO7Lyge8tIBIOs0IFovxp0G9RWNw5GdqfSG00KzQVXscwOiRIP/rzaN4DAEt9mIB8ZdnLYUahPwF"
        "T5+pR658OM4mDwFI4Bg4RHq7ISjQmWWI0ixIWbe4smauATSS3nUas49hz8MlFk/Lqkzj7XI9LOhD"
        "0sk4kO5D2g+5cax6poIuqXN8SERraYI3PdH7G0AmiXAMd+HCveU+yk9ClPMbM5kX0Dzxzad+mKaY"
        "M+cqxzYkt06XFM2zUeB/oN/0rTjm4llTIim8zKPEp4QU93VUvl3LivGkn2YX6MnMFmIScgMU5Fga"
        "ghORz5+LMYpMFOXjUvSDsWCdV283sMjzwO+/3Q2ToMnWsIAGs4bg9vfRZ+xf+MMxqwOQoC4A0tNt"
        "IqM3QBcv40XfWCNEyC3y5JsokKdsu8jyoVfapTbtksWluYgkmnuOpSMHtI4e2q9WwEo5uCrLzPvi"
        "vDAjr26alyeYbVh322zr+KCx5raaWgX5cJw20ozbbaLm4tV107bS6CNZGHhX11r0i9sXwzPcvChN"
        "dOkrIwEnbD3RaXhGyQdXskojCFUDwx9aJfwLKwp/Ev8d/EvM8luPQgijM+8GhDr1oQ3pSxyvaTXi"
        "Sy+eSW9tM+9nfsUT6Jke5AUlGJfNZ9Id1bACLt+4I8JNnCifk4kFXvgcJOjxdg544tjz7CnG3XRo"
        "Dgm0kle+4kJmuCCxRiH6i1jzdAki6efvwZc5HY2y1KYur06qYtVhwalpo16XfCpZDK5IXsX/hpxH"
        "xZzqix2bSwtH3rkiVNhk+ZbI1oRkx0LcypnpTKuSbxxb8DOI00QCTnqsZiZtSh+nQ6yh7syuEe4O"
        "PIUwUIKJS0lLyom1AUwNRLpMZctk905V00mbgALnmXJX+KnMXwn6uLJXHXfeSqB3bW3Ui+zVmitt"
        "hZ+ym9SiNWoNw8w/YTWhfRZqGgWqslhXRO7ryc+dzrNNUEhYDsP8Sz/uY8a3Mbz5v6Cg0v7Fzaeh"
        "r2qI/TxLyEPgj0SCj9B04C5Ze/1WfFZ6tlVtm8pYpOQFqDzFvzxXMCWTwLHn/kX2fpprsYquRQZK"
        "DlckT8H5oi2fgahsmec+Qspg7kNQjLgwDW4jpO/dpOpsLKHOkz7fitWzT7pLcfGhl58JZ0J2X1KY"
        "lhwJak4lqbO5EGJ7gUsMa1Cc0sWcGOjrJu6iSsFhDYovulgzQPdSqm4A9sO0mAQnvO886SEiY/kt"
        "KAZU90DdOEOFciTUtDsHsd7ZFG1HkFPagFA4OHdrFIKdin5BPKEf4NZxkoPUa0GZhaKDkcgXWzex"
        "PxZYqLjBmBdPkcL9Nja1d3FkdyrWmNA9iJ3dx0l4KWmgfhgTU1tCCk9px7S+aldIa1SVyTGgBbEN"
        "jVbchIaNJu0yFYi4VkufYlVP9zob9HDtPIkFVt815jc4YL2rYSHsowbA4peW1Rgk3GisWjoGAxbT"
        "BiOGMwYj6uqtW1ZjfTBsXBZrc/7FXpXidq2/we/z7GDj6OhgY3/j+TbbeH2092rjaOdvr7ctyLjd"
        "fRkmHxB4sWD81AiODZizjvvECBnEZsDxqM9NGPjBYCSlYESLv02J+YosYikwMdh3cnCiieflGvxX"
        "cPTZBIdODACtLl3caM4KyW5cAcKnl7YXpwy3idU5yZXGCcAGJrBmqRwV2vJuQH3h4lQsAn70Razx"
        "fqU2DvdKrsGJziqrODAhKxAwfayJHpVZx2jv3WrWYd3UXhUtUU+sm5rJ4t7w7Az8segy1ETbFA+N"
        "NOX9X6M7yp9Lt5Sb0jDW0DCUBU0fbiLxDS3DDDUgJoMtyirQQtidRy/4SUdvmkz7vCH5NrKQXYNm"
        "OUWVBb7TaoIokA3fj8FTcioA/MxcJmR18mocsEdb05Rfm6mrPvWFbkMbuKw/1M43J0SVLBRUq13N"
        "6/CpmpTHZjPnpuRHd6u5O710GdFTicZ+q6rsSMvec/lEKeUaD8/IQcZ/gIz4hxztUgdU8Lz5jAkn"
        "bYUkC03JPcmPxKEiRSQA3TpBoyFEQLR0kRTRWdHLzRwXx8g9GqerMRX8fU8ToYwTH4KynsWPz5QF"
        "nGSFHNjM79Aq8WnXIQAO0xefViuoAlx64Seh1Pq2Ol5CII5Kfr2rcM9svT1DV+onx0dfQMAzPDBF"
        "jJGm88gVurJp4FXKSWXhnuFETajiKwOj+h7LUZMfKZalij/eadb6PQukquVzeVqT0JGjiqIkSWnX"
        "6uBHLxLjrkOBaHldCoq4Cvoq6WtW95WBuSr9XCT+7Ko/B5FnrgCsRh8n2rMq/apq/PQPPpyguk4u"
        "+pu8ZEVFX8VEZ85pys9da/OkgFfU50mhtxOd8jMt4WmSoMI5tIr3NBLbuU8KKbQKvplq9/SPS4tb"
        "X6Vev5fKPtoI1yr7eMnXPdf30SDO+j64M6G+zwSjzsIL1BP7gSzscyHsOtLL/ez+nPuxqHt7VMK1"
        "7X7nYwGXAa/vw0SdpmC+0OIWIPsXYf9tj3qrGgDBRPKw5RmfC/rb672jjRNxzDqeBICFF+KgMazq"
        "5xhGdMjVLCcCOEuZjDkjCxBUZykq9e6d4hs0aPUdz8FLiab6CYbnKsG3FU/sfXu1h3aUS0cXk3P9"
        "3jqpGPyGaacUF2AqTiouaI8ZOuX8ZsnoFz+uCO7wxJ+Wn5wz88GHuqVTSucJwzj62ahyDKeT5zwd"
        "GIGoo1dBGt6NkgAPGKrl/NBhdfJuLS/ZqeLAWMdZsUA0+1RVMl7Wuap0VIN9zmhJBxkkivBoSFxl"
        "T1wIh7cmWqN8omzpnNkBP2f2brSMOBXhj0XGcPjH0lGzOeVzYd9POhb2Whc98wRw/EyUPZfAzXpW"
        "+D2J4J34xSlgdzx4+y7s8Luywm3PBTYYAIwpLD99rqhg4h3Ez5Ne+WP0pk1bF/twvjkzipC0B/lY"
        "37ija2oLEo0TBj16xl3rIq7bxzYI/lKZki+KE3N+Bj/2+qPH71a/xAA/RqmXnjQa5bwIy7Uvu8g2"
        "fjjEQ6dMSPKcPPJFuN8hM0tkeIH/oyQUD1gKRR2IYQK78AWPaWpzai2yNEI7Dv2QFljYzR8FQP8H"
        "7oxvPlF1TMprYeQBSzo8TuHh+F3X89hwhiXBjwjLyjmsWi5FGiG6KoPcfW6dwBGJVUwQwEi8XI1q"
        "s1xvzTHnOkGvaNCVihm/k2PU2xrpbS1AEj9+1yTZRixcJ6tT+HWrU9X1j64gYATzIHO44OxUVgy8"
        "PmpSUYX+sVzITXz1WYtq1DHeQrb7NQcnu6FYnLP3asHIxNzQJAh11p0eYpG+1JXdmp0ntn5aVkS7"
        "q9W4arpEP1zJerJuAE5wyI85449A84emsfSFyjOhiZBZh83sYZmMuq6uSHGoVELllzRpXK7AVPC3"
        "yA1ozZC6V9p0r/G5y+t2SWniR+ekWfpotJ1nB0J7BaGmMrU4FGQ5AsHn014K+MTN/gmdQ8FPPM41"
        "HchPuNAeSRrjiWDJpV5ppEGSHVMWYulMHg7EA1bnYSKe88ICqXSRXYySVMO2aT+1fDp+t4b/dNWp"
        "Fhpl1cu1PtZNzaSt16mulaqU0kwKydREp7fTRFWK6E1J3KarppKTUnZR7uirTldJM6ohNKaKe1Ip"
        "06h8kJMmsbZLGxlujkwzTfd0HBVSytdR927l7qhef4jHY++SWQ7PKuN1f5bGx/I/rRbdnJLtX0wm"
        "A37+dDH+B7sYcnk/z8t48dPh0fbBzsafjsafjgZzOhqgqf44P+NPH+Ff6iPMpFNm1yP37SlwVyEY"
        "cW/B4ST0KX2GibQirbai0moPPRGdw/dHBUXEUan8VumwVEpjfqQUZ9NeKsdHy7QbSTKZQSvGsY4c"
        "5annWYaYNk7xXaazraEoayUPfZ4+op7BdM7JAp+mF61hPsiij/jtXUp/0sHoHYzGv6cD+psH46aW"
        "HjNgWzChKX/4YjYC6VmzaWCLUv1ZwSopmQD5q2bFxhBffuAyPHgiX2WCH1hDwSoZUx22cTKt9spP"
        "5r3e39o42lanyx9uH/FdoZ6Qqe7yIovSHq/06HbYDy+2D7YZnhh1BWKDLxydIuhiAiDvf3u9re0D"
        "N8QUmtr+VhDSw5WT5HiePRWoBviAQZr6dNxbnnAQ1Mbw1UWVQFHDV6u/yYoqPphEUdWCjClJjbuB"
        "YDCGYJV4las4ufUuR38pvyDonZ+uyS9gMNznEbdXzuhEYm3cJf1c4sqCTEHrgshIWqoPwPGun4/Y"
        "Ep7pqWYGVypdMKUw0TBwHTRBL6lu+JY+TviFBVEarrhDvXfD4EDV9XD75fbTI4avd1yEf+Vo9D3n"
        "1/hovezDmC4XM4HpLdo28ekevtju6Xbj8PWrRt7W6yIW8rZZCdFc7DTZxqG+1Arcs4O9V0pACjF6"
        "uf3siP37HiwdVeeIDf2c7cEFsSHRAznB6ag+XHosxKlIbGN3C2euJG1ZXDGFUbbjNaHQGN9ev7v3"
        "g1bb+vxg7/U+2/yJGQO/2Ph+Z/e5Pj0s+W/YmOjnXzfX5EnEuJ8tMGCt84yXqxQuCHB8BR/KTpwa"
        "+FZFsvEhfCtpqwKeerm0DY/XP3BVIV7upDRG+c29XFscYLopoMfhpymMpDebykhASST8Kb5EaIik"
        "R5R1agfedIpuoEbBmvg7VTOI8W6lFRQlmEBJaAc+pFQOyXTNMEmV9jnkPr1nCf5wgXU+r4206U+m"
        "TYUekr3oWy6v2ZpoirbRNA7oFqVsSNNoasZor2sC4waXawxMBgOIM8g8Aptck7jaQm2J9Jq2cqA9"
        "FRfeVX8mpD8TTX8mf6SilERIWTKbqtSplpSVpYX8OleBSUlVJjMpxWQGpZjMrBTVWt1OLRbdEimT"
        "k3WjZAI8fqQoObp1/dNym+2qt6DTW2puB4EOxtvaFIlCXkOgpUZSkSvklQZGKyOXOKc9eiFAFrE2"
        "72wF3CYdrTmIJy/cL19EcU57vAV/AzIoKh6PU/04dDja29r4CYNy44XIvAtIG68zpxcfI7C6hjTn"
        "Ly1roJIN2qjiWO1WwOrqhQP1piOjAPE2Fe9W11RQ/oNgTxgLGx/Qy2b7rJ6OB1HW8N7EXvN4tbVM"
        "AxeFF9PqmsSboO9Ud4GvOIc/HxlHsHhXeITv2WbxKNOfKzLrLyQPiNQHrx3Wshf8QtHOSmOIyyXy"
        "lVb82LnkoALEmp/oi23lXNaLW22jTMS4aDK4jqS8PiGtwl/2rGhklvKJd0yhJIT4HHYSBuHQTyqq"
        "AyeUlnKnSpekqnJSBcQE8CzqX0So7zkMcFWSUX5JZwotVlUsYgHuLZXXiq68aHvplrWaeFR4Tx0I"
        "kthHQhHInn3Idak0ptTD0HYVxRnFPpA1ise3hLRbhf4rvZNKEJrhzs/SJTBJdB4BGqt45PMv/tCP"
        "+KnPcQq2AhlZTzKK56dy9fIBOlGPQLEGP2hT7s9eRnS2gZZ4XaKdWVGqAuu8fygSrnIrq378c/Ey"
        "lbprmlZmUJtXlW7nh+1N0u18FXZfv+ptbj/bO9he076r3af+DMgZOXd8v5TaquajswZP+oPeyRJ8"
        "vy6d021krA1q6+czbP+439v/4XBNfhGufesZZZ8vxYlZhU6qPfyWqynu9bPayrUbZ/V2Bm2wo1f7"
        "dHtNfbOsyZSh17vm2B332LgUcgAz/0MasLhV7kutdD3obFCs7Mazo+2DteLr3deVCoMVHI/qsvkF"
        "zjFV7yjj+lHnxkmvKLMcArHoDms/de9APK/7ftzjh2fKb3j8EY8H6w9SfE+HNspU669vdRheRZCM"
        "cGdMDjJtjwKt+xiNO/VTtn2sTHu9pNBm2Me40/6ovqVhjLjm4DPbNXAb3tnKsEw24QwiDXJDag6+"
        "Q5jOvPFZ8dYwOco2GHjQwvSmbBrRwYsTtm/kmc+3MrwPdcP7Y3LboIHbXXqCxGV26dXuKLOH+rMB"
        "3OAWBlRra9jb0oMEdmsQjZ2Dn0qgub/8QTPphYkuMNKtsza2wzhXGTEk1ww2jLcIerRfVPwa6L/4"
        "rgwfTW/OoxotrNFDGmqB7zJ2RzZaVIMfY+5Nc6jB1KEG9zQUn6gdrOlD8RbmK5rtoaQ/U3cNJTT0"
        "b0w+XS9oWTOmWzMxcihxl6XQlrzKUEhZNOxAr7/G/1i2oGiQ8wa51cDQ4yI21C2EtBLGTD39Ag/z"
        "TF08QyCpOhTD0x53yT7ZdJw5SC0FqLr9mvVZks+NX2eIXmd9Hmj2Z4GUgQWKOsxrVeRsaClhcXt9"
        "I3jGn1ZDKzTV7xkcZkhhkUXgWsueih5NYx5Taz+4XXtOzsntLTFXc8/Nueee1c41dX5LWoVC+3Nb"
        "IrW/Kmr5yEnCq1qMhi7g4h5Bdz8Z5DAopFNmCvZvb94f6eZdnsh3FxOvnjJ3mXlZ6FEKsKvOrLO6"
        "GVa/ukSxyg6/UEdgOGxwYfrLWOougIWMChgqzIGakECzOO5QS5FMiyUmRP0JaBDmS7bA17jiy774"
        "u76S8DSPBqBGqNu0aN017eqAfUrY/a6PDyh96warmzSShO2tNfnl1pExj04rR9GMvBhhRguu1ml2"
        "K159QlD16UDm0If5GKY1LFh1lW/jy1CiK6zopHfX0Hs25VxvEe9X8cC683pbRRakVisauEGWwv+q"
        "NqWSQCNFpfIyjlrARf4cAZbKDICAsjawMhvjCKY5r1hlgu6MS0UA//sF739E4F5SdFNi91vH7XrM"
        "bg+25uYPO3K/lypEJen3kUjXY/Mqe+MIz+8Ukz/WjTZtg0bZh95gdA4yscKG9KqYO5hwA5Ky4M7j"
        "DKwAWJ5kmo3OztbEX/kegPrCg59aD4atBxCM4TYYIhhnFyCw56O6Li/0rgWuIvAbypS+0S32t5/u"
        "vd49anzV5NvN5uRFfQ0o4AziDT8DO1SvcWzqa47zZ1QdAo5Htl59r5iogdEWYHS0/XmIOPyW46cv"
        "tzfw6RlChRei4wZxKmwE/QhKC8+T1GKUsp3AzWN7D6SUnXH6ci7usI8WOaKHZstCY7aanSMhjLJA"
        "/X+kOHKV"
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
        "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"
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
              "/etc/zivpn/config.json", "/etc/zivpn/users.list", "/etc/kighmu/users.list", "/etc/udp-custom/config.json"):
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

def _panel_encrypt_password(plain):
    """Chiffre un password au format panel 'enc:v1:<iv>:<tag>:<ct>' (base64url,
    AES-256-GCM, cle CLIENT_PWD_KEY du .env panel) via node — meme algorithme
    que pwEncrypt() de server.js. Retourne None si node/cle indisponibles.
    Le plaintext transite par stdin (jamais en argv)."""
    try:
        if not plain or not isinstance(plain, str):
            return None
        key_hex = os.environ.get("CLIENT_PWD_KEY", "")
        if not re.match(r'^[0-9a-fA-F]{64}$', key_hex or ""):
            key_hex = ""
            try:
                env_txt = Path("/opt/kighmu-panel/.env").read_text(encoding="utf-8", errors="replace")
                m = re.search(r'^CLIENT_PWD_KEY=([0-9a-fA-F]{64})\s*$', env_txt, re.M)
                if m: key_hex = m.group(1)
            except Exception:
                pass
        if not re.match(r'^[0-9a-fA-F]{64}$', key_hex or ""):
            return None
        node = shutil.which("node") or "/opt/node20/bin/node"
        if not Path(node).exists():
            return None
        script = ("const c=require('crypto');const k=Buffer.from(process.env.KP,'hex');"
                  "const v=require('fs').readFileSync(0,'utf8');const iv=c.randomBytes(12);"
                  "const ci=c.createCipheriv('aes-256-gcm',k,iv);"
                  "const ct=Buffer.concat([ci.update(v,'utf8'),ci.final()]);"
                  "process.stdout.write('enc:v1:'+iv.toString('base64url')+':'+ci.getAuthTag().toString('base64url')+':'+ct.toString('base64url'));")
        env = dict(os.environ); env["KP"] = key_hex
        r = subprocess.run([node, "-e", script], input=plain, capture_output=True,
                           text=True, timeout=15, env=env)
        out = (r.stdout or "").strip()
        if r.returncode == 0 and re.match(r'^enc:v1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$', out):
            return out
        return None
    except Exception:
        return None

def _panel_db_sync_client(user, exp=None, quota=None, unblock_quota=False, password=None, uuid=None):
    """Mises a jour terminal -> panel web : expires_at / data_limit_gb (+ levee
    du blocage quota) et, depuis le correctif menu 07, password chiffre enc:v1
    et/ou uuid (vmess/vless/v2raydns = uuid ; trojan = uuid colonne). Sans
    cette synchro, le resync DB->metas au boot du panel reecrivait l'ancien
    credential. Best-effort, memes garde-fous que _panel_db_delete_client."""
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
        if password:
            enc = _panel_encrypt_password(str(password))
            if enc:
                sets.append(f"password='{enc}'")
        if uuid and 1 <= len(str(uuid)) <= 36:
            uesc = str(uuid).replace("\\", "\\\\").replace("'", "''")
            sets.append(f"uuid='{uesc}'")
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
        _panel_db_sync_client(user, password=newpass)
        return newpass
    elif proto in ("vmess", "vless"):
        # Le credential est l'UUID : une rotation du "pass" seul serait sans
        # effet. On fait pivoter l'UUID et on rend le nouvel UUID au wizard.
        new_uuid = gen_uuid()
        _meta_set(user, "uuid", new_uuid); _meta_set(user, "pass", new_uuid)
        xray_build_config()
        _panel_db_sync_client(user, password=new_uuid, uuid=new_uuid)
        return new_uuid
    elif proto == "v2raydns":
        # Credential = UUID (pass == uuid, cf. v2raydns_apply) : rotation UUID.
        new_uuid = gen_uuid()
        _meta_set(user, "uuid", new_uuid); _meta_set(user, "pass", new_uuid)
        v2raydns_apply()
        _panel_db_sync_client(user, password=new_uuid, uuid=new_uuid)
        return new_uuid
    elif proto == "trojan":
        _meta_set(user, "pass", newpass)
        xray_build_config()
        _panel_db_sync_client(user, password=newpass, uuid=newpass)
        return newpass
    elif proto in ("shadow", "ss", "shadowsocks"):
        _meta_set(user, "pass", newpass)
        xray_build_config()
        _panel_db_sync_client(user, password=newpass)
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
                _panel_db_sync_client(user, password=newpass)
                return newpass
        elif proto == "hysteria":
            hysteria_apply()
            _panel_db_sync_client(user, password=newpass)
        else:
            _panel_db_sync_client(user, password=newpass)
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
        "openvpn": sh("systemctl is-active openvptcp 2>/dev/null")=="active" or sh("systemctl is-active openvpnudp 2>/dev/null")=="active" or Path("/etc/systemd/system/openvptcp.service").exists() or Path("/etc/systemd/system/openvpnudp.service").exists(),
        "bot":Path("/usr/local/bin/kighmu").exists() and sh("systemctl is-active kighmu-bot 2>/dev/null")=="active"}
    pl=["SSH / DROPBEAR","WS-EPRO (SSH-WS)","SSL / TLS","XRAY (VMESS/VLESS/TROJAN)","V2RAY-DNS (VLESS+TROJAN)",
        "BADVPN (UDPGW)","UDP CUSTOM","SLOWDNS","HYSTERIA","ZIVPN","OpenVPN","INSTALL ALL MISSING","UNINSTALL ALL ACTIVE","TELEGRAM BOT"]
    pw=max(len(l) for l in pl)
    def pil(i,l,s,w):
        sc=f"{C['GREEN']}[ON]{C['RST']} " if s else f"{C['RED']}[OFF]{C['RST']}"
        ac=f"{C['YELLOW']}⇨{C['RST']} {C['RED']}[ Uninstall ]{C['RST']}" if s else f"{C['YELLOW']}⇨{C['RST']} {C['GREEN']}[ Install ]{C['RST']}"
        return f" {C['GREEN']}[{i}]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{l:<{pw}}{C['RST']}  {sc}   {ac}"
    L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}PROTOCOL INSTALLER{C['RST']}")
    sv=list(st.values())
    L+=[pil(f"{i+1:02d}",pl[i],sv[i] if i<len(sv) else False,pw) for i in range(11)]
    L+=["%SEP%",f" {C['GREEN']}[12]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}{pl[11]}{C['RST']}",
        f" {C['GREEN']}[13]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{pl[12]:<{pw}}{C['RST']}  {C['RED']}[!]{C['RST']}"]
    haproxy_st = f"{C['GREEN']}[ON]{C['RST']}" if _svc_ready("haproxy") else f"{C['RED']}[OFF]{C['RST']}"
    bst = st["bot"]
    L+=[f" {C['GREEN']}[14]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}INSTALL TELEGRAM BOT{C['RST']}",
        f" {C['GREEN']}[15]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['RED']}UNINSTALL TELEGRAM BOT{C['RST']}" + (f"  {C['GREEN']}[ON]{C['RST']}" if bst else f"  {C['RED']}[OFF]{C['RST']}"),
        f" {C['GREEN']}[16]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['CYAN']}PANEL WEB{C['RST']}" + (f"  {C['GREEN']}[ON]{C['RST']}" if panel_web_installed() else f"  {C['RED']}[OFF]{C['RST']}"),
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
        elif CH in("6","06"): submenu_family("OpenVPN",["openvptcp","openvpnudp"])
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
        elif CH in ("11",): proto_action("OpenVPN (2096 / 1194)", install_openvpn, uninstall_openvpn)
        elif CH in ("12","13"): (install_all_missing if CH=="12" else uninstall_all_active)();press_enter()
        elif CH=="14": install_telegram_bot()
        elif CH=="15":
            print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Cette action va supprimer :{C['RST']}")
            print(f" {C['GRAY']}  • Le service kighmu-bot{C['RST']}")
            print(f" {C['GRAY']}  • Le binaire et la config (token Telegram){C['RST']}")
            print(f" {C['GRAY']}  • Les crontabs et le package python-telegram-bot{C['RST']}")
            if input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower() == "yes":
                uninstall_telegram_bot()
        elif CH=="16": menu_panel_web()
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
         f"   {C['YELLOW']}[3] SSH UDP .............{C['RST']}",f"%FREE%   {dom}:1-65535@{user}:{passwd}","",
       f" {C['YELLOW']}○{C['RST']} {C['WHITE']}CONFIG CLIENT OPENVPN{C['RST']}",
       f"   {C['YELLOW']}*Config download (TCP, port 2096)*{C['RST']}",
       f"   {C['GREEN']}http://{dom}:80/openvptcp.conf{C['RST']}",
       f"   {C['YELLOW']}*Config download (UDP, port 1194)*{C['RST']}",
       f"   {C['GREEN']}http://{dom}:80/openvpnudp.conf{C['RST']}",
       f"   {C['YELLOW']}*Config download (SSL, port 8443)*{C['RST']}",
       f"   {C['GREEN']}http://{dom}:80/openvptcp-ssl.conf{C['RST']}",
       f"   {C['YELLOW']}*Config download (WS-SSL, port 8443)*{C['RST']}",
       f"   {C['GREEN']}http://{dom}:80/openvpn-ws-ssl.conf{C['RST']}","%SEP%",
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
        "*Config download (TCP, port 2096)*\n`http://"+dom+":80/openvptcp.conf`\n\n"
        "*Config download (UDP, port 1194)*\n`http://"+dom+":80/openvpnudp.conf`\n\n"
        "*Config download (SSL, port 8443)*\n`http://"+dom+":80/openvptcp-ssl.conf`\n"
        "*Config download (WS-SSL, port 8443)*\n`http://"+dom+":80/openvpn-ws-ssl.conf`\n\n"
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

def build_openvptcp_details(user, pwd, exp, quota):
    dom = get_domain(); ip = get_ip()
    B = chr(0x2501); D = chr(0x2022)
    qs = _detail_quota("openvptcp", user, quota)
    link_tcp = f"http://{dom}:80/openvptcp.conf"
    link_udp = f"http://{dom}:80/openvpnudp.conf"
    link_ssl = f"http://{dom}:80/openvptcp-ssl.conf"
    link_ws = f"http://{dom}:80/openvpn-ws-ssl.conf"
    return (chr(0x1F50C) + " *OPENVPN TCP USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " VPS IP: `"+ip+"`\n"
        + D + " Expires: `"+exp+"`\n" + D + " Quota: "+qs+"\n\n"
        "*Config download (TCP, port 2096)*\n" + D + " `"+link_tcp+"`\n"
        "*Config download (UDP, port 1194)*\n" + D + " `"+link_udp+"`\n"
        "*Config download (SSL, port 8443)*\n" + D + " `"+link_ssl+"`\n"
        "*Config download (WS-SSL, port 8443)*\n" + D + " `"+link_ws+"`\n\n"
        "Use an OpenVPN client with the above details.")

def build_openvpnudp_details(user, pwd, exp, quota):
    dom = get_domain(); ip = get_ip()
    B = chr(0x2501); D = chr(0x2022)
    qs = _detail_quota("openvpnudp", user, quota)
    link_tcp = f"http://{dom}:80/openvptcp.conf"
    link_udp = f"http://{dom}:80/openvpnudp.conf"
    link_ssl = f"http://{dom}:80/openvptcp-ssl.conf"
    link_ws = f"http://{dom}:80/openvpn-ws-ssl.conf"
    return (chr(0x1F50C) + " *OPENVPN UDP USER DETAILS*\n" + B*20 + "\n"
        + D + " User: `"+user+"`\n" + D + " Domain: `"+dom+"`\n" + D + " VPS IP: `"+ip+"`\n"
        + D + " Expires: `"+exp+"`\n" + D + " Quota: "+qs+"\n\n"
        "*Config download (TCP, port 2096)*\n" + D + " `"+link_tcp+"`\n"
        "*Config download (UDP, port 1194)*\n" + D + " `"+link_udp+"`\n"
        "*Config download (SSL, port 8443)*\n" + D + " `"+link_ssl+"`\n"
        "*Config download (WS-SSL, port 8443)*\n" + D + " `"+link_ws+"`\n\n"
        "Use an OpenVPN client with the above details.")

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
            bd={"ssh":build_ssh_details,"vless":build_vless_details,"trojan":build_trojan_details,"vmess":build_vmess_details,"shadow":build_shadow_details,"ss":build_shadow_details,"shadowsocks":build_shadow_details,"zivpn":build_zivpn_details,"hysteria":build_hysteria_details,"v2raydns":build_v2raydns_details,"openvptcp":build_openvptcp_details,"openvpnudp":build_openvpnudp_details}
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
        bd={"ssh":build_ssh_details,"vless":build_vless_details,"trojan":build_trojan_details,"vmess":build_vmess_details,"shadow":build_shadow_details,"ss":build_shadow_details,"shadowsocks":build_shadow_details,"zivpn":build_zivpn_details,"hysteria":build_hysteria_details,"v2raydns":build_v2raydns_details,"openvptcp":build_openvptcp_details,"openvpnudp":build_openvpnudp_details}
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
        bd={"ssh":build_ssh_details,"vless":build_vless_details,"trojan":build_trojan_details,"vmess":build_vmess_details,"shadow":build_shadow_details,"ss":build_shadow_details,"shadowsocks":build_shadow_details,"zivpn":build_zivpn_details,"hysteria":build_hysteria_details,"v2raydns":build_v2raydns_details,"openvptcp":build_openvptcp_details,"openvpnudp":build_openvpnudp_details}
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



