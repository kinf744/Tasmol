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
    subprocess.run(["tput", "clear"], env={**os.environ, "TERM": "xterm-256color"})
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
    rc = subprocess.run(["openssl", "x509", "-in", str(p), "-noout", "-checkend", str(min_valid_days*86400)], capture_output=True).returncode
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

DTUNNEL_REPO = "https://git.dr2.site/penguinehis/DragonCoreSSH-NewWEB"
DTUNNEL_SRC = Path("/root/fasto/dtunnel-src")
DTUNNEL_INSTALL_DIR = Path("/opt/sshpanel")

DTUNNEL_XHTTP_TLS_PORT = 990

def _dtunnel_xhttp_tls_material(cfg):
    for tf in (cfg.get("tls_forwarders") or []):
        cf, kf = tf.get("cert_file"), tf.get("key_file")
        if cf and kf and Path(cf).exists() and Path(kf).exists():
            return cf, kf
    crt = Path("/opt/sshpanel/xhttp-tls.crt")
    key = Path("/opt/sshpanel/xhttp-tls.key")
    if not (crt.exists() and key.exists()):
        Path("/opt/sshpanel").mkdir(parents=True, exist_ok=True)
        if not _openssl_selfsigned(str(key), str(crt), get_domain()):
            print(f" {C['RED']}✗ cert auto-signé impossible pour XHTTP(TLS):{C['RST']}")
            return None, None
    return str(crt), str(key)

def _dtunnel_xhttp_tls_inbound(cfg):
    crt, key = _dtunnel_xhttp_tls_material(cfg)
    if not crt:
        return None
    return {
        "tag": "xhttp-ssh-tls",
        "listen": "0.0.0.0",
        "port": DTUNNEL_XHTTP_TLS_PORT,
        "protocol": "ssh",
        "settings": {},
        "streamSettings": {
            "network": "xhttp",
            "security": "tls",
            "xhttpSettings": {"path": "/ssh"},
            "tlsSettings": {"certificates": [{"certificateFile": crt, "keyFile": key}]},
        },
    }

def _dtunnel_apply_xhttp_tls(cfg):
    xray_path = None
    x = cfg.get("xray") or {}
    for k in ("native_config_file", "config_file"):
        p = x.get(k)
        if p and Path(p).exists():
            xray_path = Path(p); break
    if not xray_path:
        for p in ("/opt/sshpanel/xray_native_config.json", "/opt/sshpanel/xray_config.json"):
            if Path(p).exists():
                xray_path = Path(p); break
    if not xray_path:
        print(f" {C['YELLOW']}⚠ config xray introuvable, XHTTP(TLS):{DTUNNEL_XHTTP_TLS_PORT} ignoré{C['RST']}")
        return cfg
    try:
        data = json.loads(xray_path.read_text())
    except Exception as e:
        print(f" {C['RED']}✗ xray config invalide : {e}{C['RST']}")
        return cfg
    inbounds = data.setdefault("inbounds", [])
    for ib in inbounds:
        if ib.get("port") == DTUNNEL_XHTTP_TLS_PORT and str(ib.get("protocol", "")).lower() == "ssh":
            return cfg
    ib = _dtunnel_xhttp_tls_inbound(cfg)
    if ib is None:
        print(f" {C['RED']}✗ inbound XHTTP(TLS) non créé{C['RST']}")
        return cfg
    inbounds.append(ib)
    tmp = xray_path.with_name(f".{xray_path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(data, indent=2) + "\n")
        tmp.replace(xray_path)
    except Exception as e:
        print(f" {C['RED']}✗ écriture xray config : {e}{C['RST']}")
        return cfg
    return cfg

def install_dtunnel_tunnels():
    if not Path(DTUNNEL_INSTALL_DIR).exists():
        if not DTUNNEL_SRC.exists():
            r = subprocess.run(["git", "clone", "-q", DTUNNEL_REPO, str(DTUNNEL_SRC)], capture_output=True, text=True)
            if r.returncode != 0:
                print(f" {C['RED']}✗ Échec clone DragonCoreSSH : {r.stderr.strip()}{C['RST']}"); return
        r = subprocess.run(["bash", str(DTUNNEL_SRC / "install.sh")], capture_output=True, text=True, timeout=900)
        if r.returncode != 0:
            print(f" {C['RED']}✗ Échec install.sh DragonCoreSSH (voir logs).{C['RST']}"); return
    cfg_path = DTUNNEL_INSTALL_DIR / "config.json"
    if not cfg_path.exists():
        print(f" {C['RED']}✗ config.json introuvable dans {DTUNNEL_INSTALL_DIR}.{C['RST']}"); return
    try:
        cfg = json.loads(cfg_path.read_text())
    except Exception:
        print(f" {C['RED']}✗ config.json invalide.{C['RST']}"); return
    cfg["bhttp"] = {"listen": ["0.0.0.0:81"]}
    cfg["hcr"] = {"listen": ["0.0.0.0:8180"]}
    btun = cfg.setdefault("btun", {})
    btun["tcp_listen"] = "0.0.0.0:7443"
    cfg = _dtunnel_apply_xhttp_tls(cfg)
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n")
    if sh("command -v ufw 2>/dev/null") and "Status: active" in sh("ufw status 2>/dev/null"):
        for p in (81, 8180, 7443, 990):
            _pw_run(["ufw", "allow", f"{p}/tcp"])
    sh("systemctl restart sshpanel 2>/dev/null || true")
    print(f" {C['GREEN']}✔ DragonCoreSSH installé/configuré (BHTTP:81, XHTTP(TLS):990, HCR:8180, BTUN:7443).{C['RST']}")

def uninstall_dtunnel_tunnels():
    sh("systemctl stop sshpanel 2>/dev/null || true")
    sh("systemctl disable sshpanel 2>/dev/null || true")
    for _p in (81, 8180, 7443, 990):
        sh(f"ufw delete allow {_p}/tcp 2>/dev/null || true")
    for _uf in ("/etc/systemd/system/sshpanel.service", "/run/systemd/system/sshpanel.service"):
        sh(f"rm -f {_uf} 2>/dev/null || true")
    sh(f"rm -rf {DTUNNEL_INSTALL_DIR} 2>/dev/null || true")
    print(f" {C['GREEN']}✔ DragonCoreSSH désinstallé.{C['RST']}")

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
    for fn in [install_ssh_stack, install_ssl_tls, install_sshws, install_xray, install_v2ray, install_badvpn, install_udp_custom, install_slowdns, install_hysteria, install_zivpn, install_openvpn, install_dtunnel_tunnels]:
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
        print(f" {C['GRAY']}  • ZIVPN               • HAProxy               • NFTables{C['RST']}")
        print(f" {C['GRAY']}  • HCR CUSTOM          • BHTTP (WS)            • SSH XHTTP • VPN DTUNNEL{C['RST']}\n")
        c = input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower()
        if c != "yes":
            print(f" {C['GREEN']}✔ Annulé.{C['RST']}")
            press_enter()
            return
    for fn in [uninstall_zivpn, uninstall_hysteria, uninstall_slowdns, uninstall_udp_custom, uninstall_badvpn, uninstall_v2ray, uninstall_xray, uninstall_sshws, uninstall_ssl_tls, uninstall_dropbear, uninstall_openvpn, uninstall_dtunnel_tunnels]:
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
    'server.js': {"sha256": "6c1a984123c446e3012316030e38306b6748180c9563c1aa50594a8c47858a11", "size": 114760, "b64": (
        "Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09Ci8vIEtJR0hNVSBQQU5FTCB2MiAtIEJhY2tlbmQgY29tcGxldAovLyA9PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KJ3VzZSBz"
        "dHJpY3QnOwoKY29uc3QgcGF0aCA9IHJlcXVpcmUoJ3BhdGgnKTsKcmVxdWlyZSgnZG90ZW52Jyku"
        "Y29uZmlnKHsgcGF0aDogcGF0aC5qb2luKF9fZGlybmFtZSwgJy5lbnYnKSB9KTsKCmNvbnN0IGV4"
        "cHJlc3MgICA9IHJlcXVpcmUoJ2V4cHJlc3MnKTsKY29uc3QgbXlzcWwgICAgID0gcmVxdWlyZSgn"
        "bXlzcWwyL3Byb21pc2UnKTsKY29uc3QgYmNyeXB0ICAgID0gcmVxdWlyZSgnYmNyeXB0anMnKTsK"
        "Y29uc3Qgand0ICAgICAgID0gcmVxdWlyZSgnanNvbndlYnRva2VuJyk7CmNvbnN0IHsgdjQ6IHV1"
        "aWR2NCB9ID0gcmVxdWlyZSgndXVpZCcpOwpjb25zdCBoZWxtZXQgICAgPSByZXF1aXJlKCdoZWxt"
        "ZXQnKTsKY29uc3QgY29ycyAgICAgID0gcmVxdWlyZSgnY29ycycpOwpjb25zdCByYXRlTGltaXQg"
        "PSByZXF1aXJlKCdleHByZXNzLXJhdGUtbGltaXQnKTsKY29uc3QgY3JvbiAgICAgID0gcmVxdWly"
        "ZSgnbm9kZS1jcm9uJyk7CmNvbnN0IHNpICAgICAgICA9IHJlcXVpcmUoJ3N5c3RlbWluZm9ybWF0"
        "aW9uJyk7CmNvbnN0IGZzICAgICAgICA9IHJlcXVpcmUoJ2ZzJyk7CmNvbnN0IG5ldCAgICAgICA9"
        "IHJlcXVpcmUoJ25ldCcpOwpjb25zdCBjcnlwdG8gICAgPSByZXF1aXJlKCdjcnlwdG8nKTsKCmNv"
        "bnN0IFJFUVVJUkVEX0VOViA9IFsnREJfVVNFUicsICdEQl9QQVNTV09SRCcsICdEQl9OQU1FJywg"
        "J0pXVF9TRUNSRVQnXTsKY29uc3QgbWlzc2luZyA9IFJFUVVJUkVEX0VOVi5maWx0ZXIoayA9PiAh"
        "cHJvY2Vzcy5lbnZba10pOwppZiAobWlzc2luZy5sZW5ndGgpIHsKICBjb25zb2xlLmVycm9yKGBb"
        "RkFUQUxdIFZhcmlhYmxlcyAuZW52IG1hbnF1YW50ZXMgOiAke21pc3Npbmcuam9pbignLCAnKX1g"
        "KTsKICBwcm9jZXNzLmV4aXQoMSk7Cn0KCmNvbnN0IFJFUE9SVF9TRUNSRVRfRklMRSA9IHBhdGgu"
        "am9pbihfX2Rpcm5hbWUsICcucmVwb3J0X3NlY3JldCcpOwpjb25zdCBFTlZfRklMRSA9IHBhdGgu"
        "am9pbihfX2Rpcm5hbWUsICcuZW52Jyk7Ci8vIFNvdXJjZSB1bmlxdWUgOiBsZSBmaWNoaWVyIC5y"
        "ZXBvcnRfc2VjcmV0ICgwNjAwLCBhdXNzaSBsdSBwYXIgbGVzIHNjcmlwdHMKLy8gZGUgY29sbGVj"
        "dGUpLiBMZSAuZW52IG5lIHNlcnQgcXVlIGRlIHJlcGxpIHNpIGxlIGZpY2hpZXIgZXN0IGFic2Vu"
        "dC4KbGV0IFJFUE9SVF9TRUNSRVQgPSAnJzsKdHJ5IHsgUkVQT1JUX1NFQ1JFVCA9IGZzLnJlYWRG"
        "aWxlU3luYyhSRVBPUlRfU0VDUkVUX0ZJTEUsICd1dGY4JykudHJpbSgpOyB9IGNhdGNoIHt9Cmlm"
        "ICghUkVQT1JUX1NFQ1JFVCkgUkVQT1JUX1NFQ1JFVCA9IHByb2Nlc3MuZW52LlJFUE9SVF9TRUNS"
        "RVQgfHwgJyc7CmlmICghUkVQT1JUX1NFQ1JFVCkgewogIFJFUE9SVF9TRUNSRVQgPSBjcnlwdG8u"
        "cmFuZG9tQnl0ZXMoMzIpLnRvU3RyaW5nKCdoZXgnKTsKICB0cnkgeyBmcy53cml0ZUZpbGVTeW5j"
        "KFJFUE9SVF9TRUNSRVRfRklMRSwgUkVQT1JUX1NFQ1JFVCwgeyBtb2RlOiAwbzYwMCB9KTsgfSBj"
        "YXRjaCAoZSkgeyBjb25zb2xlLmVycm9yKCdbU0VDUkVUXSDDqWNyaXR1cmUgLnJlcG9ydF9zZWNy"
        "ZXQgaW1wb3NzaWJsZTonLCBlLm1lc3NhZ2UpOyB9CiAgY29uc29sZS5sb2coJ1tTRUNSRVRdIFJF"
        "UE9SVF9TRUNSRVQgZ8OpbsOpcsOpIGRhbnMgLnJlcG9ydF9zZWNyZXQnKTsKfQpmdW5jdGlvbiBz"
        "ZWNyZXRFcXVhbHMoYSwgYikgewogIHRyeSB7CiAgICBjb25zdCBoYSA9IGNyeXB0by5jcmVhdGVI"
        "YXNoKCdzaGEyNTYnKS51cGRhdGUoU3RyaW5nKGEgPz8gJycpKS5kaWdlc3QoKTsKICAgIGNvbnN0"
        "IGhiID0gY3J5cHRvLmNyZWF0ZUhhc2goJ3NoYTI1NicpLnVwZGF0ZShTdHJpbmcoYiA/PyAnJykp"
        "LmRpZ2VzdCgpOwogICAgcmV0dXJuIGNyeXB0by50aW1pbmdTYWZlRXF1YWwoaGEsIGhiKTsKICB9"
        "IGNhdGNoIHsgcmV0dXJuIGZhbHNlOyB9Cn0KCmZ1bmN0aW9uIGdlbk5vbmNlKCkgeyByZXR1cm4g"
        "Y3J5cHRvLnJhbmRvbUJ5dGVzKDE2KS50b1N0cmluZygnYmFzZTY0dXJsJyk7IH0KCi8vID09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQov"
        "LyBWQUxJREFUSU9OICYgU0FOSVRJWkFUSU9OIEhFTFBFUlMKLy8gPT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CmNvbnN0IFVTRVJOQU1F"
        "X1JFID0gL15bYS16QS1aMC05XVthLXpBLVowLTlfLV17MiwzMX0kLzsKZnVuY3Rpb24gdmFsaWRh"
        "dGVVc2VybmFtZSh1KSB7IHJldHVybiB0eXBlb2YgdSA9PT0gJ3N0cmluZycgJiYgdS5sZW5ndGgg"
        "PD0gMzIgJiYgVVNFUk5BTUVfUkUudGVzdCh1KTsgfQovLyBRdW90YSBkYXRhIChHbykgOiBkw6lj"
        "aW1hbCDDoCAyIGNoaWZmcmVzIG1heCAoMC41NSwgNzAuNSksIDAgPSBpbGxpbWl0w6kuIG51bGwg"
        "c2kgaW52YWxpZGUuCmZ1bmN0aW9uIHF1b3RhR0IodikgewogIGlmICh2ID09PSB1bmRlZmluZWQg"
        "fHwgdiA9PT0gbnVsbCB8fCB2ID09PSAnJykgcmV0dXJuIDA7CiAgY29uc3QgbiA9IE51bWJlcih2"
        "KTsKICBpZiAoIU51bWJlci5pc0Zpbml0ZShuKSB8fCBuIDwgMCB8fCBuID4gMTAwMDAwKSByZXR1"
        "cm4gbnVsbDsKICByZXR1cm4gTWF0aC5yb3VuZChuICogMTAwKSAvIDEwMDsKfQpmdW5jdGlvbiB2"
        "YWxpZGF0ZUxlbih2LCBtYXgpIHsgcmV0dXJuIHR5cGVvZiB2ID09PSAnc3RyaW5nJyAmJiB2Lmxl"
        "bmd0aCA8PSBtYXg7IH0KZnVuY3Rpb24gZXNjYXBlU2hlbGwoYXJnKSB7IHJldHVybiBgJyR7U3Ry"
        "aW5nKGFyZykucmVwbGFjZSgvJy9nLCAiJ1xcJyciKX0nYDsgfQpmdW5jdGlvbiBzYW5pdGl6ZUxv"
        "ZyhvYmopIHsKICBpZiAoIW9iaiB8fCB0eXBlb2Ygb2JqICE9PSAnb2JqZWN0JykgcmV0dXJuIG9i"
        "ajsKICBjb25zdCBzZW5zaXRpdmUgPSBbJ3Bhc3N3b3JkJywncGFzcycsJ3Rva2VuJywnc2VjcmV0"
        "JywnaGFzaCcsJ2F1dGhvcml6YXRpb24nXTsKICBjb25zdCBjbG9uZSA9IEFycmF5LmlzQXJyYXko"
        "b2JqKSA/IFsuLi5vYmpdIDogeyAuLi5vYmogfTsKICBmb3IgKGNvbnN0IGsgb2YgT2JqZWN0Lmtl"
        "eXMoY2xvbmUpKSB7CiAgICBpZiAoc2Vuc2l0aXZlLnNvbWUocyA9PiBrLnRvTG93ZXJDYXNlKCku"
        "aW5jbHVkZXMocykpKSBjbG9uZVtrXSA9ICcqKionOwogICAgZWxzZSBpZiAodHlwZW9mIGNsb25l"
        "W2tdID09PSAnb2JqZWN0JyAmJiBjbG9uZVtrXSAhPT0gbnVsbCkgY2xvbmVba10gPSBzYW5pdGl6"
        "ZUxvZyhjbG9uZVtrXSk7CiAgfQogIHJldHVybiBjbG9uZTsKfQoKLy8g4pSA4pSAIENoaWZmcmVt"
        "ZW50IGF1IHJlcG9zIGRlcyBtb3RzIGRlIHBhc3NlIHR1bm5lbHMgKGNsaWVudHMucGFzc3dvcmQp"
        "IOKUgOKUgAovLyBBRVMtMjU2LUdDTSwgY2zDqSBDTElFTlRfUFdEX0tFWSAoNjQgaGV4LCBkYW5z"
        "IC5lbnYgMDYwMCwgaG9ycyBiYXNlIGRvbmMKLy8gaG9ycyBkZXMgZHVtcHMgU1FMKS4gRm9ybWF0"
        "IDogZW5jOnYxOjxpdj46PHRhZz46PGNpcGhlcnRleHQ+IChiYXNlNjR1cmwpLgovLyBMZXMgYW5j"
        "aWVubmVzIHZhbGV1cnMgZW4gY2xhaXIgcmVzdGVudCBsaXNpYmxlcyBldCBzb250IG1pZ3LDqWVz"
        "IGF1IGTDqW1hcnJhZ2UuCmNvbnN0IENMSUVOVF9QV0RfS0VZID0gKCgpID0+IHsKICBjb25zdCBo"
        "ID0gcHJvY2Vzcy5lbnYuQ0xJRU5UX1BXRF9LRVkgfHwgJyc7CiAgcmV0dXJuIC9eWzAtOWEtZkEt"
        "Rl17NjR9JC8udGVzdChoKSA/IEJ1ZmZlci5mcm9tKGgsICdoZXgnKSA6IG51bGw7Cn0pKCk7Cmlm"
        "ICghQ0xJRU5UX1BXRF9LRVkpIGNvbnNvbGUud2FybignW0NSWVBUT10gQ0xJRU5UX1BXRF9LRVkg"
        "YWJzZW50ZS9pbnZhbGlkZSA6IG1vdHMgZGUgcGFzc2UgY2xpZW50cyBub24gY2hpZmZyw6lzJyk7"
        "CmZ1bmN0aW9uIHB3RW5jcnlwdCh2KSB7CiAgaWYgKCFDTElFTlRfUFdEX0tFWSB8fCAhdiB8fCB0"
        "eXBlb2YgdiAhPT0gJ3N0cmluZycgfHwgdi5zdGFydHNXaXRoKCdlbmM6djE6JykpIHJldHVybiB2"
        "OwogIGNvbnN0IGl2ID0gY3J5cHRvLnJhbmRvbUJ5dGVzKDEyKTsKICBjb25zdCBjID0gY3J5cHRv"
        "LmNyZWF0ZUNpcGhlcml2KCdhZXMtMjU2LWdjbScsIENMSUVOVF9QV0RfS0VZLCBpdik7CiAgY29u"
        "c3QgY3QgPSBCdWZmZXIuY29uY2F0KFtjLnVwZGF0ZSh2LCAndXRmOCcpLCBjLmZpbmFsKCldKTsK"
        "ICByZXR1cm4gYGVuYzp2MToke2l2LnRvU3RyaW5nKCdiYXNlNjR1cmwnKX06JHtjLmdldEF1dGhU"
        "YWcoKS50b1N0cmluZygnYmFzZTY0dXJsJyl9OiR7Y3QudG9TdHJpbmcoJ2Jhc2U2NHVybCcpfWA7"
        "Cn0KZnVuY3Rpb24gcHdEZWNyeXB0KHYpIHsKICBpZiAoIUNMSUVOVF9QV0RfS0VZIHx8ICF2IHx8"
        "IHR5cGVvZiB2ICE9PSAnc3RyaW5nJyB8fCAhdi5zdGFydHNXaXRoKCdlbmM6djE6JykpIHJldHVy"
        "biB2OwogIHRyeSB7CiAgICBjb25zdCBbLCAsIGl2QiwgdGFnQiwgY3RCXSA9IHYuc3BsaXQoJzon"
        "KTsKICAgIGNvbnN0IGQgPSBjcnlwdG8uY3JlYXRlRGVjaXBoZXJpdignYWVzLTI1Ni1nY20nLCBD"
        "TElFTlRfUFdEX0tFWSwgQnVmZmVyLmZyb20oaXZCLCAnYmFzZTY0dXJsJykpOwogICAgZC5zZXRB"
        "dXRoVGFnKEJ1ZmZlci5mcm9tKHRhZ0IsICdiYXNlNjR1cmwnKSk7CiAgICByZXR1cm4gQnVmZmVy"
        "LmNvbmNhdChbZC51cGRhdGUoQnVmZmVyLmZyb20oY3RCLCAnYmFzZTY0dXJsJykpLCBkLmZpbmFs"
        "KCldKS50b1N0cmluZygndXRmOCcpOwogIH0gY2F0Y2ggKGUpIHsgY29uc29sZS5lcnJvcignW0NS"
        "WVBUT10gZMOpY2hpZmZyZW1lbnQgcGFzc3dvcmQgw6ljaG91w6k6JywgZS5tZXNzYWdlKTsgcmV0"
        "dXJuIHY7IH0KfQphc3luYyBmdW5jdGlvbiBtaWdyYXRlQ2xpZW50UGFzc3dvcmRzKCkgewogIGlm"
        "ICghZGIgfHwgIUNMSUVOVF9QV0RfS0VZKSByZXR1cm47CiAgdHJ5IHsKICAgIGNvbnN0IFtyb3dz"
        "XSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxFQ1QgaWQscGFzc3dvcmQgRlJPTSBjbGllbnRzIFdIRVJF"
        "IHBhc3N3b3JkIElTIE5PVCBOVUxMIEFORCBwYXNzd29yZDw+IiIgQU5EIHBhc3N3b3JkIE5PVCBM"
        "SUtFICJlbmM6djE6JSInKTsKICAgIGZvciAoY29uc3QgciBvZiByb3dzKSBhd2FpdCBkYi5xdWVy"
        "eSgnVVBEQVRFIGNsaWVudHMgU0VUIHBhc3N3b3JkPT8gV0hFUkUgaWQ9PycsIFtwd0VuY3J5cHQo"
        "ci5wYXNzd29yZCksIHIuaWRdKTsKICAgIGlmIChyb3dzLmxlbmd0aCkgY29uc29sZS5sb2coYFtD"
        "UllQVE9dICR7cm93cy5sZW5ndGh9IG1vdChzKSBkZSBwYXNzZSBjbGllbnQocykgY2hpZmZyw6ko"
        "cykgYXUgcmVwb3NgKTsKICB9IGNhdGNoIChlKSB7IGNvbnNvbGUuZXJyb3IoJ1tDUllQVE9dIG1p"
        "Z3JhdGlvbiBwYXNzd29yZHM6JywgZS5tZXNzYWdlKTsgfQp9CmZ1bmN0aW9uIHZhbGlkYXRlQWNj"
        "b3VudFBhc3N3b3JkKHApIHsKICByZXR1cm4gdHlwZW9mIHAgPT09ICdzdHJpbmcnICYmIHAubGVu"
        "Z3RoID49IDEyICYmIHAubGVuZ3RoIDw9IDEyOCAmJiAhL1tcclxufF0vLnRlc3QocCk7Cn0KCmNv"
        "bnN0IGFwcCA9IGV4cHJlc3MoKTsKCmxldCBkYjsKYXN5bmMgZnVuY3Rpb24gbWlncmF0ZVVzYWdl"
        "U3RhdHNGSygpIHsKICAvLyBNaWdyYXRpb24gOiB1c2FnZV9zdGF0cyBuZSBkb2l0IHBsdXMgc3Vw"
        "cHJpbWVyIHNlcyBsaWduZXMgKHVwbG9hZC9kb3dubG9hZAogIC8vIGRlcyBjbGllbnRzIHN1cHBy"
        "aW3DqXMpIHZpYSBPTiBERUxFVEUgQ0FTQ0FERS4gTGVzIEZLIHNvbnQgcmV0aXJlZXMgc2kKICAv"
        "LyBwcmVzZW50ZXMgKHNjaMOpbWEgbmV1ZiBuZSBsZXMgY3JlZSBwYXMpLgogIGlmICghZGIpIHJl"
        "dHVybjsKICB0cnkgewogICAgY29uc3QgW3Jvd3NdID0gYXdhaXQgZGIucXVlcnkoIlNFTEVDVCBD"
        "T05TVFJBSU5UX05BTUUgRlJPTSBpbmZvcm1hdGlvbl9zY2hlbWEuS0VZX0NPTFVNTl9VU0FHRSBX"
        "SEVSRSBUQUJMRV9TQ0hFTUE9REFUQUJBU0UoKSBBTkQgVEFCTEVfTkFNRT0ndXNhZ2Vfc3RhdHMn"
        "IEFORCBDT05TVFJBSU5UX05BTUUgPD4gJ1BSSU1BUlknIik7CiAgICBmb3IgKGNvbnN0IHIgb2Yg"
        "KHJvd3MgfHwgW10pKSB7CiAgICAgIGF3YWl0IGRiLnF1ZXJ5KCdBTFRFUiBUQUJMRSB1c2FnZV9z"
        "dGF0cyBEUk9QIEZPUkVJR04gS0VZIGAnICsgci5DT05TVFJBSU5UX05BTUUgKyAnYCcpOwogICAg"
        "fQogIH0gY2F0Y2ggKGUpIHsgY29uc29sZS5lcnJvcignW01JR1JBVElPTl0gdXNhZ2Vfc3RhdHMg"
        "Rks6JywgZS5tZXNzYWdlKTsgfQp9CmFzeW5jIGZ1bmN0aW9uIGluaXREQigpIHsKICB0cnkgewog"
        "ICAgY29uc3QgcG9vbCA9IG15c3FsLmNyZWF0ZVBvb2woewogICAgICBob3N0OiAgICAgICAgICAg"
        "ICAgIHByb2Nlc3MuZW52LkRCX0hPU1QgICAgIHx8ICcxMjcuMC4wLjEnLAogICAgICBwb3J0OiAg"
        "ICAgICAgICAgcGFyc2VJbnQocHJvY2Vzcy5lbnYuREJfUE9SVCB8fCAnMzMwNicpLAogICAgICBk"
        "YXRhYmFzZTogICAgICAgICAgIHByb2Nlc3MuZW52LkRCX05BTUUsCiAgICAgIHVzZXI6ICAgICAg"
        "ICAgICAgICAgcHJvY2Vzcy5lbnYuREJfVVNFUiwKICAgICAgcGFzc3dvcmQ6ICAgICAgICAgICBw"
        "cm9jZXNzLmVudi5EQl9QQVNTV09SRCwKICAgICAgd2FpdEZvckNvbm5lY3Rpb25zOiB0cnVlLAog"
        "ICAgICBjb25uZWN0aW9uTGltaXQ6ICAgIDIwLAogICAgICBxdWV1ZUxpbWl0OiAgICAgICAgIDAs"
        "CiAgICAgIGVuYWJsZUtlZXBBbGl2ZTogICAgdHJ1ZSwKICAgICAga2VlcEFsaXZlSW5pdGlhbERl"
        "bGF5OiAwLAogICAgICAvLyBMb29wYmFjayB1bmlxdWVtZW50IDogYXV0b3Jpc2UgbGEgcmVjdXBl"
        "cmF0aW9uIGRlIGxhIGNsZSBSU0EgcG91cgogICAgICAvLyBjYWNoaW5nX3NoYTJfcGFzc3dvcmQg"
        "YXByZXMgaW52YWxpZGF0aW9uIGR1IGNhY2hlIChBTFRFUiBVU0VSLCByZWJvb3QpLgogICAgICBh"
        "bGxvd1B1YmxpY0tleVJldHJpZXZhbDogdHJ1ZSwKICAgICAgY29ubmVjdFRpbWVvdXQ6ICAgICAx"
        "MDAwMCwKICAgIH0pOwogICAgcG9vbC5vbignZXJyb3InLCBhc3luYyAoZXJyKSA9PiB7CiAgICAg"
        "IGNvbnNvbGUuZXJyb3IoJ1tEQl0gUG9vbCBlcnJvcjonLCBlcnIubWVzc2FnZSk7CiAgICB9KTsK"
        "ICAgIGNvbnN0IGNvbm4gPSBhd2FpdCBwb29sLmdldENvbm5lY3Rpb24oKTsKICAgIGF3YWl0IGNv"
        "bm4ucGluZygpOwogICAgY29ubi5yZWxlYXNlKCk7CiAgICBkYiA9IHBvb2w7CiAgICB0cnkgeyBh"
        "d2FpdCBtaWdyYXRlVXNhZ2VTdGF0c0ZLKCk7IH0gY2F0Y2ggKGUpIHsgY29uc29sZS5lcnJvcign"
        "W01JR1JBVElPTl0gaW5pdDonLCBlLm1lc3NhZ2UpOyB9CiAgICBjb25zb2xlLmxvZyhgW0RCXSBD"
        "b25uZXhpb24gTXlTUUwgT0sg4oaSICR7cHJvY2Vzcy5lbnYuREJfTkFNRX1AJHtwcm9jZXNzLmVu"
        "di5EQl9IT1NUIHx8ICcxMjcuMC4wLjEnfWApOwogICAgcmV0dXJuIHRydWU7CiAgfSBjYXRjaCAo"
        "ZSkgewogICAgY29uc29sZS5lcnJvcihgW0RCXSBFUlJFVVIgY29ubmV4aW9uIE15U1FMIDogJHtl"
        "Lm1lc3NhZ2V9YCk7CiAgICByZXR1cm4gZmFsc2U7CiAgfQp9Cgphc3luYyBmdW5jdGlvbiBkYkhl"
        "YWx0aENoZWNrKCkgewogIGlmICghZGIpIHJldHVybiBmYWxzZTsKICB0cnkgewogICAgY29uc3Qg"
        "Y29ubiA9IGF3YWl0IGRiLmdldENvbm5lY3Rpb24oKTsKICAgIGF3YWl0IGNvbm4ucGluZygpOwog"
        "ICAgY29ubi5yZWxlYXNlKCk7CiAgICByZXR1cm4gdHJ1ZTsKICB9IGNhdGNoIHsKICAgIGNvbnNv"
        "bGUuZXJyb3IoJ1tEQl0gSGVhbHRoIGNoZWNrIEZBSUxFRCAtIHRlbnRhdGl2ZSByZWNvbm5leGlv"
        "bi4uLicpOwogICAgdHJ5IHsgYXdhaXQgaW5pdERCKCk7IH0gY2F0Y2ggKGUpIHsgY29uc29sZS5l"
        "cnJvcignW0RCXSBSZWNvbm5leGlvbiBlY2hvdWVlOicsIGUubWVzc2FnZSk7IH0KICAgIHJldHVy"
        "biBmYWxzZTsKICB9Cn0KCi8vIOKUgOKUgCBOT05DRSBnZW5lcmF0b3IgbWlkZGxld2FyZSDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKY29uc3Qgbm9uY2VNaWRkbGV3YXJlID0g"
        "KHJlcSwgcmVzLCBuZXh0KSA9PiB7CiAgcmVxLm5vbmNlID0gZ2VuTm9uY2UoKTsKICByZXMubG9j"
        "YWxzLm5vbmNlID0gcmVxLm5vbmNlOwogIG5leHQoKTsKfTsKYXBwLnVzZShub25jZU1pZGRsZXdh"
        "cmUpOwoKYXBwLnVzZShoZWxtZXQoewogIGNvbnRlbnRTZWN1cml0eVBvbGljeTogewogICAgZGly"
        "ZWN0aXZlczogewogICAgICBkZWZhdWx0U3JjOiBbIidzZWxmJyJdLAogICAgICBzY3JpcHRTcmM6"
        "IFsiJ3NlbGYnIiwgIid1bnNhZmUtaW5saW5lJyJdLAogICAgICBzY3JpcHRTcmNBdHRyOiBbIid1"
        "bnNhZmUtaW5saW5lJyJdLAogICAgICBzdHlsZVNyYzogWyInc2VsZiciLCAiJ3Vuc2FmZS1pbmxp"
        "bmUnIiwgJ2h0dHBzOi8vZm9udHMuZ29vZ2xlYXBpcy5jb20nXSwKICAgICAgaW1nU3JjOiBbIidz"
        "ZWxmJyIsICJkYXRhOiJdLAogICAgICBjb25uZWN0U3JjOiBbIidzZWxmJyJdLAogICAgICBmb250"
        "U3JjOiBbIidzZWxmJyIsICdodHRwczovL2ZvbnRzLmdzdGF0aWMuY29tJ10sCiAgICAgIG9iamVj"
        "dFNyYzogWyInbm9uZSciXSwKICAgICAgbWVkaWFTcmM6IFsiJ25vbmUnIl0sCiAgICAgIGZyYW1l"
        "U3JjOiBbIidub25lJyJdLAogICAgICBmb3JtQWN0aW9uOiBbIidzZWxmJyJdLAogICAgICBiYXNl"
        "VXJpOiBbIidzZWxmJyJdLAogICAgICB1cGdyYWRlSW5zZWN1cmVSZXF1ZXN0czogbnVsbCwKICAg"
        "IH0KICB9LAogIHJlZmVycmVyUG9saWN5OiB7IHBvbGljeTogJ3N0cmljdC1vcmlnaW4td2hlbi1j"
        "cm9zcy1vcmlnaW4nIH0sCiAgaHN0czogeyBtYXhBZ2U6IDYzMDcyMDAwLCBwcmVsb2FkOiB0cnVl"
        "LCBpbmNsdWRlU3ViRG9tYWluczogdHJ1ZSB9LAogIG5vU25pZmY6IHRydWUsCiAgeHNzRmlsdGVy"
        "OiB0cnVlLAp9KSk7Cgpjb25zdCBDT1JTX09SSUdJTiA9IHByb2Nlc3MuZW52LkNPUlNfT1JJR0lO"
        "IHx8IG51bGw7CmlmIChDT1JTX09SSUdJTikgewogIGFwcC51c2UoY29ycyh7IG9yaWdpbjogQ09S"
        "U19PUklHSU4uc3BsaXQoJywnKS5tYXAocyA9PiBzLnRyaW0oKSkgfSkpOwp9IGVsc2UgewogIC8v"
        "IE3Dqm1lIG9yaWdpbmUgdW5pcXVlbWVudCA6IENPUlMgcmVmbMOpdMOpIHNldWxlbWVudCBzaSBs"
        "J29yaWdpbmUgZXN0IGxlCiAgLy8gSG9zdCBkZSBsYSByZXF1w6p0ZS4gKExlIHBhY2thZ2UgY29y"
        "cyBuZSByZcOnb2l0IHBhcyBsYSByZXF1w6p0ZSBkYW5zIHNvbgogIC8vIGNhbGxiYWNrIGQnb3Jp"
        "Z2luZSA6IG1pZGRsZXdhcmUgbWFudWVsLikKICBhcHAudXNlKChyZXEsIHJlcywgbmV4dCkgPT4g"
        "ewogICAgY29uc3Qgb3JpZ2luID0gcmVxLmhlYWRlcnMub3JpZ2luOwogICAgaWYgKG9yaWdpbikg"
        "ewogICAgICB0cnkgewogICAgICAgIGNvbnN0IHUgPSBuZXcgVVJMKG9yaWdpbik7CiAgICAgICAg"
        "aWYgKHUuaG9zdCA9PT0gcmVxLmhlYWRlcnMuaG9zdCkgewogICAgICAgICAgcmVzLnNldEhlYWRl"
        "cignQWNjZXNzLUNvbnRyb2wtQWxsb3ctT3JpZ2luJywgb3JpZ2luKTsKICAgICAgICAgIHJlcy5z"
        "ZXRIZWFkZXIoJ1ZhcnknLCAnT3JpZ2luJyk7CiAgICAgICAgICByZXMuc2V0SGVhZGVyKCdBY2Nl"
        "c3MtQ29udHJvbC1BbGxvdy1NZXRob2RzJywgJ0dFVCxQT1NULFBVVCxERUxFVEUsT1BUSU9OUycp"
        "OwogICAgICAgICAgcmVzLnNldEhlYWRlcignQWNjZXNzLUNvbnRyb2wtQWxsb3ctSGVhZGVycycs"
        "ICdDb250ZW50LVR5cGUsQXV0aG9yaXphdGlvbicpOwogICAgICAgIH0KICAgICAgfSBjYXRjaCB7"
        "fQogICAgfQogICAgaWYgKHJlcS5tZXRob2QgPT09ICdPUFRJT05TJykgeyByZXMuc2V0SGVhZGVy"
        "KCdBY2Nlc3MtQ29udHJvbC1NYXgtQWdlJywgJzg2NDAwJyk7IHJldHVybiByZXMuc3RhdHVzKDIw"
        "NCkuZW5kKCk7IH0KICAgIG5leHQoKTsKICB9KTsKfQoKYXBwLnVzZShleHByZXNzLmpzb24oeyBs"
        "aW1pdDogJzEwa2InIH0pKTsKYXBwLnNldCgndHJ1c3QgcHJveHknLCAxKTsKCmNvbnN0IGdsb2Jh"
        "bExpbWl0ZXIgPSByYXRlTGltaXQoeyB3aW5kb3dNczogMTUgKiA2MCAqIDEwMDAsIG1heDogNTAw"
        "LCBzdGFuZGFyZEhlYWRlcnM6IHRydWUsIGxlZ2FjeUhlYWRlcnM6IGZhbHNlIH0pOwphcHAudXNl"
        "KGdsb2JhbExpbWl0ZXIpOwoKY29uc3QgbG9naW5MaW1pdGVyICAgID0gcmF0ZUxpbWl0KHsgd2lu"
        "ZG93TXM6IDE1ICogNjAgKiAxMDAwLCBtYXg6IDIwLCBzdGFuZGFyZEhlYWRlcnM6IHRydWUsIGxl"
        "Z2FjeUhlYWRlcnM6IGZhbHNlLCBtZXNzYWdlOiB7IGVycm9yOiAnVHJvcCBkZSB0ZW50YXRpdmVz"
        "IGRlIGNvbm5leGlvbi4gUsOpZXNzYXlleiBwbHVzIHRhcmQuJyB9IH0pOwpjb25zdCB3cml0ZUxp"
        "bWl0ZXIgICAgPSByYXRlTGltaXQoeyB3aW5kb3dNczogMTUgKiA2MCAqIDEwMDAsIG1heDogNjAs"
        "IHN0YW5kYXJkSGVhZGVyczogdHJ1ZSwgbGVnYWN5SGVhZGVyczogZmFsc2UsIG1lc3NhZ2U6IHsg"
        "ZXJyb3I6ICdUcm9wIGRlIHJlcXVldGVzLiBSZWVzc2F5ZXogcGx1cyB0YXJkLicgfSB9KTsKY29u"
        "c3QgYXV0aFdyaXRlTGltaXRlciA9IHJhdGVMaW1pdCh7IHdpbmRvd01zOiAxNSAqIDYwICogMTAw"
        "MCwgbWF4OiAzMCwgc3RhbmRhcmRIZWFkZXJzOiB0cnVlLCBsZWdhY3lIZWFkZXJzOiBmYWxzZSwg"
        "bWVzc2FnZTogeyBlcnJvcjogJ1Ryb3AgZGUgcmVxdWV0ZXMuIFJlZXNzYXlleiBwbHVzIHRhcmQu"
        "JyB9IH0pOwoKYXBwLmdldCgnL2hlYWx0aCcsIChyZXEsIHJlcykgPT4gewogIHJlcy5qc29uKHsg"
        "c3RhdHVzOiBkYiA/ICdvaycgOiAnZGJfZXJyb3InIH0pOwp9KTsKCmFwcC51c2UoJy9hcGknLCAo"
        "cmVxLCByZXMsIG5leHQpID0+IHsKICBpZiAoIWRiKSByZXR1cm4gcmVzLnN0YXR1cyg1MDMpLmpz"
        "b24oeyBlcnJvcjogJ0Jhc2UgZGUgZG9ubsOpZXMgbm9uIGNvbm5lY3TDqWUuIFbDqXJpZmlleiBN"
        "eVNRTC4nIH0pOwogIG5leHQoKTsKfSk7Cgpjb25zdCBGSUVMRF9NQVggPSB7IHVzZXJuYW1lOiAz"
        "MiwgcGFzc3dvcmQ6IDEyOCwgbm90ZTogNTAwLCB0dW5uZWxfdHlwZTogMzIgfTsKZnVuY3Rpb24g"
        "dmFsaWRhdGVGaWVsZHMoYm9keSkgewogIGZvciAoY29uc3QgW2ZpZWxkLCBtYXhMZW5dIG9mIE9i"
        "amVjdC5lbnRyaWVzKEZJRUxEX01BWCkpIHsKICAgIGlmIChib2R5W2ZpZWxkXSAhPT0gdW5kZWZp"
        "bmVkICYmIGJvZHlbZmllbGRdICE9PSBudWxsKSB7CiAgICAgIGlmICh0eXBlb2YgYm9keVtmaWVs"
        "ZF0gIT09ICdzdHJpbmcnKSBjb250aW51ZTsKICAgICAgaWYgKGJvZHlbZmllbGRdLmxlbmd0aCA+"
        "IG1heExlbikgewogICAgICAgIHRocm93IG5ldyBFcnJvcihgTGUgY2hhbXAgIiR7ZmllbGR9IiBu"
        "ZSBkb2l0IHBhcyBkZXBhc3NlciAke21heExlbn0gY2FyYWN0ZXJlc2ApOwogICAgICB9CiAgICAg"
        "IGlmIChmaWVsZCA9PT0gJ3Bhc3N3b3JkJyAmJiAvW1xyXG58XS8udGVzdChib2R5W2ZpZWxkXSkp"
        "IHsKICAgICAgICB0aHJvdyBuZXcgRXJyb3IoJ0xlIG1vdCBkZSBwYXNzZSBuZSBkb2l0IHBhcyBj"
        "b250ZW5pciBkZSBzYXV0IGRlIGxpZ25lIG5pICJ8IicpOwogICAgICB9CiAgICB9CiAgfQp9CmNv"
        "bnN0IGlucHV0VmFsaWRhdGlvbiA9IChyZXEsIHJlcywgbmV4dCkgPT4gewogIHRyeSB7CiAgICBp"
        "ZiAocmVxLmJvZHkgJiYgdHlwZW9mIHJlcS5ib2R5ID09PSAnb2JqZWN0JykgdmFsaWRhdGVGaWVs"
        "ZHMocmVxLmJvZHkpOwogICAgbmV4dCgpOwogIH0gY2F0Y2ggKGUpIHsgcmVzLnN0YXR1cyg0MDAp"
        "Lmpzb24oeyBlcnJvcjogZS5tZXNzYWdlIH0pOyB9Cn07CmFwcC51c2UoJy9hcGknLCBpbnB1dFZh"
        "bGlkYXRpb24pOwoKY29uc3QgRlJPTlRFTkQgPSBwYXRoLmpvaW4oX19kaXJuYW1lLCAnZnJvbnRl"
        "bmQnKTsKaWYgKCFmcy5leGlzdHNTeW5jKEZST05URU5EKSkgewogIGNvbnNvbGUuZXJyb3IoYFtT"
        "VEFUSUNdIEVSUkVVUiA6IGRvc3NpZXIgZnJvbnRlbmQgaW50cm91dmFibGUg4oaSICR7RlJPTlRF"
        "TkR9YCk7Cn0KCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PQovLyBCUlVURS1GT1JDRQovLyA9PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KY29uc3QgTUFYX0FUVCAgID0g"
        "cGFyc2VJbnQocHJvY2Vzcy5lbnYuTUFYX0xPR0lOX0FUVEVNUFRTICAgfHwgJzUnKTsKY29uc3Qg"
        "QkxPQ0tfTUlOID0gcGFyc2VJbnQocHJvY2Vzcy5lbnYuQkxPQ0tfRFVSQVRJT05fTUlOVVRFUyB8"
        "fCAnMzAnKTsKCmFzeW5jIGZ1bmN0aW9uIGNoZWNrQnJ1dGVGb3JjZShpcCkgewogIHRyeSB7CiAg"
        "ICBjb25zdCBbcm93c10gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUICogRlJPTSBsb2dpbl9hdHRl"
        "bXB0cyBXSEVSRSBpcF9hZGRyZXNzID0gPycsIFtpcF0pOwogICAgaWYgKCFyb3dzLmxlbmd0aCkg"
        "cmV0dXJuIG51bGw7CiAgICBjb25zdCByID0gcm93c1swXTsKICAgIGlmIChyLmJsb2NrZWRfdW50"
        "aWwgJiYgbmV3IERhdGUoci5ibG9ja2VkX3VudGlsKSA+IG5ldyBEYXRlKCkpIHsKICAgICAgY29u"
        "c3QgbWlucyA9IE1hdGguY2VpbCgobmV3IERhdGUoci5ibG9ja2VkX3VudGlsKSAtIG5ldyBEYXRl"
        "KCkpIC8gNjAwMDApOwogICAgICByZXR1cm4gYElQIGJsb3F1w6llLiBSw6llc3NheWV6IGRhbnMg"
        "JHttaW5zfSBtaW4uYDsKICAgIH0KICAgIGlmIChyLmF0dGVtcHRzID49IE1BWF9BVFQpIHsKICAg"
        "ICAgY29uc3QgdW50aWwgPSBuZXcgRGF0ZShEYXRlLm5vdygpICsgQkxPQ0tfTUlOICogNjAwMDAp"
        "OwogICAgICBhd2FpdCBkYi5xdWVyeSgnVVBEQVRFIGxvZ2luX2F0dGVtcHRzIFNFVCBibG9ja2Vk"
        "X3VudGlsPT8sIGxhc3RfYXR0ZW1wdD1OT1coKSBXSEVSRSBpcF9hZGRyZXNzPT8nLCBbdW50aWws"
        "IGlwXSk7CiAgICAgIHJldHVybiBgVHJvcCBkZSB0ZW50YXRpdmVzLiBJUCBibG9xdcOpZSAke0JM"
        "T0NLX01JTn0gbWludXRlcy5gOwogICAgfQogICAgcmV0dXJuIG51bGw7CiAgfSBjYXRjaCB7IHJl"
        "dHVybiBudWxsOyB9Cn0KYXN5bmMgZnVuY3Rpb24gZmFpbEF0dGVtcHQoaXApIHsKICB0cnkgewog"
        "ICAgY29uc3QgW3JdID0gYXdhaXQgZGIucXVlcnkoJ1NFTEVDVCBpZCBGUk9NIGxvZ2luX2F0dGVt"
        "cHRzIFdIRVJFIGlwX2FkZHJlc3M9PycsIFtpcF0pOwogICAgaWYgKHIubGVuZ3RoKSBhd2FpdCBk"
        "Yi5xdWVyeSgnVVBEQVRFIGxvZ2luX2F0dGVtcHRzIFNFVCBhdHRlbXB0cz1hdHRlbXB0cysxLCBs"
        "YXN0X2F0dGVtcHQ9Tk9XKCkgV0hFUkUgaXBfYWRkcmVzcz0/JywgW2lwXSk7CiAgICBlbHNlIGF3"
        "YWl0IGRiLnF1ZXJ5KCdJTlNFUlQgSU5UTyBsb2dpbl9hdHRlbXB0cyAoaXBfYWRkcmVzcykgVkFM"
        "VUVTICg/KScsIFtpcF0pOwogIH0gY2F0Y2gge30KfQphc3luYyBmdW5jdGlvbiBjbGVhckF0dGVt"
        "cHRzKGlwKSB7CiAgdHJ5IHsgYXdhaXQgZGIucXVlcnkoJ0RFTEVURSBGUk9NIGxvZ2luX2F0dGVt"
        "cHRzIFdIRVJFIGlwX2FkZHJlc3M9PycsIFtpcF0pOyB9IGNhdGNoIHt9Cn0KCi8vID09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBK"
        "V1QgTUlERExFV0FSRSArIFNFU1NJT05TIChjb29raWVzIGh0dHBPbmx5LCByw6l2b2NhYmxlcywg"
        "cm90YXRpb24pCi8vIEFjY2VzcyB0b2tlbiBjb3VydCAoMTUgbWluIHBhciBkw6lmYXV0KSBhZG9z"
        "c8OpIMOgIHVuZSBzZXNzaW9uIGVuIGJhc2UgOwovLyByZWZyZXNoIHRva2VuIG9wYXF1ZSByb3Rh"
        "dGlmICg3IGopLiBSw6l2b2NhdGlvbiBpbW3DqWRpYXRlIHBvc3NpYmxlLgovLyA9PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KZnVuY3Rp"
        "b24gcGFyc2VDb29raWVzKHJlcSkgewogIGNvbnN0IG91dCA9IHt9OwogIGZvciAoY29uc3QgcGFy"
        "dCBvZiBTdHJpbmcocmVxLmhlYWRlcnMuY29va2llIHx8ICcnKS5zcGxpdCgnOycpKSB7CiAgICBj"
        "b25zdCBpID0gcGFydC5pbmRleE9mKCc9Jyk7CiAgICBpZiAoaSA+IDApIG91dFtwYXJ0LnNsaWNl"
        "KDAsIGkpLnRyaW0oKV0gPSBkZWNvZGVVUklDb21wb25lbnQocGFydC5zbGljZShpICsgMSkudHJp"
        "bSgpKTsKICB9CiAgcmV0dXJuIG91dDsKfQpmdW5jdGlvbiBjb29raWVTZWN1cmUocmVxKSB7CiAg"
        "cmV0dXJuIHJlcS5zZWN1cmUgfHwgU3RyaW5nKHJlcS5oZWFkZXJzWyd4LWZvcndhcmRlZC1wcm90"
        "byddIHx8ICcnKSA9PT0gJ2h0dHBzJzsKfQpmdW5jdGlvbiBzZXRBdXRoQ29va2llcyhyZXEsIHJl"
        "cywgYWNjZXNzLCByZWZyZXNoKSB7CiAgY29uc3QgcyA9IGNvb2tpZVNlY3VyZShyZXEpID8gJzsg"
        "U2VjdXJlJyA6ICcnOwogIHJlcy5zZXRIZWFkZXIoJ1NldC1Db29raWUnLCBbCiAgICBga2hfYXQ9"
        "JHthY2Nlc3N9OyBQYXRoPS9hcGkvOyBIdHRwT25seTsgU2FtZVNpdGU9U3RyaWN0OyBNYXgtQWdl"
        "PTkwMCR7c31gLAogICAgYGtoX3J0PSR7cmVmcmVzaH07IFBhdGg9L2FwaS9hdXRoLzsgSHR0cE9u"
        "bHk7IFNhbWVTaXRlPVN0cmljdDsgTWF4LUFnZT02MDQ4MDAke3N9YCwKICBdKTsKfQpmdW5jdGlv"
        "biBjbGVhckF1dGhDb29raWVzKHJlcSwgcmVzKSB7CiAgY29uc3QgcyA9IGNvb2tpZVNlY3VyZShy"
        "ZXEpID8gJzsgU2VjdXJlJyA6ICcnOwogIHJlcy5zZXRIZWFkZXIoJ1NldC1Db29raWUnLCBbCiAg"
        "ICBga2hfYXQ9OyBQYXRoPS9hcGkvOyBIdHRwT25seTsgU2FtZVNpdGU9U3RyaWN0OyBNYXgtQWdl"
        "PTAke3N9YCwKICAgIGBraF9ydD07IFBhdGg9L2FwaS9hdXRoLzsgSHR0cE9ubHk7IFNhbWVTaXRl"
        "PVN0cmljdDsgTWF4LUFnZT0wJHtzfWAsCiAgXSk7Cn0KZnVuY3Rpb24gc2hhMjU2aGV4KHYpIHsg"
        "cmV0dXJuIGNyeXB0by5jcmVhdGVIYXNoKCdzaGEyNTYnKS51cGRhdGUoU3RyaW5nKHYpKS5kaWdl"
        "c3QoJ2hleCcpOyB9CmZ1bmN0aW9uIHNxbER0KGQpIHsgcmV0dXJuIGQudG9JU09TdHJpbmcoKS5z"
        "bGljZSgwLCAxOSkucmVwbGFjZSgnVCcsICcgJyk7IH0KYXN5bmMgZnVuY3Rpb24gY3JlYXRlU2Vz"
        "c2lvbihyZXEsIHJlcywgYWNjb3VudFR5cGUsIGFjY291bnRJZCwgdXNlcm5hbWUsIHJvbGUpIHsK"
        "ICBjb25zdCBzaWQgPSBjcnlwdG8ucmFuZG9tQnl0ZXMoMTYpLnRvU3RyaW5nKCdoZXgnKTsKICBj"
        "b25zdCByZWZyZXNoID0gY3J5cHRvLnJhbmRvbUJ5dGVzKDMyKS50b1N0cmluZygnYmFzZTY0dXJs"
        "Jyk7CiAgY29uc3QgZXhwID0gbmV3IERhdGUoRGF0ZS5ub3coKSArIDcgKiA4NjQwMDAwMCk7CiAg"
        "Y29uc3QgW2luc10gPSBhd2FpdCBkYi5xdWVyeSgKICAgICdJTlNFUlQgSU5UTyBzZXNzaW9ucyAo"
        "c2lkLGFjY291bnRfdHlwZSxhY2NvdW50X2lkLHJlZnJlc2hfaGFzaCxleHBpcmVzX2F0LGlwX2Fk"
        "ZHJlc3MpIFZBTFVFUyAoPyw/LD8sPyw/LD8pJywKICAgIFtzaWQsIGFjY291bnRUeXBlLCBhY2Nv"
        "dW50SWQsIHNoYTI1NmhleChyZWZyZXNoKSwgc3FsRHQoZXhwKSwgcmVxLmlwIHx8IG51bGxdKTsK"
        "ICBjb25zdCBhY2Nlc3MgPSBqd3Quc2lnbih7IGlkOiBhY2NvdW50SWQsIHVzZXJuYW1lLCByb2xl"
        "LCBzaWQgfSwgcHJvY2Vzcy5lbnYuSldUX1NFQ1JFVCwKICAgIHsgZXhwaXJlc0luOiBwcm9jZXNz"
        "LmVudi5KV1RfRVhQSVJFU19JTiB8fCAnMTVtJywgYWxnb3JpdGhtOiAnSFMyNTYnIH0pOwogIHNl"
        "dEF1dGhDb29raWVzKHJlcSwgcmVzLCBhY2Nlc3MsIHJlZnJlc2gpOwogIHJldHVybiB7IHNpZCwg"
        "YWNjZXNzLCByZWZyZXNoLCBzZXNzaW9uSWQ6IGlucy5pbnNlcnRJZCB9Owp9CmFzeW5jIGZ1bmN0"
        "aW9uIHJldm9rZVNlc3Npb24oc2lkKSB7CiAgaWYgKCFzaWQpIHJldHVybjsKICB0cnkgeyBhd2Fp"
        "dCBkYi5xdWVyeSgnVVBEQVRFIHNlc3Npb25zIFNFVCByZXZva2VkX2F0PU5PVygpIFdIRVJFIHNp"
        "ZD0/IEFORCByZXZva2VkX2F0IElTIE5VTEwnLCBbc2lkXSk7IH0gY2F0Y2gge30KfQphc3luYyBm"
        "dW5jdGlvbiByZXZva2VBY2NvdW50U2Vzc2lvbnMoYWNjb3VudFR5cGUsIGFjY291bnRJZCkgewog"
        "IHRyeSB7IGF3YWl0IGRiLnF1ZXJ5KCdVUERBVEUgc2Vzc2lvbnMgU0VUIHJldm9rZWRfYXQ9Tk9X"
        "KCkgV0hFUkUgYWNjb3VudF90eXBlPT8gQU5EIGFjY291bnRfaWQ9PyBBTkQgcmV2b2tlZF9hdCBJ"
        "UyBOVUxMJywgW2FjY291bnRUeXBlLCBhY2NvdW50SWRdKTsgfSBjYXRjaCB7fQp9CmZ1bmN0aW9u"
        "IGdldEFjY2Vzc1Rva2VuKHJlcSkgewogIGNvbnN0IGMgPSBwYXJzZUNvb2tpZXMocmVxKS5raF9h"
        "dDsKICBpZiAoYykgcmV0dXJuIGM7CiAgY29uc3QgaGVhZGVyID0gcmVxLmhlYWRlcnMuYXV0aG9y"
        "aXphdGlvbiB8fCAnJzsKICByZXR1cm4gaGVhZGVyLnN0YXJ0c1dpdGgoJ0JlYXJlciAnKSA/IGhl"
        "YWRlci5zbGljZSg3KSA6IG51bGw7Cn0KZnVuY3Rpb24gYXV0aChyb2xlcyA9IFtdKSB7CiAgcmV0"
        "dXJuIGFzeW5jIChyZXEsIHJlcywgbmV4dCkgPT4gewogICAgdHJ5IHsKICAgICAgY29uc3QgdG9r"
        "ZW4gPSBnZXRBY2Nlc3NUb2tlbihyZXEpOwogICAgICBpZiAoIXRva2VuKSByZXR1cm4gcmVzLnN0"
        "YXR1cyg0MDEpLmpzb24oeyBlcnJvcjogJ1Rva2VuIG1hbnF1YW50JyB9KTsKICAgICAgY29uc3Qg"
        "ZGVjb2RlZCA9IGp3dC52ZXJpZnkodG9rZW4sIHByb2Nlc3MuZW52LkpXVF9TRUNSRVQsIHsgYWxn"
        "b3JpdGhtczogWydIUzI1NiddIH0pOwogICAgICBpZiAocm9sZXMubGVuZ3RoICYmICFyb2xlcy5p"
        "bmNsdWRlcyhkZWNvZGVkLnJvbGUpKQogICAgICAgIHJldHVybiByZXMuc3RhdHVzKDQwMykuanNv"
        "bih7IGVycm9yOiAnQWNjw6hzIHJlZnVzw6knIH0pOwogICAgICBpZiAoIWRlY29kZWQuc2lkKSBy"
        "ZXR1cm4gcmVzLnN0YXR1cyg0MDEpLmpzb24oeyBlcnJvcjogJ1Nlc3Npb24gaW52YWxpZGUnIH0p"
        "OwogICAgICBjb25zdCBbW3Nlc3NdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxFQ1QgcmV2b2tlZF9h"
        "dCxleHBpcmVzX2F0IEZST00gc2Vzc2lvbnMgV0hFUkUgc2lkPT8nLCBbZGVjb2RlZC5zaWRdKTsK"
        "ICAgICAgaWYgKCFzZXNzIHx8IHNlc3MucmV2b2tlZF9hdCB8fCBuZXcgRGF0ZShzZXNzLmV4cGly"
        "ZXNfYXQpIDwgbmV3IERhdGUoKSkKICAgICAgICByZXR1cm4gcmVzLnN0YXR1cyg0MDEpLmpzb24o"
        "eyBlcnJvcjogJ1Nlc3Npb24gcsOpdm9xdcOpZSBvdSBleHBpcsOpZScgfSk7CiAgICAgIGlmIChk"
        "ZWNvZGVkLnJvbGUgPT09ICdhZG1pbicpIHsKICAgICAgICBjb25zdCBbW2FdXSA9IGF3YWl0IGRi"
        "LnF1ZXJ5KCdTRUxFQ1QgaWQgRlJPTSBhZG1pbnMgV0hFUkUgaWQ9PycsIFtkZWNvZGVkLmlkXSk7"
        "CiAgICAgICAgaWYgKCFhKSByZXR1cm4gcmVzLnN0YXR1cyg0MDEpLmpzb24oeyBlcnJvcjogJ0Nv"
        "bXB0ZSBkw6lzYWN0aXbDqScgfSk7CiAgICAgIH0KICAgICAgaWYgKGRlY29kZWQucm9sZSA9PT0g"
        "J3Jlc2VsbGVyJykgewogICAgICAgIGNvbnN0IFtbcl1dID0gYXdhaXQgZGIucXVlcnkoJ1NFTEVD"
        "VCBpc19hY3RpdmUsIGV4cGlyZXNfYXQgRlJPTSByZXNlbGxlcnMgV0hFUkUgaWQ9PycsIFtkZWNv"
        "ZGVkLmlkXSk7CiAgICAgICAgaWYgKCFyIHx8ICFyLmlzX2FjdGl2ZSkgcmV0dXJuIHJlcy5zdGF0"
        "dXMoNDAxKS5qc29uKHsgZXJyb3I6ICdDb21wdGUgZMOpc2FjdGl2w6knIH0pOwogICAgICAgIGlm"
        "IChuZXcgRGF0ZShyLmV4cGlyZXNfYXQpIDwgbmV3IERhdGUoKSkgewogICAgICAgICAgYXdhaXQg"
        "Y2xlYW51cFJlc2VsbGVyKGRlY29kZWQuaWQpOwogICAgICAgICAgYXdhaXQgZGIucXVlcnkoJ0RF"
        "TEVURSBGUk9NIHJlc2VsbGVycyBXSEVSRSBpZD0/JywgW2RlY29kZWQuaWRdKTsKICAgICAgICAg"
        "IHJldHVybiByZXMuc3RhdHVzKDQwMSkuanNvbih7IGVycm9yOiAnQ29tcHRlIGV4cGlyw6kg4oCU"
        "IGFjY8OocyByw6l2b3F1w6knIH0pOwogICAgICAgIH0KICAgICAgfQogICAgICByZXEudXNlciA9"
        "IGRlY29kZWQ7CiAgICAgIG5leHQoKTsKICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgcmV0dXJuIHJl"
        "cy5zdGF0dXMoNDAxKS5qc29uKHsgZXJyb3I6ICdUb2tlbiBpbnZhbGlkZSBvdSBleHBpcsOpJyB9"
        "KTsKICAgIH0KICB9Owp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT0KLy8gTE9HR0VSCi8vID09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQphc3luYyBmdW5jdGlvbiBs"
        "b2coYWN0b3JUeXBlLCBhY3RvcklkLCBhY3Rpb24sIHRhcmdldFR5cGUsIHRhcmdldElkLCBkZXRh"
        "aWxzLCBpcCkgewogIHRyeSB7CiAgICBhd2FpdCBkYi5xdWVyeSgKICAgICAgJ0lOU0VSVCBJTlRP"
        "IGFjdGl2aXR5X2xvZ3MgKGFjdG9yX3R5cGUsYWN0b3JfaWQsYWN0aW9uLHRhcmdldF90eXBlLHRh"
        "cmdldF9pZCxkZXRhaWxzLGlwX2FkZHJlc3MpIFZBTFVFUyAoPyw/LD8sPyw/LD8sPyknLAogICAg"
        "ICBbYWN0b3JUeXBlLCBhY3RvcklkLCBhY3Rpb24sIHRhcmdldFR5cGV8fG51bGwsIHRhcmdldElk"
        "fHxudWxsLCBkZXRhaWxzID8gSlNPTi5zdHJpbmdpZnkoc2FuaXRpemVMb2coZGV0YWlscykpIDog"
        "bnVsbCwgaXB8fG51bGxdCiAgICApOwogIH0gY2F0Y2gge30KfQoKLy8gPT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIFRVTk5FTCBN"
        "QU5BR0VSCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PQovLyBMZSBwYW5lbCB0b3VybmUgU0FOUyBwcml2aWxlZ2VzIDogdG91dGUg"
        "YWN0aW9uIHN5c3TDqG1lICh1c2VyYWRkLCBuZnQsCi8vIHN5c3RlbWN0bOKApikgcGFzc2UgcGFy"
        "IGtpZ2htdS1wcml2ZCAoc29ja2V0IFVuaXggcm9vdCwgYXJndiBzYW5zIHNoZWxsKS4KY29uc3Qg"
        "UFJJVl9TT0NLID0gcHJvY2Vzcy5lbnYuS0hNX1BSSVZfU09DSyB8fCAnL3J1bi9raWdobXUtcHJp"
        "di9wcml2LnNvY2snOwpmdW5jdGlvbiBwcml2Q2FsbChwYXlsb2FkKSB7CiAgcmV0dXJuIG5ldyBQ"
        "cm9taXNlKChyZXNvbHZlLCByZWplY3QpID0+IHsKICAgIGNvbnN0IHNvY2sgPSBuZXQuY29ubmVj"
        "dChQUklWX1NPQ0spOwogICAgbGV0IGJ1ZiA9ICcnOwogICAgY29uc3QgdGltZXIgPSBzZXRUaW1l"
        "b3V0KCgpID0+IHsgdHJ5IHsgc29jay5kZXN0cm95KCk7IH0gY2F0Y2gge30gcmVqZWN0KG5ldyBF"
        "cnJvcigna2lnaG11LXByaXZkOiB0aW1lb3V0JykpOyB9LCAyMDAwMCk7CiAgICBzb2NrLnNldEVu"
        "Y29kaW5nKCd1dGY4Jyk7CiAgICBzb2NrLm9uKCdjb25uZWN0JywgKCkgPT4gc29jay53cml0ZShK"
        "U09OLnN0cmluZ2lmeShwYXlsb2FkKSArICdcbicpKTsKICAgIHNvY2sub24oJ2RhdGEnLCBkID0+"
        "IHsgYnVmICs9IGQ7IH0pOwogICAgc29jay5vbignZW5kJywgKCkgPT4gewogICAgICBjbGVhclRp"
        "bWVvdXQodGltZXIpOwogICAgICB0cnkgewogICAgICAgIGNvbnN0IHIgPSBKU09OLnBhcnNlKGJ1"
        "Zi50cmltKCkgfHwgJ3t9Jyk7CiAgICAgICAgaWYgKHIub2spIHJlc29sdmUocik7CiAgICAgICAg"
        "ZWxzZSByZWplY3QobmV3IEVycm9yKHIuZXJyb3IgfHwgJ2tpZ2htdS1wcml2ZDogw6ljaGVjJykp"
        "OwogICAgICB9IGNhdGNoIHsgcmVqZWN0KG5ldyBFcnJvcigna2lnaG11LXByaXZkOiByw6lwb25z"
        "ZSBpbGxpc2libGUnKSk7IH0KICAgIH0pOwogICAgc29jay5vbignZXJyb3InLCBlID0+IHsgY2xl"
        "YXJUaW1lb3V0KHRpbWVyKTsgcmVqZWN0KGUpOyB9KTsKICB9KTsKfQpjb25zdCByZWFkSnNvbiAg"
        "PSAocCkgPT4geyB0cnkgeyByZXR1cm4gSlNPTi5wYXJzZShmcy5yZWFkRmlsZVN5bmMocCwgJ3V0"
        "ZjgnKSk7IH0gY2F0Y2ggeyByZXR1cm4gbnVsbDsgfSB9Owpjb25zdCBfZ3JwR2lkID0gKCgpID0+"
        "IHsgdHJ5IHsgcmV0dXJuIHJlcXVpcmUoJ2dycCcpLmdldGdybmFtKCdraWdobXUtcGFuZWwnKS5n"
        "cl9naWQ7IH0gY2F0Y2ggeyByZXR1cm4gbnVsbDsgfSB9KSgpOwpjb25zdCB3cml0ZUpzb24gPSAo"
        "cCwgZCkgPT4geyB0cnkgeyBmcy53cml0ZUZpbGVTeW5jKHAsIEpTT04uc3RyaW5naWZ5KGQsIG51"
        "bGwsIDIpKTsgdHJ5IHsgZnMuY2htb2RTeW5jKHAsIDBvNjYwKTsgaWYgKF9ncnBHaWQpIGZzLmNo"
        "b3duU3luYyhwLCAwLCBfZ3JwR2lkKTsgfSBjYXRjaCB7fSB9IGNhdGNoKGUpIHsgY29uc29sZS5l"
        "cnJvcihgW1RVTk5FTF0gd3JpdGVKc29uKCR7cH0pOmAsIGUubWVzc2FnZSk7IH0gfTsKCmFzeW5j"
        "IGZ1bmN0aW9uIHJlc3RhcnRTZXJ2aWNlKHN2YykgewogIHRyeSB7IGF3YWl0IHByaXZDYWxsKHsg"
        "b3A6ICdyZXN0YXJ0Jywgc2VydmljZTogc3ZjIH0pOyByZXR1cm4gdHJ1ZTsgfQogIGNhdGNoIChl"
        "KSB7IGNvbnNvbGUuZXJyb3IoYFtUVU5ORUxdIHJlc3RhcnQgJHtzdmN9OmAsIGUubWVzc2FnZSk7"
        "IHJldHVybiBmYWxzZTsgfQp9CgovLyDilIDilIAgS0lHSE1VIE1FVEEgOiAvZXRjL2tpZ2htdS91"
        "c2Vycy88dXNlcj4g4pSA4pSACi8vIExlIHBhbm5lYXUgZGUgY29udHLDtGxlIFZQUyAodGVybWlu"
        "YWwsIGluc3RhbGwyLTItMS5weSkgbGlzdGUgZXQgbW9kaWZpZSBsZXMKLy8gY29tcHRlcyBVTklR"
        "VUVNRU5UIGRlcHVpcyBjZXMgZmljaGllcnMgKFVTRVJESVIsIF9tZXRhX2dldC9fbWV0YV9zZXQp"
        "LgovLyBMZSBwYW5lbCB3ZWIgbmUgbGVzIGNyw6lhaXQgamFtYWlzIDogdW4gY29tcHRlIGNyw6nD"
        "qSB2aWEgbGUgd2ViIG4nYXBwYXJhaXNzYWl0Ci8vIGRvbmMgcGFzIGRhbnMgbGUgcGFubmVhdSBW"
        "UFMuIE9uIMOpY3JpdCBsYSBtw6l0YSBkYW5zIGxlIE3Dik1FIGZvcm1hdCBxdWUKLy8gd3JpdGVf"
        "bWV0YSgpIGR1IHBhbm5lYXUgdGVybWluYWwgKHByb3RvL2V4cC9jcmVhdGVkL2xpbWl0L3Bhc3Mv"
        "dXVpZC9xdW90YSkuCmNvbnN0IEtJR0hNVV9VU0VSRElSID0gJy9ldGMva2lnaG11L3VzZXJzJzsK"
        "ZnVuY3Rpb24gX2tpZ2htdVByb3RvKHR1bm5lbF90eXBlKSB7CiAgaWYgKCF0dW5uZWxfdHlwZSkg"
        "cmV0dXJuIG51bGw7CiAgY29uc3QgdCA9IFN0cmluZyh0dW5uZWxfdHlwZSkudG9Mb3dlckNhc2Uo"
        "KTsKICBpZiAodC5zdGFydHNXaXRoKCdzc2gtJykgfHwgdCA9PT0gJ3NzaCcpIHJldHVybiAnc3No"
        "JzsKICBpZiAodCA9PT0gJ3VkcC16aXZwbicgfHwgdCA9PT0gJ3ppdnBuJykgcmV0dXJuICd6aXZw"
        "bic7CiAgaWYgKHQgPT09ICd1ZHAtaHlzdGVyaWEnIHx8IHQgPT09ICdoeXN0ZXJpYScpIHJldHVy"
        "biAnaHlzdGVyaWEnOwogIGlmICh0ID09PSAndjJyYXktZmFzdGRucycgfHwgdCA9PT0gJ3YycmF5"
        "ZG5zJykgcmV0dXJuICd2MnJheWRucyc7CiAgaWYgKFsndmxlc3MnLCAndm1lc3MnLCAndHJvamFu"
        "J10uaW5jbHVkZXModCkpIHJldHVybiB0OwogIHJldHVybiBudWxsOwp9CmZ1bmN0aW9uIF9tZXRh"
        "Q2xlYW4odikgeyByZXR1cm4gU3RyaW5nKHYgPz8gJycpLnJlcGxhY2UoL1tcclxuXSsvZywgJycp"
        "OyB9CmZ1bmN0aW9uIF9tZXRhVmFsaWRVc2VyKHVzZXJuYW1lKSB7CiAgcmV0dXJuIC9eW2EtekEt"
        "WjAtOS5fLV17MSwzMn0kLy50ZXN0KHVzZXJuYW1lKSAmJiAhdXNlcm5hbWUuc3RhcnRzV2l0aCgn"
        "LicpOwp9CmZ1bmN0aW9uIF9tZXRhUmVhZCh1c2VybmFtZSkgewogIGNvbnN0IG1hcCA9IHt9OyBj"
        "b25zdCBvcmRlciA9IFtdOwogIHRyeSB7CiAgICBjb25zdCB0eHQgPSBmcy5yZWFkRmlsZVN5bmMo"
        "YCR7S0lHSE1VX1VTRVJESVJ9LyR7dXNlcm5hbWV9YCwgJ3V0ZjgnKTsKICAgIGZvciAoY29uc3Qg"
        "bGluZSBvZiB0eHQuc3BsaXQoJ1xuJykpIHsKICAgICAgY29uc3QgaSA9IGxpbmUuaW5kZXhPZign"
        "PScpOwogICAgICBpZiAoaSA+IDApIHsgY29uc3QgayA9IGxpbmUuc2xpY2UoMCwgaSkudHJpbSgp"
        "OyBpZiAoayAmJiAhKGsgaW4gbWFwKSkgb3JkZXIucHVzaChrKTsgbWFwW2tdID0gbGluZS5zbGlj"
        "ZShpICsgMSk7IH0KICAgIH0KICB9IGNhdGNoIHt9CiAgcmV0dXJuIHsgbWFwLCBvcmRlciB9Owp9"
        "CmZ1bmN0aW9uIF9tZXRhV3JpdGVBdG9taWModXNlcm5hbWUsIGVudHJpZXMpIHsKICBjb25zdCBi"
        "b2R5ID0gZW50cmllcy5tYXAoKFtrLCB2XSkgPT4gYCR7a309JHt2fWApLmpvaW4oJ1xuJykgKyAn"
        "XG4nOwogIGZzLm1rZGlyU3luYyhLSUdITVVfVVNFUkRJUiwgeyByZWN1cnNpdmU6IHRydWUsIG1v"
        "ZGU6IDBvNzAwIH0pOwogIHRyeSB7IGZzLmNobW9kU3luYyhLSUdITVVfVVNFUkRJUiwgMG83MDAp"
        "OyB9IGNhdGNoIHt9CiAgY29uc3QgdG1wID0gYCR7S0lHSE1VX1VTRVJESVJ9Ly4ke3VzZXJuYW1l"
        "fS4ke3Byb2Nlc3MucGlkfS5tZXRhLnRtcGA7CiAgdHJ5IHsKICAgIGZzLndyaXRlRmlsZVN5bmMo"
        "dG1wLCBib2R5LCB7IG1vZGU6IDBvNjAwIH0pOwogICAgZnMucmVuYW1lU3luYyh0bXAsIGAke0tJ"
        "R0hNVV9VU0VSRElSfS8ke3VzZXJuYW1lfWApOwogICAgdHJ5IHsgZnMuY2htb2RTeW5jKGAke0tJ"
        "R0hNVV9VU0VSRElSfS8ke3VzZXJuYW1lfWAsIDBvNjAwKTsgfSBjYXRjaCB7fQogIH0gY2F0Y2gg"
        "KGUpIHsKICAgIHRyeSB7IGZzLnVubGlua1N5bmModG1wKTsgfSBjYXRjaCB7fQogICAgdGhyb3cg"
        "ZTsKICB9Cn0KZnVuY3Rpb24ga2lnaG11TWV0YVdyaXRlKGNsaWVudCwgb3B0cyA9IHt9KSB7CiAg"
        "dHJ5IHsKICAgIGlmICghY2xpZW50IHx8ICFjbGllbnQudXNlcm5hbWUpIHJldHVybiBmYWxzZTsK"
        "ICAgIGNvbnN0IHVzZXJuYW1lID0gU3RyaW5nKGNsaWVudC51c2VybmFtZSkudHJpbSgpOwogICAg"
        "aWYgKCFfbWV0YVZhbGlkVXNlcih1c2VybmFtZSkpIHJldHVybiBmYWxzZTsKICAgIGNvbnN0IHBy"
        "b3RvID0gX2tpZ2htdVByb3RvKGNsaWVudC50dW5uZWxfdHlwZSB8fCBjbGllbnQucHJvdG8pOwog"
        "ICAgaWYgKCFwcm90bykgcmV0dXJuIGZhbHNlOwogICAgY29uc3QgeyBtYXA6IG9sZCwgb3JkZXIg"
        "fSA9IF9tZXRhUmVhZCh1c2VybmFtZSk7CiAgICBjb25zdCBleHBSYXcgPSAoY2xpZW50LmV4cGly"
        "ZXNfYXQgIT09IHVuZGVmaW5lZCAmJiBjbGllbnQuZXhwaXJlc19hdCAhPT0gbnVsbCAmJiBjbGll"
        "bnQuZXhwaXJlc19hdCAhPT0gJycpCiAgICAgID8gU3RyaW5nKGNsaWVudC5leHBpcmVzX2F0KSA6"
        "IChvbGQuZXhwIHx8ICcnKTsKICAgIGNvbnN0IGV4cERhdGUgPSAoZXhwUmF3ICYmICFpc05hTihE"
        "YXRlLnBhcnNlKGV4cFJhdykpKQogICAgICA/IG5ldyBEYXRlKGV4cFJhdykudG9JU09TdHJpbmco"
        "KS5zcGxpdCgnVCcpWzBdIDogX21ldGFDbGVhbihleHBSYXcpLnNwbGl0KCcgJylbMF07CiAgICBs"
        "ZXQgcXVvdGE7CiAgICBpZiAoY2xpZW50LmRhdGFfbGltaXRfZ2IgIT09IHVuZGVmaW5lZCAmJiBj"
        "bGllbnQuZGF0YV9saW1pdF9nYiAhPT0gbnVsbCAmJiBjbGllbnQuZGF0YV9saW1pdF9nYiAhPT0g"
        "JycpIHF1b3RhID0gU3RyaW5nKHBhcnNlRmxvYXQoY2xpZW50LmRhdGFfbGltaXRfZ2IpIHx8IDAp"
        "OwogICAgZWxzZSBpZiAob2xkLnF1b3RhICE9PSB1bmRlZmluZWQpIHF1b3RhID0gb2xkLnF1b3Rh"
        "OwogICAgZWxzZSBxdW90YSA9ICcwJzsKICAgIGNvbnN0IGVudHJpZXMgPSBbXTsKICAgIGNvbnN0"
        "IHNlZW4gPSBuZXcgU2V0KCk7CiAgICBjb25zdCBwdXQgPSAoaywgdikgPT4geyBpZiAodiAhPT0g"
        "dW5kZWZpbmVkICYmIHYgIT09IG51bGwgJiYgdiAhPT0gJycgJiYgIXNlZW4uaGFzKGspKSB7IHNl"
        "ZW4uYWRkKGspOyBlbnRyaWVzLnB1c2goW2ssIF9tZXRhQ2xlYW4odildKTsgfSB9OwogICAgcHV0"
        "KCdwcm90bycsIHByb3RvKTsKICAgIHNlZW4uYWRkKCdleHAnKTsgZW50cmllcy5wdXNoKFsnZXhw"
        "JywgX21ldGFDbGVhbihleHBEYXRlIHx8ICcnKV0pOwogICAgcHV0KCdjcmVhdGVkJywgb2xkLmNy"
        "ZWF0ZWQgfHwgbmV3IERhdGUoKS50b0lTT1N0cmluZygpLnNwbGl0KCdUJylbMF0pOwogICAgaWYg"
        "KHByb3RvID09PSAnc3NoJykgeyBwdXQoJ2xpbWl0Jywgb2xkLmxpbWl0IHx8ICcxJyk7IHB1dCgn"
        "cGFzcycsIHB3RGVjcnlwdChjbGllbnQucGFzc3dvcmQpID8/IG9sZC5wYXNzKTsgfQogICAgZWxz"
        "ZSBpZiAocHJvdG8gPT09ICd2bWVzcycgfHwgcHJvdG8gPT09ICd2bGVzcycpIHsgcHV0KCd1dWlk"
        "JywgY2xpZW50LnV1aWQgPz8gb2xkLnV1aWQpOyB9CiAgICBlbHNlIGlmIChwcm90byA9PT0gJ3Ry"
        "b2phbicpIHsgcHV0KCdwYXNzJywgY2xpZW50LnV1aWQgPz8gY2xpZW50LnBhc3N3b3JkID8/IG9s"
        "ZC5wYXNzKTsgfQogICAgZWxzZSBpZiAocHJvdG8gPT09ICd2MnJheWRucycpIHsgcHV0KCdwYXNz"
        "JywgY2xpZW50LnV1aWQgPz8gb2xkLnBhc3MpOyBwdXQoJ3V1aWQnLCBjbGllbnQudXVpZCA/PyBv"
        "bGQudXVpZCk7IH0KICAgIGVsc2UgeyBwdXQoJ3Bhc3MnLCBwd0RlY3J5cHQoY2xpZW50LnBhc3N3"
        "b3JkKSA/PyBvbGQucGFzcyk7IH0KICAgIHB1dCgncXVvdGEnLCBxdW90YSk7CiAgICBpZiAob3B0"
        "cy5sb2NrZWQgIT09IHVuZGVmaW5lZCkgcHV0KCdsb2NrZWQnLCBvcHRzLmxvY2tlZCk7CiAgICBl"
        "bHNlIGlmICghc2Vlbi5oYXMoJ2xvY2tlZCcpICYmIG9sZC5sb2NrZWQgPT09IHVuZGVmaW5lZCAm"
        "JiAoTnVtYmVyKGNsaWVudC5xdW90YV9ibG9ja2VkKSA9PT0gMSB8fCBOdW1iZXIoY2xpZW50Lmlz"
        "X2FjdGl2ZSkgPT09IDApKSBwdXQoJ2xvY2tlZCcsICcxJyk7CiAgICBmb3IgKGNvbnN0IGsgb2Yg"
        "b3JkZXIpIGlmICghc2Vlbi5oYXMoaykpIHB1dChrLCBvbGRba10pOwogICAgX21ldGFXcml0ZUF0"
        "b21pYyh1c2VybmFtZSwgZW50cmllcyk7CiAgICByZXR1cm4gdHJ1ZTsKICB9IGNhdGNoIChlKSB7"
        "CiAgICBjb25zb2xlLmVycm9yKGBbTUVUQV0gw6ljcml0dXJlIG3DqXRhIMOpY2hvdcOpZSAoJHtj"
        "bGllbnQgJiYgY2xpZW50LnVzZXJuYW1lfSk6YCwgZS5tZXNzYWdlKTsKICAgIHJldHVybiBmYWxz"
        "ZTsKICB9Cn0KZnVuY3Rpb24ga2lnaG11TWV0YVJlbW92ZSh1c2VybmFtZSkgewogIHRyeSB7CiAg"
        "ICBjb25zdCB1ID0gU3RyaW5nKHVzZXJuYW1lIHx8ICcnKS50cmltKCk7CiAgICBpZiAoIV9tZXRh"
        "VmFsaWRVc2VyKHUpKSByZXR1cm4gZmFsc2U7CiAgICBmcy51bmxpbmtTeW5jKGAke0tJR0hNVV9V"
        "U0VSRElSfS8ke3V9YCk7CiAgICByZXR1cm4gdHJ1ZTsKICB9IGNhdGNoIHsgcmV0dXJuIGZhbHNl"
        "OyB9Cn0KZnVuY3Rpb24ga2lnaG11TWV0YVNldCh1c2VybmFtZSwga2V5LCB2YWx1ZSkgewogIHRy"
        "eSB7CiAgICBjb25zdCB1ID0gU3RyaW5nKHVzZXJuYW1lIHx8ICcnKS50cmltKCk7CiAgICBpZiAo"
        "IV9tZXRhVmFsaWRVc2VyKHUpKSByZXR1cm4gZmFsc2U7CiAgICBjb25zdCB7IG1hcDogb2xkLCBv"
        "cmRlciB9ID0gX21ldGFSZWFkKHUpOwogICAgaWYgKCFvcmRlci5sZW5ndGgpIHJldHVybiBmYWxz"
        "ZTsKICAgIGNvbnN0IGVudHJpZXMgPSBbXTsKICAgIGxldCBkb25lID0gZmFsc2U7CiAgICBmb3Ig"
        "KGNvbnN0IGsgb2Ygb3JkZXIpIHsKICAgICAgaWYgKGsgPT09IGtleSkgeyBlbnRyaWVzLnB1c2go"
        "W2ssIF9tZXRhQ2xlYW4odmFsdWUpXSk7IGRvbmUgPSB0cnVlOyB9CiAgICAgIGVsc2UgZW50cmll"
        "cy5wdXNoKFtrLCBfbWV0YUNsZWFuKG9sZFtrXSldKTsKICAgIH0KICAgIGlmICghZG9uZSkgZW50"
        "cmllcy5wdXNoKFtrZXksIF9tZXRhQ2xlYW4odmFsdWUpXSk7CiAgICBfbWV0YVdyaXRlQXRvbWlj"
        "KHUsIGVudHJpZXMpOwogICAgcmV0dXJuIHRydWU7CiAgfSBjYXRjaCAoZSkgewogICAgY29uc29s"
        "ZS5lcnJvcihgW01FVEFdIHNldCAke2tleX0gw6ljaG91w6kgKCR7dXNlcm5hbWV9KTpgLCBlLm1l"
        "c3NhZ2UpOwogICAgcmV0dXJuIGZhbHNlOwogIH0KfQphc3luYyBmdW5jdGlvbiByZXN5bmNLaWdo"
        "bXVNZXRhKCkgewogIGlmICghZGIpIHJldHVybiB7IHN5bmNlZDogMCwgdG90YWw6IDAgfTsKICBj"
        "b25zdCBbcm93c10gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUIHVzZXJuYW1lLHBhc3N3b3JkLHV1"
        "aWQsdHVubmVsX3R5cGUsZXhwaXJlc19hdCxkYXRhX2xpbWl0X2diLGlzX2FjdGl2ZSxxdW90YV9i"
        "bG9ja2VkIEZST00gY2xpZW50cycpOwogIGxldCBzeW5jZWQgPSAwOwogIGZvciAoY29uc3QgYyBv"
        "ZiByb3dzKSB7CiAgICAvLyBraWdobXVNZXRhV3JpdGUgYXR0ZW5kIGxlIHBhc3N3b3JkIGVuIGNs"
        "YWlyIChpbCBsZSByZS1lbmNyeXB0ZSB2aWEKICAgIC8vIHB3RW5jcnlwdCBwb3VyIHNzaC96aXZw"
        "bi9oeXN0ZXJpYSkgOyBzYW5zIGNlIGTDqWNvZGFnZSwgdW4gdHJvamFuCiAgICAvLyBhdXJhaXQg"
        "c29uIHBhc3Mgw6ljcmFzw6kgcGFyIGxlIGNpcGhlcnRleHQgREIuCiAgICBpZiAoYyAmJiBjLnBh"
        "c3N3b3JkICYmIFN0cmluZyhjLnBhc3N3b3JkKS5zdGFydHNXaXRoKCdlbmM6djE6JykpIGMucGFz"
        "c3dvcmQgPSBwd0RlY3J5cHQoYy5wYXNzd29yZCk7CiAgICBpZiAoa2lnaG11TWV0YVdyaXRlKGMp"
        "KSBzeW5jZWQrKzsKICB9CiAgY29uc29sZS5sb2coYFtNRVRBXSBSZXN5bmMgL2V0Yy9raWdobXUv"
        "dXNlcnMgOiAke3N5bmNlZH0vJHtyb3dzLmxlbmd0aH0gY29tcHRlKHMpIHN5bmNocm9uaXPDqShz"
        "KWApOwogIHJldHVybiB7IHN5bmNlZCwgdG90YWw6IHJvd3MubGVuZ3RoIH07Cn0KCmFzeW5jIGZ1"
        "bmN0aW9uIGltcG9ydEtpZ2htdU1ldGFzVG9EYigpIHsKICAvLyBJbXBvcnQgdGVybWluYWwgLT4g"
        "cGFuZWwgd2ViIDogbGVzIG3DqXRhIC9ldGMva2lnaG11L3VzZXJzIChjcsOpw6llcyB2aWEgbGUK"
        "ICAvLyBwYW5uZWF1IFZQUykgZGV2aWVubmVudCBkZXMgY2xpZW50cyBEQiBzaSBhYnNlbnRzLCBw"
        "b3VyIHF1ZSBsZXMgZGV1eAogIC8vIHBhbm5lYXV4IHZvaWVudCBsZXMgbcOqbWVzIHV0aWxpc2F0"
        "ZXVycy4gQmVzdC1lZmZvcnQsIGlkZW1wb3RlbnQuCiAgaWYgKCFkYikgcmV0dXJuIHsgaW1wb3J0"
        "ZWQ6IDAgfTsKICBsZXQgbmFtZXMgPSBbXTsKICB0cnkgeyBuYW1lcyA9IGZzLnJlYWRkaXJTeW5j"
        "KEtJR0hNVV9VU0VSRElSKTsgfSBjYXRjaCB7fQogIGxldCBpbXBvcnRlZCA9IDA7CiAgZm9yIChj"
        "b25zdCBuYW1lIG9mIG5hbWVzKSB7CiAgICBpZiAoIW5hbWUgfHwgbmFtZS5zdGFydHNXaXRoKCcu"
        "JykpIGNvbnRpbnVlOwogICAgaWYgKCFmcy5leGlzdHNTeW5jKGAke0tJR0hNVV9VU0VSRElSfS8k"
        "e25hbWV9YCkpIGNvbnRpbnVlOwogICAgbGV0IG1hcDsKICAgIHRyeSB7ICh7IG1hcCB9ID0gX21l"
        "dGFSZWFkKG5hbWUpKTsgfSBjYXRjaCB7fQogICAgaWYgKCFtYXAgfHwgIW1hcC5wcm90bykgY29u"
        "dGludWU7CiAgICBjb25zdCBwcm90byA9IG1hcC5wcm90bzsKICAgIGxldCB0dW5uZWxfdHlwZSA9"
        "IG51bGw7CiAgICBpZiAocHJvdG8gPT09ICdzc2gnKSB0dW5uZWxfdHlwZSA9ICdzc2gtbXVsdGkn"
        "OwogICAgZWxzZSBpZiAocHJvdG8gPT09ICd6aXZwbicpIHR1bm5lbF90eXBlID0gJ3VkcC16aXZw"
        "bic7CiAgICBlbHNlIGlmIChwcm90byA9PT0gJ2h5c3RlcmlhJykgdHVubmVsX3R5cGUgPSAndWRw"
        "LWh5c3RlcmlhJzsKICAgIGVsc2UgaWYgKHByb3RvID09PSAndjJyYXlkbnMnKSB0dW5uZWxfdHlw"
        "ZSA9ICd2MnJheS1mYXN0ZG5zJzsKICAgIGVsc2UgaWYgKHByb3RvID09PSAndm1lc3MnIHx8IHBy"
        "b3RvID09PSAndmxlc3MnIHx8IHByb3RvID09PSAndHJvamFuJykgdHVubmVsX3R5cGUgPSBwcm90"
        "bzsKICAgIGVsc2UgY29udGludWU7CiAgICB0cnkgewogICAgICBjb25zdCBbZXhdID0gYXdhaXQg"
        "ZGIucXVlcnkoJ1NFTEVDVCBpZCBGUk9NIGNsaWVudHMgV0hFUkUgdXNlcm5hbWU9PyBMSU1JVCAx"
        "JywgW25hbWVdKTsKICAgICAgaWYgKGV4ICYmIGV4Lmxlbmd0aCkgY29udGludWU7CiAgICAgIGNv"
        "bnN0IGV4cFJhdyA9IFN0cmluZyhtYXAuZXhwIHx8ICcnKS50cmltKCk7CiAgICAgIGNvbnN0IGV4"
        "cERhdGUgPSAvXlxkezR9LVxkezJ9LVxkezJ9JC8udGVzdChleHBSYXcpID8gZXhwUmF3IDogJzIw"
        "OTktMTItMzEnOwogICAgICBjb25zdCBleHBWYWwgPSBgJHtleHBEYXRlfSAyMzo1OTo1OWA7CiAg"
        "ICAgIGxldCBwYXNzd29yZCA9IG51bGw7CiAgICAgIGxldCB1dWlkID0gbnVsbDsKICAgICAgaWYg"
        "KHByb3RvID09PSAnc3NoJyB8fCBwcm90byA9PT0gJ3ppdnBuJyB8fCBwcm90byA9PT0gJ2h5c3Rl"
        "cmlhJyB8fCBwcm90byA9PT0gJ3Ryb2phbicpIHsKICAgICAgICBpZiAobWFwLnBhc3MgJiYgU3Ry"
        "aW5nKG1hcC5wYXNzKS50cmltKCkpIHBhc3N3b3JkID0gcHdFbmNyeXB0KFN0cmluZyhtYXAucGFz"
        "cykudHJpbSgpKTsKICAgICAgfQogICAgICBpZiAocHJvdG8gPT09ICd2MnJheWRucycpIHsKICAg"
        "ICAgICBjb25zdCB1ID0gU3RyaW5nKG1hcC51dWlkIHx8IG1hcC5wYXNzIHx8ICcnKS50cmltKCk7"
        "CiAgICAgICAgaWYgKHUpIHV1aWQgPSB1OwogICAgICB9IGVsc2UgaWYgKHByb3RvID09PSAndm1l"
        "c3MnIHx8IHByb3RvID09PSAndmxlc3MnKSB7CiAgICAgICAgaWYgKG1hcC51dWlkICYmIFN0cmlu"
        "ZyhtYXAudXVpZCkudHJpbSgpKSB1dWlkID0gU3RyaW5nKG1hcC51dWlkKS50cmltKCk7CiAgICAg"
        "IH0KICAgICAgY29uc3QgcXVvdGFSYXcgPSBTdHJpbmcobWFwLnF1b3RhIHx8ICcnKS50cmltKCk7"
        "CiAgICAgIGNvbnN0IGRhdGFfbGltaXRfZ2IgPSBxdW90YVJhdyAmJiAhaXNOYU4ocGFyc2VGbG9h"
        "dChxdW90YVJhdykpID8gcGFyc2VGbG9hdChxdW90YVJhdykgOiAwOwogICAgICBjb25zdCBpc19s"
        "b2NrZWQgPSBtYXAubG9ja2VkID09PSAnMSc7CiAgICAgIGF3YWl0IGRiLnF1ZXJ5KCdJTlNFUlQg"
        "SU5UTyBjbGllbnRzICh1c2VybmFtZSxwYXNzd29yZCx1dWlkLHR1bm5lbF90eXBlLGV4cGlyZXNf"
        "YXQsaXNfYWN0aXZlLHF1b3RhX2Jsb2NrZWQsZGF0YV9saW1pdF9nYikgVkFMVUVTICg/LD8sPyw/"
        "LD8sPyw/LD8pJywgW25hbWUsIHBhc3N3b3JkLCB1dWlkLCB0dW5uZWxfdHlwZSwgZXhwVmFsLCBp"
        "c19sb2NrZWQgPyAwIDogMSwgaXNfbG9ja2VkID8gMSA6IDAsIGRhdGFfbGltaXRfZ2IgfHwgMF0p"
        "OwogICAgICBpbXBvcnRlZCsrOwogICAgICBjb25zb2xlLmxvZyhgW01FVEEtSU1QT1JUXSBjbGll"
        "bnQgaW1wb3J0w6kgZGVwdWlzIGxhIG3DqXRhIDogJHtuYW1lfSAoJHt0dW5uZWxfdHlwZX0pYCk7"
        "CiAgICB9IGNhdGNoIChlKSB7IGNvbnNvbGUuZXJyb3IoYFtNRVRBLUlNUE9SVF0gZXJyZXVyIHBv"
        "dXIgJHtuYW1lfTpgLCBlLm1lc3NhZ2UpOyB9CiAgfQogIHJldHVybiB7IGltcG9ydGVkIH07Cn0K"
        "Ci8vIOKUgOKUgCBTeW5jaHJvbmlzZSAvZXRjL3hyYXkvdXNlcnMuanNvbiBhdmVjIGxlcyBjcsOp"
        "YXRpb25zL3N1cHByZXNzaW9ucyBkdSBwYW5lbCDilIDilIAKLy8gQ2UgZmljaGllciBlc3QgbHUg"
        "cGFyIG1lbnVfNi5zaCBwb3VyIGFmZmljaGVyIGV0IGfDqXJlciBsZXMgdXRpbGlzYXRldXJzLgov"
        "LyBGb3JtYXQgYXR0ZW5kdSA6IHsgInZtZXNzIjogWy4uLl0sICJ2bGVzcyI6IFsuLi5dLCAidHJv"
        "amFuIjogWy4uLl0gfQovLyBDaGFxdWUgZW50csOpZSA6IHsgdXVpZCwgZW1haWwsIG5hbWUsIHRh"
        "ZywgbGltaXRfZ2IsIHVzZWRfZ2IsIGV4cGlyZSB9CmZ1bmN0aW9uIF94cmF5U3luY1VzZXJzSnNv"
        "bih1c2VybmFtZSwgcHJvdG8sIHV1aWQsIGFjdGlvbikgewogIGNvbnN0IHVzZXJzUGF0aCA9ICcv"
        "ZXRjL3hyYXkvdXNlcnMuanNvbic7CiAgdHJ5IHsKICAgIGxldCBkYXRhID0gcmVhZEpzb24odXNl"
        "cnNQYXRoKSB8fCB7IHZtZXNzOiBbXSwgdmxlc3M6IFtdLCB0cm9qYW46IFtdIH07CiAgICBpZiAo"
        "IWRhdGEudm1lc3MpICBkYXRhLnZtZXNzICA9IFtdOwogICAgaWYgKCFkYXRhLnZsZXNzKSAgZGF0"
        "YS52bGVzcyAgPSBbXTsKICAgIGlmICghZGF0YS50cm9qYW4pIGRhdGEudHJvamFuID0gW107Cgog"
        "ICAgaWYgKGFjdGlvbiA9PT0gJ2FkZCcpIHsKICAgICAgLy8gVsOpcmlmaWVyIGRvdWJsb24KICAg"
        "ICAgY29uc3QgYWxyZWFkeSA9IGRhdGFbcHJvdG9dPy5zb21lKHUgPT4gdS51dWlkID09PSB1dWlk"
        "IHx8IHUuZW1haWwgPT09IHVzZXJuYW1lIHx8IHUubmFtZSA9PT0gdXNlcm5hbWUpOwogICAgICBp"
        "ZiAoIWFscmVhZHkpIHsKICAgICAgICBjb25zdCB0YWcgPSBgJHtwcm90b31fJHt1c2VybmFtZX1f"
        "JHt1dWlkLnNsaWNlKDAsIDgpfWA7CiAgICAgICAgZGF0YVtwcm90b10ucHVzaCh7CiAgICAgICAg"
        "ICB1dWlkLAogICAgICAgICAgZW1haWw6ICAgIHRhZywKICAgICAgICAgIG5hbWU6ICAgICB1c2Vy"
        "bmFtZSwKICAgICAgICAgIHRhZzogICAgICB0YWcsCiAgICAgICAgICBsaW1pdF9nYjogMCwKICAg"
        "ICAgICAgIHVzZWRfZ2I6ICAwLAogICAgICAgICAgZXhwaXJlOiAgICdOL0EnCiAgICAgICAgfSk7"
        "CiAgICAgICAgd3JpdGVKc29uKHVzZXJzUGF0aCwgZGF0YSk7CiAgICAgICAgY29uc29sZS5sb2co"
        "YFtYUkFZLVNZTkNdIHVzZXJzLmpzb24gOiBham91dCAke3Byb3RvfS8ke3VzZXJuYW1lfWApOwog"
        "ICAgICB9CiAgICB9IGVsc2UgaWYgKGFjdGlvbiA9PT0gJ3JlbW92ZScpIHsKICAgICAgY29uc3Qg"
        "YmVmb3JlID0gKGRhdGFbcHJvdG9dIHx8IFtdKS5sZW5ndGg7CiAgICAgIGRhdGFbcHJvdG9dID0g"
        "KGRhdGFbcHJvdG9dIHx8IFtdKS5maWx0ZXIodSA9PiB1LnV1aWQgIT09IHV1aWQgJiYgdS5uYW1l"
        "ICE9PSB1c2VybmFtZSAmJiB1LmVtYWlsICE9PSB1c2VybmFtZSk7CiAgICAgIGlmIChkYXRhW3By"
        "b3RvXS5sZW5ndGggIT09IGJlZm9yZSkgewogICAgICAgIHdyaXRlSnNvbih1c2Vyc1BhdGgsIGRh"
        "dGEpOwogICAgICAgIGNvbnNvbGUubG9nKGBbWFJBWS1TWU5DXSB1c2Vycy5qc29uIDogc3VwcHJl"
        "c3Npb24gJHtwcm90b30vJHt1c2VybmFtZX1gKTsKICAgICAgfQogICAgfQogIH0gY2F0Y2ggKGUp"
        "IHsKICAgIGNvbnNvbGUuZXJyb3IoYFtYUkFZLVNZTkNdIEVycmV1ciBzeW5jIHVzZXJzLmpzb24g"
        "KCR7YWN0aW9ufSAke3VzZXJuYW1lfSk6YCwgZS5tZXNzYWdlKTsKICB9Cn0KCmZ1bmN0aW9uIHhy"
        "YXlBZGQodXNlcm5hbWUsIHByb3RvY29sLCB1dWlkKSB7CiAgY29uc3QgY2ZnUGF0aCA9IHByb2Nl"
        "c3MuZW52LlhSQVlfQ09ORklHIHx8ICcvZXRjL3hyYXkvY29uZmlnLmpzb24nOwogIGNvbnN0IGNm"
        "ZyA9IHJlYWRKc29uKGNmZ1BhdGgpOwogIGlmICghY2ZnKSByZXR1cm4geyBvazogZmFsc2UsIG1z"
        "ZzogYGNvbmZpZyB4cmF5IGludHJvdXZhYmxlIDogJHtjZmdQYXRofWAgfTsKCiAgLy8gVHJvdXZl"
        "ciBUT1VTIGxlcyBpbmJvdW5kcyBkdSBwcm90b2NvbGUgKHZtZXNzLXdzLXRscywgdm1lc3MtZ3Jw"
        "Yywgdm1lc3Mtd3MtbnRscywgZXRjLikKICBjb25zdCBwcm90byA9IHByb3RvY29sLnRvTG93ZXJD"
        "YXNlKCk7CiAgY29uc3QgaW5ib3VuZHMgPSBjZmcuaW5ib3VuZHM/LmZpbHRlcihpID0+IGkucHJv"
        "dG9jb2wgPT09IHByb3RvKSB8fCBbXTsKICBpZiAoIWluYm91bmRzLmxlbmd0aCkgcmV0dXJuIHsg"
        "b2s6IGZhbHNlLCBtc2c6IGBpbmJvdW5kICR7cHJvdG9jb2x9IGludHJvdXZhYmxlIGRhbnMgeHJh"
        "eSBjb25maWdgIH07CgogIGxldCBhZGRlZCA9IDA7CiAgZm9yIChjb25zdCBpbmIgb2YgaW5ib3Vu"
        "ZHMpIHsKICAgIGlmICghaW5iLnNldHRpbmdzKSBpbmIuc2V0dGluZ3MgPSB7fTsKICAgIGlmICgh"
        "aW5iLnNldHRpbmdzLmNsaWVudHMpIGluYi5zZXR0aW5ncy5jbGllbnRzID0gW107CgogICAgLy8g"
        "TmUgcGFzIGR1cGxpcXVlciBzaSBkw6lqw6AgcHLDqXNlbnQgKHBhciB1dWlkIG91IGVtYWlsL3Bh"
        "c3N3b3JkKQogICAgY29uc3QgYWxyZWFkeUV4aXN0cyA9IHByb3RvID09PSAndHJvamFuJwogICAg"
        "ICA/IGluYi5zZXR0aW5ncy5jbGllbnRzLnNvbWUoYyA9PiBjLnBhc3N3b3JkID09PSB1dWlkIHx8"
        "IGMuZW1haWwgPT09IHVzZXJuYW1lKQogICAgICA6IGluYi5zZXR0aW5ncy5jbGllbnRzLnNvbWUo"
        "YyA9PiBjLmlkID09PSB1dWlkIHx8IGMuZW1haWwgPT09IHVzZXJuYW1lKTsKCiAgICBpZiAoYWxy"
        "ZWFkeUV4aXN0cykgY29udGludWU7CgogICAgLy8gSU1QT1JUQU5UIDogcG91ciBUcm9qYW4sIHBh"
        "c3N3b3JkID0gdXVpZCAoY29ow6lyZW50IGF2ZWMgbWVudV82LnNoKQogICAgY29uc3QgY2xpZW50"
        "ID0gcHJvdG8gPT09ICd0cm9qYW4nCiAgICAgID8geyBwYXNzd29yZDogdXVpZCwgbGV2ZWw6IDAs"
        "IGVtYWlsOiB1c2VybmFtZSB9CiAgICAgIDogeyBpZDogdXVpZCwgbGV2ZWw6IDAsIGVtYWlsOiB1"
        "c2VybmFtZSwgYWx0ZXJJZDogcHJvdG8gPT09ICd2bWVzcycgPyAwIDogdW5kZWZpbmVkIH07Cgog"
        "ICAgLy8gU3VwcHJpbWVyIGxlcyBjbMOpcyB1bmRlZmluZWQgcG91ciB1biBKU09OIHByb3ByZQog"
        "ICAgT2JqZWN0LmtleXMoY2xpZW50KS5mb3JFYWNoKGsgPT4gY2xpZW50W2tdID09PSB1bmRlZmlu"
        "ZWQgJiYgZGVsZXRlIGNsaWVudFtrXSk7CgogICAgaW5iLnNldHRpbmdzLmNsaWVudHMucHVzaChj"
        "bGllbnQpOwogICAgYWRkZWQrKzsKICB9CgogIHdyaXRlSnNvbihjZmdQYXRoLCBjZmcpOwogIGNv"
        "bnNvbGUubG9nKGBbWFJBWV0geHJheUFkZCgke3VzZXJuYW1lfSwgJHtwcm90b30pOiAke2FkZGVk"
        "fSBpbmJvdW5kKHMpIG1pcyDDoCBqb3VyIHN1ciAke2luYm91bmRzLmxlbmd0aH1gKTsKCiAgLy8g"
        "4pSA4pSAIFN5bmNocm9uaXNlciAvZXRjL3hyYXkvdXNlcnMuanNvbiAobHUgcGFyIG1lbnVfNi5z"
        "aCkg4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSACiAgX3hy"
        "YXlTeW5jVXNlcnNKc29uKHVzZXJuYW1lLCBwcm90bywgdXVpZCwgJ2FkZCcpOwoKICByZXR1cm4g"
        "eyBvazogdHJ1ZSwgaW5ib3VuZHNfdXBkYXRlZDogYWRkZWQgfTsKfQoKZnVuY3Rpb24geHJheVJl"
        "bW92ZSh1c2VybmFtZSwgcHJvdG9jb2wsIHV1aWQpIHsKICBjb25zdCBjZmdQYXRoID0gcHJvY2Vz"
        "cy5lbnYuWFJBWV9DT05GSUcgfHwgJy9ldGMveHJheS9jb25maWcuanNvbic7CiAgY29uc3QgY2Zn"
        "ID0gcmVhZEpzb24oY2ZnUGF0aCk7CiAgaWYgKCFjZmcpIHJldHVybjsKCiAgLy8gU3VwcHJpbWVy"
        "IGxlIGNsaWVudCBkYW5zIFRPVVMgbGVzIGluYm91bmRzIGR1IHByb3RvY29sZQogIGNvbnN0IHBy"
        "b3RvID0gcHJvdG9jb2wudG9Mb3dlckNhc2UoKTsKICBjb25zdCBpbmJvdW5kcyA9IGNmZy5pbmJv"
        "dW5kcz8uZmlsdGVyKGkgPT4gaS5wcm90b2NvbCA9PT0gcHJvdG8pIHx8IFtdOwogIGZvciAoY29u"
        "c3QgaW5iIG9mIGluYm91bmRzKSB7CiAgICBpZiAoIWluYj8uc2V0dGluZ3M/LmNsaWVudHMpIGNv"
        "bnRpbnVlOwogICAgaWYgKHByb3RvID09PSAndHJvamFuJykgewogICAgICAvLyBUcm9qYW4gOiBw"
        "YXNzd29yZCA9IHV1aWQsIGVtYWlsID0gdXNlcm5hbWUKICAgICAgaW5iLnNldHRpbmdzLmNsaWVu"
        "dHMgPSBpbmIuc2V0dGluZ3MuY2xpZW50cy5maWx0ZXIoCiAgICAgICAgYyA9PiBjLnBhc3N3b3Jk"
        "ICE9PSB1dWlkICYmIGMuZW1haWwgIT09IHVzZXJuYW1lCiAgICAgICk7CiAgICB9IGVsc2Ugewog"
        "ICAgICAvLyBWTWVzcyAvIFZMRVNTIDogaWQgPSB1dWlkLCBlbWFpbCA9IHVzZXJuYW1lCiAgICAg"
        "IGluYi5zZXR0aW5ncy5jbGllbnRzID0gaW5iLnNldHRpbmdzLmNsaWVudHMuZmlsdGVyKAogICAg"
        "ICAgIGMgPT4gYy5pZCAhPT0gdXVpZCAmJiBjLmVtYWlsICE9PSB1c2VybmFtZQogICAgICApOwog"
        "ICAgfQogIH0KICB3cml0ZUpzb24oY2ZnUGF0aCwgY2ZnKTsKICBjb25zb2xlLmxvZyhgW1hSQVld"
        "IHhyYXlSZW1vdmUoJHt1c2VybmFtZX0sICR7cHJvdG99KTogc3VwcHJpbcOpIGRhbnMgJHtpbmJv"
        "dW5kcy5sZW5ndGh9IGluYm91bmQocylgKTsKCiAgLy8g4pSA4pSAIFN5bmNocm9uaXNlciAvZXRj"
        "L3hyYXkvdXNlcnMuanNvbiAobHUgcGFyIG1lbnVfNi5zaCkg4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSACiAgX3hyYXlTeW5jVXNlcnNKc29uKHVzZXJuYW1l"
        "LCBwcm90bywgdXVpZCwgJ3JlbW92ZScpOwp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8gU1NIIE5GVEFCTEVTIOKAlCBj"
        "b21wdGFnZSB0cmFmaWMgcGFyIFVJRAovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KY29uc3QgU1NIX0RFTFRBX0RJUiA9ICcvdmFy"
        "L2xpYi9raWdobXUvc3NoLWNvdW50ZXJzJzsKdHJ5IHsgZnMubWtkaXJTeW5jKFNTSF9ERUxUQV9E"
        "SVIsIHsgcmVjdXJzaXZlOiB0cnVlIH0pOyB9IGNhdGNoIHt9Cgphc3luYyBmdW5jdGlvbiBlbnN1"
        "cmVLaWdobXVUYWJsZSgpIHsKICBhd2FpdCBwcml2Q2FsbCh7IG9wOiAnbmZ0X2luaXQnIH0pOwp9"
        "Cgphc3luYyBmdW5jdGlvbiBzc2hOZnRhYmxlc0FkZCh1c2VybmFtZSkgewogIHRyeSB7CiAgICBp"
        "ZiAoIXZhbGlkYXRlVXNlcm5hbWUodXNlcm5hbWUpKSB7IGNvbnNvbGUuZXJyb3IoYFtTU0gtUlVM"
        "RVNdIHNraXA6IHVzZXJuYW1lIGludmFsaWRlOiAke3VzZXJuYW1lfWApOyByZXR1cm47IH0KICAg"
        "IGNvbnN0IHIgPSBhd2FpdCBwcml2Q2FsbCh7IG9wOiAnbmZ0X2FkZCcsIHVzZXJuYW1lIH0pOwog"
        "ICAgZnMud3JpdGVGaWxlU3luYyhgJHtTU0hfREVMVEFfRElSfS8ke3VzZXJuYW1lfS5vdXRgLCBT"
        "dHJpbmcoci5vdXQgfHwgMCkpOwogICAgZnMud3JpdGVGaWxlU3luYyhgJHtTU0hfREVMVEFfRElS"
        "fS8ke3VzZXJuYW1lfS5pbmAsICBTdHJpbmcoci5pbiB8fCAwKSk7CiAgICBjb25zb2xlLmxvZyhg"
        "W1NTSC1SVUxFU10gcmVnbGVzIG5mdGFibGVzIGNyZWVlcyBwb3VyICR7dXNlcm5hbWV9YCk7CiAg"
        "fSBjYXRjaCAoZSkgewogICAgY29uc29sZS5lcnJvcihgW1NTSC1SVUxFU10gRXJyZXVyIHNzaE5m"
        "dGFibGVzQWRkKCR7dXNlcm5hbWV9KTpgLCBlLm1lc3NhZ2UpOwogIH0KfQoKYXN5bmMgZnVuY3Rp"
        "b24gc3NoTmZ0YWJsZXNSZW1vdmUodXNlcm5hbWUpIHsKICB0cnkgewogICAgaWYgKCF2YWxpZGF0"
        "ZVVzZXJuYW1lKHVzZXJuYW1lKSkgeyBjb25zb2xlLmVycm9yKGBbU1NILVJVTEVTXSBza2lwIHJl"
        "bW92ZTogdXNlcm5hbWUgaW52YWxpZGU6ICR7dXNlcm5hbWV9YCk7IHJldHVybjsgfQogICAgYXdh"
        "aXQgcHJpdkNhbGwoeyBvcDogJ25mdF9kZWwnLCB1c2VybmFtZSB9KS5jYXRjaChlID0+IGNvbnNv"
        "bGUuZXJyb3IoJ1tTU0gtUlVMRVNdIG5mdF9kZWw6JywgZS5tZXNzYWdlKSk7CiAgICB0cnkgeyBm"
        "cy51bmxpbmtTeW5jKGAke1NTSF9ERUxUQV9ESVJ9LyR7dXNlcm5hbWV9Lm91dGApOyB9IGNhdGNo"
        "IHt9CiAgICB0cnkgeyBmcy51bmxpbmtTeW5jKGAke1NTSF9ERUxUQV9ESVJ9LyR7dXNlcm5hbWV9"
        "LmluYCk7ICB9IGNhdGNoIHt9CiAgICBjb25zb2xlLmxvZyhgW1NTSC1SVUxFU10gcmVnbGVzIHN1"
        "cHByaW1lZXMgcG91ciAke3VzZXJuYW1lfWApOwogIH0gY2F0Y2ggKGUpIHsKICAgIGNvbnNvbGUu"
        "ZXJyb3IoYFtTU0gtUlVMRVNdIEVycmV1ciBzc2hOZnRhYmxlc1JlbW92ZSgke3VzZXJuYW1lfSk6"
        "YCwgZS5tZXNzYWdlKTsKICB9Cn0KCmFzeW5jIGZ1bmN0aW9uIF9yZWFkTmZ0YWJsZXNDb3VudGVy"
        "KG5hbWUpIHsKICB0cnkgewogICAgY29uc3QgciA9IGF3YWl0IHByaXZDYWxsKHsgb3A6ICduZnRf"
        "Y291bnRlcicsIG5hbWUgfSk7CiAgICByZXR1cm4gci5ieXRlcyB8fCAwOwogIH0gY2F0Y2ggeyBy"
        "ZXR1cm4gMDsgfQp9CgovLyDilIDilIAgU3luY2hyb25pc2VyIHVkcC1jdXN0b20vY29uZmlnLmpz"
        "b24gYXZlYyAvZXRjL2tpZ2htdS91c2Vycy5saXN0IOKUgOKUgAphc3luYyBmdW5jdGlvbiBzeW5j"
        "VWRwQ3VzdG9tKCkgewogIGNvbnN0IHVkcENmZ1BhdGggID0gJy9ldGMvdWRwLWN1c3RvbS9jb25m"
        "aWcuanNvbic7CiAgY29uc3QgdXNlckZpbGUgICAgPSAnL2V0Yy9raWdobXUvdXNlcnMubGlzdCc7"
        "CiAgaWYgKCFmcy5leGlzdHNTeW5jKHVkcENmZ1BhdGgpIHx8ICFmcy5leGlzdHNTeW5jKHVzZXJG"
        "aWxlKSkgcmV0dXJuOwogIGNvbnN0IGNmZyA9IEpTT04ucGFyc2UoZnMucmVhZEZpbGVTeW5jKHVk"
        "cENmZ1BhdGgsICd1dGY4JykpOwogIGNvbnN0IHBhc3N3b3JkcyA9IGZzLnJlYWRGaWxlU3luYyh1"
        "c2VyRmlsZSwgJ3V0ZjgnKQogICAgLnNwbGl0KCdcbicpCiAgICAuZmlsdGVyKGwgPT4gbC50cmlt"
        "KCkpCiAgICAubWFwKGwgPT4gbC5zcGxpdCgnfCcpWzFdKQogICAgLmZpbHRlcihCb29sZWFuKTsK"
        "ICBjZmcuYXV0aCA9IGNmZy5hdXRoIHx8IHt9OwogIGNmZy5hdXRoLmNvbmZpZyA9IHBhc3N3b3Jk"
        "czsKICBmcy53cml0ZUZpbGVTeW5jKHVkcENmZ1BhdGgsIEpTT04uc3RyaW5naWZ5KGNmZywgbnVs"
        "bCwgMikpOwogIHRyeSB7IGZzLmNobW9kU3luYyh1ZHBDZmdQYXRoLCAwbzYwMCk7IH0gY2F0Y2gg"
        "e30KICBhd2FpdCByZXN0YXJ0U2VydmljZSgndWRwLWN1c3RvbScpLmNhdGNoKCgpID0+IHt9KTsK"
        "ICBjb25zb2xlLmxvZyhgW1VEUC1DVVNUT01dICR7cGFzc3dvcmRzLmxlbmd0aH0gbW90cyBkZSBw"
        "YXNzZSBzeW5jaHJvbmlzw6lzYCk7Cn0KCmFzeW5jIGZ1bmN0aW9uIHNzaEFkZCh1c2VybmFtZSwg"
        "cGFzc3dvcmQsIGV4cGlyeURhdGUpIHsKCiAgdHJ5IHsKICAgIGNvbnN0IGV4cCA9IG5ldyBEYXRl"
        "KGV4cGlyeURhdGUpLnRvSVNPU3RyaW5nKCkuc3BsaXQoJ1QnKVswXTsKICAgIGNvbnN0IHJlYWRG"
        "ID0gcCA9PiB7IHRyeSB7IHJldHVybiBmcy5yZWFkRmlsZVN5bmMocCwgJ3V0ZjgnKS50cmltKCk7"
        "IH0gY2F0Y2ggeyByZXR1cm4gJyc7IH0gfTsKCiAgICAvLyBMaXJlIERPTUFJTiAocHJpb3JpdMOp"
        "IDogZG9tYWluZSByw6llbCBzdXIgSVAgYnJ1dGUpCiAgICBjb25zdCBwYXJzZUtWMiA9IChwLCBr"
        "ZXkpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCB0eHQgPSBmcy5yZWFkRmlsZVN5bmMo"
        "cCwgJ3V0ZjgnKTsKICAgICAgICBjb25zdCBtID0gdHh0Lm1hdGNoKG5ldyBSZWdFeHAoJ14nICsg"
        "a2V5ICsgJz0oLispJCcsICdtJykpOwogICAgICAgIHJldHVybiBtICYmIG1bMV0udHJpbSgpID8g"
        "bVsxXS50cmltKCkgOiAnJzsKICAgICAgfSBjYXRjaCB7IHJldHVybiAnJzsgfQogICAgfTsKICAg"
        "IGNvbnN0IGlzSVAgPSB2ID0+IC9eXGQrXC5cZCtcLlxkK1wuXGQrJC8udGVzdCh2KTsKICAgIGNv"
        "bnN0IGdldERvbWFpbiA9ICgpID0+IHsKICAgICAgY29uc3Qgc291cmNlcyA9IFsKICAgICAgICBy"
        "ZWFkRignL2V0Yy9raWdobXUvZG9tYWluLnR4dCcpLAogICAgICAgIHBhcnNlS1YyKGAke3Byb2Nl"
        "c3MuZW52LkhPTUUgfHwgJy9yb290J30vLmtpZ2htdV9pbmZvYCwgJ0RPTUFJTicpLAogICAgICAg"
        "IHBhcnNlS1YyKCcvb3B0L2tpZ2htdS1wYW5lbC8uaW5zdGFsbF9pbmZvJywgJ0RPTUFJTicpLAog"
        "ICAgICAgIHJlYWRGKCcvZXRjL3hyYXkvZG9tYWluJyksCiAgICAgICAgcmVhZEYoJy90bXAvLnhy"
        "YXlfZG9tYWluJyksCiAgICAgIF07CiAgICAgIC8vIFByw6lmw6lyZXIgdW4gdnJhaSBkb21haW5l"
        "IChub24tSVApIGVuIHByZW1pZXIKICAgICAgcmV0dXJuIHNvdXJjZXMuZmluZCh2ID0+IHYgJiYg"
        "IWlzSVAodikpCiAgICAgICAgICB8fCBzb3VyY2VzLmZpbmQodiA9PiB2KSAvLyBzaW5vbiBwcmVt"
        "acOocmUgdmFsZXVyIG5vbiB2aWRlCiAgICAgICAgICB8fCAnJzsKICAgIH07CgogICAgY29uc3Qg"
        "ZG9tYWluICAgID0gZ2V0RG9tYWluKCk7CiAgICBjb25zdCBzbG93ZG5zTnMgPSByZWFkRignL2V0"
        "Yy9zbG93ZG5zL25zLmNvbmYnKSB8fCByZWFkRignL2V0Yy9zbG93ZG5zX3YycmF5L25zLmNvbmYn"
        "KSB8fCAnJzsKICAgIGxldCBob3N0SXAgPSAnJzsKICAgIHRyeSB7IGNvbnN0IG5ldHMgPSBhd2Fp"
        "dCBzaS5uZXR3b3JrSW50ZXJmYWNlcygpOyBjb25zdCBldGggPSBuZXRzLmZpbmQobiA9PiAhbi5p"
        "bnRlcm5hbCAmJiBuLmlwNCk7IGhvc3RJcCA9IGV0aCA/IGV0aC5pcDQgOiAnJzsgfSBjYXRjaCB7"
        "fQogICAgY29uc3QgbGltaXRlID0gTWF0aC5tYXgoMSwgTWF0aC5yb3VuZCgobmV3IERhdGUoZXhw"
        "KSAtIG5ldyBEYXRlKCkpIC8gODY0MDAwMDApKTsKCiAgICBjb25zdCBraWdobXVEaXIgICA9ICcv"
        "ZXRjL2tpZ2htdSc7CiAgICBjb25zdCB1c2VyRmlsZSAgICA9IGAke2tpZ2htdURpcn0vdXNlcnMu"
        "bGlzdGA7CiAgICAvLyB6aXZwblVGL2h5VUYgc3VwcHJpbcOpcyDigJQgU1NIIG4naW50ZXJhZ2l0"
        "IHBsdXMgYXZlYyBaSVZQTi9IeXN0ZXJpYQoKICAgIC8vIENyw6lhdGlvbiBzeXN0w6htZSB2aWEg"
        "a2lnaG11LXByaXZkIChhcmd2IHNhbnMgc2hlbGwsIG1vdCBkZSBwYXNzZSBzdXIKICAgIC8vIHN0"
        "ZGluIGRlIGNocGFzc3dkIGPDtHTDqSBkYWVtb24pIDogYXVjdW5lIGludGVycG9sYXRpb24gZGFu"
        "cyBkdSBiYXNoLgogICAgYXdhaXQgcHJpdkNhbGwoeyBvcDogJ3NzaF9hZGQnLCB1c2VybmFtZSwg"
        "cGFzc3dvcmQsIGV4cGlyZTogZXhwIH0pOwoKICAgIC8vIOKUgOKUgCB1c2Vycy5saXN0IOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgAogICAgdHJ5IHsKICAgICAgaWYgKCFmcy5leGlzdHNTeW5j"
        "KGtpZ2htdURpcikpIGZzLm1rZGlyU3luYyhraWdobXVEaXIsIHsgcmVjdXJzaXZlOiB0cnVlIH0p"
        "OwogICAgICBsZXQgbGluZXMgPSBmcy5leGlzdHNTeW5jKHVzZXJGaWxlKQogICAgICAgID8gZnMu"
        "cmVhZEZpbGVTeW5jKHVzZXJGaWxlLCAndXRmOCcpLnNwbGl0KCdcbicpLmZpbHRlcihsID0+IGwu"
        "dHJpbSgpICYmICFsLnN0YXJ0c1dpdGgoYCR7dXNlcm5hbWV9fGApKQogICAgICAgIDogW107CiAg"
        "ICAgIGxpbmVzLnB1c2goYCR7dXNlcm5hbWV9fCR7cGFzc3dvcmR9fCR7bGltaXRlfXwke2V4cH18"
        "JHtob3N0SXB9fCR7ZG9tYWlufXwke3Nsb3dkbnNOc31gKTsKICAgICAgZnMud3JpdGVGaWxlU3lu"
        "Yyh1c2VyRmlsZSwgbGluZXMuam9pbignXG4nKSArICdcbicpOwogICAgICB0cnkgeyBmcy5jaG1v"
        "ZFN5bmModXNlckZpbGUsIDBvNjAwKTsgfSBjYXRjaCB7fQogICAgfSBjYXRjaCAoZTIpIHsgY29u"
        "c29sZS5lcnJvcignW1NTSF0gRXJyZXVyIHVzZXJzLmxpc3Q6JywgZTIubWVzc2FnZSk7IH0KCiAg"
        "ICAvLyBOT1RFOiBaSVZQTiBldCBIeXN0ZXJpYSBzb250IGRlcyB0dW5uZWxzIFVEUCBpbmTDqXBl"
        "bmRhbnRzLgogICAgLy8gVW4gdXNlciBzc2gtbXVsdGkvc3NoLXdzL2V0Yy4gbmUgZG9pdCBQQVMg"
        "w6p0cmUgYWpvdXTDqSBkYW5zIGNlcyBjb25maWdzLgogICAgLy8gU2V1bHMgbGVzIHR1bm5lbF90"
        "eXBlICd1ZHAteml2cG4nIGV0ICd1ZHAtaHlzdGVyaWEnIHV0aWxpc2VudCBjZXMgc2VydmljZXMu"
        "CiAgICBhd2FpdCBzc2hOZnRhYmxlc0FkZCh1c2VybmFtZSk7CiAgICByZXR1cm4geyBvazogdHJ1"
        "ZSB9OwoKICB9IGNhdGNoIChlKSB7CiAgICBjb25zb2xlLmVycm9yKGBbU1NIXSBzc2hBZGQgRVJS"
        "RVVSIHBvdXIgJHt1c2VybmFtZX06YCwgZS5tZXNzYWdlKTsKICAgIHJldHVybiB7IG9rOiBmYWxz"
        "ZSwgbXNnOiBlLm1lc3NhZ2UgfTsKICB9Cn0KCmFzeW5jIGZ1bmN0aW9uIHNzaFJlbW92ZSh1c2Vy"
        "bmFtZSkgewogIHRyeSB7CiAgICBhd2FpdCBzc2hOZnRhYmxlc1JlbW92ZSh1c2VybmFtZSk7CiAg"
        "ICBpZiAoIXZhbGlkYXRlVXNlcm5hbWUodXNlcm5hbWUpKSB7IGNvbnNvbGUuZXJyb3IoYFtTU0hd"
        "IHNraXAgcmVtb3ZlOiB1c2VybmFtZSBpbnZhbGlkZTogJHt1c2VybmFtZX1gKTsgcmV0dXJuOyB9"
        "CiAgICBhd2FpdCBwcml2Q2FsbCh7IG9wOiAnc3NoX2RlbCcsIHVzZXJuYW1lIH0pLmNhdGNoKGUg"
        "PT4gY29uc29sZS5lcnJvcignW1NTSF0gc3NoX2RlbDonLCBlLm1lc3NhZ2UpKTsKICAgIC8vIE5l"
        "dHRveWFnZSAvZXRjL2tpZ2htdS91c2Vycy5saXN0CiAgICB0cnkgewogICAgICBjb25zdCB1c2Vy"
        "RmlsZSA9ICcvZXRjL2tpZ2htdS91c2Vycy5saXN0JzsKICAgICAgaWYgKGZzLmV4aXN0c1N5bmMo"
        "dXNlckZpbGUpKSB7CiAgICAgICAgY29uc3QgbGluZXMgPSBmcy5yZWFkRmlsZVN5bmModXNlckZp"
        "bGUsICd1dGY4Jykuc3BsaXQoJ1xuJykuZmlsdGVyKGwgPT4gbC50cmltKCkgJiYgIWwuc3RhcnRz"
        "V2l0aChgJHt1c2VybmFtZX18YCkpOwogICAgICAgIGZzLndyaXRlRmlsZVN5bmModXNlckZpbGUs"
        "IGxpbmVzLmpvaW4oJ1xuJykgKyAnXG4nKTsKICAgICAgfQogICAgfSBjYXRjaCAoZTIpIHsgY29u"
        "c29sZS5lcnJvcignW1NTSF0gRXJyZXVyIHN1cHByZXNzaW9uIC9ldGMva2lnaG11L3VzZXJzLmxp"
        "c3Q6JywgZTIubWVzc2FnZSk7IH0KICAgIC8vIOKUgOKUgCBTeW5jaHJvbmlzZXIgdWRwLWN1c3Rv"
        "bSBhcHLDqHMgc3VwcHJlc3Npb24g4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSACiAgICB0cnkgeyBhd2FpdCBzeW5jVWRwQ3VzdG9tKCk7IH0gY2F0Y2ggKGUz"
        "KSB7IGNvbnNvbGUuZXJyb3IoJ1tTU0hdIHVkcC1jdXN0b20gc3luYzonLCBlMy5tZXNzYWdlKTsg"
        "fQogICAgLy8gTk9URTogTmUgcGFzIHRvdWNoZXIgWklWUE4vSHlzdGVyaWEg4oCUIGNlIHNvbnQg"
        "ZGVzIHR1bm5lbHMgVURQIGluZMOpcGVuZGFudHMuCiAgfSBjYXRjaCB7fQp9Cgphc3luYyBmdW5j"
        "dGlvbiBzc2hMb2NrKHVzZXJuYW1lKSB7CiAgdHJ5IHsKICAgIGlmICghdmFsaWRhdGVVc2VybmFt"
        "ZSh1c2VybmFtZSkpIHJldHVybiB7IG9rOiBmYWxzZSwgbXNnOiAndXNlcm5hbWUgaW52YWxpZGUn"
        "IH07CiAgICBhd2FpdCBwcml2Q2FsbCh7IG9wOiAnc3NoX2xvY2snLCB1c2VybmFtZSB9KTsKICAg"
        "IHJldHVybiB7IG9rOiB0cnVlIH07CiAgfSBjYXRjaCAoZSkgeyByZXR1cm4geyBvazogZmFsc2Us"
        "IG1zZzogJ2VycmV1ciBsb3JzIGR1IHZlcnJvdWlsbGFnZScgfTsgfQp9Cgphc3luYyBmdW5jdGlv"
        "biBzc2hVbmxvY2sodXNlcm5hbWUpIHsKICB0cnkgewogICAgaWYgKCF2YWxpZGF0ZVVzZXJuYW1l"
        "KHVzZXJuYW1lKSkgcmV0dXJuIHsgb2s6IGZhbHNlLCBtc2c6ICd1c2VybmFtZSBpbnZhbGlkZScg"
        "fTsKICAgIGF3YWl0IHByaXZDYWxsKHsgb3A6ICdzc2hfdW5sb2NrJywgdXNlcm5hbWUgfSk7CiAg"
        "ICByZXR1cm4geyBvazogdHJ1ZSB9OwogIH0gY2F0Y2ggKGUpIHsgcmV0dXJuIHsgb2s6IGZhbHNl"
        "LCBtc2c6ICdlcnJldXIgbG9ycyBkdSBkZXZlcnJvdWlsbGFnZScgfTsgfQp9CgovLyDilIDilIAg"
        "UmVjcsOpZSBsZXMgcsOoZ2xlcyBuZnRhYmxlcyBTU0ggcG91ciB0b3VzIGxlcyBjbGllbnRzIGFj"
        "dGlmcyBhcHLDqHMgcmVib290IOKUgOKUgAphc3luYyBmdW5jdGlvbiBzeW5jQWxsU3NoUnVsZXMo"
        "KSB7CiAgdHJ5IHsKICAgIGNvbnN0IFtyb3dzXSA9IGF3YWl0IGRiLnF1ZXJ5KAogICAgICBgU0VM"
        "RUNUIHVzZXJuYW1lIEZST00gY2xpZW50cyBXSEVSRSB0dW5uZWxfdHlwZSBMSUtFICdzc2gtJScg"
        "QU5EIGlzX2FjdGl2ZT0xIEFORCBleHBpcmVzX2F0ID49IE5PVygpYAogICAgKTsKICAgIGxldCBv"
        "ayA9IDA7CiAgICBmb3IgKGNvbnN0IHIgb2Ygcm93cykgewogICAgICB0cnkgeyBhd2FpdCBzc2hO"
        "ZnRhYmxlc0FkZChyLnVzZXJuYW1lKTsgb2srKzsgfSBjYXRjaCB7fQogICAgfQogICAgY29uc29s"
        "ZS5sb2coYFtTU0gtUlVMRVNdIFN5bmMgYXByZXMgcmVib290IDogJHtva30vJHtyb3dzLmxlbmd0"
        "aH0gcmVnbGVzIG5mdGFibGVzIHJlc3RhdXJlZXNgKTsKICB9IGNhdGNoIChlKSB7CiAgICBjb25z"
        "b2xlLmVycm9yKCdbU1NILVJVTEVTXSBTeW5jIGVycm9yOicsIGUubWVzc2FnZSk7CiAgfQp9Cgpm"
        "dW5jdGlvbiBnZW5VbmlxdWVaaXZwblBhc3N3b3JkKCkgewogIGxldCBleGlzdGluZyA9IG5ldyBT"
        "ZXQoKTsKICB0cnkgewogICAgY29uc3QgY29udGVudCA9IGZzLnJlYWRGaWxlU3luYygnL2V0Yy96"
        "aXZwbi91c2Vycy5saXN0JywgJ3V0ZjgnKTsKICAgIGZvciAoY29uc3QgbGluZSBvZiBjb250ZW50"
        "LnNwbGl0KCdcbicpKSB7CiAgICAgIGNvbnN0IG0gPSBsaW5lLnRyaW0oKS5zcGxpdCgnfCcpOwog"
        "ICAgICBpZiAobS5sZW5ndGggPj0gMiAmJiBtWzFdKSBleGlzdGluZy5hZGQobVsxXSk7CiAgICB9"
        "CiAgfSBjYXRjaCB7fQogIGxldCBwYXNzOwogIGRvIHsKICAgIHBhc3MgPSBjcnlwdG8ucmFuZG9t"
        "Qnl0ZXMoMTIpLnRvU3RyaW5nKCdiYXNlNjR1cmwnKS5zbGljZSgwLCAxNik7CiAgfSB3aGlsZSAo"
        "ZXhpc3RpbmcuaGFzKHBhc3MpKTsKICByZXR1cm4gcGFzczsKfQoKZnVuY3Rpb24geml2cG5BZGQo"
        "dXNlcm5hbWUsIHBhc3N3b3JkLCBleHBpcmVzQXQpIHsKICB0cnkgewogICAgY29uc3QgdXNlckZp"
        "bGUgPSAnL2V0Yy96aXZwbi91c2Vycy5saXN0JzsKICAgIGNvbnN0IGNmZ0ZpbGUgID0gJy9ldGMv"
        "eml2cG4vY29uZmlnLmpzb24nOwogICAgaWYgKCFmcy5leGlzdHNTeW5jKCcvZXRjL3ppdnBuJykp"
        "IHJldHVybiB7IG9rOiBmYWxzZSwgbXNnOiAnWklWUE4gbm9uIGluc3RhbGzDqSAoL2V0Yy96aXZw"
        "biBtYW5xdWFudCknIH07CiAgICBjb25zdCBleHBpcmUgPSBleHBpcmVzQXQgPyBuZXcgRGF0ZShl"
        "eHBpcmVzQXQpLnRvSVNPU3RyaW5nKCkuc3BsaXQoJ1QnKVswXSA6ICcyMDk5LTEyLTMxJzsKICAg"
        "IGxldCBsaW5lcyA9IFtdOwogICAgaWYgKGZzLmV4aXN0c1N5bmModXNlckZpbGUpKSB7CiAgICAg"
        "IGxpbmVzID0gZnMucmVhZEZpbGVTeW5jKHVzZXJGaWxlLCAndXRmOCcpLnNwbGl0KCdcbicpLmZp"
        "bHRlcihsID0+IGwudHJpbSgpICYmICFsLnN0YXJ0c1dpdGgoYCR7dXNlcm5hbWV9fGApKTsKICAg"
        "IH0KICAgIGxpbmVzLnB1c2goYCR7dXNlcm5hbWV9fCR7cGFzc3dvcmR9fCR7ZXhwaXJlfWApOwog"
        "ICAgZnMud3JpdGVGaWxlU3luYyh1c2VyRmlsZSwgbGluZXMuam9pbignXG4nKSArICdcbicpOwog"
        "ICAgdHJ5IHsgZnMuY2htb2RTeW5jKHVzZXJGaWxlLCAwbzYwMCk7IH0gY2F0Y2gge30KICAgIF96"
        "aXZwblN5bmNDb25maWcodXNlckZpbGUsIGNmZ0ZpbGUpOwogICAgcmV0dXJuIHsgb2s6IHRydWUg"
        "fTsKICB9IGNhdGNoIChlKSB7IHJldHVybiB7IG9rOiBmYWxzZSwgbXNnOiBlLm1lc3NhZ2UgfTsg"
        "fQp9CgpmdW5jdGlvbiB6aXZwblJlbW92ZSh1c2VybmFtZSkgewogIHRyeSB7CiAgICBjb25zdCB1"
        "c2VyRmlsZSA9ICcvZXRjL3ppdnBuL3VzZXJzLmxpc3QnOwogICAgY29uc3QgY2ZnRmlsZSAgPSAn"
        "L2V0Yy96aXZwbi9jb25maWcuanNvbic7CiAgICBsZXQgZHJvcFB3ID0gbnVsbDsKICAgIHRyeSB7"
        "IGNvbnN0IHsgbWFwIH0gPSBfbWV0YVJlYWQodXNlcm5hbWUpOyBpZiAobWFwICYmIG1hcC5wYXNz"
        "KSBkcm9wUHcgPSBtYXAucGFzcy50cmltKCk7IH0gY2F0Y2gge30KICAgIGlmICghZnMuZXhpc3Rz"
        "U3luYyh1c2VyRmlsZSkpIHsgX3ppdnBuU3luY0NvbmZpZyh1c2VyRmlsZSwgY2ZnRmlsZSwgZHJv"
        "cFB3ID8gW2Ryb3BQd10gOiBbXSk7IHJldHVybjsgfQogICAgY29uc3QgYWxsID0gZnMucmVhZEZp"
        "bGVTeW5jKHVzZXJGaWxlLCAndXRmOCcpLnNwbGl0KCdcbicpLmZpbHRlcihsID0+IGwudHJpbSgp"
        "KTsKICAgIGNvbnN0IG1pbmUgPSBhbGwuZmluZChsID0+IGwuc3RhcnRzV2l0aChgJHt1c2VybmFt"
        "ZX18YCkpOwogICAgaWYgKG1pbmUgJiYgIWRyb3BQdykgZHJvcFB3ID0gbWluZS5zcGxpdCgnfCcp"
        "WzFdOwogICAgY29uc3QgbGluZXMgPSBhbGwuZmlsdGVyKGwgPT4gIWwuc3RhcnRzV2l0aChgJHt1"
        "c2VybmFtZX18YCkpOwogICAgZnMud3JpdGVGaWxlU3luYyh1c2VyRmlsZSwgbGluZXMuam9pbign"
        "XG4nKSArICdcbicpOwogICAgX3ppdnBuU3luY0NvbmZpZyh1c2VyRmlsZSwgY2ZnRmlsZSwgZHJv"
        "cFB3ID8gW2Ryb3BQd10gOiBbXSk7CiAgfSBjYXRjaCB7fQp9CgpmdW5jdGlvbiBfc3luY0F1dGhD"
        "b25maWcodXNlckZpbGUsIGNmZ0ZpbGUsIGJsb2NrZWREaXIsIHByb3RvLCB0YWcsIGV4dHJhRHJv"
        "cCA9IFtdKSB7CiAgLy8gVW5pb24tYXdhcmUgOiBsZSBmaWNoaWVyIGxpc3RlIG4nZXN0IFBBUyBs"
        "YSBzZXVsZSBzb3VyY2Ugc3VyIGxlcyBWUFMKICAvLyBnZXJlcyBwYXIgbWV0YXMgdGVybWluYWxl"
        "cyAoL2V0Yy9raWdobXUvdXNlcnMpLiBVbiByZWJ1aWxkIGRlcHVpcyBsZQogIC8vIHNldWwgZmlj"
        "aGllciBldmluY2UgbGVzIHBhc3N3b3JkcyBkZXMgdXNlcnMgbWV0YXMgKGV4LiBjb2NvKS4KICAv"
        "LyBmaW5hbCA9IHZhbGlkZXMgZmljaGllciArIGNvbmZpZyBhY3R1ZWxsZSArIG1ldGFzIGFjdGl2"
        "ZXMKICAvLyAgICAgICAgIC0gKGV4cGlyZXMgZmljaGllciArIGJsb3F1ZXMgKyBleHRyYURyb3Ap"
        "LCBzYXVmIHNpIGxlIHBhc3N3b3JkCiAgLy8gICAgICAgICAgIGVzdCBlbmNvcmUgYWN0aWYgdmlh"
        "IHVuZSBtZXRhIChwYXNzd29yZCBwYXJ0YWdlIG11dHVhbGlzZSkuCiAgdHJ5IHsKICAgIGlmICgh"
        "ZnMuZXhpc3RzU3luYyhjZmdGaWxlKSkgcmV0dXJuOwogICAgY29uc3QgdG9kYXkgPSBuZXcgRGF0"
        "ZSgpLnRvSVNPU3RyaW5nKCkuc3BsaXQoJ1QnKVswXTsKICAgIGNvbnN0IGJsb2NrZWRVc2VycyA9"
        "IG5ldyBTZXQoKSwgYmxvY2tlZFB3cyA9IG5ldyBTZXQoKTsKICAgIHRyeSB7CiAgICAgIGlmIChm"
        "cy5leGlzdHNTeW5jKGJsb2NrZWREaXIpKSBmb3IgKGNvbnN0IGYgb2YgZnMucmVhZGRpclN5bmMo"
        "YmxvY2tlZERpcikpIHsKICAgICAgICBpZiAoIWYuZW5kc1dpdGgoJy5ibG9ja2VkJykpIGNvbnRp"
        "bnVlOwogICAgICAgIGJsb2NrZWRVc2Vycy5hZGQoZi5zbGljZSgwLCAtJy5ibG9ja2VkJy5sZW5n"
        "dGgpKTsKICAgICAgICBjb25zdCBwID0gZnMucmVhZEZpbGVTeW5jKHBhdGguam9pbihibG9ja2Vk"
        "RGlyLCBmKSwgJ3V0ZjgnKS50cmltKCkuc3BsaXQoJ3wnKTsKICAgICAgICBpZiAocFsxXSkgYmxv"
        "Y2tlZFB3cy5hZGQocFsxXSk7CiAgICAgIH0KICAgIH0gY2F0Y2gge30KICAgIGNvbnN0IG1ldGFB"
        "Y3RpdmUgPSBuZXcgU2V0KCk7CiAgICB0cnkgewogICAgICBjb25zdCBkaXIgPSAnL2V0Yy9raWdo"
        "bXUvdXNlcnMnOwogICAgICBmb3IgKGNvbnN0IG5hbWUgb2YgZnMucmVhZGRpclN5bmMoZGlyKSkg"
        "ewogICAgICAgIGlmICghbmFtZSB8fCBuYW1lLnN0YXJ0c1dpdGgoJy4nKSkgY29udGludWU7CiAg"
        "ICAgICAgaWYgKGJsb2NrZWRVc2Vycy5oYXMobmFtZSkpIGNvbnRpbnVlOwogICAgICAgIGNvbnN0"
        "IHsgbWFwIH0gPSBfbWV0YVJlYWQobmFtZSk7CiAgICAgICAgaWYgKCFtYXAgfHwgX2tpZ2htdVBy"
        "b3RvKG1hcC5wcm90byB8fCAnJykgIT09IHByb3RvKSBjb250aW51ZTsKICAgICAgICBpZiAobWFw"
        "LmxvY2tlZCA9PT0gJzEnKSBjb250aW51ZTsKICAgICAgICBjb25zdCBleHAgPSAobWFwLmV4cCB8"
        "fCAnJykudHJpbSgpOwogICAgICAgIGlmIChleHAgJiYgZXhwIDwgdG9kYXkpIGNvbnRpbnVlOwog"
        "ICAgICAgIGNvbnN0IHB3ID0gKG1hcC5wYXNzIHx8ICcnKS50cmltKCk7CiAgICAgICAgaWYgKHB3"
        "KSBtZXRhQWN0aXZlLmFkZChwdyk7CiAgICAgIH0KICAgIH0gY2F0Y2gge30KICAgIGNvbnN0IGZp"
        "bmFsU2V0ID0gbmV3IFNldCgpLCBkcm9wU2V0ID0gbmV3IFNldCgpOwogICAgaWYgKGZzLmV4aXN0"
        "c1N5bmModXNlckZpbGUpKSB7CiAgICAgIGZvciAoY29uc3QgbCBvZiBmcy5yZWFkRmlsZVN5bmMo"
        "dXNlckZpbGUsICd1dGY4Jykuc3BsaXQoJ1xuJykpIHsKICAgICAgICBpZiAoIWwudHJpbSgpKSBj"
        "b250aW51ZTsKICAgICAgICBjb25zdCBwID0gbC5zcGxpdCgnfCcpOwogICAgICAgIGlmIChwLmxl"
        "bmd0aCA+PSAzICYmIHBbMV0pIChwWzJdID49IHRvZGF5ID8gZmluYWxTZXQgOiBkcm9wU2V0KS5h"
        "ZGQocFsxXSk7CiAgICAgIH0KICAgIH0KICAgIGNvbnN0IGNmZyA9IEpTT04ucGFyc2UoZnMucmVh"
        "ZEZpbGVTeW5jKGNmZ0ZpbGUsICd1dGY4JykpOwogICAgaWYgKCFjZmcuYXV0aCkgY2ZnLmF1dGgg"
        "PSB7IG1vZGU6ICdwYXNzd29yZHMnLCBjb25maWc6IFtdIH07CiAgICBjb25zdCBjdXIgPSBBcnJh"
        "eS5pc0FycmF5KGNmZy5hdXRoLmNvbmZpZykgPyBjZmcuYXV0aC5jb25maWcgOiBbXTsKICAgIGZv"
        "ciAoY29uc3QgcCBvZiBjdXIpIGlmIChwICYmIHAgIT09ICd6aScpIGZpbmFsU2V0LmFkZChwKTsK"
        "ICAgIGZvciAoY29uc3QgcCBvZiBtZXRhQWN0aXZlKSBmaW5hbFNldC5hZGQocCk7CiAgICBmb3Ig"
        "KGNvbnN0IHAgb2YgYmxvY2tlZFB3cykgaWYgKCFtZXRhQWN0aXZlLmhhcyhwKSkgZHJvcFNldC5h"
        "ZGQocCk7CiAgICBmb3IgKGNvbnN0IHAgb2YgZXh0cmFEcm9wKSBpZiAocCAmJiAhbWV0YUFjdGl2"
        "ZS5oYXMocCkpIGRyb3BTZXQuYWRkKHApOwogICAgZm9yIChjb25zdCBwIG9mIGRyb3BTZXQpIGZp"
        "bmFsU2V0LmRlbGV0ZShwKTsKICAgIGNmZy5hdXRoLmNvbmZpZyA9IFsuLi5maW5hbFNldF07CiAg"
        "ICBmcy53cml0ZUZpbGVTeW5jKGNmZ0ZpbGUsIEpTT04uc3RyaW5naWZ5KGNmZywgbnVsbCwgMikp"
        "OwogIH0gY2F0Y2ggKGUpIHsgY29uc29sZS5lcnJvcihgWyR7dGFnfV0gc3luYyBjb25maWcgZXJy"
        "b3I6YCwgZS5tZXNzYWdlKTsgfQp9CgpmdW5jdGlvbiBfeml2cG5TeW5jQ29uZmlnKHVzZXJGaWxl"
        "LCBjZmdGaWxlLCBleHRyYURyb3AgPSBbXSkgewogIF9zeW5jQXV0aENvbmZpZyh1c2VyRmlsZSwg"
        "Y2ZnRmlsZSwgJy9ldGMveml2cG4vYmxvY2tlZCcsICd6aXZwbicsICdaSVZQTicsIGV4dHJhRHJv"
        "cCk7Cn0KCmZ1bmN0aW9uIGh5c3RlcmlhQWRkKHVzZXJuYW1lLCBwYXNzd29yZCwgZXhwaXJlc0F0"
        "KSB7CiAgdHJ5IHsKICAgIGNvbnN0IHVzZXJGaWxlID0gJy9ldGMvaHlzdGVyaWEvdXNlcnMudHh0"
        "JzsKICAgIGNvbnN0IGNmZ0ZpbGUgID0gJy9ldGMvaHlzdGVyaWEvY29uZmlnLmpzb24nOwogICAg"
        "aWYgKCFmcy5leGlzdHNTeW5jKCcvZXRjL2h5c3RlcmlhJykpIHJldHVybiB7IG9rOiBmYWxzZSwg"
        "bXNnOiAnSHlzdGVyaWEgbm9uIGluc3RhbGzDqSAoL2V0Yy9oeXN0ZXJpYSBtYW5xdWFudCknIH07"
        "CiAgICBjb25zdCBleHBpcmUgPSBleHBpcmVzQXQgPyBuZXcgRGF0ZShleHBpcmVzQXQpLnRvSVNP"
        "U3RyaW5nKCkuc3BsaXQoJ1QnKVswXSA6ICcyMDk5LTEyLTMxJzsKICAgIGxldCBsaW5lcyA9IFtd"
        "OwogICAgaWYgKGZzLmV4aXN0c1N5bmModXNlckZpbGUpKSB7CiAgICAgIGxpbmVzID0gZnMucmVh"
        "ZEZpbGVTeW5jKHVzZXJGaWxlLCAndXRmOCcpLnNwbGl0KCdcbicpLmZpbHRlcihsID0+IGwudHJp"
        "bSgpICYmICFsLnN0YXJ0c1dpdGgoYCR7dXNlcm5hbWV9fGApKTsKICAgIH0KICAgIGxpbmVzLnB1"
        "c2goYCR7dXNlcm5hbWV9fCR7cGFzc3dvcmR9fCR7ZXhwaXJlfWApOwogICAgZnMud3JpdGVGaWxl"
        "U3luYyh1c2VyRmlsZSwgbGluZXMuam9pbignXG4nKSArICdcbicpOwogICAgdHJ5IHsgZnMuY2ht"
        "b2RTeW5jKHVzZXJGaWxlLCAwbzYwMCk7IH0gY2F0Y2gge30KICAgIF9oeXN0ZXJpYVN5bmNDb25m"
        "aWcodXNlckZpbGUsIGNmZ0ZpbGUpOwogICAgcmV0dXJuIHsgb2s6IHRydWUgfTsKICB9IGNhdGNo"
        "IChlKSB7IHJldHVybiB7IG9rOiBmYWxzZSwgbXNnOiBlLm1lc3NhZ2UgfTsgfQp9CgpmdW5jdGlv"
        "biBoeXN0ZXJpYVJlbW92ZSh1c2VybmFtZSkgewogIHRyeSB7CiAgICBjb25zdCB1c2VyRmlsZSA9"
        "ICcvZXRjL2h5c3RlcmlhL3VzZXJzLnR4dCc7CiAgICBjb25zdCBjZmdGaWxlICA9ICcvZXRjL2h5"
        "c3RlcmlhL2NvbmZpZy5qc29uJzsKICAgIGxldCBkcm9wUHcgPSBudWxsOwogICAgdHJ5IHsgY29u"
        "c3QgeyBtYXAgfSA9IF9tZXRhUmVhZCh1c2VybmFtZSk7IGlmIChtYXAgJiYgbWFwLnBhc3MpIGRy"
        "b3BQdyA9IG1hcC5wYXNzLnRyaW0oKTsgfSBjYXRjaCB7fQogICAgaWYgKCFmcy5leGlzdHNTeW5j"
        "KHVzZXJGaWxlKSkgeyBfaHlzdGVyaWFTeW5jQ29uZmlnKHVzZXJGaWxlLCBjZmdGaWxlLCBkcm9w"
        "UHcgPyBbZHJvcFB3XSA6IFtdKTsgcmV0dXJuOyB9CiAgICBjb25zdCBhbGwgPSBmcy5yZWFkRmls"
        "ZVN5bmModXNlckZpbGUsICd1dGY4Jykuc3BsaXQoJ1xuJykuZmlsdGVyKGwgPT4gbC50cmltKCkp"
        "OwogICAgY29uc3QgbWluZSA9IGFsbC5maW5kKGwgPT4gbC5zdGFydHNXaXRoKGAke3VzZXJuYW1l"
        "fXxgKSk7CiAgICBpZiAobWluZSAmJiAhZHJvcFB3KSBkcm9wUHcgPSBtaW5lLnNwbGl0KCd8Jylb"
        "MV07CiAgICBjb25zdCBsaW5lcyA9IGFsbC5maWx0ZXIobCA9PiAhbC5zdGFydHNXaXRoKGAke3Vz"
        "ZXJuYW1lfXxgKSk7CiAgICBmcy53cml0ZUZpbGVTeW5jKHVzZXJGaWxlLCBsaW5lcy5qb2luKCdc"
        "bicpICsgJ1xuJyk7CiAgICBfaHlzdGVyaWFTeW5jQ29uZmlnKHVzZXJGaWxlLCBjZmdGaWxlLCBk"
        "cm9wUHcgPyBbZHJvcFB3XSA6IFtdKTsKICB9IGNhdGNoIHt9Cn0KCmZ1bmN0aW9uIF9oeXN0ZXJp"
        "YVN5bmNDb25maWcodXNlckZpbGUsIGNmZ0ZpbGUsIGV4dHJhRHJvcCA9IFtdKSB7CiAgX3N5bmNB"
        "dXRoQ29uZmlnKHVzZXJGaWxlLCBjZmdGaWxlLCAnL2V0Yy9oeXN0ZXJpYS9ibG9ja2VkJywgJ2h5"
        "c3RlcmlhJywgJ0hZU1RFUklBJywgZXh0cmFEcm9wKTsKfQoKZnVuY3Rpb24gdjJyYXlBZGQodXNl"
        "cm5hbWUsIHV1aWQpIHsKICBjb25zdCBjZmdQYXRoID0gcHJvY2Vzcy5lbnYuVjJSQVlfQ09ORklH"
        "IHx8ICcvZXRjL3YycmF5L2NvbmZpZy5qc29uJzsKICBjb25zdCBjZmcgPSByZWFkSnNvbihjZmdQ"
        "YXRoKTsKICBpZiAoIWNmZykgcmV0dXJuIHsgb2s6IGZhbHNlLCBtc2c6IGBjb25maWcgdjJyYXkg"
        "aW50cm91dmFibGUgOiAke2NmZ1BhdGh9YCB9OwogIGNvbnN0IGluYiA9IGNmZy5pbmJvdW5kcz8u"
        "ZmluZChpID0+IGkucHJvdG9jb2wgPT09ICd2bGVzcycgfHwgaS5wcm90b2NvbCA9PT0gJ3ZtZXNz"
        "Jyk7CiAgaWYgKCFpbmI/LnNldHRpbmdzPy5jbGllbnRzKSByZXR1cm4geyBvazogZmFsc2UsIG1z"
        "ZzogJ2luYm91bmQgdmxlc3Mvdm1lc3MgaW50cm91dmFibGUgZGFucyBjb25maWcgdjJyYXknIH07"
        "CiAgaWYgKGluYi5zZXR0aW5ncy5jbGllbnRzLnNvbWUoYyA9PiBjLmlkID09PSB1dWlkIHx8IGMu"
        "ZW1haWwgPT09IHVzZXJuYW1lKSkgcmV0dXJuIHsgb2s6IHRydWUgfTsKICBjb25zdCBjbGllbnQg"
        "PSB7IGlkOiB1dWlkLCBlbWFpbDogdXNlcm5hbWUgfTsKICBpZiAoaW5iLnByb3RvY29sID09PSAn"
        "dm1lc3MnKSBjbGllbnQuYWx0ZXJJZCA9IDA7CiAgaW5iLnNldHRpbmdzLmNsaWVudHMucHVzaChj"
        "bGllbnQpOwogIHdyaXRlSnNvbihjZmdQYXRoLCBjZmcpOwogIHJldHVybiB7IG9rOiB0cnVlIH07"
        "Cn0KCmZ1bmN0aW9uIHYycmF5UmVtb3ZlKHVzZXJuYW1lLCB1dWlkKSB7CiAgY29uc3QgY2ZnUGF0"
        "aCA9IHByb2Nlc3MuZW52LlYyUkFZX0NPTkZJRyB8fCAnL2V0Yy92MnJheS9jb25maWcuanNvbic7"
        "CiAgY29uc3QgY2ZnID0gcmVhZEpzb24oY2ZnUGF0aCk7CiAgaWYgKCFjZmcpIHJldHVybjsKICBj"
        "b25zdCBpbmIgPSBjZmcuaW5ib3VuZHM/LmZpbmQoaSA9PiBpLnByb3RvY29sID09PSAndmxlc3Mn"
        "IHx8IGkucHJvdG9jb2wgPT09ICd2bWVzcycpOwogIGlmICghaW5iPy5zZXR0aW5ncz8uY2xpZW50"
        "cykgcmV0dXJuOwogIGluYi5zZXR0aW5ncy5jbGllbnRzID0gaW5iLnNldHRpbmdzLmNsaWVudHMu"
        "ZmlsdGVyKGMgPT4gYy5pZCAhPT0gdXVpZCAmJiBjLmVtYWlsICE9PSB1c2VybmFtZSk7CiAgd3Jp"
        "dGVKc29uKGNmZ1BhdGgsIGNmZyk7Cn0KCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBaSVZQTiAvIEhZU1RFUklBIOKAlCBC"
        "TE9DSyAvIFJFU1RPUkUgKHF1b3RhKQovLyBBdSBibG9jYWdlIHF1b3RhIDogc2F1dmVnYXJkZSBs"
        "ZSBwYXNzd29yZCBkYW5zIC5ibG9ja2VkCi8vIEF1IGTDqWJsb2NhZ2UgOiByZXN0YXVyZSBkZXB1"
        "aXMgLmJsb2NrZWQgb3UgZGVwdWlzIGxhIERCCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQoKZnVuY3Rpb24geml2cG5CbG9ja1Nh"
        "dmUodXNlcm5hbWUpIHsKICB0cnkgewogICAgY29uc3QgdXNlckZpbGUgICAgPSAnL2V0Yy96aXZw"
        "bi91c2Vycy5saXN0JzsKICAgIGNvbnN0IGNmZ0ZpbGUgICAgID0gJy9ldGMveml2cG4vY29uZmln"
        "Lmpzb24nOwogICAgY29uc3QgYmxvY2tlZERpciAgPSAnL2V0Yy96aXZwbi9ibG9ja2VkJzsKICAg"
        "IGlmICghZnMuZXhpc3RzU3luYyhibG9ja2VkRGlyKSkgZnMubWtkaXJTeW5jKGJsb2NrZWREaXIs"
        "IHsgcmVjdXJzaXZlOiB0cnVlIH0pOwogICAgbGV0IHVzZXJMaW5lID0gbnVsbDsKICAgIGlmIChm"
        "cy5leGlzdHNTeW5jKHVzZXJGaWxlKSkgewogICAgICBjb25zdCBsaW5lcyA9IGZzLnJlYWRGaWxl"
        "U3luYyh1c2VyRmlsZSwgJ3V0ZjgnKS5zcGxpdCgnXG4nKS5maWx0ZXIobCA9PiBsLnRyaW0oKSk7"
        "CiAgICAgIHVzZXJMaW5lID0gbGluZXMuZmluZChsID0+IGwuc3RhcnRzV2l0aChgJHt1c2VybmFt"
        "ZX18YCkpOwogICAgICBpZiAodXNlckxpbmUpIHsKICAgICAgICBjb25zdCBuZXdMaW5lcyA9IGxp"
        "bmVzLmZpbHRlcihsID0+ICFsLnN0YXJ0c1dpdGgoYCR7dXNlcm5hbWV9fGApKTsKICAgICAgICBm"
        "cy53cml0ZUZpbGVTeW5jKHVzZXJGaWxlLCBuZXdMaW5lcy5qb2luKCdcbicpICsgJ1xuJyk7CiAg"
        "ICAgIH0KICAgIH0KICAgIGlmICghdXNlckxpbmUpIHsKICAgICAgLy8gUGFzIGRlIGxpZ25lIGZp"
        "Y2hpZXIgKFZQUyBnZXJlIHBhciBtZXRhcykgOiBzb3VyY2UgPSBtZXRhIHRlcm1pbmFsZS4KICAg"
        "ICAgdHJ5IHsKICAgICAgICBjb25zdCB7IG1hcCB9ID0gX21ldGFSZWFkKHVzZXJuYW1lKTsKICAg"
        "ICAgICBpZiAobWFwICYmIG1hcC5wYXNzKSB1c2VyTGluZSA9IGAke3VzZXJuYW1lfXwke21hcC5w"
        "YXNzfXwke21hcC5leHAgfHwgJzIwOTktMTItMzEnfWA7CiAgICAgIH0gY2F0Y2gge30KICAgIH0K"
        "ICAgIGlmICghdXNlckxpbmUpIHJldHVybjsKICAgIGZzLndyaXRlRmlsZVN5bmMoYCR7YmxvY2tl"
        "ZERpcn0vJHt1c2VybmFtZX0uYmxvY2tlZGAsIHVzZXJMaW5lKTsKICAgIGZzLmNobW9kU3luYyhg"
        "JHtibG9ja2VkRGlyfS8ke3VzZXJuYW1lfS5ibG9ja2VkYCwgMG82MDApOwogICAgX3ppdnBuU3lu"
        "Y0NvbmZpZyh1c2VyRmlsZSwgY2ZnRmlsZSk7CiAgICBjb25zb2xlLmxvZyhgW1pJVlBOLUJMT0NL"
        "XSAke3VzZXJuYW1lfSBibG9xdcOpIChwYXNzd29yZCBzYXV2ZWdhcmTDqSlgKTsKICB9IGNhdGNo"
        "IChlKSB7IGNvbnNvbGUuZXJyb3IoYFtaSVZQTi1CTE9DS10gRXJyZXVyIGJsb2NrU2F2ZSgke3Vz"
        "ZXJuYW1lfSk6YCwgZS5tZXNzYWdlKTsgfQp9CgpmdW5jdGlvbiB6aXZwbkJsb2NrUmVzdG9yZSh1"
        "c2VybmFtZSwgcGFzc3dvcmQsIGV4cGlyZXNfYXQpIHsKICB0cnkgewogICAgY29uc3QgdXNlckZp"
        "bGUgICAgPSAnL2V0Yy96aXZwbi91c2Vycy5saXN0JzsKICAgIGNvbnN0IGNmZ0ZpbGUgICAgID0g"
        "Jy9ldGMveml2cG4vY29uZmlnLmpzb24nOwogICAgY29uc3QgYmxvY2tlZERpciAgPSAnL2V0Yy96"
        "aXZwbi9ibG9ja2VkJzsKICAgIGNvbnN0IGJsb2NrZWRGaWxlID0gYCR7YmxvY2tlZERpcn0vJHt1"
        "c2VybmFtZX0uYmxvY2tlZGA7CiAgICBsZXQgdXNlckxpbmUgPSBudWxsOwogICAgaWYgKGZzLmV4"
        "aXN0c1N5bmMoYmxvY2tlZEZpbGUpKSB7CiAgICAgIHVzZXJMaW5lID0gZnMucmVhZEZpbGVTeW5j"
        "KGJsb2NrZWRGaWxlLCAndXRmOCcpLnRyaW0oKTsKICAgICAgZnMudW5saW5rU3luYyhibG9ja2Vk"
        "RmlsZSk7CiAgICB9CiAgICBpZiAoIXVzZXJMaW5lKSB7CiAgICAgIGNvbnN0IGV4cGlyZSA9IGV4"
        "cGlyZXNfYXQgPyBuZXcgRGF0ZShleHBpcmVzX2F0KS50b0lTT1N0cmluZygpLnNwbGl0KCdUJylb"
        "MF0gOiAnMjA5OS0xMi0zMSc7CiAgICAgIHVzZXJMaW5lID0gYCR7dXNlcm5hbWV9fCR7cGFzc3dv"
        "cmR9fCR7ZXhwaXJlfWA7CiAgICB9CiAgICBsZXQgbGluZXMgPSBbXTsKICAgIGlmIChmcy5leGlz"
        "dHNTeW5jKHVzZXJGaWxlKSkKICAgICAgbGluZXMgPSBmcy5yZWFkRmlsZVN5bmModXNlckZpbGUs"
        "ICd1dGY4Jykuc3BsaXQoJ1xuJykuZmlsdGVyKGwgPT4gbC50cmltKCkgJiYgIWwuc3RhcnRzV2l0"
        "aChgJHt1c2VybmFtZX18YCkpOwogICAgbGluZXMucHVzaCh1c2VyTGluZSk7CiAgICBmcy53cml0"
        "ZUZpbGVTeW5jKHVzZXJGaWxlLCBsaW5lcy5qb2luKCdcbicpICsgJ1xuJyk7CiAgICB0cnkgeyBm"
        "cy5jaG1vZFN5bmModXNlckZpbGUsIDBvNjAwKTsgfSBjYXRjaCB7fQogICAgX3ppdnBuU3luY0Nv"
        "bmZpZyh1c2VyRmlsZSwgY2ZnRmlsZSk7CiAgICBjb25zb2xlLmxvZyhgW1pJVlBOLUJMT0NLXSAk"
        "e3VzZXJuYW1lfSBkw6libG9xdcOpYCk7CiAgfSBjYXRjaCAoZSkgeyBjb25zb2xlLmVycm9yKGBb"
        "WklWUE4tQkxPQ0tdIEVycmV1ciBibG9ja1Jlc3RvcmUoJHt1c2VybmFtZX0pOmAsIGUubWVzc2Fn"
        "ZSk7IH0KfQoKZnVuY3Rpb24gaHlzdGVyaWFCbG9ja1NhdmUodXNlcm5hbWUpIHsKICB0cnkgewog"
        "ICAgY29uc3QgdXNlckZpbGUgICA9ICcvZXRjL2h5c3RlcmlhL3VzZXJzLnR4dCc7CiAgICBjb25z"
        "dCBjZmdGaWxlICAgID0gJy9ldGMvaHlzdGVyaWEvY29uZmlnLmpzb24nOwogICAgY29uc3QgYmxv"
        "Y2tlZERpciA9ICcvZXRjL2h5c3RlcmlhL2Jsb2NrZWQnOwogICAgaWYgKCFmcy5leGlzdHNTeW5j"
        "KGJsb2NrZWREaXIpKSBmcy5ta2RpclN5bmMoYmxvY2tlZERpciwgeyByZWN1cnNpdmU6IHRydWUg"
        "fSk7CiAgICBsZXQgdXNlckxpbmUgPSBudWxsOwogICAgaWYgKGZzLmV4aXN0c1N5bmModXNlckZp"
        "bGUpKSB7CiAgICAgIGNvbnN0IGxpbmVzID0gZnMucmVhZEZpbGVTeW5jKHVzZXJGaWxlLCAndXRm"
        "OCcpLnNwbGl0KCdcbicpLmZpbHRlcihsID0+IGwudHJpbSgpKTsKICAgICAgdXNlckxpbmUgPSBs"
        "aW5lcy5maW5kKGwgPT4gbC5zdGFydHNXaXRoKGAke3VzZXJuYW1lfXxgKSk7CiAgICAgIGlmICh1"
        "c2VyTGluZSkgewogICAgICAgIGNvbnN0IG5ld0xpbmVzID0gbGluZXMuZmlsdGVyKGwgPT4gIWwu"
        "c3RhcnRzV2l0aChgJHt1c2VybmFtZX18YCkpOwogICAgICAgIGZzLndyaXRlRmlsZVN5bmModXNl"
        "ckZpbGUsIG5ld0xpbmVzLmpvaW4oJ1xuJykgKyAnXG4nKTsKICAgICAgfQogICAgfQogICAgaWYg"
        "KCF1c2VyTGluZSkgewogICAgICB0cnkgewogICAgICAgIGNvbnN0IHsgbWFwIH0gPSBfbWV0YVJl"
        "YWQodXNlcm5hbWUpOwogICAgICAgIGlmIChtYXAgJiYgbWFwLnBhc3MpIHVzZXJMaW5lID0gYCR7"
        "dXNlcm5hbWV9fCR7bWFwLnBhc3N9fCR7bWFwLmV4cCB8fCAnMjA5OS0xMi0zMSd9YDsKICAgICAg"
        "fSBjYXRjaCB7fQogICAgfQogICAgaWYgKCF1c2VyTGluZSkgcmV0dXJuOwogICAgZnMud3JpdGVG"
        "aWxlU3luYyhgJHtibG9ja2VkRGlyfS8ke3VzZXJuYW1lfS5ibG9ja2VkYCwgdXNlckxpbmUpOwog"
        "ICAgZnMuY2htb2RTeW5jKGAke2Jsb2NrZWREaXJ9LyR7dXNlcm5hbWV9LmJsb2NrZWRgLCAwbzYw"
        "MCk7CiAgICBfaHlzdGVyaWFTeW5jQ29uZmlnKHVzZXJGaWxlLCBjZmdGaWxlKTsKICAgIGNvbnNv"
        "bGUubG9nKGBbSFlTVEVSSUEtQkxPQ0tdICR7dXNlcm5hbWV9IGJsb3F1w6kgKHBhc3N3b3JkIHNh"
        "dXZlZ2FyZMOpKWApOwogIH0gY2F0Y2ggKGUpIHsgY29uc29sZS5lcnJvcihgW0hZU1RFUklBLUJM"
        "T0NLXSBFcnJldXIgYmxvY2tTYXZlKCR7dXNlcm5hbWV9KTpgLCBlLm1lc3NhZ2UpOyB9Cn0KCmZ1"
        "bmN0aW9uIGh5c3RlcmlhQmxvY2tSZXN0b3JlKHVzZXJuYW1lLCBwYXNzd29yZCwgZXhwaXJlc19h"
        "dCkgewogIHRyeSB7CiAgICBjb25zdCB1c2VyRmlsZSAgICA9ICcvZXRjL2h5c3RlcmlhL3VzZXJz"
        "LnR4dCc7CiAgICBjb25zdCBjZmdGaWxlICAgICA9ICcvZXRjL2h5c3RlcmlhL2NvbmZpZy5qc29u"
        "JzsKICAgIGNvbnN0IGJsb2NrZWREaXIgID0gJy9ldGMvaHlzdGVyaWEvYmxvY2tlZCc7CiAgICBj"
        "b25zdCBibG9ja2VkRmlsZSA9IGAke2Jsb2NrZWREaXJ9LyR7dXNlcm5hbWV9LmJsb2NrZWRgOwog"
        "ICAgbGV0IHVzZXJMaW5lID0gbnVsbDsKICAgIGlmIChmcy5leGlzdHNTeW5jKGJsb2NrZWRGaWxl"
        "KSkgewogICAgICB1c2VyTGluZSA9IGZzLnJlYWRGaWxlU3luYyhibG9ja2VkRmlsZSwgJ3V0Zjgn"
        "KS50cmltKCk7CiAgICAgIGZzLnVubGlua1N5bmMoYmxvY2tlZEZpbGUpOwogICAgfQogICAgaWYg"
        "KCF1c2VyTGluZSkgewogICAgICBjb25zdCBleHBpcmUgPSBleHBpcmVzX2F0ID8gbmV3IERhdGUo"
        "ZXhwaXJlc19hdCkudG9JU09TdHJpbmcoKS5zcGxpdCgnVCcpWzBdIDogJzIwOTktMTItMzEnOwog"
        "ICAgICB1c2VyTGluZSA9IGAke3VzZXJuYW1lfXwke3Bhc3N3b3JkfXwke2V4cGlyZX1gOwogICAg"
        "fQogICAgbGV0IGxpbmVzID0gW107CiAgICBpZiAoZnMuZXhpc3RzU3luYyh1c2VyRmlsZSkpCiAg"
        "ICAgIGxpbmVzID0gZnMucmVhZEZpbGVTeW5jKHVzZXJGaWxlLCAndXRmOCcpLnNwbGl0KCdcbicp"
        "LmZpbHRlcihsID0+IGwudHJpbSgpICYmICFsLnN0YXJ0c1dpdGgoYCR7dXNlcm5hbWV9fGApKTsK"
        "ICAgIGxpbmVzLnB1c2godXNlckxpbmUpOwogICAgZnMud3JpdGVGaWxlU3luYyh1c2VyRmlsZSwg"
        "bGluZXMuam9pbignXG4nKSArICdcbicpOwogICAgdHJ5IHsgZnMuY2htb2RTeW5jKHVzZXJGaWxl"
        "LCAwbzYwMCk7IH0gY2F0Y2gge30KICAgIF9oeXN0ZXJpYVN5bmNDb25maWcodXNlckZpbGUsIGNm"
        "Z0ZpbGUpOwogICAgY29uc29sZS5sb2coYFtIWVNURVJJQS1CTE9DS10gJHt1c2VybmFtZX0gZMOp"
        "YmxvcXXDqWApOwogIH0gY2F0Y2ggKGUpIHsgY29uc29sZS5lcnJvcihgW0hZU1RFUklBLUJMT0NL"
        "XSBFcnJldXIgYmxvY2tSZXN0b3JlKCR7dXNlcm5hbWV9KTpgLCBlLm1lc3NhZ2UpOyB9Cn0KCmZ1"
        "bmN0aW9uIGNsZWFudXBVc2VyQmFuZHdpZHRoRmlsZXModXNlcm5hbWUpIHsKICBjb25zdCBCV19E"
        "SVIgICA9ICcvdmFyL2xpYi9raWdobXUvYmFuZHdpZHRoJzsKICBjb25zdCBTRU5UX0RJUiA9IEJX"
        "X0RJUiArICcvc2VudCc7CiAgY29uc3QgcGF0dGVybnMgPSBbCiAgICBgJHtCV19ESVJ9LyR7dXNl"
        "cm5hbWV9LnVzYWdlYCwKICAgIGAke1NFTlRfRElSfS8ke3VzZXJuYW1lfS5zZW50YCwKICAgIGAk"
        "e0JXX0RJUn0vdWRwX3ppdnBuXyR7dXNlcm5hbWV9LnVzYWdlYCwKICAgIGAke0JXX0RJUn0vdWRw"
        "X2h5c3RlcmlhXyR7dXNlcm5hbWV9LnVzYWdlYCwKICAgIGAke1NFTlRfRElSfS91ZHBfeml2cG5f"
        "JHt1c2VybmFtZX0uc2VudGAsCiAgICBgJHtTRU5UX0RJUn0vdWRwX2h5c3RlcmlhXyR7dXNlcm5h"
        "bWV9LnNlbnRgLAogICAgYC9ldGMveml2cG4vYmxvY2tlZC8ke3VzZXJuYW1lfS5ibG9ja2VkYCwK"
        "ICAgIGAvZXRjL2h5c3RlcmlhL2Jsb2NrZWQvJHt1c2VybmFtZX0uYmxvY2tlZGAsCiAgXTsKICBm"
        "b3IgKGNvbnN0IGYgb2YgcGF0dGVybnMpIHsKICAgIHRyeSB7IGZzLnVubGlua1N5bmMoZik7IGNv"
        "bnNvbGUubG9nKGBbQ0xFQU5VUF0gU3VwcHJpbcOpOiAke2Z9YCk7IH0gY2F0Y2gge30KICB9Cn0K"
        "CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT0KLy8gVjJSQVkgUkVTWU5DIOKAlCBSw6lpbmplY3Rpb24gYXV0b21hdGlxdWUgYXBy"
        "w6hzIHLDqWluc3RhbGxhdGlvbgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT0KYXN5bmMgZnVuY3Rpb24gcmVzeW5jVjJyYXlDbGll"
        "bnRzKCkgewogIGNvbnN0IGNmZ1BhdGggPSBwcm9jZXNzLmVudi5WMlJBWV9DT05GSUcgfHwgJy9l"
        "dGMvdjJyYXkvY29uZmlnLmpzb24nOwogIGlmICghZnMuZXhpc3RzU3luYyhjZmdQYXRoKSkgewog"
        "ICAgY29uc29sZS5sb2coJ1tWMlJBWS1SRVNZTkNdIGNvbmZpZy5qc29uIGFic2VudCDigJQgcmVz"
        "eW5jIGlnbm9yw6knKTsKICAgIHJldHVybiB7IGluamVjdGVkOiAwLCBza2lwcGVkOiAwLCB0b3Rh"
        "bDogMCB9OwogIH0KICBjb25zdCBjZmcgPSByZWFkSnNvbihjZmdQYXRoKTsKICBpZiAoIWNmZykg"
        "eyBjb25zb2xlLmVycm9yKCdbVjJSQVktUkVTWU5DXSBJbXBvc3NpYmxlIGRlIGxpcmUgY29uZmln"
        "Lmpzb24nKTsgcmV0dXJuIHsgaW5qZWN0ZWQ6MCwgc2tpcHBlZDowLCB0b3RhbDowIH07IH0KICBj"
        "b25zdCBpbmIgPSBjZmcuaW5ib3VuZHM/LmZpbmQoaSA9PiBpLnByb3RvY29sID09PSAndmxlc3Mn"
        "IHx8IGkucHJvdG9jb2wgPT09ICd2bWVzcycpOwogIGlmICghaW5iPy5zZXR0aW5ncykgeyBjb25z"
        "b2xlLmVycm9yKCdbVjJSQVktUkVTWU5DXSBBdWN1biBpbmJvdW5kIHZsZXNzL3ZtZXNzJyk7IHJl"
        "dHVybiB7IGluamVjdGVkOjAsIHNraXBwZWQ6MCwgdG90YWw6MCB9OyB9CiAgaWYgKCFpbmIuc2V0"
        "dGluZ3MuY2xpZW50cykgaW5iLnNldHRpbmdzLmNsaWVudHMgPSBbXTsKICBsZXQgaW5qZWN0ZWQg"
        "PSAwLCBza2lwcGVkID0gMDsKICB0cnkgewogICAgY29uc3QgW2NsaWVudHNdID0gYXdhaXQgZGIu"
        "cXVlcnkoYAogICAgICBTRUxFQ1QgYy51c2VybmFtZSwgYy51dWlkLCBjLmRhdGFfbGltaXRfZ2Is"
        "CiAgICAgICAgICAgICBDT0FMRVNDRShTVU0odS51cGxvYWRfYnl0ZXMgKyB1LmRvd25sb2FkX2J5"
        "dGVzKSwgMCkgQVMgdXNlZF9ieXRlcwogICAgICBGUk9NIGNsaWVudHMgYwogICAgICBMRUZUIEpP"
        "SU4gdXNhZ2Vfc3RhdHMgdSBPTiB1LmNsaWVudF9pZCA9IGMuaWQKICAgICAgV0hFUkUgYy50dW5u"
        "ZWxfdHlwZSA9ICd2MnJheS1mYXN0ZG5zJwogICAgICAgIEFORCBjLmlzX2FjdGl2ZSAgID0gMQog"
        "ICAgICAgIEFORCBjLnF1b3RhX2Jsb2NrZWQgPSAwCiAgICAgICAgQU5EIGMuZXhwaXJlc19hdCAg"
        "Pj0gTk9XKCkKICAgICAgR1JPVVAgQlkgYy5pZAogICAgYCk7CiAgICBjb25zdCBleGlzdGluZyA9"
        "IG5ldyBTZXQoaW5iLnNldHRpbmdzLmNsaWVudHMubWFwKGMgPT4gYy5pZCkpOwogICAgZm9yIChj"
        "b25zdCBjIG9mIGNsaWVudHMpIHsKICAgICAgaWYgKGMuZGF0YV9saW1pdF9nYiA+IDApIHsKICAg"
        "ICAgICBjb25zdCB1c2VkR2IgPSBjLnVzZWRfYnl0ZXMgLyAoMTAyNCAqIDEwMjQgKiAxMDI0KTsK"
        "ICAgICAgICBpZiAodXNlZEdiID49IHBhcnNlRmxvYXQoYy5kYXRhX2xpbWl0X2diKSkgewogICAg"
        "ICAgICAgY29uc29sZS5sb2coYFtWMlJBWS1SRVNZTkNdICR7Yy51c2VybmFtZX0gaWdub3LDqSDi"
        "gJQgcXVvdGEgZMOpcGFzc8OpICgke3VzZWRHYi50b0ZpeGVkKDIpfS8ke2MuZGF0YV9saW1pdF9n"
        "Yn0gR28pYCk7CiAgICAgICAgICBza2lwcGVkKys7IGNvbnRpbnVlOwogICAgICAgIH0KICAgICAg"
        "fQogICAgICBpZiAoZXhpc3RpbmcuaGFzKGMudXVpZCkpIHsgc2tpcHBlZCsrOyBjb250aW51ZTsg"
        "fQogICAgICBpbmIuc2V0dGluZ3MuY2xpZW50cy5wdXNoKHsgaWQ6IGMudXVpZCwgZW1haWw6IGMu"
        "dXNlcm5hbWUgfSk7CiAgICAgIGV4aXN0aW5nLmFkZChjLnV1aWQpOwogICAgICBpbmplY3RlZCsr"
        "OwogICAgICBjb25zb2xlLmxvZyhgW1YyUkFZLVJFU1lOQ10gUsOpaW5qZWN0w6kgOiAke2MudXNl"
        "cm5hbWV9YCk7CiAgICB9CiAgICBpZiAoaW5qZWN0ZWQgPiAwKSB7CiAgICAgIHdyaXRlSnNvbihj"
        "ZmdQYXRoLCBjZmcpOwogICAgICBhd2FpdCByZXN0YXJ0U2VydmljZSgndjJyYXknKTsKICAgICAg"
        "Y29uc29sZS5sb2coYFtWMlJBWS1SRVNZTkNdICR7aW5qZWN0ZWR9IGNsaWVudChzKSByw6lpbmpl"
        "Y3TDqShzKSDigJQgVjJSYXkgcmVkw6ltYXJyw6lgKTsKICAgIH0gZWxzZSB7CiAgICAgIGNvbnNv"
        "bGUubG9nKGBbVjJSQVktUkVTWU5DXSBBdWN1biBjbGllbnQgw6AgcsOpaW5qZWN0ZXIgKCR7c2tp"
        "cHBlZH0gZMOpasOgIHByw6lzZW50cy9pZ25vcsOpcylgKTsKICAgIH0KICB9IGNhdGNoIChlKSB7"
        "IGNvbnNvbGUuZXJyb3IoJ1tWMlJBWS1SRVNZTkNdIEVycmV1ciBEQjonLCBlLm1lc3NhZ2UpOyB9"
        "CiAgcmV0dXJuIHsgaW5qZWN0ZWQsIHNraXBwZWQsIHRvdGFsOiBpbmplY3RlZCArIHNraXBwZWQg"
        "fTsKfQoKLy8gRW5kcG9pbnQgYWRtaW4gcG91ciBkw6ljbGVuY2hlciBtYW51ZWxsZW1lbnQgbGEg"
        "cmVzeW5jCmFwcC5wb3N0KCcvYXBpL2FkbWluL3YycmF5L3Jlc3luYycsIGF1dGgoWydhZG1pbidd"
        "KSwgYXV0aFdyaXRlTGltaXRlciwgYXN5bmMgKHJlcSwgcmVzKSA9PiB7CiAgdHJ5IHsKICAgIGNv"
        "bnN0IHJlc3VsdCA9IGF3YWl0IHJlc3luY1YycmF5Q2xpZW50cygpOwogICAgcmVzLmpzb24oeyBv"
        "azogdHJ1ZSwgLi4ucmVzdWx0LAogICAgICBtZXNzYWdlOiByZXN1bHQuaW5qZWN0ZWQgPiAwCiAg"
        "ICAgICAgPyBgJHtyZXN1bHQuaW5qZWN0ZWR9IGNsaWVudChzKSByw6lpbmplY3TDqShzKSBkYW5z"
        "IFYyUmF5YAogICAgICAgIDogYEF1Y3VuIGNsaWVudCDDoCByw6lpbmplY3RlciAoJHtyZXN1bHQu"
        "c2tpcHBlZH0gZMOpasOgIHByw6lzZW50cyBvdSBpZ25vcsOpcylgCiAgICB9KTsKICB9IGNhdGNo"
        "IChlKSB7IHJlcy5zdGF0dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7"
        "IH0KfSk7Cgphc3luYyBmdW5jdGlvbiBhZGRUdW5uZWwoY2xpZW50KSB7CiAgY2xpZW50ID0geyAu"
        "Li5jbGllbnQsIHBhc3N3b3JkOiBwd0RlY3J5cHQoY2xpZW50LnBhc3N3b3JkKSB9OwogIGNvbnN0"
        "IHsgdXNlcm5hbWUsIHBhc3N3b3JkLCB1dWlkLCB0dW5uZWxfdHlwZSwgZXhwaXJlc19hdCB9ID0g"
        "Y2xpZW50OwogIGxldCByZXN1bHQgPSB7IG9rOiBmYWxzZSwgbXNnOiAndHVubmVsX3R5cGUgaW5j"
        "b25udScgfTsKICB0cnkgewogICAgc3dpdGNoICh0dW5uZWxfdHlwZSkgewogICAgICBjYXNlICd2"
        "bGVzcyc6ICAgICAgICAgcmVzdWx0ID0geHJheUFkZCh1c2VybmFtZSwgJ3ZsZXNzJywgdXVpZCk7"
        "ICBpZiAocmVzdWx0Lm9rKSBhd2FpdCByZXN0YXJ0U2VydmljZSgneHJheScpOyAgYnJlYWs7CiAg"
        "ICAgIGNhc2UgJ3ZtZXNzJzogICAgICAgICByZXN1bHQgPSB4cmF5QWRkKHVzZXJuYW1lLCAndm1l"
        "c3MnLCB1dWlkKTsgIGlmIChyZXN1bHQub2spIGF3YWl0IHJlc3RhcnRTZXJ2aWNlKCd4cmF5Jyk7"
        "ICBicmVhazsKICAgICAgY2FzZSAndHJvamFuJzogICAgICAgIHJlc3VsdCA9IHhyYXlBZGQodXNl"
        "cm5hbWUsICd0cm9qYW4nLCB1dWlkKTsgaWYgKHJlc3VsdC5vaykgYXdhaXQgcmVzdGFydFNlcnZp"
        "Y2UoJ3hyYXknKTsgIGJyZWFrOwogICAgICBjYXNlICdzc2gtbXVsdGknOgogICAgICBjYXNlICdz"
        "c2gtd3MnOgogICAgICBjYXNlICdzc2gtc2xvd2Rucyc6CiAgICAgIGNhc2UgJ3NzaC1zc2wnOgog"
        "ICAgICBjYXNlICdzc2gtdWRwJzogICAgICAgcmVzdWx0ID0gYXdhaXQgc3NoQWRkKHVzZXJuYW1l"
        "LCBwYXNzd29yZCwgZXhwaXJlc19hdCk7IGJyZWFrOwogICAgICBjYXNlICd1ZHAteml2cG4nOiB7"
        "CiAgICAgICAgcmVzdWx0ID0geml2cG5BZGQodXNlcm5hbWUsIHBhc3N3b3JkLCBleHBpcmVzX2F0"
        "KTsKICAgICAgICBpZiAocmVzdWx0Lm9rKSB7CiAgICAgICAgICBhd2FpdCByZXN0YXJ0U2Vydmlj"
        "ZSgneml2cG4nKTsKICAgICAgICAgIGNvbnN0IHJlYWRGID0gcCA9PiB7IHRyeSB7IHJldHVybiBm"
        "cy5yZWFkRmlsZVN5bmMocCwndXRmOCcpLnRyaW0oKTsgfSBjYXRjaCB7IHJldHVybiBudWxsOyB9"
        "IH07CiAgICAgICAgICBjb25zdCB6Q2ZnICA9ICgoKSA9PiB7IHRyeSB7IHJldHVybiBKU09OLnBh"
        "cnNlKHJlYWRGKCcvZXRjL3ppdnBuL2NvbmZpZy5qc29uJyl8fCd7fScpOyB9IGNhdGNoIHsgcmV0"
        "dXJuIHt9OyB9IH0pKCk7CiAgICAgICAgICBjb25zdCB6UG9ydCA9ICh6Q2ZnLmxpc3Rlbnx8Jzo1"
        "NjY3JykucmVwbGFjZSgnOicsJycpOwogICAgICAgICAgcmVzdWx0LmNvbmZpZ19pbmZvID0geyBk"
        "b21haW46IHJlYWRGKCcvZXRjL3ppdnBuL2RvbWFpbi50eHQnKSB8fCByZWFkRignL2V0Yy9raWdo"
        "bXUvZG9tYWluLnR4dCcpIHx8IG51bGwsIG9iZnM6IHpDZmcub2JmcyB8fCAneml2cG4nLCBwb3J0"
        "OiB6UG9ydCB8fCAnNTY2NycgfTsKICAgICAgICB9CiAgICAgICAgYnJlYWs7CiAgICAgIH0KICAg"
        "ICAgY2FzZSAndWRwLWh5c3RlcmlhJzogewogICAgICAgIHJlc3VsdCA9IGh5c3RlcmlhQWRkKHVz"
        "ZXJuYW1lLCBwYXNzd29yZCwgZXhwaXJlc19hdCk7CiAgICAgICAgaWYgKHJlc3VsdC5vaykgewog"
        "ICAgICAgICAgYXdhaXQgcmVzdGFydFNlcnZpY2UoJ2h5c3RlcmlhJyk7CiAgICAgICAgICBjb25z"
        "dCByZWFkRiA9IHAgPT4geyB0cnkgeyByZXR1cm4gZnMucmVhZEZpbGVTeW5jKHAsJ3V0ZjgnKS50"
        "cmltKCk7IH0gY2F0Y2ggeyByZXR1cm4gbnVsbDsgfSB9OwogICAgICAgICAgY29uc3QgaENmZyAg"
        "PSAoKCkgPT4geyB0cnkgeyByZXR1cm4gSlNPTi5wYXJzZShyZWFkRignL2V0Yy9oeXN0ZXJpYS9j"
        "b25maWcuanNvbicpfHwne30nKTsgfSBjYXRjaCB7IHJldHVybiB7fTsgfSB9KSgpOwogICAgICAg"
        "ICAgY29uc3QgaFBvcnQgPSAoaENmZy5saXN0ZW58fCc6MjAwMDAnKS5yZXBsYWNlKCc6JywnJyk7"
        "CiAgICAgICAgICByZXN1bHQuY29uZmlnX2luZm8gPSB7IGRvbWFpbjogcmVhZEYoJy9ldGMvaHlz"
        "dGVyaWEvZG9tYWluLnR4dCcpIHx8IHJlYWRGKCcvZXRjL2tpZ2htdS9kb21haW4udHh0JykgfHwg"
        "bnVsbCwgb2JmczogaENmZy5vYmZzIHx8ICdoeXN0ZXJpYScsIHBvcnQ6IGhQb3J0IHx8ICcyMDAw"
        "MCcsIHBvcnRfcmFuZ2U6IGAke2hQb3J0IHx8ICcyMDAwMCd9LTUwMDAwYCB9OwogICAgICAgIH0K"
        "ICAgICAgICBicmVhazsKICAgICAgfQogICAgICBjYXNlICd2MnJheS1mYXN0ZG5zJzogewogICAg"
        "ICAgIHJlc3VsdCA9IHYycmF5QWRkKHVzZXJuYW1lLCB1dWlkKTsKICAgICAgICBpZiAocmVzdWx0"
        "Lm9rKSB7CiAgICAgICAgICBhd2FpdCByZXN0YXJ0U2VydmljZSgndjJyYXknKTsKICAgICAgICAg"
        "IGNvbnN0IHJlYWRGID0gcCA9PiB7IHRyeSB7IHJldHVybiBmcy5yZWFkRmlsZVN5bmMocCwndXRm"
        "OCcpLnRyaW0oKTsgfSBjYXRjaCB7IHJldHVybiBudWxsOyB9IH07CiAgICAgICAgICByZXN1bHQu"
        "Y29uZmlnX2luZm8gPSB7CiAgICAgICAgICAgIGRvbWFpbjogcmVhZEYoJy9ldGMva2lnaG11L2Rv"
        "bWFpbi50eHQnKSB8fCBudWxsLAogICAgICAgICAgICB2MnJheV9kb21haW46IHJlYWRGKCcvLnYy"
        "cmF5X2RvbWFpbicpIHx8IG51bGwsCiAgICAgICAgICAgIHNsb3dkbnNfa2V5X3YycmF5OiByZWFk"
        "RignL2V0Yy9zbG93ZG5zL252NC9zZXJ2ZXIucHViJykgfHwgcmVhZEYoJy9ldGMvc2xvd2Ruc192"
        "MnJheS9zZXJ2ZXIucHViJykgfHwgcmVhZEYoJy9ldGMvc2xvd2Rucy9zZXJ2ZXIucHViJykgfHwg"
        "bnVsbCwKICAgICAgICAgICAgc2xvd2Ruc19uc192MnJheTogcmVhZEYoJy9ldGMvc2xvd2Rucy9u"
        "djQvbnMuY29uZicpIHx8IHJlYWRGKCcvZXRjL3Nsb3dkbnNfdjJyYXkvbnMuY29uZicpIHx8IG51"
        "bGwsCiAgICAgICAgICB9OwogICAgICAgIH0KICAgICAgICBicmVhazsKICAgICAgfQogICAgfQog"
        "IH0gY2F0Y2ggKGUpIHsgcmVzdWx0ID0geyBvazogZmFsc2UsIG1zZzogZS5tZXNzYWdlIH07IH0K"
        "ICBpZiAocmVzdWx0ICYmIHJlc3VsdC5vaykga2lnaG11TWV0YVdyaXRlKGNsaWVudCwgeyBsb2Nr"
        "ZWQ6ICcwJyB9KTsKICByZXR1cm4gcmVzdWx0Owp9Cgphc3luYyBmdW5jdGlvbiByZW1vdmVUdW5u"
        "ZWwoY2xpZW50KSB7CiAgY29uc3QgeyB1c2VybmFtZSwgdXVpZCwgdHVubmVsX3R5cGUgfSA9IGNs"
        "aWVudDsKICB0cnkgewogICAgc3dpdGNoICh0dW5uZWxfdHlwZSkgewogICAgICBjYXNlICd2bGVz"
        "cyc6ICAgICAgICAgeHJheVJlbW92ZSh1c2VybmFtZSwgJ3ZsZXNzJywgdXVpZCk7ICBhd2FpdCBy"
        "ZXN0YXJ0U2VydmljZSgneHJheScpOyAgICBicmVhazsKICAgICAgY2FzZSAndm1lc3MnOiAgICAg"
        "ICAgIHhyYXlSZW1vdmUodXNlcm5hbWUsICd2bWVzcycsIHV1aWQpOyAgYXdhaXQgcmVzdGFydFNl"
        "cnZpY2UoJ3hyYXknKTsgICAgYnJlYWs7CiAgICAgIGNhc2UgJ3Ryb2phbic6ICAgICAgICB4cmF5"
        "UmVtb3ZlKHVzZXJuYW1lLCAndHJvamFuJywgdXVpZCk7IGF3YWl0IHJlc3RhcnRTZXJ2aWNlKCd4"
        "cmF5Jyk7ICAgIGJyZWFrOwogICAgICBjYXNlICdzc2gtbXVsdGknOgogICAgICBjYXNlICdzc2gt"
        "d3MnOgogICAgICBjYXNlICdzc2gtc2xvd2Rucyc6CiAgICAgIGNhc2UgJ3NzaC1zc2wnOgogICAg"
        "ICBjYXNlICdzc2gtdWRwJzogICAgICAgYXdhaXQgc3NoUmVtb3ZlKHVzZXJuYW1lKTsgYnJlYWs7"
        "CiAgICAgIGNhc2UgJ3VkcC16aXZwbic6ICAgICB6aXZwblJlbW92ZSh1c2VybmFtZSk7IGF3YWl0"
        "IHJlc3RhcnRTZXJ2aWNlKCd6aXZwbicpOyBicmVhazsKICAgICAgY2FzZSAndWRwLWh5c3Rlcmlh"
        "JzogIGh5c3RlcmlhUmVtb3ZlKHVzZXJuYW1lKTsgYXdhaXQgcmVzdGFydFNlcnZpY2UoJ2h5c3Rl"
        "cmlhJyk7IGJyZWFrOwogICAgICBjYXNlICd2MnJheS1mYXN0ZG5zJzogdjJyYXlSZW1vdmUodXNl"
        "cm5hbWUsIHV1aWQpOyBhd2FpdCByZXN0YXJ0U2VydmljZSgndjJyYXknKTsgYnJlYWs7CiAgICB9"
        "CiAgICBjbGVhbnVwVXNlckJhbmR3aWR0aEZpbGVzKHVzZXJuYW1lKTsKICAgIGtpZ2htdU1ldGFX"
        "cml0ZShjbGllbnQsIHsgbG9ja2VkOiAnMScgfSk7CiAgfSBjYXRjaCAoZSkgeyBjb25zb2xlLmVy"
        "cm9yKGBbVFVOTkVMXSByZW1vdmVUdW5uZWwgZXJyb3I6YCwgZS5tZXNzYWdlKTsgfQp9Cgphc3lu"
        "YyBmdW5jdGlvbiBibG9ja1R1bm5lbChjbGllbnQpIHsKICBjb25zdCB7IHVzZXJuYW1lLCB1dWlk"
        "LCB0dW5uZWxfdHlwZSB9ID0gY2xpZW50OwogIHRyeSB7CiAgICBzd2l0Y2ggKHR1bm5lbF90eXBl"
        "KSB7CiAgICAgIGNhc2UgJ3ZsZXNzJzoKICAgICAgY2FzZSAndm1lc3MnOgogICAgICBjYXNlICd0"
        "cm9qYW4nOgogICAgICBjYXNlICd2MnJheS1mYXN0ZG5zJzoKICAgICAgICBpZiAodHVubmVsX3R5"
        "cGUgPT09ICd2MnJheS1mYXN0ZG5zJykgdjJyYXlSZW1vdmUodXNlcm5hbWUsIHV1aWQpOwogICAg"
        "ICAgIGVsc2UgeHJheVJlbW92ZSh1c2VybmFtZSwgdHVubmVsX3R5cGUsIHV1aWQpOwogICAgICAg"
        "IGF3YWl0IHJlc3RhcnRTZXJ2aWNlKHR1bm5lbF90eXBlID09PSAndjJyYXktZmFzdGRucycgPyAn"
        "djJyYXknIDogJ3hyYXknKTsKICAgICAgICBicmVhazsKICAgICAgY2FzZSAnc3NoLW11bHRpJzoK"
        "ICAgICAgY2FzZSAnc3NoLXdzJzoKICAgICAgY2FzZSAnc3NoLXNsb3dkbnMnOgogICAgICBjYXNl"
        "ICdzc2gtc3NsJzoKICAgICAgY2FzZSAnc3NoLXVkcCc6CiAgICAgICAgYXdhaXQgc3NoTG9jayh1"
        "c2VybmFtZSk7CiAgICAgICAgYnJlYWs7CiAgICAgIGNhc2UgJ3VkcC16aXZwbic6CiAgICAgICAg"
        "eml2cG5CbG9ja1NhdmUodXNlcm5hbWUpOwogICAgICAgIGF3YWl0IHJlc3RhcnRTZXJ2aWNlKCd6"
        "aXZwbicpOwogICAgICAgIGJyZWFrOwogICAgICBjYXNlICd1ZHAtaHlzdGVyaWEnOgogICAgICAg"
        "IGh5c3RlcmlhQmxvY2tTYXZlKHVzZXJuYW1lKTsKICAgICAgICBhd2FpdCByZXN0YXJ0U2Vydmlj"
        "ZSgnaHlzdGVyaWEnKTsKICAgICAgICBicmVhazsKICAgIH0KICAgIGtpZ2htdU1ldGFXcml0ZShj"
        "bGllbnQsIHsgbG9ja2VkOiAnMScgfSk7CiAgICBjb25zb2xlLmxvZyhgW1FVT1RBXSBUdW5uZWwg"
        "YmxvcXXDqSA6ICR7dXNlcm5hbWV9ICgke3R1bm5lbF90eXBlfSlgKTsKICB9IGNhdGNoIChlKSB7"
        "IGNvbnNvbGUuZXJyb3IoYFtRVU9UQV0gYmxvY2tUdW5uZWwgZXJyb3I6YCwgZS5tZXNzYWdlKTsg"
        "fQp9Cgphc3luYyBmdW5jdGlvbiB1bmJsb2NrVHVubmVsKGNsaWVudCkgewogIGNsaWVudCA9IHsg"
        "Li4uY2xpZW50LCBwYXNzd29yZDogcHdEZWNyeXB0KGNsaWVudC5wYXNzd29yZCkgfTsKICBjb25z"
        "dCB7IHVzZXJuYW1lLCBwYXNzd29yZCwgdXVpZCwgdHVubmVsX3R5cGUsIGV4cGlyZXNfYXQgfSA9"
        "IGNsaWVudDsKICB0cnkgewogICAgc3dpdGNoICh0dW5uZWxfdHlwZSkgewogICAgICBjYXNlICd2"
        "bGVzcyc6CiAgICAgIGNhc2UgJ3ZtZXNzJzoKICAgICAgY2FzZSAndHJvamFuJzoKICAgICAgICB4"
        "cmF5QWRkKHVzZXJuYW1lLCB0dW5uZWxfdHlwZSwgdXVpZCk7IGF3YWl0IHJlc3RhcnRTZXJ2aWNl"
        "KCd4cmF5Jyk7IGJyZWFrOwogICAgICBjYXNlICd2MnJheS1mYXN0ZG5zJzoKICAgICAgICB2MnJh"
        "eUFkZCh1c2VybmFtZSwgdXVpZCk7IGF3YWl0IHJlc3RhcnRTZXJ2aWNlKCd2MnJheScpOyBicmVh"
        "azsKICAgICAgY2FzZSAnc3NoLW11bHRpJzoKICAgICAgY2FzZSAnc3NoLXdzJzoKICAgICAgY2Fz"
        "ZSAnc3NoLXNsb3dkbnMnOgogICAgICBjYXNlICdzc2gtc3NsJzoKICAgICAgY2FzZSAnc3NoLXVk"
        "cCc6CiAgICAgICAgYXdhaXQgc3NoVW5sb2NrKHVzZXJuYW1lKTsgYnJlYWs7CiAgICAgIGNhc2Ug"
        "J3VkcC16aXZwbic6CiAgICAgICAgeml2cG5CbG9ja1Jlc3RvcmUodXNlcm5hbWUsIHBhc3N3b3Jk"
        "LCBleHBpcmVzX2F0KTsKICAgICAgICBhd2FpdCByZXN0YXJ0U2VydmljZSgneml2cG4nKTsKICAg"
        "ICAgICBicmVhazsKICAgICAgY2FzZSAndWRwLWh5c3RlcmlhJzoKICAgICAgICBoeXN0ZXJpYUJs"
        "b2NrUmVzdG9yZSh1c2VybmFtZSwgcGFzc3dvcmQsIGV4cGlyZXNfYXQpOwogICAgICAgIGF3YWl0"
        "IHJlc3RhcnRTZXJ2aWNlKCdoeXN0ZXJpYScpOwogICAgICAgIGJyZWFrOwogICAgfQogICAga2ln"
        "aG11TWV0YVdyaXRlKGNsaWVudCwgeyBsb2NrZWQ6ICcwJyB9KTsKICAgIGtpZ2htdU1ldGFTZXQo"
        "dXNlcm5hbWUsICdxdW90YV9oaXQnLCAnMCcpOwogICAgY29uc29sZS5sb2coYFtRVU9UQV0gVHVu"
        "bmVsIGTDqWJsb3F1w6kgOiAke3VzZXJuYW1lfSAoJHt0dW5uZWxfdHlwZX0pYCk7CiAgfSBjYXRj"
        "aCAoZSkgeyBjb25zb2xlLmVycm9yKGBbUVVPVEFdIHVuYmxvY2tUdW5uZWwgZXJyb3I6YCwgZS5t"
        "ZXNzYWdlKTsgfQp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT0KLy8gTkVUVE9ZQUdFIENPTVBMRVQgUkVWRU5ERVVSCi8vID09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PQphc3luYyBmdW5jdGlvbiBjbGVhbnVwUmVzZWxsZXIocmVzZWxsZXJJZCkgewogIHRyeSB7CiAg"
        "ICBjb25zdCBbY2xpZW50c10gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUICogRlJPTSBjbGllbnRz"
        "IFdIRVJFIHJlc2VsbGVyX2lkPT8nLCBbcmVzZWxsZXJJZF0pOwogICAgZm9yIChjb25zdCBjIG9m"
        "IGNsaWVudHMpIHsgYXdhaXQgcmVtb3ZlVHVubmVsKGMpOyBraWdobXVNZXRhUmVtb3ZlKGMudXNl"
        "cm5hbWUpOyB9CiAgICBhd2FpdCBkYi5xdWVyeSgnREVMRVRFIEZST00gY2xpZW50cyBXSEVSRSBy"
        "ZXNlbGxlcl9pZD0/JywgICAgICAgW3Jlc2VsbGVySWRdKTsKICAgIGF3YWl0IHJldm9rZUFjY291"
        "bnRTZXNzaW9ucygncmVzZWxsZXInLCByZXNlbGxlcklkKTsKICAgIC8vIExlcyBhY3Rpdml0eV9s"
        "b2dzIGR1IHJldmVuZGV1ciBzb250IENPTlNFUlbDiVMgKHBpc3RlIGQnYXVkaXQgaW1tdWFibGUp"
        "LgogICAgYXdhaXQgZGIucXVlcnkoJ1VQREFURSByZXNlbGxlcnMgU0VUIHVzZWRfdXNlcnM9MCBX"
        "SEVSRSBpZD0/JywgIFtyZXNlbGxlcklkXSk7CiAgICBjb25zb2xlLmxvZyhgW0NMRUFOVVBdIFJl"
        "dmVuZGV1ciAjJHtyZXNlbGxlcklkfSBuZXR0b3nDqSDigJQgJHtjbGllbnRzLmxlbmd0aH0gY2xp"
        "ZW50KHMpIHN1cHByaW3DqShzKWApOwogICAgcmV0dXJuIGNsaWVudHMubGVuZ3RoOwogIH0gY2F0"
        "Y2ggKGUpIHsKICAgIGNvbnNvbGUuZXJyb3IoYFtDTEVBTlVQXSBFcnJldXIgbmV0dG95YWdlIHJl"
        "dmVuZGV1ciAjJHtyZXNlbGxlcklkfTpgLCBlLm1lc3NhZ2UpOwogICAgcmV0dXJuIDA7CiAgfQp9"
        "CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT0KLy8gQVVUSCBST1VURVMKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CmFwcC5wb3N0KCcvYXBpL2F1dGgvYWRtaW4v"
        "bG9naW4nLCBsb2dpbkxpbWl0ZXIsIGFzeW5jIChyZXEsIHJlcykgPT4gewogIHRyeSB7CiAgICBj"
        "b25zdCB7IHVzZXJuYW1lLCBwYXNzd29yZCB9ID0gcmVxLmJvZHk7CiAgICBjb25zdCBpcCA9IHJl"
        "cS5pcCB8fCByZXEuY29ubmVjdGlvbi5yZW1vdGVBZGRyZXNzIHx8ICcwLjAuMC4wJzsKICAgIGlm"
        "ICghdXNlcm5hbWUgfHwgIXBhc3N3b3JkKSByZXR1cm4gcmVzLnN0YXR1cyg0MDApLmpzb24oeyBl"
        "cnJvcjogJ0lkZW50aWZpYW50IGV0IG1vdCBkZSBwYXNzZSByZXF1aXMnIH0pOwogICAgaWYgKCF2"
        "YWxpZGF0ZVVzZXJuYW1lKHVzZXJuYW1lKSkgcmV0dXJuIHJlcy5zdGF0dXMoNDAwKS5qc29uKHsg"
        "ZXJyb3I6ICdGb3JtYXQgZGUgdXNlcm5hbWUgaW52YWxpZGUnIH0pOwogICAgY29uc3QgYmxvY2tl"
        "ZCA9IGF3YWl0IGNoZWNrQnJ1dGVGb3JjZShpcCk7CiAgICBpZiAoYmxvY2tlZCkgcmV0dXJuIHJl"
        "cy5zdGF0dXMoNDI5KS5qc29uKHsgZXJyb3I6IGJsb2NrZWQgfSk7CiAgICBjb25zdCBbW2FkbWlu"
        "XV0gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUICogRlJPTSBhZG1pbnMgV0hFUkUgdXNlcm5hbWU9"
        "PycsIFt1c2VybmFtZV0pOwogICAgaWYgKCFhZG1pbikgewogICAgICBhd2FpdCBiY3J5cHQuY29t"
        "cGFyZShwYXNzd29yZCwgJyQyYiQxMiQnICsgJ3gnLnJlcGVhdCg1MykpOwogICAgICBhd2FpdCBm"
        "YWlsQXR0ZW1wdChpcCk7CiAgICAgIGF3YWl0IGxvZygnYWRtaW4nLCAwLCAnTE9HSU5fRkFJTCcs"
        "IG51bGwsIG51bGwsIHsgdXNlcm5hbWUgfSwgaXApOwogICAgICByZXR1cm4gcmVzLnN0YXR1cyg0"
        "MDEpLmpzb24oeyBlcnJvcjogJ0lkZW50aWZpYW50cyBpbnZhbGlkZXMnIH0pOwogICAgfQogICAg"
        "aWYgKCEoYXdhaXQgYmNyeXB0LmNvbXBhcmUocGFzc3dvcmQsIGFkbWluLnBhc3N3b3JkKSkpIHsK"
        "ICAgICAgYXdhaXQgZmFpbEF0dGVtcHQoaXApOwogICAgICBhd2FpdCBsb2coJ2FkbWluJywgMCwg"
        "J0xPR0lOX0ZBSUwnLCBudWxsLCBudWxsLCB7IHVzZXJuYW1lIH0sIGlwKTsKICAgICAgcmV0dXJu"
        "IHJlcy5zdGF0dXMoNDAxKS5qc29uKHsgZXJyb3I6ICdJZGVudGlmaWFudHMgaW52YWxpZGVzJyB9"
        "KTsKICAgIH0KICAgIGF3YWl0IGNsZWFyQXR0ZW1wdHMoaXApOwogICAgYXdhaXQgZGIucXVlcnko"
        "J1VQREFURSBhZG1pbnMgU0VUIGxhc3RfbG9naW49Tk9XKCkgV0hFUkUgaWQ9PycsIFthZG1pbi5p"
        "ZF0pOwogICAgYXdhaXQgY3JlYXRlU2Vzc2lvbihyZXEsIHJlcywgJ2FkbWluJywgYWRtaW4uaWQs"
        "IGFkbWluLnVzZXJuYW1lLCAnYWRtaW4nKTsKICAgIGF3YWl0IGxvZygnYWRtaW4nLCBhZG1pbi5p"
        "ZCwgJ0xPR0lOJywgbnVsbCwgbnVsbCwgbnVsbCwgaXApOwogICAgcmVzLmpzb24oeyByb2xlOiAn"
        "YWRtaW4nLCB1c2VybmFtZTogYWRtaW4udXNlcm5hbWUgfSk7CiAgfSBjYXRjaCAoZSkgeyByZXMu"
        "c3RhdHVzKDUwMCkuanNvbih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKYXBw"
        "LnBvc3QoJy9hcGkvYXV0aC9yZXNlbGxlci9sb2dpbicsIGxvZ2luTGltaXRlciwgYXN5bmMgKHJl"
        "cSwgcmVzKSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IHsgdXNlcm5hbWUsIHBhc3N3b3JkIH0gPSBy"
        "ZXEuYm9keTsKICAgIGNvbnN0IGlwID0gcmVxLmlwIHx8IHJlcS5jb25uZWN0aW9uLnJlbW90ZUFk"
        "ZHJlc3MgfHwgJzAuMC4wLjAnOwogICAgaWYgKCF1c2VybmFtZSB8fCAhcGFzc3dvcmQpIHJldHVy"
        "biByZXMuc3RhdHVzKDQwMCkuanNvbih7IGVycm9yOiAnSWRlbnRpZmlhbnQgZXQgbW90IGRlIHBh"
        "c3NlIHJlcXVpcycgfSk7CiAgICBpZiAoIXZhbGlkYXRlVXNlcm5hbWUodXNlcm5hbWUpKSByZXR1"
        "cm4gcmVzLnN0YXR1cyg0MDApLmpzb24oeyBlcnJvcjogJ0Zvcm1hdCBkZSB1c2VybmFtZSBpbnZh"
        "bGlkZScgfSk7CiAgICBjb25zdCBibG9ja2VkID0gYXdhaXQgY2hlY2tCcnV0ZUZvcmNlKGlwKTsK"
        "ICAgIGlmIChibG9ja2VkKSByZXR1cm4gcmVzLnN0YXR1cyg0MjkpLmpzb24oeyBlcnJvcjogYmxv"
        "Y2tlZCB9KTsKICAgIGNvbnN0IFtbcl1dID0gYXdhaXQgZGIucXVlcnkoJ1NFTEVDVCAqIEZST00g"
        "cmVzZWxsZXJzIFdIRVJFIHVzZXJuYW1lPT8nLCBbdXNlcm5hbWVdKTsKICAgIGlmICghcikgewog"
        "ICAgICBhd2FpdCBiY3J5cHQuY29tcGFyZShwYXNzd29yZCwgJyQyYiQxMiQnICsgJ3gnLnJlcGVh"
        "dCg1MykpOwogICAgICBhd2FpdCBmYWlsQXR0ZW1wdChpcCk7CiAgICAgIGF3YWl0IGxvZygncmVz"
        "ZWxsZXInLCAwLCAnTE9HSU5fRkFJTCcsIG51bGwsIG51bGwsIHsgdXNlcm5hbWUgfSwgaXApOwog"
        "ICAgICByZXR1cm4gcmVzLnN0YXR1cyg0MDEpLmpzb24oeyBlcnJvcjogJ0lkZW50aWZpYW50cyBp"
        "bnZhbGlkZXMnIH0pOwogICAgfQogICAgaWYgKCEoYXdhaXQgYmNyeXB0LmNvbXBhcmUocGFzc3dv"
        "cmQsIHIucGFzc3dvcmQpKSkgewogICAgICBhd2FpdCBmYWlsQXR0ZW1wdChpcCk7CiAgICAgIGF3"
        "YWl0IGxvZygncmVzZWxsZXInLCAwLCAnTE9HSU5fRkFJTCcsIG51bGwsIG51bGwsIHsgdXNlcm5h"
        "bWUgfSwgaXApOwogICAgICByZXR1cm4gcmVzLnN0YXR1cyg0MDEpLmpzb24oeyBlcnJvcjogJ0lk"
        "ZW50aWZpYW50cyBpbnZhbGlkZXMnIH0pOwogICAgfQogICAgaWYgKCFyLmlzX2FjdGl2ZSkgcmV0"
        "dXJuIHJlcy5zdGF0dXMoNDAzKS5qc29uKHsgZXJyb3I6ICdDb21wdGUgZMOpc2FjdGl2w6knIH0p"
        "OwogICAgaWYgKG5ldyBEYXRlKHIuZXhwaXJlc19hdCkgPCBuZXcgRGF0ZSgpKSB7CiAgICAgIGF3"
        "YWl0IGNsZWFudXBSZXNlbGxlcihyLmlkKTsKICAgICAgYXdhaXQgZGIucXVlcnkoJ0RFTEVURSBG"
        "Uk9NIHJlc2VsbGVycyBXSEVSRSBpZD0/JywgW3IuaWRdKTsKICAgICAgcmV0dXJuIHJlcy5zdGF0"
        "dXMoNDAzKS5qc29uKHsgZXJyb3I6ICdDb21wdGUgZXhwaXLDqSDigJQgdG91dGVzIHZvcyBkb25u"
        "w6llcyBvbnQgw6l0w6kgbmV0dG95w6llcycgfSk7CiAgICB9CiAgICBhd2FpdCBjbGVhckF0dGVt"
        "cHRzKGlwKTsKICAgIGF3YWl0IGNyZWF0ZVNlc3Npb24ocmVxLCByZXMsICdyZXNlbGxlcicsIHIu"
        "aWQsIHIudXNlcm5hbWUsICdyZXNlbGxlcicpOwogICAgYXdhaXQgbG9nKCdyZXNlbGxlcicsIHIu"
        "aWQsICdMT0dJTicsIG51bGwsIG51bGwsIG51bGwsIGlwKTsKICAgIHJlcy5qc29uKHsgcm9sZTog"
        "J3Jlc2VsbGVyJywgdXNlcm5hbWU6IHIudXNlcm5hbWUgfSk7CiAgfSBjYXRjaCAoZSkgeyByZXMu"
        "c3RhdHVzKDUwMCkuanNvbih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKLy8g"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09Ci8vIFJFRlJFU0ggVE9LRU4gKHJvdGF0aW9uICsgZMOpdGVjdGlvbiBkZSByw6l1dGlsaXNh"
        "dGlvbiksIE1FLCBMT0dPVVQKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09CmFwcC5wb3N0KCcvYXBpL2F1dGgvcmVmcmVzaCcsIGFz"
        "eW5jIChyZXEsIHJlcykgPT4gewogIHRyeSB7CiAgICBjb25zdCByZWZyZXNoID0gcGFyc2VDb29r"
        "aWVzKHJlcSkua2hfcnQ7CiAgICBpZiAoIXJlZnJlc2gpIHJldHVybiByZXMuc3RhdHVzKDQwMSku"
        "anNvbih7IGVycm9yOiAnUmVmcmVzaCB0b2tlbiBtYW5xdWFudCcgfSk7CiAgICBjb25zdCBbW3Nl"
        "c3NdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxFQ1QgKiBGUk9NIHNlc3Npb25zIFdIRVJFIHJlZnJl"
        "c2hfaGFzaD0/JywgW3NoYTI1NmhleChyZWZyZXNoKV0pOwogICAgaWYgKCFzZXNzKSByZXR1cm4g"
        "cmVzLnN0YXR1cyg0MDEpLmpzb24oeyBlcnJvcjogJ1JlZnJlc2ggdG9rZW4gaW52YWxpZGUnIH0p"
        "OwogICAgaWYgKHNlc3MucmV2b2tlZF9hdCkgewogICAgICBhd2FpdCByZXZva2VBY2NvdW50U2Vz"
        "c2lvbnMoc2Vzcy5hY2NvdW50X3R5cGUsIHNlc3MuYWNjb3VudF9pZCk7CiAgICAgIGF3YWl0IGxv"
        "ZyhzZXNzLmFjY291bnRfdHlwZSwgc2Vzcy5hY2NvdW50X2lkLCAnVE9LRU5fUkVVU0UnLCBudWxs"
        "LCBudWxsLCBudWxsLCByZXEuaXApOwogICAgICBjbGVhckF1dGhDb29raWVzKHJlcSwgcmVzKTsK"
        "ICAgICAgcmV0dXJuIHJlcy5zdGF0dXMoNDAxKS5qc29uKHsgZXJyb3I6ICdTZXNzaW9uIHLDqXZv"
        "cXXDqWUnIH0pOwogICAgfQogICAgaWYgKG5ldyBEYXRlKHNlc3MuZXhwaXJlc19hdCkgPCBuZXcg"
        "RGF0ZSgpKSByZXR1cm4gcmVzLnN0YXR1cyg0MDEpLmpzb24oeyBlcnJvcjogJ1Nlc3Npb24gZXhw"
        "aXLDqWUnIH0pOwogICAgbGV0IHVzZXJuYW1lID0gbnVsbCwgcm9sZSA9IHNlc3MuYWNjb3VudF90"
        "eXBlOwogICAgaWYgKHJvbGUgPT09ICdhZG1pbicpIHsKICAgICAgY29uc3QgW1thXV0gPSBhd2Fp"
        "dCBkYi5xdWVyeSgnU0VMRUNUIHVzZXJuYW1lIEZST00gYWRtaW5zIFdIRVJFIGlkPT8nLCBbc2Vz"
        "cy5hY2NvdW50X2lkXSk7CiAgICAgIGlmICghYSkgcmV0dXJuIHJlcy5zdGF0dXMoNDAxKS5qc29u"
        "KHsgZXJyb3I6ICdDb21wdGUgZMOpc2FjdGl2w6knIH0pOwogICAgICB1c2VybmFtZSA9IGEudXNl"
        "cm5hbWU7CiAgICB9IGVsc2UgewogICAgICBjb25zdCBbW3JdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdT"
        "RUxFQ1QgdXNlcm5hbWUsaXNfYWN0aXZlLGV4cGlyZXNfYXQgRlJPTSByZXNlbGxlcnMgV0hFUkUg"
        "aWQ9PycsIFtzZXNzLmFjY291bnRfaWRdKTsKICAgICAgaWYgKCFyIHx8ICFyLmlzX2FjdGl2ZSB8"
        "fCBuZXcgRGF0ZShyLmV4cGlyZXNfYXQpIDwgbmV3IERhdGUoKSkgcmV0dXJuIHJlcy5zdGF0dXMo"
        "NDAxKS5qc29uKHsgZXJyb3I6ICdDb21wdGUgZMOpc2FjdGl2w6kgb3UgZXhwaXLDqScgfSk7CiAg"
        "ICAgIHVzZXJuYW1lID0gci51c2VybmFtZTsKICAgIH0KICAgIGNvbnN0IGZyZXNoID0gYXdhaXQg"
        "Y3JlYXRlU2Vzc2lvbihyZXEsIHJlcywgc2Vzcy5hY2NvdW50X3R5cGUsIHNlc3MuYWNjb3VudF9p"
        "ZCwgdXNlcm5hbWUsIHJvbGUpOwogICAgYXdhaXQgZGIucXVlcnkoJ1VQREFURSBzZXNzaW9ucyBT"
        "RVQgcmV2b2tlZF9hdD1OT1coKSwgcmVwbGFjZWRfYnk9PyBXSEVSRSBpZD0/JywgW2ZyZXNoLnNl"
        "c3Npb25JZCwgc2Vzcy5pZF0pOwogICAgdHJ5IHsgYXdhaXQgZGIucXVlcnkoJ1VQREFURSBzZXNz"
        "aW9ucyBTRVQgbGFzdF91c2VkX2F0PU5PVygpIFdIRVJFIGlkPT8nLCBbZnJlc2guc2Vzc2lvbklk"
        "XSk7IH0gY2F0Y2gge30KICAgIHJlcy5qc29uKHsgcm9sZSwgdXNlcm5hbWUgfSk7CiAgfSBjYXRj"
        "aCB7CiAgICByZXMuc3RhdHVzKDQwMSkuanNvbih7IGVycm9yOiAnUmVmcmVzaCB0b2tlbiBpbnZh"
        "bGlkZScgfSk7CiAgfQp9KTsKCmFwcC5nZXQoJy9hcGkvYXV0aC9tZScsIGF1dGgoWydhZG1pbics"
        "ICdyZXNlbGxlciddKSwgYXN5bmMgKHJlcSwgcmVzKSA9PiB7CiAgcmVzLmpzb24oeyByb2xlOiBy"
        "ZXEudXNlci5yb2xlLCB1c2VybmFtZTogcmVxLnVzZXIudXNlcm5hbWUsIGlkOiByZXEudXNlci5p"
        "ZCB9KTsKfSk7CgphcHAucG9zdCgnL2FwaS9hdXRoL2xvZ291dCcsIGFzeW5jIChyZXEsIHJlcykg"
        "PT4gewogIHRyeSB7CiAgICBjb25zdCB0b2tlbiA9IGdldEFjY2Vzc1Rva2VuKHJlcSk7CiAgICBp"
        "ZiAodG9rZW4pIHsKICAgICAgdHJ5IHsgY29uc3QgZCA9IGp3dC52ZXJpZnkodG9rZW4sIHByb2Nl"
        "c3MuZW52LkpXVF9TRUNSRVQsIHsgYWxnb3JpdGhtczogWydIUzI1NiddIH0pOyBhd2FpdCByZXZv"
        "a2VTZXNzaW9uKGQuc2lkKTsgfSBjYXRjaCB7fQogICAgfQogIH0gY2F0Y2gge30KICBjbGVhckF1"
        "dGhDb29raWVzKHJlcSwgcmVzKTsKICByZXMuanNvbih7IG9rOiB0cnVlIH0pOwp9KTsKCi8vID09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PQovLyBBRE1JTiBST1VURVMKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09CmNvbnN0IEEgPSBhdXRoKFsnYWRtaW4nXSk7CgphcHAu"
        "Z2V0KCcvYXBpL2FkbWluL3Jlc2VsbGVycycsIEEsIGFzeW5jIChyZXEsIHJlcykgPT4gewogIHRy"
        "eSB7CiAgICBjb25zdCBbcm93c10gPSBhd2FpdCBkYi5xdWVyeShgCiAgICAgIFNFTEVDVCByLios"
        "CiAgICAgICAgKFNFTEVDVCBDT1VOVCgqKSBGUk9NIGNsaWVudHMgV0hFUkUgcmVzZWxsZXJfaWQ9"
        "ci5pZCkgYXMgdG90YWxfY2xpZW50cywKICAgICAgICBDT0FMRVNDRSgoU0VMRUNUIFNVTSh1LnVw"
        "bG9hZF9ieXRlcyt1LmRvd25sb2FkX2J5dGVzKSBGUk9NIHVzYWdlX3N0YXRzIHUgV0hFUkUgdS5y"
        "ZXNlbGxlcl9pZD1yLmlkKSwwKSBhcyB0b3RhbF9ieXRlcwogICAgICBGUk9NIHJlc2VsbGVycyBy"
        "IE9SREVSIEJZIHIuY3JlYXRlZF9hdCBERVNDYCk7CiAgICBjb25zdCBwYXJzZWQgPSByb3dzLm1h"
        "cChyID0+IHsKICAgICAgbGV0IGF0ID0gbnVsbDsKICAgICAgaWYgKHIuYWxsb3dlZF90dW5uZWxz"
        "ICYmIHR5cGVvZiByLmFsbG93ZWRfdHVubmVscyA9PT0gJ3N0cmluZycpIHsKICAgICAgICB0cnkg"
        "eyBhdCA9IEpTT04ucGFyc2Uoci5hbGxvd2VkX3R1bm5lbHMpOyB9IGNhdGNoIHsgYXQgPSBudWxs"
        "OyB9CiAgICAgIH0KICAgICAgaWYgKCFBcnJheS5pc0FycmF5KGF0KSB8fCBhdC5sZW5ndGggPT09"
        "IDApIGF0ID0gbnVsbDsKICAgICAgY29uc3QgeyBwYXNzd29yZDogX2hhc2hPbWl0dGVkLCAuLi5y"
        "U2FmZSB9ID0gcjsKICAgICAgcmV0dXJuIHsgLi4uclNhZmUsIGFsbG93ZWRfdHVubmVsczogYXQg"
        "fTsKICAgIH0pOwogICAgcmVzLmpzb24ocGFyc2VkKTsKICB9IGNhdGNoIChlKSB7IHJlcy5zdGF0"
        "dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0KfSk7CgphcHAucG9z"
        "dCgnL2FwaS9hZG1pbi9yZXNlbGxlcnMnLCBBLCBhdXRoV3JpdGVMaW1pdGVyLCBhc3luYyAocmVx"
        "LCByZXMpID0+IHsKICB0cnkgewogICAgY29uc3QgeyB1c2VybmFtZSwgcGFzc3dvcmQsIG1heF91"
        "c2VycywgZXhwaXJlc19hdCwgZGF0YV9saW1pdF9nYiwgYWxsb3dlZF90dW5uZWxzIH0gPSByZXEu"
        "Ym9keTsKICAgIGlmICghdXNlcm5hbWUgfHwgIXBhc3N3b3JkIHx8ICFleHBpcmVzX2F0KSByZXR1"
        "cm4gcmVzLnN0YXR1cyg0MDApLmpzb24oeyBlcnJvcjogJ0NoYW1wcyByZXF1aXMgbWFucXVhbnRz"
        "JyB9KTsKICAgIGlmICghdmFsaWRhdGVVc2VybmFtZSh1c2VybmFtZSkpIHJldHVybiByZXMuc3Rh"
        "dHVzKDQwMCkuanNvbih7IGVycm9yOiAnRm9ybWF0IGRlIHVzZXJuYW1lIGludmFsaWRlJyB9KTsK"
        "ICAgIGlmICghdmFsaWRhdGVBY2NvdW50UGFzc3dvcmQocGFzc3dvcmQpKSByZXR1cm4gcmVzLnN0"
        "YXR1cyg0MDApLmpzb24oeyBlcnJvcjogJ01vdCBkZSBwYXNzZSByZXZlbmRldXIgOiAxMiBjYXJh"
        "Y3TDqHJlcyBtaW5pbXVtLCBzYW5zIHNhdXQgZGUgbGlnbmUgbmkgInwiJyB9KTsKICAgIGNvbnN0"
        "IHF1b3RhID0gcXVvdGFHQihkYXRhX2xpbWl0X2diKTsKICAgIGlmIChxdW90YSA9PT0gbnVsbCkg"
        "cmV0dXJuIHJlcy5zdGF0dXMoNDAwKS5qc29uKHsgZXJyb3I6ICdRdW90YSBkYXRhIGludmFsaWRl"
        "IChleCA6IDAuNTUsIDcwLjUg4oCUIDIgZMOpY2ltYWxlcyBtYXgpJyB9KTsKICAgIGNvbnN0IFtl"
        "eF0gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUIGlkIEZST00gcmVzZWxsZXJzIFdIRVJFIHVzZXJu"
        "YW1lPT8nLCBbdXNlcm5hbWVdKTsKICAgIGlmIChleC5sZW5ndGgpIHJldHVybiByZXMuc3RhdHVz"
        "KDQwOSkuanNvbih7IGVycm9yOiAnVXNlcm5hbWUgZMOpasOgIHByaXMnIH0pOwogICAgbGV0IHR1"
        "bm5lbExpc3QgPSBudWxsOwogICAgaWYgKGFsbG93ZWRfdHVubmVscyAmJiBBcnJheS5pc0FycmF5"
        "KGFsbG93ZWRfdHVubmVscykgJiYgYWxsb3dlZF90dW5uZWxzLmxlbmd0aCA+IDApIHsKICAgICAg"
        "Y29uc3QgVkFMSUQgPSBbJ3ZsZXNzJywndm1lc3MnLCd0cm9qYW4nLCdzc2gtbXVsdGknLCd1ZHAt"
        "eml2cG4nLCd1ZHAtaHlzdGVyaWEnLCd2MnJheS1mYXN0ZG5zJ107CiAgICAgIGNvbnN0IGZpbHRl"
        "cmVkID0gYWxsb3dlZF90dW5uZWxzLmZpbHRlcih0ID0+IFZBTElELmluY2x1ZGVzKHQpKTsKICAg"
        "ICAgdHVubmVsTGlzdCA9IGZpbHRlcmVkLmxlbmd0aCA/IEpTT04uc3RyaW5naWZ5KGZpbHRlcmVk"
        "KSA6IG51bGw7CiAgICB9CiAgICBjb25zdCBoYXNoID0gYXdhaXQgYmNyeXB0Lmhhc2gocGFzc3dv"
        "cmQsIHBhcnNlSW50KHByb2Nlc3MuZW52LkJDUllQVF9ST1VORFMpIHx8IDEyKTsKICAgIGNvbnN0"
        "IFtyXSA9IGF3YWl0IGRiLnF1ZXJ5KAogICAgICAnSU5TRVJUIElOVE8gcmVzZWxsZXJzICh1c2Vy"
        "bmFtZSxwYXNzd29yZCxtYXhfdXNlcnMsZXhwaXJlc19hdCxkYXRhX2xpbWl0X2diLGFsbG93ZWRf"
        "dHVubmVscyxjcmVhdGVkX2J5KSBWQUxVRVMgKD8sPyw/LD8sPyw/LD8pJywKICAgICAgW3VzZXJu"
        "YW1lLCBoYXNoLCBtYXhfdXNlcnN8fDEwLCBleHBpcmVzX2F0LCBxdW90YSwgdHVubmVsTGlzdCwg"
        "cmVxLnVzZXIuaWRdKTsKICAgIGF3YWl0IGxvZygnYWRtaW4nLCByZXEudXNlci5pZCwgJ0NSRUFU"
        "RV9SRVNFTExFUicsICdyZXNlbGxlcicsIHIuaW5zZXJ0SWQsIHsgdXNlcm5hbWUsIGRhdGFfbGlt"
        "aXRfZ2I6IHF1b3RhIH0sIHJlcS5pcCk7CiAgICByZXMuanNvbih7IGlkOiByLmluc2VydElkLCBt"
        "ZXNzYWdlOiAnUmV2ZW5kZXVyIGNyw6nDqScgfSk7CiAgfSBjYXRjaCAoZSkgeyByZXMuc3RhdHVz"
        "KDUwMCkuanNvbih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKYXBwLnB1dCgn"
        "L2FwaS9hZG1pbi9yZXNlbGxlcnMvOmlkJywgQSwgYXV0aFdyaXRlTGltaXRlciwgYXN5bmMgKHJl"
        "cSwgcmVzKSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IHsgdXNlcm5hbWUsIG1heF91c2VycywgZXhw"
        "aXJlc19hdCwgaXNfYWN0aXZlLCBwYXNzd29yZCwgZGF0YV9saW1pdF9nYiwgYWxsb3dlZF90dW5u"
        "ZWxzIH0gPSByZXEuYm9keTsKICAgIGNvbnN0IHVwZCA9IHt9OwogICAgaWYgKHVzZXJuYW1lICE9"
        "PSB1bmRlZmluZWQgJiYgdXNlcm5hbWUgIT09IG51bGwgJiYgU3RyaW5nKHVzZXJuYW1lKS50cmlt"
        "KCkpIHsKICAgICAgY29uc3QgdW4gPSBTdHJpbmcodXNlcm5hbWUpLnRyaW0oKTsKICAgICAgaWYg"
        "KCF2YWxpZGF0ZVVzZXJuYW1lKHVuKSkgcmV0dXJuIHJlcy5zdGF0dXMoNDAwKS5qc29uKHsgZXJy"
        "b3I6ICdGb3JtYXQgZGUgdXNlcm5hbWUgaW52YWxpZGUnIH0pOwogICAgICBjb25zdCBbW2V4XV0g"
        "PSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUIGlkIEZST00gcmVzZWxsZXJzIFdIRVJFIHVzZXJuYW1l"
        "PT8gQU5EIGlkIT0/JywgW3VuLCByZXEucGFyYW1zLmlkXSk7CiAgICAgIGlmIChleCkgcmV0dXJu"
        "IHJlcy5zdGF0dXMoNDA5KS5qc29uKHsgZXJyb3I6ICdDZSB1c2VybmFtZSBlc3QgZMOpasOgIHV0"
        "aWxpc8OpJyB9KTsKICAgICAgdXBkLnVzZXJuYW1lID0gdW47CiAgICB9CiAgICBpZiAobWF4X3Vz"
        "ZXJzICE9PSB1bmRlZmluZWQgJiYgbWF4X3VzZXJzICE9PSBudWxsKSB7CiAgICAgIGNvbnN0IG11"
        "ID0gTnVtYmVyKG1heF91c2Vycyk7CiAgICAgIGlmICghTnVtYmVyLmlzSW50ZWdlcihtdSkgfHwg"
        "bXUgPCAwKSByZXR1cm4gcmVzLnN0YXR1cyg0MDApLmpzb24oeyBlcnJvcjogJ05vbWJyZSBtYXgg"
        "ZGUgY29tcHRlcyBpbnZhbGlkZScgfSk7CiAgICAgIHVwZC5tYXhfdXNlcnMgPSBtdTsKICAgIH0K"
        "ICAgIGlmIChleHBpcmVzX2F0ICE9PSB1bmRlZmluZWQpIHsKICAgICAgaWYgKCFleHBpcmVzX2F0"
        "IHx8IGlzTmFOKG5ldyBEYXRlKGV4cGlyZXNfYXQpKSkgcmV0dXJuIHJlcy5zdGF0dXMoNDAwKS5q"
        "c29uKHsgZXJyb3I6ICdEYXRlIGRcJ2V4cGlyYXRpb24gaW52YWxpZGUnIH0pOwogICAgICB1cGQu"
        "ZXhwaXJlc19hdCA9IGV4cGlyZXNfYXQ7CiAgICB9CiAgICBpZiAoaXNfYWN0aXZlICE9PSB1bmRl"
        "ZmluZWQpIHVwZC5pc19hY3RpdmUgPSBpc19hY3RpdmUgPyAxIDogMDsKICAgIGlmIChkYXRhX2xp"
        "bWl0X2diICAhPT0gdW5kZWZpbmVkKSB7CiAgICAgIGNvbnN0IHF1b3RhID0gcXVvdGFHQihkYXRh"
        "X2xpbWl0X2diKTsKICAgICAgaWYgKHF1b3RhID09PSBudWxsKSByZXR1cm4gcmVzLnN0YXR1cyg0"
        "MDApLmpzb24oeyBlcnJvcjogJ1F1b3RhIGRhdGEgaW52YWxpZGUgKGV4IDogMC41NSwgNzAuNSDi"
        "gJQgMiBkw6ljaW1hbGVzIG1heCknIH0pOwogICAgICB1cGQuZGF0YV9saW1pdF9nYiA9IHF1b3Rh"
        "OwogICAgICAvLyBTaSBsYSBsaW1pdGUgZXN0IGF1Z21lbnTDqWUgb3Ugc3VwcHJpbcOpZSAoMD1p"
        "bGxpbWl0w6kpLCBkw6libG9xdWVyIGxlIHJldmVuZGV1ciBldCBzZXMgY2xpZW50cwogICAgICBj"
        "b25zdCBbW3JDdXJdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxFQ1QgcXVvdGFfYmxvY2tlZCwgZGF0"
        "YV9saW1pdF9nYiBGUk9NIHJlc2VsbGVycyBXSEVSRSBpZD0/JywgW3JlcS5wYXJhbXMuaWRdKTsK"
        "ICAgICAgaWYgKHJDdXIgJiYgckN1ci5xdW90YV9ibG9ja2VkICYmIChxdW90YSA9PT0gMCB8fCBx"
        "dW90YSA+IHBhcnNlRmxvYXQockN1ci5kYXRhX2xpbWl0X2diKSkpIHsKICAgICAgICB1cGQucXVv"
        "dGFfYmxvY2tlZCA9IDA7CiAgICAgICAgLy8gRMOpYmxvcXVlciB0b3VzIGxlcyBjbGllbnRzIHF1"
        "b3RhX2Jsb2NrZWQgZHUgcmV2ZW5kZXVyCiAgICAgICAgY29uc3QgW2Jsb2NrZWRDbGllbnRzXSA9"
        "IGF3YWl0IGRiLnF1ZXJ5KCdTRUxFQ1QgKiBGUk9NIGNsaWVudHMgV0hFUkUgcmVzZWxsZXJfaWQ9"
        "PyBBTkQgcXVvdGFfYmxvY2tlZD0xJywgW3JlcS5wYXJhbXMuaWRdKTsKICAgICAgICBmb3IgKGNv"
        "bnN0IGMgb2YgYmxvY2tlZENsaWVudHMpIHsKICAgICAgICAgIGF3YWl0IHVuYmxvY2tUdW5uZWwo"
        "Yyk7CiAgICAgICAgICBhd2FpdCBkYi5xdWVyeSgnVVBEQVRFIGNsaWVudHMgU0VUIHF1b3RhX2Js"
        "b2NrZWQ9MCwgaXNfYWN0aXZlPTEgV0hFUkUgaWQ9PycsIFtjLmlkXSk7CiAgICAgICAgfQogICAg"
        "ICAgIGNvbnNvbGUubG9nKGBbUVVPVEFdIFJldmVuZGV1ciAjJHtyZXEucGFyYW1zLmlkfSBkw6li"
        "bG9xdcOpIHBhciBhZG1pbiAoJHtibG9ja2VkQ2xpZW50cy5sZW5ndGh9IGNsaWVudChzKSByZXN0"
        "YXVyw6kocykpYCk7CiAgICAgICAgYXdhaXQgbG9nKCdhZG1pbicsIHJlcS51c2VyLmlkLCAnUVVP"
        "VEFfVU5CTE9DS19SRVNFTExFUicsICdyZXNlbGxlcicsIHJlcS5wYXJhbXMuaWQsIHsgY2xpZW50"
        "c191bmJsb2NrZWQ6IGJsb2NrZWRDbGllbnRzLmxlbmd0aCwgbmV3X2xpbWl0X2diOiBxdW90YSB9"
        "LCByZXEuaXApOwogICAgICB9CiAgICB9CiAgICBpZiAoYWxsb3dlZF90dW5uZWxzICE9PSB1bmRl"
        "ZmluZWQpIHsKICAgICAgaWYgKEFycmF5LmlzQXJyYXkoYWxsb3dlZF90dW5uZWxzKSAmJiBhbGxv"
        "d2VkX3R1bm5lbHMubGVuZ3RoID4gMCkgewogICAgICAgIGNvbnN0IFZBTElEID0gWyd2bGVzcycs"
        "J3ZtZXNzJywndHJvamFuJywnc3NoLW11bHRpJywndWRwLXppdnBuJywndWRwLWh5c3RlcmlhJywn"
        "djJyYXktZmFzdGRucyddOwogICAgICAgIGNvbnN0IGZpbHRlcmVkID0gYWxsb3dlZF90dW5uZWxz"
        "LmZpbHRlcih0ID0+IFZBTElELmluY2x1ZGVzKHQpKTsKICAgICAgICB1cGQuYWxsb3dlZF90dW5u"
        "ZWxzID0gZmlsdGVyZWQubGVuZ3RoID8gSlNPTi5zdHJpbmdpZnkoZmlsdGVyZWQpIDogbnVsbDsK"
        "ICAgICAgfSBlbHNlIHsgdXBkLmFsbG93ZWRfdHVubmVscyA9IG51bGw7IH0KICAgIH0KICAgIGlm"
        "IChwYXNzd29yZCkgewogICAgICBpZiAoIXZhbGlkYXRlQWNjb3VudFBhc3N3b3JkKHBhc3N3b3Jk"
        "KSkgcmV0dXJuIHJlcy5zdGF0dXMoNDAwKS5qc29uKHsgZXJyb3I6ICdNb3QgZGUgcGFzc2UgcmV2"
        "ZW5kZXVyIDogMTIgY2FyYWN0w6hyZXMgbWluaW11bSwgc2FucyBzYXV0IGRlIGxpZ25lIG5pICJ8"
        "IicgfSk7CiAgICAgIHVwZC5wYXNzd29yZCA9IGF3YWl0IGJjcnlwdC5oYXNoKHBhc3N3b3JkLCBw"
        "YXJzZUludChwcm9jZXNzLmVudi5CQ1JZUFRfUk9VTkRTKSB8fCAxMik7CiAgICB9CiAgICBpZiAo"
        "IU9iamVjdC5rZXlzKHVwZCkubGVuZ3RoKSByZXR1cm4gcmVzLnN0YXR1cyg0MDApLmpzb24oeyBl"
        "cnJvcjogJ0F1Y3VuIGNoYW1wIMOgIG1vZGlmaWVyJyB9KTsKICAgIGNvbnN0IHNldHMgPSBPYmpl"
        "Y3Qua2V5cyh1cGQpLm1hcChrID0+IGAke2t9PT9gKS5qb2luKCcsJyk7CiAgICBhd2FpdCBkYi5x"
        "dWVyeShgVVBEQVRFIHJlc2VsbGVycyBTRVQgJHtzZXRzfSBXSEVSRSBpZD0/YCwgWy4uLk9iamVj"
        "dC52YWx1ZXModXBkKSwgcmVxLnBhcmFtcy5pZF0pOwogICAgaWYgKHVwZC5wYXNzd29yZCkgYXdh"
        "aXQgcmV2b2tlQWNjb3VudFNlc3Npb25zKCdyZXNlbGxlcicsIHJlcS5wYXJhbXMuaWQpOwogICAg"
        "YXdhaXQgbG9nKCdhZG1pbicsIHJlcS51c2VyLmlkLCAnVVBEQVRFX1JFU0VMTEVSJywgJ3Jlc2Vs"
        "bGVyJywgcmVxLnBhcmFtcy5pZCwgdXBkLCByZXEuaXApOwogICAgcmVzLmpzb24oeyBtZXNzYWdl"
        "OiAnUmV2ZW5kZXVyIG1pcyDDoCBqb3VyJyB9KTsKICB9IGNhdGNoIChlKSB7IHJlcy5zdGF0dXMo"
        "NTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0KfSk7CgphcHAuZGVsZXRl"
        "KCcvYXBpL2FkbWluL3Jlc2VsbGVycy86aWQnLCBBLCBhdXRoV3JpdGVMaW1pdGVyLCBhc3luYyAo"
        "cmVxLCByZXMpID0+IHsKICB0cnkgewogICAgY29uc3QgW1tyXV0gPSBhd2FpdCBkYi5xdWVyeSgn"
        "U0VMRUNUIHVzZXJuYW1lIEZST00gcmVzZWxsZXJzIFdIRVJFIGlkPT8nLCBbcmVxLnBhcmFtcy5p"
        "ZF0pOwogICAgaWYgKCFyKSByZXR1cm4gcmVzLnN0YXR1cyg0MDQpLmpzb24oeyBlcnJvcjogJ1Jl"
        "dmVuZGV1ciBpbnRyb3V2YWJsZScgfSk7CiAgICBjb25zdCBjbGVhbmVkID0gYXdhaXQgY2xlYW51"
        "cFJlc2VsbGVyKHJlcS5wYXJhbXMuaWQpOwogICAgYXdhaXQgZGIucXVlcnkoJ0RFTEVURSBGUk9N"
        "IHJlc2VsbGVycyBXSEVSRSBpZD0/JywgW3JlcS5wYXJhbXMuaWRdKTsKICAgIGF3YWl0IGxvZygn"
        "YWRtaW4nLCByZXEudXNlci5pZCwgJ0RFTEVURV9SRVNFTExFUicsICdyZXNlbGxlcicsIHJlcS5w"
        "YXJhbXMuaWQsIHsgdXNlcm5hbWU6IHIudXNlcm5hbWUsIGNsaWVudHNfY2xlYW5lZDogY2xlYW5l"
        "ZCB9LCByZXEuaXApOwogICAgcmVzLmpzb24oeyBtZXNzYWdlOiBgUmV2ZW5kZXVyIHN1cHByaW3D"
        "qSArICR7Y2xlYW5lZH0gY2xpZW50KHMpIG5ldHRvecOpKHMpYCB9KTsKICB9IGNhdGNoIChlKSB7"
        "IHJlcy5zdGF0dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0KfSk7"
        "CgphcHAucG9zdCgnL2FwaS9hZG1pbi9yZXNlbGxlcnMvOmlkL2NsZWFuJywgQSwgYXV0aFdyaXRl"
        "TGltaXRlciwgYXN5bmMgKHJlcSwgcmVzKSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IGNsZWFuZWQg"
        "PSBhd2FpdCBjbGVhbnVwUmVzZWxsZXIocmVxLnBhcmFtcy5pZCk7CiAgICBhd2FpdCBsb2coJ2Fk"
        "bWluJywgcmVxLnVzZXIuaWQsICdDTEVBTl9SRVNFTExFUicsICdyZXNlbGxlcicsIHJlcS5wYXJh"
        "bXMuaWQsIHsgY2xpZW50c19jbGVhbmVkOiBjbGVhbmVkIH0sIHJlcS5pcCk7CiAgICByZXMuanNv"
        "bih7IG1lc3NhZ2U6IGAke2NsZWFuZWR9IGNsaWVudChzKSBuZXR0b3nDqShzKWAgfSk7CiAgfSBj"
        "YXRjaCAoZSkgeyByZXMuc3RhdHVzKDUwMCkuanNvbih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXIn"
        "IH0pOyB9Cn0pOwoKYXBwLmdldCgnL2FwaS9hZG1pbi9jbGllbnRzJywgQSwgYXN5bmMgKHJlcSwg"
        "cmVzKSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IFtyb3dzXSA9IGF3YWl0IGRiLnF1ZXJ5KGAKICAg"
        "ICAgU0VMRUNUIGMuKiwgci51c2VybmFtZSBhcyByZXNlbGxlcl9uYW1lLAogICAgICAgIENPQUxF"
        "U0NFKFNVTSh1LnVwbG9hZF9ieXRlcyksMCkgYXMgdG90YWxfdXBsb2FkLAogICAgICAgIENPQUxF"
        "U0NFKFNVTSh1LmRvd25sb2FkX2J5dGVzKSwwKSBhcyB0b3RhbF9kb3dubG9hZAogICAgICBGUk9N"
        "IGNsaWVudHMgYwogICAgICBMRUZUIEpPSU4gcmVzZWxsZXJzIHIgT04gYy5yZXNlbGxlcl9pZD1y"
        "LmlkCiAgICAgIExFRlQgSk9JTiB1c2FnZV9zdGF0cyB1IE9OIHUuY2xpZW50X2lkPWMuaWQKICAg"
        "ICAgR1JPVVAgQlkgYy5pZCBPUkRFUiBCWSBjLmNyZWF0ZWRfYXQgREVTQ2ApOwogICAgcmVzLmpz"
        "b24ocm93cy5tYXAociA9PiAoeyAuLi5yLCBwYXNzd29yZDogcHdEZWNyeXB0KHIucGFzc3dvcmQp"
        "IH0pKSk7CiAgfSBjYXRjaCAoZSkgeyByZXMuc3RhdHVzKDUwMCkuanNvbih7IGVycm9yOiAnRXJy"
        "ZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKYXBwLnBvc3QoJy9hcGkvYWRtaW4vY2xpZW50cycsIEEs"
        "IGF1dGhXcml0ZUxpbWl0ZXIsIGFzeW5jIChyZXEsIHJlcykgPT4gewogIHRyeSB7CiAgICBjb25z"
        "dCB7IHVzZXJuYW1lLCBwYXNzd29yZCwgdHVubmVsX3R5cGUsIGV4cGlyZXNfYXQsIG5vdGUsIHJl"
        "c2VsbGVyX2lkLCBkYXRhX2xpbWl0X2diIH0gPSByZXEuYm9keTsKICAgIGlmICghdXNlcm5hbWUg"
        "fHwgIXR1bm5lbF90eXBlIHx8ICFleHBpcmVzX2F0KQogICAgICByZXR1cm4gcmVzLnN0YXR1cyg0"
        "MDApLmpzb24oeyBlcnJvcjogJ3VzZXJuYW1lLCB0dW5uZWxfdHlwZSBldCBleHBpcmVzX2F0IHNv"
        "bnQgcmVxdWlzJyB9KTsKICAgIGlmICghdmFsaWRhdGVVc2VybmFtZSh1c2VybmFtZSkpIHJldHVy"
        "biByZXMuc3RhdHVzKDQwMCkuanNvbih7IGVycm9yOiAnRm9ybWF0IGRlIHVzZXJuYW1lIGludmFs"
        "aWRlICgzLTMyIGNhci4sIGxldHRyZXMvY2hpZmZyZXMvdGlyZXRzKScgfSk7CiAgICBjb25zdCBx"
        "dW90YSA9IHF1b3RhR0IoZGF0YV9saW1pdF9nYik7CiAgICBpZiAocXVvdGEgPT09IG51bGwpIHJl"
        "dHVybiByZXMuc3RhdHVzKDQwMCkuanNvbih7IGVycm9yOiAnUXVvdGEgZGF0YSBpbnZhbGlkZSAo"
        "ZXggOiAwLjU1LCA3MC41IOKAlCAyIGTDqWNpbWFsZXMgbWF4KScgfSk7CiAgICBjb25zdCBbZXhd"
        "ID0gYXdhaXQgZGIucXVlcnkoJ1NFTEVDVCBpZCBGUk9NIGNsaWVudHMgV0hFUkUgdXNlcm5hbWU9"
        "PycsIFt1c2VybmFtZV0pOwogICAgaWYgKGV4Lmxlbmd0aCkgcmV0dXJuIHJlcy5zdGF0dXMoNDA5"
        "KS5qc29uKHsgZXJyb3I6ICdVc2VybmFtZSBkw6lqw6AgdXRpbGlzw6knIH0pOwogICAgaWYgKHJl"
        "c2VsbGVyX2lkKSB7CiAgICAgIGNvbnN0IFtbcl1dID0gYXdhaXQgZGIucXVlcnkoJ1NFTEVDVCBt"
        "YXhfdXNlcnMsIHVzZWRfdXNlcnMgRlJPTSByZXNlbGxlcnMgV0hFUkUgaWQ9PycsIFtyZXNlbGxl"
        "cl9pZF0pOwogICAgICBpZiAoIXIpIHJldHVybiByZXMuc3RhdHVzKDQwNCkuanNvbih7IGVycm9y"
        "OiAnUmV2ZW5kZXVyIGludHJvdXZhYmxlJyB9KTsKICAgICAgaWYgKHIudXNlZF91c2VycyA+PSBy"
        "Lm1heF91c2VycykgcmV0dXJuIHJlcy5zdGF0dXMoNDAzKS5qc29uKHsgZXJyb3I6IGBMaW1pdGUg"
        "cmV2ZW5kZXVyIGF0dGVpbnRlICgke3IubWF4X3VzZXJzfSlgIH0pOwogICAgfQogICAgY29uc3Qg"
        "dXVpZCA9IHV1aWR2NCgpOwogICAgY29uc3QgcGFzcyA9IHBhc3N3b3JkIHx8IGNyeXB0by5yYW5k"
        "b21CeXRlcygxMikudG9TdHJpbmcoJ2Jhc2U2NHVybCcpLnNsaWNlKDAsIDE2KTsKICAgIGNvbnN0"
        "IFtpbnNdID0gYXdhaXQgZGIucXVlcnkoCiAgICAgICdJTlNFUlQgSU5UTyBjbGllbnRzICh1c2Vy"
        "bmFtZSxwYXNzd29yZCx1dWlkLHJlc2VsbGVyX2lkLHR1bm5lbF90eXBlLGV4cGlyZXNfYXQsbm90"
        "ZSxkYXRhX2xpbWl0X2diKSBWQUxVRVMgKD8sPyw/LD8sPyw/LD8sPyknLAogICAgICBbdXNlcm5h"
        "bWUsIHB3RW5jcnlwdChwYXNzKSwgdXVpZCwgcmVzZWxsZXJfaWR8fG51bGwsIHR1bm5lbF90eXBl"
        "LCBleHBpcmVzX2F0LCBub3RlfHxudWxsLCBxdW90YV0pOwogICAgaWYgKHJlc2VsbGVyX2lkKSBh"
        "d2FpdCBkYi5xdWVyeSgnVVBEQVRFIHJlc2VsbGVycyBTRVQgdXNlZF91c2Vycz11c2VkX3VzZXJz"
        "KzEgV0hFUkUgaWQ9PycsIFtyZXNlbGxlcl9pZF0pOwogICAgY29uc3QgdHVubmVsUmVzdWx0ID0g"
        "YXdhaXQgYWRkVHVubmVsKHsgdXNlcm5hbWUsIHBhc3N3b3JkOiBwYXNzLCB1dWlkLCB0dW5uZWxf"
        "dHlwZSwgZXhwaXJlc19hdCwgZGF0YV9saW1pdF9nYjogcXVvdGEgfSk7CiAgICBhd2FpdCBsb2co"
        "J2FkbWluJywgcmVxLnVzZXIuaWQsICdDUkVBVEVfQ0xJRU5UJywgJ2NsaWVudCcsIGlucy5pbnNl"
        "cnRJZCwgeyB1c2VybmFtZSwgdHVubmVsX3R5cGUsIGRhdGFfbGltaXRfZ2I6IHF1b3RhIH0sIHJl"
        "cS5pcCk7CiAgICBjb25zdCByZWFkRiA9IHAgPT4geyB0cnkgeyByZXR1cm4gZnMucmVhZEZpbGVT"
        "eW5jKHAsJ3V0ZjgnKS50cmltKCk7IH0gY2F0Y2ggeyByZXR1cm4gbnVsbDsgfSB9OwogICAgY29u"
        "c3QgdnBzSW5mbyA9IHsKICAgICAgZG9tYWluOiAgICAgICAgICAgZ2V0VnBzRG9tYWluKCkgfHwg"
        "bnVsbCwKICAgICAgeHJheV9kb21haW46ICAgICAgcmVhZEYoJy9ldGMveHJheS9kb21haW4nKSB8"
        "fCByZWFkRignL3RtcC8ueHJheV9kb21haW4nKSB8fCBudWxsLAogICAgICB2MnJheV9kb21haW46"
        "ICAgICByZWFkRignLy52MnJheV9kb21haW4nKSB8fCBudWxsLAogICAgICBzbG93ZG5zX2tleTog"
        "ICAgICByZWFkRignL2V0Yy9zbG93ZG5zL3NlcnZlci5wdWInKSAgICAgICAgfHwgbnVsbCwKICAg"
        "ICAgc2xvd2Ruc19uczogICAgICAgcmVhZEYoJy9ldGMvc2xvd2Rucy9ucy5jb25mJykgICAgICAg"
        "ICAgIHx8IG51bGwsCiAgICAgIHNsb3dkbnNfa2V5X3YycmF5OnJlYWRGKCcvZXRjL3Nsb3dkbnMv"
        "bnY0L3NlcnZlci5wdWInKSAgIHx8IHJlYWRGKCcvZXRjL3Nsb3dkbnNfdjJyYXkvc2VydmVyLnB1"
        "YicpfHwgcmVhZEYoJy9ldGMvc2xvd2Rucy9zZXJ2ZXIucHViJyl8fCBudWxsLAogICAgICBzbG93"
        "ZG5zX25zX3YycmF5OiByZWFkRignL2V0Yy9zbG93ZG5zL252NC9ucy5jb25mJykgICAgICB8fCBy"
        "ZWFkRignL2V0Yy9zbG93ZG5zX3YycmF5L25zLmNvbmYnKSAgIHx8IG51bGwsCiAgICB9OwogICAg"
        "bGV0IGhvc3RJcCA9IG51bGw7CiAgICB0cnkgeyBjb25zdCBuZXRzID0gYXdhaXQgc2kubmV0d29y"
        "a0ludGVyZmFjZXMoKTsgY29uc3QgZXRoPW5ldHMuZmluZChuPT4hbi5pbnRlcm5hbCYmbi5pcDQp"
        "OyBob3N0SXA9ZXRoPy5pcDR8fG51bGw7IH0gY2F0Y2gge30KICAgIHZwc0luZm8uaG9zdF9pcCA9"
        "IGhvc3RJcDsKICAgIHJlcy5qc29uKHsgaWQ6IGlucy5pbnNlcnRJZCwgdXNlcm5hbWUsIHBhc3N3"
        "b3JkOiBwYXNzLCB1dWlkLCB0dW5uZWxfdHlwZSwgZXhwaXJlc19hdCwgZGF0YV9saW1pdF9nYjog"
        "cXVvdGEsIHR1bm5lbFJlc3VsdCwgdnBzSW5mbyB9KTsKICB9IGNhdGNoIChlKSB7IHJlcy5zdGF0"
        "dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0KfSk7CgphcHAucHV0"
        "KCcvYXBpL2FkbWluL2NsaWVudHMvOmlkJywgQSwgYXV0aFdyaXRlTGltaXRlciwgYXN5bmMgKHJl"
        "cSwgcmVzKSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IHsgdXNlcm5hbWUsIHBhc3N3b3JkLCB1dWlk"
        "LCBleHBpcmVzX2F0LCBub3RlLCBpc19hY3RpdmUsIGRhdGFfbGltaXRfZ2IgfSA9IHJlcS5ib2R5"
        "OwogICAgY29uc3QgW1tjXV0gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUICogRlJPTSBjbGllbnRz"
        "IFdIRVJFIGlkPT8nLCBbcmVxLnBhcmFtcy5pZF0pOwogICAgaWYgKCFjKSByZXR1cm4gcmVzLnN0"
        "YXR1cyg0MDQpLmpzb24oeyBlcnJvcjogJ0NsaWVudCBpbnRyb3V2YWJsZScgfSk7CiAgICBjb25z"
        "dCB1cGQgPSB7fTsKICAgIGxldCB0dW5uZWxDaGFuZ2VkID0gZmFsc2U7CiAgICBpZiAodXNlcm5h"
        "bWUgIT09IHVuZGVmaW5lZCAmJiB1c2VybmFtZS50cmltKCkgJiYgdXNlcm5hbWUudHJpbSgpICE9"
        "PSBjLnVzZXJuYW1lKSB7CiAgICAgIGNvbnN0IFtbZXhdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxF"
        "Q1QgaWQgRlJPTSBjbGllbnRzIFdIRVJFIHVzZXJuYW1lPT8gQU5EIGlkIT0/JywgW3VzZXJuYW1l"
        "LnRyaW0oKSwgYy5pZF0pOwogICAgICBpZiAoZXgpIHJldHVybiByZXMuc3RhdHVzKDQwOSkuanNv"
        "bih7IGVycm9yOiAnQ2UgdXNlcm5hbWUgZXN0IGTDqWrDoCB1dGlsaXPDqScgfSk7CiAgICAgIHVw"
        "ZC51c2VybmFtZSA9IHVzZXJuYW1lLnRyaW0oKTsKICAgICAgdHVubmVsQ2hhbmdlZCA9IHRydWU7"
        "CiAgICB9CiAgICBpZiAocGFzc3dvcmQgIT09IHVuZGVmaW5lZCAmJiBwYXNzd29yZC50cmltKCkp"
        "IHsgdXBkLnBhc3N3b3JkID0gcGFzc3dvcmQudHJpbSgpOyB0dW5uZWxDaGFuZ2VkID0gdHJ1ZTsg"
        "fQogICAgaWYgKHV1aWQgIT09IHVuZGVmaW5lZCAmJiB1dWlkLnRyaW0oKSAmJiB1dWlkLnRyaW0o"
        "KSAhPT0gYy51dWlkKSB7IHVwZC51dWlkID0gdXVpZC50cmltKCk7IHR1bm5lbENoYW5nZWQgPSB0"
        "cnVlOyB9CiAgICBpZiAoZXhwaXJlc19hdCAhPT0gdW5kZWZpbmVkKSB7CiAgICAgIHVwZC5leHBp"
        "cmVzX2F0ID0gZXhwaXJlc19hdDsKICAgICAgdHVubmVsQ2hhbmdlZCA9IHRydWU7CiAgICAgIGlm"
        "IChuZXcgRGF0ZShleHBpcmVzX2F0KSA+IG5ldyBEYXRlKCkgJiYgIWMuaXNfYWN0aXZlKSB1cGQu"
        "aXNfYWN0aXZlID0gMTsKICAgIH0KICAgIGlmIChub3RlICAgICAgICAgICE9PSB1bmRlZmluZWQp"
        "IHVwZC5ub3RlICAgICAgICAgID0gbm90ZTsKICAgIGlmIChpc19hY3RpdmUgICAgICE9PSB1bmRl"
        "ZmluZWQpIHsgdXBkLmlzX2FjdGl2ZSA9IGlzX2FjdGl2ZTsgdHVubmVsQ2hhbmdlZCA9IHRydWU7"
        "IH0KICAgIGlmIChkYXRhX2xpbWl0X2diICE9PSB1bmRlZmluZWQpIHsgY29uc3QgcXVvdGEgPSBx"
        "dW90YUdCKGRhdGFfbGltaXRfZ2IpOyBpZiAocXVvdGEgPT09IG51bGwpIHJldHVybiByZXMuc3Rh"
        "dHVzKDQwMCkuanNvbih7IGVycm9yOiAnUXVvdGEgZGF0YSBpbnZhbGlkZSAoZXggOiAwLjU1LCA3"
        "MC41IOKAlCAyIGTDqWNpbWFsZXMgbWF4KScgfSk7IHVwZC5kYXRhX2xpbWl0X2diID0gcXVvdGE7"
        "IH0KICAgIGlmIChkYXRhX2xpbWl0X2diICE9PSB1bmRlZmluZWQgJiYgYy5xdW90YV9ibG9ja2Vk"
        "KSB7CiAgICAgIHVwZC5xdW90YV9ibG9ja2VkID0gMDsKICAgICAgY29uc3QgdG9VbmJsb2NrID0g"
        "eyAuLi5jLCAuLi51cGQgfTsKICAgICAgYXdhaXQgdW5ibG9ja1R1bm5lbCh0b1VuYmxvY2spOwog"
        "ICAgfQogICAgaWYgKCFPYmplY3Qua2V5cyh1cGQpLmxlbmd0aCkgcmV0dXJuIHJlcy5zdGF0dXMo"
        "NDAwKS5qc29uKHsgZXJyb3I6ICdBdWN1biBjaGFtcCDDoCBtb2RpZmllcicgfSk7CiAgICBpZiAo"
        "dHVubmVsQ2hhbmdlZCkgewogICAgICBjb25zdCB1cGRhdGVkID0geyAuLi5jLCAuLi51cGQgfTsK"
        "ICAgICAgY29uc3QgYWN0aXZlID0gdXBkYXRlZC5pc19hY3RpdmUgJiYgKCF1cGRhdGVkLmV4cGly"
        "ZXNfYXQgfHwgbmV3IERhdGUodXBkYXRlZC5leHBpcmVzX2F0KSA+IG5ldyBEYXRlKCkpOwogICAg"
        "ICBpZiAodXBkYXRlZC51c2VybmFtZSAhPT0gYy51c2VybmFtZSkga2lnaG11TWV0YVJlbW92ZShj"
        "LnVzZXJuYW1lKTsKICAgICAgaWYgKGFjdGl2ZSkgewogICAgICAgIGF3YWl0IHJlbW92ZVR1bm5l"
        "bChjKTsKICAgICAgICBhd2FpdCBhZGRUdW5uZWwodXBkYXRlZCk7CiAgICAgIH0gZWxzZSB7CiAg"
        "ICAgICAgYXdhaXQgcmVtb3ZlVHVubmVsKGMpOwogICAgICB9CiAgICB9CiAgICBjb25zdCBzZXRz"
        "ID0gT2JqZWN0LmtleXModXBkKS5tYXAoayA9PiBgJHtrfT0/YCkuam9pbignLCcpOwogICAgaWYg"
        "KHVwZC5wYXNzd29yZCkgdXBkLnBhc3N3b3JkID0gcHdFbmNyeXB0KHB3RGVjcnlwdCh1cGQucGFz"
        "c3dvcmQpKTsKICAgIGF3YWl0IGRiLnF1ZXJ5KGBVUERBVEUgY2xpZW50cyBTRVQgJHtzZXRzfSBX"
        "SEVSRSBpZD0/YCwgWy4uLk9iamVjdC52YWx1ZXModXBkKSwgcmVxLnBhcmFtcy5pZF0pOwogICAg"
        "Ly8gUmVzeW5jaHJvbmlzZSBsZXMgbWV0YXMgKHF1b3RhLCBleHBpcmVzLCBjcmVkZW50aWFscykg"
        "YXByZXMgdXBkYXRlLgogICAgYXdhaXQgcmVzeW5jS2lnaG11TWV0YSgpLmNhdGNoKCgpID0+IHt9"
        "KTsKICAgIGF3YWl0IGxvZygnYWRtaW4nLCByZXEudXNlci5pZCwgJ1VQREFURV9DTElFTlQnLCAn"
        "Y2xpZW50JywgcmVxLnBhcmFtcy5pZCwgeyBmaWVsZHM6IE9iamVjdC5rZXlzKHVwZCksIHR1bm5l"
        "bENoYW5nZWQgfSwgcmVxLmlwKTsKICAgIHJlcy5qc29uKHsgbWVzc2FnZTogJ0NsaWVudCBtaXMg"
        "w6Agam91cicsIHR1bm5lbENoYW5nZWQgfSk7CiAgfSBjYXRjaCAoZSkgeyByZXMuc3RhdHVzKDUw"
        "MCkuanNvbih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKYXBwLmRlbGV0ZSgn"
        "L2FwaS9hZG1pbi9jbGllbnRzLzppZCcsIEEsIGF1dGhXcml0ZUxpbWl0ZXIsIGFzeW5jIChyZXEs"
        "IHJlcykgPT4gewogIHRyeSB7CiAgICBjb25zdCBbW2NdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxF"
        "Q1QgKiBGUk9NIGNsaWVudHMgV0hFUkUgaWQ9PycsIFtyZXEucGFyYW1zLmlkXSk7CiAgICBpZiAo"
        "IWMpIHJldHVybiByZXMuc3RhdHVzKDQwNCkuanNvbih7IGVycm9yOiAnQ2xpZW50IGludHJvdXZh"
        "YmxlJyB9KTsKICAgIGF3YWl0IHJlbW92ZVR1bm5lbChjKTsKICAgIGtpZ2htdU1ldGFSZW1vdmUo"
        "Yy51c2VybmFtZSk7CiAgICBpZiAoYy5yZXNlbGxlcl9pZCkgYXdhaXQgZGIucXVlcnkoJ1VQREFU"
        "RSByZXNlbGxlcnMgU0VUIHVzZWRfdXNlcnM9dXNlZF91c2Vycy0xIFdIRVJFIGlkPT8gQU5EIHVz"
        "ZWRfdXNlcnM+MCcsIFtjLnJlc2VsbGVyX2lkXSk7CiAgICBhd2FpdCBkYi5xdWVyeSgnREVMRVRF"
        "IEZST00gY2xpZW50cyBXSEVSRSBpZD0/JywgW3JlcS5wYXJhbXMuaWRdKTsKICAgIGF3YWl0IGxv"
        "ZygnYWRtaW4nLCByZXEudXNlci5pZCwgJ0RFTEVURV9DTElFTlQnLCAnY2xpZW50JywgcmVxLnBh"
        "cmFtcy5pZCwgbnVsbCwgcmVxLmlwKTsKICAgIHJlcy5qc29uKHsgbWVzc2FnZTogJ0NsaWVudCBz"
        "dXBwcmltw6knIH0pOwogIH0gY2F0Y2ggKGUpIHsgcmVzLnN0YXR1cyg1MDApLmpzb24oeyBlcnJv"
        "cjogJ0VycmV1ciBzZXJ2ZXVyJyB9KTsgfQp9KTsKCmFwcC5nZXQoJy9hcGkvYWRtaW4vc3RhdHMn"
        "LCBBLCBhc3luYyAocmVxLCByZXMpID0+IHsKICB0cnkgewogICAgY29uc3QgZE5vdyA9IG5ldyBE"
        "YXRlKCk7CiAgICBjb25zdCBbW210XV0gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUIHRvdGFsX3Vw"
        "bG9hZCwgdG90YWxfZG93bmxvYWQgRlJPTSBtb250aGx5X3RvdGFscyBXSEVSRSB5ZWFyPT8gQU5E"
        "IG1vbnRoPT8nLCBbZE5vdy5nZXRGdWxsWWVhcigpLCBkTm93LmdldE1vbnRoKCkrMV0pOwogICAg"
        "Y29uc3QgdXNhZ2UgPSB7IHRvdGFsX3VwbG9hZDogKG10ICYmIG10LnRvdGFsX3VwbG9hZCkgfHwg"
        "MCwgdG90YWxfZG93bmxvYWQ6IChtdCAmJiBtdC50b3RhbF9kb3dubG9hZCkgfHwgMCB9OwogICAg"
        "Y29uc3QgW1tjb3VudHNdXSA9IGF3YWl0IGRiLnF1ZXJ5KGBTRUxFQ1QKICAgICAgKFNFTEVDVCBD"
        "T1VOVCgqKSBGUk9NIHJlc2VsbGVycykgICAgICAgICAgICAgIGFzIHRvdGFsX3Jlc2VsbGVycywK"
        "ICAgICAgKFNFTEVDVCBDT1VOVCgqKSBGUk9NIGNsaWVudHMpICAgICAgICAgICAgICAgIGFzIHRv"
        "dGFsX2NsaWVudHMsCiAgICAgIChTRUxFQ1QgQ09VTlQoKikgRlJPTSBjbGllbnRzIFdIRVJFIGlz"
        "X2FjdGl2ZT0xKSBhcyBhY3RpdmVfY2xpZW50c2ApOwogICAgY29uc3QgW3Jlc2VsbGVyU3RhdHNd"
        "ID0gYXdhaXQgZGIucXVlcnkoYAogICAgICBTRUxFQ1Qgci5pZCwgci51c2VybmFtZSwgci5tYXhf"
        "dXNlcnMsIHIudXNlZF91c2Vycywgci5kYXRhX2xpbWl0X2diLCByLmV4cGlyZXNfYXQsIHIuaXNf"
        "YWN0aXZlLAogICAgICAgIENPQUxFU0NFKFNVTSh1LnVwbG9hZF9ieXRlcyt1LmRvd25sb2FkX2J5"
        "dGVzKSwwKSBhcyB0b3RhbF9ieXRlcwogICAgICBGUk9NIHJlc2VsbGVycyByIExFRlQgSk9JTiB1"
        "c2FnZV9zdGF0cyB1IE9OIHUucmVzZWxsZXJfaWQ9ci5pZCBHUk9VUCBCWSByLmlkYCk7CiAgICBj"
        "b25zdCBbY3B1LCBtZW0sIGRpc2tdID0gYXdhaXQgUHJvbWlzZS5hbGwoW3NpLmN1cnJlbnRMb2Fk"
        "KCksIHNpLm1lbSgpLCBzaS5mc1NpemUoKV0pOwoKICAgIC8vIFN0YXRzIG1lbnN1ZWxsZXMgOiBj"
        "b25zb21tYXRpb24gZGVwdWlzIGxlIGTDqWJ1dCBkdSBtb2lzIGNvdXJhbnQKICAgIGNvbnN0IG1v"
        "bnRoU3RhcnQgPSBuZXcgRGF0ZShkTm93LmdldEZ1bGxZZWFyKCksIGROb3cuZ2V0TW9udGgoKSwg"
        "MSkudG9JU09TdHJpbmcoKS5zbGljZSgwLDEwKTsKICAgIGNvbnN0IFtbbXRkXV0gPSBhd2FpdCBk"
        "Yi5xdWVyeSgnU0VMRUNUIHRvdGFsX3VwbG9hZCwgdG90YWxfZG93bmxvYWQgRlJPTSBtb250aGx5"
        "X3RvdGFscyBXSEVSRSB5ZWFyPT8gQU5EIG1vbnRoPT8nLCBbZE5vdy5nZXRGdWxsWWVhcigpLCBk"
        "Tm93LmdldE1vbnRoKCkrMV0pOwogICAgY29uc3QgbW9udGhseSA9IHsKICAgICAgbW9udGhfdXBs"
        "b2FkOiAgIChtdGQgJiYgbXRkLnRvdGFsX3VwbG9hZCkgICB8fCAwLAogICAgICBtb250aF9kb3du"
        "bG9hZDogKG10ZCAmJiBtdGQudG90YWxfZG93bmxvYWQpIHx8IDAKICAgIH07CiAgICAvLyBTdGF0"
        "cyBwYXIgcmV2ZW5kZXVyIHBvdXIgbGUgbW9pcyBjb3VyYW50CiAgICBjb25zdCBbbW9udGhseVJl"
        "c2VsbGVyc10gPSBhd2FpdCBkYi5xdWVyeShgCiAgICAgIFNFTEVDVCByLnVzZXJuYW1lLAogICAg"
        "ICAgIENPQUxFU0NFKFNVTSh1LnVwbG9hZF9ieXRlcyksMCkgYXMgbW9udGhfdXBsb2FkLAogICAg"
        "ICAgIENPQUxFU0NFKFNVTSh1LmRvd25sb2FkX2J5dGVzKSwwKSBhcyBtb250aF9kb3dubG9hZAog"
        "ICAgICBGUk9NIHJlc2VsbGVycyByCiAgICAgIExFRlQgSk9JTiB1c2FnZV9zdGF0cyB1IE9OIHUu"
        "cmVzZWxsZXJfaWQ9ci5pZCBBTkQgdS5yZWNvcmRlZF9hdCA+PSA/CiAgICAgIEdST1VQIEJZIHIu"
        "aWQgT1JERVIgQlkgKG1vbnRoX3VwbG9hZCttb250aF9kb3dubG9hZCkgREVTQ2AsIFttb250aFN0"
        "YXJ0XSk7CgogICAgcmVzLmpzb24oewogICAgICBnbG9iYWw6IHsgLi4udXNhZ2UsIC4uLmNvdW50"
        "cyB9LAogICAgICBtb250aGx5OiB7IC4uLm1vbnRobHksIG1vbnRoX3N0YXJ0OiBtb250aFN0YXJ0"
        "LCByZXNlbGxlcnM6IG1vbnRobHlSZXNlbGxlcnMgfSwKICAgICAgcmVzZWxsZXJzOiByZXNlbGxl"
        "clN0YXRzLAogICAgICBzeXN0ZW06IHsKICAgICAgICBjcHVfdXNhZ2U6ICBjcHUuY3VycmVudExv"
        "YWQudG9GaXhlZCgxKSwKICAgICAgICByYW1fdG90YWw6ICBtZW0udG90YWwsCiAgICAgICAgcmFt"
        "X3VzZWQ6ICAgbWVtLnVzZWQsCiAgICAgICAgcmFtX2ZyZWU6ICAgbWVtLmZyZWUsCiAgICAgICAg"
        "ZGlzazogZGlza1swXSA/IHsgdG90YWw6IGRpc2tbMF0uc2l6ZSwgdXNlZDogZGlza1swXS51c2Vk"
        "LCBmcmVlOiBkaXNrWzBdLmF2YWlsYWJsZSB9IDogbnVsbAogICAgICB9CiAgICB9KTsKICB9IGNh"
        "dGNoIChlKSB7IHJlcy5zdGF0dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicg"
        "fSk7IH0KfSk7CgovLyBSZXNldCBtZW5zdWVsIG1hbnVlbAphcHAucG9zdCgnL2FwaS9hZG1pbi9z"
        "dGF0cy9yZXNldC1tb250aGx5JywgQSwgYXV0aFdyaXRlTGltaXRlciwgYXN5bmMgKHJlcSwgcmVz"
        "KSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IGQgPSBuZXcgRGF0ZSgpOwogICAgYXdhaXQgZGIucXVl"
        "cnkoCiAgICAgICdJTlNFUlQgSU5UTyBtb250aGx5X3RvdGFscyAoeWVhcixtb250aCx0b3RhbF91"
        "cGxvYWQsdG90YWxfZG93bmxvYWQpIFZBTFVFUyAoPyw/LDAsMCkgT04gRFVQTElDQVRFIEtFWSBV"
        "UERBVEUgdG90YWxfdXBsb2FkPTAsIHRvdGFsX2Rvd25sb2FkPTAnLAogICAgICBbZC5nZXRGdWxs"
        "WWVhcigpLCBkLmdldE1vbnRoKCkrMV0KICAgICk7CiAgICBhd2FpdCBsb2coJ2FkbWluJywgcmVx"
        "LnVzZXIuaWQsICdSRVNFVF9NT05USExZX1NUQVRTJywgJ3N5c3RlbScsIG51bGwsIHt9LCByZXEu"
        "aXApOwogICAgcmVzLmpzb24oeyBvazogdHJ1ZSwgbWVzc2FnZTogJ1RvdGFsIG1lbnN1ZWwgcsOp"
        "aW5pdGlhbGlzw6kgKGxlcyBzdGF0cyBpbmRpdmlkdWVsbGVzIHNvbnQgY29uc2VydsOpZXMpJyB9"
        "KTsKICB9IGNhdGNoIChlKSB7IHJlcy5zdGF0dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIg"
        "c2VydmV1cicgfSk7IH0KfSk7CgphcHAuZ2V0KCcvYXBpL2FkbWluL2xvZ3MnLCBBLCBhc3luYyAo"
        "cmVxLCByZXMpID0+IHsKICB0cnkgewogICAgY29uc3QgW3Jvd3NdID0gYXdhaXQgZGIucXVlcnko"
        "J1NFTEVDVCAqIEZST00gYWN0aXZpdHlfbG9ncyBPUkRFUiBCWSBjcmVhdGVkX2F0IERFU0MgTElN"
        "SVQgMjAwJyk7CiAgICByZXMuanNvbihyb3dzKTsKICB9IGNhdGNoIChlKSB7IHJlcy5zdGF0dXMo"
        "NTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0KfSk7CgovLyA9PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8g"
        "UkVTRUxMRVIgUk9VVEVTCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PQpjb25zdCBSID0gYXV0aChbJ3Jlc2VsbGVyJ10pOwoKYXBw"
        "LmdldCgnL2FwaS9yZXNlbGxlci9tZScsIFIsIGFzeW5jIChyZXEsIHJlcykgPT4gewogIHRyeSB7"
        "CiAgICBjb25zdCBbW3JdXSA9IGF3YWl0IGRiLnF1ZXJ5KGAKICAgICAgU0VMRUNUIHIuaWQsIHIu"
        "dXNlcm5hbWUsIHIubWF4X3VzZXJzLCByLnVzZWRfdXNlcnMsIHIuZGF0YV9saW1pdF9nYiwgci5h"
        "bGxvd2VkX3R1bm5lbHMsIHIuZXhwaXJlc19hdCwgci5pc19hY3RpdmUsCiAgICAgICAgQ09BTEVT"
        "Q0UoU1VNKHUudXBsb2FkX2J5dGVzK3UuZG93bmxvYWRfYnl0ZXMpLDApIGFzIHRvdGFsX2J5dGVz"
        "CiAgICAgIEZST00gcmVzZWxsZXJzIHIgTEVGVCBKT0lOIHVzYWdlX3N0YXRzIHUgT04gdS5yZXNl"
        "bGxlcl9pZD1yLmlkCiAgICAgIFdIRVJFIHIuaWQ9PyBHUk9VUCBCWSByLmlkYCwgW3JlcS51c2Vy"
        "LmlkXSk7CiAgICBpZiAocikgewogICAgICBpZiAoci5hbGxvd2VkX3R1bm5lbHMgJiYgdHlwZW9m"
        "IHIuYWxsb3dlZF90dW5uZWxzID09PSAnc3RyaW5nJykgewogICAgICAgIHRyeSB7IHIuYWxsb3dl"
        "ZF90dW5uZWxzID0gSlNPTi5wYXJzZShyLmFsbG93ZWRfdHVubmVscyk7IH0gY2F0Y2ggeyByLmFs"
        "bG93ZWRfdHVubmVscyA9IG51bGw7IH0KICAgICAgfQogICAgICBpZiAoIUFycmF5LmlzQXJyYXko"
        "ci5hbGxvd2VkX3R1bm5lbHMpIHx8IHIuYWxsb3dlZF90dW5uZWxzLmxlbmd0aCA9PT0gMCkgci5h"
        "bGxvd2VkX3R1bm5lbHMgPSBudWxsOwogICAgfQogICAgcmVzLmpzb24ocik7CiAgfSBjYXRjaCAo"
        "ZSkgeyByZXMuc3RhdHVzKDUwMCkuanNvbih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXInIH0pOyB9"
        "Cn0pOwoKYXBwLmdldCgnL2FwaS9yZXNlbGxlci9jbGllbnRzJywgUiwgYXN5bmMgKHJlcSwgcmVz"
        "KSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IFtyb3dzXSA9IGF3YWl0IGRiLnF1ZXJ5KGAKICAgICAg"
        "U0VMRUNUIGMuKiwKICAgICAgICBDT0FMRVNDRShTVU0odS51cGxvYWRfYnl0ZXMpLDApIGFzIHRv"
        "dGFsX3VwbG9hZCwKICAgICAgICBDT0FMRVNDRShTVU0odS5kb3dubG9hZF9ieXRlcyksMCkgYXMg"
        "dG90YWxfZG93bmxvYWQKICAgICAgRlJPTSBjbGllbnRzIGMgTEVGVCBKT0lOIHVzYWdlX3N0YXRz"
        "IHUgT04gdS5jbGllbnRfaWQ9Yy5pZAogICAgICBXSEVSRSBjLnJlc2VsbGVyX2lkPT8gR1JPVVAg"
        "QlkgYy5pZCBPUkRFUiBCWSBjLmNyZWF0ZWRfYXQgREVTQ2AsIFtyZXEudXNlci5pZF0pOwogICAg"
        "cmVzLmpzb24ocm93cy5tYXAociA9PiAoeyAuLi5yLCBwYXNzd29yZDogcHdEZWNyeXB0KHIucGFz"
        "c3dvcmQpIH0pKSk7CiAgfSBjYXRjaCAoZSkgeyByZXMuc3RhdHVzKDUwMCkuanNvbih7IGVycm9y"
        "OiAnRXJyZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKYXBwLnBvc3QoJy9hcGkvcmVzZWxsZXIvY2xp"
        "ZW50cycsIFIsIGF1dGhXcml0ZUxpbWl0ZXIsIGFzeW5jIChyZXEsIHJlcykgPT4gewogIHRyeSB7"
        "CiAgICBjb25zdCB7IHVzZXJuYW1lLCBwYXNzd29yZCwgdHVubmVsX3R5cGUsIGV4cGlyZXNfYXQs"
        "IG5vdGUsIGRhdGFfbGltaXRfZ2IgfSA9IHJlcS5ib2R5OwogICAgaWYgKCF1c2VybmFtZSB8fCAh"
        "dHVubmVsX3R5cGUgfHwgIWV4cGlyZXNfYXQpIHJldHVybiByZXMuc3RhdHVzKDQwMCkuanNvbih7"
        "IGVycm9yOiAnQ2hhbXBzIHJlcXVpcyBtYW5xdWFudHMnIH0pOwogICAgaWYgKCF2YWxpZGF0ZVVz"
        "ZXJuYW1lKHVzZXJuYW1lKSkgcmV0dXJuIHJlcy5zdGF0dXMoNDAwKS5qc29uKHsgZXJyb3I6ICdG"
        "b3JtYXQgZGUgdXNlcm5hbWUgaW52YWxpZGUnIH0pOwogICAgY29uc3QgcXVvdGEgPSBxdW90YUdC"
        "KGRhdGFfbGltaXRfZ2IpOwogICAgaWYgKHF1b3RhID09PSBudWxsKSByZXR1cm4gcmVzLnN0YXR1"
        "cyg0MDApLmpzb24oeyBlcnJvcjogJ1F1b3RhIGRhdGEgaW52YWxpZGUgKGV4IDogMC41NSwgNzAu"
        "NSDigJQgMiBkw6ljaW1hbGVzIG1heCknIH0pOwogICAgY29uc3QgW1tyXV0gPSBhd2FpdCBkYi5x"
        "dWVyeSgnU0VMRUNUICogRlJPTSByZXNlbGxlcnMgV0hFUkUgaWQ9PycsIFtyZXEudXNlci5pZF0p"
        "OwogICAgaWYgKHIudXNlZF91c2VycyA+PSByLm1heF91c2VycykgcmV0dXJuIHJlcy5zdGF0dXMo"
        "NDAzKS5qc29uKHsgZXJyb3I6IGBMaW1pdGUgYXR0ZWludGUgKCR7ci5tYXhfdXNlcnN9IG1heClg"
        "IH0pOwogICAgLy8gQmxvcXVlciBsYSBjcsOpYXRpb24gc2kgcXVvdGEgZGF0YSBkw6lwYXNzw6kK"
        "ICAgIGlmIChyLnF1b3RhX2Jsb2NrZWQpIHJldHVybiByZXMuc3RhdHVzKDQwMykuanNvbih7IGVy"
        "cm9yOiAnUXVvdGEgZGUgZG9ubsOpZXMgZMOpcGFzc8OpIOKAlCBjcsOpYXRpb24gZGUgY2xpZW50"
        "cyBzdXNwZW5kdWUuIENvbnRhY3RleiBsXCdhZG1pbmlzdHJhdGV1ci4nIH0pOwogICAgaWYgKHIu"
        "YWxsb3dlZF90dW5uZWxzKSB7CiAgICAgIGxldCBhbGxvd2VkOwogICAgICB0cnkgeyBhbGxvd2Vk"
        "ID0gSlNPTi5wYXJzZShyLmFsbG93ZWRfdHVubmVscyk7IH0gY2F0Y2ggeyBhbGxvd2VkID0gW107"
        "IH0KICAgICAgaWYgKCFBcnJheS5pc0FycmF5KGFsbG93ZWQpIHx8IGFsbG93ZWQubGVuZ3RoID09"
        "PSAwKSBhbGxvd2VkID0gbnVsbDsKICAgICAgaWYgKGFsbG93ZWQpIHsKICAgICAgICBjb25zdCBT"
        "U0hfVkFSSUFOVFMgPSBbJ3NzaC1tdWx0aScsJ3NzaC13cycsJ3NzaC1zbG93ZG5zJywnc3NoLXNz"
        "bCcsJ3NzaC11ZHAnXTsKICAgICAgICBjb25zdCBzc2hBbGxvd2VkID0gYWxsb3dlZC5pbmNsdWRl"
        "cygnc3NoLW11bHRpJyk7CiAgICAgICAgY29uc3QgaXNTU0ggPSBTU0hfVkFSSUFOVFMuaW5jbHVk"
        "ZXModHVubmVsX3R5cGUpOwogICAgICAgIGlmICghKGFsbG93ZWQuaW5jbHVkZXModHVubmVsX3R5"
        "cGUpIHx8IChpc1NTSCAmJiBzc2hBbGxvd2VkKSkpIHsKICAgICAgICAgIHJldHVybiByZXMuc3Rh"
        "dHVzKDQwMykuanNvbih7IGVycm9yOiBgVHVubmVsICIke3R1bm5lbF90eXBlfSIgbm9uIGF1dG9y"
        "aXPDqSBwb3VyIHZvdHJlIGNvbXB0ZWAgfSk7CiAgICAgICAgfQogICAgICB9CiAgICB9CiAgICBj"
        "b25zdCBbZXhdID0gYXdhaXQgZGIucXVlcnkoJ1NFTEVDVCBpZCBGUk9NIGNsaWVudHMgV0hFUkUg"
        "dXNlcm5hbWU9PycsIFt1c2VybmFtZV0pOwogICAgaWYgKGV4Lmxlbmd0aCkgcmV0dXJuIHJlcy5z"
        "dGF0dXMoNDA5KS5qc29uKHsgZXJyb3I6ICdVc2VybmFtZSBkw6lqw6AgdXRpbGlzw6knIH0pOwog"
        "ICAgY29uc3QgdXVpZCA9IHV1aWR2NCgpOwogICAgbGV0IHBhc3M7CiAgICBpZiAodHVubmVsX3R5"
        "cGUgPT09ICd1ZHAteml2cG4nKSB7CiAgICAgIHBhc3MgPSBnZW5VbmlxdWVaaXZwblBhc3N3b3Jk"
        "KCk7CiAgICB9IGVsc2UgewogICAgICBwYXNzID0gcGFzc3dvcmQgfHwgY3J5cHRvLnJhbmRvbUJ5"
        "dGVzKDEyKS50b1N0cmluZygnYmFzZTY0dXJsJykuc2xpY2UoMCwgMTYpOwogICAgfQogICAgY29u"
        "c3QgW2luc10gPSBhd2FpdCBkYi5xdWVyeSgKICAgICAgJ0lOU0VSVCBJTlRPIGNsaWVudHMgKHVz"
        "ZXJuYW1lLHBhc3N3b3JkLHV1aWQscmVzZWxsZXJfaWQsdHVubmVsX3R5cGUsZXhwaXJlc19hdCxu"
        "b3RlLGRhdGFfbGltaXRfZ2IpIFZBTFVFUyAoPyw/LD8sPyw/LD8sPyw/KScsCiAgICAgIFt1c2Vy"
        "bmFtZSwgcHdFbmNyeXB0KHBhc3MpLCB1dWlkLCByZXEudXNlci5pZCwgdHVubmVsX3R5cGUsIGV4"
        "cGlyZXNfYXQsIG5vdGV8fG51bGwsIHF1b3RhXSk7CiAgICBhd2FpdCBkYi5xdWVyeSgnVVBEQVRF"
        "IHJlc2VsbGVycyBTRVQgdXNlZF91c2Vycz11c2VkX3VzZXJzKzEgV0hFUkUgaWQ9PycsIFtyZXEu"
        "dXNlci5pZF0pOwogICAgY29uc3QgdHVubmVsUmVzdWx0ID0gYXdhaXQgYWRkVHVubmVsKHsgdXNl"
        "cm5hbWUsIHBhc3N3b3JkOiBwYXNzLCB1dWlkLCB0dW5uZWxfdHlwZSwgZXhwaXJlc19hdCwgZGF0"
        "YV9saW1pdF9nYjogcXVvdGEgfSk7CiAgICBhd2FpdCBsb2coJ3Jlc2VsbGVyJywgcmVxLnVzZXIu"
        "aWQsICdDUkVBVEVfQ0xJRU5UJywgJ2NsaWVudCcsIGlucy5pbnNlcnRJZCwgeyB1c2VybmFtZSwg"
        "dHVubmVsX3R5cGUgfSwgcmVxLmlwKTsKICAgIC8vIE3Dqm1lIHZwc0luZm8gcXVlIGxhIHJvdXRl"
        "IGFkbWluIOKAlCBuw6ljZXNzYWlyZSBwb3VyIGFmZmljaGVyIGxlIGRvbWFpbmUgY8O0dMOpIHJl"
        "dmVuZGV1cgogICAgY29uc3QgcmVhZEYgPSBwID0+IHsgdHJ5IHsgcmV0dXJuIGZzLnJlYWRGaWxl"
        "U3luYyhwLCd1dGY4JykudHJpbSgpOyB9IGNhdGNoIHsgcmV0dXJuIG51bGw7IH0gfTsKICAgIGNv"
        "bnN0IHZwc0luZm8gPSB7CiAgICAgIGRvbWFpbjogICAgICAgICAgIGdldFZwc0RvbWFpbigpIHx8"
        "IG51bGwsCiAgICAgIHhyYXlfZG9tYWluOiAgICAgIHJlYWRGKCcvZXRjL3hyYXkvZG9tYWluJykg"
        "fHwgcmVhZEYoJy90bXAvLnhyYXlfZG9tYWluJykgfHwgbnVsbCwKICAgICAgdjJyYXlfZG9tYWlu"
        "OiAgICAgcmVhZEYoJy8udjJyYXlfZG9tYWluJykgfHwgbnVsbCwKICAgICAgc2xvd2Ruc19rZXk6"
        "ICAgICAgcmVhZEYoJy9ldGMvc2xvd2Rucy9zZXJ2ZXIucHViJykgICAgICAgIHx8IG51bGwsCiAg"
        "ICAgIHNsb3dkbnNfbnM6ICAgICAgIHJlYWRGKCcvZXRjL3Nsb3dkbnMvbnMuY29uZicpICAgICAg"
        "ICAgICB8fCBudWxsLAogICAgICBzbG93ZG5zX2tleV92MnJheTpyZWFkRignL2V0Yy9zbG93ZG5z"
        "L252NC9zZXJ2ZXIucHViJykgICB8fCByZWFkRignL2V0Yy9zbG93ZG5zX3YycmF5L3NlcnZlci5w"
        "dWInKXx8IHJlYWRGKCcvZXRjL3Nsb3dkbnMvc2VydmVyLnB1YicpfHwgbnVsbCwKICAgICAgc2xv"
        "d2Ruc19uc192MnJheTogcmVhZEYoJy9ldGMvc2xvd2Rucy9udjQvbnMuY29uZicpICAgICAgfHwg"
        "cmVhZEYoJy9ldGMvc2xvd2Ruc192MnJheS9ucy5jb25mJykgICB8fCBudWxsLAogICAgfTsKICAg"
        "IGxldCBob3N0SXAgPSBudWxsOwogICAgdHJ5IHsgY29uc3QgbmV0cyA9IGF3YWl0IHNpLm5ldHdv"
        "cmtJbnRlcmZhY2VzKCk7IGNvbnN0IGV0aD1uZXRzLmZpbmQobj0+IW4uaW50ZXJuYWwmJm4uaXA0"
        "KTsgaG9zdElwPWV0aD8uaXA0fHxudWxsOyB9IGNhdGNoIHt9CiAgICB2cHNJbmZvLmhvc3RfaXAg"
        "PSBob3N0SXA7CiAgICByZXMuanNvbih7IGlkOiBpbnMuaW5zZXJ0SWQsIHVzZXJuYW1lLCBwYXNz"
        "d29yZDogcGFzcywgdXVpZCwgdHVubmVsX3R5cGUsIGV4cGlyZXNfYXQsIGRhdGFfbGltaXRfZ2I6"
        "IHF1b3RhLCB0dW5uZWxSZXN1bHQsIHZwc0luZm8gfSk7CiAgfSBjYXRjaCAoZSkgeyByZXMuc3Rh"
        "dHVzKDUwMCkuanNvbih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKYXBwLnB1"
        "dCgnL2FwaS9yZXNlbGxlci9jbGllbnRzLzppZCcsIFIsIGF1dGhXcml0ZUxpbWl0ZXIsIGFzeW5j"
        "IChyZXEsIHJlcykgPT4gewogIHRyeSB7CiAgICBjb25zdCBbW2NdXSA9IGF3YWl0IGRiLnF1ZXJ5"
        "KCdTRUxFQ1QgKiBGUk9NIGNsaWVudHMgV0hFUkUgaWQ9PyBBTkQgcmVzZWxsZXJfaWQ9PycsIFty"
        "ZXEucGFyYW1zLmlkLCByZXEudXNlci5pZF0pOwogICAgaWYgKCFjKSByZXR1cm4gcmVzLnN0YXR1"
        "cyg0MDQpLmpzb24oeyBlcnJvcjogJ0NsaWVudCBpbnRyb3V2YWJsZScgfSk7CiAgICBjb25zdCB7"
        "IGV4cGlyZXNfYXQsIG5vdGUsIGlzX2FjdGl2ZSwgZGF0YV9saW1pdF9nYiB9ID0gcmVxLmJvZHk7"
        "CiAgICBjb25zdCB1cGQgPSB7fTsKICAgIGxldCB0dW5uZWxDaGFuZ2VkID0gZmFsc2U7CiAgICBp"
        "ZiAoZXhwaXJlc19hdCAhPT0gdW5kZWZpbmVkKSB7CiAgICAgIHVwZC5leHBpcmVzX2F0ID0gZXhw"
        "aXJlc19hdDsKICAgICAgdHVubmVsQ2hhbmdlZCA9IHRydWU7CiAgICAgIGlmIChuZXcgRGF0ZShl"
        "eHBpcmVzX2F0KSA+IG5ldyBEYXRlKCkgJiYgIWMuaXNfYWN0aXZlKSB1cGQuaXNfYWN0aXZlID0g"
        "MTsKICAgIH0KICAgIGlmIChub3RlICAgICAgICAgICE9PSB1bmRlZmluZWQpIHVwZC5ub3RlICAg"
        "ICAgICAgID0gbm90ZTsKICAgIGlmIChpc19hY3RpdmUgICAgICE9PSB1bmRlZmluZWQpIHsgdXBk"
        "LmlzX2FjdGl2ZSA9IGlzX2FjdGl2ZTsgdHVubmVsQ2hhbmdlZCA9IHRydWU7IH0KICAgIGlmIChk"
        "YXRhX2xpbWl0X2diICE9PSB1bmRlZmluZWQpIHsgY29uc3QgcXVvdGEgPSBxdW90YUdCKGRhdGFf"
        "bGltaXRfZ2IpOyBpZiAocXVvdGEgPT09IG51bGwpIHJldHVybiByZXMuc3RhdHVzKDQwMCkuanNv"
        "bih7IGVycm9yOiAnUXVvdGEgZGF0YSBpbnZhbGlkZSAoZXggOiAwLjU1LCA3MC41IOKAlCAyIGTD"
        "qWNpbWFsZXMgbWF4KScgfSk7IHVwZC5kYXRhX2xpbWl0X2diID0gcXVvdGE7IH0KICAgIGlmIChk"
        "YXRhX2xpbWl0X2diICE9PSB1bmRlZmluZWQgJiYgYy5xdW90YV9ibG9ja2VkKSB7CiAgICAgIHVw"
        "ZC5xdW90YV9ibG9ja2VkID0gMDsKICAgICAgYXdhaXQgdW5ibG9ja1R1bm5lbChjKTsKICAgIH0K"
        "ICAgIGlmICh0dW5uZWxDaGFuZ2VkKSB7CiAgICAgIGNvbnN0IHVwZGF0ZWQgPSB7IC4uLmMsIC4u"
        "LnVwZCB9OwogICAgICBjb25zdCBhY3RpdmUgPSB1cGRhdGVkLmlzX2FjdGl2ZSAmJiAoIXVwZGF0"
        "ZWQuZXhwaXJlc19hdCB8fCBuZXcgRGF0ZSh1cGRhdGVkLmV4cGlyZXNfYXQpID4gbmV3IERhdGUo"
        "KSk7CiAgICAgIGlmIChhY3RpdmUpIHsKICAgICAgICBhd2FpdCByZW1vdmVUdW5uZWwoYyk7CiAg"
        "ICAgICAgYXdhaXQgYWRkVHVubmVsKHVwZGF0ZWQpOwogICAgICB9IGVsc2UgewogICAgICAgIGF3"
        "YWl0IHJlbW92ZVR1bm5lbChjKTsKICAgICAgfQogICAgfQogICAgY29uc3Qgc2V0cyA9IE9iamVj"
        "dC5rZXlzKHVwZCkubWFwKGsgPT4gYCR7a309P2ApLmpvaW4oJywnKTsKICAgIGlmICh1cGQucGFz"
        "c3dvcmQpIHVwZC5wYXNzd29yZCA9IHB3RW5jcnlwdChwd0RlY3J5cHQodXBkLnBhc3N3b3JkKSk7"
        "CiAgICBpZiAoc2V0cykgYXdhaXQgZGIucXVlcnkoYFVQREFURSBjbGllbnRzIFNFVCAke3NldHN9"
        "IFdIRVJFIGlkPT9gLCBbLi4uT2JqZWN0LnZhbHVlcyh1cGQpLCByZXEucGFyYW1zLmlkXSk7CiAg"
        "ICAvLyBSZXN5bmNocm9uaXNlIGxlcyBtZXRhcyAocXVvdGEsIGV4cGlyZXMpIGFwcmVzIHVwZGF0"
        "ZS4KICAgIGF3YWl0IHJlc3luY0tpZ2htdU1ldGEoKS5jYXRjaCgoKSA9PiB7fSk7CiAgICBhd2Fp"
        "dCBsb2coJ3Jlc2VsbGVyJywgcmVxLnVzZXIuaWQsICdVUERBVEVfQ0xJRU5UJywgJ2NsaWVudCcs"
        "IHJlcS5wYXJhbXMuaWQsIHVwZCwgcmVxLmlwKTsKICAgIHJlcy5qc29uKHsgbWVzc2FnZTogJ0Ns"
        "aWVudCBtaXMgw6Agam91cicgfSk7CiAgfSBjYXRjaCAoZSkgeyByZXMuc3RhdHVzKDUwMCkuanNv"
        "bih7IGVycm9yOiAnRXJyZXVyIHNlcnZldXInIH0pOyB9Cn0pOwoKYXBwLmRlbGV0ZSgnL2FwaS9y"
        "ZXNlbGxlci9jbGllbnRzLzppZCcsIFIsIGF1dGhXcml0ZUxpbWl0ZXIsIGFzeW5jIChyZXEsIHJl"
        "cykgPT4gewogIHRyeSB7CiAgICBjb25zdCBbW2NdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxFQ1Qg"
        "KiBGUk9NIGNsaWVudHMgV0hFUkUgaWQ9PyBBTkQgcmVzZWxsZXJfaWQ9PycsIFtyZXEucGFyYW1z"
        "LmlkLCByZXEudXNlci5pZF0pOwogICAgaWYgKCFjKSByZXR1cm4gcmVzLnN0YXR1cyg0MDQpLmpz"
        "b24oeyBlcnJvcjogJ0NsaWVudCBpbnRyb3V2YWJsZScgfSk7CiAgICBhd2FpdCByZW1vdmVUdW5u"
        "ZWwoYyk7CiAgICBraWdobXVNZXRhUmVtb3ZlKGMudXNlcm5hbWUpOwogICAgYXdhaXQgZGIucXVl"
        "cnkoJ0RFTEVURSBGUk9NIGNsaWVudHMgV0hFUkUgaWQ9PycsIFtyZXEucGFyYW1zLmlkXSk7CiAg"
        "ICBhd2FpdCBkYi5xdWVyeSgnVVBEQVRFIHJlc2VsbGVycyBTRVQgdXNlZF91c2Vycz11c2VkX3Vz"
        "ZXJzLTEgV0hFUkUgaWQ9PyBBTkQgdXNlZF91c2Vycz4wJywgW3JlcS51c2VyLmlkXSk7CiAgICBh"
        "d2FpdCBsb2coJ3Jlc2VsbGVyJywgcmVxLnVzZXIuaWQsICdERUxFVEVfQ0xJRU5UJywgJ2NsaWVu"
        "dCcsIHJlcS5wYXJhbXMuaWQsIG51bGwsIHJlcS5pcCk7CiAgICByZXMuanNvbih7IG1lc3NhZ2U6"
        "ICdDbGllbnQgc3VwcHJpbcOpJyB9KTsKICB9IGNhdGNoIChlKSB7IHJlcy5zdGF0dXMoNTAwKS5q"
        "c29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0KfSk7CgovLyA9PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8gSEVMUEVS"
        "IDogbGVjdHVyZSBkb21haW5lIFZQUyAobXVsdGktc291cmNlcyBkb250IH4vLmtpZ2htdV9pbmZv"
        "KQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT0KZnVuY3Rpb24gZ2V0VnBzRG9tYWluKCkgewogIGNvbnN0IHJlYWRGaWxlID0gKHAp"
        "ID0+IHsgdHJ5IHsgcmV0dXJuIHJlcXVpcmUoJ2ZzJykucmVhZEZpbGVTeW5jKHAsJ3V0ZjgnKS50"
        "cmltKCk7IH0gY2F0Y2ggeyByZXR1cm4gbnVsbDsgfSB9OwogIGNvbnN0IHBhcnNlS1YgID0gKHAs"
        "IGtleSkgPT4gewogICAgdHJ5IHsKICAgICAgY29uc3QgdHh0ID0gcmVxdWlyZSgnZnMnKS5yZWFk"
        "RmlsZVN5bmMocCwgJ3V0ZjgnKTsKICAgICAgY29uc3QgbSA9IHR4dC5tYXRjaChuZXcgUmVnRXhw"
        "KCdeJyArIGtleSArICc9KC4rKSQnLCAnbScpKTsKICAgICAgcmV0dXJuIG0gJiYgbVsxXS50cmlt"
        "KCkgPyBtWzFdLnRyaW0oKSA6IG51bGw7CiAgICB9IGNhdGNoIHsgcmV0dXJuIG51bGw7IH0KICB9"
        "OwoKICAvLyAxLiAvZXRjL2tpZ2htdS9kb21haW4udHh0IOKAlCBtYWlzIHNldWxlbWVudCBzaSBj"
        "J2VzdCB1biB2cmFpIGRvbWFpbmUgKHBhcyB1bmUgSVAgcHVyZSkKICBjb25zdCBkb21haW5UeHQg"
        "PSByZWFkRmlsZSgnL2V0Yy9raWdobXUvZG9tYWluLnR4dCcpOwogIGlmIChkb21haW5UeHQgJiYg"
        "IS9eXGQrXC5cZCtcLlxkK1wuXGQrJC8udGVzdChkb21haW5UeHQpKSByZXR1cm4gZG9tYWluVHh0"
        "OwoKICAvLyAyLiB+Ly5raWdobXVfaW5mbyDihpIgRE9NQUlOPSAow6ljcml0IHBhciBtZW51MS5z"
        "aCBldCBpbnN0YWxsLTEuc2ggY29ycmlnw6kpCiAgY29uc3QgZnJvbUtpZ2htdUluZm8gPSBwYXJz"
        "ZUtWKGAke3Byb2Nlc3MuZW52LkhPTUUgfHwgJy9yb290J30vLmtpZ2htdV9pbmZvYCwgJ0RPTUFJ"
        "TicpOwogIGlmIChmcm9tS2lnaG11SW5mbyAmJiAhL15cZCtcLlxkK1wuXGQrXC5cZCskLy50ZXN0"
        "KGZyb21LaWdobXVJbmZvKSkgcmV0dXJuIGZyb21LaWdobXVJbmZvOwoKICAvLyAzLiAuaW5zdGFs"
        "bF9pbmZvICjDqWNyaXQgcGFyIGluc3RhbGwtMS5zaCkKICBjb25zdCBmcm9tSW5zdGFsbEluZm8g"
        "PSBwYXJzZUtWKCcvb3B0L2tpZ2htdS1wYW5lbC8uaW5zdGFsbF9pbmZvJywgJ0RPTUFJTicpOwog"
        "IGlmIChmcm9tSW5zdGFsbEluZm8gJiYgIS9eXGQrXC5cZCtcLlxkK1wuXGQrJC8udGVzdChmcm9t"
        "SW5zdGFsbEluZm8pKSByZXR1cm4gZnJvbUluc3RhbGxJbmZvOwoKICAvLyA0LiAvZXRjL3hyYXkv"
        "ZG9tYWluIG91IC90bXAvLnhyYXlfZG9tYWluCiAgY29uc3QgeHJheURvbWFpbiA9IHJlYWRGaWxl"
        "KCcvZXRjL3hyYXkvZG9tYWluJykgfHwgcmVhZEZpbGUoJy90bXAvLnhyYXlfZG9tYWluJyk7CiAg"
        "aWYgKHhyYXlEb21haW4gJiYgIS9eXGQrXC5cZCtcLlxkK1wuXGQrJC8udGVzdCh4cmF5RG9tYWlu"
        "KSkgcmV0dXJuIHhyYXlEb21haW47CgogIC8vIDUuIEZhbGxiYWNrIElQIChzaSBhdWN1biBkb21h"
        "aW5lIHRyb3V2w6ksIHJldG91cm5lciBjZSBxdSdvbiBhKQogIHJldHVybiBmcm9tS2lnaG11SW5m"
        "byB8fCBmcm9tSW5zdGFsbEluZm8gfHwgZG9tYWluVHh0IHx8IHhyYXlEb21haW4gfHwgbnVsbDsK"
        "fQoKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09Ci8vIFZQUyBJTkZPIFJPVVRFUwovLyA9PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KYXBwLmdldCgnL2FwaS9hZG1pbi92"
        "cHMtaW5mbycsIEEsIGF1dGhXcml0ZUxpbWl0ZXIsIGFzeW5jIChyZXEsIHJlcykgPT4gewogIHRy"
        "eSB7CiAgICBjb25zdCByZWFkRmlsZSA9IChwKSA9PiB7IHRyeSB7IHJldHVybiBmcy5yZWFkRmls"
        "ZVN5bmMocCwndXRmOCcpLnRyaW0oKTsgfSBjYXRjaCB7IHJldHVybiBudWxsOyB9IH07CiAgICBj"
        "b25zdCBkb21haW4gPSBnZXRWcHNEb21haW4oKTsKICAgIGxldCBob3N0SXAgPSBudWxsOwogICAg"
        "dHJ5IHsgY29uc3QgbmV0cyA9IGF3YWl0IHNpLm5ldHdvcmtJbnRlcmZhY2VzKCk7IGNvbnN0IGV0"
        "aCA9IG5ldHMuZmluZChuID0+ICFuLmludGVybmFsICYmIG4uaXA0KTsgaG9zdElwID0gZXRoPy5p"
        "cDQgfHwgbnVsbDsgfSBjYXRjaCB7fQogICAgY29uc3Qgc2xvd2Ruc0tleSA9IHJlYWRGaWxlKCcv"
        "ZXRjL3Nsb3dkbnMvc2VydmVyLnB1YicpICAgICAgIHx8IG51bGw7CiAgICBjb25zdCBzbG93ZG5z"
        "TnMgID0gcmVhZEZpbGUoJy9ldGMvc2xvd2Rucy9ucy5jb25mJykgICAgICAgICAgfHwgbnVsbDsK"
        "ICAgIGNvbnN0IHNsb3dkbnNLZXlWMiA9IHJlYWRGaWxlKCcvZXRjL3Nsb3dkbnMvbnY0L3NlcnZl"
        "ci5wdWInKSB8fCByZWFkRmlsZSgnL2V0Yy9zbG93ZG5zX3YycmF5L3NlcnZlci5wdWInKSB8fCBy"
        "ZWFkRmlsZSgnL2V0Yy9zbG93ZG5zL3NlcnZlci5wdWInKSB8fCBudWxsOwogICAgY29uc3Qgc2xv"
        "d2Ruc05zVjIgID0gcmVhZEZpbGUoJy9ldGMvc2xvd2Rucy9udjQvbnMuY29uZicpICAgfHwgcmVh"
        "ZEZpbGUoJy9ldGMvc2xvd2Ruc192MnJheS9ucy5jb25mJykgICAgfHwgbnVsbDsKICAgIGNvbnN0"
        "IHhyYXlEb21haW4gPSByZWFkRmlsZSgnL2V0Yy94cmF5L2RvbWFpbicpIHx8IHJlYWRGaWxlKCcv"
        "dG1wLy54cmF5X2RvbWFpbicpIHx8IGRvbWFpbjsKICAgIGNvbnN0IHYycmF5RG9tYWluID0gcmVh"
        "ZEZpbGUoJy8udjJyYXlfZG9tYWluJykgfHwgZG9tYWluOwogICAgbGV0IGh5c3RlcmlhUG9ydCA9"
        "ICcyMDAwMCc7CiAgICB0cnkgeyBjb25zdCBoQ2ZnID0gSlNPTi5wYXJzZShyZWFkRmlsZSgnL2V0"
        "Yy9oeXN0ZXJpYS9jb25maWcuanNvbicpIHx8ICd7fScpOyBoeXN0ZXJpYVBvcnQgPSAoaENmZy5s"
        "aXN0ZW4gfHwgJzoyMDAwMCcpLnJlcGxhY2UoJzonLCcnKSB8fCAnMjAwMDAnOyB9IGNhdGNoIHt9"
        "CiAgICBsZXQgeml2cG5Qb3J0ID0gJzU2NjcnOwogICAgdHJ5IHsgY29uc3QgekNmZyA9IEpTT04u"
        "cGFyc2UocmVhZEZpbGUoJy9ldGMveml2cG4vY29uZmlnLmpzb24nKSB8fCAne30nKTsgeml2cG5Q"
        "b3J0ID0gKHpDZmcubGlzdGVuIHx8ICc6NTY2NycpLnJlcGxhY2UoJzonLCcnKSB8fCAnNTY2Nyc7"
        "IH0gY2F0Y2gge30KICAgIHJlcy5qc29uKHsgZG9tYWluLCB4cmF5X2RvbWFpbjogeHJheURvbWFp"
        "biwgdjJyYXlfZG9tYWluOiB2MnJheURvbWFpbiwgaG9zdF9pcDogaG9zdElwLCBzbG93ZG5zX2tl"
        "eTogc2xvd2Ruc0tleSwgc2xvd2Ruc19uczogc2xvd2Ruc05zLCBzbG93ZG5zX2tleV92MnJheTog"
        "c2xvd2Ruc0tleVYyLCBzbG93ZG5zX25zX3YycmF5OiBzbG93ZG5zTnNWMiwgaHlzdGVyaWFfcG9y"
        "dDogaHlzdGVyaWFQb3J0LCBoeXN0ZXJpYV9wb3J0X3JhbmdlOiBgJHtoeXN0ZXJpYVBvcnR9LTUw"
        "MDAwYCwgeml2cG5fcG9ydDogeml2cG5Qb3J0LCBzc2hfcG9ydHM6IHsgd3M6ICc4MCcsIHNzbDog"
        "JzQ0NCcsIHByb3h5X3dzOiAnOTA5MCcsIHVkcDogJzEtNjU1MzUnLCBzbG93ZG5zOiAnNTMwMCcs"
        "IGRyb3BiZWFyOiAnMjIyMicsIGJhZHZwbjogJzcyMDAsNzMwMCcgfSB9KTsKICB9IGNhdGNoIChl"
        "KSB7IHJlcy5zdGF0dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0K"
        "fSk7CgphcHAuZ2V0KCcvYXBpL3Jlc2VsbGVyL3Zwcy1pbmZvJywgUiwgYXN5bmMgKHJlcSwgcmVz"
        "KSA9PiB7CiAgY29uc3QgcmVhZEZpbGUgPSAocCkgPT4geyB0cnkgeyByZXR1cm4gZnMucmVhZEZp"
        "bGVTeW5jKHAsJ3V0ZjgnKS50cmltKCk7IH0gY2F0Y2ggeyByZXR1cm4gbnVsbDsgfSB9OwogIGNv"
        "bnN0IGRvbWFpbiA9IGdldFZwc0RvbWFpbigpOwogIGxldCBob3N0SXAgPSBudWxsOwogIHRyeSB7"
        "IGNvbnN0IG5ldHMgPSBhd2FpdCBzaS5uZXR3b3JrSW50ZXJmYWNlcygpOyBjb25zdCBldGggPSBu"
        "ZXRzLmZpbmQobj0+IW4uaW50ZXJuYWwmJm4uaXA0KTsgaG9zdElwPWV0aD8uaXA0fHxudWxsOyB9"
        "IGNhdGNoIHt9CiAgY29uc3Qgc2xvd2Ruc0tleSA9IHJlYWRGaWxlKCcvZXRjL3Nsb3dkbnMvc2Vy"
        "dmVyLnB1YicpICAgICAgIHx8IG51bGw7CiAgY29uc3Qgc2xvd2Ruc05zICA9IHJlYWRGaWxlKCcv"
        "ZXRjL3Nsb3dkbnMvbnMuY29uZicpICAgICAgICAgIHx8IG51bGw7CiAgY29uc3Qgc2xvd2Ruc0tl"
        "eVYyID0gcmVhZEZpbGUoJy9ldGMvc2xvd2Rucy9udjQvc2VydmVyLnB1YicpIHx8IHJlYWRGaWxl"
        "KCcvZXRjL3Nsb3dkbnNfdjJyYXkvc2VydmVyLnB1YicpIHx8IHJlYWRGaWxlKCcvZXRjL3Nsb3dk"
        "bnMvc2VydmVyLnB1YicpIHx8IG51bGw7CiAgY29uc3Qgc2xvd2Ruc05zVjIgID0gcmVhZEZpbGUo"
        "Jy9ldGMvc2xvd2Rucy9udjQvbnMuY29uZicpICAgfHwgcmVhZEZpbGUoJy9ldGMvc2xvd2Ruc192"
        "MnJheS9ucy5jb25mJykgICAgfHwgbnVsbDsKICBsZXQgaHlzdGVyaWFQb3J0PScyMDAwMCc7IHRy"
        "eSB7IGNvbnN0IGg9SlNPTi5wYXJzZShyZWFkRmlsZSgnL2V0Yy9oeXN0ZXJpYS9jb25maWcuanNv"
        "bicpfHwne30nKTsgaHlzdGVyaWFQb3J0PShoLmxpc3Rlbnx8JzoyMDAwMCcpLnJlcGxhY2UoJzon"
        "LCcnKXx8JzIwMDAwJzsgfSBjYXRjaCB7fQogIGxldCB6aXZwblBvcnQ9JzU2NjcnOyB0cnkgeyBj"
        "b25zdCB6PUpTT04ucGFyc2UocmVhZEZpbGUoJy9ldGMveml2cG4vY29uZmlnLmpzb24nKXx8J3t9"
        "Jyk7IHppdnBuUG9ydD0oei5saXN0ZW58fCc6NTY2NycpLnJlcGxhY2UoJzonLCcnKXx8JzU2Njcn"
        "OyB9IGNhdGNoIHt9CiAgcmVzLmpzb24oeyBkb21haW4sIGhvc3RfaXA6IGhvc3RJcCwgc2xvd2Ru"
        "c19rZXk6IHNsb3dkbnNLZXksIHNsb3dkbnNfbnM6IHNsb3dkbnNOcywgc2xvd2Ruc19rZXlfdjJy"
        "YXk6IHNsb3dkbnNLZXlWMiwgc2xvd2Ruc19uc192MnJheTogc2xvd2Ruc05zVjIsIGh5c3Rlcmlh"
        "X3BvcnQ6IGh5c3RlcmlhUG9ydCwgaHlzdGVyaWFfcG9ydF9yYW5nZTogYCR7aHlzdGVyaWFQb3J0"
        "fS01MDAwMGAsIHppdnBuX3BvcnQ6IHppdnBuUG9ydCwgeHJheV9kb21haW46IHJlYWRGaWxlKCcv"
        "ZXRjL3hyYXkvZG9tYWluJyl8fHJlYWRGaWxlKCcvdG1wLy54cmF5X2RvbWFpbicpfHxkb21haW4s"
        "IHYycmF5X2RvbWFpbjogcmVhZEZpbGUoJy8udjJyYXlfZG9tYWluJyl8fGRvbWFpbiwgc3NoX3Bv"
        "cnRzOiB7IHdzOic4MCcsIHNzbDonNDQ0JywgcHJveHlfd3M6JzkwOTAnLCB1ZHA6JzEtNjU1MzUn"
        "LCBzbG93ZG5zOic1MzAwJyB9IH0pOwp9KTsKCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBST1VURSBSQVBQT1JUIFRSQUZJ"
        "QwovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT0KYXBwLnBvc3QoJy9hcGkvcmVwb3J0L3RyYWZmaWMnLCB3cml0ZUxpbWl0ZXIsIGFz"
        "eW5jIChyZXEsIHJlcykgPT4gewogIHRyeSB7CiAgICBjb25zdCBzZWNyZXQgPSByZXEuaGVhZGVy"
        "c1sneC1yZXBvcnQtc2VjcmV0J107CiAgICBpZiAoIXNlY3JldEVxdWFscyhzZWNyZXQsIFJFUE9S"
        "VF9TRUNSRVQpKQogICAgICByZXR1cm4gcmVzLnN0YXR1cyg0MDMpLmpzb24oeyBlcnJvcjogJ1Nl"
        "Y3JldCBpbnZhbGlkZScgfSk7CiAgICBjb25zdCB7IHN0YXRzIH0gPSByZXEuYm9keTsKICAgIGlm"
        "ICghQXJyYXkuaXNBcnJheShzdGF0cykpIHJldHVybiByZXMuc3RhdHVzKDQwMCkuanNvbih7IGVy"
        "cm9yOiAnRm9ybWF0OiB7IHN0YXRzOlt7dXNlcm5hbWUsdXBsb2FkX2J5dGVzLGRvd25sb2FkX2J5"
        "dGVzfV0gfScgfSk7CiAgICBsZXQgdXBkYXRlZCA9IDAsIHRvdGFsVXAgPSAwLCB0b3RhbERvd24g"
        "PSAwOwogICAgZm9yIChjb25zdCBzIG9mIHN0YXRzKSB7CiAgICAgIGlmICghcy51c2VybmFtZSkg"
        "Y29udGludWU7CiAgICAgIGNvbnN0IHVwICAgPSBwYXJzZUludChzLnVwbG9hZF9ieXRlcykgICB8"
        "fCAwOwogICAgICBjb25zdCBkb3duID0gcGFyc2VJbnQocy5kb3dubG9hZF9ieXRlcykgfHwgMDsK"
        "ICAgICAgaWYgKHVwID09PSAwICYmIGRvd24gPT09IDApIGNvbnRpbnVlOwogICAgICB0b3RhbFVw"
        "ICs9IHVwOyB0b3RhbERvd24gKz0gZG93bjsKICAgICAgY29uc3QgW1tjXV0gPSBhd2FpdCBkYi5x"
        "dWVyeSgnU0VMRUNUIGlkLCByZXNlbGxlcl9pZCBGUk9NIGNsaWVudHMgV0hFUkUgdXNlcm5hbWU9"
        "PycsIFtzLnVzZXJuYW1lXSk7CiAgICAgIGlmICghYykgY29udGludWU7CiAgICAgIGNvbnN0IFtb"
        "ZXhdXSA9IGF3YWl0IGRiLnF1ZXJ5KCdTRUxFQ1QgaWQgRlJPTSB1c2FnZV9zdGF0cyBXSEVSRSBj"
        "bGllbnRfaWQ9PyBPUkRFUiBCWSByZWNvcmRlZF9hdCBERVNDIExJTUlUIDEnLCBbYy5pZF0pLmNh"
        "dGNoKCgpID0+IFtbbnVsbF1dKTsKICAgICAgaWYgKGV4KSB7CiAgICAgICAgYXdhaXQgZGIucXVl"
        "cnkoJ1VQREFURSB1c2FnZV9zdGF0cyBTRVQgdXBsb2FkX2J5dGVzPXVwbG9hZF9ieXRlcys/LCBk"
        "b3dubG9hZF9ieXRlcz1kb3dubG9hZF9ieXRlcys/LCByZWNvcmRlZF9hdD1OT1coKSBXSEVSRSBp"
        "ZD0/JywgW3VwLCBkb3duLCBleC5pZF0pOwogICAgICB9IGVsc2UgewogICAgICAgIGF3YWl0IGRi"
        "LnF1ZXJ5KCdJTlNFUlQgSU5UTyB1c2FnZV9zdGF0cyAoY2xpZW50X2lkLCByZXNlbGxlcl9pZCwg"
        "dXBsb2FkX2J5dGVzLCBkb3dubG9hZF9ieXRlcykgVkFMVUVTICg/LD8sPyw/KScsIFtjLmlkLCBj"
        "LnJlc2VsbGVyX2lkIHx8IG51bGwsIHVwLCBkb3duXSk7CiAgICAgIH0KICAgICAgdXBkYXRlZCsr"
        "OwogICAgfQogICAgaWYgKHRvdGFsVXAgPiAwIHx8IHRvdGFsRG93biA+IDApIHsKICAgICAgY29u"
        "c3QgZCA9IG5ldyBEYXRlKCk7CiAgICAgIGF3YWl0IGRiLnF1ZXJ5KAogICAgICAgICdJTlNFUlQg"
        "SU5UTyBtb250aGx5X3RvdGFscyAoeWVhcixtb250aCx0b3RhbF91cGxvYWQsdG90YWxfZG93bmxv"
        "YWQpIFZBTFVFUyAoPyw/LD8sPykgT04gRFVQTElDQVRFIEtFWSBVUERBVEUgdG90YWxfdXBsb2Fk"
        "PXRvdGFsX3VwbG9hZCtWQUxVRVModG90YWxfdXBsb2FkKSwgdG90YWxfZG93bmxvYWQ9dG90YWxf"
        "ZG93bmxvYWQrVkFMVUVTKHRvdGFsX2Rvd25sb2FkKScsCiAgICAgICAgW2QuZ2V0RnVsbFllYXIo"
        "KSwgZC5nZXRNb250aCgpKzEsIHRvdGFsVXAsIHRvdGFsRG93bl0KICAgICAgKTsKICAgIH0KICAg"
        "IGF3YWl0IGxvZygnc3lzdGVtJywgMCwgJ1JFUE9SVF9UUkFGRklDJywgbnVsbCwgbnVsbCwgeyB1"
        "cGRhdGVkIH0sIHJlcS5pcCk7CiAgICByZXMuanNvbih7IG9rOiB0cnVlLCB1cGRhdGVkIH0pOwog"
        "IH0gY2F0Y2ggKGUpIHsgcmVzLnN0YXR1cyg1MDApLmpzb24oeyBlcnJvcjogJ0VycmV1ciBzZXJ2"
        "ZXVyJyB9KTsgfQp9KTsKCmFwcC5wb3N0KCcvYXBpL3JlcG9ydC90cmFmZmljL3NldCcsIHdyaXRl"
        "TGltaXRlciwgYXN5bmMgKHJlcSwgcmVzKSA9PiB7CiAgdHJ5IHsKICAgIGNvbnN0IHNlY3JldCA9"
        "IHJlcS5oZWFkZXJzWyd4LXJlcG9ydC1zZWNyZXQnXTsKICAgIGlmICghc2VjcmV0RXF1YWxzKHNl"
        "Y3JldCwgUkVQT1JUX1NFQ1JFVCkpCiAgICAgIHJldHVybiByZXMuc3RhdHVzKDQwMykuanNvbih7"
        "IGVycm9yOiAnU2VjcmV0IGludmFsaWRlJyB9KTsKICAgIGNvbnN0IHsgdXNlcm5hbWUsIHVwbG9h"
        "ZF9ieXRlcywgZG93bmxvYWRfYnl0ZXMgfSA9IHJlcS5ib2R5OwogICAgaWYgKCF1c2VybmFtZSkg"
        "cmV0dXJuIHJlcy5zdGF0dXMoNDAwKS5qc29uKHsgZXJyb3I6ICd1c2VybmFtZSByZXF1aXMnIH0p"
        "OwogICAgY29uc3QgdXAgICA9IHBhcnNlSW50KHVwbG9hZF9ieXRlcykgICB8fCAwOwogICAgY29u"
        "c3QgZG93biA9IHBhcnNlSW50KGRvd25sb2FkX2J5dGVzKSB8fCAwOwogICAgY29uc3QgW1tjXV0g"
        "PSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUIGlkLCByZXNlbGxlcl9pZCBGUk9NIGNsaWVudHMgV0hF"
        "UkUgdXNlcm5hbWU9PycsIFt1c2VybmFtZV0pOwogICAgaWYgKCFjKSByZXR1cm4gcmVzLnN0YXR1"
        "cyg0MDQpLmpzb24oeyBlcnJvcjogJ0NsaWVudCBpbnRyb3V2YWJsZScgfSk7CiAgICBjb25zdCBb"
        "W2V4XV0gPSBhd2FpdCBkYi5xdWVyeSgnU0VMRUNUIGlkIEZST00gdXNhZ2Vfc3RhdHMgV0hFUkUg"
        "Y2xpZW50X2lkPT8gTElNSVQgMScsIFtjLmlkXSkuY2F0Y2goKCkgPT4gW1tudWxsXV0pOwogICAg"
        "aWYgKGV4KSB7CiAgICAgIGF3YWl0IGRiLnF1ZXJ5KCdVUERBVEUgdXNhZ2Vfc3RhdHMgU0VUIHVw"
        "bG9hZF9ieXRlcz0/LCBkb3dubG9hZF9ieXRlcz0/LCByZWNvcmRlZF9hdD1OT1coKSBXSEVSRSBp"
        "ZD0/JywgW3VwLCBkb3duLCBleC5pZF0pOwogICAgfSBlbHNlIHsKICAgICAgYXdhaXQgZGIucXVl"
        "cnkoJ0lOU0VSVCBJTlRPIHVzYWdlX3N0YXRzIChjbGllbnRfaWQsIHJlc2VsbGVyX2lkLCB1cGxv"
        "YWRfYnl0ZXMsIGRvd25sb2FkX2J5dGVzKSBWQUxVRVMgKD8sPyw/LD8pJywgW2MuaWQsIGMucmVz"
        "ZWxsZXJfaWQgfHwgbnVsbCwgdXAsIGRvd25dKTsKICAgIH0KICAgIGlmICh1cCA+IDAgfHwgZG93"
        "biA+IDApIHsKICAgICAgY29uc3QgZCA9IG5ldyBEYXRlKCk7CiAgICAgIGF3YWl0IGRiLnF1ZXJ5"
        "KAogICAgICAgICdJTlNFUlQgSU5UTyBtb250aGx5X3RvdGFscyAoeWVhcixtb250aCx0b3RhbF91"
        "cGxvYWQsdG90YWxfZG93bmxvYWQpIFZBTFVFUyAoPyw/LD8sPykgT04gRFVQTElDQVRFIEtFWSBV"
        "UERBVEUgdG90YWxfdXBsb2FkPXRvdGFsX3VwbG9hZCtWQUxVRVModG90YWxfdXBsb2FkKSwgdG90"
        "YWxfZG93bmxvYWQ9dG90YWxfZG93bmxvYWQrVkFMVUVTKHRvdGFsX2Rvd25sb2FkKScsCiAgICAg"
        "ICAgW2QuZ2V0RnVsbFllYXIoKSwgZC5nZXRNb250aCgpKzEsIHVwLCBkb3duXQogICAgICApOwog"
        "ICAgfQogICAgcmVzLmpzb24oeyBvazogdHJ1ZSB9KTsKICB9IGNhdGNoIChlKSB7IHJlcy5zdGF0"
        "dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgc2VydmV1cicgfSk7IH0KfSk7CgovLyA9PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0K"
        "Ly8gU1BBIFJPVVRJTkcg4oCUIGF2ZWMgaW5qZWN0aW9uIG5vbmNlIENTUAovLyA9PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KY29uc3Qg"
        "aHRtbENhY2hlID0ge307CmZ1bmN0aW9uIHNlcnZlSFRNTChmaWxlUGF0aCwgcmVxLCByZXMpIHsK"
        "ICB0cnkgewogICAgaWYgKCFmcy5leGlzdHNTeW5jKGZpbGVQYXRoKSkgcmV0dXJuIHJlcy5zdGF0"
        "dXMoNDA0KS5zZW5kKCdGaWNoaWVyIGludHJvdXZhYmxlJyk7CiAgICBpZiAoIWh0bWxDYWNoZVtm"
        "aWxlUGF0aF0pIGh0bWxDYWNoZVtmaWxlUGF0aF0gPSBmcy5yZWFkRmlsZVN5bmMoZmlsZVBhdGgs"
        "ICd1dGY4Jyk7CiAgICBsZXQgaHRtbCA9IGh0bWxDYWNoZVtmaWxlUGF0aF07CiAgICBpZiAocmVx"
        "Lm5vbmNlKSBodG1sID0gaHRtbC5yZXBsYWNlKC9fX05PTkNFX18vZywgcmVxLm5vbmNlKTsKICAg"
        "IHJlcy50eXBlKCdodG1sJykuc2VuZChodG1sKTsKICB9IGNhdGNoIChlKSB7CiAgICByZXMuc3Rh"
        "dHVzKDUwMCkuc2VuZCgnRXJyZXVyIHNlcnZldXInKTsKICB9Cn0KYXBwLmdldCgnL2FkbWluKics"
        "ICAgIChyZXEsIHJlcykgPT4gc2VydmVIVE1MKHBhdGguam9pbihGUk9OVEVORCwgJ2FkbWluL2lu"
        "ZGV4Lmh0bWwnKSwgcmVxLCByZXMpKTsKYXBwLmdldCgnL3Jlc2VsbGVyKicsIChyZXEsIHJlcykg"
        "PT4gc2VydmVIVE1MKHBhdGguam9pbihGUk9OVEVORCwgJ3Jlc2VsbGVyL2luZGV4Lmh0bWwnKSwg"
        "cmVxLCByZXMpKTsKYXBwLmdldCgnKicsICAgICAgICAgIChyZXEsIHJlcykgPT4gc2VydmVIVE1M"
        "KHBhdGguam9pbihGUk9OVEVORCwgJ2luZGV4Lmh0bWwnKSwgcmVxLCByZXMpKTsKCmFwcC51c2Uo"
        "KGVyciwgcmVxLCByZXMsIG5leHQpID0+IHsKICBjb25zb2xlLmVycm9yKCdbRVJST1JdJywgZXJy"
        "Lm1lc3NhZ2UpOwogIHJlcy5zdGF0dXMoNTAwKS5qc29uKHsgZXJyb3I6ICdFcnJldXIgaW50ZXJu"
        "ZSBkdSBzZXJ2ZXVyJyB9KTsKfSk7Cgpwcm9jZXNzLm9uKCd1bmNhdWdodEV4Y2VwdGlvbicsICBl"
        "ID0+IGNvbnNvbGUuZXJyb3IoJ1tVTkNBVUdIVF0nLCBlLm1lc3NhZ2UpKTsKcHJvY2Vzcy5vbign"
        "dW5oYW5kbGVkUmVqZWN0aW9uJywgZSA9PiBjb25zb2xlLmVycm9yKCdbVU5IQU5ETEVEXScsIGUp"
        "KTsKCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PQovLyBDUk9OIEpPQlMKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CmZ1bmN0aW9uIHN0YXJ0Q3JvbigpIHsKICAv"
        "LyDilIDilIAgSGVhbHRoIGNoZWNrIERCIHRvdXRlcyBsZXMgMzBzIChyZWNvbm5leGlvbiBhdXRv"
        "IHNpIE15U1FMIGNyYXNoKSDilIDilIAKICBzZXRJbnRlcnZhbChhc3luYyAoKSA9PiB7CiAgICBp"
        "ZiAoZGIpIGF3YWl0IGRiSGVhbHRoQ2hlY2soKTsKICB9LCAzMDAwMCk7CgogIC8vIOKUgOKUgCBT"
        "eW5jIHJlZ2xlcyBuZnRhYmxlcyBTU0ggdG91dGVzIGxlcyAxMCBtaW4gKHJlY3VwZXJhdGlvbiBh"
        "cHJlcyByZWJvb3QpIOKUgOKUgAogIHNldEludGVydmFsKGFzeW5jICgpID0+IHsKICAgIGlmIChk"
        "YikgYXdhaXQgc3luY0FsbFNzaFJ1bGVzKCk7CiAgfSwgNjAwMDAwKTsKCiAgY3Jvbi5zY2hlZHVs"
        "ZSgnKi81ICogKiAqIConLCBhc3luYyAoKSA9PiB7IC8vIHRvdXRlcyBsZXMgNSBtaW4gcG91ciBi"
        "bG9jYWdlIHJhcGlkZQogICAgY29uc3Qgb2sgPSBkYiA/IGF3YWl0IGRiSGVhbHRoQ2hlY2soKSA6"
        "IGZhbHNlOwogICAgaWYgKCFvaykgcmV0dXJuOwogICAgdHJ5IHsKICAgICAgY29uc3QgW2V4cGly"
        "ZWRSZXNlbGxlcnNdID0gYXdhaXQgZGIucXVlcnkoJ1NFTEVDVCBpZCwgdXNlcm5hbWUgRlJPTSBy"
        "ZXNlbGxlcnMgV0hFUkUgZXhwaXJlc19hdCA8IE5PVygpJyk7CiAgICAgIGZvciAoY29uc3QgciBv"
        "ZiBleHBpcmVkUmVzZWxsZXJzKSB7CiAgICAgICAgY29uc29sZS5sb2coYFtDUk9OXSBSZXZlbmRl"
        "dXIgZXhwaXLDqTogJHtyLnVzZXJuYW1lfSAoIyR7ci5pZH0pIOKAlCBuZXR0b3lhZ2UuLi5gKTsK"
        "ICAgICAgICBhd2FpdCBjbGVhbnVwUmVzZWxsZXIoci5pZCk7CiAgICAgICAgYXdhaXQgZGIucXVl"
        "cnkoJ0RFTEVURSBGUk9NIHJlc2VsbGVycyBXSEVSRSBpZD0/JywgW3IuaWRdKTsKICAgICAgICBh"
        "d2FpdCBkYi5xdWVyeSgiSU5TRVJUIElOVE8gYWN0aXZpdHlfbG9ncyAoYWN0b3JfdHlwZSxhY3Rv"
        "cl9pZCxhY3Rpb24sdGFyZ2V0X3R5cGUsdGFyZ2V0X2lkLGRldGFpbHMpIFZBTFVFUyAoJ2FkbWlu"
        "JywwLCdBVVRPX0VYUElSRV9SRVNFTExFUicsJ3Jlc2VsbGVyJyw/LD8pIiwgW3IuaWQsIEpTT04u"
        "c3RyaW5naWZ5KHt1c2VybmFtZTpyLnVzZXJuYW1lLHJlYXNvbjonRXhwaXJhdGlvbiBhdXRvbWF0"
        "aXF1ZSd9KV0pOwogICAgICB9CiAgICAgIGlmIChleHBpcmVkUmVzZWxsZXJzLmxlbmd0aCkgY29u"
        "c29sZS5sb2coYFtDUk9OXSAke2V4cGlyZWRSZXNlbGxlcnMubGVuZ3RofSByZXZlbmRldXIocykg"
        "ZXhwaXLDqShzKSBzdXBwcmltw6lzYCk7CgogICAgICBjb25zdCBbZXhwQ2xpZW50c10gPSBhd2Fp"
        "dCBkYi5xdWVyeSgnU0VMRUNUICogRlJPTSBjbGllbnRzIFdIRVJFIGV4cGlyZXNfYXQgPCBOT1co"
        "KSBBTkQgaXNfYWN0aXZlPTEnKTsKICAgICAgZm9yIChjb25zdCBjIG9mIGV4cENsaWVudHMpIHsK"
        "ICAgICAgICBhd2FpdCByZW1vdmVUdW5uZWwoYyk7CiAgICAgICAgYXdhaXQgZGIucXVlcnkoJ1VQ"
        "REFURSBjbGllbnRzIFNFVCBpc19hY3RpdmU9MCBXSEVSRSBpZD0/JywgW2MuaWRdKTsKICAgICAg"
        "fQogICAgICBpZiAoZXhwQ2xpZW50cy5sZW5ndGgpIGNvbnNvbGUubG9nKGBbQ1JPTl0gJHtleHBD"
        "bGllbnRzLmxlbmd0aH0gY2xpZW50KHMpIGV4cGlyw6kocykgZMOpc2FjdGl2w6lzYCk7CgogICAg"
        "ICBjb25zdCBbY2xpZW50c1dpdGhRdW90YV0gPSBhd2FpdCBkYi5xdWVyeShgCiAgICAgICAgU0VM"
        "RUNUIGMuaWQsIGMudXNlcm5hbWUsIGMudHVubmVsX3R5cGUsIGMudXVpZCwgYy5wYXNzd29yZCwg"
        "Yy5leHBpcmVzX2F0LAogICAgICAgICAgICAgICBjLmRhdGFfbGltaXRfZ2IsIGMucXVvdGFfYmxv"
        "Y2tlZCwgYy5pc19hY3RpdmUsCiAgICAgICAgICAgICAgIENPQUxFU0NFKFNVTSh1LnVwbG9hZF9i"
        "eXRlcyt1LmRvd25sb2FkX2J5dGVzKSwwKSBhcyB0b3RhbF9ieXRlcwogICAgICAgIEZST00gY2xp"
        "ZW50cyBjIExFRlQgSk9JTiB1c2FnZV9zdGF0cyB1IE9OIHUuY2xpZW50X2lkPWMuaWQKICAgICAg"
        "ICBXSEVSRSBjLmRhdGFfbGltaXRfZ2I+MCBBTkQgYy5pc19hY3RpdmU9MSBHUk9VUCBCWSBjLmlk"
        "YCk7CiAgICAgIGZvciAoY29uc3QgYyBvZiBjbGllbnRzV2l0aFF1b3RhKSB7CiAgICAgICAgY29u"
        "c3QgdXNlZEdiICA9IGMudG90YWxfYnl0ZXMgLyAoMTAyNCoxMDI0KjEwMjQpOwogICAgICAgIGNv"
        "bnN0IGxpbWl0R2IgPSBwYXJzZUZsb2F0KGMuZGF0YV9saW1pdF9nYik7CiAgICAgICAgaWYgKHVz"
        "ZWRHYiA+PSBsaW1pdEdiICYmICFjLnF1b3RhX2Jsb2NrZWQpIHsKICAgICAgICAgIGF3YWl0IGJs"
        "b2NrVHVubmVsKGMpOwogICAgICAgICAgYXdhaXQgZGIucXVlcnkoJ1VQREFURSBjbGllbnRzIFNF"
        "VCBxdW90YV9ibG9ja2VkPTEsIGlzX2FjdGl2ZT0wIFdIRVJFIGlkPT8nLCBbYy5pZF0pOwogICAg"
        "ICAgICAgY29uc29sZS5sb2coYFtDUk9OXSBRdW90YSBkw6lwYXNzw6kg4oaSIGJsb3F1w6k6ICR7"
        "Yy51c2VybmFtZX0gKCR7dXNlZEdiLnRvRml4ZWQoMil9R0IvJHtsaW1pdEdifUdCKWApOwogICAg"
        "ICAgIH0KICAgICAgfQoKICAgICAgLy8g4pSA4pSAIFF1b3RhIHJldmVuZGV1ciDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIAKICAgICAgLy8gUmVxdcOqdGUgOiByZXZlbmRldXJzIGRv"
        "bnQgbGUgcXVvdGEgZXN0IGTDqXBhc3PDqSBFVCBwYXMgZW5jb3JlIGJsb3F1w6lzCiAgICAgIGNv"
        "bnN0IFtyZXNlbGxlcnNXaXRoUXVvdGFdID0gYXdhaXQgZGIucXVlcnkoYAogICAgICAgIFNFTEVD"
        "VCByLmlkLCByLnVzZXJuYW1lLCByLmRhdGFfbGltaXRfZ2IsCiAgICAgICAgICAgICAgIENPQUxF"
        "U0NFKFNVTSh1LnVwbG9hZF9ieXRlcyt1LmRvd25sb2FkX2J5dGVzKSwwKSBhcyB0b3RhbF9ieXRl"
        "cwogICAgICAgIEZST00gcmVzZWxsZXJzIHIgTEVGVCBKT0lOIHVzYWdlX3N0YXRzIHUgT04gdS5y"
        "ZXNlbGxlcl9pZD1yLmlkCiAgICAgICAgV0hFUkUgci5kYXRhX2xpbWl0X2diPjAgQU5EIHIuaXNf"
        "YWN0aXZlPTEgQU5EIHIucXVvdGFfYmxvY2tlZD0wIEdST1VQIEJZIHIuaWQKICAgICAgICBIQVZJ"
        "TkcgdG90YWxfYnl0ZXMgPj0gKHIuZGF0YV9saW1pdF9nYiAqIDEwNzM3NDE4MjQpYCk7CiAgICAg"
        "IGZvciAoY29uc3QgciBvZiByZXNlbGxlcnNXaXRoUXVvdGEpIHsKICAgICAgICBjb25zdCB1c2Vk"
        "R2IgID0gci50b3RhbF9ieXRlcyAvICgxMDI0KjEwMjQqMTAyNCk7CiAgICAgICAgY29uc3QgbGlt"
        "aXRHYiA9IHBhcnNlRmxvYXQoci5kYXRhX2xpbWl0X2diKTsKICAgICAgICBjb25zb2xlLmxvZyhg"
        "W0NST05dIFF1b3RhIHJldmVuZGV1ciBkw6lwYXNzw6k6ICR7ci51c2VybmFtZX0gKCR7dXNlZEdi"
        "LnRvRml4ZWQoMil9R0IvJHtsaW1pdEdifUdCKSDigJQgYmxvY2FnZSBpbW3DqWRpYXQuLi5gKTsK"
        "CiAgICAgICAgLy8gMS4gQmxvcXVlciBUT1VTIGxlcyBjbGllbnRzIGFjdGlmcyBkdSByZXZlbmRl"
        "dXIgKHJldGlyZSBkZSBYcmF5L1NTSC9ldGMuKQogICAgICAgIGNvbnN0IFtyQ2xpZW50c10gPSBh"
        "d2FpdCBkYi5xdWVyeSgnU0VMRUNUICogRlJPTSBjbGllbnRzIFdIRVJFIHJlc2VsbGVyX2lkPT8g"
        "QU5EIGlzX2FjdGl2ZT0xJywgW3IuaWRdKTsKICAgICAgICBmb3IgKGNvbnN0IGMgb2YgckNsaWVu"
        "dHMpIHsKICAgICAgICAgIGF3YWl0IGJsb2NrVHVubmVsKGMpOwogICAgICAgICAgYXdhaXQgZGIu"
        "cXVlcnkoJ1VQREFURSBjbGllbnRzIFNFVCBxdW90YV9ibG9ja2VkPTEsIGlzX2FjdGl2ZT0wIFdI"
        "RVJFIGlkPT8nLCBbYy5pZF0pOwogICAgICAgIH0KCiAgICAgICAgLy8gMi4gTWFycXVlciBsZSBy"
        "ZXZlbmRldXIgbHVpLW3Dqm1lIGNvbW1lIHF1b3RhX2Jsb2NrZWQgKGJsb3F1ZSBsYSBjcsOpYXRp"
        "b24gZGUgbm91dmVhdXggY2xpZW50cykKICAgICAgICBhd2FpdCBkYi5xdWVyeSgnVVBEQVRFIHJl"
        "c2VsbGVycyBTRVQgcXVvdGFfYmxvY2tlZD0xIFdIRVJFIGlkPT8nLCBbci5pZF0pOwoKICAgICAg"
        "ICBhd2FpdCBsb2coJ2FkbWluJywgMCwgJ1FVT1RBX0JMT0NLX1JFU0VMTEVSJywgJ3Jlc2VsbGVy"
        "Jywgci5pZCwgewogICAgICAgICAgdXNlcm5hbWU6IHIudXNlcm5hbWUsCiAgICAgICAgICB1c2Vk"
        "X2diOiB1c2VkR2IudG9GaXhlZCgzKSwKICAgICAgICAgIGxpbWl0X2diOiBsaW1pdEdiLAogICAg"
        "ICAgICAgY2xpZW50c19ibG9ja2VkOiByQ2xpZW50cy5sZW5ndGgKICAgICAgICB9LCBudWxsKTsK"
        "ICAgICAgICBjb25zb2xlLmxvZyhgW0NST05dIFJldmVuZGV1ciAke3IudXNlcm5hbWV9IGJsb3F1"
        "w6kg4oCUICR7ckNsaWVudHMubGVuZ3RofSBjbGllbnQocykgY291cMOpKHMpYCk7CiAgICAgIH0K"
        "ICAgIH0gY2F0Y2ggKGUpIHsgY29uc29sZS5lcnJvcignW0NST05dIGVycmV1cjonLCBlLm1lc3Nh"
        "Z2UpOyB9CiAgfSk7CgogIGNyb24uc2NoZWR1bGUoJzAgMCAqICogKicsIGFzeW5jICgpID0+IHsK"
        "ICAgIGlmICghZGIpIHJldHVybjsKICAgIHRyeSB7IGF3YWl0IGRiLnF1ZXJ5KCJERUxFVEUgRlJP"
        "TSBsb2dpbl9hdHRlbXB0cyBXSEVSRSBsYXN0X2F0dGVtcHQgPCBEQVRFX1NVQihOT1coKSwgSU5U"
        "RVJWQUwgMSBEQVkpIik7IH0gY2F0Y2gge30KICB9KTsKCiAgLy8gTm91dmVhdSBtb2lzIDogdW4g"
        "bm91dmVhdSB0b3RhbCBtZW5zdWVsIGNvbW1lbmNlIMOgIDAgKGxlcyBhbmNpZW5zIHJlc3RlbnQg"
        "YXJjaGl2w6lzKQogIGNyb24uc2NoZWR1bGUoJzUgMCAxICogKicsIGFzeW5jICgpID0+IHsKICAg"
        "IGlmICghZGIpIHJldHVybjsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGQgPSBuZXcgRGF0ZSgpOwog"
        "ICAgICBhd2FpdCBkYi5xdWVyeSgKICAgICAgICAnSU5TRVJUIElOVE8gbW9udGhseV90b3RhbHMg"
        "KHllYXIsbW9udGgsdG90YWxfdXBsb2FkLHRvdGFsX2Rvd25sb2FkKSBWQUxVRVMgKD8sPywwLDAp"
        "IE9OIERVUExJQ0FURSBLRVkgVVBEQVRFIHRvdGFsX3VwbG9hZD0wLCB0b3RhbF9kb3dubG9hZD0w"
        "JywKICAgICAgICBbZC5nZXRGdWxsWWVhcigpLCBkLmdldE1vbnRoKCkrMV0KICAgICAgKTsKICAg"
        "ICAgY29uc29sZS5sb2coJ1tDUk9OXSBOb3V2ZWF1IG1vaXMg4oCUIHRvdGFsIG1lbnN1ZWwgcsOp"
        "aW5pdGlhbGlzw6knKTsKICAgIH0gY2F0Y2goZSkgeyBjb25zb2xlLmVycm9yKCdbQ1JPTl0gRXJy"
        "ZXVyIHJlc2V0IG1lbnN1ZWw6JywgZS5tZXNzYWdlKTsgfQogIH0pOwoKICBjb25zb2xlLmxvZygn"
        "W0NST05dIEpvYnMgZMOpbWFycsOpcyAodsOpcmlmIHF1b3RhICsgZXhwaXJhdGlvbiB0b3V0ZXMg"
        "bGVzIGhldXJlcyknKTsKfQoKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIETDiU1BUlJBR0UKLy8gPT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CmFzeW5jIGZ1bmN0"
        "aW9uIHN0YXJ0KCkgewogIGNvbnN0IFBPUlQgPSBwYXJzZUludChwcm9jZXNzLmVudi5QT1JUIHx8"
        "ICczMDAwJyk7CiAgbGV0IGNvbm5lY3RlZCA9IGZhbHNlOwogIGZvciAobGV0IGkgPSAxOyBpIDw9"
        "IDM7IGkrKykgewogICAgY29uc29sZS5sb2coYFtEQl0gVGVudGF0aXZlIGRlIGNvbm5leGlvbiAk"
        "e2l9LzMuLi5gKTsKICAgIGNvbm5lY3RlZCA9IGF3YWl0IGluaXREQigpOwogICAgaWYgKGNvbm5l"
        "Y3RlZCkgYnJlYWs7CiAgICBpZiAoaSA8IDMpIGF3YWl0IG5ldyBQcm9taXNlKHIgPT4gc2V0VGlt"
        "ZW91dChyLCAzMDAwKSk7CiAgfQogIGlmICghY29ubmVjdGVkKSB7CiAgICBjb25zb2xlLmVycm9y"
        "KCdbRkFUQUxdIEltcG9zc2libGUgZGUgc2UgY29ubmVjdGVyIMOgIE15U1FMIGFwcsOocyAzIHRl"
        "bnRhdGl2ZXMuJyk7CiAgICBjb25zb2xlLmVycm9yKCdbRkFUQUxdIExlIHNlcnZldXIgZMOpbWFy"
        "cmUgcXVhbmQgbcOqbWUg4oCUIGxlcyByb3V0ZXMgL2FwaSByZW52ZXJyb250IDUwMycpOwogIH0K"
        "ICBhd2FpdCBlbnN1cmVLaWdobXVUYWJsZSgpLmNhdGNoKGUgPT4gY29uc29sZS53YXJuKCdbU1NI"
        "LVJVTEVTXSBuZnRhYmxlcyBub24gZGlzcG9uaWJsZTonLCBlLm1lc3NhZ2UpKTsKICBhcHAubGlz"
        "dGVuKFBPUlQsICcxMjcuMC4wLjEnLCAoKSA9PiB7CiAgICBjb25zb2xlLmxvZygnJyk7CiAgICBj"
        "b25zb2xlLmxvZygn4pWU4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ"
        "4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ"
        "4pWQ4pWQ4pWQ4pWQ4pWQ4pWXJyk7CiAgICBjb25zb2xlLmxvZyhg4pWRICAgS0lHSE1VIFBBTkVM"
        "IHYyIOKAlCBwb3J0ICR7UE9SVH0gICAgICAg4pWRYCk7CiAgICBjb25zb2xlLmxvZygn4pWa4pWQ"
        "4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ"
        "4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWQ4pWd"
        "Jyk7CiAgICBjb25zb2xlLmxvZyhgICDihpIgaHR0cDovLzAuMC4wLjA6JHtQT1JUfS9hZG1pbmAp"
        "OwogICAgY29uc29sZS5sb2coYCAg4oaSIGh0dHA6Ly8wLjAuMC4wOiR7UE9SVH0vcmVzZWxsZXJg"
        "KTsKICAgIGNvbnNvbGUubG9nKGAgIERCOiAke2Nvbm5lY3RlZCA/ICdjb25uZWN0w6llIOKckycg"
        "OiAnRVJSRVVSIOKclyd9YCk7CiAgICBjb25zb2xlLmxvZygnJyk7CiAgfSk7CiAgaWYgKGNvbm5l"
        "Y3RlZCkgewogICAgYXdhaXQgc3luY0FsbFNzaFJ1bGVzKCk7CiAgICBhd2FpdCByZXN5bmNWMnJh"
        "eUNsaWVudHMoKS5jYXRjaChlID0+IGNvbnNvbGUuZXJyb3IoJ1tWMlJBWS1SRVNZTkNdIEVycmV1"
        "ciBkw6ltYXJyYWdlOicsIGUubWVzc2FnZSkpOwogICAgYXdhaXQgbWlncmF0ZUNsaWVudFBhc3N3"
        "b3JkcygpLmNhdGNoKGUgPT4gY29uc29sZS5lcnJvcignW0NSWVBUT10gbWlncmF0aW9uIGTDqW1h"
        "cnJhZ2U6JywgZS5tZXNzYWdlKSk7CiAgICBhd2FpdCByZXN5bmNLaWdobXVNZXRhKCkuY2F0Y2go"
        "ZSA9PiBjb25zb2xlLmVycm9yKCdbTUVUQV0gRXJyZXVyIHJlc3luYyBkw6ltYXJyYWdlOicsIGUu"
        "bWVzc2FnZSkpOwogICAgYXdhaXQgaW1wb3J0S2lnaG11TWV0YXNUb0RiKCkuY2F0Y2goZSA9PiBj"
        "b25zb2xlLmVycm9yKCdbTUVUQS1JTVBPUlRdIEVycmV1ciBpbXBvcnQgbcOpdGE6JywgZS5tZXNz"
        "YWdlKSk7CiAgICBzdGFydENyb24oKTsKICB9Cn0KCnN0YXJ0KCkuY2F0Y2goZSA9PiB7CiAgY29u"
        "c29sZS5lcnJvcignW0ZBVEFMXSBFcnJldXIgZMOpbWFycmFnZTonLCBlLm1lc3NhZ2UpOwogIHBy"
        "b2Nlc3MuZXhpdCgxKTsKfSk7Cg=="
    )},
    'admin.html': {"sha256": "ed3767b499584762eb9b7ef8886d26a6c904b1a4583a4083528cc7792b7724dc", "size": 97240, "b64": (
        "PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImZyIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9IlVU"
        "Ri04Ij4KPG1ldGEgbmFtZT0idmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCxp"
        "bml0aWFsLXNjYWxlPTEuMCI+Cjx0aXRsZT5WUFMtUFJPIOKAlCBBZG1pbjwvdGl0bGU+CjxsaW5r"
        "IGhyZWY9Imh0dHBzOi8vZm9udHMuZ29vZ2xlYXBpcy5jb20vY3NzMj9mYW1pbHk9SW50ZXI6d2do"
        "dEA0MDA7NTAwOzYwMDs3MDAmZmFtaWx5PUpldEJyYWlucytNb25vOndnaHRANDAwOzUwMDs3MDAm"
        "ZGlzcGxheT1zd2FwIiByZWw9InN0eWxlc2hlZXQiPgo8c3R5bGU+Cjpyb290ey0tYmc6IzA1MDUw"
        "NTstLXN1cmZhY2U6IzBiMGIwYjstLWNhcmQ6IzE2MTYxNjstLWNhcmQyOiMxZTFlMWU7LS1ib3Jk"
        "ZXI6cmdiYSgwLDIwMCwyNTUsLjEyKTstLWJvcmRlckI6cmdiYSgwLDIwMCwyNTUsLjM1KTstLWN5"
        "YW46IzAwYzhmZjstLWN5YW5EOnJnYmEoMCwyMDAsMjU1LC4xNSk7LS1wdXJwbGU6IzAwZTY1MDst"
        "LXB1cnBsZUQ6cmdiYSgwLDIzMCw4MCwuMTUpOy0tZ3JlZW46IzAwZTY1MDstLWdyZWVuRDpyZ2Jh"
        "KDAsMjMwLDgwLC4xNSk7LS1yZWQ6I2ZmNDY0NjstLXJlZEQ6cmdiYSgyNTUsNzAsNzAsLjE1KTst"
        "LXllbGxvdzojZmZjNDAwOy0teWVsbG93RDpyZ2JhKDI1NSwxOTYsMCwuMTUpOy0tdGV4dDojZWJl"
        "YmViOy0tZGltOiM4MjgyOGM7LS1tdXRlZDojODI4MjhjOy0tbW9ubzonSmV0QnJhaW5zIE1vbm8n"
        "LG1vbm9zcGFjZTstLXVpOidJbnRlcicsc2Fucy1zZXJpZjstLXI6NnB4Oy0tdHI6LjIycyBjdWJp"
        "Yy1iZXppZXIoLjQsMCwuMiwxKX0KKiwqOjpiZWZvcmUsKjo6YWZ0ZXJ7Ym94LXNpemluZzpib3Jk"
        "ZXItYm94O21hcmdpbjowO3BhZGRpbmc6MH0KYm9keXtiYWNrZ3JvdW5kOnZhcigtLWJnKTtjb2xv"
        "cjp2YXIoLS10ZXh0KTtmb250LWZhbWlseTp2YXIoLS11aSk7Zm9udC1zaXplOjE1cHg7bGluZS1o"
        "ZWlnaHQ6MS41O21pbi1oZWlnaHQ6MTAwdmg7b3ZlcmZsb3cteDpoaWRkZW59Ci5ncmlke3Bvc2l0"
        "aW9uOmZpeGVkO2luc2V0OjA7ei1pbmRleDowO3BvaW50ZXItZXZlbnRzOm5vbmU7YmFja2dyb3Vu"
        "ZC1pbWFnZTpsaW5lYXItZ3JhZGllbnQocmdiYSgwLDIwMCwyNTUsLjAyKSAxcHgsdHJhbnNwYXJl"
        "bnQgMXB4KSxsaW5lYXItZ3JhZGllbnQoOTBkZWcscmdiYSgwLDIwMCwyNTUsLjAyKSAxcHgsdHJh"
        "bnNwYXJlbnQgMXB4KTtiYWNrZ3JvdW5kLXNpemU6NTBweCA1MHB4fQovKiBMQVlPVVQgKi8KLmxh"
        "eW91dHtkaXNwbGF5OmZsZXg7bWluLWhlaWdodDoxMDB2aDtwb3NpdGlvbjpyZWxhdGl2ZTt6LWlu"
        "ZGV4OjF9Ci5zaWRlYmFye3dpZHRoOjIzNXB4O21pbi1oZWlnaHQ6MTAwdmg7YmFja2dyb3VuZDp2"
        "YXIoLS1zdXJmYWNlKTtib3JkZXItcmlnaHQ6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7ZGlzcGxh"
        "eTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtwb3NpdGlvbjpmaXhlZDt0b3A6MDtsZWZ0OjA7"
        "ei1pbmRleDoxMDA7dHJhbnNpdGlvbjp0cmFuc2Zvcm0gdmFyKC0tdHIpfQoucy1sb2dve3BhZGRp"
        "bmc6MS4yNXJlbSAxLjVyZW07Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tYm9yZGVyKX0K"
        "LnMtbG9nbyAubHR7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjEuMTVyZW07bGV0"
        "dGVyLXNwYWNpbmc6LjI1ZW07YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHZhcigt"
        "LWN5YW4pLHZhcigtLXB1cnBsZSkpOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7LXdlYmtp"
        "dC10ZXh0LWZpbGwtY29sb3I6dHJhbnNwYXJlbnQ7YmFja2dyb3VuZC1jbGlwOnRleHQ7dGV4dC10"
        "cmFuc2Zvcm06dXBwZXJjYXNlfQoucy1sb2dvIC5sc3tmb250LXNpemU6LjYycmVtO2NvbG9yOnZh"
        "cigtLW11dGVkKTtsZXR0ZXItc3BhY2luZzouM2VtO3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtt"
        "YXJnaW4tdG9wOjJweH0KLnMtbmF2e2ZsZXg6MTtwYWRkaW5nOi43NXJlbSAwO292ZXJmbG93LXk6"
        "YXV0b30KLnMtc2Vje3BhZGRpbmc6LjVyZW0gMXJlbSAuMnJlbTtmb250LXNpemU6LjYycmVtO2xl"
        "dHRlci1zcGFjaW5nOi4zZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2NvbG9yOnZhcigtLW11"
        "dGVkKX0KLm5hdntkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDouNjVyZW07cGFk"
        "ZGluZzouNnJlbSAxLjJyZW07Y3Vyc29yOnBvaW50ZXI7Y29sb3I6dmFyKC0tZGltKTtmb250LXNp"
        "emU6Ljg4cmVtO2ZvbnQtd2VpZ2h0OjUwMDt0cmFuc2l0aW9uOmFsbCB2YXIoLS10cik7Ym9yZGVy"
        "LWxlZnQ6MnB4IHNvbGlkIHRyYW5zcGFyZW50O3RleHQtZGVjb3JhdGlvbjpub25lfQoubmF2Omhv"
        "dmVye2NvbG9yOnZhcigtLXRleHQpO2JhY2tncm91bmQ6dmFyKC0tY3lhbkQpfQoubmF2LmFjdGl2"
        "ZXtjb2xvcjp2YXIoLS1jeWFuKTtiYWNrZ3JvdW5kOnZhcigtLWN5YW5EKTtib3JkZXItbGVmdC1j"
        "b2xvcjp2YXIoLS1jeWFuKX0KLm5hdiAuaWN7d2lkdGg6MThweDtmb250LXNpemU6Ljk1cmVtfQou"
        "cy1mb290e3BhZGRpbmc6LjlyZW0gMS4ycmVtO2JvcmRlci10b3A6MXB4IHNvbGlkIHZhcigtLWJv"
        "cmRlcil9Ci5zLXVzZXJ7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Y29sb3I6dmFyKC0tY3lhbik7"
        "Zm9udC1zaXplOi44OHJlbTttYXJnaW4tYm90dG9tOi4yNXJlbX0KLm1haW57bWFyZ2luLWxlZnQ6"
        "MjM1cHg7ZmxleDoxO2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47bWluLWhlaWdo"
        "dDoxMDB2aH0KLnRvcGJhcntoZWlnaHQ6NThweDtiYWNrZ3JvdW5kOnZhcigtLXN1cmZhY2UpO2Jv"
        "cmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7ZGlzcGxheTpmbGV4O2FsaWduLWl0"
        "ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtwYWRkaW5nOjAgMS4yNXJl"
        "bTtwb3NpdGlvbjpzdGlja3k7dG9wOjA7ei1pbmRleDo1MH0KLnRiLXRpdGxle2ZvbnQtZmFtaWx5"
        "OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZTouODJyZW07Y29sb3I6dmFyKC0tZGltKTtsZXR0ZXItc3Bh"
        "Y2luZzouMDhlbX0KLnRiLXRpdGxlIHNwYW57Y29sb3I6dmFyKC0tY3lhbil9Ci50Yi1hY3Rze2Rp"
        "c3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOi42NXJlbX0KLyogUEFHRVMgKi8KLnBh"
        "Z2V7cGFkZGluZzoxLjI1cmVtO2Rpc3BsYXk6bm9uZX0KLnBhZ2UuYWN0aXZle2Rpc3BsYXk6Ymxv"
        "Y2t9Ci5wdGl0bGV7Zm9udC1zaXplOjEuNHJlbTtmb250LXdlaWdodDo3MDA7bWFyZ2luLWJvdHRv"
        "bTouMnJlbTtsZXR0ZXItc3BhY2luZzouMDRlbX0KLnBzdWJ7Y29sb3I6dmFyKC0tZGltKTtmb250"
        "LXNpemU6LjgycmVtO21hcmdpbi1ib3R0b206MS4yNXJlbX0KLyogU1RBVFMgKi8KLnNncmlke2Rp"
        "c3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8tZml0LG1pbm1heCgx"
        "ODVweCwxZnIpKTtnYXA6Ljg3NXJlbTttYXJnaW4tYm90dG9tOjEuMjVyZW19Ci5zY2FyZHtiYWNr"
        "Z3JvdW5kOnZhcigtLWNhcmQpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXIt"
        "cmFkaXVzOnZhcigtLXIpO3BhZGRpbmc6MS4xcmVtO3Bvc2l0aW9uOnJlbGF0aXZlO292ZXJmbG93"
        "OmhpZGRlbjt0cmFuc2l0aW9uOmJvcmRlci1jb2xvciB2YXIoLS10cil9Ci5zY2FyZDo6YmVmb3Jl"
        "e2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7dG9wOjA7bGVmdDowO3JpZ2h0OjA7aGVpZ2h0"
        "OjJweDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZyx2YXIoLS1jeWFuKSx2YXIoLS1w"
        "dXJwbGUpKTtvcGFjaXR5OjA7dHJhbnNpdGlvbjpvcGFjaXR5IHZhcigtLXRyKX0KLnNjYXJkOmhv"
        "dmVye2JvcmRlci1jb2xvcjp2YXIoLS1ib3JkZXJCKX0uc2NhcmQ6aG92ZXI6OmJlZm9yZXtvcGFj"
        "aXR5OjF9Ci5zY2FyZC1sYmx7Zm9udC1zaXplOi42N3JlbTtsZXR0ZXItc3BhY2luZzouMmVtO3Rl"
        "eHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtjb2xvcjp2YXIoLS1tdXRlZCk7bWFyZ2luLWJvdHRvbTou"
        "NHJlbX0KLnNjYXJkLXZhbHtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MS42NXJl"
        "bX0KLnNjYXJkLWljb3twb3NpdGlvbjphYnNvbHV0ZTt0b3A6MXJlbTtyaWdodDoxcmVtO2ZvbnQt"
        "c2l6ZToxLjNyZW07b3BhY2l0eTouMjh9Ci5zY2FyZC5jIC5zY2FyZC12YWx7Y29sb3I6dmFyKC0t"
        "Y3lhbil9LnNjYXJkLmcgLnNjYXJkLXZhbHtjb2xvcjp2YXIoLS1ncmVlbil9LnNjYXJkLnAgLnNj"
        "YXJkLXZhbHtjb2xvcjojMDBlNjUwfS5zY2FyZC55IC5zY2FyZC12YWx7Y29sb3I6dmFyKC0teWVs"
        "bG93KX0KLyogQ0FSRCAqLwouY2FyZHtiYWNrZ3JvdW5kOnZhcigtLWNhcmQpO2JvcmRlcjoxcHgg"
        "c29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOnZhcigtLXIpO21hcmdpbi1ib3R0b206"
        "MS4yNXJlbX0KLmNoe2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250"
        "ZW50OnNwYWNlLWJldHdlZW47cGFkZGluZzouODc1cmVtIDEuMXJlbTtib3JkZXItYm90dG9tOjFw"
        "eCBzb2xpZCB2YXIoLS1ib3JkZXIpfQouY3R7Zm9udC1zaXplOi43OHJlbTtmb250LXdlaWdodDo2"
        "MDA7bGV0dGVyLXNwYWNpbmc6LjFlbTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Y29sb3I6dmFy"
        "KC0tZGltKX0KLmNie3BhZGRpbmc6MS4xcmVtfQovKiBUQUJMRSAqLwoudHd7b3ZlcmZsb3cteDph"
        "dXRvfQp0YWJsZXt3aWR0aDoxMDAlO2JvcmRlci1jb2xsYXBzZTpjb2xsYXBzZTtmb250LXNpemU6"
        "LjgzNXJlbX0KdGhlYWQgdGh7dGV4dC1hbGlnbjpsZWZ0O3BhZGRpbmc6LjU1cmVtIC45cmVtO2Zv"
        "bnQtc2l6ZTouNjdyZW07bGV0dGVyLXNwYWNpbmc6LjE1ZW07dGV4dC10cmFuc2Zvcm06dXBwZXJj"
        "YXNlO2NvbG9yOnZhcigtLW11dGVkKTtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1ib3Jk"
        "ZXIpO2JhY2tncm91bmQ6dmFyKC0tc3VyZmFjZSk7Zm9udC13ZWlnaHQ6NjAwfQp0Ym9keSB0cnti"
        "b3JkZXItYm90dG9tOjFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LC4wMyk7dHJhbnNpdGlvbjpi"
        "YWNrZ3JvdW5kIHZhcigtLXRyKX0KdGJvZHkgdHI6aG92ZXJ7YmFja2dyb3VuZDpyZ2JhKDAsMjAw"
        "LDI1NSwuMDMpfQp0Ym9keSB0ZHtwYWRkaW5nOi42NXJlbSAuOXJlbTtjb2xvcjp2YXIoLS1kaW0p"
        "O2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZTouOHJlbX0KdGQubm17Y29sb3I6dmFy"
        "KC0tdGV4dCk7Zm9udC1mYW1pbHk6dmFyKC0tdWkpO2ZvbnQtd2VpZ2h0OjYwMH0KLyogQkFER0Ug"
        "Ki8KLmJ7ZGlzcGxheTppbmxpbmUtYmxvY2s7cGFkZGluZzouMTJyZW0gLjU1cmVtO2JvcmRlci1y"
        "YWRpdXM6MTAwcHg7Zm9udC1zaXplOi42N3JlbTtmb250LXdlaWdodDo3MDA7bGV0dGVyLXNwYWNp"
        "bmc6LjA1ZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8p"
        "fQouYmd7YmFja2dyb3VuZDp2YXIoLS1ncmVlbkQpO2NvbG9yOnZhcigtLWdyZWVuKTtib3JkZXI6"
        "MXB4IHNvbGlkIHJnYmEoMCwyMzAsODAsLjMpfQouYnJ7YmFja2dyb3VuZDp2YXIoLS1yZWREKTtj"
        "b2xvcjp2YXIoLS1yZWQpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyNTUsNzAsNzAsLjMpfQouYmN7"
        "YmFja2dyb3VuZDp2YXIoLS1jeWFuRCk7Y29sb3I6dmFyKC0tY3lhbik7Ym9yZGVyOjFweCBzb2xp"
        "ZCByZ2JhKDAsMjAwLDI1NSwuMyl9Ci5ieXtiYWNrZ3JvdW5kOnZhcigtLXllbGxvd0QpO2NvbG9y"
        "OnZhcigtLXllbGxvdyk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDI1NSwxOTYsMCwuMyl9Ci5icHti"
        "YWNrZ3JvdW5kOnZhcigtLXB1cnBsZUQpO2NvbG9yOiMwMGU2NTA7Ym9yZGVyOjFweCBzb2xpZCBy"
        "Z2JhKDAsMjMwLDgwLC4zKX0KLyogQlROICovCi5idG57ZGlzcGxheTppbmxpbmUtZmxleDthbGln"
        "bi1pdGVtczpjZW50ZXI7Z2FwOi40NXJlbTtwYWRkaW5nOi40OHJlbSAxcmVtO2JvcmRlci1yYWRp"
        "dXM6dmFyKC0tcik7Zm9udC1mYW1pbHk6dmFyKC0tdWkpO2ZvbnQtc2l6ZTouODJyZW07Zm9udC13"
        "ZWlnaHQ6NjAwO2N1cnNvcjpwb2ludGVyO2JvcmRlcjoxcHggc29saWQgdHJhbnNwYXJlbnQ7dHJh"
        "bnNpdGlvbjphbGwgdmFyKC0tdHIpO3doaXRlLXNwYWNlOm5vd3JhcH0KLmJ0bjpkaXNhYmxlZHtv"
        "cGFjaXR5Oi41O2N1cnNvcjpub3QtYWxsb3dlZH0KLmJ0bi1je2JhY2tncm91bmQ6dmFyKC0tY3lh"
        "bkQpO2JvcmRlci1jb2xvcjpyZ2JhKDAsMjAwLDI1NSwuNCk7Y29sb3I6dmFyKC0tY3lhbil9LmJ0"
        "bi1jOmhvdmVyOm5vdCg6ZGlzYWJsZWQpe2JhY2tncm91bmQ6dmFyKC0tY3lhbik7Y29sb3I6dmFy"
        "KC0tYmcpfQouYnRuLXJ7YmFja2dyb3VuZDp2YXIoLS1yZWREKTtib3JkZXItY29sb3I6cmdiYSgy"
        "NTUsNzAsNzAsLjQpO2NvbG9yOnZhcigtLXJlZCl9LmJ0bi1yOmhvdmVyOm5vdCg6ZGlzYWJsZWQp"
        "e2JhY2tncm91bmQ6dmFyKC0tcmVkKTtjb2xvcjojZmZmfQouYnRuLWd7YmFja2dyb3VuZDp2YXIo"
        "LS1ncmVlbkQpO2JvcmRlci1jb2xvcjpyZ2JhKDAsMjMwLDgwLC40KTtjb2xvcjp2YXIoLS1ncmVl"
        "bil9LmJ0bi1nOmhvdmVyOm5vdCg6ZGlzYWJsZWQpe2JhY2tncm91bmQ6dmFyKC0tZ3JlZW4pO2Nv"
        "bG9yOiNmZmZ9Ci5idG4tcHtiYWNrZ3JvdW5kOnZhcigtLXB1cnBsZUQpO2JvcmRlci1jb2xvcjpy"
        "Z2JhKDAsMjMwLDgwLC40KTtjb2xvcjojMDBlNjUwfS5idG4tcDpob3Zlcjpub3QoOmRpc2FibGVk"
        "KXtiYWNrZ3JvdW5kOnZhcigtLXB1cnBsZSk7Y29sb3I6I2ZmZn0KLmJ0bi1naHtiYWNrZ3JvdW5k"
        "OnRyYW5zcGFyZW50O2JvcmRlci1jb2xvcjp2YXIoLS1ib3JkZXIpO2NvbG9yOnZhcigtLWRpbSl9"
        "LmJ0bi1naDpob3Zlcjpub3QoOmRpc2FibGVkKXtib3JkZXItY29sb3I6dmFyKC0tYm9yZGVyQik7"
        "Y29sb3I6dmFyKC0tdGV4dCl9Ci5idG4tc217cGFkZGluZzouMjhyZW0gLjY1cmVtO2ZvbnQtc2l6"
        "ZTouNzVyZW19Ci5idG4taWN7cGFkZGluZzouMzVyZW19Ci8qIEZPUk0gKi8KLmZncmlke2Rpc3Bs"
        "YXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8tZml0LG1pbm1heCgxOTBw"
        "eCwxZnIpKTtnYXA6Ljg3NXJlbX0KLmZne2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1"
        "bW47Z2FwOi4zcmVtfQouZmx7Zm9udC1zaXplOi42OHJlbTtsZXR0ZXItc3BhY2luZzouMTVlbTt0"
        "ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtd2VpZ2h0OjYw"
        "MH0KLmZje2JhY2tncm91bmQ6dmFyKC0tYmcpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVy"
        "KTtib3JkZXItcmFkaXVzOnZhcigtLXIpO3BhZGRpbmc6LjU1cmVtIC44cmVtO2NvbG9yOnZhcigt"
        "LXRleHQpO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZTouODJyZW07b3V0bGluZTpu"
        "b25lO3RyYW5zaXRpb246Ym9yZGVyLWNvbG9yIHZhcigtLXRyKTt3aWR0aDoxMDAlfQouZmM6Zm9j"
        "dXN7Ym9yZGVyLWNvbG9yOnZhcigtLWN5YW4pO2JveC1zaGFkb3c6MCAwIDAgMnB4IHJnYmEoMCwy"
        "MDAsMjU1LC4xKX0KLmZjOjpwbGFjZWhvbGRlcntjb2xvcjp2YXIoLS1tdXRlZCl9CnNlbGVjdC5m"
        "YyBvcHRpb257YmFja2dyb3VuZDp2YXIoLS1jYXJkKX0KLyogTU9EQUwgKi8KLm1ve3Bvc2l0aW9u"
        "OmZpeGVkO2luc2V0OjA7ei1pbmRleDoxMDAwO2JhY2tncm91bmQ6cmdiYSg1LDUsNSwuODIpO2Jh"
        "Y2tkcm9wLWZpbHRlcjpibHVyKDRweCk7ZGlzcGxheTpub25lO2FsaWduLWl0ZW1zOmNlbnRlcjtq"
        "dXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO3BhZGRpbmc6MXJlbX0KLm1vLm9wZW57ZGlzcGxheTpmbGV4"
        "fQoubW9kYWx7YmFja2dyb3VuZDp2YXIoLS1jYXJkKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJv"
        "cmRlckIpO2JvcmRlci1yYWRpdXM6dmFyKC0tcik7d2lkdGg6MTAwJTttYXgtd2lkdGg6NTAwcHg7"
        "Ym94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMjAwLDI1NSwuMSk7YW5pbWF0aW9uOm1JbiAuMjJz"
        "IGVhc2V9CkBrZXlmcmFtZXMgbUlue2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTp0cmFuc2xhdGVZ"
        "KC0xOHB4KSBzY2FsZSguOTcpfXRve29wYWNpdHk6MTt0cmFuc2Zvcm06bm9uZX19Ci5taHtkaXNw"
        "bGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVu"
        "O3BhZGRpbmc6MS4xcmVtIDEuMjVyZW07Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tYm9y"
        "ZGVyKX0KLm10e2ZvbnQtc2l6ZTouOTVyZW07Zm9udC13ZWlnaHQ6NzAwO2xldHRlci1zcGFjaW5n"
        "Oi4wNGVtfQoubWJ7cGFkZGluZzoxLjFyZW0gMS4yNXJlbX0KLm1me2Rpc3BsYXk6ZmxleDtqdXN0"
        "aWZ5LWNvbnRlbnQ6ZmxleC1lbmQ7Z2FwOi42NXJlbTtwYWRkaW5nOi44NzVyZW0gMS4yNXJlbTti"
        "b3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpfQovKiBQUk9HUkVTUyAqLwoucHJne2hl"
        "aWdodDo1cHg7YmFja2dyb3VuZDp2YXIoLS1iZyk7Ym9yZGVyLXJhZGl1czozcHg7b3ZlcmZsb3c6"
        "aGlkZGVufQoucHJnLWJ7aGVpZ2h0OjEwMCU7Ym9yZGVyLXJhZGl1czozcHg7YmFja2dyb3VuZDps"
        "aW5lYXItZ3JhZGllbnQoOTBkZWcsdmFyKC0tY3lhbiksdmFyKC0tcHVycGxlKSk7dHJhbnNpdGlv"
        "bjp3aWR0aCAuNXN9Ci5wcmctYi53YXJue2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVn"
        "LHZhcigtLXllbGxvdyksI2ZmYzQwMCl9Ci5wcmctYi5jcml0e2JhY2tncm91bmQ6bGluZWFyLWdy"
        "YWRpZW50KDkwZGVnLCNmZmM0MDAsdmFyKC0tcmVkKSk7YW5pbWF0aW9uOnB1bHNlLXEgLjhzIGVh"
        "c2UtaW4tb3V0IGluZmluaXRlIGFsdGVybmF0ZX0KQGtleWZyYW1lcyBwdWxzZS1xe2Zyb217b3Bh"
        "Y2l0eToxfXRve29wYWNpdHk6LjV9fQovKiBNT05JVE9SICovCi5tZ3JpZHtkaXNwbGF5OmdyaWQ7"
        "Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOnJlcGVhdChhdXRvLWZpdCxtaW5tYXgoMjQwcHgsMWZyKSk7"
        "Z2FwOjFyZW19Ci5taXtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDouNHJl"
        "bX0KLm1se2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbjtmb250LXNp"
        "emU6Ljc4cmVtfQoubWt7Y29sb3I6dmFyKC0tZGltKTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7"
        "bGV0dGVyLXNwYWNpbmc6LjFlbTtmb250LXNpemU6LjY4cmVtfQoubXZ7Y29sb3I6dmFyKC0tY3lh"
        "bik7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyl9Ci8qIFRPQVNUICovCi50Y3twb3NpdGlvbjpmaXhl"
        "ZDtib3R0b206MS4yNXJlbTtyaWdodDoxLjI1cmVtO3otaW5kZXg6OTk5OTtkaXNwbGF5OmZsZXg7"
        "ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDouNHJlbX0KLnRvYXN0e2JhY2tncm91bmQ6dmFyKC0t"
        "Y2FyZCk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6dmFyKC0t"
        "cik7cGFkZGluZzouNjVyZW0gLjlyZW07Zm9udC1zaXplOi44cmVtO21pbi13aWR0aDoyMzBweDtk"
        "aXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDouNDVyZW07YW5pbWF0aW9uOnRJbiAu"
        "MjVzO2JveC1zaGFkb3c6MCA0cHggMjBweCByZ2JhKDAsMCwwLC40KX0KQGtleWZyYW1lcyB0SW57"
        "ZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnRyYW5zbGF0ZVgoMTZweCl9dG97b3BhY2l0eToxfX0K"
        "LnRvYXN0LnN7Ym9yZGVyLWxlZnQ6M3B4IHNvbGlkIHZhcigtLWdyZWVuKX0udG9hc3QuZXtib3Jk"
        "ZXItbGVmdDozcHggc29saWQgdmFyKC0tcmVkKX0udG9hc3QuaXtib3JkZXItbGVmdDozcHggc29s"
        "aWQgdmFyKC0tY3lhbil9Ci8qIFRVTk5FTCBTRUxFQ1RPUiAqLwoudGdyaWR7ZGlzcGxheTpncmlk"
        "O2dyaWQtdGVtcGxhdGUtY29sdW1uczpyZXBlYXQoYXV0by1maWxsLG1pbm1heCgxNDVweCwxZnIp"
        "KTtnYXA6LjY1cmVtO21hcmdpbi1ib3R0b206Ljg3NXJlbX0KLnRjMntiYWNrZ3JvdW5kOnZhcigt"
        "LXN1cmZhY2UpO2JvcmRlcjoycHggc29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOnZh"
        "cigtLXIpO3BhZGRpbmc6LjlyZW0gLjY1cmVtO2N1cnNvcjpwb2ludGVyO3RleHQtYWxpZ246Y2Vu"
        "dGVyO3RyYW5zaXRpb246YWxsIHZhcigtLXRyKTt1c2VyLXNlbGVjdDpub25lfQoudGMyOmhvdmVy"
        "e2JvcmRlci1jb2xvcjp2YXIoLS1ib3JkZXJCKTtiYWNrZ3JvdW5kOnJnYmEoMCwyMDAsMjU1LC4w"
        "NCl9Ci50YzIuc2Vse2JvcmRlci1jb2xvcjp2YXIoLS1jeWFuKTtiYWNrZ3JvdW5kOnZhcigtLWN5"
        "YW5EKTtib3gtc2hhZG93OjAgMCAxNHB4IHJnYmEoMCwyMDAsMjU1LC4xMyl9Ci50YzIuc3NoLnNl"
        "bHtib3JkZXItY29sb3I6dmFyKC0tZ3JlZW4pO2JhY2tncm91bmQ6dmFyKC0tZ3JlZW5EKX0KLnRj"
        "Mi51ZHAuc2Vse2JvcmRlci1jb2xvcjp2YXIoLS1yZWQpO2JhY2tncm91bmQ6dmFyKC0tcmVkRCl9"
        "Ci50YzIudjIuc2Vse2JvcmRlci1jb2xvcjojMDBlNjUwO2JhY2tncm91bmQ6dmFyKC0tcHVycGxl"
        "RCl9Ci50Y2l7Zm9udC1zaXplOjEuNXJlbTttYXJnaW4tYm90dG9tOi4zcmVtO2NvbG9yOnZhcigt"
        "LW11dGVkKX0KLnRjMi5zZWwgLnRjaXtjb2xvcjp2YXIoLS1jeWFuKX0udGMyLnNzaC5zZWwgLnRj"
        "aXtjb2xvcjp2YXIoLS1ncmVlbil9LnRjMi51ZHAuc2VsIC50Y2l7Y29sb3I6dmFyKC0tcmVkKX0u"
        "dGMyLnYyLnNlbCAudGNpe2NvbG9yOiMwMGU2NTB9Ci50bGJ7Zm9udC1zaXplOi43NnJlbTtmb250"
        "LXdlaWdodDo3MDA7bGV0dGVyLXNwYWNpbmc6LjA1ZW07Y29sb3I6dmFyKC0tZGltKX0KLnRzYntm"
        "b250LXNpemU6LjY0cmVtO2NvbG9yOnZhcigtLW11dGVkKTttYXJnaW4tdG9wOjJweH0KLyogUkVT"
        "VUxUICovCi5yZXNjYXJke2JhY2tncm91bmQ6dmFyKC0tc3VyZmFjZSk7Ym9yZGVyOjFweCBzb2xp"
        "ZCB2YXIoLS1ib3JkZXJCKTtib3JkZXItcmFkaXVzOnZhcigtLXIpO21hcmdpbi10b3A6MS4yNXJl"
        "bTtvdmVyZmxvdzpoaWRkZW47YW5pbWF0aW9uOm1JbiAuMjVzO21heC13aWR0aDo3ODBweH0KLnJo"
        "e2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHJnYmEoMCwyMDAsMjU1LC4xKSxyZ2Jh"
        "KDAsMjMwLDgwLC4xKSk7cGFkZGluZzouNjVyZW0gMS4xcmVtO2Rpc3BsYXk6ZmxleDthbGlnbi1p"
        "dGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47Ym9yZGVyLWJvdHRvbTox"
        "cHggc29saWQgdmFyKC0tYm9yZGVyKX0KLnJ0e2NvbG9yOnZhcigtLWN5YW4pO2ZvbnQtd2VpZ2h0"
        "OjcwMDtmb250LXNpemU6Ljg4cmVtfQoucmJvZHl7cGFkZGluZzoxLjFyZW19Ci5ycm93e2Rpc3Bs"
        "YXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOi45cmVtO3BhZGRpbmc6LjVyZW0gMDtib3Jk"
        "ZXItYm90dG9tOjFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LC4wNCl9Ci5ycm93Omxhc3QtY2hp"
        "bGR7Ym9yZGVyOm5vbmV9Ci5ya3tmb250LXNpemU6LjY3cmVtO2xldHRlci1zcGFjaW5nOi4yZW07"
        "dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2NvbG9yOnZhcigtLW11dGVkKTttaW4td2lkdGg6OTBw"
        "eH0KLnJ2e2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZTouODJyZW07Y29sb3I6dmFy"
        "KC0tdGV4dCk7d29yZC1icmVhazpicmVhay1hbGw7ZmxleDoxfQoucnYuaGl7Y29sb3I6dmFyKC0t"
        "Y3lhbil9LnJ2LnB3e2NvbG9yOnZhcigtLXllbGxvdyl9LnJ2LnV1e2NvbG9yOnZhcigtLWRpbSk7"
        "Zm9udC1zaXplOi43NnJlbX0KLmNwYnRue3BhZGRpbmc6LjE4cmVtIC41cmVtO2ZvbnQtc2l6ZTou"
        "NjhyZW07YmFja2dyb3VuZDp2YXIoLS1jYXJkMik7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3Jk"
        "ZXIpO2JvcmRlci1yYWRpdXM6NHB4O2NvbG9yOnZhcigtLW11dGVkKTtjdXJzb3I6cG9pbnRlcjt0"
        "cmFuc2l0aW9uOmFsbCB2YXIoLS10cik7d2hpdGUtc3BhY2U6bm93cmFwfQouY3BidG46aG92ZXJ7"
        "Ym9yZGVyLWNvbG9yOnZhcigtLWN5YW4pO2NvbG9yOnZhcigtLWN5YW4pfQovKiDilIDilIAgQmxv"
        "Y3MgcsOpc3VsdGF0IGNyw6lhdGlvbiB0dW5uZWwg4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSAICovCi50ci1ibG9ja3twYWRkaW5n"
        "OjEuMXJlbTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6LjgycmVtO2xpbmUtaGVp"
        "Z2h0OjEuN30KLnRyLWJsb2NrLnVkcCAgIHtib3JkZXItbGVmdDozcHggc29saWQgdmFyKC0tcmVk"
        "KX0KLnRyLWJsb2NrLnhyYXkgIHtib3JkZXItbGVmdDozcHggc29saWQgdmFyKC0tYmx1ZSl9Ci50"
        "ci1ibG9jay5zc2ggICB7Ym9yZGVyLWxlZnQ6M3B4IHNvbGlkIHZhcigtLWdyZWVuKX0KLnRyLWJs"
        "b2NrLnYycmF5IHtib3JkZXItbGVmdDozcHggc29saWQgdmFyKC0tcHVycGxlLCMwMGU2NTApfQou"
        "dHItdGl0bGV7Zm9udC1zaXplOi45cmVtO2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjp2YXIoLS10ZXh0"
        "KTttYXJnaW4tYm90dG9tOi42cmVtO2xldHRlci1zcGFjaW5nOi4wMmVtfQoudHItc2Vwe2JvcmRl"
        "ci10b3A6MXB4IHNvbGlkIHJnYmEoMjU1LDI1NSwyNTUsLjA3KTttYXJnaW46LjZyZW0gMH0KLnRy"
        "LXJvd3tkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6ZmxleC1zdGFydDtnYXA6LjdyZW07cGFkZGlu"
        "ZzouMjVyZW0gMDtmbGV4LXdyYXA6d3JhcH0KLnRyLWt7Y29sb3I6dmFyKC0tbXV0ZWQpO21pbi13"
        "aWR0aDoxMzBweDtmbGV4LXNocmluazowO2ZvbnQtc2l6ZTouNzVyZW19Ci50ci12e2NvbG9yOnZh"
        "cigtLXRleHQpO3dvcmQtYnJlYWs6YnJlYWstYWxsO2ZsZXg6MX0KLnRyLXYuaGl7Y29sb3I6dmFy"
        "KC0tY3lhbil9LnRyLXYucHd7Y29sb3I6dmFyKC0teWVsbG93KX0udHItdi51dXtjb2xvcjp2YXIo"
        "LS1kaW0pO2ZvbnQtc2l6ZTouNzZyZW19Ci50ci1zZWN0aW9uLXRpdGxle2NvbG9yOnZhcigtLW11"
        "dGVkKTtmb250LXNpemU6LjcycmVtO21hcmdpbjouMzVyZW0gMDtsZXR0ZXItc3BhY2luZzouMDVl"
        "bTt3b3JkLWJyZWFrOmJyZWFrLWFsbH0KLnRyLXB1YmtleXtiYWNrZ3JvdW5kOnZhcigtLWJnMyxy"
        "Z2JhKDAsMCwwLC4yNSkpO2JvcmRlci1yYWRpdXM6NXB4O3BhZGRpbmc6LjRyZW0gLjZyZW07d29y"
        "ZC1icmVhazpicmVhay1hbGw7Y29sb3I6dmFyKC0tZ3JlZW4pO2ZvbnQtc2l6ZTouNzNyZW07bWFy"
        "Z2luOi4yNXJlbSAwfQoudHItbGlua3MtaGVhZGVye2NvbG9yOnZhcigtLW11dGVkKTtmb250LXNp"
        "emU6LjcycmVtO21hcmdpbjouMzVyZW0gMH0KLnRyLWxpbmstcm93e2Rpc3BsYXk6ZmxleDthbGln"
        "bi1pdGVtczpmbGV4LXN0YXJ0O2dhcDouNXJlbTtwYWRkaW5nOi4ycmVtIDA7ZmxleC13cmFwOndy"
        "YXB9Ci50ci1sa3tjb2xvcjp2YXIoLS1jeWFuKTttaW4td2lkdGg6MTEwcHg7Zm9udC1zaXplOi43"
        "NHJlbTtmbGV4LXNocmluazowfQoudHItbHZ7Y29sb3I6dmFyKC0tZGltKTt3b3JkLWJyZWFrOmJy"
        "ZWFrLWFsbDtmbGV4OjE7Zm9udC1zaXplOi43MnJlbX0KLnRyLXBheWxvYWR7YmFja2dyb3VuZDp2"
        "YXIoLS1iZzMscmdiYSgwLDAsMCwuMjUpKTtib3JkZXItcmFkaXVzOjVweDtwYWRkaW5nOi40cmVt"
        "IC42cmVtO2NvbG9yOnZhcigtLXllbGxvdyk7Zm9udC1zaXplOi43MnJlbTttYXJnaW46LjI1cmVt"
        "IDA7d29yZC1icmVhazpicmVhay1hbGx9Ci50ci1zdGF0dXN7cGFkZGluZzouNHJlbSAuN3JlbTti"
        "b3JkZXItcmFkaXVzOjVweDtmb250LXNpemU6Ljc4cmVtO2ZvbnQtd2VpZ2h0OjYwMDttYXJnaW4t"
        "dG9wOi42cmVtfQoudHItc3RhdHVzLm9re2JhY2tncm91bmQ6cmdiYSgwLDIzMCw4MCwuMTIpO2Nv"
        "bG9yOnZhcigtLWdyZWVuKX0KLnRyLXN0YXR1cy53YXJue2JhY2tncm91bmQ6cmdiYSgyNTUsMTk2"
        "LDAsLjEyKTtjb2xvcjp2YXIoLS15ZWxsb3cpfQovKiBJTkZPQkFOTkVSICovCi5pYmFubmVye2Jh"
        "Y2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHJnYmEoMCwyMDAsMjU1LC4wNSkscmdiYSgw"
        "LDIzMCw4MCwuMDUpKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXJhZGl1"
        "czp2YXIoLS1yKTtwYWRkaW5nOi43NXJlbSAxLjFyZW07ZGlzcGxheTpmbGV4O2dhcDoyLjI1cmVt"
        "O21hcmdpbi1ib3R0b206MS4xcmVtO2ZsZXgtd3JhcDp3cmFwfQouaWJpe2Rpc3BsYXk6ZmxleDtm"
        "bGV4LWRpcmVjdGlvbjpjb2x1bW59Ci5pYmt7Zm9udC1zaXplOi42MnJlbTtsZXR0ZXItc3BhY2lu"
        "ZzouMmVtO3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtjb2xvcjp2YXIoLS1tdXRlZCl9Ci5pYnZ7"
        "Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjFyZW07Y29sb3I6dmFyKC0tY3lhbil9"
        "Ci8qIFNFQVJDSCAqLwouc2JveHtwb3NpdGlvbjpyZWxhdGl2ZTtkaXNwbGF5OmlubGluZS1mbGV4"
        "O2FsaWduLWl0ZW1zOmNlbnRlcn0KLnNib3ggaW5wdXR7YmFja2dyb3VuZDp2YXIoLS1zdXJmYWNl"
        "KTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXJhZGl1czp2YXIoLS1yKTtw"
        "YWRkaW5nOi40MnJlbSAuN3JlbSAuNDJyZW0gMS44NXJlbTtjb2xvcjp2YXIoLS10ZXh0KTtmb250"
        "LXNpemU6Ljc4cmVtO291dGxpbmU6bm9uZTt0cmFuc2l0aW9uOmJvcmRlci1jb2xvciB2YXIoLS10"
        "cil9Ci5zYm94IGlucHV0OmZvY3Vze2JvcmRlci1jb2xvcjp2YXIoLS1jeWFuKX0KLnNib3g6OmJl"
        "Zm9yZXtjb250ZW50OifijJUnO3Bvc2l0aW9uOmFic29sdXRlO2xlZnQ6LjU1cmVtO2NvbG9yOnZh"
        "cigtLW11dGVkKTtmb250LXNpemU6Ljk1cmVtO3BvaW50ZXItZXZlbnRzOm5vbmV9Ci8qIE1JU0Mg"
        "Ki8KLnNzZXB7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6Ljg3NXJlbTttYXJn"
        "aW46MS4yNXJlbSAwIC44NzVyZW07Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtc2l6ZTouNjhyZW07"
        "bGV0dGVyLXNwYWNpbmc6LjJlbTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Zm9udC13ZWlnaHQ6"
        "NzAwfQouc3NlcDo6YWZ0ZXJ7Y29udGVudDonJztmbGV4OjE7aGVpZ2h0OjFweDtiYWNrZ3JvdW5k"
        "OnZhcigtLWJvcmRlcil9Ci5kb3R7ZGlzcGxheTppbmxpbmUtYmxvY2s7d2lkdGg6OHB4O2hlaWdo"
        "dDo4cHg7Ym9yZGVyLXJhZGl1czo1MCU7bWFyZ2luLXJpZ2h0OjVweH0KLmRne2JhY2tncm91bmQ6"
        "dmFyKC0tZ3JlZW4pO2JveC1zaGFkb3c6MCAwIDVweCB2YXIoLS1ncmVlbil9LmRye2JhY2tncm91"
        "bmQ6dmFyKC0tcmVkKTtib3gtc2hhZG93OjAgMCA1cHggdmFyKC0tcmVkKX0KLmFjdGd7ZGlzcGxh"
        "eTpmbGV4O2dhcDouM3JlbTtmbGV4LXdyYXA6bm93cmFwfQouc3BpbntkaXNwbGF5OmlubGluZS1i"
        "bG9jazt3aWR0aDoxM3B4O2hlaWdodDoxM3B4O2JvcmRlcjoycHggc29saWQgdmFyKC0tYm9yZGVy"
        "KTtib3JkZXItdG9wLWNvbG9yOnZhcigtLWN5YW4pO2JvcmRlci1yYWRpdXM6NTAlO2FuaW1hdGlv"
        "bjpzcGluIC42NXMgbGluZWFyIGluZmluaXRlfQpAa2V5ZnJhbWVzIHNwaW57dG97dHJhbnNmb3Jt"
        "OnJvdGF0ZSgzNjBkZWcpfX0KLmZsZXh7ZGlzcGxheTpmbGV4fS5haWN7YWxpZ24taXRlbXM6Y2Vu"
        "dGVyfS5qYntqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbn0uZzF7Z2FwOi41cmVtfS5nMntn"
        "YXA6Ljg3NXJlbX0ubXQxe21hcmdpbi10b3A6LjVyZW19Lm1vbm97Zm9udC1mYW1pbHk6dmFyKC0t"
        "bW9ubyl9Lm11dGVke2NvbG9yOnZhcigtLW11dGVkKX0uc217Zm9udC1zaXplOi43OHJlbX0KLyog"
        "TE9HSU4gKi8KLmxwYWdle21pbi1oZWlnaHQ6MTAwdmg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1z"
        "OmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO3BhZGRpbmc6MXJlbTtwb3NpdGlvbjpyZWxh"
        "dGl2ZX0KLmxnbG93e3Bvc2l0aW9uOmZpeGVkO3dpZHRoOjUwMHB4O2hlaWdodDo1MDBweDtib3Jk"
        "ZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnJhZGlhbC1ncmFkaWVudChjaXJjbGUscmdiYSgwLDIw"
        "MCwyNTUsLjA3KSx0cmFuc3BhcmVudCA3MCUpO3RvcDo1MCU7bGVmdDo1MCU7dHJhbnNmb3JtOnRy"
        "YW5zbGF0ZSgtNTAlLC01MCUpO3BvaW50ZXItZXZlbnRzOm5vbmV9Ci5sYm94e2JhY2tncm91bmQ6"
        "dmFyKC0tY2FyZCk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXJCKTtib3JkZXItcmFkaXVz"
        "OjhweDtwYWRkaW5nOjIuMjVyZW07d2lkdGg6MTAwJTttYXgtd2lkdGg6MzkwcHg7cG9zaXRpb246"
        "cmVsYXRpdmU7ei1pbmRleDoxO2JveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDIwMCwyNTUsLjA4"
        "KX0KLmxsb2dve2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxLjRyZW07bGV0dGVy"
        "LXNwYWNpbmc6LjNlbTt0ZXh0LWFsaWduOmNlbnRlcjtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVu"
        "dCgxMzVkZWcsdmFyKC0tY3lhbiksdmFyKC0tcHVycGxlKSk7LXdlYmtpdC1iYWNrZ3JvdW5kLWNs"
        "aXA6dGV4dDstd2Via2l0LXRleHQtZmlsbC1jb2xvcjp0cmFuc3BhcmVudDtiYWNrZ3JvdW5kLWNs"
        "aXA6dGV4dDttYXJnaW4tYm90dG9tOi40cmVtfQoubHN1Ynt0ZXh0LWFsaWduOmNlbnRlcjtjb2xv"
        "cjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOi43cmVtO2xldHRlci1zcGFjaW5nOi4zZW07dGV4dC10"
        "cmFuc2Zvcm06dXBwZXJjYXNlO21hcmdpbi1ib3R0b206MS43NXJlbX0KLmxzZXB7d2lkdGg6MTAw"
        "JTtoZWlnaHQ6MXB4O2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHRyYW5zcGFyZW50"
        "LHZhcigtLWJvcmRlckIpLHRyYW5zcGFyZW50KTttYXJnaW4tYm90dG9tOjEuNzVyZW19Ci5sZXJy"
        "e2JhY2tncm91bmQ6dmFyKC0tcmVkRCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDI1NSw3MCw3MCwu"
        "Myk7Ym9yZGVyLXJhZGl1czp2YXIoLS1yKTtwYWRkaW5nOi41NXJlbSAuOXJlbTtjb2xvcjp2YXIo"
        "LS1yZWQpO2ZvbnQtc2l6ZTouNzhyZW07bWFyZ2luLWJvdHRvbTouODc1cmVtO2Rpc3BsYXk6bm9u"
        "ZX0KLmxidG57d2lkdGg6MTAwJTtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO3BhZGRpbmc6LjdyZW07"
        "Zm9udC1zaXplOi44NXJlbTtsZXR0ZXItc3BhY2luZzouMTVlbTt0ZXh0LXRyYW5zZm9ybTp1cHBl"
        "cmNhc2U7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHJnYmEoMCwyMDAsMjU1LC4x"
        "OCkscmdiYSgwLDIzMCw4MCwuMTgpKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlckIpO2Nv"
        "bG9yOnZhcigtLWN5YW4pO21hcmdpbi10b3A6MS4yNXJlbX0KLmxidG46aG92ZXJ7YmFja2dyb3Vu"
        "ZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHJnYmEoMCwyMDAsMjU1LC4zNSkscmdiYSgwLDIzMCw4"
        "MCwuMzUpKTtib3gtc2hhZG93OjAgMCAyNXB4IHJnYmEoMCwyMDAsMjU1LC4yKX0KLyogUkVTUE9O"
        "U0lWRSAqLwoubWJ0bntkaXNwbGF5Om5vbmU7YmFja2dyb3VuZDpub25lO2JvcmRlcjpub25lO2Nv"
        "bG9yOnZhcigtLWRpbSk7Zm9udC1zaXplOjEuMXJlbTtjdXJzb3I6cG9pbnRlcjtwYWRkaW5nOi4y"
        "cmVtfQpAbWVkaWEobWF4LXdpZHRoOjc2OHB4KXsuc2lkZWJhcnt0cmFuc2Zvcm06dHJhbnNsYXRl"
        "WCgtMTAwJSl9LnNpZGViYXIub3Blbnt0cmFuc2Zvcm06bm9uZX0ubWFpbnttYXJnaW4tbGVmdDow"
        "fS5tYnRue2Rpc3BsYXk6YmxvY2t9LnNncmlke2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgMWZy"
        "fS5mZ3JpZHtncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyfS50Z3JpZHtncmlkLXRlbXBsYXRlLWNv"
        "bHVtbnM6cmVwZWF0KDMsMWZyKX19Ci5oaWRkZW57ZGlzcGxheTpub25lIWltcG9ydGFudH0KCi8q"
        "IOKUgOKUgCBTw6lsZWN0ZXVyIGRlIHR1bm5lbHMg4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSAICov"
        "Ci50dW5uZWwtZ3JpZHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOnJlcGVhdChh"
        "dXRvLWZpbGwsbWlubWF4KDE0MHB4LDFmcikpO2dhcDouNHJlbSAuNXJlbTttYXJnaW4tdG9wOi4z"
        "cmVtfQoudGNre2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOi40NXJlbTtwYWRk"
        "aW5nOi4zOHJlbSAuNnJlbTtib3JkZXItcmFkaXVzOjVweDtib3JkZXI6MXB4IHNvbGlkIHJnYmEo"
        "MjU1LDI1NSwyNTUsLjA4KTtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsLjAzKTtjdXJzb3I6"
        "cG9pbnRlcjt0cmFuc2l0aW9uOmFsbCAuMnM7dXNlci1zZWxlY3Q6bm9uZTtmb250LXNpemU6Ljc2"
        "cmVtfQoudGNrOmhvdmVye2JvcmRlci1jb2xvcjpyZ2JhKDAsMjAwLDI1NSwuNCk7YmFja2dyb3Vu"
        "ZDpyZ2JhKDAsMjAwLDI1NSwuMDcpfQoudGNrIGlucHV0W3R5cGU9Y2hlY2tib3hde2FjY2VudC1j"
        "b2xvcjp2YXIoLS1hYyk7d2lkdGg6MTRweDtoZWlnaHQ6MTRweDtjdXJzb3I6cG9pbnRlcjtmbGV4"
        "LXNocmluazowfQoudGNrLmNoZWNrZWR7Ym9yZGVyLWNvbG9yOnJnYmEoMCwyMDAsMjU1LC41NSk7"
        "YmFja2dyb3VuZDpyZ2JhKDAsMjAwLDI1NSwuMTIpO2NvbG9yOnZhcigtLWFjKX0KLnRjayAudGNr"
        "LWljb257Zm9udC1zaXplOi45cmVtfQoudGNrLWFsbHtmb250LXNpemU6Ljc1cmVtO2NvbG9yOnZh"
        "cigtLWRpbSk7Y3Vyc29yOnBvaW50ZXI7dGV4dC1kZWNvcmF0aW9uOnVuZGVybGluZTttYXJnaW4t"
        "dG9wOi4yNXJlbTtkaXNwbGF5OmlubGluZS1ibG9ja30KLnRjay1ncm91cC1sYWJlbHtmb250LXNp"
        "emU6LjdyZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFjaW5nOi4wOGVtO2Nv"
        "bG9yOnZhcigtLW11dGVkKTtncmlkLWNvbHVtbjoxLy0xO21hcmdpbi10b3A6LjNyZW07cGFkZGlu"
        "Zy1ib3R0b206LjFyZW07Ym9yZGVyLWJvdHRvbToxcHggc29saWQgcmdiYSgyNTUsMjU1LDI1NSwu"
        "MDYpfQo8L3N0eWxlPgo8L2hlYWQ+Cjxib2R5Pgo8ZGl2IGNsYXNzPSJncmlkIj48L2Rpdj4KCjwh"
        "LS0gTE9HSU4gLS0+CjxkaXYgaWQ9IkxTIj4KICA8ZGl2IGNsYXNzPSJscGFnZSI+CiAgICA8ZGl2"
        "IGNsYXNzPSJsZ2xvdyI+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJsYm94Ij4KICAgICAgPGRpdiBj"
        "bGFzcz0ibGxvZ28iPlZQUy1QUk88L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0ibHN1YiI+QWNjw6hz"
        "IEFkbWluaXN0cmF0ZXVyPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9ImxzZXAiPjwvZGl2PgogICAg"
        "ICA8ZGl2IHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlcjttYXJnaW4tYm90dG9tOjEuMjVyZW0iPjxz"
        "cGFuIGNsYXNzPSJiIGJjIj5BRE1JTklTVFJBVE9SPC9zcGFuPjwvZGl2PgogICAgICA8ZGl2IGNs"
        "YXNzPSJsZXJyIiBpZD0ibGVyciI+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9ImZnIj48bGFiZWwg"
        "Y2xhc3M9ImZsIj5JZGVudGlmaWFudDwvbGFiZWw+PGlucHV0IGNsYXNzPSJmYyIgaWQ9Imx1IiBw"
        "bGFjZWhvbGRlcj0iYWRtaW4iIGF1dG9jb21wbGV0ZT0idXNlcm5hbWUiPjwvZGl2PgogICAgICA8"
        "ZGl2IGlkPSJwYXNzLXJvdyIgY2xhc3M9ImZnIG10MSI+PGxhYmVsIGNsYXNzPSJmbCI+TW90IGRl"
        "IHBhc3NlPC9sYWJlbD48ZGl2IGNsYXNzPSJmbGV4IGcxIj48aW5wdXQgY2xhc3M9ImZjIiB0eXBl"
        "PSJwYXNzd29yZCIgaWQ9ImxwIiBwbGFjZWhvbGRlcj0i4oCi4oCi4oCi4oCi4oCi4oCi4oCi4oCi"
        "IiBhdXRvY29tcGxldGU9ImN1cnJlbnQtcGFzc3dvcmQiIHN0eWxlPSJmbGV4OjEiPjxidXR0b24g"
        "Y2xhc3M9ImJ0biBidG4tZ2ggYnRuLXNtIiBvbmNsaWNrPSJ0b2dnbGVQdygnbHAnLHRoaXMpIiB0"
        "eXBlPSJidXR0b24iIHRhYmluZGV4PSItMSIgc3R5bGU9ImZvbnQtc2l6ZToxcmVtO2xpbmUtaGVp"
        "Z2h0OjEiPvCfkYE8L2J1dHRvbj48L2Rpdj48L2Rpdj4KICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRu"
        "IGxidG4iIGlkPSJsYnRuIiBvbmNsaWNrPSJkb0xvZ2luKCkiPjxzcGFuIGlkPSJsYmwiPlNFIENP"
        "Tk5FQ1RFUjwvc3Bhbj48L2J1dHRvbj4KICAgIDwvZGl2PgogIDwvZGl2Pgo8L2Rpdj4KCjwhLS0g"
        "UEFORUwgLS0+CjxkaXYgaWQ9IlBTIiBjbGFzcz0iaGlkZGVuIj4KICA8ZGl2IGNsYXNzPSJsYXlv"
        "dXQiPgogICAgPGFzaWRlIGNsYXNzPSJzaWRlYmFyIiBpZD0ic2lkZWJhciI+CiAgICAgIDxkaXYg"
        "Y2xhc3M9InMtbG9nbyI+PGRpdiBjbGFzcz0ibHQiPlZQUy1QUk88L2Rpdj48ZGl2IGNsYXNzPSJs"
        "cyI+QWRtaW4gUGFuZWw8L2Rpdj48L2Rpdj4KICAgICAgPG5hdiBjbGFzcz0icy1uYXYiPgogICAg"
        "ICAgIDxkaXYgY2xhc3M9InMtc2VjIj5WdWUgZ8OpbsOpcmFsZTwvZGl2PgogICAgICAgIDxhIGNs"
        "YXNzPSJuYXYgYWN0aXZlIiBkYXRhLXA9ImRhc2giIG9uY2xpY2s9Im5hdignZGFzaCcpIj48c3Bh"
        "biBjbGFzcz0iaWMiPuKXiDwvc3Bhbj4gRGFzaGJvYXJkPC9hPgogICAgICAgIDxkaXYgY2xhc3M9"
        "InMtc2VjIj5UdW5uZWxzPC9kaXY+CiAgICAgICAgPGEgY2xhc3M9Im5hdiIgZGF0YS1wPSJjcmVh"
        "dGUiIG9uY2xpY2s9Im5hdignY3JlYXRlJykiIHN0eWxlPSJib3JkZXItbGVmdDoycHggc29saWQg"
        "cmdiYSgwLDIwMCwyNTUsLjMpIj48c3BhbiBjbGFzcz0iaWMiIHN0eWxlPSJjb2xvcjp2YXIoLS1j"
        "eWFuKSI+77yLPC9zcGFuPjxzcGFuIHN0eWxlPSJjb2xvcjp2YXIoLS1jeWFuKSI+Q3LDqWVyIHVu"
        "IFR1bm5lbDwvc3Bhbj48L2E+CiAgICAgICAgPGEgY2xhc3M9Im5hdiIgZGF0YS1wPSJjbGllbnRz"
        "IiBvbmNsaWNrPSJuYXYoJ2NsaWVudHMnKTtsb2FkQ2xpZW50cygpIj48c3BhbiBjbGFzcz0iaWMi"
        "PuKXjjwvc3Bhbj4gVG91cyBsZXMgQ2xpZW50czwvYT4KICAgICAgICA8ZGl2IGNsYXNzPSJzLXNl"
        "YyI+UmV2ZW5kZXVyczwvZGl2PgogICAgICAgIDxhIGNsYXNzPSJuYXYiIGRhdGEtcD0icmVzZWxs"
        "ZXJzIiBvbmNsaWNrPSJuYXYoJ3Jlc2VsbGVycycpO2xvYWRSZXNlbGxlcnMoKSI+PHNwYW4gY2xh"
        "c3M9ImljIj7il4k8L3NwYW4+IEfDqXJlciBSZXZlbmRldXJzPC9hPgogICAgICAgIDxkaXYgY2xh"
        "c3M9InMtc2VjIj5TeXN0w6htZTwvZGl2PgogICAgICAgIDxhIGNsYXNzPSJuYXYiIGRhdGEtcD0i"
        "c3lzdGVtIiBvbmNsaWNrPSJuYXYoJ3N5c3RlbScpO2xvYWRTeXN0ZW0oKSI+PHNwYW4gY2xhc3M9"
        "ImljIj7il4c8L3NwYW4+IE1vbml0b3Jpbmc8L2E+CiAgICAgICAgPGEgY2xhc3M9Im5hdiIgZGF0"
        "YS1wPSJsb2dzIiBvbmNsaWNrPSJuYXYoJ2xvZ3MnKTtsb2FkTG9ncygpIj48c3BhbiBjbGFzcz0i"
        "aWMiPuKJoTwvc3Bhbj4gTG9nczwvYT4KICAgICAgPC9uYXY+CiAgICAgIDxkaXYgY2xhc3M9InMt"
        "Zm9vdCI+CiAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRl"
        "cjtnYXA6LjRyZW07bWFyZ2luLWJvdHRvbTouM3JlbSI+PHNwYW4gY2xhc3M9ImRvdCBkZyI+PC9z"
        "cGFuPjxzcGFuIGNsYXNzPSJzLXVzZXIiIGlkPSJzdSI+YWRtaW48L3NwYW4+PC9kaXY+CiAgICAg"
        "ICAgPGRpdiBjbGFzcz0ibXV0ZWQgc20gbW9ubyIgaWQ9Imx0aW1lIj48L2Rpdj4KICAgICAgICA8"
        "ZGl2IHN0eWxlPSJtYXJnaW4tdG9wOi42NXJlbSI+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1yIGJ0"
        "bi1zbSIgb25jbGljaz0ibG9nb3V0KCkiIHN0eWxlPSJ3aWR0aDoxMDAlO2p1c3RpZnktY29udGVu"
        "dDpjZW50ZXIiPuKKlyBEw6ljb25uZXhpb248L2J1dHRvbj48L2Rpdj4KICAgICAgPC9kaXY+CiAg"
        "ICA8L2FzaWRlPgoKICAgIDxtYWluIGNsYXNzPSJtYWluIj4KICAgICAgPGRpdiBjbGFzcz0idG9w"
        "YmFyIj4KICAgICAgICA8ZGl2IGNsYXNzPSJmbGV4IGFpYyBnMSI+PGJ1dHRvbiBjbGFzcz0ibWJ0"
        "biIgaWQ9Im1idG4iPuKYsDwvYnV0dG9uPjxkaXYgY2xhc3M9InRiLXRpdGxlIiBpZD0icHRpdGxl"
        "Ij48c3Bhbj7irKE8L3NwYW4+IERhc2hib2FyZDwvZGl2PjwvZGl2PgogICAgICAgIDxkaXYgY2xh"
        "c3M9InRiLWFjdHMiPgogICAgICAgICAgPHNwYW4gY2xhc3M9ImIgYmMiIGlkPSJ0dSI+QURNSU48"
        "L3NwYW4+CiAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLWMgYnRuLXNtIiBvbmNsaWNr"
        "PSJuYXYoJ2NyZWF0ZScpIiBzdHlsZT0ibGV0dGVyLXNwYWNpbmc6LjA0ZW0iPu+8iyBDcsOpZXIg"
        "VHVubmVsPC9idXR0b24+CiAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLWdoIGJ0bi1z"
        "bSIgb25jbGljaz0icmVmcmVzaCgpIj7in7M8L2J1dHRvbj4KICAgICAgICA8L2Rpdj4KICAgICAg"
        "PC9kaXY+CgogICAgICA8IS0tIFBBR0UgREFTSEJPQVJEIC0tPgogICAgICA8ZGl2IGNsYXNzPSJw"
        "YWdlIGFjdGl2ZSIgaWQ9InBhZ2UtZGFzaCI+CiAgICAgICAgPGRpdiBjbGFzcz0icHRpdGxlIj5E"
        "YXNoYm9hcmQ8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJwc3ViIj5WdWUgZ2xvYmFsZSBkdSBz"
        "eXN0w6htZSBWUFMtUFJPPC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0ic2dyaWQiPgogICAgICAg"
        "ICAgPGRpdiBjbGFzcz0ic2NhcmQgYyI+PGRpdiBjbGFzcz0ic2NhcmQtbGJsIj5SZXZlbmRldXJz"
        "PC9kaXY+PGRpdiBjbGFzcz0ic2NhcmQtdmFsIiBpZD0iczAiPuKAlDwvZGl2PjxkaXYgY2xhc3M9"
        "InNjYXJkLWljbyI+4peJPC9kaXY+PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJzY2FyZCI+"
        "PGRpdiBjbGFzcz0ic2NhcmQtbGJsIj5Ub3RhbCBDbGllbnRzPC9kaXY+PGRpdiBjbGFzcz0ic2Nh"
        "cmQtdmFsIiBpZD0iczEiPuKAlDwvZGl2PjxkaXYgY2xhc3M9InNjYXJkLWljbyI+4peOPC9kaXY+"
        "PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJzY2FyZCBnIj48ZGl2IGNsYXNzPSJzY2FyZC1s"
        "YmwiPkNsaWVudHMgQWN0aWZzPC9kaXY+PGRpdiBjbGFzcz0ic2NhcmQtdmFsIiBpZD0iczIiPuKA"
        "lDwvZGl2PjxkaXYgY2xhc3M9InNjYXJkLWljbyI+4pyTPC9kaXY+PC9kaXY+CiAgICAgICAgICA8"
        "ZGl2IGNsYXNzPSJzY2FyZCBwIj48ZGl2IGNsYXNzPSJzY2FyZC1sYmwiPlVwbG9hZCBUb3RhbDwv"
        "ZGl2PjxkaXYgY2xhc3M9InNjYXJkLXZhbCIgaWQ9InMzIj7igJQ8L2Rpdj48ZGl2IGNsYXNzPSJz"
        "Y2FyZC1pY28iPuKGkTwvZGl2PjwvZGl2PgogICAgICAgICAgPGRpdiBjbGFzcz0ic2NhcmQgeSI+"
        "PGRpdiBjbGFzcz0ic2NhcmQtbGJsIj5Eb3dubG9hZCBUb3RhbDwvZGl2PjxkaXYgY2xhc3M9InNj"
        "YXJkLXZhbCIgaWQ9InM0Ij7igJQ8L2Rpdj48ZGl2IGNsYXNzPSJzY2FyZC1pY28iPuKGkzwvZGl2"
        "PjwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICAgIDwhLS0gV2lkZ2V0IGNvbnNvbW1hdGlvbiBt"
        "ZW5zdWVsbGUgLS0+CiAgICAgICAgPGRpdiBjbGFzcz0iY2FyZCIgc3R5bGU9Im1hcmdpbi10b3A6"
        "Ljc1cmVtIj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNoIj4KICAgICAgICAgICAgPGRpdiBjbGFz"
        "cz0iY3QiPvCfk4UgQ29uc29tbWF0aW9uIGR1IE1vaXMgPHNwYW4gY2xhc3M9Im11dGVkIiBpZD0i"
        "bW9udGhMYWJlbCIgc3R5bGU9ImZvbnQtc2l6ZTouNzVyZW07Zm9udC13ZWlnaHQ6NDAwIj48L3Nw"
        "YW4+PC9kaXY+CiAgICAgICAgICAgIDxkaXYgY2xhc3M9ImZsZXggZzEiPgogICAgICAgICAgICAg"
        "IDxidXR0b24gY2xhc3M9ImJ0biBidG4tZ2ggYnRuLXNtIiBvbmNsaWNrPSJsb2FkRGFzaCgpIiB0"
        "aXRsZT0iUmFmcmHDrmNoaXIiPuKfszwvYnV0dG9uPgogICAgICAgICAgICAgIDxidXR0b24gY2xh"
        "c3M9ImJ0biBidG4tc20iIHN0eWxlPSJiYWNrZ3JvdW5kOnJnYmEoMjU1LDcwLDcwLC4xNSk7Y29s"
        "b3I6I2ZmNDY0Njtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjU1LDcwLDcwLC4zKSIgb25jbGljaz0i"
        "Y29uZmlybU1vbnRoUmVzZXQoKSIgdGl0bGU9IlLDqWluaXRpYWxpc2VyIGxlcyBzdGF0cyBkdSBt"
        "b2lzIj7wn5eRIFJlc2V0PC9idXR0b24+CiAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgPC9k"
        "aXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJjYiI+CiAgICAgICAgICAgIDxkaXYgc3R5bGU9ImRp"
        "c3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjJyZW07ZmxleC13cmFwOndyYXA7bWFy"
        "Z2luLWJvdHRvbTouNzVyZW0iPgogICAgICAgICAgICAgIDxkaXYgc3R5bGU9InRleHQtYWxpZ246"
        "Y2VudGVyIj4KICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTouNzJyZW07Y29s"
        "b3I6dmFyKC0tbXV0ZWQpO21hcmdpbi1ib3R0b206LjJyZW0iPuKGkSBVcGxvYWQgbW9pczwvZGl2"
        "PgogICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOjEuNHJlbTtmb250LXdlaWdo"
        "dDo3MDA7Y29sb3I6dmFyKC0tY3lhbikiIGlkPSJtVXAiPuKAlDwvZGl2PgogICAgICAgICAgICAg"
        "IDwvZGl2PgogICAgICAgICAgICAgIDxkaXYgc3R5bGU9InRleHQtYWxpZ246Y2VudGVyIj4KICAg"
        "ICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTouNzJyZW07Y29sb3I6dmFyKC0tbXV0"
        "ZWQpO21hcmdpbi1ib3R0b206LjJyZW0iPuKGkyBEb3dubG9hZCBtb2lzPC9kaXY+CiAgICAgICAg"
        "ICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6MS40cmVtO2ZvbnQtd2VpZ2h0OjcwMDtjb2xv"
        "cjp2YXIoLS15ZWxsb3cpIiBpZD0ibURsIj7igJQ8L2Rpdj4KICAgICAgICAgICAgICA8L2Rpdj4K"
        "ICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlciI+CiAgICAgICAgICAg"
        "ICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6LjcycmVtO2NvbG9yOnZhcigtLW11dGVkKTttYXJn"
        "aW4tYm90dG9tOi4ycmVtIj7ih4UgVG90YWwgbW9pczwvZGl2PgogICAgICAgICAgICAgICAgPGRp"
        "diBzdHlsZT0iZm9udC1zaXplOjEuNnJlbTtmb250LXdlaWdodDo4MDA7Y29sb3I6IzAwZTY1MCIg"
        "aWQ9Im1Ub3RhbCI+4oCUPC9kaXY+CiAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDwv"
        "ZGl2PgogICAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6LjcycmVtO2NvbG9yOnZhcigt"
        "LW11dGVkKTttYXJnaW4tYm90dG9tOi40cmVtIj5QYXIgcmV2ZW5kZXVyIGNlIG1vaXMgOjwvZGl2"
        "PgogICAgICAgICAgICA8ZGl2IGlkPSJtUmVzZWxsZXJzIiBzdHlsZT0iZGlzcGxheTpmbGV4O2Zs"
        "ZXgtd3JhcDp3cmFwO2dhcDouNHJlbSI+PC9kaXY+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICA8"
        "L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJjYXJkIj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNo"
        "Ij48ZGl2IGNsYXNzPSJjdCI+4peHIFN5c3TDqG1lPC9kaXY+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0"
        "bi1naCBidG4tc20iIG9uY2xpY2s9ImxvYWREYXNoKCkiPuKfszwvYnV0dG9uPjwvZGl2PgogICAg"
        "ICAgICAgPGRpdiBjbGFzcz0iY2IiPjxkaXYgY2xhc3M9Im1ncmlkIj4KICAgICAgICAgICAgPGRp"
        "diBjbGFzcz0ibWkiPjxkaXYgY2xhc3M9Im1sIj48c3BhbiBjbGFzcz0ibWsiPkNQVTwvc3Bhbj48"
        "c3BhbiBjbGFzcz0ibXYiIGlkPSJtYyI+4oCUPC9zcGFuPjwvZGl2PjxkaXYgY2xhc3M9InByZyI+"
        "PGRpdiBjbGFzcz0icHJnLWIiIGlkPSJtY2IiIHN0eWxlPSJ3aWR0aDowJSI+PC9kaXY+PC9kaXY+"
        "PC9kaXY+CiAgICAgICAgICAgIDxkaXYgY2xhc3M9Im1pIj48ZGl2IGNsYXNzPSJtbCI+PHNwYW4g"
        "Y2xhc3M9Im1rIj5SQU08L3NwYW4+PHNwYW4gY2xhc3M9Im12IiBpZD0ibXIiPuKAlDwvc3Bhbj48"
        "L2Rpdj48ZGl2IGNsYXNzPSJwcmciPjxkaXYgY2xhc3M9InByZy1iIiBpZD0ibXJiIiBzdHlsZT0i"
        "d2lkdGg6MCUiPjwvZGl2PjwvZGl2PjwvZGl2PgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJtaSI+"
        "PGRpdiBjbGFzcz0ibWwiPjxzcGFuIGNsYXNzPSJtayI+RGlzcXVlPC9zcGFuPjxzcGFuIGNsYXNz"
        "PSJtdiIgaWQ9Im1kIj7igJQ8L3NwYW4+PC9kaXY+PGRpdiBjbGFzcz0icHJnIj48ZGl2IGNsYXNz"
        "PSJwcmctYiIgaWQ9Im1kYiIgc3R5bGU9IndpZHRoOjAlIj48L2Rpdj48L2Rpdj48L2Rpdj4KICAg"
        "ICAgICAgIDwvZGl2PjwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImNh"
        "cmQiPgogICAgICAgICAgPGRpdiBjbGFzcz0iY2giPjxkaXYgY2xhc3M9ImN0Ij7il4kgUmV2ZW5k"
        "ZXVyczwvZGl2PjxkaXYgY2xhc3M9ImZsZXggZzEiPjxidXR0b24gY2xhc3M9ImJ0biBidG4tYyBi"
        "dG4tc20iIG9uY2xpY2s9Im9wZW5NKCdtYXInKTtkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncm5f"
        "dHVubmVsc193cmFwJykuaW5uZXJIVE1MPWJ1aWxkVHVubmVsR3JpZCgncm4nLFtdKSI+KyBBam91"
        "dGVyPC9idXR0b24+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1naCBidG4tc20iIG9uY2xpY2s9Im5h"
        "digncmVzZWxsZXJzJyk7bG9hZFJlc2VsbGVycygpIj5Wb2lyIHRvdXQ8L2J1dHRvbj48L2Rpdj48"
        "L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNiIiBzdHlsZT0icGFkZGluZzowIj48ZGl2IGNs"
        "YXNzPSJ0dyI+PHRhYmxlPjx0aGVhZD48dHI+PHRoPlJldmVuZGV1cjwvdGg+PHRoPkNsaWVudHM8"
        "L3RoPjx0aD5RdW90YTwvdGg+PHRoPkRhdGE8L3RoPjx0aD5UdW5uZWxzPC90aD48dGg+RXhwaXJl"
        "PC90aD48dGg+U3RhdHV0PC90aD48L3RyPjwvdGhlYWQ+PHRib2R5IGlkPSJkciI+PHRyPjx0ZCBj"
        "b2xzcGFuPSI2IiBzdHlsZT0idGV4dC1hbGlnbjpjZW50ZXI7cGFkZGluZzoycmVtO2NvbG9yOnZh"
        "cigtLW11dGVkKSI+Q2hhcmdlbWVudC4uLjwvdGQ+PC90cj48L3Rib2R5PjwvdGFibGU+PC9kaXY+"
        "PC9kaXY+CiAgICAgICAgPC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0iY2FyZCI+CiAgICAgICAg"
        "ICA8ZGl2IGNsYXNzPSJjaCI+PGRpdiBjbGFzcz0iY3QiPuKXjiBEZXJuaWVycyBDbGllbnRzPC9k"
        "aXY+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1jIGJ0bi1zbSIgb25jbGljaz0ibmF2KCdjcmVhdGUn"
        "KSIgc3R5bGU9ImJhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDEzNWRlZyxyZ2JhKDAsMjAwLDI1"
        "NSwuMTUpLHJnYmEoMCwyMzAsODAsLjE1KSkiPu+8iyBDcsOpZXIgVHVubmVsPC9idXR0b24+PC9k"
        "aXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJjYiIgc3R5bGU9InBhZGRpbmc6MCI+PGRpdiBjbGFz"
        "cz0idHciPjx0YWJsZT48dGhlYWQ+PHRyPjx0aD5Vc2VybmFtZTwvdGg+PHRoPlR1bm5lbDwvdGg+"
        "PHRoPlJldmVuZGV1cjwvdGg+PHRoPkV4cGlyZTwvdGg+PHRoPlN0YXR1dDwvdGg+PC90cj48L3Ro"
        "ZWFkPjx0Ym9keSBpZD0iZGMiPjx0cj48dGQgY29sc3Bhbj0iNSIgc3R5bGU9InRleHQtYWxpZ246"
        "Y2VudGVyO3BhZGRpbmc6MnJlbTtjb2xvcjp2YXIoLS1tdXRlZCkiPkNoYXJnZW1lbnQuLi48L3Rk"
        "PjwvdHI+PC90Ym9keT48L3RhYmxlPjwvZGl2PjwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICA8"
        "L2Rpdj4KCiAgICAgIDwhLS0gUEFHRSBDUsOJRVIgVFVOTkVMIC0tPgogICAgICA8ZGl2IGNsYXNz"
        "PSJwYWdlIiBpZD0icGFnZS1jcmVhdGUiPgogICAgICAgIDxkaXYgY2xhc3M9InB0aXRsZSI+Q3LD"
        "qWVyIHVuIFR1bm5lbDwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9InBzdWIiPkFqb3V0ZXIgdW4g"
        "dXRpbGlzYXRldXIgWHJheSAoVkxFU1MvVk1FU1MvVHJvamFuKSDCtyBTU0ggwrcgVURQIMK3IFYy"
        "UmF5IEZhc3RETlM8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJjYXJkIiBzdHlsZT0ibWF4LXdp"
        "ZHRoOjgwMHB4Ij4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNoIj48ZGl2IGNsYXNzPSJjdCI+4qyh"
        "IE5vdXZlYXUgQ2xpZW50IFR1bm5lbDwvZGl2PjxzcGFuIGNsYXNzPSJiIGJjIj5BRE1JTjwvc3Bh"
        "bj48L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNiIj4KICAgICAgICAgICAgPGRpdiBjbGFz"
        "cz0ic3NlcCI+MSDigJQgVHlwZSBkZSB0dW5uZWw8L2Rpdj4KICAgICAgICAgICAgPGRpdiBjbGFz"
        "cz0idGdyaWQiPgogICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRjMiIgZGF0YS10PSJ2bGVzcyIg"
        "b25jbGljaz0ic2VsVCh0aGlzLCd2bGVzcycpIj48ZGl2IGNsYXNzPSJ0Y2kiPuKsoTwvZGl2Pjxk"
        "aXYgY2xhc3M9InRsYiI+VkxFU1M8L2Rpdj48ZGl2IGNsYXNzPSJ0c2IiPlhyYXk8L2Rpdj48L2Rp"
        "dj4KICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0YzIiIGRhdGEtdD0idm1lc3MiIG9uY2xpY2s9"
        "InNlbFQodGhpcywndm1lc3MnKSI+PGRpdiBjbGFzcz0idGNpIj7irKE8L2Rpdj48ZGl2IGNsYXNz"
        "PSJ0bGIiPlZNRVNTPC9kaXY+PGRpdiBjbGFzcz0idHNiIj5YcmF5PC9kaXY+PC9kaXY+CiAgICAg"
        "ICAgICAgICAgPGRpdiBjbGFzcz0idGMyIiBkYXRhLXQ9InRyb2phbiIgb25jbGljaz0ic2VsVCh0"
        "aGlzLCd0cm9qYW4nKSI+PGRpdiBjbGFzcz0idGNpIj7irKE8L2Rpdj48ZGl2IGNsYXNzPSJ0bGIi"
        "PlRST0pBTjwvZGl2PjxkaXYgY2xhc3M9InRzYiI+WHJheTwvZGl2PjwvZGl2PgogICAgICAgICAg"
        "ICAgIDxkaXYgY2xhc3M9InRjMiBzc2giIGRhdGEtdD0ic3NoLW11bHRpIiBvbmNsaWNrPSJzZWxU"
        "KHRoaXMsJ3NzaC1tdWx0aScpIj48ZGl2IGNsYXNzPSJ0Y2kiPuKMmDwvZGl2PjxkaXYgY2xhc3M9"
        "InRsYiI+U1NIIE1VTFRJUExFPC9kaXY+PGRpdiBjbGFzcz0idHNiIj5XUyDCtyBTU0wgwrcgU2xv"
        "d0ROUyDCtyBVRFA8L2Rpdj48L2Rpdj4KICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0YzIgdWRw"
        "IiBkYXRhLXQ9InVkcC16aXZwbiIgb25jbGljaz0ic2VsVCh0aGlzLCd1ZHAteml2cG4nKSI+PGRp"
        "diBjbGFzcz0idGNpIj7irKI8L2Rpdj48ZGl2IGNsYXNzPSJ0bGIiPlVEUCBaSVZQTjwvZGl2Pjxk"
        "aXYgY2xhc3M9InRzYiI+Q3VzdG9tIFVEUDwvZGl2PjwvZGl2PgogICAgICAgICAgICAgIDxkaXYg"
        "Y2xhc3M9InRjMiB1ZHAiIGRhdGEtdD0idWRwLWh5c3RlcmlhIiBvbmNsaWNrPSJzZWxUKHRoaXMs"
        "J3VkcC1oeXN0ZXJpYScpIj48ZGl2IGNsYXNzPSJ0Y2kiPuKsojwvZGl2PjxkaXYgY2xhc3M9InRs"
        "YiI+SFlTVEVSSUE8L2Rpdj48ZGl2IGNsYXNzPSJ0c2IiPlVEUCBDdXN0b208L2Rpdj48L2Rpdj4K"
        "ICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0YzIgdjIiIGRhdGEtdD0idjJyYXktZmFzdGRucyIg"
        "b25jbGljaz0ic2VsVCh0aGlzLCd2MnJheS1mYXN0ZG5zJykiPjxkaXYgY2xhc3M9InRjaSI+4peI"
        "PC9kaXY+PGRpdiBjbGFzcz0idGxiIj5WMlJheSBGYXN0RE5TPC9kaXY+PGRpdiBjbGFzcz0idHNi"
        "Ij5GYXN0RE5TPC9kaXY+PC9kaXY+CiAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICA8ZGl2"
        "IGlkPSJ0c2VsIiBzdHlsZT0ibWFyZ2luLWJvdHRvbTouODc1cmVtO2Rpc3BsYXk6bm9uZSI+PHNw"
        "YW4gY2xhc3M9Im11dGVkIHNtIj5Tw6lsZWN0aW9ubsOpIDogPC9zcGFuPjxzcGFuIGlkPSJ0c3Yi"
        "IGNsYXNzPSJiIGJjIiBzdHlsZT0iZm9udC1zaXplOi44cmVtIj48L3NwYW4+PC9kaXY+CiAgICAg"
        "ICAgICAgIDxkaXYgaWQ9InV1aWQtaW5mbyIgc3R5bGU9ImRpc3BsYXk6bm9uZTttYXJnaW46LjI1"
        "cmVtIDAgLjc1cmVtO3BhZGRpbmc6LjVyZW0gLjc1cmVtO2JhY2tncm91bmQ6cmdiYSgwLDIwMCwy"
        "NTUsLjA4KTtib3JkZXItcmFkaXVzOjZweDtib3JkZXItbGVmdDozcHggc29saWQgdmFyKC0tYmx1"
        "ZSwjMDBjOGZmKTtmb250LXNpemU6Ljc4cmVtO2NvbG9yOnZhcigtLW11dGVkKSI+CiAgICAgICAg"
        "ICAgICAg4oS577iPIDxzdHJvbmc+VVVJRCBnw6luw6lyw6kgYXV0b21hdGlxdWVtZW50PC9zdHJv"
        "bmc+IOKAlCBBdWN1biBtb3QgZGUgcGFzc2UgcmVxdWlzIHBvdXIgY2UgdHlwZSBkZSB0dW5uZWwu"
        "IEwnVVVJRCBzZXJhIGFmZmljaMOpIGFwcsOocyBsYSBjcsOpYXRpb24uCiAgICAgICAgICAgIDwv"
        "ZGl2PgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJzc2VwIj4yIOKAlCBJbmZvcm1hdGlvbnM8L2Rp"
        "dj4KICAgICAgICAgICAgPGRpdiBjbGFzcz0iZmdyaWQiPgogICAgICAgICAgICAgIDxkaXYgY2xh"
        "c3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5Vc2VybmFtZSAqPC9sYWJlbD48aW5wdXQgY2xhc3M9"
        "ImZjIiBpZD0iY3UiIHBsYWNlaG9sZGVyPSJleDogdXNlcl9qZWFuIj48L2Rpdj4KICAgICAgICAg"
        "ICAgICA8ZGl2IGlkPSJwYXNzLXJvdyIgY2xhc3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5Nb3Qg"
        "ZGUgcGFzc2UgPHNwYW4gY2xhc3M9Im11dGVkIj4oYXV0byBzaSB2aWRlKTwvc3Bhbj4gPHNwYW4g"
        "aWQ9InBhc3MtaGludCIgc3R5bGU9ImZvbnQtc2l6ZTouN3JlbTtjb2xvcjp2YXIoLS1ibHVlLCMw"
        "MGM4ZmYpO2ZvbnQtd2VpZ2h0OjQwMCI+PC9zcGFuPjwvbGFiZWw+PGRpdiBjbGFzcz0iZmxleCBn"
        "MSI+PGlucHV0IGNsYXNzPSJmYyIgaWQ9ImNwIiBwbGFjZWhvbGRlcj0iKGF1dG8tZ8OpbsOpcsOp"
        "KSIgc3R5bGU9ImZsZXg6MSI+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1naCBidG4tc20iIG9uY2xp"
        "Y2s9ImdlblAoKSIgdGl0bGU9IkfDqW7DqXJlciI+4p+zPC9idXR0b24+PC9kaXY+PC9kaXY+CiAg"
        "ICAgICAgICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPkV4cGlyYXRpb24g"
        "KjwvbGFiZWw+PGlucHV0IGNsYXNzPSJmYyIgdHlwZT0iZGF0ZXRpbWUtbG9jYWwiIGlkPSJjZSI+"
        "PC9kaXY+CiAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPlJl"
        "dmVuZGV1ciA8c3BhbiBjbGFzcz0ibXV0ZWQiPihvcHRpb25uZWwpPC9zcGFuPjwvbGFiZWw+PHNl"
        "bGVjdCBjbGFzcz0iZmMiIGlkPSJjciI+PG9wdGlvbiB2YWx1ZT0iIj7igJQgQXVjdW4gKGFkbWlu"
        "KSDigJQ8L29wdGlvbj48L3NlbGVjdD48L2Rpdj4KICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJm"
        "ZyI+PGxhYmVsIGNsYXNzPSJmbCI+UXVvdGEgRGF0YSAoR28pIDxzcGFuIGNsYXNzPSJtdXRlZCI+"
        "KDA9aWxsaW1pdMOpKTwvc3Bhbj48L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMiIHR5cGU9Im51bWJl"
        "ciIgaWQ9ImNkbCIgbWluPSIwIiBzdGVwPSIwLjAxIiB2YWx1ZT0iMCIgcGxhY2Vob2xkZXI9IjAg"
        "PSBpbGxpbWl0w6kiPjwvZGl2PgogICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImZnIiBzdHlsZT0i"
        "Z3JpZC1jb2x1bW46MS8tMSI+PGxhYmVsIGNsYXNzPSJmbCI+Tm90ZSA8c3BhbiBjbGFzcz0ibXV0"
        "ZWQiPihvcHRpb25uZWwpPC9zcGFuPjwvbGFiZWw+PGlucHV0IGNsYXNzPSJmYyIgaWQ9ImNuIiBw"
        "bGFjZWhvbGRlcj0iRXg6IGNsaWVudCBWSVAsIGFib25uZW1lbnQgbWVuc3VlbC4uLiI+PC9kaXY+"
        "CiAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJmbGV4IGcyIG10MSIg"
        "c3R5bGU9Im1hcmdpbi10b3A6MS4yNXJlbTtmbGV4LXdyYXA6d3JhcCI+CiAgICAgICAgICAgICAg"
        "PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1jIiBpZD0iY3N1YiIgb25jbGljaz0iY3JlYXRlVCgpIiBz"
        "dHlsZT0icGFkZGluZzouNnJlbSAxLjRyZW0iPjxzcGFuIGlkPSJjc3VibCI+4qyhIENyw6llciBs"
        "ZSBUdW5uZWw8L3NwYW4+PC9idXR0b24+CiAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRu"
        "IGJ0bi1naCIgb25jbGljaz0icmVzZXRUKCkiPuKclSBSw6lpbml0aWFsaXNlcjwvYnV0dG9uPgog"
        "ICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICAg"
        "IDxkaXYgY2xhc3M9InJlc2NhcmQgaGlkZGVuIiBpZD0iY3JlcyI+CiAgICAgICAgICA8ZGl2IGNs"
        "YXNzPSJyaCI+PGRpdiBjbGFzcz0icnQiPuKckyBUdW5uZWwgY3LDqcOpIGF2ZWMgc3VjY8Ooczwv"
        "ZGl2PjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJkb2N1bWVudC5nZXRFbGVtZW50QnlJ"
        "ZCgnY3JlcycpLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpIj7inJU8L2J1dHRvbj48L2Rpdj4KICAg"
        "ICAgICAgIDxkaXYgY2xhc3M9InJib2R5IiBpZD0iY3Jlc2JvZHkiPjwvZGl2PgogICAgICAgIDwv"
        "ZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImNhcmQiIHN0eWxlPSJtYXgtd2lkdGg6ODAwcHg7bWFy"
        "Z2luLXRvcDoxLjI1cmVtIj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNoIj48ZGl2IGNsYXNzPSJj"
        "dCI+4peOIENyw6nDqXMgY2V0dGUgc2Vzc2lvbjwvZGl2PjwvZGl2PgogICAgICAgICAgPGRpdiBj"
        "bGFzcz0iY2IiIHN0eWxlPSJwYWRkaW5nOjAiPjxkaXYgY2xhc3M9InR3Ij48dGFibGU+PHRoZWFk"
        "Pjx0cj48dGg+VXNlcm5hbWU8L3RoPjx0aD5QYXNzd29yZDwvdGg+PHRoPlVVSUQ8L3RoPjx0aD5U"
        "dW5uZWw8L3RoPjx0aD5FeHBpcmU8L3RoPjwvdHI+PC90aGVhZD48dGJvZHkgaWQ9InNlc3MiPjx0"
        "cj48dGQgY29sc3Bhbj0iNSIgc3R5bGU9InRleHQtYWxpZ246Y2VudGVyO3BhZGRpbmc6MS4yNXJl"
        "bTtjb2xvcjp2YXIoLS1tdXRlZCkiPkF1Y3VuIHR1bm5lbCBjcsOpw6kgY2V0dGUgc2Vzc2lvbjwv"
        "dGQ+PC90cj48L3Rib2R5PjwvdGFibGU+PC9kaXY+PC9kaXY+CiAgICAgICAgPC9kaXY+CiAgICAg"
        "IDwvZGl2PgoKICAgICAgPCEtLSBQQUdFIENMSUVOVFMgLS0+CiAgICAgIDxkaXYgY2xhc3M9InBh"
        "Z2UiIGlkPSJwYWdlLWNsaWVudHMiPgogICAgICAgIDxkaXYgY2xhc3M9InB0aXRsZSI+VG91cyBs"
        "ZXMgQ2xpZW50czwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9InBzdWIiPlZ1ZSBjb21wbMOodGUg"
        "YWRtaW4gZGUgdG91cyBsZXMgdXRpbGlzYXRldXJzIHR1bm5lbDwvZGl2PgogICAgICAgIDxkaXYg"
        "Y2xhc3M9ImliYW5uZXIiPgogICAgICAgICAgPGRpdiBjbGFzcz0iaWJpIj48ZGl2IGNsYXNzPSJp"
        "YmsiPlRvdGFsPC9kaXY+PGRpdiBjbGFzcz0iaWJ2IiBpZD0iY2wwIj7igJQ8L2Rpdj48L2Rpdj4K"
        "ICAgICAgICAgIDxkaXYgY2xhc3M9ImliaSI+PGRpdiBjbGFzcz0iaWJrIj5BY3RpZnM8L2Rpdj48"
        "ZGl2IGNsYXNzPSJpYnYiIGlkPSJjbDEiIHN0eWxlPSJjb2xvcjp2YXIoLS1ncmVlbikiPuKAlDwv"
        "ZGl2PjwvZGl2PgogICAgICAgICAgPGRpdiBjbGFzcz0iaWJpIj48ZGl2IGNsYXNzPSJpYmsiPkV4"
        "cGlyw6lzPC9kaXY+PGRpdiBjbGFzcz0iaWJ2IiBpZD0iY2wyIiBzdHlsZT0iY29sb3I6dmFyKC0t"
        "cmVkKSI+4oCUPC9kaXY+PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJpYmkiPjxkaXYgY2xh"
        "c3M9ImliayI+WHJheTwvZGl2PjxkaXYgY2xhc3M9ImlidiIgaWQ9ImNsMyI+4oCUPC9kaXY+PC9k"
        "aXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJpYmkiPjxkaXYgY2xhc3M9ImliayI+U1NIPC9kaXY+"
        "PGRpdiBjbGFzcz0iaWJ2IiBpZD0iY2w0Ij7igJQ8L2Rpdj48L2Rpdj4KICAgICAgICAgIDxkaXYg"
        "Y2xhc3M9ImliaSI+PGRpdiBjbGFzcz0iaWJrIj5VRFA8L2Rpdj48ZGl2IGNsYXNzPSJpYnYiIGlk"
        "PSJjbDUiPuKAlDwvZGl2PjwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9"
        "ImNhcmQiPgogICAgICAgICAgPGRpdiBjbGFzcz0iY2giPgogICAgICAgICAgICA8ZGl2IGNsYXNz"
        "PSJmbGV4IGFpYyBnMSIgc3R5bGU9ImZsZXgtd3JhcDp3cmFwO2dhcDouNHJlbSI+CiAgICAgICAg"
        "ICAgICAgPGRpdiBjbGFzcz0ic2JveCI+PGlucHV0IHR5cGU9InRleHQiIGlkPSJjc3JjaCIgcGxh"
        "Y2Vob2xkZXI9IlVzZXJuYW1lLCB0dW5uZWwsIHJldmVuZGV1ci4uLiIgb25pbnB1dD0iZmlsdGVy"
        "QygpIj48L2Rpdj4KICAgICAgICAgICAgICA8c2VsZWN0IGNsYXNzPSJmYyIgaWQ9ImN0ZiIgc3R5"
        "bGU9IndpZHRoOmF1dG87Zm9udC1zaXplOi43NnJlbTtwYWRkaW5nOi4zOHJlbSAuNnJlbSIgb25j"
        "aGFuZ2U9ImZpbHRlckMoKSI+CiAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSIiPlRvdXMg"
        "dHVubmVsczwvb3B0aW9uPgogICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0idmxlc3MiPlZM"
        "RVNTPC9vcHRpb24+PG9wdGlvbiB2YWx1ZT0idm1lc3MiPlZNRVNTPC9vcHRpb24+PG9wdGlvbiB2"
        "YWx1ZT0idHJvamFuIj5Ucm9qYW48L29wdGlvbj4KICAgICAgICAgICAgICAgIDxvcHRpb24gdmFs"
        "dWU9InNzaC1tdWx0aSI+U1NIIE1VTFRJUExFPC9vcHRpb24+CiAgICAgICAgICAgICAgICA8b3B0"
        "aW9uIHZhbHVlPSJ1ZHAteml2cG4iPlVEUCBaSVZQTjwvb3B0aW9uPjxvcHRpb24gdmFsdWU9InVk"
        "cC1oeXN0ZXJpYSI+VURQIEh5c3RlcmlhPC9vcHRpb24+CiAgICAgICAgICAgICAgICA8b3B0aW9u"
        "IHZhbHVlPSJ2MnJheS1mYXN0ZG5zIj5WMlJheSBGYXN0RE5TPC9vcHRpb24+CiAgICAgICAgICAg"
        "ICAgPC9zZWxlY3Q+CiAgICAgICAgICAgICAgPHNlbGVjdCBjbGFzcz0iZmMiIGlkPSJjc2YiIHN0"
        "eWxlPSJ3aWR0aDphdXRvO2ZvbnQtc2l6ZTouNzZyZW07cGFkZGluZzouMzhyZW0gLjZyZW0iIG9u"
        "Y2hhbmdlPSJmaWx0ZXJDKCkiPgogICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iIj5Ub3Vz"
        "IHN0YXR1dHM8L29wdGlvbj48b3B0aW9uIHZhbHVlPSJhIj5BY3RpZnM8L29wdGlvbj48b3B0aW9u"
        "IHZhbHVlPSJlIj5FeHBpcsOpczwvb3B0aW9uPgogICAgICAgICAgICAgIDwvc2VsZWN0PgogICAg"
        "ICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1jIGJ0bi1z"
        "bSIgb25jbGljaz0ibmF2KCdjcmVhdGUnKSI+77yLIENyw6llcjwvYnV0dG9uPgogICAgICAgICAg"
        "PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJjYiIgc3R5bGU9InBhZGRpbmc6MCI+PGRpdiBj"
        "bGFzcz0idHciPjx0YWJsZT4KICAgICAgICAgICAgPHRoZWFkPjx0cj48dGg+IzwvdGg+PHRoPlVz"
        "ZXJuYW1lPC90aD48dGg+UGFzc3dvcmQ8L3RoPjx0aD5VVUlEPC90aD48dGg+VHVubmVsPC90aD48"
        "dGg+UmV2ZW5kZXVyPC90aD48dGg+4oaRPC90aD48dGg+4oaTPC90aD48dGg+UXVvdGE8L3RoPjx0"
        "aD5FeHBpcmU8L3RoPjx0aD5TdGF0dXQ8L3RoPjx0aD5BY3Rpb25zPC90aD48L3RyPjwvdGhlYWQ+"
        "CiAgICAgICAgICAgIDx0Ym9keSBpZD0iY3RibCI+PHRyPjx0ZCBjb2xzcGFuPSIxMSIgc3R5bGU9"
        "InRleHQtYWxpZ246Y2VudGVyO3BhZGRpbmc6M3JlbTtjb2xvcjp2YXIoLS1tdXRlZCkiPkNoYXJn"
        "ZW1lbnQuLi48L3RkPjwvdHI+PC90Ym9keT4KICAgICAgICAgIDwvdGFibGU+PC9kaXY+PC9kaXY+"
        "CiAgICAgICAgPC9kaXY+CiAgICAgIDwvZGl2PgoKICAgICAgPCEtLSBQQUdFIFJFVkVOREVVUlMg"
        "LS0+CiAgICAgIDxkaXYgY2xhc3M9InBhZ2UiIGlkPSJwYWdlLXJlc2VsbGVycyI+CiAgICAgICAg"
        "PGRpdiBjbGFzcz0icHRpdGxlIj5HZXN0aW9uIFJldmVuZGV1cnM8L2Rpdj4KICAgICAgICA8ZGl2"
        "IGNsYXNzPSJwc3ViIj5DcsOpZXIsIG1vZGlmaWVyLCBzdXBwcmltZXIgbGVzIGNvbXB0ZXMgcmV2"
        "ZW5kZXVyczwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImNhcmQiPgogICAgICAgICAgPGRpdiBj"
        "bGFzcz0iY2giPjxkaXYgY2xhc3M9InNib3giPjxpbnB1dCB0eXBlPSJ0ZXh0IiBpZD0icnNyY2gi"
        "IHBsYWNlaG9sZGVyPSJSZWNoZXJjaGVyLi4uIiBvbmlucHV0PSJmaWx0ZXJSKCkiPjwvZGl2Pjxi"
        "dXR0b24gY2xhc3M9ImJ0biBidG4tYyIgb25jbGljaz0ib3Blbk0oJ21hcicpO2RvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCdybl90dW5uZWxzX3dyYXAnKS5pbm5lckhUTUw9YnVpbGRUdW5uZWxHcmlk"
        "KCdybicsW10pIj4rIE5vdXZlYXUgUmV2ZW5kZXVyPC9idXR0b24+PC9kaXY+CiAgICAgICAgICA8"
        "ZGl2IGNsYXNzPSJjYiIgc3R5bGU9InBhZGRpbmc6MCI+PGRpdiBjbGFzcz0idHciPjx0YWJsZT4K"
        "ICAgICAgICAgICAgPHRoZWFkPjx0cj48dGg+IzwvdGg+PHRoPlVzZXJuYW1lPC90aD48dGg+Q2xp"
        "ZW50czwvdGg+PHRoPlF1b3RhIERhdGE8L3RoPjx0aD5FeHBpcmU8L3RoPjx0aD5TdGF0dXQ8L3Ro"
        "Pjx0aD5BY3Rpb25zPC90aD48L3RyPjwvdGhlYWQ+CiAgICAgICAgICAgIDx0Ym9keSBpZD0icnRi"
        "bCI+PHRyPjx0ZCBjb2xzcGFuPSI4IiBzdHlsZT0idGV4dC1hbGlnbjpjZW50ZXI7cGFkZGluZzoz"
        "cmVtO2NvbG9yOnZhcigtLW11dGVkKSI+Q2hhcmdlbWVudC4uLjwvdGQ+PC90cj48L3Rib2R5Pgog"
        "ICAgICAgICAgPC90YWJsZT48L2Rpdj48L2Rpdj4KICAgICAgICA8L2Rpdj4KICAgICAgPC9kaXY+"
        "CgogICAgICA8IS0tIFBBR0UgTU9OSVRPUklORyAtLT4KICAgICAgPGRpdiBjbGFzcz0icGFnZSIg"
        "aWQ9InBhZ2Utc3lzdGVtIj4KICAgICAgICA8ZGl2IGNsYXNzPSJwdGl0bGUiPk1vbml0b3Jpbmcg"
        "U3lzdMOobWU8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJwc3ViIj5SZXNzb3VyY2VzIFZQUyBl"
        "biB0ZW1wcyByw6llbDwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9InNncmlkIj4KICAgICAgICAg"
        "IDxkaXYgY2xhc3M9InNjYXJkIGMiPjxkaXYgY2xhc3M9InNjYXJkLWxibCI+Q1BVPC9kaXY+PGRp"
        "diBjbGFzcz0ic2NhcmQtdmFsIiBpZD0ic2MiPuKAlDwvZGl2PjwvZGl2PgogICAgICAgICAgPGRp"
        "diBjbGFzcz0ic2NhcmQiPjxkaXYgY2xhc3M9InNjYXJkLWxibCI+UkFNIExpYnJlPC9kaXY+PGRp"
        "diBjbGFzcz0ic2NhcmQtdmFsIiBpZD0ic3JmIj7igJQ8L2Rpdj48L2Rpdj4KICAgICAgICAgIDxk"
        "aXYgY2xhc3M9InNjYXJkIGciPjxkaXYgY2xhc3M9InNjYXJkLWxibCI+UkFNIFRvdGFsPC9kaXY+"
        "PGRpdiBjbGFzcz0ic2NhcmQtdmFsIiBpZD0ic3J0Ij7igJQ8L2Rpdj48L2Rpdj4KICAgICAgICAg"
        "IDxkaXYgY2xhc3M9InNjYXJkIHAiPjxkaXYgY2xhc3M9InNjYXJkLWxibCI+RGlzcXVlIExpYnJl"
        "PC9kaXY+PGRpdiBjbGFzcz0ic2NhcmQtdmFsIiBpZD0ic2RmIj7igJQ8L2Rpdj48L2Rpdj4KICAg"
        "ICAgICA8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJjYXJkIj4KICAgICAgICAgIDxkaXYgY2xh"
        "c3M9ImNoIj48ZGl2IGNsYXNzPSJjdCI+UmVzc291cmNlcyBkw6l0YWlsbMOpZXM8L2Rpdj48YnV0"
        "dG9uIGNsYXNzPSJidG4gYnRuLWdoIGJ0bi1zbSIgb25jbGljaz0ibG9hZFN5c3RlbSgpIj7in7M8"
        "L2J1dHRvbj48L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNiIj48ZGl2IGNsYXNzPSJtZ3Jp"
        "ZCI+CiAgICAgICAgICAgIDxkaXYgY2xhc3M9Im1pIj48ZGl2IGNsYXNzPSJtbCI+PHNwYW4gY2xh"
        "c3M9Im1rIj5DUFU8L3NwYW4+PHNwYW4gY2xhc3M9Im12IiBpZD0ic2N2Ij7igJQ8L3NwYW4+PC9k"
        "aXY+PGRpdiBjbGFzcz0icHJnIiBzdHlsZT0iaGVpZ2h0OjEycHgiPjxkaXYgY2xhc3M9InByZy1i"
        "IiBpZD0ic2NiIiBzdHlsZT0id2lkdGg6MCUiPjwvZGl2PjwvZGl2PjwvZGl2PgogICAgICAgICAg"
        "ICA8ZGl2IGNsYXNzPSJtaSI+PGRpdiBjbGFzcz0ibWwiPjxzcGFuIGNsYXNzPSJtayI+UkFNPC9z"
        "cGFuPjxzcGFuIGNsYXNzPSJtdiIgaWQ9InNydiI+4oCUPC9zcGFuPjwvZGl2PjxkaXYgY2xhc3M9"
        "InByZyIgc3R5bGU9ImhlaWdodDoxMnB4Ij48ZGl2IGNsYXNzPSJwcmctYiIgaWQ9InNyYiIgc3R5"
        "bGU9IndpZHRoOjAlIj48L2Rpdj48L2Rpdj48L2Rpdj4KICAgICAgICAgICAgPGRpdiBjbGFzcz0i"
        "bWkiPjxkaXYgY2xhc3M9Im1sIj48c3BhbiBjbGFzcz0ibWsiPkRpc3F1ZTwvc3Bhbj48c3BhbiBj"
        "bGFzcz0ibXYiIGlkPSJzZHYiPuKAlDwvc3Bhbj48L2Rpdj48ZGl2IGNsYXNzPSJwcmciIHN0eWxl"
        "PSJoZWlnaHQ6MTJweCI+PGRpdiBjbGFzcz0icHJnLWIiIGlkPSJzZGIiIHN0eWxlPSJ3aWR0aDow"
        "JSI+PC9kaXY+PC9kaXY+PC9kaXY+CiAgICAgICAgICA8L2Rpdj48L2Rpdj4KICAgICAgICA8L2Rp"
        "dj4KICAgICAgPC9kaXY+CgogICAgICA8IS0tIFBBR0UgTE9HUyAtLT4KICAgICAgPGRpdiBjbGFz"
        "cz0icGFnZSIgaWQ9InBhZ2UtbG9ncyI+CiAgICAgICAgPGRpdiBjbGFzcz0icHRpdGxlIj5Mb2dz"
        "IGQnQWN0aXZpdMOpPC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0icHN1YiI+MjAwIGRlcm5pw6hy"
        "ZXMgYWN0aW9ucyBlbnJlZ2lzdHLDqWVzPC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0iY2FyZCI+"
        "CiAgICAgICAgICA8ZGl2IGNsYXNzPSJjaCI+PGRpdiBjbGFzcz0iY3QiPkpvdXJuYWwgU3lzdMOo"
        "bWU8L2Rpdj48YnV0dG9uIGNsYXNzPSJidG4gYnRuLWdoIGJ0bi1zbSIgb25jbGljaz0ibG9hZExv"
        "Z3MoKSI+4p+zPC9idXR0b24+PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJjYiIgc3R5bGU9"
        "InBhZGRpbmc6MCI+PGRpdiBjbGFzcz0idHciPjx0YWJsZT4KICAgICAgICAgICAgPHRoZWFkPjx0"
        "cj48dGg+RGF0ZTwvdGg+PHRoPkFjdGV1cjwvdGg+PHRoPlLDtGxlPC90aD48dGg+QWN0aW9uPC90"
        "aD48dGg+Q2libGU8L3RoPjx0aD5JUDwvdGg+PC90cj48L3RoZWFkPgogICAgICAgICAgICA8dGJv"
        "ZHkgaWQ9Imx0YmwiPjwvdGJvZHk+CiAgICAgICAgICA8L3RhYmxlPjwvZGl2PjwvZGl2PgogICAg"
        "ICAgIDwvZGl2PgogICAgICA8L2Rpdj4KICAgIDwvbWFpbj4KICA8L2Rpdj4KPC9kaXY+Cgo8IS0t"
        "IE1PREFMOiBBREQgUkVTRUxMRVIgLS0+CjxkaXYgY2xhc3M9Im1vIiBpZD0ibWFyIj4KICA8ZGl2"
        "IGNsYXNzPSJtb2RhbCI+CiAgICA8ZGl2IGNsYXNzPSJtaCI+PGRpdiBjbGFzcz0ibXQiPisgTm91"
        "dmVhdSBSZXZlbmRldXI8L2Rpdj48YnV0dG9uIGNsYXNzPSJidG4gYnRuLWdoIGJ0bi1pYyIgb25j"
        "bGljaz0iY2xvc2VNKCdtYXInKSI+4pyVPC9idXR0b24+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJt"
        "YiI+PGRpdiBjbGFzcz0iZmdyaWQiPgogICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxhYmVsIGNsYXNz"
        "PSJmbCI+VXNlcm5hbWUgKjwvbGFiZWw+PGlucHV0IGNsYXNzPSJmYyIgaWQ9InJudSIgcGxhY2Vo"
        "b2xkZXI9InJldmVuZGV1cjEiPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxhYmVsIGNs"
        "YXNzPSJmbCI+TW90IGRlIHBhc3NlICo8L2xhYmVsPjxkaXYgY2xhc3M9ImZsZXggZzEiPjxpbnB1"
        "dCBjbGFzcz0iZmMiIGlkPSJybnAiIHR5cGU9InBhc3N3b3JkIiBwbGFjZWhvbGRlcj0i4oCi4oCi"
        "4oCi4oCi4oCi4oCi4oCi4oCiIiBzdHlsZT0iZmxleDoxIj48YnV0dG9uIGNsYXNzPSJidG4gYnRu"
        "LWdoIGJ0bi1zbSIgb25jbGljaz0idG9nZ2xlUHcoJ3JucCcsdGhpcykiIHR5cGU9ImJ1dHRvbiIg"
        "dGFiaW5kZXg9Ii0xIiBzdHlsZT0iZm9udC1zaXplOjFyZW07bGluZS1oZWlnaHQ6MSI+8J+RgTwv"
        "YnV0dG9uPjwvZGl2PjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxhYmVsIGNsYXNzPSJm"
        "bCI+TWF4IFVzZXJzICo8L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMiIGlkPSJybm0iIHR5cGU9Im51"
        "bWJlciIgdmFsdWU9IjEwIiBtaW49IjEiPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxh"
        "YmVsIGNsYXNzPSJmbCI+UXVvdGEgRGF0YSAoR28pIDxzcGFuIGNsYXNzPSJtdXRlZCI+KDA9aWxs"
        "aW1pdMOpKTwvc3Bhbj48L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMiIGlkPSJybmRsIiB0eXBlPSJu"
        "dW1iZXIiIHZhbHVlPSIwIiBtaW49IjAiIHN0ZXA9IjAuMDEiIHBsYWNlaG9sZGVyPSIwID0gaWxs"
        "aW1pdMOpIj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPkV4"
        "cGlyZSBsZSAqPC9sYWJlbD48aW5wdXQgY2xhc3M9ImZjIiBpZD0icm54IiB0eXBlPSJkYXRldGlt"
        "ZS1sb2NhbCI+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9ImZnIiBzdHlsZT0iZ3JpZC1jb2x1bW46"
        "MS8tMSI+PGxhYmVsIGNsYXNzPSJmbCI+VHVubmVscyBhdXRvcmlzw6lzPC9sYWJlbD4KICAgICAg"
        "ICA8ZGl2IGlkPSJybl90dW5uZWxzX3dyYXAiPjwvZGl2PgogICAgICA8L2Rpdj4KICAgIDwvZGl2"
        "PjwvZGl2PgogICAgPGRpdiBjbGFzcz0ibWYiPjxidXR0b24gY2xhc3M9ImJ0biBidG4tZ2giIG9u"
        "Y2xpY2s9ImNsb3NlTSgnbWFyJykiPkFubnVsZXI8L2J1dHRvbj48YnV0dG9uIGNsYXNzPSJidG4g"
        "YnRuLWMiIG9uY2xpY2s9ImFkZFIoKSI+Q3LDqWVyPC9idXR0b24+PC9kaXY+CiAgPC9kaXY+Cjwv"
        "ZGl2PgoKPCEtLSBNT0RBTDogRURJVCBSRVNFTExFUiAtLT4KPGRpdiBjbGFzcz0ibW8iIGlkPSJt"
        "ZXIiPgogIDxkaXYgY2xhc3M9Im1vZGFsIj4KICAgIDxkaXYgY2xhc3M9Im1oIj48ZGl2IGNsYXNz"
        "PSJtdCI+4pyOIE1vZGlmaWVyIFJldmVuZGV1cjwvZGl2PjxidXR0b24gY2xhc3M9ImJ0biBidG4t"
        "Z2ggYnRuLWljIiBvbmNsaWNrPSJjbG9zZU0oJ21lcicpIj7inJU8L2J1dHRvbj48L2Rpdj4KICAg"
        "IDxkaXYgY2xhc3M9Im1iIj4KICAgICAgPGlucHV0IHR5cGU9ImhpZGRlbiIgaWQ9InJlaWQiPgog"
        "ICAgICA8ZGl2IGNsYXNzPSJmZ3JpZCI+CiAgICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBj"
        "bGFzcz0iZmwiPklkZW50aWZpYW50ICh1c2VybmFtZSk8L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMi"
        "IGlkPSJyZXVuIiBwbGFjZWhvbGRlcj0iKGluY2hhbmfDqSBzaSB2aWRlKSI+PC9kaXY+CiAgICAg"
        "ICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPk5vdXZlYXUgbW90IGRlIHBhc3Nl"
        "PC9sYWJlbD48ZGl2IGNsYXNzPSJmbGV4IGcxIj48aW5wdXQgY2xhc3M9ImZjIiBpZD0icmVwIiB0"
        "eXBlPSJwYXNzd29yZCIgcGxhY2Vob2xkZXI9IihpbmNoYW5nw6kgc2kgdmlkZSkiIHN0eWxlPSJm"
        "bGV4OjEiPjxidXR0b24gY2xhc3M9ImJ0biBidG4tZ2ggYnRuLXNtIiBvbmNsaWNrPSJ0b2dnbGVQ"
        "dygncmVwJyx0aGlzKSIgdHlwZT0iYnV0dG9uIiB0YWJpbmRleD0iLTEiIHN0eWxlPSJmb250LXNp"
        "emU6MXJlbTtsaW5lLWhlaWdodDoxIj7wn5GBPC9idXR0b24+PC9kaXY+PC9kaXY+CiAgICAgICAg"
        "PGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPk1heCBVc2VyczwvbGFiZWw+PGlucHV0"
        "IGNsYXNzPSJmYyIgaWQ9InJlbSIgdHlwZT0ibnVtYmVyIiBtaW49IjEiPjwvZGl2PgogICAgICAg"
        "IDxkaXYgY2xhc3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5RdW90YSBEYXRhIChHbykgPHNwYW4g"
        "Y2xhc3M9Im11dGVkIj4oMD1pbGxpbWl0w6kpPC9zcGFuPjwvbGFiZWw+PGlucHV0IGNsYXNzPSJm"
        "YyIgaWQ9InJlZGwiIHR5cGU9Im51bWJlciIgbWluPSIwIiBzdGVwPSIwLjAxIj48L2Rpdj4KICAg"
        "ICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxhYmVsIGNsYXNzPSJmbCI+RXhwaXJlIGxlIDxzcGFuIGNs"
        "YXNzPSJtdXRlZCI+KGpqL2hoL21tKTwvc3Bhbj48L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMiIGlk"
        "PSJyZXgiIHR5cGU9ImRhdGV0aW1lLWxvY2FsIj48L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJm"
        "ZyI+PGxhYmVsIGNsYXNzPSJmbCI+U3RhdHV0PC9sYWJlbD48c2VsZWN0IGNsYXNzPSJmYyIgaWQ9"
        "InJlYSI+PG9wdGlvbiB2YWx1ZT0iMSI+QWN0aWY8L29wdGlvbj48b3B0aW9uIHZhbHVlPSIwIj5E"
        "w6lzYWN0aXbDqTwvb3B0aW9uPjwvc2VsZWN0PjwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImZn"
        "IiBzdHlsZT0iZ3JpZC1jb2x1bW46MS8tMSI+PGxhYmVsIGNsYXNzPSJmbCI+VHVubmVscyBhdXRv"
        "cmlzw6lzPC9sYWJlbD4KICAgICAgICAgIDxkaXYgaWQ9InJlX3R1bm5lbHNfd3JhcCI+PC9kaXY+"
        "CiAgICAgICAgPC9kaXY+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJt"
        "ZiI+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1naCIgb25jbGljaz0iY2xvc2VNKCdtZXInKSI+QW5u"
        "dWxlcjwvYnV0dG9uPjxidXR0b24gY2xhc3M9ImJ0biBidG4tYyIgb25jbGljaz0iZWRpdFIoKSI+"
        "RW5yZWdpc3RyZXI8L2J1dHRvbj48L2Rpdj4KICA8L2Rpdj4KPC9kaXY+Cgo8IS0tIE1PREFMOiBF"
        "RElUIENMSUVOVCAtLT4KPGRpdiBjbGFzcz0ibW8iIGlkPSJtZWMiPgogIDxkaXYgY2xhc3M9Im1v"
        "ZGFsIiBzdHlsZT0ibWF4LXdpZHRoOjYyMHB4Ij4KICAgIDxkaXYgY2xhc3M9Im1oIj48ZGl2IGNs"
        "YXNzPSJtdCI+4pyOIE1vZGlmaWVyIENsaWVudCAvIFR1bm5lbDwvZGl2PjxidXR0b24gY2xhc3M9"
        "ImJ0biBidG4tZ2ggYnRuLWljIiBvbmNsaWNrPSJjbG9zZU0oJ21lYycpIj7inJU8L2J1dHRvbj48"
        "L2Rpdj4KICAgIDxkaXYgY2xhc3M9Im1iIj4KICAgICAgPGlucHV0IHR5cGU9ImhpZGRlbiIgaWQ9"
        "ImVjaWQiPgogICAgICA8ZGl2IHN0eWxlPSJiYWNrZ3JvdW5kOnJnYmEoMCwyMDAsMjU1LC4wNyk7"
        "Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDAsMjAwLDI1NSwuMik7Ym9yZGVyLXJhZGl1czo2cHg7cGFk"
        "ZGluZzouNTVyZW0gLjlyZW07bWFyZ2luLWJvdHRvbTouOHJlbTtmb250LXNpemU6Ljc0cmVtO2Nv"
        "bG9yOnZhcigtLWRpbSkiPgogICAgICAgIOKaoSBNb2RpZmllciB1c2VybmFtZSAvIG1vdCBkZSBw"
        "YXNzZSAvIFVVSUQgcmVjcsOpZXJhIGF1dG9tYXRpcXVlbWVudCBsZSB0dW5uZWwgVlBOLgogICAg"
        "ICA8L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0iZmdyaWQiPgogICAgICAgIDxkaXYgY2xhc3M9ImZn"
        "Ij48bGFiZWwgY2xhc3M9ImZsIj5Vc2VybmFtZTwvbGFiZWw+PGlucHV0IGNsYXNzPSJmYyIgaWQ9"
        "ImVjdSIgcGxhY2Vob2xkZXI9IihpbmNoYW5nw6kgc2kgdmlkZSkiPjwvZGl2PgogICAgICAgIDxk"
        "aXYgY2xhc3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5Nb3QgZGUgcGFzc2U8L2xhYmVsPjxkaXYg"
        "Y2xhc3M9ImZsZXggZzEiPjxpbnB1dCBjbGFzcz0iZmMiIGlkPSJlY3B3IiB0eXBlPSJwYXNzd29y"
        "ZCIgcGxhY2Vob2xkZXI9IihpbmNoYW5nw6kgc2kgdmlkZSkiIHN0eWxlPSJmbGV4OjEiPjxidXR0"
        "b24gY2xhc3M9ImJ0biBidG4tZ2ggYnRuLXNtIiBvbmNsaWNrPSJ0b2dnbGVQdygnZWNwdycsdGhp"
        "cykiIHR5cGU9ImJ1dHRvbiIgdGFiaW5kZXg9Ii0xIiBzdHlsZT0iZm9udC1zaXplOjFyZW07bGlu"
        "ZS1oZWlnaHQ6MSI+8J+RgTwvYnV0dG9uPjwvZGl2PjwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9"
        "ImZnIiBzdHlsZT0iZ3JpZC1jb2x1bW46MS8tMSI+PGxhYmVsIGNsYXNzPSJmbCI+VVVJRCA8c21h"
        "bGwgY2xhc3M9Im11dGVkIj4oWHJheS9WMlJheSDigJQgdmlkZSA9IGluY2hhbmfDqSk8L3NtYWxs"
        "PjwvbGFiZWw+CiAgICAgICAgICA8ZGl2IHN0eWxlPSJkaXNwbGF5OmZsZXg7Z2FwOi40cmVtIj4K"
        "ICAgICAgICAgICAgPGlucHV0IGNsYXNzPSJmYyIgaWQ9ImVjdXVpZCIgcGxhY2Vob2xkZXI9Iihp"
        "bmNoYW5nw6kgc2kgdmlkZSkiIHN0eWxlPSJmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNp"
        "emU6Ljc0cmVtO2ZsZXg6MSI+CiAgICAgICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tZ2gi"
        "IG9uY2xpY2s9ImRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY3V1aWQnKS52YWx1ZT1nZW5VVUlE"
        "djQoKSIgdGl0bGU9IkfDqW7DqXJlciBub3V2ZWF1IFVVSUQiIHN0eWxlPSJ3aGl0ZS1zcGFjZTpu"
        "b3dyYXA7cGFkZGluZzowIC43cmVtIj7in7MgVVVJRDwvYnV0dG9uPgogICAgICAgICAgPC9kaXY+"
        "CiAgICAgICAgPC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwi"
        "PlR1bm5lbCAodHlwZSk8L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMiIGlkPSJlY3QiIGRpc2FibGVk"
        "IHN0eWxlPSJvcGFjaXR5Oi41Ij48L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxhYmVs"
        "IGNsYXNzPSJmbCI+RXhwaXJlIGxlIDxzbWFsbCBjbGFzcz0ibXV0ZWQiPihqb3VycyAvIGhldXJl"
        "cyAvIG1pbik8L3NtYWxsPjwvbGFiZWw+PGlucHV0IGNsYXNzPSJmYyIgdHlwZT0iZGF0ZXRpbWUt"
        "bG9jYWwiIGlkPSJlY3giPjwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImZnIj48bGFiZWwgY2xh"
        "c3M9ImZsIj5RdW90YSBEYXRhIChHbykgPHNwYW4gY2xhc3M9Im11dGVkIj4oMD1pbGxpbWl0w6kp"
        "PC9zcGFuPjwvbGFiZWw+PGlucHV0IGNsYXNzPSJmYyIgdHlwZT0ibnVtYmVyIiBpZD0iZWNkbCIg"
        "bWluPSIwIiBzdGVwPSIwLjAxIiBwbGFjZWhvbGRlcj0iMCA9IGlsbGltaXTDqSI+PC9kaXY+CiAg"
        "ICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPlN0YXR1dDwvbGFiZWw+PHNl"
        "bGVjdCBjbGFzcz0iZmMiIGlkPSJlY2EiPjxvcHRpb24gdmFsdWU9IjEiPkFjdGlmPC9vcHRpb24+"
        "PG9wdGlvbiB2YWx1ZT0iMCI+RMOpc2FjdGl2w6k8L29wdGlvbj48L3NlbGVjdD48L2Rpdj4KICAg"
        "ICAgICA8ZGl2IGNsYXNzPSJmZyIgc3R5bGU9ImdyaWQtY29sdW1uOjEvLTEiPjxsYWJlbCBjbGFz"
        "cz0iZmwiPk5vdGU8L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMiIGlkPSJlY24iPjwvZGl2PgogICAg"
        "ICA8L2Rpdj4KICAgIDwvZGl2PgogICAgPGRpdiBjbGFzcz0ibWYiPjxidXR0b24gY2xhc3M9ImJ0"
        "biBidG4tZ2giIG9uY2xpY2s9ImNsb3NlTSgnbWVjJykiPkFubnVsZXI8L2J1dHRvbj48YnV0dG9u"
        "IGNsYXNzPSJidG4gYnRuLWMiIG9uY2xpY2s9InNhdmVDKCkiPkVucmVnaXN0cmVyPC9idXR0b24+"
        "PC9kaXY+CiAgPC9kaXY+CjwvZGl2PgoKPGRpdiBjbGFzcz0idGMiIGlkPSJ0b2FzdEMiPjwvZGl2"
        "PgoKPHNjcmlwdCBub25jZT0iX19OT05DRV9fIj4KZnVuY3Rpb24gZXNjKHMpe2NvbnN0IGQ9ZG9j"
        "dW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7ZC5hcHBlbmRDaGlsZChkb2N1bWVudC5jcmVhdGVU"
        "ZXh0Tm9kZShzPz8nJykpO3JldHVybiBkLmlubmVySFRNTDt9CmZ1bmN0aW9uIHEocyl7cmV0dXJu"
        "JyInK2VzYyhzKSsnIid9CgovLyDilIDilIAgRMOpZmluaXRpb25zIGRlcyB0dW5uZWxzIGRpc3Bv"
        "bmlibGVzIOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgApjb25zdCBUVU5ORUxfREVGUyA9IFsKICB7IGc6J1hyYXknLCAgIHY6J3Zs"
        "ZXNzJywgICAgICAgICBsOidWTEVTUycsICAgICAgICBpOifimqEnIH0sCiAgeyBnOidYcmF5Jywg"
        "ICB2Oid2bWVzcycsICAgICAgICAgbDonVk1FU1MnLCAgICAgICAgaTon4pqhJyB9LAogIHsgZzon"
        "WHJheScsICAgdjondHJvamFuJywgICAgICAgIGw6J1Ryb2phbicsICAgICAgIGk6J/Cfm6EnIH0s"
        "CiAgeyBnOidTU0gnLCAgICB2Oidzc2gtbXVsdGknLCAgICAgbDonU1NIIE11bHRpcGxlJywgaTon"
        "8J+WpScgfSwKICB7IGc6J1VEUCcsICAgIHY6J3VkcC16aXZwbicsICAgICBsOidaSVZQTicsICAg"
        "ICAgICBpOifwn4yAJyB9LAogIHsgZzonVURQJywgICAgdjondWRwLWh5c3RlcmlhJywgIGw6J0h5"
        "c3RlcmlhJywgICAgIGk6J/CfkqgnIH0sCiAgeyBnOidWMlJheScsICB2Oid2MnJheS1mYXN0ZG5z"
        "JywgbDonRmFzdEROUycsICAgICAgaTon8J+agCcgfSwKXTsKCi8vIENvbnN0cnVpcmUgbGUgSFRN"
        "TCBkZSBsYSBncmlsbGUgZGUgY2hlY2tib3hlcyB0dW5uZWxzCmZ1bmN0aW9uIGJ1aWxkVHVubmVs"
        "R3JpZChwcmVmaXgsIHNlbGVjdGVkQXJyKSB7CiAgY29uc3Qgc2VsID0gQXJyYXkuaXNBcnJheShz"
        "ZWxlY3RlZEFycikgPyBzZWxlY3RlZEFyciA6IFtdOwogIGNvbnN0IGdyb3VwcyA9IFsuLi5uZXcg"
        "U2V0KFRVTk5FTF9ERUZTLm1hcCh0ID0+IHQuZykpXTsKICBsZXQgaHRtbCA9IGA8ZGl2IHN0eWxl"
        "PSJmb250LXNpemU6Ljc0cmVtO2NvbG9yOnZhcigtLWRpbSk7bWFyZ2luLWJvdHRvbTouMzVyZW0i"
        "PgogICAgVHVubmVscyBhdXRvcmlzw6lzIOKAlCA8c3BhbiBjbGFzcz0idGNrLWFsbCIgb25jbGlj"
        "az0idG9nZ2xlQWxsVHVubmVscygnJHtwcmVmaXh9Jyx0cnVlKSI+VG91dCBzw6lsZWN0aW9ubmVy"
        "PC9zcGFuPiDCtyAKICAgIDxzcGFuIGNsYXNzPSJ0Y2stYWxsIiBvbmNsaWNrPSJ0b2dnbGVBbGxU"
        "dW5uZWxzKCcke3ByZWZpeH0nLGZhbHNlKSI+VG91dCBkw6lzZWxlY3Rpb25uZXI8L3NwYW4+CiAg"
        "ICA8c3BhbiBjbGFzcz0ibXV0ZWQiIHN0eWxlPSJmb250LXNpemU6LjdyZW0iPiAoYXVjdW4gPSB0"
        "b3VzIGF1dG9yaXPDqXMpPC9zcGFuPgogIDwvZGl2PjxkaXYgY2xhc3M9InR1bm5lbC1ncmlkIj5g"
        "OwogIGZvciAoY29uc3QgZyBvZiBncm91cHMpIHsKICAgIGh0bWwgKz0gYDxkaXYgY2xhc3M9InRj"
        "ay1ncm91cC1sYWJlbCI+JHtnfTwvZGl2PmA7CiAgICBmb3IgKGNvbnN0IHQgb2YgVFVOTkVMX0RF"
        "RlMuZmlsdGVyKHggPT4geC5nID09PSBnKSkgewogICAgICBjb25zdCBjaGsgPSBzZWwuaW5jbHVk"
        "ZXModC52KSA/ICdjaGVja2VkJyA6ICcnOwogICAgICBjb25zdCBjbHMgPSBzZWwuaW5jbHVkZXMo"
        "dC52KSA/ICcgY2hlY2tlZCcgOiAnJzsKICAgICAgaHRtbCArPSBgPGxhYmVsIGNsYXNzPSJ0Y2sk"
        "e2Nsc30iIGlkPSJ0Y2tfJHtwcmVmaXh9XyR7dC52fSI+CiAgICAgICAgPGlucHV0IHR5cGU9ImNo"
        "ZWNrYm94IiBuYW1lPSIke3ByZWZpeH1fdHVubmVscyIgdmFsdWU9IiR7dC52fSIgJHtjaGt9CiAg"
        "ICAgICAgICBvbmNoYW5nZT0idGhpcy5jbG9zZXN0KCdsYWJlbCcpLmNsYXNzTGlzdC50b2dnbGUo"
        "J2NoZWNrZWQnLHRoaXMuY2hlY2tlZCkiPgogICAgICAgIDxzcGFuIGNsYXNzPSJ0Y2staWNvbiI+"
        "JHt0Lml9PC9zcGFuPjxzcGFuPiR7dC5sfTwvc3Bhbj4KICAgICAgPC9sYWJlbD5gOwogICAgfQog"
        "IH0KICBodG1sICs9ICc8L2Rpdj4nOwogIHJldHVybiBodG1sOwp9CgovLyBMaXJlIGxlcyB0dW5u"
        "ZWxzIGNvY2jDqXMgZCd1biBncm91cGUKZnVuY3Rpb24gZ2V0Q2hlY2tlZFR1bm5lbHMocHJlZml4"
        "KSB7CiAgY29uc3QgYm94ZXMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKGBpbnB1dFtuYW1l"
        "PSIke3ByZWZpeH1fdHVubmVscyJdOmNoZWNrZWRgKTsKICByZXR1cm4gWy4uLmJveGVzXS5tYXAo"
        "YiA9PiBiLnZhbHVlKTsKfQoKLy8gVG91dCBjb2NoZXIgLyBkw6ljb2NoZXIKZnVuY3Rpb24gdG9n"
        "Z2xlQWxsVHVubmVscyhwcmVmaXgsIHN0YXRlKSB7CiAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFs"
        "bChgaW5wdXRbbmFtZT0iJHtwcmVmaXh9X3R1bm5lbHMiXWApLmZvckVhY2goYiA9PiB7CiAgICBi"
        "LmNoZWNrZWQgPSBzdGF0ZTsKICAgIGIuY2xvc2VzdCgnbGFiZWwnKS5jbGFzc0xpc3QudG9nZ2xl"
        "KCdjaGVja2VkJywgc3RhdGUpOwogIH0pOwp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8gVVRJTElUSUVTCi8vID09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQpj"
        "b25zdCBBUEkgPSB7CiAgX3JlZnJlc2hpbmc6IG51bGwsCiAgaCgpIHsgcmV0dXJuIHsgJ0NvbnRl"
        "bnQtVHlwZSc6J2FwcGxpY2F0aW9uL2pzb24nIH07IH0sCiAgYXN5bmMgX3JlZnJlc2goKSB7CiAg"
        "ICBpZiAoIXRoaXMuX3JlZnJlc2hpbmcpIHRoaXMuX3JlZnJlc2hpbmcgPSBmZXRjaCgnL2FwaS9h"
        "dXRoL3JlZnJlc2gnLCB7IG1ldGhvZDonUE9TVCcsIGNyZWRlbnRpYWxzOidpbmNsdWRlJyB9KS5m"
        "aW5hbGx5KCgpPT57IHRoaXMuX3JlZnJlc2hpbmcgPSBudWxsOyB9KTsKICAgIGNvbnN0IHIgPSBh"
        "d2FpdCB0aGlzLl9yZWZyZXNoaW5nOwogICAgcmV0dXJuIHIub2s7CiAgfSwKICBhc3luYyByZXEo"
        "bSwgdSwgZCkgewogICAgY29uc3QgZG9GZXRjaCA9ICgpID0+IHsgY29uc3QgbyA9IHsgbWV0aG9k"
        "Om0sIGhlYWRlcnM6dGhpcy5oKCksIGNyZWRlbnRpYWxzOidpbmNsdWRlJyB9OyBpZihkKSBvLmJv"
        "ZHkgPSBKU09OLnN0cmluZ2lmeShkKTsgcmV0dXJuIGZldGNoKHUsIG8pOyB9OwogICAgbGV0IHIg"
        "PSBhd2FpdCBkb0ZldGNoKCk7CiAgICBpZiAoci5zdGF0dXMgPT09IDQwMSAmJiAhdS5zdGFydHNX"
        "aXRoKCcvYXBpL2F1dGgvJykpIHsKICAgICAgaWYgKGF3YWl0IHRoaXMuX3JlZnJlc2goKS5jYXRj"
        "aCgoKT0+ZmFsc2UpKSByID0gYXdhaXQgZG9GZXRjaCgpOwogICAgfQogICAgY29uc3QgaiA9IGF3"
        "YWl0IHIuanNvbigpLmNhdGNoKCgpPT4oe30pKTsKICAgIGlmKCFyLm9rKSB0aHJvdyBuZXcgRXJy"
        "b3Ioai5lcnJvciB8fCBgSFRUUCAke3Iuc3RhdHVzfWApOwogICAgcmV0dXJuIGo7CiAgfSwKICBn"
        "ZXQ6IHUgPT4gQVBJLnJlcSgnR0VUJyx1KSwKICBwb3N0OiAodSxkKSA9PiBBUEkucmVxKCdQT1NU"
        "Jyx1LGQpLAogIHB1dDogKHUsZCkgPT4gQVBJLnJlcSgnUFVUJyx1LGQpLAogIGRlbDogdSA9PiBB"
        "UEkucmVxKCdERUxFVEUnLHUpLAp9OwoKY29uc3QgZm10QiA9IChiLGQ9MikgPT4geyBpZighYnx8"
        "Yj09MCkgcmV0dXJuICcwIEInOyBjb25zdCBrPTEwMjQscz1bJ0InLCdLQicsJ01CJywnR0InLCdU"
        "QiddLGk9TWF0aC5mbG9vcihNYXRoLmxvZyhiKS9NYXRoLmxvZyhrKSk7IHJldHVybiAoYi9NYXRo"
        "LnBvdyhrLGkpKS50b0ZpeGVkKGQpKycgJytzW2ldOyB9Owpjb25zdCBmbXREID0gZCA9PiBkID8g"
        "bmV3IERhdGUoZCkudG9Mb2NhbGVEYXRlU3RyaW5nKCdmci1GUicpIDogJy0nOwpjb25zdCBmbXRE"
        "VCA9IGQgPT4gZCA/IG5ldyBEYXRlKGQpLnRvTG9jYWxlRGF0ZVN0cmluZygnZnItRlInKSsnICcr"
        "bmV3IERhdGUoZCkudG9Mb2NhbGVUaW1lU3RyaW5nKCdmci1GUicse2hvdXI6JzItZGlnaXQnLG1p"
        "bnV0ZTonMi1kaWdpdCd9KSA6ICctJzsKY29uc3QgaXNFeHAgPSBkID0+IG5ldyBEYXRlKGQpIDwg"
        "bmV3IERhdGUoKTsKY29uc3QgZExlZnQgPSBkID0+IE1hdGguY2VpbCgobmV3IERhdGUoZCktbmV3"
        "IERhdGUoKSkvKDEwMDAqNjAqNjAqMjQpKTsKY29uc3QgdG9EYXkgPSAoKSA9PiBuZXcgRGF0ZSgp"
        "LnRvSVNPU3RyaW5nKCkuc3BsaXQoJ1QnKVswXTsKY29uc3QgZElucCA9IGQgPT4gewogIGlmICgh"
        "ZCkgcmV0dXJuICcnOwogIGNvbnN0IGR0ID0gbmV3IERhdGUoZCk7CiAgY29uc3QgcCA9IG4gPT4g"
        "U3RyaW5nKG4pLnBhZFN0YXJ0KDIsJzAnKTsKICByZXR1cm4gZHQuZ2V0RnVsbFllYXIoKSsnLScr"
        "cChkdC5nZXRNb250aCgpKzEpKyctJytwKGR0LmdldERhdGUoKSkrJ1QnK3AoZHQuZ2V0SG91cnMo"
        "KSkrJzonK3AoZHQuZ2V0TWludXRlcygpKTsKfTsKY29uc3QgZm10RExlZnQgPSBkID0+IHsKICBp"
        "ZiAoIWQpIHJldHVybiAnJzsKICBjb25zdCBtcyA9IG5ldyBEYXRlKGQpIC0gbmV3IERhdGUoKTsK"
        "ICBpZiAobXMgPD0gMCkgcmV0dXJuICc8c3BhbiBjbGFzcz0iYiBiciI+RVhQSVLDiTwvc3Bhbj4n"
        "OwogIGNvbnN0IGogID0gTWF0aC5mbG9vcihtcy84NjQwMDAwMCk7CiAgY29uc3QgaCAgPSBNYXRo"
        "LmZsb29yKChtcyU4NjQwMDAwMCkvMzYwMDAwMCk7CiAgY29uc3QgbSAgPSBNYXRoLmZsb29yKCht"
        "cyUzNjAwMDAwKS82MDAwMCk7CiAgaWYgKGogPiAwKSAgcmV0dXJuIGorJ2ogJytoKydoICcrbSsn"
        "bSc7CiAgaWYgKGggPiAwKSAgcmV0dXJuIGgrJ2ggJyttKydtJzsKICByZXR1cm4gbSsnbSc7Cn07"
        "Cgpjb25zdCBUQyA9IHt2bGVzczonYmMnLHZtZXNzOidicCcsdHJvamFuOidieScsJ3NzaC1tdWx0"
        "aSc6J2JnJywnc3NoLXdzJzonYmcnLCdzc2gtc2xvd2Rucyc6J2JnJywnc3NoLXNzbCc6J2JnJywn"
        "c3NoLXVkcCc6J2JnJywndWRwLXppdnBuJzonYnInLCd1ZHAtaHlzdGVyaWEnOidicicsJ3YycmF5"
        "LWZhc3RkbnMnOidicCd9Owpjb25zdCB0YmFkZ2UgPSB0ID0+IGA8c3BhbiBjbGFzcz0iYiAke1RD"
        "W3RdfHwnYmMnfSI+JHt0fTwvc3Bhbj5gOwoKY29uc3QgVG9hc3QgPSB7CiAgc2hvdyhtc2csIHR5"
        "cGU9J2knLCBkdXI9MzUwMCkgewogICAgY29uc3QgaWMgPSB7czon4pyTJyxlOifinJcnLGk6J+KE"
        "uSd9OwogICAgY29uc3QgdCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgdC5j"
        "bGFzc05hbWUgPSBgdG9hc3QgJHt0eXBlfWA7CiAgICB0LmlubmVySFRNTCA9IGA8c3Bhbj4ke2lj"
        "W3R5cGVdfTwvc3Bhbj4ke2VzYyhtc2cpfWA7CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgn"
        "dG9hc3RDJykuYXBwZW5kQ2hpbGQodCk7CiAgICBzZXRUaW1lb3V0KCgpPT50LnJlbW92ZSgpLCBk"
        "dXIpOwogIH0sCiAgczptPT5Ub2FzdC5zaG93KG0sJ3MnKSwgZTptPT5Ub2FzdC5zaG93KG0sJ2Un"
        "KSwgaTptPT5Ub2FzdC5zaG93KG0sJ2knKQp9OwoKY29uc3Qgb3Blbk0gID0gaWQgPT4gZG9jdW1l"
        "bnQuZ2V0RWxlbWVudEJ5SWQoaWQpPy5jbGFzc0xpc3QuYWRkKCdvcGVuJyk7CmNvbnN0IGNsb3Nl"
        "TSA9IGlkID0+IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKT8uY2xhc3NMaXN0LnJlbW92ZSgn"
        "b3BlbicpOwoKbGV0IGN1clBhZ2UgPSAnZGFzaCc7CmZ1bmN0aW9uIG5hdihpZCkgewogIGN1clBh"
        "Z2UgPSBpZDsKICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcucGFnZScpLmZvckVhY2gocD0+"
        "cC5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKSk7CiAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFs"
        "bCgnLm5hdicpLmZvckVhY2gobj0+bi5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKSk7CiAgZG9j"
        "dW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3BhZ2UtJytpZCk/LmNsYXNzTGlzdC5hZGQoJ2FjdGl2ZScp"
        "OwogIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoYFtkYXRhLXA9IiR7aWR9Il1gKT8uY2xhc3NMaXN0"
        "LmFkZCgnYWN0aXZlJyk7CiAgY29uc3QgdGl0bGVzID0ge2Rhc2g6J0Rhc2hib2FyZCcsY3JlYXRl"
        "OidDcsOpZXIgdW4gVHVubmVsJyxjbGllbnRzOidUb3VzIGxlcyBDbGllbnRzJyxyZXNlbGxlcnM6"
        "J1JldmVuZGV1cnMnLHN5c3RlbTonTW9uaXRvcmluZycsbG9nczonTG9ncyd9OwogIGRvY3VtZW50"
        "LmdldEVsZW1lbnRCeUlkKCdwdGl0bGUnKS5pbm5lckhUTUwgPSBgPHNwYW4+4qyhPC9zcGFuPiAk"
        "e3RpdGxlc1tpZF18fGlkfWA7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3NpZGViYXInKT8u"
        "Y2xhc3NMaXN0LnJlbW92ZSgnb3BlbicpOwp9CgpmdW5jdGlvbiByZWZyZXNoKCkgewogIGlmKGN1"
        "clBhZ2U9PT0nZGFzaCcpIGxvYWREYXNoKCk7CiAgZWxzZSBpZihjdXJQYWdlPT09J2NsaWVudHMn"
        "KSBsb2FkQ2xpZW50cygpOwogIGVsc2UgaWYoY3VyUGFnZT09PSdyZXNlbGxlcnMnKSBsb2FkUmVz"
        "ZWxsZXJzKCk7CiAgZWxzZSBpZihjdXJQYWdlPT09J3N5c3RlbScpIGxvYWRTeXN0ZW0oKTsKICBl"
        "bHNlIGlmKGN1clBhZ2U9PT0nbG9ncycpIGxvYWRMb2dzKCk7Cn0KCmFzeW5jIGZ1bmN0aW9uIGxv"
        "Z291dCgpIHsgdHJ5IHsgYXdhaXQgZmV0Y2goJy9hcGkvYXV0aC9sb2dvdXQnLCB7IG1ldGhvZDon"
        "UE9TVCcsIGNyZWRlbnRpYWxzOidpbmNsdWRlJyB9KTsgfSBjYXRjaCB7fSBsb2NhbFN0b3JhZ2Uu"
        "Y2xlYXIoKTsgbG9jYXRpb24uaHJlZj0nLyc7IH0KCi8vID09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBBVVRICi8vID09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQphc3lu"
        "YyBmdW5jdGlvbiBkb0xvZ2luKCkgewogIGNvbnN0IHUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJ"
        "ZCgnbHUnKS52YWx1ZS50cmltKCk7CiAgY29uc3QgcCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlk"
        "KCdscCcpLnZhbHVlOwogIGNvbnN0IGVyciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdsZXJy"
        "Jyk7CiAgZXJyLnN0eWxlLmRpc3BsYXk9J25vbmUnOwogIGlmKCF1fHwhcCl7ZXJyLnRleHRDb250"
        "ZW50PSdSZW1wbGlzc2V6IHRvdXMgbGVzIGNoYW1wcy4nO2Vyci5zdHlsZS5kaXNwbGF5PSdibG9j"
        "ayc7cmV0dXJuO30KICBjb25zdCBidG4gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbGJ0bicp"
        "OwogIGJ0bi5pbm5lckhUTUw9JzxzcGFuIGNsYXNzPSJzcGluIj48L3NwYW4+JzsKICB0cnkgewog"
        "ICAgY29uc3QgZCA9IGF3YWl0IEFQSS5wb3N0KCcvYXBpL2F1dGgvYWRtaW4vbG9naW4nLHt1c2Vy"
        "bmFtZTp1LHBhc3N3b3JkOnB9KTsKICAgIGxvY2FsU3RvcmFnZS5jbGVhcigpOwogICAgaW5pdFBh"
        "bmVsKGQudXNlcm5hbWUpOwogIH0gY2F0Y2goZSl7ZXJyLnRleHRDb250ZW50PWUubWVzc2FnZTtl"
        "cnIuc3R5bGUuZGlzcGxheT0nYmxvY2snO30KICBmaW5hbGx5e2J0bi5pbm5lckhUTUw9JzxzcGFu"
        "PlNFIENPTk5FQ1RFUjwvc3Bhbj4nO30KfQpkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdrZXlw"
        "cmVzcycsZT0+e2lmKGUua2V5PT09J0VudGVyJyYmIWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdM"
        "UycpLmNsYXNzTGlzdC5jb250YWlucygnaGlkZGVuJykpZG9Mb2dpbigpO30pOwoKZnVuY3Rpb24g"
        "aW5pdFBhbmVsKHVuYW1lKSB7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ0xTJykuY2xhc3NM"
        "aXN0LmFkZCgnaGlkZGVuJyk7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ1BTJykuY2xhc3NM"
        "aXN0LnJlbW92ZSgnaGlkZGVuJyk7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3N1JykudGV4"
        "dENvbnRlbnQgPSB1bmFtZXx8J2FkbWluJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndHUn"
        "KS50ZXh0Q29udGVudCA9ICh1bmFtZXx8J0FETUlOJykudG9VcHBlckNhc2UoKTsKICBkb2N1bWVu"
        "dC5nZXRFbGVtZW50QnlJZCgnY2UnKS5zZXRBdHRyaWJ1dGUoJ21pbicsdG9EYXkoKSk7CiAgZG9j"
        "dW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3JueCcpLnNldEF0dHJpYnV0ZSgnbWluJyx0b0RheSgpKTsK"
        "ICBzZXRJbnRlcnZhbCgoKT0+eyBjb25zdCB0PW5ldyBEYXRlKCk7IGRvY3VtZW50LmdldEVsZW1l"
        "bnRCeUlkKCdsdGltZScpLnRleHRDb250ZW50PXQudG9Mb2NhbGVUaW1lU3RyaW5nKCdmci1GUicp"
        "OyB9LDEwMDApOwogIGxvYWREYXNoKCk7IGxvYWRST3B0aW9ucygpOwp9Cgpkb2N1bWVudC5nZXRF"
        "bGVtZW50QnlJZCgnbWJ0bicpPy5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsKCk9PmRvY3VtZW50"
        "LmdldEVsZW1lbnRCeUlkKCdzaWRlYmFyJykuY2xhc3NMaXN0LnRvZ2dsZSgnb3BlbicpKTsKZG9j"
        "dW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLGU9Pntjb25zdCBzPWRvY3VtZW50LmdldEVs"
        "ZW1lbnRCeUlkKCdzaWRlYmFyJyk7IGlmKHMmJiFzLmNvbnRhaW5zKGUudGFyZ2V0KSYmZS50YXJn"
        "ZXQuaWQhPT0nbWJ0bicpIHMuY2xhc3NMaXN0LnJlbW92ZSgnb3BlbicpO30pOwoKLy8gVsOpcmlm"
        "aWNhdGlvbiBkZSBzZXNzaW9uIGF1IGNoYXJnZW1lbnQgKGNvb2tpZSBodHRwT25seSArIHJlZnJl"
        "c2ggYXV0bykKKGFzeW5jIGZ1bmN0aW9uIGNoZWNrQXV0aCgpIHsKICBsb2NhbFN0b3JhZ2UuY2xl"
        "YXIoKTsKICB0cnkgewogICAgY29uc3QgbWUgPSBhd2FpdCBBUEkuZ2V0KCcvYXBpL2F1dGgvbWUn"
        "KTsKICAgIGlmIChtZS5yb2xlID09PSAnYWRtaW4nKSBpbml0UGFuZWwobWUudXNlcm5hbWUpOwog"
        "IH0gY2F0Y2goZSkgeyAvKiBwYXMgZGUgc2Vzc2lvbiDihpIgYWZmaWNoZXIgbG9naW4gKi8gfQp9"
        "KSgpOwoKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09Ci8vIERBU0hCT0FSRAovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KYXN5bmMgZnVuY3Rpb24gbG9hZERhc2go"
        "KSB7CiAgdHJ5IHsKICAgIGNvbnN0IGQgPSBhd2FpdCBBUEkuZ2V0KCcvYXBpL2FkbWluL3N0YXRz"
        "Jyk7CiAgICBjb25zdCBnPWQuZ2xvYmFsLCBzeXM9ZC5zeXN0ZW0sIG09ZC5tb250aGx5fHx7fTsK"
        "ICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzMCcpLnRleHRDb250ZW50PWcudG90YWxfcmVz"
        "ZWxsZXJzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3MxJykudGV4dENvbnRlbnQ9Zy50"
        "b3RhbF9jbGllbnRzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3MyJykudGV4dENvbnRl"
        "bnQ9Zy5hY3RpdmVfY2xpZW50czsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzMycpLnRl"
        "eHRDb250ZW50PWZtdEIoZy50b3RhbF91cGxvYWQpOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5"
        "SWQoJ3M0JykudGV4dENvbnRlbnQ9Zm10QihnLnRvdGFsX2Rvd25sb2FkKTsKICAgIGNvbnN0IGNw"
        "dT1wYXJzZUZsb2F0KHN5cy5jcHVfdXNhZ2UpLCByUGN0PU1hdGgucm91bmQoc3lzLnJhbV91c2Vk"
        "L3N5cy5yYW1fdG90YWwqMTAwKTsKICAgIGNvbnN0IGRQY3Q9c3lzLmRpc2s/TWF0aC5yb3VuZChz"
        "eXMuZGlzay51c2VkL3N5cy5kaXNrLnRvdGFsKjEwMCk6MDsKICAgIGRvY3VtZW50LmdldEVsZW1l"
        "bnRCeUlkKCdtYycpLnRleHRDb250ZW50PWNwdS50b0ZpeGVkKDEpKyclJzsgZG9jdW1lbnQuZ2V0"
        "RWxlbWVudEJ5SWQoJ21jYicpLnN0eWxlLndpZHRoPWNwdSsnJSc7CiAgICBkb2N1bWVudC5nZXRF"
        "bGVtZW50QnlJZCgnbXInKS50ZXh0Q29udGVudD1mbXRCKHN5cy5yYW1fZnJlZSkrJyBsaWJyZSc7"
        "IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdtcmInKS5zdHlsZS53aWR0aD1yUGN0KyclJzsKICAg"
        "IGlmKHN5cy5kaXNrKXtkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbWQnKS50ZXh0Q29udGVudD1m"
        "bXRCKHN5cy5kaXNrLmZyZWUpKycgbGlicmUnOyBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbWRi"
        "Jykuc3R5bGUud2lkdGg9ZFBjdCsnJSc7fQoKICAgIGlmKG0ubW9udGhfc3RhcnQpewogICAgICBj"
        "b25zdCBkMD1uZXcgRGF0ZShtLm1vbnRoX3N0YXJ0KTsKICAgICAgZG9jdW1lbnQuZ2V0RWxlbWVu"
        "dEJ5SWQoJ21vbnRoTGFiZWwnKS50ZXh0Q29udGVudD0KICAgICAgICBgKCR7ZDAudG9Mb2NhbGVE"
        "YXRlU3RyaW5nKCdmci1GUicse21vbnRoOidsb25nJyx5ZWFyOidudW1lcmljJ30pfSlgOwogICAg"
        "fQogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ21VcCcpLnRleHRDb250ZW50ICAgID0gZm10"
        "QihOdW1iZXIobS5tb250aF91cGxvYWQpfHwwKTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlk"
        "KCdtRGwnKS50ZXh0Q29udGVudCAgICA9IGZtdEIoTnVtYmVyKG0ubW9udGhfZG93bmxvYWQpfHww"
        "KTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdtVG90YWwnKS50ZXh0Q29udGVudCA9IGZt"
        "dEIoKE51bWJlcihtLm1vbnRoX3VwbG9hZCl8fDApKyhOdW1iZXIobS5tb250aF9kb3dubG9hZCl8"
        "fDApKTsKICAgIGNvbnN0IHJMaXN0ID0gbS5yZXNlbGxlcnN8fFtdOwogICAgZG9jdW1lbnQuZ2V0"
        "RWxlbWVudEJ5SWQoJ21SZXNlbGxlcnMnKS5pbm5lckhUTUwgPSByTGlzdC5sZW5ndGgKICAgICAg"
        "PyByTGlzdC5tYXAocj0+ewogICAgICAgICAgY29uc3QgdG90PShOdW1iZXIoci5tb250aF91cGxv"
        "YWQpfHwwKSsoTnVtYmVyKHIubW9udGhfZG93bmxvYWQpfHwwKTsKICAgICAgICAgIHJldHVybiBg"
        "PGRpdiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDAsMjMwLDgwLC4xMik7Ym9yZGVyOjFweCBzb2xp"
        "ZCByZ2JhKDAsMjMwLDgwLC4yNSk7Ym9yZGVyLXJhZGl1czouNHJlbTtwYWRkaW5nOi4zcmVtIC42"
        "cmVtO2ZvbnQtc2l6ZTouNzJyZW0iPgogICAgICAgICAgICA8c3BhbiBzdHlsZT0iY29sb3I6dmFy"
        "KC0tY3lhbik7Zm9udC13ZWlnaHQ6NjAwIj4ke2VzYyhyLnVzZXJuYW1lKX08L3NwYW4+CiAgICAg"
        "ICAgICAgIDxzcGFuIHN0eWxlPSJjb2xvcjp2YXIoLS1tdXRlZCk7bWFyZ2luLWxlZnQ6LjNyZW0i"
        "PiR7Zm10Qih0b3QpfTwvc3Bhbj4KICAgICAgICAgIDwvZGl2PmA7CiAgICAgICAgfSkuam9pbign"
        "JykKICAgICAgOiAnPHNwYW4gc3R5bGU9ImNvbG9yOnZhcigtLW11dGVkKTtmb250LXNpemU6Ljc1"
        "cmVtIj5BdWN1bmUgZG9ubsOpZSBjZSBtb2lzPC9zcGFuPic7CgogICAgZG9jdW1lbnQuZ2V0RWxl"
        "bWVudEJ5SWQoJ2RyJykuaW5uZXJIVE1MID0gZC5yZXNlbGxlcnMubGVuZ3RoID8gZC5yZXNlbGxl"
        "cnMubWFwKHI9PnsKICAgICAgY29uc3QgZXg9aXNFeHAoci5leHBpcmVzX2F0KSxkeT1kTGVmdChy"
        "LmV4cGlyZXNfYXQpLHBjdD1yLm1heF91c2Vycz4wP01hdGgubWluKDEwMCwoci51c2VkX3VzZXJz"
        "L3IubWF4X3VzZXJzKSoxMDApLnRvRml4ZWQoMCk6MDsKICAgICAgcmV0dXJuIGA8dHI+PHRkIGNs"
        "YXNzPSJubSI+JHtlc2Moci51c2VybmFtZSl9IDxidXR0b24gY2xhc3M9ImJ0biBidG4tYyBidG4t"
        "c20iIG9uY2xpY2s9Im9wZW5FUigke3IuaWR9KSIgdGl0bGU9Ik1vZGlmaWVyIGxlIHJldmVuZGV1"
        "ciI+4pyOPC9idXR0b24+PC90ZD48dGQ+JHtyLnVzZWRfdXNlcnN9PC90ZD48dGQ+PGRpdiBzdHls"
        "ZT0iZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6LjRyZW0iPjxkaXYgY2xhc3M9"
        "InByZyIgc3R5bGU9IndpZHRoOjY1cHgiPjxkaXYgY2xhc3M9InByZy1iIiBzdHlsZT0id2lkdGg6"
        "JHtwY3R9JSI+PC9kaXY+PC9kaXY+PHNwYW4gY2xhc3M9Im11dGVkIHNtIj4ke3BjdH0lPC9zcGFu"
        "PjwvZGl2PjwvdGQ+PHRkPiR7Zm10QihwYXJzZUludChyLnVwbG9hZHx8MCkrcGFyc2VJbnQoci5k"
        "b3dubG9hZHx8MCkpfTwvdGQ+PHRkPiR7ZXNjKGZtdERUKHIuZXhwaXJlc19hdCkpfSA8c3BhbiBj"
        "bGFzcz0ibXV0ZWQgc20iPiR7Zm10RExlZnQoci5leHBpcmVzX2F0KX08L3NwYW4+PC90ZD48dGQ+"
        "JHtleD8nPHNwYW4gY2xhc3M9ImIgYnIiPkVYUElSw4k8L3NwYW4+JzpyLmlzX2FjdGl2ZT8nPHNw"
        "YW4gY2xhc3M9ImIgYmciPkFDVElGPC9zcGFuPic6JzxzcGFuIGNsYXNzPSJiIGJyIj5PRkY8L3Nw"
        "YW4+J308L3RkPjwvdHI+YDsKICAgIH0pLmpvaW4oJycpIDogJzx0cj48dGQgY29sc3Bhbj0iNiIg"
        "c3R5bGU9InRleHQtYWxpZ246Y2VudGVyO3BhZGRpbmc6MS41cmVtO2NvbG9yOnZhcigtLW11dGVk"
        "KSI+QXVjdW4gcmV2ZW5kZXVyPC90ZD48L3RyPic7CiAgICBjb25zdCBjbCA9IGF3YWl0IEFQSS5n"
        "ZXQoJy9hcGkvYWRtaW4vY2xpZW50cycpOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2Rj"
        "JykuaW5uZXJIVE1MID0gY2wuc2xpY2UoMCw2KS5tYXAoYz0+YDx0cj48dGQgY2xhc3M9Im5tIj4k"
        "e2VzYyhjLnVzZXJuYW1lKX08L3RkPjx0ZD4ke3RiYWRnZShlc2MoYy50dW5uZWxfdHlwZSkpfTwv"
        "dGQ+PHRkPiR7Yy5yZXNlbGxlcl9uYW1lID8gZXNjKGMucmVzZWxsZXJfbmFtZSkgOiAnPHNwYW4g"
        "Y2xhc3M9Im11dGVkIj5hZG1pbjwvc3Bhbj4nfTwvdGQ+PHRkPiR7ZXNjKGZtdERUKGMuZXhwaXJl"
        "c19hdCkpfSA8c3BhbiBjbGFzcz0ibXV0ZWQgc20iPiR7Zm10RExlZnQoYy5leHBpcmVzX2F0KX08"
        "L3NwYW4+JHtpc0V4cChjLmV4cGlyZXNfYXQpPyc8c3BhbiBjbGFzcz0iYiBiciIgc3R5bGU9Im1h"
        "cmdpbi1sZWZ0Oi4zcmVtIj5FWFA8L3NwYW4+JzonJ308L3RkPjx0ZD4ke2MuaXNfYWN0aXZlJiYh"
        "aXNFeHAoYy5leHBpcmVzX2F0KT8nPHNwYW4gY2xhc3M9ImIgYmciPkFDVElGPC9zcGFuPic6Jzxz"
        "cGFuIGNsYXNzPSJiIGJyIj5JTkFDVElGPC9zcGFuPid9PC90ZD48L3RyPmApLmpvaW4oJycpfHwn"
        "PHRyPjx0ZCBjb2xzcGFuPSI1IiBzdHlsZT0idGV4dC1hbGlnbjpjZW50ZXI7cGFkZGluZzoxLjVy"
        "ZW07Y29sb3I6dmFyKC0tbXV0ZWQpIj5BdWN1biBjbGllbnQ8L3RkPjwvdHI+JzsKICB9IGNhdGNo"
        "KGUpe1RvYXN0LmUoJ0Rhc2hib2FyZDogJytlLm1lc3NhZ2UpO30KfQoKYXN5bmMgZnVuY3Rpb24g"
        "Y29uZmlybU1vbnRoUmVzZXQoKSB7CiAgaWYoIWNvbmZpcm0oJ+KaoO+4jyBSw6lpbml0aWFsaXNl"
        "ciBsZXMgc3RhdGlzdGlxdWVzIGR1IG1vaXMgcHLDqWPDqWRlbnQgP1xuXG5DZXR0ZSBhY3Rpb24g"
        "c3VwcHJpbWUgbGVzIGRvbm7DqWVzIGRlIGNvbnNvbW1hdGlvbiBhcmNoaXbDqWVzLlxuTGVzIHN0"
        "YXRzIGR1IG1vaXMgY291cmFudCBzb250IGNvbnNlcnbDqWVzLicpKSByZXR1cm47CiAgdHJ5IHsK"
        "ICAgIGF3YWl0IEFQSS5wb3N0KCcvYXBpL2FkbWluL3N0YXRzL3Jlc2V0LW1vbnRobHknLCB7fSk7"
        "CiAgICBUb2FzdC5zKCdTdGF0aXN0aXF1ZXMgcsOpaW5pdGlhbGlzw6llcycpOwogICAgbG9hZERh"
        "c2goKTsKICB9IGNhdGNoKGUpeyBUb2FzdC5lKGUubWVzc2FnZSk7IH0KfQoKLy8gPT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIENS"
        "w4lFUiBUVU5ORUwKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09CmxldCBzZWxUdW5uZWw9Jyc7CmNvbnN0IHNlc3NDPVtdOwoKZnVu"
        "Y3Rpb24gc2VsVChlbCwgdCkgewogIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJy50YzInKS5m"
        "b3JFYWNoKGM9PmMuY2xhc3NMaXN0LnJlbW92ZSgnc2VsJykpOwogIGVsLmNsYXNzTGlzdC5hZGQo"
        "J3NlbCcpOyBzZWxUdW5uZWw9dDsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndHN2JykudGV4"
        "dENvbnRlbnQ9dC50b1VwcGVyQ2FzZSgpOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0c2Vs"
        "Jykuc3R5bGUuZGlzcGxheT0nYmxvY2snOwoKICAvLyBBZGFwdGVyIGwnaW50ZXJmYWNlIHNlbG9u"
        "IGxlIHR5cGUgZGUgdHVubmVsCiAgY29uc3QgdXVpZEluZm8gPSBkb2N1bWVudC5nZXRFbGVtZW50"
        "QnlJZCgndXVpZC1pbmZvJyk7CiAgY29uc3QgcGFzc1JvdyAgPSBkb2N1bWVudC5nZXRFbGVtZW50"
        "QnlJZCgncGFzcy1yb3cnKTsKICBjb25zdCBwYXNzSGludCA9IGRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdwYXNzLWhpbnQnKTsKCiAgLy8gVHVubmVscyBxdWkgdXRpbGlzZW50IFVVSUQgKHBhcyBk"
        "ZSBwYXNzd29yZCBtYW51ZWxzKQogIGNvbnN0IHhyYXlUeXBlcyAgPSBbJ3ZtZXNzJywndmxlc3Mn"
        "LCd0cm9qYW4nXTsKICAvLyBUdW5uZWxzIHF1aSB1dGlsaXNlbnQgcGFzc3dvcmQKICBjb25zdCBw"
        "YXNzVHlwZXMgID0gWydzc2gtbXVsdGknLCdzc2gtd3MnLCdzc2gtc3NsJywnc3NoLXNsb3dkbnMn"
        "LCdzc2gtdWRwJywndWRwLXppdnBuJywndWRwLWh5c3RlcmlhJ107CiAgLy8gVjJSYXkgOiBVVUlE"
        "IGF1dG8gKyBwYXNzd29yZCBub24gdXRpbGlzw6kKICBjb25zdCB2MnJheVR5cGVzID0gWyd2MnJh"
        "eS1mYXN0ZG5zJ107CgogIGlmICh4cmF5VHlwZXMuaW5jbHVkZXModCkpIHsKICAgIGlmKHV1aWRJ"
        "bmZvKSB1dWlkSW5mby5zdHlsZS5kaXNwbGF5PSdibG9jayc7CiAgICBpZihwYXNzUm93KSAgcGFz"
        "c1Jvdy5zdHlsZS5kaXNwbGF5PSdub25lJzsKICAgIGlmKHBhc3NIaW50KSBwYXNzSGludC50ZXh0"
        "Q29udGVudD0nVVVJRCBnw6luw6lyw6kgYXV0b21hdGlxdWVtZW50IOKAlCBwYXMgZGUgbW90IGRl"
        "IHBhc3NlIHJlcXVpcyc7CiAgfSBlbHNlIGlmICh2MnJheVR5cGVzLmluY2x1ZGVzKHQpKSB7CiAg"
        "ICBpZih1dWlkSW5mbykgdXVpZEluZm8uc3R5bGUuZGlzcGxheT0nYmxvY2snOwogICAgaWYocGFz"
        "c1JvdykgIHBhc3NSb3cuc3R5bGUuZGlzcGxheT0nbm9uZSc7CiAgICBpZihwYXNzSGludCkgcGFz"
        "c0hpbnQudGV4dENvbnRlbnQ9J1VVSUQgZ8OpbsOpcsOpIGF1dG9tYXRpcXVlbWVudCAoVkxFU1Mg"
        "VENQIHBvcnQgNTQwMSknOwogIH0gZWxzZSB7CiAgICAvLyBTU0ggZXQgVURQIDogcGFzc3dvcmQg"
        "cmVxdWlzCiAgICBpZih1dWlkSW5mbykgdXVpZEluZm8uc3R5bGUuZGlzcGxheT0nbm9uZSc7CiAg"
        "ICBpZihwYXNzUm93KSAgcGFzc1Jvdy5zdHlsZS5kaXNwbGF5PSdmbGV4JzsKICAgIGlmKHBhc3NI"
        "aW50KSBwYXNzSGludC50ZXh0Q29udGVudCA9IHBhc3NUeXBlcy5pbmNsdWRlcyh0KQogICAgICA/"
        "ICh0LnN0YXJ0c1dpdGgoJ3VkcCcpID8gJ1Bhc3N3b3JkIHBvdXIgVURQIChmb3JtYXQgdXNlcnMu"
        "bGlzdCknIDogJ01vdCBkZSBwYXNzZSBTU0ggTGludXggKHRvdXMgbGVzIG1vZGVzIGluY2x1cykn"
        "KQogICAgICA6ICcnOwogIH0KfQoKZnVuY3Rpb24gZ2VuUCgpIHsKICBjb25zdCBjPSdhYmNkZWZn"
        "aGlqa2xtbm9wcXJzdHV2d3h5ekFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaMDEyMzQ1Njc4OUAj"
        "ISc7CiAgbGV0IHA9Jyc7IGZvcihsZXQgaT0wO2k8MTI7aSsrKSBwKz1jW01hdGguZmxvb3IoTWF0"
        "aC5yYW5kb20oKSpjLmxlbmd0aCldOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjcCcpLnZh"
        "bHVlPXA7Cn0KCmZ1bmN0aW9uIHRvZ2dsZVB3KGlkLCBidG4pIHsKICBjb25zdCBpbnAgPSBkb2N1"
        "bWVudC5nZXRFbGVtZW50QnlJZChpZCk7CiAgaWYgKGlucC50eXBlID09PSAncGFzc3dvcmQnKSB7"
        "IGlucC50eXBlID0gJ3RleHQnOyAgYnRuLnRleHRDb250ZW50ID0gJ/CfmYgnOyB9CiAgZWxzZSAg"
        "ICAgICAgICAgICAgICAgICAgICAgICB7IGlucC50eXBlID0gJ3Bhc3N3b3JkJzsgYnRuLnRleHRD"
        "b250ZW50ID0gJ/CfkYEnOyB9Cn0KCi8vIOKUgOKUgOKUgCBHw6luw6hyZSBsZSBsaWVuIHZtZXNz"
        "IGJhc2U2NCDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKZnVuY3Rpb24gYjY0"
        "KG9iail7IHJldHVybiBidG9hKHVuZXNjYXBlKGVuY29kZVVSSUNvbXBvbmVudChKU09OLnN0cmlu"
        "Z2lmeShvYmopKSkpOyB9CgpmdW5jdGlvbiBidWlsZFZtZXNzTGluayhuYW1lLCBkb21haW4sIHBv"
        "cnQsIHV1aWQsIG5ldCwgcGF0aF8sIHRscyl7CiAgcmV0dXJuICd2bWVzczovLycrYjY0KHt2Oicy"
        "JyxwczpuYW1lLGFkZDpkb21haW4scG9ydDpTdHJpbmcocG9ydCksaWQ6dXVpZCxhaWQ6MCxuZXQs"
        "dHlwZTonbm9uZScsaG9zdDpkb21haW4scGF0aDpwYXRoXyx0bHMsc25pOnRscz09PSd0bHMnP2Rv"
        "bWFpbjonJ30pOwp9CgovLyDilIDilIDilIAgUmVuZHUgZHUgbWVzc2FnZSBzZWxvbiBsZSB0eXBl"
        "IGRlIHR1bm5lbCDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIAKZnVuY3Rpb24gcmVuZGVyVHVubmVsUmVzdWx0KHJlcykgewogIGNvbnN0IFYgPSBy"
        "ZXMudnBzSW5mbyB8fCB7fTsKICBjb25zdCBUUiA9IHJlcy50dW5uZWxSZXN1bHQgfHwge307CiAg"
        "Y29uc3QgQ0kgPSBUUi5jb25maWdfaW5mbyB8fCB7fTsKCiAgY29uc3QgZG9tYWluICAgICAgPSBD"
        "SS5kb21haW4gICAgICB8fCBWLmRvbWFpbiAgICAgICAgfHwgJ+KAlCc7CiAgY29uc3QgeHJheURv"
        "bWFpbiAgPSBWLnhyYXlfZG9tYWluICB8fCBkb21haW47CiAgY29uc3QgdjJEb21haW4gICAgPSBW"
        "LnYycmF5X2RvbWFpbiB8fCBkb21haW47CiAgY29uc3QgaG9zdElwICAgICAgPSBWLmhvc3RfaXAg"
        "ICAgICB8fCAn4oCUJzsKICBjb25zdCBzbG93S2V5ICAgICA9IFYuc2xvd2Ruc19rZXkgIHx8IENJ"
        "LnNsb3dkbnNfa2V5ICB8fCAn4oCUJzsKICBjb25zdCBzbG93TnMgICAgICA9IFYuc2xvd2Ruc19u"
        "cyAgIHx8IENJLnNsb3dkbnNfbnMgICB8fCAn4oCUJzsKICBjb25zdCB1ICAgICAgICAgICA9IHJl"
        "cy51c2VybmFtZTsKICBjb25zdCBwdyAgICAgICAgICA9IHJlcy5wYXNzd29yZDsKICBjb25zdCB1"
        "dWlkICAgICAgICA9IHJlcy51dWlkOwogIGNvbnN0IGV4cCAgICAgICAgID0gKHJlcy5leHBpcmVz"
        "X2F0fHwnJykuc3BsaXQoJ1QnKVswXTsKICBjb25zdCBleHBIICAgICAgICA9IHJlcy5leHBpcmVz"
        "X2F0CiAgICA/IG5ldyBEYXRlKHJlcy5leHBpcmVzX2F0KS50b0xvY2FsZURhdGVTdHJpbmcoJ2Zy"
        "LUZSJykrJyAnCiAgICAgICtuZXcgRGF0ZShyZXMuZXhwaXJlc19hdCkudG9Mb2NhbGVUaW1lU3Ry"
        "aW5nKCdmci1GUicse2hvdXI6JzItZGlnaXQnLG1pbnV0ZTonMi1kaWdpdCd9KQogICAgOiAn4oCU"
        "JzsKICBjb25zdCB0ICAgICAgICAgICA9IHJlcy50dW5uZWxfdHlwZTsKICBjb25zdCBvayAgICAg"
        "ICAgICA9IFRSLm9rICE9PSBmYWxzZTsKICBjb25zdCBkbEdiICAgICAgICA9IHJlcy5kYXRhX2xp"
        "bWl0X2diIHx8IDA7CiAgY29uc3QgcXVvdGFMaW5lICAgPSBkbEdiID4gMAogICAgPyBgPGRpdiBj"
        "bGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+TiiBRdW90YSBEYXRhPC9zcGFuPjxz"
        "cGFuIGNsYXNzPSJ0ci12IiBzdHlsZT0iY29sb3I6dmFyKC0tY3lhbikiPiR7ZGxHYn0gR288L3Nw"
        "YW4+PC9kaXY+YAogICAgOiBgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+"
        "8J+TiiBRdW90YSBEYXRhPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12IG11dGVkIj5JbGxpbWl0w6kg"
        "4oiePC9zcGFuPjwvZGl2PmA7CgogIGNvbnN0IHN0YXR1c0xpbmUgID0gb2sKICAgID8gYDxkaXYg"
        "Y2xhc3M9InRyLXN0YXR1cyBvayI+4pyFIEluamVjdMOpIGRhbnMgbGEgY29uZmlndXJhdGlvbiBz"
        "eXN0w6htZTwvZGl2PmAKICAgIDogYDxkaXYgY2xhc3M9InRyLXN0YXR1cyB3YXJuIj7imqDvuI8g"
        "VsOpcmlmaWV6IGxlcyBsb2dzIOKAlCBzZXJ2aWNlIHBldXQtw6p0cmUgYXJyw6p0w6k8L2Rpdj5g"
        "OwoKICAvLyDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIAKICAvLyBVRFAgWklWUE4KICAvLyDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKICBpZiAodCA9"
        "PT0gJ3VkcC16aXZwbicpIHsKICAgIGNvbnN0IHBvcnQgPSBDSS5wb3J0IHx8ICc1NjY3JzsKICAg"
        "IGNvbnN0IG9iZnMgPSBDSS5vYmZzIHx8ICd6aXZwbic7CiAgICByZXR1cm4gYDxkaXYgY2xhc3M9"
        "InRyLWJsb2NrIHVkcCI+CiAgICAgIDxkaXYgY2xhc3M9InRyLXRpdGxlIj7inIUg8J2XqPCdl6fw"
        "nZec8J2Xn/Cdl5zwnZem8J2XlPCdl6fwnZeY8J2XqPCdl6Ug8J2XlvCdl6XwnZeY8J2XmDwvZGl2"
        "PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1zZXAiPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1y"
        "b3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn4yQIERvbWFpbmU8L3NwYW4+PHNwYW4gY2xhc3M9InRy"
        "LXYiPiR7ZXNjKGRvbWFpbil9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJj"
        "cCgnJHtlc2MoZG9tYWluKX0nKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNz"
        "PSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn46tIE9iZnM8L3NwYW4+PHNwYW4gY2xhc3M9"
        "InRyLXYiPiR7ZXNjKG9iZnMpfTwvc3Bhbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93"
        "Ij48c3BhbiBjbGFzcz0idHItayI+8J+RpCBVc2VybmFtZTwvc3Bhbj48c3BhbiBjbGFzcz0idHIt"
        "diBoaSI+JHtlc2ModSl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgn"
        "JHtlc2ModSl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93"
        "Ij48c3BhbiBjbGFzcz0idHItayI+8J+UkCBQYXNzd29yZDwvc3Bhbj48c3BhbiBjbGFzcz0idHIt"
        "diBwdyI+JHtlc2MocHcpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3Ao"
        "JyR7ZXNjKHB3KX0nKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1y"
        "b3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5OFIEV4cGlyZTwvc3Bhbj48c3BhbiBjbGFzcz0idHIt"
        "diI+JHtlc2MoZXhwSCl9PC9zcGFuPjwvZGl2PgogICAgICAke3F1b3RhTGluZX0KICAgICAgPGRp"
        "diBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+UjCBQb3J0PC9zcGFuPjxzcGFu"
        "IGNsYXNzPSJ0ci12Ij4ke2VzYyhwb3J0KX08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9"
        "InRyLXNlcCI+PC9kaXY+CiAgICAgICR7c3RhdHVzTGluZX0KICAgIDwvZGl2PmA7CiAgfQoKICAv"
        "LyDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIAKICAvLyBVRFAgSFlTVEVSSUEKICAvLyDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKICBpZiAodCA9PT0g"
        "J3VkcC1oeXN0ZXJpYScpIHsKICAgIGNvbnN0IHBvcnRSYW5nZSA9IENJLnBvcnRfcmFuZ2UgfHwg"
        "YCR7Q0kucG9ydHx8JzIwMDAwJ30tNTAwMDBgOwogICAgY29uc3Qgb2JmcyAgICAgID0gQ0kub2Jm"
        "cyB8fCAnaHlzdGVyaWEnOwogICAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJ0ci1ibG9jayB1ZHAiPgog"
        "ICAgICA8ZGl2IGNsYXNzPSJ0ci10aXRsZSI+4pyFIPCdl6jwnZen8J2XnPCdl5/wnZec8J2XpvCd"
        "l5TwnZen8J2XmPCdl6jwnZelIPCdl5bwnZel8J2XmPCdl5g8L2Rpdj4KICAgICAgPGRpdiBjbGFz"
        "cz0idHItc2VwIj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0i"
        "dHItayI+8J+MkCBEb21haW5lPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2VzYyhkb21haW4p"
        "fTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKGRvbWFpbil9"
        "JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBj"
        "bGFzcz0idHItayI+8J+OrSBPYmZzPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2VzYyhvYmZz"
        "KX08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRy"
        "LWsiPvCfkaQgVXNlcm5hbWU8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYgaGkiPiR7ZXNjKHUpfTwv"
        "c3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKHUpfScpIj7wn5OL"
        "PC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRy"
        "LWsiPvCflJAgUGFzc3dvcmQ8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYgcHciPiR7ZXNjKHB3KX08"
        "L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyhwdyl9JykiPvCf"
        "k4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0i"
        "dHItayI+8J+ThSBFeHBpcmU8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKGV4cEgpfTwv"
        "c3Bhbj48L2Rpdj4KICAgICAgJHtxdW90YUxpbmV9CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+"
        "PHNwYW4gY2xhc3M9InRyLWsiPvCflIwgUG9ydDwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtl"
        "c2MocG9ydFJhbmdlKX08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXNlcCI+PC9k"
        "aXY+CiAgICAgICR7c3RhdHVzTGluZX0KICAgIDwvZGl2PmA7CiAgfQoKICAvLyDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAK"
        "ICAvLyBYUkFZIOKAlCBWTUVTUyAvIFZMRVNTIC8gVFJPSkFOCiAgLy8g4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSACiAgaWYg"
        "KFsndm1lc3MnLCd2bGVzcycsJ3Ryb2phbiddLmluY2x1ZGVzKHQpKSB7CiAgICBjb25zdCBwcm90"
        "byAgICAgPSB0LnRvVXBwZXJDYXNlKCk7CiAgICBjb25zdCBwb3J0VGxzICAgPSA4NDQzOwogICAg"
        "Y29uc3QgcG9ydE50bHMgID0gODg4MDsKICAgIGNvbnN0IHBhdGhNYXAgICA9IHsgdm1lc3M6Jy92"
        "bWVzcycsIHZsZXNzOicvdmxlc3MnLCB0cm9qYW46Jy90cm9qYW4nIH07CiAgICBjb25zdCBncnBj"
        "TWFwICAgPSB7IHZtZXNzOid2bWVzcy1ncnBjJywgdmxlc3M6J3ZsZXNzLWdycGMnLCB0cm9qYW46"
        "J3Ryb2phbi1ncnBjJyB9OwogICAgY29uc3Qgd3NQYXRoICAgID0gcGF0aE1hcFt0XSB8fCBgLyR7"
        "dH1gOwogICAgY29uc3QgZ3JwY05hbWUgID0gZ3JwY01hcFt0XSB8fCBgJHt0fS1ncnBjYDsKICAg"
        "IGNvbnN0IHhodHRwUGF0aCA9IHQgPT09ICd0cm9qYW4nID8gJy90cm9qYW4teGh0dHAnIDogKHQg"
        "PT09ICd2bGVzcycgPyAnL3ZsZXNzLXhodHRwJyA6ICcnKTsKICAgIGNvbnN0IGh1cFBhdGggICA9"
        "IHQgPT09ICd2bGVzcycgPyAnL3ZsZXNzLWh1cGdyYWRlJyA6ICcnOwoKICAgIGxldCBsaW5rVGxz"
        "PScnLCBsaW5rTnRscz0nJywgbGlua0dycGM9Jyc7CiAgICBsZXQgbGlua1RjcFRscz0nJywgbGlu"
        "a1RjcE50bHM9JycsIGxpbmtYaHR0cD0nJywgbGlua0h1cD0nJzsKCiAgICBpZiAodCA9PT0gJ3Zt"
        "ZXNzJykgewogICAgICBsaW5rVGxzICA9IGJ1aWxkVm1lc3NMaW5rKHUsIHhyYXlEb21haW4sIHBv"
        "cnRUbHMsICB1dWlkLCAnd3MnLCAgIHdzUGF0aCwgJ3RscycpOwogICAgICBsaW5rTnRscyA9IGJ1"
        "aWxkVm1lc3NMaW5rKHUsIHhyYXlEb21haW4sIHBvcnROdGxzLCB1dWlkLCAnd3MnLCAgIHdzUGF0"
        "aCwgJ25vbmUnKTsKICAgICAgbGlua0dycGMgPSBidWlsZFZtZXNzTGluayh1LCB4cmF5RG9tYWlu"
        "LCBwb3J0VGxzLCAgdXVpZCwgJ2dycGMnLCBncnBjTmFtZSwgJ3RscycpOwogICAgfSBlbHNlIGlm"
        "ICh0ID09PSAndHJvamFuJykgewogICAgICBjb25zdCBwdyA9IHV1aWQ7CiAgICAgIGxpbmtUbHMg"
        "ID0gYCR7dH06Ly8ke3B3fUAke3hyYXlEb21haW59OiR7cG9ydFRsc30/c2VjdXJpdHk9dGxzJnR5"
        "cGU9d3MmcGF0aD0ke3dzUGF0aH0maG9zdD0ke3hyYXlEb21haW59JnNuaT0ke3hyYXlEb21haW59"
        "IyR7dX1gOwogICAgICBsaW5rTnRscyA9IGAke3R9Oi8vJHtwd31AJHt4cmF5RG9tYWlufToke3Bv"
        "cnROdGxzfT9zZWN1cml0eT1ub25lJnR5cGU9d3MmcGF0aD0ke3dzUGF0aH0maG9zdD0ke3hyYXlE"
        "b21haW59IyR7dX1gOwogICAgICBsaW5rR3JwYyA9IGAke3R9Oi8vJHtwd31AJHt4cmF5RG9tYWlu"
        "fToke3BvcnRUbHN9P21vZGU9Z3JwYyZzZWN1cml0eT10bHMmc2VydmljZU5hbWU9JHtncnBjTmFt"
        "ZX0jJHt1fWA7CiAgICAgIGxpbmtUY3BUbHMgPSBgJHt0fTovLyR7cHd9QCR7eHJheURvbWFpbn06"
        "JHtwb3J0VGxzfT9zZWN1cml0eT10bHMmdHlwZT10Y3AmaGVhZGVyVHlwZT1ub25lJnNuaT0ke3hy"
        "YXlEb21haW59IyR7dX0tVENQLVRMU2A7CiAgICAgIGxpbmtUY3BOdGxzID0gYCR7dH06Ly8ke3B3"
        "fUAke3hyYXlEb21haW59OiR7cG9ydE50bHN9P3NlY3VyaXR5PW5vbmUmdHlwZT10Y3AmaGVhZGVy"
        "VHlwZT1ub25lIyR7dX0tVENQYDsKICAgICAgbGlua1hodHRwID0gYCR7dH06Ly8ke3B3fUAke3hy"
        "YXlEb21haW59OiR7cG9ydFRsc30/c2VjdXJpdHk9dGxzJnR5cGU9eGh0dHAmcGF0aD0ke3hodHRw"
        "UGF0aH0maG9zdD0ke3hyYXlEb21haW59JnNuaT0ke3hyYXlEb21haW59IyR7dX0tWEhUVFBgOwog"
        "ICAgfSBlbHNlIHsKICAgICAgLy8gdmxlc3MKICAgICAgbGlua1RscyAgPSBgJHt0fTovLyR7dXVp"
        "ZH1AJHt4cmF5RG9tYWlufToke3BvcnRUbHN9P3NlY3VyaXR5PXRscyZ0eXBlPXdzJnBhdGg9JHt3"
        "c1BhdGh9Jmhvc3Q9JHt4cmF5RG9tYWlufSZzbmk9JHt4cmF5RG9tYWlufSMke3V9YDsKICAgICAg"
        "bGlua050bHMgPSBgJHt0fTovLyR7dXVpZH1AJHt4cmF5RG9tYWlufToke3BvcnROdGxzfT9zZWN1"
        "cml0eT1ub25lJnR5cGU9d3MmcGF0aD0ke3dzUGF0aH0maG9zdD0ke3hyYXlEb21haW59IyR7dX1g"
        "OwogICAgICBsaW5rR3JwYyA9IGAke3R9Oi8vJHt1dWlkfUAke3hyYXlEb21haW59OiR7cG9ydFRs"
        "c30/bW9kZT1ncnBjJnNlY3VyaXR5PXRscyZzZXJ2aWNlTmFtZT0ke2dycGNOYW1lfSMke3V9YDsK"
        "ICAgICAgbGlua1RjcFRscyA9IGAke3R9Oi8vJHt1dWlkfUAke3hyYXlEb21haW59OiR7cG9ydFRs"
        "c30/c2VjdXJpdHk9dGxzJnR5cGU9dGNwJmhlYWRlclR5cGU9bm9uZSZzbmk9JHt4cmF5RG9tYWlu"
        "fSMke3V9LVRDUC1UTFNgOwogICAgICBsaW5rVGNwTnRscyA9IGAke3R9Oi8vJHt1dWlkfUAke3hy"
        "YXlEb21haW59OiR7cG9ydE50bHN9P3NlY3VyaXR5PW5vbmUmdHlwZT10Y3AmaGVhZGVyVHlwZT1u"
        "b25lIyR7dX0tVENQYDsKICAgICAgbGlua1hodHRwID0gYCR7dH06Ly8ke3V1aWR9QCR7eHJheURv"
        "bWFpbn06JHtwb3J0VGxzfT9zZWN1cml0eT10bHMmZW5jcnlwdGlvbj1ub25lJnR5cGU9eGh0dHAm"
        "cGF0aD0ke3hodHRwUGF0aH0maG9zdD0ke3hyYXlEb21haW59JnNuaT0ke3hyYXlEb21haW59IyR7"
        "dX0tWEhUVFBgOwogICAgICBsaW5rSHVwID0gYCR7dH06Ly8ke3V1aWR9QCR7eHJheURvbWFpbn06"
        "JHtwb3J0VGxzfT9zZWN1cml0eT10bHMmZW5jcnlwdGlvbj1ub25lJnR5cGU9aHR0cHVwZ3JhZGUm"
        "cGF0aD0ke2h1cFBhdGh9Jmhvc3Q9JHt4cmF5RG9tYWlufSZzbmk9JHt4cmF5RG9tYWlufSMke3V9"
        "LUhVUGA7CiAgICB9CgogICAgY29uc3QgY29weUxpbmsgPSAobGJsLCBsaW5rKSA9PgogICAgICBg"
        "PGRpdiBjbGFzcz0idHItbGluay1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1sayI+JHtsYmx9PC9zcGFu"
        "PjxzcGFuIGNsYXNzPSJ0ci1sdiI+JHtlc2MobGluayl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNw"
        "YnRuIiBvbmNsaWNrPSJjcChcYCR7ZXNjKGxpbmspfVxgKSI+8J+TizwvYnV0dG9uPjwvZGl2PmA7"
        "CgogICAgbGV0IGV4dHJhTGlua3MgPSAnJzsKICAgIGxldCBwYXRoSW5mb1Jvd3MgPSAnJzsKICAg"
        "IGlmICh0ID09PSAndHJvamFuJykgewogICAgICBwYXRoSW5mb1Jvd3MgPSBgCiAgICAgIDxkaXYg"
        "Y2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCfmoAgWEhUVFA8L3NwYW4+PHNwYW4g"
        "Y2xhc3M9InRyLXYiPlRMUyBbJHtlc2MoeGh0dHBQYXRoKX1dPC9zcGFuPjwvZGl2PmA7CiAgICAg"
        "IGV4dHJhTGlua3MgPSBgCiAgICAgIDxkaXYgY2xhc3M9InRyLXN1YmhlYWRlciI+VENQPC9kaXY+"
        "CiAgICAgICR7Y29weUxpbmsoJ+KUgyBUTFMgVENQJywgbGlua1RjcFRscyl9CiAgICAgICR7Y29w"
        "eUxpbmsoJ+KUgyBOb24tVExTIFRDUCcsIGxpbmtUY3BOdGxzKX0KICAgICAgPGRpdiBjbGFzcz0i"
        "dHItc3ViaGVhZGVyIj5YSFRUUDwvZGl2PgogICAgICAke2NvcHlMaW5rKCfilIMgWEhUVFAgVExT"
        "JywgbGlua1hodHRwKX1gOwogICAgfSBlbHNlIGlmICh0ID09PSAndmxlc3MnKSB7CiAgICAgIHBh"
        "dGhJbmZvUm93cyA9IGAKICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHIt"
        "ayI+8J+agCBYSFRUUDwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+VExTIFske2VzYyh4aHR0cFBh"
        "dGgpfV08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9"
        "InRyLWsiPuKshiBIVVA8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPlRMUyBbJHtlc2MoaHVwUGF0"
        "aCl9XTwvc3Bhbj48L2Rpdj5gOwogICAgICBleHRyYUxpbmtzID0gYAogICAgICA8ZGl2IGNsYXNz"
        "PSJ0ci1zdWJoZWFkZXIiPlRDUDwvZGl2PgogICAgICAke2NvcHlMaW5rKCfilIMgVExTIFRDUCcs"
        "IGxpbmtUY3BUbHMpfQogICAgICAke2NvcHlMaW5rKCfilIMgTm9uLVRMUyBUQ1AnLCBsaW5rVGNw"
        "TnRscyl9CiAgICAgIDxkaXYgY2xhc3M9InRyLXN1YmhlYWRlciI+WEhUVFA8L2Rpdj4KICAgICAg"
        "JHtjb3B5TGluaygn4pSDIFhIVFRQIFRMUycsIGxpbmtYaHR0cCl9CiAgICAgIDxkaXYgY2xhc3M9"
        "InRyLXN1YmhlYWRlciI+SFRUUFVwZ3JhZGU8L2Rpdj4KICAgICAgJHtjb3B5TGluaygn4pSDIEhV"
        "UCBUTFMnLCBsaW5rSHVwKX1gOwogICAgfQoKICAgIHJldHVybiBgPGRpdiBjbGFzcz0idHItYmxv"
        "Y2sgeHJheSI+CiAgICAgIDxkaXYgY2xhc3M9InRyLXRpdGxlIj7wn6epICR7cHJvdG99IOKAlCAk"
        "e2VzYyh1KX08L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc2VwIj48L2Rpdj4KICAgICAgPGRp"
        "diBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+ThCBVdGlsaXNhdGV1cjwvc3Bh"
        "bj48c3BhbiBjbGFzcz0idHItdiBoaSI+JHtlc2ModSl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNw"
        "YnRuIiBvbmNsaWNrPSJjcCgnJHtlc2ModSl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAg"
        "PGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+MkCBEb21haW5lPC9zcGFu"
        "PjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2VzYyh4cmF5RG9tYWlufHxkb21haW4pfTwvc3Bhbj48L2Rp"
        "dj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+UjCBQb3J0"
        "czwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+VExTIFske3BvcnRUbHN9XSB8IE5vbi1UTFMgWyR7"
        "cG9ydE50bHN9XSB8IGdSUEMgWyR7cG9ydFRsc31dPC9zcGFuPjwvZGl2PgogICAgICA8ZGl2IGNs"
        "YXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5SRIFVVSUQ8L3NwYW4+PHNwYW4gY2xh"
        "c3M9InRyLXYgdXUiPiR7ZXNjKHV1aWQpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25j"
        "bGljaz0iY3AoJyR7ZXNjKHV1aWQpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYg"
        "Y2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCfk4EgUGF0aHMgV1M8L3NwYW4+PHNw"
        "YW4gY2xhc3M9InRyLXYiPlRMUyBbJHtlc2Mod3NQYXRoKX1dIHwgTm9uLVRMUyBbJHtlc2Mod3NQ"
        "YXRoKX1dPC9zcGFuPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNz"
        "PSJ0ci1rIj7wn5OhIGdSUEM8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKGdycGNOYW1l"
        "KX08L3NwYW4+PC9kaXY+CiAgICAgICR7cGF0aEluZm9Sb3dzfQogICAgICA8ZGl2IGNsYXNzPSJ0"
        "ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5OFIEV4cGlyZTwvc3Bhbj48c3BhbiBjbGFzcz0i"
        "dHItdiI+JHtlc2MoZXhwSCl9PC9zcGFuPjwvZGl2PgogICAgICAke3F1b3RhTGluZX0KICAgICAg"
        "PGRpdiBjbGFzcz0idHItc2VwIj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItbGlua3MtaGVh"
        "ZGVyIj7il4/ilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHi"
        "lIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHi"
        "lIHil488L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc3ViaGVhZGVyIj5XZWJTb2NrZXQ8L2Rp"
        "dj4KICAgICAgJHtjb3B5TGluaygn4pSDIFRMUyBXUycsIGxpbmtUbHMpfQogICAgICAke2NvcHlM"
        "aW5rKCfilIMgTm9uLVRMUyBXUycsIGxpbmtOdGxzKX0KICAgICAgPGRpdiBjbGFzcz0idHItc3Vi"
        "aGVhZGVyIj5nUlBDPC9kaXY+CiAgICAgICR7Y29weUxpbmsoJ+KUgyBnUlBDIFRMUycsIGxpbmtH"
        "cnBjKX0KICAgICAgJHtleHRyYUxpbmtzfQogICAgICA8ZGl2IGNsYXNzPSJ0ci1saW5rcy1oZWFk"
        "ZXIiPuKXj+KUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKU"
        "geKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKU"
        "geKXjzwvZGl2PgogICAgICAke3N0YXR1c0xpbmV9CiAgICA8L2Rpdj5gOwogIH0KCiAgLy8g4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSACiAgLy8gU1NIIE1VTFRJUExFCiAgLy8g4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSACiAgaWYgKHQgPT09ICdzc2gt"
        "bXVsdGknIHx8IHQuc3RhcnRzV2l0aCgnc3NoJykpIHsKICAgIGNvbnN0IGhhc1Nsb3dEbnMgPSBz"
        "bG93S2V5ICYmIHNsb3dLZXkgIT09ICfigJQnOwogICAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJ0ci1i"
        "bG9jayBzc2giPgogICAgICA8ZGl2IGNsYXNzPSJ0ci10aXRsZSI+4pyoIPCdmYnwnZmK8J2ZkPCd"
        "mZHwnZmA8J2YvPCdmZAg8J2ZkPCdmY/wnZmE8J2Zh/CdmYTwnZmO8J2YvPCdmY/wnZmA8J2ZkPCd"
        "mY0g8J2YvvCdmY3wnZmA8J2ZgDwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1zZXAiPjwvZGl2"
        "PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn4yNIERvbWFp"
        "bmU8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKGRvbWFpbil9PC9zcGFuPjxidXR0b24g"
        "Y2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2MoZG9tYWluKX0nKSI+8J+TizwvYnV0dG9u"
        "PjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5OM"
        "IElQIEhvc3Q8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKGhvc3RJcCl9PC9zcGFuPjxi"
        "dXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2MoaG9zdElwKX0nKSI+8J+Tizwv"
        "YnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1r"
        "Ij7wn5GkIFV0aWxpc2F0ZXVyPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12IGhpIj4ke2VzYyh1KX08"
        "L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyh1KX0nKSI+8J+T"
        "izwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0"
        "ci1rIj7wn5SRIE1vdCBkZSBwYXNzZTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiBwdyI+JHtlc2Mo"
        "cHcpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKHB3KX0n"
        "KSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNs"
        "YXNzPSJ0ci1rIj7wn5OFIEV4cGlyZTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2MoZXhw"
        "SCl9PC9zcGFuPjwvZGl2PgogICAgICAke3F1b3RhTGluZX0KICAgICAgPGRpdiBjbGFzcz0idHIt"
        "c2VwIj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc2VjdGlvbi10aXRsZSI+8J+TsiBBUFBT"
        "IDogSFRUUCBJbmplY3RvciwgQ1VTVE9NLCBTT0NLU0lQLCBTU0MgWklWUE7igKY8L2Rpdj4KICAg"
        "ICAgPGRpdiBjbGFzcz0idHItbGluay1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1sayI+4p6h77iPIFNT"
        "SCBXUzwvc3Bhbj48c3BhbiBjbGFzcz0idHItbHYiPiR7ZXNjKGRvbWFpbil9OjgwQCR7ZXNjKHUp"
        "fToke2VzYyhwdyl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtl"
        "c2MoZG9tYWluKX06ODBAJHtlc2ModSl9OiR7ZXNjKHB3KX0nKSI+8J+TizwvYnV0dG9uPjwvZGl2"
        "PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1saW5rLXJvdyI+PHNwYW4gY2xhc3M9InRyLWxrIj7inqHv"
        "uI8gU1NML1RMUzwvc3Bhbj48c3BhbiBjbGFzcz0idHItbHYiPiR7ZXNjKGRvbWFpbil9OjQ0NEAk"
        "e2VzYyh1KX06JHtlc2MocHcpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0i"
        "Y3AoJyR7ZXNjKGRvbWFpbil9OjQ0NEAke2VzYyh1KX06JHtlc2MocHcpfScpIj7wn5OLPC9idXR0"
        "b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLWxpbmstcm93Ij48c3BhbiBjbGFzcz0idHIt"
        "bGsiPuKeoe+4jyBQUk9YWSBXUzwvc3Bhbj48c3BhbiBjbGFzcz0idHItbHYiPiR7ZXNjKGRvbWFp"
        "bil9OjkwOTBAJHtlc2ModSl9OiR7ZXNjKHB3KX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4i"
        "IG9uY2xpY2s9ImNwKCcke2VzYyhkb21haW4pfTo5MDkwQCR7ZXNjKHUpfToke2VzYyhwdyl9Jyki"
        "PvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItbGluay1yb3ciPjxzcGFu"
        "IGNsYXNzPSJ0ci1sayI+4p6h77iPIFNTSCBVRFA8L3NwYW4+PHNwYW4gY2xhc3M9InRyLWx2Ij4k"
        "e2VzYyhkb21haW4pfToxLTY1NTM1QCR7ZXNjKHUpfToke2VzYyhwdyl9PC9zcGFuPjxidXR0b24g"
        "Y2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2MoZG9tYWluKX06MS02NTUzNUAke2VzYyh1"
        "KX06JHtlc2MocHcpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRy"
        "LWxpbmstcm93Ij48c3BhbiBjbGFzcz0idHItbGsiPuKeoe+4jyBIQ1IgQ1VTVE9NPC9zcGFuPjxz"
        "cGFuIGNsYXNzPSJ0ci1sdiI+ODE4MDwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGlj"
        "az0iY3AoJzgxODAnKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1s"
        "aW5rLXJvdyI+PHNwYW4gY2xhc3M9InRyLWxrIj7inqHvuI8gQkhUVFAgKFdTKTwvc3Bhbj48c3Bh"
        "biBjbGFzcz0idHItbHYiPjgxPC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJj"
        "cCgnODEnKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1saW5rLXJv"
        "dyI+PHNwYW4gY2xhc3M9InRyLWxrIj7inqHvuI8gVlBOIERUVU5ORUw8L3NwYW4+PHNwYW4gY2xh"
        "c3M9InRyLWx2Ij43NDQzPC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgn"
        "NzQ0MycpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLWxpbmstcm93"
        "Ij48c3BhbiBjbGFzcz0idHItbGsiPuKeoe+4jyBTU0ggWEhUVFAgKFRMUyk8L3NwYW4+PHNwYW4g"
        "Y2xhc3M9InRyLWx2Ij45OTA8L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNw"
        "KCc5OTAnKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1zZXAiPjwv"
        "ZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1zZWN0aW9uLXRpdGxlIj7wn5OcIFBBWUxPQUQgV1M8"
        "L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcGF5bG9hZCI+R0VUIC8gSFRUUC8xLjFbY3JsZl1I"
        "b3N0OiBbaG9zdF1bY3JsZl1Db25uZWN0aW9uOiBVcGdyYWRlW2NybGZdVXNlci1BZ2VudDogW3Vh"
        "XVtjcmxmXVVwZ3JhZGU6IHdlYnNvY2tldFtjcmxmXVtjcmxmXTwvZGl2PgogICAgICA8YnV0dG9u"
        "IGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJ0dFVCAvIEhUVFAvMS4xW2NybGZdSG9zdDogW2hv"
        "c3RdW2NybGZdQ29ubmVjdGlvbjogVXBncmFkZVtjcmxmXVVzZXItQWdlbnQ6IFt1YV1bY3JsZl1V"
        "cGdyYWRlOiB3ZWJzb2NrZXRbY3JsZl1bY3JsZl0nKSI+8J+TiyBDb3BpZXIgcGF5bG9hZDwvYnV0"
        "dG9uPgogICAgICAke2hhc1Nsb3dEbnMgPyBgPGRpdiBjbGFzcz0idHItc2VwIj48L2Rpdj4KICAg"
        "ICAgPGRpdiBjbGFzcz0idHItc2VjdGlvbi10aXRsZSI+8J+agCBDT05GSUcgRkFTVEROUyAocG9y"
        "dCA1MzAwKTwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1r"
        "Ij7wn5SQIFB1YiBLRVk8L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXB1YmtleSI+"
        "JHtlc2Moc2xvd0tleSl9PC9kaXY+CiAgICAgIDxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNr"
        "PSJjcCgnJHtlc2Moc2xvd0tleSl9JykiPvCfk4sgQ29waWVyIGNsw6k8L2J1dHRvbj4KICAgICAg"
        "PGRpdiBjbGFzcz0idHItcm93IiBzdHlsZT0ibWFyZ2luLXRvcDouNXJlbSI+PHNwYW4gY2xhc3M9"
        "InRyLWsiPvCfjJAgTmFtZVNlcnZlcjwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2Moc2xv"
        "d05zKX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyhzbG93"
        "TnMpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+YCA6ICcnfQogICAgICA8ZGl2IGNsYXNzPSJ0ci1z"
        "ZXAiPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1zdGF0dXMgb2siPuKchSDwnZi+8J2ZivCd"
        "mYjwnZmL8J2Zj/CdmYAg8J2YvvCdmY3wnZmA8J2ZgCDwnZi88J2ZkfCdmYDwnZi+IPCdmY7wnZmQ"
        "8J2YvvCdmL7wnZmA8J2ZjjwvZGl2PgogICAgPC9kaXY+YDsKICB9CgogIC8vIOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgAog"
        "IC8vIFYyUkFZIEZBU1RETlMKICAvLyDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKICBpZiAodCA9PT0gJ3YycmF5LWZhc3Rk"
        "bnMnKSB7CiAgICBjb25zdCB2RG9tYWluICA9IHYyRG9tYWluIHx8IGRvbWFpbjsKICAgIGNvbnN0"
        "IHZsZXNzTGluayA9IGB2bGVzczovLyR7dXVpZH1AJHt2RG9tYWlufTo1NDAxP3R5cGU9dGNwJmVu"
        "Y3J5cHRpb249bm9uZSZob3N0PSR7dkRvbWFpbn0jJHt1fS1WTEVTUy1UQ1BgOwogICAgY29uc3Qg"
        "djJyYXlLZXkgPSBWLnNsb3dkbnNfa2V5X3YycmF5IHx8IENJLnNsb3dkbnNfa2V5X3YycmF5ICB8"
        "fCAn4oCUJzsKICAgIGNvbnN0IHYycmF5TnMgID0gVi5zbG93ZG5zX25zX3YycmF5ICB8fCBDSS5z"
        "bG93ZG5zX25zX3YycmF5ICAgfHwgJ+KAlCc7CiAgICBjb25zdCBoYXNTbG93RG5zID0gKHYycmF5"
        "S2V5ICYmIHYycmF5S2V5ICE9PSAn4oCUJykgfHwgKHYycmF5TnMgJiYgdjJyYXlOcyAhPT0gJ+KA"
        "lCcpOwogICAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJ0ci1ibG9jayB2MnJheSI+CiAgICAgIDxkaXYg"
        "Y2xhc3M9InRyLXRpdGxlIj7wn6epIFZMRVNTIFRDUCArIEZBU1RETlM8L2Rpdj4KICAgICAgPGRp"
        "diBjbGFzcz0idHItc2VwIj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBj"
        "bGFzcz0idHItayI+8J+ThCBVdGlsaXNhdGV1cjwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiBoaSI+"
        "JHtlc2ModSl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2Mo"
        "dSl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3Bh"
        "biBjbGFzcz0idHItayI+8J+MkCBEb21haW5lPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2Vz"
        "Yyh2RG9tYWluKX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2Vz"
        "Yyh2RG9tYWluKX0nKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1y"
        "b3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5SMIFBvcnRzPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12"
        "Ij5GYXN0RE5TIFVEUDogNTQwMCB8IFYyUmF5IFRDUDogNTQwMTwvc3Bhbj48L2Rpdj4KICAgICAg"
        "PGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+UkSBVVUlEPC9zcGFuPjxz"
        "cGFuIGNsYXNzPSJ0ci12IHV1Ij4ke2VzYyh1dWlkKX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3Bi"
        "dG4iIG9uY2xpY2s9ImNwKCcke2VzYyh1dWlkKX0nKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAg"
        "ICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5OFIEV4cGlyZTwvc3Bh"
        "bj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2MoZXhwSCl9PC9zcGFuPjwvZGl2PgogICAgICAke3F1"
        "b3RhTGluZX0KICAgICAgJHtoYXNTbG93RG5zID8gYDxkaXYgY2xhc3M9InRyLXNlcCI+PC9kaXY+"
        "CiAgICAgIDxkaXYgY2xhc3M9InRyLXNlY3Rpb24tdGl0bGUiPuKUgeKUgeKUgeKUgeKUgSBDT05G"
        "SUcgU0xPV0ROUyBQT1JUIDU0MDAg4pSB4pSB4pSB4pSB4pSBPC9kaXY+CiAgICAgIDxkaXYgY2xh"
        "c3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCflJAgQ2zDqSBwdWJsaXF1ZSBGYXN0RE5T"
        "PC9zcGFuPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1wdWJrZXkiPiR7ZXNjKHYycmF5S2V5"
        "KX08L2Rpdj4KICAgICAgPGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyh2"
        "MnJheUtleSl9JykiPvCfk4sgQ29waWVyIGNsw6k8L2J1dHRvbj4KICAgICAgPGRpdiBjbGFzcz0i"
        "dHItcm93IiBzdHlsZT0ibWFyZ2luLXRvcDouNXJlbSI+PHNwYW4gY2xhc3M9InRyLWsiPvCfjJAg"
        "TmFtZVNlcnZlcjwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2ModjJyYXlOcyl9PC9zcGFu"
        "PjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2ModjJyYXlOcyl9JykiPvCf"
        "k4s8L2J1dHRvbj48L2Rpdj5gIDogJyd9CiAgICAgIDxkaXYgY2xhc3M9InRyLXNlcCI+PC9kaXY+"
        "CiAgICAgIDxkaXYgY2xhc3M9InRyLWxpbmtzLWhlYWRlciI+4peP4pSB4pSB4pSB4pSB4pSB4pSB"
        "4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB"
        "4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pePPC9kaXY+CiAgICAgIDxkaXYgY2xh"
        "c3M9InRyLWxpbmstcm93Ij48c3BhbiBjbGFzcz0idHItbGsiPuKUgyBMaWVuIFZMRVNTPC9zcGFu"
        "PjxzcGFuIGNsYXNzPSJ0ci1sdiI+JHtlc2Modmxlc3NMaW5rKX08L3NwYW4+PGJ1dHRvbiBjbGFz"
        "cz0iY3BidG4iIG9uY2xpY2s9ImNwKFxgJHtlc2Modmxlc3NMaW5rKX1cYCkiPvCfk4s8L2J1dHRv"
        "bj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItbGlua3MtaGVhZGVyIj7il4/ilIHilIHilIHi"
        "lIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHi"
        "lIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHil488L2Rpdj4KICAgICAg"
        "JHtzdGF0dXNMaW5lfQogICAgPC9kaXY+YDsKICB9CgogIC8vIOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgAogIC8vIEZhbGxi"
        "YWNrIGfDqW7DqXJpcXVlCiAgLy8g4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSACiAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJ0ci1i"
        "bG9jayI+CiAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj5Vc2VybmFt"
        "ZTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiBoaSI+JHtlc2ModSl9PC9zcGFuPjxidXR0b24gY2xh"
        "c3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2ModSl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4K"
        "ICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPlBhc3N3b3JkPC9zcGFu"
        "PjxzcGFuIGNsYXNzPSJ0ci12IHB3Ij4ke2VzYyhwdyl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNw"
        "YnRuIiBvbmNsaWNrPSJjcCgnJHtlc2MocHcpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAk"
        "e3V1aWQ/YDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPlVVSUQ8L3NwYW4+"
        "PHNwYW4gY2xhc3M9InRyLXYgdXUiPiR7ZXNjKHV1aWQpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJj"
        "cGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKHV1aWQpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+YDon"
        "J30KICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPlR1bm5lbDwvc3Bh"
        "bj48c3BhbiBjbGFzcz0idHItdiI+JHt0YmFkZ2UoZXNjKHQpKX08L3NwYW4+PC9kaXY+CiAgICA8"
        "ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj5FeHBpcmU8L3NwYW4+PHNwYW4g"
        "Y2xhc3M9InRyLXYiPiR7ZXNjKGV4cEgpfTwvc3Bhbj48L2Rpdj4KICAgICR7cXVvdGFMaW5lfQog"
        "ICAgJHtzdGF0dXNMaW5lfQogIDwvZGl2PmA7Cn0KCmFzeW5jIGZ1bmN0aW9uIGNyZWF0ZVQoKSB7"
        "CiAgY29uc3QgdT1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY3UnKS52YWx1ZS50cmltKCk7CiAg"
        "Y29uc3QgcD1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY3AnKS52YWx1ZS50cmltKCk7CiAgY29u"
        "c3QgZT1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY2UnKS52YWx1ZTsKICBjb25zdCBuPWRvY3Vt"
        "ZW50LmdldEVsZW1lbnRCeUlkKCdjbicpLnZhbHVlLnRyaW0oKTsKICBjb25zdCByPWRvY3VtZW50"
        "LmdldEVsZW1lbnRCeUlkKCdjcicpLnZhbHVlOwogIGlmKCFzZWxUdW5uZWwpIHJldHVybiBUb2Fz"
        "dC5lKCdTw6lsZWN0aW9ubmV6IHVuIHR5cGUgZGUgdHVubmVsJyk7CiAgaWYoIXUpIHJldHVybiBU"
        "b2FzdC5lKCdMZSB1c2VybmFtZSBlc3Qgb2JsaWdhdG9pcmUnKTsKICBpZighZSkgcmV0dXJuIFRv"
        "YXN0LmUoIkxhIGRhdGUgZCdleHBpcmF0aW9uIGVzdCBvYmxpZ2F0b2lyZSIpOwogIGNvbnN0IGJ0"
        "bj1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY3N1YicpOwogIGJ0bi5pbm5lckhUTUw9JzxzcGFu"
        "IGNsYXNzPSJzcGluIj48L3NwYW4+IENyw6lhdGlvbi4uLic7IGJ0bi5kaXNhYmxlZD10cnVlOwog"
        "IHRyeSB7CiAgICBjb25zdCByZXMgPSBhd2FpdCBBUEkucG9zdCgnL2FwaS9hZG1pbi9jbGllbnRz"
        "Jyx7CiAgICAgIHVzZXJuYW1lOnUsIHBhc3N3b3JkOnB8fHVuZGVmaW5lZCwgdHVubmVsX3R5cGU6"
        "c2VsVHVubmVsLAogICAgICBleHBpcmVzX2F0OmUsIG5vdGU6bnx8dW5kZWZpbmVkLCByZXNlbGxl"
        "cl9pZDpyP3BhcnNlSW50KHIpOm51bGwsCiAgICAgIGRhdGFfbGltaXRfZ2I6IHBhcnNlRmxvYXQo"
        "ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NkbCcpPy52YWx1ZSl8fDAKICAgIH0pOwogICAgY29u"
        "c3QgcmVzRWw9ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NyZXMnKTsKICAgIHJlc0VsLmNsYXNz"
        "TGlzdC5yZW1vdmUoJ2hpZGRlbicpOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NyZXNi"
        "b2R5JykuaW5uZXJIVE1MID0gcmVuZGVyVHVubmVsUmVzdWx0KHJlcyk7CiAgICBzZXNzQy51bnNo"
        "aWZ0KHJlcyk7IHJlbmRlclNlc3MoKTsKICAgIFRvYXN0LnMoYFR1bm5lbCAiJHtyZXMudXNlcm5h"
        "bWV9IiBjcsOpw6kgIWApOwogICAgcmVzRWwuc2Nyb2xsSW50b1ZpZXcoe2JlaGF2aW9yOidzbW9v"
        "dGgnLGJsb2NrOiduZWFyZXN0J30pOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2N1Jyku"
        "dmFsdWU9Jyc7IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjcCcpLnZhbHVlPScnOyBkb2N1bWVu"
        "dC5nZXRFbGVtZW50QnlJZCgnY24nKS52YWx1ZT0nJzsKICAgIGlmKGRvY3VtZW50LmdldEVsZW1l"
        "bnRCeUlkKCdjZGwnKSkgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NkbCcpLnZhbHVlPScwJzsK"
        "ICB9IGNhdGNoKGUpe1RvYXN0LmUoZS5tZXNzYWdlKTt9CiAgZmluYWxseXtidG4uaW5uZXJIVE1M"
        "PSc8c3Bhbj7irKEgQ3LDqWVyIGxlIFR1bm5lbDwvc3Bhbj4nOyBidG4uZGlzYWJsZWQ9ZmFsc2U7"
        "fQp9CgpmdW5jdGlvbiByZW5kZXJTZXNzKCkgewogIGNvbnN0IHRiPWRvY3VtZW50LmdldEVsZW1l"
        "bnRCeUlkKCdzZXNzJyk7CiAgaWYoIXNlc3NDLmxlbmd0aCl7dGIuaW5uZXJIVE1MPSc8dHI+PHRk"
        "IGNvbHNwYW49IjUiIHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjEuMjVyZW07Y29s"
        "b3I6dmFyKC0tbXV0ZWQpIj5BdWN1biB0dW5uZWwgY3LDqcOpIGNldHRlIHNlc3Npb248L3RkPjwv"
        "dHI+JztyZXR1cm47fQogIHRiLmlubmVySFRNTD1zZXNzQy5tYXAocj0+YDx0cj48dGQgY2xhc3M9"
        "Im5tIj4ke2VzYyhyLnVzZXJuYW1lKX08L3RkPjx0ZD48Y29kZSBzdHlsZT0iY29sb3I6dmFyKC0t"
        "eWVsbG93KTtmb250LXNpemU6Ljc2cmVtIj4ke2VzYyhyLnBhc3N3b3JkKX08L2NvZGU+IDxidXR0"
        "b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2Moci5wYXNzd29yZCl9JykiPvCfk4s8"
        "L2J1dHRvbj48L3RkPjx0ZD48Y29kZSBzdHlsZT0iY29sb3I6dmFyKC0tZGltKTtmb250LXNpemU6"
        "LjdyZW0iPiR7ci51dWlkP2VzYyhyLnV1aWQuc3Vic3RyaW5nKDAsMTgpKSsn4oCmJzon4oCUJ308"
        "L2NvZGU+PC90ZD48dGQ+JHt0YmFkZ2UoZXNjKHIudHVubmVsX3R5cGUpKX08L3RkPjx0ZD4ke2Vz"
        "YyhmbXREVChyLmV4cGlyZXNfYXQpKX08L3RkPjwvdHI+YCkuam9pbignJyk7Cn0KCmZ1bmN0aW9u"
        "IHJlc2V0VCgpIHsKICBzZWxUdW5uZWw9Jyc7IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJy50"
        "YzInKS5mb3JFYWNoKGM9PmMuY2xhc3NMaXN0LnJlbW92ZSgnc2VsJykpOwogIGRvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCd0c2VsJykuc3R5bGUuZGlzcGxheT0nbm9uZSc7CiAgWydjdScsJ2NwJywn"
        "Y2UnLCdjbiddLmZvckVhY2goaT0+ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaSkudmFsdWU9Jycp"
        "OwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjcicpLnZhbHVlPScnOwogIGRvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCdjcmVzJykuY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7Cn0KCmZ1bmN0aW9u"
        "IGNwKHRleHQpIHsKICAvLyBNw6l0aG9kZSAxIDogQVBJIENsaXBib2FyZCBtb2Rlcm5lIChIVFRQ"
        "UyBvdSBsb2NhbGhvc3QpCiAgaWYgKG5hdmlnYXRvci5jbGlwYm9hcmQgJiYgbmF2aWdhdG9yLmNs"
        "aXBib2FyZC53cml0ZVRleHQpIHsKICAgIG5hdmlnYXRvci5jbGlwYm9hcmQud3JpdGVUZXh0KHRl"
        "eHQpCiAgICAgIC50aGVuKCgpID0+IFRvYXN0LnMoJ0NvcGnDqSAhJykpCiAgICAgIC5jYXRjaCgo"
        "KSA9PiBjcEZhbGxiYWNrKHRleHQpKTsKICAgIHJldHVybjsKICB9CiAgLy8gTcOpdGhvZGUgMiA6"
        "IGZhbGxiYWNrIHRleHRhcmVhIChIVFRQLCBhbmNpZW5zIG5hdmlnYXRldXJzKQogIGNwRmFsbGJh"
        "Y2sodGV4dCk7Cn0KZnVuY3Rpb24gY3BGYWxsYmFjayh0ZXh0KSB7CiAgdHJ5IHsKICAgIGNvbnN0"
        "IHRhID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgndGV4dGFyZWEnKTsKICAgIHRhLnZhbHVlID0g"
        "dGV4dDsKICAgIHRhLnNldEF0dHJpYnV0ZSgncmVhZG9ubHknLCAnJyk7CiAgICB0YS5zdHlsZS5j"
        "c3NUZXh0ID0gJ3Bvc2l0aW9uOmZpeGVkO3RvcDotOTk5OXB4O2xlZnQ6LTk5OTlweDtvcGFjaXR5"
        "OjA7cG9pbnRlci1ldmVudHM6bm9uZSc7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKHRh"
        "KTsKICAgIHRhLmZvY3VzKCk7CiAgICB0YS5zZWxlY3QoKTsKICAgIHRhLnNldFNlbGVjdGlvblJh"
        "bmdlKDAsIHRhLnZhbHVlLmxlbmd0aCk7IC8vIGlPUwogICAgY29uc3Qgb2sgPSBkb2N1bWVudC5l"
        "eGVjQ29tbWFuZCgnY29weScpOwogICAgZG9jdW1lbnQuYm9keS5yZW1vdmVDaGlsZCh0YSk7CiAg"
        "ICBpZiAob2spIFRvYXN0LnMoJ0NvcGnDqSAhJyk7CiAgICBlbHNlIFRvYXN0LmUoJ0NvcGllIMOp"
        "Y2hvdcOpZSDigJQgc8OpbGVjdGlvbm5leiBldCBjb3BpZXogbWFudWVsbGVtZW50Jyk7CiAgfSBj"
        "YXRjaChlKSB7CiAgICBUb2FzdC5lKCdDb3BpZSDDqWNob3XDqWUg4oCUIHPDqWxlY3Rpb25uZXog"
        "ZXQgY29waWV6IG1hbnVlbGxlbWVudCcpOwogIH0KfQoKYXN5bmMgZnVuY3Rpb24gbG9hZFJPcHRp"
        "b25zKCkgewogIHRyeSB7CiAgICBjb25zdCBycz1hd2FpdCBBUEkuZ2V0KCcvYXBpL2FkbWluL3Jl"
        "c2VsbGVycycpOwogICAgY29uc3Qgc2VsPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjcicpOwog"
        "ICAgd2hpbGUoc2VsLm9wdGlvbnMubGVuZ3RoPjEpIHNlbC5yZW1vdmUoMSk7CiAgICBycy5mb3JF"
        "YWNoKHI9Pntjb25zdCBvPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ29wdGlvbicpO28udmFsdWU9"
        "ci5pZDtvLnRleHRDb250ZW50PWAke3IudXNlcm5hbWV9IOKAlCAke3IudXNlZF91c2Vyc30vJHty"
        "Lm1heF91c2Vyc31gO3NlbC5hcHBlbmRDaGlsZChvKTt9KTsKICB9IGNhdGNoe30KfQoKLy8gPT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "Ci8vIENMSUVOVFMKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09CmxldCBhbGxDbGllbnRzPVtdOwoKYXN5bmMgZnVuY3Rpb24gbG9h"
        "ZENsaWVudHMoKSB7CiAgdHJ5IHsKICAgIGFsbENsaWVudHM9YXdhaXQgQVBJLmdldCgnL2FwaS9h"
        "ZG1pbi9jbGllbnRzJyk7CiAgICBjb25zdCBhPWFsbENsaWVudHMuZmlsdGVyKGM9PmMuaXNfYWN0"
        "aXZlJiYhaXNFeHAoYy5leHBpcmVzX2F0KSkubGVuZ3RoOwogICAgY29uc3QgZXg9YWxsQ2xpZW50"
        "cy5maWx0ZXIoYz0+aXNFeHAoYy5leHBpcmVzX2F0KSkubGVuZ3RoOwogICAgZG9jdW1lbnQuZ2V0"
        "RWxlbWVudEJ5SWQoJ2NsMCcpLnRleHRDb250ZW50PWFsbENsaWVudHMubGVuZ3RoOwogICAgZG9j"
        "dW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NsMScpLnRleHRDb250ZW50PWE7CiAgICBkb2N1bWVudC5n"
        "ZXRFbGVtZW50QnlJZCgnY2wyJykudGV4dENvbnRlbnQ9ZXg7CiAgICBkb2N1bWVudC5nZXRFbGVt"
        "ZW50QnlJZCgnY2wzJykudGV4dENvbnRlbnQ9YWxsQ2xpZW50cy5maWx0ZXIoYz0+Wyd2bGVzcycs"
        "J3ZtZXNzJywndHJvamFuJ10uaW5jbHVkZXMoYy50dW5uZWxfdHlwZSkpLmxlbmd0aDsKICAgIGRv"
        "Y3VtZW50LmdldEVsZW1lbnRCeUlkKCdjbDQnKS50ZXh0Q29udGVudD1hbGxDbGllbnRzLmZpbHRl"
        "cihjPT5jLnR1bm5lbF90eXBlLnN0YXJ0c1dpdGgoJ3NzaCcpKS5sZW5ndGg7CiAgICBkb2N1bWVu"
        "dC5nZXRFbGVtZW50QnlJZCgnY2w1JykudGV4dENvbnRlbnQ9YWxsQ2xpZW50cy5maWx0ZXIoYz0+"
        "Yy50dW5uZWxfdHlwZS5zdGFydHNXaXRoKCd1ZHAnKSkubGVuZ3RoOwogICAgcmVuZGVyQ2xpZW50"
        "cyhhbGxDbGllbnRzKTsKICB9IGNhdGNoKGUpe1RvYXN0LmUoZS5tZXNzYWdlKTt9Cn0KCmZ1bmN0"
        "aW9uIHJlbmRlckNsaWVudHMoZGF0YSkgewogIGNvbnN0IHRiPWRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdjdGJsJyk7CiAgaWYoIWRhdGEubGVuZ3RoKXt0Yi5pbm5lckhUTUw9Jzx0cj48dGQgY29s"
        "c3Bhbj0iMTIiIHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjNyZW07Y29sb3I6dmFy"
        "KC0tbXV0ZWQpIj5BdWN1biBjbGllbnQ8L3RkPjwvdHI+JztyZXR1cm47fQogIHRiLmlubmVySFRN"
        "TD1kYXRhLm1hcChjPT57CiAgICBjb25zdCBleD1pc0V4cChjLmV4cGlyZXNfYXQpLGR5PWRMZWZ0"
        "KGMuZXhwaXJlc19hdCk7CiAgICBsZXQgc3Q7CiAgICBpZihjLnF1b3RhX2Jsb2NrZWQpIHN0PSc8"
        "c3BhbiBjbGFzcz0iYiBiciIgdGl0bGU9IlF1b3RhIGTDqXBhc3PDqSI+8J+aqyBRVU9UQTwvc3Bh"
        "bj4nOwogICAgZWxzZSBpZighYy5pc19hY3RpdmUpIHN0PSc8c3BhbiBjbGFzcz0iYiBiciI+T0ZG"
        "PC9zcGFuPic7CiAgICBlbHNlIGlmKGV4KSBzdD0nPHNwYW4gY2xhc3M9ImIgYnIiPkVYUElSw4k8"
        "L3NwYW4+JzsKICAgIGVsc2UgaWYoZHk8PTMpIHN0PWA8c3BhbiBjbGFzcz0iYiBieSI+JHtkeX1q"
        "PC9zcGFuPmA7CiAgICBlbHNlIHN0PSc8c3BhbiBjbGFzcz0iYiBiZyI+QUNUSUY8L3NwYW4+JzsK"
        "ICAgIC8vIFF1b3RhIGRhdGEKICAgIGNvbnN0IHVzZWRHYj0oTnVtYmVyKGMudG90YWxfdXBsb2Fk"
        "KStOdW1iZXIoYy50b3RhbF9kb3dubG9hZCkpLygxMDI0KiozKTsKICAgIGxldCBxdW90YUh0bWw7"
        "CiAgICBpZihjLmRhdGFfbGltaXRfZ2I+MCl7CiAgICAgIGNvbnN0IHBjdD1NYXRoLm1pbigxMDAs"
        "KHVzZWRHYi9jLmRhdGFfbGltaXRfZ2IpKjEwMCkudG9GaXhlZCgwKTsKICAgICAgY29uc3QgY2xz"
        "PXBjdD49OTA/J2NyaXQnOnBjdD49NzA/J3dhcm4nOicnOwogICAgICBxdW90YUh0bWw9YDxkaXYg"
        "c3R5bGU9ImZvbnQtc2l6ZTouNzJyZW07d2hpdGUtc3BhY2U6bm93cmFwIj48ZGl2IGNsYXNzPSJw"
        "cmciIHN0eWxlPSJ3aWR0aDo1NXB4Ij48ZGl2IGNsYXNzPSJwcmctYiAke2Nsc30iIHN0eWxlPSJ3"
        "aWR0aDoke3BjdH0lIj48L2Rpdj48L2Rpdj48c3BhbiBjbGFzcz0ibXV0ZWQiPiR7dXNlZEdiLnRv"
        "Rml4ZWQoMSl9LyR7Yy5kYXRhX2xpbWl0X2difUdCPC9zcGFuPjwvZGl2PmA7CiAgICB9IGVsc2Ug"
        "ewogICAgICBxdW90YUh0bWw9YDxzcGFuIGNsYXNzPSJtdXRlZCIgc3R5bGU9ImZvbnQtc2l6ZTou"
        "NzJyZW0iPiR7dXNlZEdiLnRvRml4ZWQoMSl9R0IgPHNwYW4gc3R5bGU9ImNvbG9yOnZhcigtLWN5"
        "YW4pIj7iiJ48L3NwYW4+PC9zcGFuPmA7CiAgICB9CiAgICByZXR1cm4gYDx0cj4KICAgICAgPHRk"
        "IGNsYXNzPSJtdXRlZCI+JHtjLmlkfTwvdGQ+CiAgICAgIDx0ZCBjbGFzcz0ibm0iPiR7ZXNjKGMu"
        "dXNlcm5hbWUpfTwvdGQ+CiAgICAgIDx0ZD48Y29kZSBzdHlsZT0iY29sb3I6dmFyKC0teWVsbG93"
        "KTtmb250LXNpemU6LjczcmVtIj4ke2VzYyhjLnBhc3N3b3JkfHwn4oCUJyl9PC9jb2RlPjwvdGQ+"
        "CiAgICAgIDx0ZD48Y29kZSBzdHlsZT0iY29sb3I6dmFyKC0tZGltKTtmb250LXNpemU6LjdyZW0i"
        "IHRpdGxlPSIke2VzYyhjLnV1aWR8fCcnKX0iPiR7Yy51dWlkP2VzYyhjLnV1aWQuc3Vic3RyaW5n"
        "KDAsMTIpKSsn4oCmJzon4oCUJ308L2NvZGU+PC90ZD4KICAgICAgPHRkPiR7dGJhZGdlKGVzYyhj"
        "LnR1bm5lbF90eXBlKSl9PC90ZD4KICAgICAgPHRkPiR7Yy5yZXNlbGxlcl9uYW1lP2A8c3BhbiBz"
        "dHlsZT0iY29sb3I6IzAwZTY1MCI+JHtlc2MoYy5yZXNlbGxlcl9uYW1lKX08L3NwYW4+YDonPHNw"
        "YW4gY2xhc3M9Im11dGVkIj5hZG1pbjwvc3Bhbj4nfTwvdGQ+CiAgICAgIDx0ZD4ke2ZtdEIoYy50"
        "b3RhbF91cGxvYWQpfTwvdGQ+PHRkPiR7Zm10QihjLnRvdGFsX2Rvd25sb2FkKX08L3RkPgogICAg"
        "ICA8dGQ+JHtxdW90YUh0bWx9PC90ZD4KICAgICAgPHRkPiR7ZXNjKGZtdERUKGMuZXhwaXJlc19h"
        "dCkpfSA8c3BhbiBjbGFzcz0ibXV0ZWQgc20iPiR7Zm10RExlZnQoYy5leHBpcmVzX2F0KX08L3Nw"
        "YW4+PC90ZD4KICAgICAgPHRkPiR7c3R9PC90ZD4KICAgICAgPHRkPjxkaXYgY2xhc3M9ImFjdGci"
        "PgogICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tYyBidG4tc20gYnRuLWljIiBvbmNsaWNr"
        "PSJvcGVuRUMoJHtjLmlkfSwnJHtlc2MoYy51c2VybmFtZSl9JywnJHtlc2MoYy50dW5uZWxfdHlw"
        "ZSl9JywnJHtkSW5wKGMuZXhwaXJlc19hdCl9Jywke2MuaXNfYWN0aXZlfSwnJHtlc2MoKGMubm90"
        "ZXx8JycpLnJlcGxhY2UoLycvZywnYCcpKX0nLCR7Yy5kYXRhX2xpbWl0X2difHwwfSwnJHtlc2Mo"
        "Yy51dWlkfHwnJyl9JykiPuKcjjwvYnV0dG9uPgogICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBi"
        "dG4tciBidG4tc20gYnRuLWljIiBvbmNsaWNrPSJkZWxDKCR7Yy5pZH0sJyR7ZXNjKGMudXNlcm5h"
        "bWUpfScpIj7inJU8L2J1dHRvbj4KICAgICAgPC9kaXY+PC90ZD4KICAgIDwvdHI+YDsKICB9KS5q"
        "b2luKCcnKTsKfQoKZnVuY3Rpb24gZmlsdGVyQygpIHsKICBjb25zdCBxPWRvY3VtZW50LmdldEVs"
        "ZW1lbnRCeUlkKCdjc3JjaCcpLnZhbHVlLnRvTG93ZXJDYXNlKCk7CiAgY29uc3QgdD1kb2N1bWVu"
        "dC5nZXRFbGVtZW50QnlJZCgnY3RmJykudmFsdWU7CiAgY29uc3Qgcz1kb2N1bWVudC5nZXRFbGVt"
        "ZW50QnlJZCgnY3NmJykudmFsdWU7CiAgcmVuZGVyQ2xpZW50cyhhbGxDbGllbnRzLmZpbHRlcihj"
        "PT57CiAgICBjb25zdCBtcT0hcXx8Yy51c2VybmFtZS50b0xvd2VyQ2FzZSgpLmluY2x1ZGVzKHEp"
        "fHxjLnR1bm5lbF90eXBlLmluY2x1ZGVzKHEpfHwoYy5yZXNlbGxlcl9uYW1lfHwnJykudG9Mb3dl"
        "ckNhc2UoKS5pbmNsdWRlcyhxKTsKICAgIGNvbnN0IG10PSF0fHxjLnR1bm5lbF90eXBlPT09dDsK"
        "ICAgIGNvbnN0IG1zPSFzfHwocz09PSdhJyYmYy5pc19hY3RpdmUmJiFpc0V4cChjLmV4cGlyZXNf"
        "YXQpKXx8KHM9PT0nZScmJmlzRXhwKGMuZXhwaXJlc19hdCkpOwogICAgcmV0dXJuIG1xJiZtdCYm"
        "bXM7CiAgfSkpOwp9CgpmdW5jdGlvbiBnZW5VVUlEdjQoKXsKICByZXR1cm4gJ3h4eHh4eHh4LXh4"
        "eHgtNHh4eC15eHh4LXh4eHh4eHh4eHh4eCcucmVwbGFjZSgvW3h5XS9nLGM9PnsKICAgIGNvbnN0"
        "IHI9TWF0aC5yYW5kb20oKSoxNnwwLCB2PWM9PT0neCc/cjoociYweDN8MHg4KTsgcmV0dXJuIHYu"
        "dG9TdHJpbmcoMTYpOwogIH0pOwp9CmZ1bmN0aW9uIG9wZW5FQyhpZCx1LHQseCxhLG4sZGwsdXVp"
        "ZCkgewogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY2lkJykudmFsdWU9aWQ7CiAgZG9jdW1l"
        "bnQuZ2V0RWxlbWVudEJ5SWQoJ2VjdScpLnZhbHVlPScnOyAgICAgICBkb2N1bWVudC5nZXRFbGVt"
        "ZW50QnlJZCgnZWN1JykucGxhY2Vob2xkZXI9dXx8JyhpbmNoYW5nw6kgc2kgdmlkZSknOwogIGRv"
        "Y3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY3B3JykudmFsdWU9Jyc7CiAgZG9jdW1lbnQuZ2V0RWxl"
        "bWVudEJ5SWQoJ2VjdXVpZCcpLnZhbHVlPScnOyAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgn"
        "ZWN1dWlkJykucGxhY2Vob2xkZXI9dXVpZHx8JyhpbmNoYW5nw6kgc2kgdmlkZSknOwogIGRvY3Vt"
        "ZW50LmdldEVsZW1lbnRCeUlkKCdlY3QnKS52YWx1ZT10OwogIGRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdlY3gnKS52YWx1ZT14OwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY2EnKS52YWx1"
        "ZT1hOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY24nKS52YWx1ZT1ufHwnJzsKICBkb2N1"
        "bWVudC5nZXRFbGVtZW50QnlJZCgnZWNkbCcpLnZhbHVlPWRsfHwwOwogIG9wZW5NKCdtZWMnKTsK"
        "fQoKYXN5bmMgZnVuY3Rpb24gc2F2ZUMoKSB7CiAgY29uc3QgaWQ9ZG9jdW1lbnQuZ2V0RWxlbWVu"
        "dEJ5SWQoJ2VjaWQnKS52YWx1ZTsKICBjb25zdCBkPXsKICAgIGV4cGlyZXNfYXQ6ICAgZG9jdW1l"
        "bnQuZ2V0RWxlbWVudEJ5SWQoJ2VjeCcpLnZhbHVlLAogICAgaXNfYWN0aXZlOiAgICBwYXJzZUlu"
        "dChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWNhJykudmFsdWUpLAogICAgbm90ZTogICAgICAg"
        "ICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWNuJykudmFsdWUsCiAgICBkYXRhX2xpbWl0X2di"
        "OnBhcnNlRmxvYXQoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VjZGwnKS52YWx1ZSl8fDAKICB9"
        "OwogIGNvbnN0IHUgICAgPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY3UnKS52YWx1ZS50cmlt"
        "KCk7ICAgICBpZih1KSAgICAgZC51c2VybmFtZT11OwogIGNvbnN0IHB3ICAgPWRvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCdlY3B3JykudmFsdWUudHJpbSgpOyAgICBpZihwdykgICAgZC5wYXNzd29y"
        "ZD1wdzsKICBjb25zdCB1dWlkID1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWN1dWlkJykudmFs"
        "dWUudHJpbSgpOyAgaWYodXVpZCkgIGQudXVpZD11dWlkOwogIHRyeSB7CiAgICBjb25zdCByPWF3"
        "YWl0IEFQSS5wdXQoYC9hcGkvYWRtaW4vY2xpZW50cy8ke2lkfWAsZCk7CiAgICBUb2FzdC5zKHIu"
        "dHVubmVsQ2hhbmdlZCA/ICfinJMgQ2xpZW50ICsgdHVubmVsIHJlY3LDqcOpJyA6ICfinJMgQ2xp"
        "ZW50IG1pcyDDoCBqb3VyJyk7CiAgICBjbG9zZU0oJ21lYycpOwogICAgbG9hZENsaWVudHMoKTsK"
        "ICAgIGxvYWREYXNoKCk7CiAgfSBjYXRjaChlKXtUb2FzdC5lKGUubWVzc2FnZSk7fQp9Cgphc3lu"
        "YyBmdW5jdGlvbiBkZWxDKGlkLHUpIHsKICBpZighY29uZmlybShgU3VwcHJpbWVyICIke3V9IiBl"
        "dCByw6l2b3F1ZXIgc2VzIGFjY8OocyB0dW5uZWwgP2ApKSByZXR1cm47CiAgdHJ5IHsKICAgIGF3"
        "YWl0IEFQSS5kZWwoYC9hcGkvYWRtaW4vY2xpZW50cy8ke2lkfWApOwogICAgVG9hc3QucyhgIiR7"
        "dX0iIHN1cHByaW3DqWApOwogICAgbG9hZENsaWVudHMoKTsgICAvLyByYWZyYcOuY2hpdCBsZSB0"
        "YWJsZWF1IGNsaWVudHMKICAgIGxvYWREYXNoKCk7ICAgICAgLy8gcmFmcmHDrmNoaXQgbGVzIHN0"
        "YXRzIGRhc2hib2FyZAogIH0gY2F0Y2goZSl7VG9hc3QuZShlLm1lc3NhZ2UpO30KfQoKLy8gPT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "Ci8vIFJFVkVOREVVUlMKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09CmxldCBhbGxSZXM9W107Cgphc3luYyBmdW5jdGlvbiBsb2Fk"
        "UmVzZWxsZXJzKCkgewogIHRyeSB7IGFsbFJlcz1hd2FpdCBBUEkuZ2V0KCcvYXBpL2FkbWluL3Jl"
        "c2VsbGVycycpOyByZW5kZXJSZXMoYWxsUmVzKTsgfSBjYXRjaChlKXtUb2FzdC5lKGUubWVzc2Fn"
        "ZSk7fQp9CgpmdW5jdGlvbiByZW5kZXJSZXMoZGF0YSkgewogIGNvbnN0IHRiPWRvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCdydGJsJyk7CiAgaWYoIWRhdGEubGVuZ3RoKXt0Yi5pbm5lckhUTUw9Jzx0"
        "cj48dGQgY29sc3Bhbj0iOSIgc3R5bGU9InRleHQtYWxpZ246Y2VudGVyO3BhZGRpbmc6M3JlbTtj"
        "b2xvcjp2YXIoLS1tdXRlZCkiPkF1Y3VuIHJldmVuZGV1cjwvdGQ+PC90cj4nO3JldHVybjt9CiAg"
        "dGIuaW5uZXJIVE1MPWRhdGEubWFwKHI9PnsKICAgIGNvbnN0IGV4PWlzRXhwKHIuZXhwaXJlc19h"
        "dCksZHk9ZExlZnQoci5leHBpcmVzX2F0KSxwY3Q9ci5tYXhfdXNlcnM+MD9NYXRoLm1pbigxMDAs"
        "KHIudXNlZF91c2Vycy9yLm1heF91c2VycykqMTAwKS50b0ZpeGVkKDApOjA7CiAgICBjb25zdCB1"
        "c2VkR2I9KHIudG90YWxfYnl0ZXN8fDApLygxMDI0KiozKTsKICAgIGNvbnN0IGRhdGFRdW90YSA9"
        "IHIuZGF0YV9saW1pdF9nYj4wCiAgICAgID8gYDxkaXYgc3R5bGU9ImRpc3BsYXk6ZmxleDthbGln"
        "bi1pdGVtczpjZW50ZXI7Z2FwOi40cmVtIj48ZGl2IGNsYXNzPSJwcmciIHN0eWxlPSJ3aWR0aDo2"
        "NXB4Ij48ZGl2IGNsYXNzPSJwcmctYiAke3VzZWRHYi9yLmRhdGFfbGltaXRfZ2I+PTAuOT8nY3Jp"
        "dCc6dXNlZEdiL3IuZGF0YV9saW1pdF9nYj49MC43Pyd3YXJuJzonJ30iIHN0eWxlPSJ3aWR0aDok"
        "e01hdGgubWluKDEwMCwodXNlZEdiL3IuZGF0YV9saW1pdF9nYikqMTAwKS50b0ZpeGVkKDApfSUi"
        "PjwvZGl2PjwvZGl2PjxzcGFuIGNsYXNzPSJtdXRlZCBzbSI+JHt1c2VkR2IudG9GaXhlZCgxKX0v"
        "JHtyLmRhdGFfbGltaXRfZ2J9R0I8L3NwYW4+PC9kaXY+YAogICAgICA6IGA8c3BhbiBjbGFzcz0i"
        "bXV0ZWQgc20iPiR7dXNlZEdiLnRvRml4ZWQoMSl9R0IgPHNwYW4gc3R5bGU9ImNvbG9yOnZhcigt"
        "LWN5YW4pIj7iiJ48L3NwYW4+PC9zcGFuPmA7CiAgICByZXR1cm4gYDx0cj4KICAgICAgPHRkIGNs"
        "YXNzPSJtdXRlZCI+JHtyLmlkfTwvdGQ+PHRkIGNsYXNzPSJubSI+JHtlc2Moci51c2VybmFtZSl9"
        "PC90ZD4KICAgICAgPHRkPiR7ci51c2VkX3VzZXJzfS8ke3IubWF4X3VzZXJzfTxkaXYgY2xhc3M9"
        "InByZyIgc3R5bGU9IndpZHRoOjU1cHg7bWFyZ2luLXRvcDoycHgiPjxkaXYgY2xhc3M9InByZy1i"
        "IiBzdHlsZT0id2lkdGg6JHtwY3R9JSI+PC9kaXY+PC9kaXY+PC90ZD4KICAgICAgPHRkPiR7ZGF0"
        "YVF1b3RhfTwvdGQ+CiAgICAgIDx0ZD4ke3IuYWxsb3dlZF90dW5uZWxzJiZyLmFsbG93ZWRfdHVu"
        "bmVscy5sZW5ndGg/ci5hbGxvd2VkX3R1bm5lbHMubWFwKHQ9PmA8c3BhbiBjbGFzcz0iYiIgc3R5"
        "bGU9ImJhY2tncm91bmQ6cmdiYSgwLDIwMCwyNTUsLjEyKTtjb2xvcjp2YXIoLS1hYyk7Zm9udC1z"
        "aXplOi42NXJlbTtwYWRkaW5nOi4xcmVtIC4zNXJlbTtib3JkZXItcmFkaXVzOjNweDttYXJnaW46"
        "LjFyZW0iPiR7ZXNjKHQpfTwvc3Bhbj5gKS5qb2luKCcgJyk6JzxzcGFuIGNsYXNzPSJtdXRlZCIg"
        "c3R5bGU9ImZvbnQtc2l6ZTouNzJyZW0iPlRvdXMg4pyTPC9zcGFuPid9PC90ZD4KICAgICAgPHRk"
        "PiR7ZXNjKGZtdERUKHIuZXhwaXJlc19hdCkpfSA8c3BhbiBjbGFzcz0ibXV0ZWQgc20iPiR7Zm10"
        "RExlZnQoci5leHBpcmVzX2F0KX08L3NwYW4+PC90ZD4KICAgICAgPHRkPiR7ZXg/JzxzcGFuIGNs"
        "YXNzPSJiIGJyIj5FWFBJUsOJPC9zcGFuPic6ci5pc19hY3RpdmU/JzxzcGFuIGNsYXNzPSJiIGJn"
        "Ij5BQ1RJRjwvc3Bhbj4nOic8c3BhbiBjbGFzcz0iYiBiciI+T0ZGPC9zcGFuPid9PC90ZD4KICAg"
        "ICAgPHRkPjxkaXYgY2xhc3M9ImFjdGciPgogICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4t"
        "YyBidG4tc20iIG9uY2xpY2s9Im9wZW5FUigke3IuaWR9KSI+4pyOPC9idXR0b24+CiAgICAgICAg"
        "PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1naCBidG4tc20iIG9uY2xpY2s9ImNsZWFuUigke3IuaWR9"
        "LCcke2VzYyhyLnVzZXJuYW1lKX0nKSIgdGl0bGU9Ik5ldHRveWVyIHRvdXMgc2VzIGNsaWVudHMi"
        "PvCfl5E8L2J1dHRvbj4KICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXIgYnRuLXNtIiBv"
        "bmNsaWNrPSJkZWxSKCR7ci5pZH0sJyR7ZXNjKHIudXNlcm5hbWUpfScpIj7inJU8L2J1dHRvbj4K"
        "ICAgICAgPC9kaXY+PC90ZD4KICAgIDwvdHI+YDsKICB9KS5qb2luKCcnKTsKfQoKZnVuY3Rpb24g"
        "ZmlsdGVyUigpIHsKICBjb25zdCBxPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdyc3JjaCcpLnZh"
        "bHVlLnRvTG93ZXJDYXNlKCk7CiAgcmVuZGVyUmVzKGFsbFJlcy5maWx0ZXIocj0+ci51c2VybmFt"
        "ZS50b0xvd2VyQ2FzZSgpLmluY2x1ZGVzKHEpKSk7Cn0KCmFzeW5jIGZ1bmN0aW9uIGFkZFIoKSB7"
        "CiAgY29uc3QgZD17CiAgICB1c2VybmFtZTogZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3JudScp"
        "LnZhbHVlLnRyaW0oKSwKICAgIHBhc3N3b3JkOiBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncm5w"
        "JykudmFsdWUsCiAgICBtYXhfdXNlcnM6IHBhcnNlSW50KGRvY3VtZW50LmdldEVsZW1lbnRCeUlk"
        "KCdybm0nKS52YWx1ZSksCiAgICBkYXRhX2xpbWl0X2diOiBwYXJzZUZsb2F0KGRvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCdybmRsJykudmFsdWUpfHwwLAogICAgZXhwaXJlc19hdDogZG9jdW1lbnQu"
        "Z2V0RWxlbWVudEJ5SWQoJ3JueCcpLnZhbHVlCiAgfTsKICBpZighZC51c2VybmFtZXx8IWQucGFz"
        "c3dvcmR8fCFkLmV4cGlyZXNfYXQpIHJldHVybiBUb2FzdC5lKCdDaGFtcHMgcmVxdWlzIG1hbnF1"
        "YW50cycpOwogIGNvbnN0IHJuX3RrcyA9IGdldENoZWNrZWRUdW5uZWxzKCdybicpOwogIGQuYWxs"
        "b3dlZF90dW5uZWxzID0gcm5fdGtzLmxlbmd0aCA/IHJuX3RrcyA6IG51bGw7CiAgdHJ5IHsgYXdh"
        "aXQgQVBJLnBvc3QoJy9hcGkvYWRtaW4vcmVzZWxsZXJzJyxkKTsgVG9hc3QucyhgUmV2ZW5kZXVy"
        "ICIke2QudXNlcm5hbWV9IiBjcsOpw6lgKTsgY2xvc2VNKCdtYXInKTsgbG9hZFJlc2VsbGVycygp"
        "OyBsb2FkUk9wdGlvbnMoKTsgfSBjYXRjaChlKXtUb2FzdC5lKGUubWVzc2FnZSk7fQp9Cgphc3lu"
        "YyBmdW5jdGlvbiBvcGVuRVIoaWQpewogIC8vIExvb2t1cCBwYXIgaWQgZGFucyBsZXMgZG9ubmVl"
        "cyBkZWphIGNoYXJnZWVzIChhbGxSZXMpIOKAlCBzdXJ0b3V0IHBhcyBkZQogIC8vIEpTT04uc3Ry"
        "aW5naWZ5IGRhbnMgbCdhdHRyaWJ1dCBvbmNsaWNrIChsZXMgZ3VpbGxlbWV0cyBjYXNzYWllbnQg"
        "bGUgYm91dG9uCiAgLy8gZGVzIHF1ZSBhbGxvd2VkX3R1bm5lbHMgZXRhaXQgZGVmaW5pKS4gRmFs"
        "bGJhY2s6IHJlY2hhcmdlIGxhIGxpc3RlLgogIGxldCByID0gbnVsbDsKICB0cnkgeyByID0gKHR5"
        "cGVvZiBhbGxSZXMgIT09ICd1bmRlZmluZWQnICYmIEFycmF5LmlzQXJyYXkoYWxsUmVzKSkgPyBh"
        "bGxSZXMuZmluZCh4PT54LmlkPT09aWQpIDogbnVsbDsgfSBjYXRjaChlKXt9CiAgaWYoIXIpewog"
        "ICAgdHJ5IHsgYWxsUmVzID0gYXdhaXQgQVBJLmdldCgnL2FwaS9hZG1pbi9yZXNlbGxlcnMnKTsg"
        "ciA9IGFsbFJlcy5maW5kKHg9PnguaWQ9PT1pZCk7IH0KICAgIGNhdGNoKGUpeyBUb2FzdC5lKGUu"
        "bWVzc2FnZSk7IHJldHVybjsgfQogIH0KICBpZighcil7IFRvYXN0LmUoJ1JldmVuZGV1ciBpbnRy"
        "b3V2YWJsZScpOyByZXR1cm47IH0KICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncmVpZCcpLnZh"
        "bHVlPXIuaWQ7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3JldW4nKS52YWx1ZT1yLnVzZXJu"
        "YW1lfHwnJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncmVtJykudmFsdWU9KHIubWF4X3Vz"
        "ZXJzIT09bnVsbCYmci5tYXhfdXNlcnMhPT11bmRlZmluZWQpP3IubWF4X3VzZXJzOicnOwogIGRv"
        "Y3VtZW50LmdldEVsZW1lbnRCeUlkKCdyZXgnKS52YWx1ZT1kSW5wKHIuZXhwaXJlc19hdCk7CiAg"
        "ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3JlYScpLnZhbHVlPXIuaXNfYWN0aXZlPzE6MDsKICBk"
        "b2N1bWVudC5nZXRFbGVtZW50QnlJZCgncmVwJykudmFsdWU9Jyc7CiAgZG9jdW1lbnQuZ2V0RWxl"
        "bWVudEJ5SWQoJ3JlZGwnKS52YWx1ZT1yLmRhdGFfbGltaXRfZ2J8fDA7CiAgZG9jdW1lbnQuZ2V0"
        "RWxlbWVudEJ5SWQoJ3JlX3R1bm5lbHNfd3JhcCcpLmlubmVySFRNTD1idWlsZFR1bm5lbEdyaWQo"
        "J3JlJyxBcnJheS5pc0FycmF5KHIuYWxsb3dlZF90dW5uZWxzKT9yLmFsbG93ZWRfdHVubmVsczpb"
        "XSk7CiAgb3Blbk0oJ21lcicpOwp9Cgphc3luYyBmdW5jdGlvbiBlZGl0UigpIHsKICBjb25zdCBp"
        "ZD1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncmVpZCcpLnZhbHVlOwogIGNvbnN0IGQ9e307CiAg"
        "Y29uc3QgbXU9cGFyc2VJbnQoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3JlbScpLnZhbHVlLDEw"
        "KTsKICBpZihOdW1iZXIuaXNGaW5pdGUobXUpKSBkLm1heF91c2Vycz1tdTsKICBjb25zdCBleD1k"
        "b2N1bWVudC5nZXRFbGVtZW50QnlJZCgncmV4JykudmFsdWU7CiAgaWYoZXgpIGQuZXhwaXJlc19h"
        "dD1leDsKICBkLmlzX2FjdGl2ZT1wYXJzZUludChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncmVh"
        "JykudmFsdWUsMTApOwogIGNvbnN0IGRsUmF3PWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdyZWRs"
        "JykudmFsdWUudHJpbSgpOwogIGlmKGRsUmF3IT09JycpIGQuZGF0YV9saW1pdF9nYj1wYXJzZUZs"
        "b2F0KGRsUmF3KTsKICBjb25zdCB1bj1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncmV1bicpLnZh"
        "bHVlLnRyaW0oKTsgaWYodW4pIGQudXNlcm5hbWU9dW47CiAgY29uc3QgcHc9ZG9jdW1lbnQuZ2V0"
        "RWxlbWVudEJ5SWQoJ3JlcCcpLnZhbHVlLnRyaW0oKTsgIGlmKHB3KSBkLnBhc3N3b3JkPXB3Owog"
        "IGNvbnN0IHRrcz1nZXRDaGVja2VkVHVubmVscygncmUnKTsKICBkLmFsbG93ZWRfdHVubmVscyA9"
        "IHRrcy5sZW5ndGggPyB0a3MgOiBudWxsOwogIGlmKCFPYmplY3Qua2V5cyhkKS5sZW5ndGgpIHJl"
        "dHVybiBUb2FzdC5lKCdBdWN1bmUgbW9kaWZpY2F0aW9uJyk7CiAgdHJ5IHsKICAgIGF3YWl0IEFQ"
        "SS5wdXQoYC9hcGkvYWRtaW4vcmVzZWxsZXJzLyR7aWR9YCxkKTsKICAgIFRvYXN0LnMoJ1JldmVu"
        "ZGV1ciBtaXMgw6Agam91ciDinJMnKTsKICAgIGNsb3NlTSgnbWVyJyk7CiAgICBsb2FkUmVzZWxs"
        "ZXJzKCk7CiAgICBsb2FkRGFzaCgpOwogIH0gY2F0Y2goZSl7VG9hc3QuZShlLm1lc3NhZ2UpO30K"
        "fQoKYXN5bmMgZnVuY3Rpb24gY2xlYW5SKGlkLHUpIHsKICBpZighY29uZmlybShg4pqg77iPIFN1"
        "cHByaW1lciBUT1VTIGxlcyBjbGllbnRzIGRlICIke3V9IiA/XG5MZXVycyBhY2PDqHMgdHVubmVs"
        "IHNlcm9udCByw6l2b3F1w6lzLmApKSByZXR1cm47CiAgdHJ5IHsKICAgIGF3YWl0IEFQSS5wb3N0"
        "KGAvYXBpL2FkbWluL3Jlc2VsbGVycy8ke2lkfS9jbGVhbmAse30pOwogICAgVG9hc3QucygnRG9u"
        "bsOpZXMgbmV0dG95w6llcycpOwogICAgbG9hZFJlc2VsbGVycygpOwogICAgbG9hZERhc2goKTsK"
        "ICB9IGNhdGNoKGUpe1RvYXN0LmUoZS5tZXNzYWdlKTt9Cn0KCmFzeW5jIGZ1bmN0aW9uIGRlbFIo"
        "aWQsdSkgewogIGlmKCFjb25maXJtKGDimqDvuI8gU1VQUFJJTUVSICIke3V9IiBldCB0b3VzIHNl"
        "cyBjbGllbnRzID8gSXJyw6l2ZXJzaWJsZSAhYCkpIHJldHVybjsKICB0cnkgewogICAgYXdhaXQg"
        "QVBJLmRlbChgL2FwaS9hZG1pbi9yZXNlbGxlcnMvJHtpZH1gKTsKICAgIFRvYXN0LnMoYCIke3V9"
        "IiBzdXBwcmltw6lgKTsKICAgIGxvYWRSZXNlbGxlcnMoKTsKICAgIGxvYWREYXNoKCk7CiAgfSBj"
        "YXRjaChlKXtUb2FzdC5lKGUubWVzc2FnZSk7fQp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8gU1lTVMOITUUKLy8gPT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "CmFzeW5jIGZ1bmN0aW9uIGxvYWRTeXN0ZW0oKSB7CiAgdHJ5IHsKICAgIGNvbnN0IGQ9YXdhaXQg"
        "QVBJLmdldCgnL2FwaS9hZG1pbi9zdGF0cycpOyBjb25zdCBzeXM9ZC5zeXN0ZW07CiAgICBjb25z"
        "dCBjcHU9cGFyc2VGbG9hdChzeXMuY3B1X3VzYWdlKSxyUD1NYXRoLnJvdW5kKHN5cy5yYW1fdXNl"
        "ZC9zeXMucmFtX3RvdGFsKjEwMCksZFA9c3lzLmRpc2s/TWF0aC5yb3VuZChzeXMuZGlzay51c2Vk"
        "L3N5cy5kaXNrLnRvdGFsKjEwMCk6MDsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzYycp"
        "LnRleHRDb250ZW50PWNwdS50b0ZpeGVkKDEpKyclJzsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdzcmYnKS50ZXh0Q29udGVudD1mbXRCKHN5cy5yYW1fZnJlZSk7CiAgICBkb2N1bWVudC5n"
        "ZXRFbGVtZW50QnlJZCgnc3J0JykudGV4dENvbnRlbnQ9Zm10QihzeXMucmFtX3RvdGFsKTsKICAg"
        "IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzZGYnKS50ZXh0Q29udGVudD1zeXMuZGlzaz9mbXRC"
        "KHN5cy5kaXNrLmZyZWUpOidOL0EnOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3Njdicp"
        "LnRleHRDb250ZW50PWNwdS50b0ZpeGVkKDEpKyclJzsgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQo"
        "J3NjYicpLnN0eWxlLndpZHRoPWNwdSsnJSc7CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgn"
        "c3J2JykudGV4dENvbnRlbnQ9YCR7Zm10QihzeXMucmFtX3VzZWQpfS8ke2ZtdEIoc3lzLnJhbV90"
        "b3RhbCl9ICgke3JQfSUpYDsgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3NyYicpLnN0eWxlLndp"
        "ZHRoPXJQKyclJzsKICAgIGlmKHN5cy5kaXNrKXtkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2R2"
        "JykudGV4dENvbnRlbnQ9YCR7Zm10QihzeXMuZGlzay51c2VkKX0vJHtmbXRCKHN5cy5kaXNrLnRv"
        "dGFsKX0gKCR7ZFB9JSlgOyBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2RiJykuc3R5bGUud2lk"
        "dGg9ZFArJyUnO30KICB9IGNhdGNoKGUpe1RvYXN0LmUoZS5tZXNzYWdlKTt9Cn0KCi8vID09PT09"
        "PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQov"
        "LyBMT0dTCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09"
        "PT09PT09PT09PT09PQphc3luYyBmdW5jdGlvbiBsb2FkTG9ncygpIHsKICB0cnkgewogICAgY29u"
        "c3QgbG9ncz1hd2FpdCBBUEkuZ2V0KCcvYXBpL2FkbWluL2xvZ3MnKTsKICAgIGNvbnN0IGFjPXtE"
        "RUxFVEU6J3ZhcigtLXJlZCknLENSRUFURTondmFyKC0tZ3JlZW4pJyxMT0dJTjondmFyKC0tY3lh"
        "biknLFVQREFURTondmFyKC0teWVsbG93KSd9OwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQo"
        "J2x0YmwnKS5pbm5lckhUTUw9bG9ncy5tYXAobD0+ewogICAgICBjb25zdCBjPU9iamVjdC5lbnRy"
        "aWVzKGFjKS5maW5kKChba10pPT5sLmFjdGlvbi5pbmNsdWRlcyhrKSk/LlsxXXx8J3ZhcigtLWRp"
        "bSknOwogICAgICByZXR1cm4gYDx0cj48dGQgc3R5bGU9ImZvbnQtc2l6ZTouNzNyZW0iPiR7Zm10"
        "RFQobC5jcmVhdGVkX2F0KX08L3RkPjx0ZCBjbGFzcz0ibm0iPiR7ZXNjKGwuYWN0b3JfaWQpfTwv"
        "dGQ+PHRkPjxzcGFuIGNsYXNzPSJiICR7bC5hY3Rvcl90eXBlPT09J2FkbWluJz8nYmMnOidicCd9"
        "Ij4ke2VzYyhsLmFjdG9yX3R5cGUpfTwvc3Bhbj48L3RkPjx0ZD48c3BhbiBzdHlsZT0iY29sb3I6"
        "JHtjfTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6Ljc2cmVtIj4ke2VzYyhsLmFj"
        "dGlvbil9PC9zcGFuPjwvdGQ+PHRkIGNsYXNzPSJtdXRlZCIgc3R5bGU9ImZvbnQtc2l6ZTouNzNy"
        "ZW0iPiR7ZXNjKGwudGFyZ2V0X3R5cGV8fCfigJQnKX0ke2wudGFyZ2V0X2lkPycgIycrZXNjKGwu"
        "dGFyZ2V0X2lkKTonJ308L3RkPjx0ZCBjbGFzcz0ibXV0ZWQgbW9ubyIgc3R5bGU9ImZvbnQtc2l6"
        "ZTouNzNyZW0iPiR7ZXNjKGwuaXBfYWRkcmVzc3x8J+KAlCcpfTwvdGQ+PC90cj5gOwogICAgfSku"
        "am9pbignJyl8fCc8dHI+PHRkIGNvbHNwYW49IjYiIHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlcjtw"
        "YWRkaW5nOjJyZW07Y29sb3I6dmFyKC0tbXV0ZWQpIj5BdWN1biBsb2c8L3RkPjwvdHI+JzsKICB9"
        "IGNhdGNoKGUpe1RvYXN0LmUoZS5tZXNzYWdlKTt9Cn0KCi8vIEF1dG8tcmVmcmVzaApzZXRJbnRl"
        "cnZhbCgoKT0+e2lmKGN1clBhZ2U9PT0nZGFzaCcpbG9hZERhc2goKTtpZihjdXJQYWdlPT09J3N5"
        "c3RlbScpbG9hZFN5c3RlbSgpO30sMzAwMDApOwo8L3NjcmlwdD4KPC9ib2R5Pgo8L2h0bWw+Cg=="
    )},
    'reseller.html': {"sha256": "1f54b57d67c744409b047c43a680171cf4d2bdd8a5da4b75a32a1bbdef81691a", "size": 68216, "b64": (
        "PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImZyIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9IlVU"
        "Ri04Ij4KPG1ldGEgbmFtZT0idmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCxp"
        "bml0aWFsLXNjYWxlPTEuMCI+Cjx0aXRsZT5WUFMtUFJPIOKAlCBSZXZlbmRldXI8L3RpdGxlPgo8"
        "bGluayBocmVmPSJodHRwczovL2ZvbnRzLmdvb2dsZWFwaXMuY29tL2NzczI/ZmFtaWx5PUludGVy"
        "OndnaHRANDAwOzUwMDs2MDA7NzAwJmZhbWlseT1KZXRCcmFpbnMrTW9ubzp3Z2h0QDQwMDs1MDA7"
        "NzAwJmRpc3BsYXk9c3dhcCIgcmVsPSJzdHlsZXNoZWV0Ij4KPHN0eWxlPgo6cm9vdHstLWJnOiMw"
        "NTA1MDU7LS1zdXJmYWNlOiMwYjBiMGI7LS1jYXJkOiMxNjE2MTY7LS1jYXJkMjojMWUxZTFlOy0t"
        "Ym9yZGVyOnJnYmEoMCwyMzAsODAsLjE1KTstLWJvcmRlckI6cmdiYSgwLDIzMCw4MCwuNCk7LS1j"
        "eWFuOiMwMGM4ZmY7LS1jeWFuRDpyZ2JhKDAsMjAwLDI1NSwuMTIpOy0tcHVycGxlOiMwMGU2NTA7"
        "LS1wdXJwbGVEOnJnYmEoMCwyMzAsODAsLjE4KTstLWdyZWVuOiMwMGU2NTA7LS1ncmVlbkQ6cmdi"
        "YSgwLDIzMCw4MCwuMTUpOy0tcmVkOiNmZjQ2NDY7LS1yZWREOnJnYmEoMjU1LDcwLDcwLC4xNSk7"
        "LS15ZWxsb3c6I2ZmYzQwMDstLXllbGxvd0Q6cmdiYSgyNTUsMTk2LDAsLjE1KTstLXRleHQ6I2Vi"
        "ZWJlYjstLWRpbTojODI4MjhjOy0tbXV0ZWQ6IzgyODI4YzstLWFjYzojMDBlNjUwOy0tbW9ubzon"
        "SmV0QnJhaW5zIE1vbm8nLG1vbm9zcGFjZTstLXVpOidJbnRlcicsc2Fucy1zZXJpZjstLXI6NnB4"
        "Oy0tdHI6LjIycyBjdWJpYy1iZXppZXIoLjQsMCwuMiwxKX0KKiwqOjpiZWZvcmUsKjo6YWZ0ZXJ7"
        "Ym94LXNpemluZzpib3JkZXItYm94O21hcmdpbjowO3BhZGRpbmc6MH0KYm9keXtiYWNrZ3JvdW5k"
        "OnZhcigtLWJnKTtjb2xvcjp2YXIoLS10ZXh0KTtmb250LWZhbWlseTp2YXIoLS11aSk7Zm9udC1z"
        "aXplOjE1cHg7bGluZS1oZWlnaHQ6MS41O21pbi1oZWlnaHQ6MTAwdmg7b3ZlcmZsb3cteDpoaWRk"
        "ZW59Ci5ncmlke3Bvc2l0aW9uOmZpeGVkO2luc2V0OjA7ei1pbmRleDowO3BvaW50ZXItZXZlbnRz"
        "Om5vbmU7YmFja2dyb3VuZC1pbWFnZTpsaW5lYXItZ3JhZGllbnQocmdiYSgwLDIzMCw4MCwuMDIp"
        "IDFweCx0cmFuc3BhcmVudCAxcHgpLGxpbmVhci1ncmFkaWVudCg5MGRlZyxyZ2JhKDAsMjMwLDgw"
        "LC4wMikgMXB4LHRyYW5zcGFyZW50IDFweCk7YmFja2dyb3VuZC1zaXplOjUwcHggNTBweH0KLmxh"
        "eW91dHtkaXNwbGF5OmZsZXg7bWluLWhlaWdodDoxMDB2aDtwb3NpdGlvbjpyZWxhdGl2ZTt6LWlu"
        "ZGV4OjF9Ci5zaWRlYmFye3dpZHRoOjIzMHB4O21pbi1oZWlnaHQ6MTAwdmg7YmFja2dyb3VuZDp2"
        "YXIoLS1zdXJmYWNlKTtib3JkZXItcmlnaHQ6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7ZGlzcGxh"
        "eTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtwb3NpdGlvbjpmaXhlZDt0b3A6MDtsZWZ0OjA7"
        "ei1pbmRleDoxMDA7dHJhbnNpdGlvbjp0cmFuc2Zvcm0gdmFyKC0tdHIpfQoucy1sb2dve3BhZGRp"
        "bmc6MS4yNXJlbSAxLjVyZW07Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tYm9yZGVyKX0K"
        "LnMtbG9nbyAubHR7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjEuMXJlbTtsZXR0"
        "ZXItc3BhY2luZzouMjVlbTtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsdmFyKC0t"
        "YWNjKSx2YXIoLS1jeWFuKSk7LXdlYmtpdC1iYWNrZ3JvdW5kLWNsaXA6dGV4dDstd2Via2l0LXRl"
        "eHQtZmlsbC1jb2xvcjp0cmFuc3BhcmVudDtiYWNrZ3JvdW5kLWNsaXA6dGV4dDt0ZXh0LXRyYW5z"
        "Zm9ybTp1cHBlcmNhc2V9Ci5zLWxvZ28gLmxze2ZvbnQtc2l6ZTouNjJyZW07Y29sb3I6dmFyKC0t"
        "bXV0ZWQpO2xldHRlci1zcGFjaW5nOi4zZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO21hcmdp"
        "bi10b3A6MnB4fQoucy1uYXZ7ZmxleDoxO3BhZGRpbmc6Ljc1cmVtIDA7b3ZlcmZsb3cteTphdXRv"
        "fQoucy1zZWN7cGFkZGluZzouNXJlbSAxcmVtIC4ycmVtO2ZvbnQtc2l6ZTouNjJyZW07bGV0dGVy"
        "LXNwYWNpbmc6LjNlbTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Y29sb3I6dmFyKC0tbXV0ZWQp"
        "fQoubmF2e2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOi42NXJlbTtwYWRkaW5n"
        "Oi42cmVtIDEuMnJlbTtjdXJzb3I6cG9pbnRlcjtjb2xvcjp2YXIoLS1kaW0pO2ZvbnQtc2l6ZTou"
        "ODhyZW07Zm9udC13ZWlnaHQ6NTAwO3RyYW5zaXRpb246YWxsIHZhcigtLXRyKTtib3JkZXItbGVm"
        "dDoycHggc29saWQgdHJhbnNwYXJlbnQ7dGV4dC1kZWNvcmF0aW9uOm5vbmV9Ci5uYXY6aG92ZXJ7"
        "Y29sb3I6dmFyKC0tdGV4dCk7YmFja2dyb3VuZDp2YXIoLS1wdXJwbGVEKX0ubmF2LmFjdGl2ZXtj"
        "b2xvcjp2YXIoLS1hY2MpO2JhY2tncm91bmQ6dmFyKC0tcHVycGxlRCk7Ym9yZGVyLWxlZnQtY29s"
        "b3I6dmFyKC0tYWNjKX0KLm5hdiAuaWN7d2lkdGg6MThweH0KLnMtZm9vdHtwYWRkaW5nOi45cmVt"
        "IDEuMnJlbTtib3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpfQoucy11c2Vye2ZvbnQt"
        "ZmFtaWx5OnZhcigtLW1vbm8pO2NvbG9yOnZhcigtLWFjYyk7Zm9udC1zaXplOi44OHJlbTttYXJn"
        "aW4tYm90dG9tOi4yNXJlbX0KLm1haW57bWFyZ2luLWxlZnQ6MjMwcHg7ZmxleDoxO2Rpc3BsYXk6"
        "ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47bWluLWhlaWdodDoxMDB2aH0KLnRvcGJhcntoZWln"
        "aHQ6NThweDtiYWNrZ3JvdW5kOnZhcigtLXN1cmZhY2UpO2JvcmRlci1ib3R0b206MXB4IHNvbGlk"
        "IHZhcigtLWJvcmRlcik7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNv"
        "bnRlbnQ6c3BhY2UtYmV0d2VlbjtwYWRkaW5nOjAgMS4yNXJlbTtwb3NpdGlvbjpzdGlja3k7dG9w"
        "OjA7ei1pbmRleDo1MH0KLnRiLXRpdGxle2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6"
        "ZTouODJyZW07Y29sb3I6dmFyKC0tZGltKTtsZXR0ZXItc3BhY2luZzouMDhlbX0KLnRiLXRpdGxl"
        "IHNwYW57Y29sb3I6dmFyKC0tYWNjKX0KLnRiLWFjdHN7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1z"
        "OmNlbnRlcjtnYXA6LjY1cmVtfQoucGFnZXtwYWRkaW5nOjEuMjVyZW07ZGlzcGxheTpub25lfS5w"
        "YWdlLmFjdGl2ZXtkaXNwbGF5OmJsb2NrfQoucHRpdGxle2ZvbnQtc2l6ZToxLjRyZW07Zm9udC13"
        "ZWlnaHQ6NzAwO21hcmdpbi1ib3R0b206LjJyZW19LnBzdWJ7Y29sb3I6dmFyKC0tZGltKTtmb250"
        "LXNpemU6LjgycmVtO21hcmdpbi1ib3R0b206MS4yNXJlbX0KLnNncmlke2Rpc3BsYXk6Z3JpZDtn"
        "cmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8tZml0LG1pbm1heCgxODVweCwxZnIpKTtn"
        "YXA6Ljg3NXJlbTttYXJnaW4tYm90dG9tOjEuMjVyZW19Ci5zY2FyZHtiYWNrZ3JvdW5kOnZhcigt"
        "LWNhcmQpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tYm9yZGVyKTtib3JkZXItcmFkaXVzOnZhcigt"
        "LXIpO3BhZGRpbmc6MS4xcmVtO3Bvc2l0aW9uOnJlbGF0aXZlO292ZXJmbG93OmhpZGRlbjt0cmFu"
        "c2l0aW9uOmJvcmRlci1jb2xvciB2YXIoLS10cil9Ci5zY2FyZDo6YmVmb3Jle2NvbnRlbnQ6Jyc7"
        "cG9zaXRpb246YWJzb2x1dGU7dG9wOjA7bGVmdDowO3JpZ2h0OjA7aGVpZ2h0OjJweDtiYWNrZ3Jv"
        "dW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZyx2YXIoLS1wdXJwbGUpLHZhcigtLWN5YW4pKTtvcGFj"
        "aXR5OjA7dHJhbnNpdGlvbjpvcGFjaXR5IHZhcigtLXRyKX0KLnNjYXJkOmhvdmVye2JvcmRlci1j"
        "b2xvcjp2YXIoLS1ib3JkZXJCKX0uc2NhcmQ6aG92ZXI6OmJlZm9yZXtvcGFjaXR5OjF9Ci5zY2Fy"
        "ZC1sYmx7Zm9udC1zaXplOi42N3JlbTtsZXR0ZXItc3BhY2luZzouMmVtO3RleHQtdHJhbnNmb3Jt"
        "OnVwcGVyY2FzZTtjb2xvcjp2YXIoLS1tdXRlZCk7bWFyZ2luLWJvdHRvbTouNHJlbX0KLnNjYXJk"
        "LXZhbHtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MS42NXJlbX0KLnNjYXJkLWlj"
        "b3twb3NpdGlvbjphYnNvbHV0ZTt0b3A6MXJlbTtyaWdodDoxcmVtO2ZvbnQtc2l6ZToxLjNyZW07"
        "b3BhY2l0eTouMjh9Ci5zY2FyZC5wIC5zY2FyZC12YWx7Y29sb3I6dmFyKC0tYWNjKX0uc2NhcmQu"
        "YyAuc2NhcmQtdmFse2NvbG9yOnZhcigtLWN5YW4pfS5zY2FyZC5nIC5zY2FyZC12YWx7Y29sb3I6"
        "dmFyKC0tZ3JlZW4pfS5zY2FyZC55IC5zY2FyZC12YWx7Y29sb3I6dmFyKC0teWVsbG93KX0KLmNh"
        "cmR7YmFja2dyb3VuZDp2YXIoLS1jYXJkKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7"
        "Ym9yZGVyLXJhZGl1czp2YXIoLS1yKTttYXJnaW4tYm90dG9tOjEuMjVyZW19Ci5jaHtkaXNwbGF5"
        "OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO3Bh"
        "ZGRpbmc6Ljg3NXJlbSAxLjFyZW07Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tYm9yZGVy"
        "KX0KLmN0e2ZvbnQtc2l6ZTouNzhyZW07Zm9udC13ZWlnaHQ6NjAwO2xldHRlci1zcGFjaW5nOi4x"
        "ZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2NvbG9yOnZhcigtLWRpbSl9Ci5jYntwYWRkaW5n"
        "OjEuMXJlbX0KLnR3e292ZXJmbG93LXg6YXV0b30KdGFibGV7d2lkdGg6MTAwJTtib3JkZXItY29s"
        "bGFwc2U6Y29sbGFwc2U7Zm9udC1zaXplOi44MzVyZW19CnRoZWFkIHRoe3RleHQtYWxpZ246bGVm"
        "dDtwYWRkaW5nOi41NXJlbSAuOXJlbTtmb250LXNpemU6LjY3cmVtO2xldHRlci1zcGFjaW5nOi4x"
        "NWVtO3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtjb2xvcjp2YXIoLS1tdXRlZCk7Ym9yZGVyLWJv"
        "dHRvbToxcHggc29saWQgdmFyKC0tYm9yZGVyKTtiYWNrZ3JvdW5kOnZhcigtLXN1cmZhY2UpO2Zv"
        "bnQtd2VpZ2h0OjYwMH0KdGJvZHkgdHJ7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgcmdiYSgyNTUs"
        "MjU1LDI1NSwuMDMpO3RyYW5zaXRpb246YmFja2dyb3VuZCB2YXIoLS10cil9CnRib2R5IHRyOmhv"
        "dmVye2JhY2tncm91bmQ6cmdiYSgwLDIzMCw4MCwuMDMpfQp0Ym9keSB0ZHtwYWRkaW5nOi42NXJl"
        "bSAuOXJlbTtjb2xvcjp2YXIoLS1kaW0pO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6"
        "ZTouOHJlbX0KdGQubm17Y29sb3I6dmFyKC0tdGV4dCk7Zm9udC1mYW1pbHk6dmFyKC0tdWkpO2Zv"
        "bnQtd2VpZ2h0OjYwMH0KLmJ7ZGlzcGxheTppbmxpbmUtYmxvY2s7cGFkZGluZzouMTJyZW0gLjU1"
        "cmVtO2JvcmRlci1yYWRpdXM6MTAwcHg7Zm9udC1zaXplOi42N3JlbTtmb250LXdlaWdodDo3MDA7"
        "bGV0dGVyLXNwYWNpbmc6LjA1ZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtZmFtaWx5"
        "OnZhcigtLW1vbm8pfQouYmd7YmFja2dyb3VuZDp2YXIoLS1ncmVlbkQpO2NvbG9yOnZhcigtLWdy"
        "ZWVuKTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMCwyMzAsODAsLjMpfQouYnJ7YmFja2dyb3VuZDp2"
        "YXIoLS1yZWREKTtjb2xvcjp2YXIoLS1yZWQpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyNTUsNzAs"
        "NzAsLjMpfQouYmN7YmFja2dyb3VuZDp2YXIoLS1jeWFuRCk7Y29sb3I6dmFyKC0tY3lhbik7Ym9y"
        "ZGVyOjFweCBzb2xpZCByZ2JhKDAsMjAwLDI1NSwuMyl9Ci5ieXtiYWNrZ3JvdW5kOnZhcigtLXll"
        "bGxvd0QpO2NvbG9yOnZhcigtLXllbGxvdyk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDI1NSwxOTYs"
        "MCwuMyl9Ci5icHtiYWNrZ3JvdW5kOnZhcigtLXB1cnBsZUQpO2NvbG9yOnZhcigtLWFjYyk7Ym9y"
        "ZGVyOjFweCBzb2xpZCByZ2JhKDAsMjMwLDgwLC4zKX0KLmJ0bntkaXNwbGF5OmlubGluZS1mbGV4"
        "O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6LjQ1cmVtO3BhZGRpbmc6LjQ4cmVtIDFyZW07Ym9yZGVy"
        "LXJhZGl1czp2YXIoLS1yKTtmb250LWZhbWlseTp2YXIoLS11aSk7Zm9udC1zaXplOi44MnJlbTtm"
        "b250LXdlaWdodDo2MDA7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyOjFweCBzb2xpZCB0cmFuc3BhcmVu"
        "dDt0cmFuc2l0aW9uOmFsbCB2YXIoLS10cik7d2hpdGUtc3BhY2U6bm93cmFwfQouYnRuOmRpc2Fi"
        "bGVke29wYWNpdHk6LjU7Y3Vyc29yOm5vdC1hbGxvd2VkfQouYnRuLXB7YmFja2dyb3VuZDp2YXIo"
        "LS1wdXJwbGVEKTtib3JkZXItY29sb3I6cmdiYSgwLDIzMCw4MCwuNCk7Y29sb3I6dmFyKC0tYWNj"
        "KX0uYnRuLXA6aG92ZXI6bm90KDpkaXNhYmxlZCl7YmFja2dyb3VuZDp2YXIoLS1wdXJwbGUpO2Nv"
        "bG9yOiNmZmZ9Ci5idG4tY3tiYWNrZ3JvdW5kOnZhcigtLWN5YW5EKTtib3JkZXItY29sb3I6cmdi"
        "YSgwLDIwMCwyNTUsLjQpO2NvbG9yOnZhcigtLWN5YW4pfS5idG4tYzpob3Zlcjpub3QoOmRpc2Fi"
        "bGVkKXtiYWNrZ3JvdW5kOnZhcigtLWN5YW4pO2NvbG9yOnZhcigtLWJnKX0KLmJ0bi1ye2JhY2tn"
        "cm91bmQ6dmFyKC0tcmVkRCk7Ym9yZGVyLWNvbG9yOnJnYmEoMjU1LDcwLDcwLC40KTtjb2xvcjp2"
        "YXIoLS1yZWQpfS5idG4tcjpob3Zlcjpub3QoOmRpc2FibGVkKXtiYWNrZ3JvdW5kOnZhcigtLXJl"
        "ZCk7Y29sb3I6I2ZmZn0KLmJ0bi1ne2JhY2tncm91bmQ6dmFyKC0tZ3JlZW5EKTtib3JkZXItY29s"
        "b3I6cmdiYSgwLDIzMCw4MCwuNCk7Y29sb3I6dmFyKC0tZ3JlZW4pfS5idG4tZzpob3Zlcjpub3Qo"
        "OmRpc2FibGVkKXtiYWNrZ3JvdW5kOnZhcigtLWdyZWVuKTtjb2xvcjojZmZmfQouYnRuLWdoe2Jh"
        "Y2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyLWNvbG9yOnZhcigtLWJvcmRlcik7Y29sb3I6dmFy"
        "KC0tZGltKX0uYnRuLWdoOmhvdmVyOm5vdCg6ZGlzYWJsZWQpe2JvcmRlci1jb2xvcjp2YXIoLS1i"
        "b3JkZXJCKTtjb2xvcjp2YXIoLS10ZXh0KX0KLmJ0bi1zbXtwYWRkaW5nOi4yOHJlbSAuNjVyZW07"
        "Zm9udC1zaXplOi43NXJlbX0uYnRuLWlje3BhZGRpbmc6LjM1cmVtfQouZmdyaWR7ZGlzcGxheTpn"
        "cmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczpyZXBlYXQoYXV0by1maXQsbWlubWF4KDE5MHB4LDFm"
        "cikpO2dhcDouODc1cmVtfQouZmd7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtn"
        "YXA6LjNyZW19Ci5mbHtmb250LXNpemU6LjY4cmVtO2xldHRlci1zcGFjaW5nOi4xNWVtO3RleHQt"
        "dHJhbnNmb3JtOnVwcGVyY2FzZTtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC13ZWlnaHQ6NjAwfQou"
        "ZmN7YmFja2dyb3VuZDp2YXIoLS1iZyk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2Jv"
        "cmRlci1yYWRpdXM6dmFyKC0tcik7cGFkZGluZzouNTVyZW0gLjhyZW07Y29sb3I6dmFyKC0tdGV4"
        "dCk7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOi44MnJlbTtvdXRsaW5lOm5vbmU7"
        "dHJhbnNpdGlvbjpib3JkZXItY29sb3IgdmFyKC0tdHIpO3dpZHRoOjEwMCV9Ci5mYzpmb2N1c3ti"
        "b3JkZXItY29sb3I6dmFyKC0tcHVycGxlKTtib3gtc2hhZG93OjAgMCAwIDJweCByZ2JhKDAsMjMw"
        "LDgwLC4xKX0KLmZjOjpwbGFjZWhvbGRlcntjb2xvcjp2YXIoLS1tdXRlZCl9CnNlbGVjdC5mYyBv"
        "cHRpb257YmFja2dyb3VuZDp2YXIoLS1jYXJkKX0KLm1ve3Bvc2l0aW9uOmZpeGVkO2luc2V0OjA7"
        "ei1pbmRleDoxMDAwO2JhY2tncm91bmQ6cmdiYSg1LDUsNSwuODIpO2JhY2tkcm9wLWZpbHRlcjpi"
        "bHVyKDRweCk7ZGlzcGxheTpub25lO2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6"
        "Y2VudGVyO3BhZGRpbmc6MXJlbX0KLm1vLm9wZW57ZGlzcGxheTpmbGV4fQoubW9kYWx7YmFja2dy"
        "b3VuZDp2YXIoLS1jYXJkKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlckIpO2JvcmRlci1y"
        "YWRpdXM6dmFyKC0tcik7d2lkdGg6MTAwJTttYXgtd2lkdGg6NTAwcHg7Ym94LXNoYWRvdzowIDAg"
        "NjBweCByZ2JhKDAsMjMwLDgwLC4xKTthbmltYXRpb246bUluIC4yMnMgZWFzZX0KQGtleWZyYW1l"
        "cyBtSW57ZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTE4cHgpIHNjYWxlKC45"
        "Nyl9dG97b3BhY2l0eToxO3RyYW5zZm9ybTpub25lfX0KLm1oe2Rpc3BsYXk6ZmxleDthbGlnbi1p"
        "dGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47cGFkZGluZzoxLjFyZW0g"
        "MS4yNXJlbTtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpfQoubXR7Zm9udC1z"
        "aXplOi45NXJlbTtmb250LXdlaWdodDo3MDB9Lm1ie3BhZGRpbmc6MS4xcmVtIDEuMjVyZW19Ci5t"
        "ZntkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OmZsZXgtZW5kO2dhcDouNjVyZW07cGFkZGlu"
        "ZzouODc1cmVtIDEuMjVyZW07Ym9yZGVyLXRvcDoxcHggc29saWQgdmFyKC0tYm9yZGVyKX0KLnBy"
        "Z3toZWlnaHQ6NXB4O2JhY2tncm91bmQ6dmFyKC0tYmcpO2JvcmRlci1yYWRpdXM6M3B4O292ZXJm"
        "bG93OmhpZGRlbn0KLnByZy1ie2hlaWdodDoxMDAlO2JvcmRlci1yYWRpdXM6M3B4O2JhY2tncm91"
        "bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHZhcigtLWFjYyksdmFyKC0tcHVycGxlKSk7dHJhbnNp"
        "dGlvbjp3aWR0aCAuNXN9Ci5wcmctYi53YXJue2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkw"
        "ZGVnLHZhcigtLXllbGxvdyksI2ZmYzQwMCl9Ci5wcmctYi5jcml0e2JhY2tncm91bmQ6bGluZWFy"
        "LWdyYWRpZW50KDkwZGVnLCNmZmM0MDAsdmFyKC0tcmVkKSk7YW5pbWF0aW9uOnB1bHNlLXEgLjhz"
        "IGVhc2UtaW4tb3V0IGluZmluaXRlIGFsdGVybmF0ZX0KQGtleWZyYW1lcyBwdWxzZS1xe2Zyb217"
        "b3BhY2l0eToxfXRve29wYWNpdHk6LjV9fQoucHJnLWJ7aGVpZ2h0OjEwMCU7Ym9yZGVyLXJhZGl1"
        "czozcHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoOTBkZWcsdmFyKC0tcHVycGxlKSx2YXIo"
        "LS1jeWFuKSk7dHJhbnNpdGlvbjp3aWR0aCAuNXN9Ci50Y3twb3NpdGlvbjpmaXhlZDtib3R0b206"
        "MS4yNXJlbTtyaWdodDoxLjI1cmVtO3otaW5kZXg6OTk5OTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJl"
        "Y3Rpb246Y29sdW1uO2dhcDouNHJlbX0KLnRvYXN0e2JhY2tncm91bmQ6dmFyKC0tY2FyZCk7Ym9y"
        "ZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6dmFyKC0tcik7cGFkZGlu"
        "ZzouNjVyZW0gLjlyZW07Zm9udC1zaXplOi44cmVtO21pbi13aWR0aDoyMzBweDtkaXNwbGF5OmZs"
        "ZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDouNDVyZW07YW5pbWF0aW9uOnRJbiAuMjVzO2JveC1z"
        "aGFkb3c6MCA0cHggMjBweCByZ2JhKDAsMCwwLC40KX0KQGtleWZyYW1lcyB0SW57ZnJvbXtvcGFj"
        "aXR5OjA7dHJhbnNmb3JtOnRyYW5zbGF0ZVgoMTZweCl9dG97b3BhY2l0eToxfX0KLnRvYXN0LnN7"
        "Ym9yZGVyLWxlZnQ6M3B4IHNvbGlkIHZhcigtLWdyZWVuKX0udG9hc3QuZXtib3JkZXItbGVmdDoz"
        "cHggc29saWQgdmFyKC0tcmVkKX0udG9hc3QuaXtib3JkZXItbGVmdDozcHggc29saWQgdmFyKC0t"
        "YWNjKX0KLyogVFVOTkVMIFNFTEVDVE9SICovCi50Z3JpZHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1w"
        "bGF0ZS1jb2x1bW5zOnJlcGVhdChhdXRvLWZpbGwsbWlubWF4KDEzNXB4LDFmcikpO2dhcDouNjVy"
        "ZW07bWFyZ2luLWJvdHRvbTouODc1cmVtfQoudGMye2JhY2tncm91bmQ6dmFyKC0tc3VyZmFjZSk7"
        "Ym9yZGVyOjJweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6dmFyKC0tcik7cGFk"
        "ZGluZzouODVyZW0gLjZyZW07Y3Vyc29yOnBvaW50ZXI7dGV4dC1hbGlnbjpjZW50ZXI7dHJhbnNp"
        "dGlvbjphbGwgdmFyKC0tdHIpO3VzZXItc2VsZWN0Om5vbmV9Ci50YzI6aG92ZXJ7Ym9yZGVyLWNv"
        "bG9yOnZhcigtLWJvcmRlckIpO2JhY2tncm91bmQ6cmdiYSgwLDIzMCw4MCwuMDUpfQoudGMyLnNl"
        "bHtib3JkZXItY29sb3I6dmFyKC0tYWNjKTtiYWNrZ3JvdW5kOnZhcigtLXB1cnBsZUQpO2JveC1z"
        "aGFkb3c6MCAwIDE0cHggcmdiYSgwLDIzMCw4MCwuMTUpfQoudGMyLnNzaC5zZWx7Ym9yZGVyLWNv"
        "bG9yOnZhcigtLWdyZWVuKTtiYWNrZ3JvdW5kOnZhcigtLWdyZWVuRCl9Ci50YzIudWRwLnNlbHti"
        "b3JkZXItY29sb3I6dmFyKC0tcmVkKTtiYWNrZ3JvdW5kOnZhcigtLXJlZEQpfQoudGMyLnhyYXku"
        "c2Vse2JvcmRlci1jb2xvcjp2YXIoLS1jeWFuKTtiYWNrZ3JvdW5kOnZhcigtLWN5YW5EKX0KLnRj"
        "aXtmb250LXNpemU6MS40cmVtO21hcmdpbi1ib3R0b206LjNyZW07Y29sb3I6dmFyKC0tbXV0ZWQp"
        "fQoudGMyLnNlbCAudGNpe2NvbG9yOnZhcigtLWFjYyl9LnRjMi5zc2guc2VsIC50Y2l7Y29sb3I6"
        "dmFyKC0tZ3JlZW4pfS50YzIudWRwLnNlbCAudGNpe2NvbG9yOnZhcigtLXJlZCl9LnRjMi54cmF5"
        "LnNlbCAudGNpe2NvbG9yOnZhcigtLWN5YW4pfQoudGxie2ZvbnQtc2l6ZTouNzZyZW07Zm9udC13"
        "ZWlnaHQ6NzAwO2xldHRlci1zcGFjaW5nOi4wNGVtO2NvbG9yOnZhcigtLWRpbSl9Ci50c2J7Zm9u"
        "dC1zaXplOi42NHJlbTtjb2xvcjp2YXIoLS1tdXRlZCk7bWFyZ2luLXRvcDoycHh9Ci8qIFJFU1VM"
        "VCAqLwoucmVzY2FyZHtiYWNrZ3JvdW5kOnZhcigtLXN1cmZhY2UpO2JvcmRlcjoxcHggc29saWQg"
        "dmFyKC0tYm9yZGVyQik7Ym9yZGVyLXJhZGl1czp2YXIoLS1yKTttYXJnaW4tdG9wOjEuMjVyZW07"
        "b3ZlcmZsb3c6aGlkZGVuO2FuaW1hdGlvbjptSW4gLjI1c30KLnJoe2JhY2tncm91bmQ6bGluZWFy"
        "LWdyYWRpZW50KDkwZGVnLHJnYmEoMCwyMzAsODAsLjEyKSxyZ2JhKDAsMjAwLDI1NSwuMDgpKTtw"
        "YWRkaW5nOi42NXJlbSAxLjFyZW07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0"
        "aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbjtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1i"
        "b3JkZXIpfQoucnR7Y29sb3I6dmFyKC0tYWNjKTtmb250LXdlaWdodDo3MDA7Zm9udC1zaXplOi44"
        "OHJlbX0KLnJib2R5e3BhZGRpbmc6MS4xcmVtfQoucnJvd3tkaXNwbGF5OmZsZXg7YWxpZ24taXRl"
        "bXM6Y2VudGVyO2dhcDouOXJlbTtwYWRkaW5nOi41cmVtIDA7Ym9yZGVyLWJvdHRvbToxcHggc29s"
        "aWQgcmdiYSgyNTUsMjU1LDI1NSwuMDQpfQoucnJvdzpsYXN0LWNoaWxke2JvcmRlcjpub25lfQou"
        "cmt7Zm9udC1zaXplOi42N3JlbTtsZXR0ZXItc3BhY2luZzouMmVtO3RleHQtdHJhbnNmb3JtOnVw"
        "cGVyY2FzZTtjb2xvcjp2YXIoLS1tdXRlZCk7bWluLXdpZHRoOjkwcHh9Ci5ydntmb250LWZhbWls"
        "eTp2YXIoLS1tb25vKTtmb250LXNpemU6LjgycmVtO2NvbG9yOnZhcigtLXRleHQpO3dvcmQtYnJl"
        "YWs6YnJlYWstYWxsO2ZsZXg6MX0KLnJ2Lmhpe2NvbG9yOnZhcigtLWFjYyl9LnJ2LnB3e2NvbG9y"
        "OnZhcigtLXllbGxvdyl9LnJ2LnV1e2NvbG9yOnZhcigtLWRpbSk7Zm9udC1zaXplOi43NnJlbX0K"
        "LmNwYnRue3BhZGRpbmc6LjE4cmVtIC41cmVtO2ZvbnQtc2l6ZTouNjhyZW07YmFja2dyb3VuZDp2"
        "YXIoLS1jYXJkMik7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6"
        "NHB4O2NvbG9yOnZhcigtLW11dGVkKTtjdXJzb3I6cG9pbnRlcjt0cmFuc2l0aW9uOmFsbCB2YXIo"
        "LS10cil9Ci5jcGJ0bjpob3Zlcntib3JkZXItY29sb3I6dmFyKC0tYWNjKTtjb2xvcjp2YXIoLS1h"
        "Y2MpfQovKiDilIDilIAgQmxvY3MgcsOpc3VsdGF0IGNyw6lhdGlvbiB0dW5uZWwg4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSAICov"
        "Ci50ci1ibG9ja3twYWRkaW5nOjEuMXJlbTtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNp"
        "emU6LjgycmVtO2xpbmUtaGVpZ2h0OjEuN30KLnRyLWJsb2NrLnVkcCAgIHtib3JkZXItbGVmdDoz"
        "cHggc29saWQgdmFyKC0tcmVkKX0KLnRyLWJsb2NrLnhyYXkgIHtib3JkZXItbGVmdDozcHggc29s"
        "aWQgdmFyKC0tY3lhbil9Ci50ci1ibG9jay5zc2ggICB7Ym9yZGVyLWxlZnQ6M3B4IHNvbGlkIHZh"
        "cigtLWdyZWVuKX0KLnRyLWJsb2NrLnYycmF5IHtib3JkZXItbGVmdDozcHggc29saWQgdmFyKC0t"
        "YWNjKX0KLnRyLXRpdGxle2ZvbnQtc2l6ZTouOXJlbTtmb250LXdlaWdodDo3MDA7Y29sb3I6dmFy"
        "KC0tdGV4dCk7bWFyZ2luLWJvdHRvbTouNnJlbTtsZXR0ZXItc3BhY2luZzouMDJlbX0KLnRyLXNl"
        "cHtib3JkZXItdG9wOjFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LC4wNyk7bWFyZ2luOi42cmVt"
        "IDB9Ci50ci1yb3d7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmZsZXgtc3RhcnQ7Z2FwOi43cmVt"
        "O3BhZGRpbmc6LjI1cmVtIDA7ZmxleC13cmFwOndyYXB9Ci50ci1re2NvbG9yOnZhcigtLW11dGVk"
        "KTttaW4td2lkdGg6MTMwcHg7ZmxleC1zaHJpbms6MDtmb250LXNpemU6Ljc1cmVtfQoudHItdntj"
        "b2xvcjp2YXIoLS10ZXh0KTt3b3JkLWJyZWFrOmJyZWFrLWFsbDtmbGV4OjF9Ci50ci12Lmhpe2Nv"
        "bG9yOnZhcigtLWFjYyl9LnRyLXYucHd7Y29sb3I6dmFyKC0teWVsbG93KX0udHItdi51dXtjb2xv"
        "cjp2YXIoLS1kaW0pO2ZvbnQtc2l6ZTouNzZyZW19Ci50ci1zZWN0aW9uLXRpdGxle2NvbG9yOnZh"
        "cigtLW11dGVkKTtmb250LXNpemU6LjcycmVtO21hcmdpbjouMzVyZW0gMDtsZXR0ZXItc3BhY2lu"
        "ZzouMDVlbTt3b3JkLWJyZWFrOmJyZWFrLWFsbH0KLnRyLXB1YmtleXtiYWNrZ3JvdW5kOnJnYmEo"
        "MCwwLDAsLjI1KTtib3JkZXItcmFkaXVzOjVweDtwYWRkaW5nOi40cmVtIC42cmVtO3dvcmQtYnJl"
        "YWs6YnJlYWstYWxsO2NvbG9yOnZhcigtLWdyZWVuKTtmb250LXNpemU6LjczcmVtO21hcmdpbjou"
        "MjVyZW0gMH0KLnRyLWxpbmtzLWhlYWRlcntjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOi43"
        "MnJlbTttYXJnaW46LjM1cmVtIDB9Ci50ci1saW5rLXJvd3tkaXNwbGF5OmZsZXg7YWxpZ24taXRl"
        "bXM6ZmxleC1zdGFydDtnYXA6LjVyZW07cGFkZGluZzouMnJlbSAwO2ZsZXgtd3JhcDp3cmFwfQou"
        "dHItbGt7Y29sb3I6dmFyKC0tY3lhbik7bWluLXdpZHRoOjExMHB4O2ZvbnQtc2l6ZTouNzRyZW07"
        "ZmxleC1zaHJpbms6MH0KLnRyLWx2e2NvbG9yOnZhcigtLWRpbSk7d29yZC1icmVhazpicmVhay1h"
        "bGw7ZmxleDoxO2ZvbnQtc2l6ZTouNzJyZW19Ci50ci1wYXlsb2Fke2JhY2tncm91bmQ6cmdiYSgw"
        "LDAsMCwuMjUpO2JvcmRlci1yYWRpdXM6NXB4O3BhZGRpbmc6LjRyZW0gLjZyZW07Y29sb3I6dmFy"
        "KC0teWVsbG93KTtmb250LXNpemU6LjcycmVtO21hcmdpbjouMjVyZW0gMDt3b3JkLWJyZWFrOmJy"
        "ZWFrLWFsbH0KLnRyLXN0YXR1c3twYWRkaW5nOi40cmVtIC43cmVtO2JvcmRlci1yYWRpdXM6NXB4"
        "O2ZvbnQtc2l6ZTouNzhyZW07Zm9udC13ZWlnaHQ6NjAwO21hcmdpbi10b3A6LjZyZW19Ci50ci1z"
        "dGF0dXMub2t7YmFja2dyb3VuZDpyZ2JhKDAsMjMwLDgwLC4xMik7Y29sb3I6dmFyKC0tZ3JlZW4p"
        "fQoudHItc3RhdHVzLndhcm57YmFja2dyb3VuZDpyZ2JhKDI1NSwxOTYsMCwuMTIpO2NvbG9yOnZh"
        "cigtLXllbGxvdyl9Ci5zc2Vwe2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOi44"
        "NzVyZW07bWFyZ2luOjEuMjVyZW0gMCAuODc1cmVtO2NvbG9yOnZhcigtLW11dGVkKTtmb250LXNp"
        "emU6LjY4cmVtO2xldHRlci1zcGFjaW5nOi4yZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2Zv"
        "bnQtd2VpZ2h0OjcwMH0KLnNzZXA6OmFmdGVye2NvbnRlbnQ6Jyc7ZmxleDoxO2hlaWdodDoxcHg7"
        "YmFja2dyb3VuZDp2YXIoLS1ib3JkZXIpfQovKiBRVU9UQSBCQVIgKi8KLnFiYXJ7YmFja2dyb3Vu"
        "ZDp2YXIoLS1zdXJmYWNlKTtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Ym9yZGVyLXJh"
        "ZGl1czp2YXIoLS1yKTtwYWRkaW5nOjFyZW0gMS4yNXJlbTttYXJnaW4tYm90dG9tOjEuMjVyZW19"
        "Ci5xcm93e2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbjtmb250LXNp"
        "emU6LjgycmVtO21hcmdpbi1ib3R0b206LjVyZW19Ci5xa3tjb2xvcjp2YXIoLS1tdXRlZCl9LnF2"
        "e2NvbG9yOnZhcigtLWFjYyk7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyl9Ci5kb3R7ZGlzcGxheTpp"
        "bmxpbmUtYmxvY2s7d2lkdGg6OHB4O2hlaWdodDo4cHg7Ym9yZGVyLXJhZGl1czo1MCU7bWFyZ2lu"
        "LXJpZ2h0OjRweH0KLmRne2JhY2tncm91bmQ6dmFyKC0tZ3JlZW4pO2JveC1zaGFkb3c6MCAwIDVw"
        "eCB2YXIoLS1ncmVlbil9LmRye2JhY2tncm91bmQ6dmFyKC0tcmVkKX0KLmFjdGd7ZGlzcGxheTpm"
        "bGV4O2dhcDouM3JlbX0KLnNib3h7cG9zaXRpb246cmVsYXRpdmU7ZGlzcGxheTppbmxpbmUtZmxl"
        "eDthbGlnbi1pdGVtczpjZW50ZXJ9Ci5zYm94IGlucHV0e2JhY2tncm91bmQ6dmFyKC0tc3VyZmFj"
        "ZSk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6dmFyKC0tcik7"
        "cGFkZGluZzouNDJyZW0gLjdyZW0gLjQycmVtIDEuODVyZW07Y29sb3I6dmFyKC0tdGV4dCk7Zm9u"
        "dC1zaXplOi43OHJlbTtvdXRsaW5lOm5vbmU7dHJhbnNpdGlvbjpib3JkZXItY29sb3IgdmFyKC0t"
        "dHIpfQouc2JveCBpbnB1dDpmb2N1c3tib3JkZXItY29sb3I6dmFyKC0tcHVycGxlKX0KLnNib3g6"
        "OmJlZm9yZXtjb250ZW50OifijJUnO3Bvc2l0aW9uOmFic29sdXRlO2xlZnQ6LjU1cmVtO2NvbG9y"
        "OnZhcigtLW11dGVkKTtmb250LXNpemU6Ljk1cmVtO3BvaW50ZXItZXZlbnRzOm5vbmV9Ci5zcGlu"
        "e2Rpc3BsYXk6aW5saW5lLWJsb2NrO3dpZHRoOjEzcHg7aGVpZ2h0OjEzcHg7Ym9yZGVyOjJweCBz"
        "b2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci10b3AtY29sb3I6dmFyKC0tYWNjKTtib3JkZXItcmFk"
        "aXVzOjUwJTthbmltYXRpb246c3BpbiAuNjVzIGxpbmVhciBpbmZpbml0ZX0KQGtleWZyYW1lcyBz"
        "cGlue3Rve3RyYW5zZm9ybTpyb3RhdGUoMzYwZGVnKX19Ci5mbGV4e2Rpc3BsYXk6ZmxleH0uYWlj"
        "e2FsaWduLWl0ZW1zOmNlbnRlcn0uamJ7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW59Lmcx"
        "e2dhcDouNXJlbX0uZzJ7Z2FwOi44NzVyZW19Lm10MXttYXJnaW4tdG9wOi41cmVtfS5tb25ve2Zv"
        "bnQtZmFtaWx5OnZhcigtLW1vbm8pfS5tdXRlZHtjb2xvcjp2YXIoLS1tdXRlZCl9LnNte2ZvbnQt"
        "c2l6ZTouNzhyZW19Ci8qIEVYUElSWSBCQU5ORVIgKi8KLmV4cGJhbm5lcntiYWNrZ3JvdW5kOmxp"
        "bmVhci1ncmFkaWVudCg5MGRlZyxyZ2JhKDAsMjMwLDgwLC4wOCkscmdiYSgwLDIwMCwyNTUsLjA2"
        "KSk7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1ib3JkZXIpO2JvcmRlci1yYWRpdXM6dmFyKC0tcik7"
        "cGFkZGluZzouNzVyZW0gMS4yNXJlbTtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNl"
        "LWJldHdlZW47ZmxleC13cmFwOndyYXA7Z2FwOi42NXJlbTttYXJnaW4tYm90dG9tOjEuMjVyZW19"
        "Ci5leHBpdGVte2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW59Ci5leHBre2ZvbnQt"
        "c2l6ZTouNjJyZW07bGV0dGVyLXNwYWNpbmc6LjJlbTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7"
        "Y29sb3I6dmFyKC0tbXV0ZWQpfQouZXhwdntmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNp"
        "emU6MXJlbTtjb2xvcjp2YXIoLS1hY2MpfQovKiBMT0dJTiAqLwoubHBhZ2V7bWluLWhlaWdodDox"
        "MDB2aDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50"
        "ZXI7cGFkZGluZzoxcmVtO3Bvc2l0aW9uOnJlbGF0aXZlfQoubGdsb3d7cG9zaXRpb246Zml4ZWQ7"
        "d2lkdGg6NTAwcHg7aGVpZ2h0OjUwMHB4O2JvcmRlci1yYWRpdXM6NTAlO2JhY2tncm91bmQ6cmFk"
        "aWFsLWdyYWRpZW50KGNpcmNsZSxyZ2JhKDAsMjMwLDgwLC4wNyksdHJhbnNwYXJlbnQgNzAlKTt0"
        "b3A6NTAlO2xlZnQ6NTAlO3RyYW5zZm9ybTp0cmFuc2xhdGUoLTUwJSwtNTAlKTtwb2ludGVyLWV2"
        "ZW50czpub25lfQoubGJveHtiYWNrZ3JvdW5kOnZhcigtLWNhcmQpO2JvcmRlcjoxcHggc29saWQg"
        "dmFyKC0tYm9yZGVyQik7Ym9yZGVyLXJhZGl1czo4cHg7cGFkZGluZzoyLjI1cmVtO3dpZHRoOjEw"
        "MCU7bWF4LXdpZHRoOjM5MHB4O3Bvc2l0aW9uOnJlbGF0aXZlO3otaW5kZXg6MTtib3gtc2hhZG93"
        "OjAgMCA2MHB4IHJnYmEoMCwyMzAsODAsLjA4KX0KLmxsb2dve2ZvbnQtZmFtaWx5OnZhcigtLW1v"
        "bm8pO2ZvbnQtc2l6ZToxLjRyZW07bGV0dGVyLXNwYWNpbmc6LjNlbTt0ZXh0LWFsaWduOmNlbnRl"
        "cjtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsdmFyKC0tYWNjKSx2YXIoLS1jeWFu"
        "KSk7LXdlYmtpdC1iYWNrZ3JvdW5kLWNsaXA6dGV4dDstd2Via2l0LXRleHQtZmlsbC1jb2xvcjp0"
        "cmFuc3BhcmVudDtiYWNrZ3JvdW5kLWNsaXA6dGV4dDttYXJnaW4tYm90dG9tOi40cmVtfQoubHN1"
        "Ynt0ZXh0LWFsaWduOmNlbnRlcjtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOi43cmVtO2xl"
        "dHRlci1zcGFjaW5nOi4zZW07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO21hcmdpbi1ib3R0b206"
        "MS43NXJlbX0KLmxzZXB7d2lkdGg6MTAwJTtoZWlnaHQ6MXB4O2JhY2tncm91bmQ6bGluZWFyLWdy"
        "YWRpZW50KDkwZGVnLHRyYW5zcGFyZW50LHZhcigtLWJvcmRlckIpLHRyYW5zcGFyZW50KTttYXJn"
        "aW4tYm90dG9tOjEuNzVyZW19Ci5sZXJye2JhY2tncm91bmQ6dmFyKC0tcmVkRCk7Ym9yZGVyOjFw"
        "eCBzb2xpZCByZ2JhKDI1NSw3MCw3MCwuMyk7Ym9yZGVyLXJhZGl1czp2YXIoLS1yKTtwYWRkaW5n"
        "Oi41NXJlbSAuOXJlbTtjb2xvcjp2YXIoLS1yZWQpO2ZvbnQtc2l6ZTouNzhyZW07bWFyZ2luLWJv"
        "dHRvbTouODc1cmVtO2Rpc3BsYXk6bm9uZX0KLmxidG57d2lkdGg6MTAwJTtqdXN0aWZ5LWNvbnRl"
        "bnQ6Y2VudGVyO3BhZGRpbmc6LjdyZW07Zm9udC1zaXplOi44NXJlbTtsZXR0ZXItc3BhY2luZzou"
        "MTVlbTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQo"
        "MTM1ZGVnLHJnYmEoMCwyMzAsODAsLjIpLHJnYmEoMCwyMDAsMjU1LC4xMikpO2JvcmRlcjoxcHgg"
        "c29saWQgdmFyKC0tYm9yZGVyQik7Y29sb3I6dmFyKC0tYWNjKTttYXJnaW4tdG9wOjEuMjVyZW19"
        "Ci5sYnRuOmhvdmVye2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDEzNWRlZyxyZ2JhKDAsMjMw"
        "LDgwLC4zOCkscmdiYSgwLDIwMCwyNTUsLjIpKTtib3gtc2hhZG93OjAgMCAyNXB4IHJnYmEoMCwy"
        "MzAsODAsLjIpfQoubWJ0bntkaXNwbGF5Om5vbmU7YmFja2dyb3VuZDpub25lO2JvcmRlcjpub25l"
        "O2NvbG9yOnZhcigtLWRpbSk7Zm9udC1zaXplOjEuMXJlbTtjdXJzb3I6cG9pbnRlcjtwYWRkaW5n"
        "Oi4ycmVtfQpAbWVkaWEobWF4LXdpZHRoOjc2OHB4KXsuc2lkZWJhcnt0cmFuc2Zvcm06dHJhbnNs"
        "YXRlWCgtMTAwJSl9LnNpZGViYXIub3Blbnt0cmFuc2Zvcm06bm9uZX0ubWFpbnttYXJnaW4tbGVm"
        "dDowfS5tYnRue2Rpc3BsYXk6YmxvY2t9LnNncmlke2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIg"
        "MWZyfS5mZ3JpZHtncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyfS50Z3JpZHtncmlkLXRlbXBsYXRl"
        "LWNvbHVtbnM6cmVwZWF0KDMsMWZyKX19Ci5oaWRkZW57ZGlzcGxheTpub25lIWltcG9ydGFudH0K"
        "PC9zdHlsZT4KPC9oZWFkPgo8Ym9keT4KPGRpdiBjbGFzcz0iZ3JpZCI+PC9kaXY+Cgo8IS0tIExP"
        "R0lOIC0tPgo8ZGl2IGlkPSJMUyI+CiAgPGRpdiBjbGFzcz0ibHBhZ2UiPgogICAgPGRpdiBjbGFz"
        "cz0ibGdsb3ciPjwvZGl2PgogICAgPGRpdiBjbGFzcz0ibGJveCI+CiAgICAgIDxkaXYgY2xhc3M9"
        "Imxsb2dvIj5WUFMtUFJPPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9ImxzdWIiPkVzcGFjZSBSZXZl"
        "bmRldXI8L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0ibHNlcCI+PC9kaXY+CiAgICAgIDxkaXYgc3R5"
        "bGU9InRleHQtYWxpZ246Y2VudGVyO21hcmdpbi1ib3R0b206MS4yNXJlbSI+PHNwYW4gY2xhc3M9"
        "ImIgYnAiPlJFU0VMTEVSIEFDQ0VTUzwvc3Bhbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0ibGVy"
        "ciIgaWQ9ImxlcnIiPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxhYmVsIGNsYXNzPSJm"
        "bCI+SWRlbnRpZmlhbnQ8L2xhYmVsPjxpbnB1dCBjbGFzcz0iZmMiIGlkPSJsdSIgcGxhY2Vob2xk"
        "ZXI9InJldmVuZGV1ciIgYXV0b2NvbXBsZXRlPSJ1c2VybmFtZSI+PC9kaXY+CiAgICAgIDxkaXYg"
        "Y2xhc3M9ImZnIG10MSI+PGxhYmVsIGNsYXNzPSJmbCI+TW90IGRlIHBhc3NlPC9sYWJlbD48ZGl2"
        "IGNsYXNzPSJmbGV4IGcxIj48aW5wdXQgY2xhc3M9ImZjIiB0eXBlPSJwYXNzd29yZCIgaWQ9Imxw"
        "IiBwbGFjZWhvbGRlcj0i4oCi4oCi4oCi4oCi4oCi4oCi4oCi4oCiIiBhdXRvY29tcGxldGU9ImN1"
        "cnJlbnQtcGFzc3dvcmQiIHN0eWxlPSJmbGV4OjEiPjxidXR0b24gY2xhc3M9ImJ0biBidG4tZ2gg"
        "YnRuLXNtIiBvbmNsaWNrPSJ0b2dnbGVQdygnbHAnLHRoaXMpIiB0eXBlPSJidXR0b24iIHRhYmlu"
        "ZGV4PSItMSIgc3R5bGU9ImZvbnQtc2l6ZToxcmVtO2xpbmUtaGVpZ2h0OjEiPvCfkYE8L2J1dHRv"
        "bj48L2Rpdj48L2Rpdj4KICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGxidG4iIGlkPSJsYnRuIiBv"
        "bmNsaWNrPSJkb0xvZ2luKCkiPjxzcGFuIGlkPSJsYmwiPlNFIENPTk5FQ1RFUjwvc3Bhbj48L2J1"
        "dHRvbj4KICAgIDwvZGl2PgogIDwvZGl2Pgo8L2Rpdj4KCjwhLS0gUEFORUwgLS0+CjxkaXYgaWQ9"
        "IlBTIiBjbGFzcz0iaGlkZGVuIj4KICA8ZGl2IGNsYXNzPSJsYXlvdXQiPgogICAgPGFzaWRlIGNs"
        "YXNzPSJzaWRlYmFyIiBpZD0ic2lkZWJhciI+CiAgICAgIDxkaXYgY2xhc3M9InMtbG9nbyI+PGRp"
        "diBjbGFzcz0ibHQiPlZQUy1QUk88L2Rpdj48ZGl2IGNsYXNzPSJscyI+UmVzZWxsZXIgUGFuZWw8"
        "L2Rpdj48L2Rpdj4KICAgICAgPG5hdiBjbGFzcz0icy1uYXYiPgogICAgICAgIDxkaXYgY2xhc3M9"
        "InMtc2VjIj5OYXZpZ2F0aW9uPC9kaXY+CiAgICAgICAgPGEgY2xhc3M9Im5hdiBhY3RpdmUiIGRh"
        "dGEtcD0iZGFzaCIgb25jbGljaz0ibmF2KCdkYXNoJykiPjxzcGFuIGNsYXNzPSJpYyI+4peIPC9z"
        "cGFuPiBEYXNoYm9hcmQ8L2E+CiAgICAgICAgPGEgY2xhc3M9Im5hdiIgZGF0YS1wPSJjcmVhdGUi"
        "IG9uY2xpY2s9Im5hdignY3JlYXRlJykiIHN0eWxlPSJib3JkZXItbGVmdDoycHggc29saWQgcmdi"
        "YSgwLDIzMCw4MCwuMykiPjxzcGFuIGNsYXNzPSJpYyIgc3R5bGU9ImNvbG9yOnZhcigtLWFjYyki"
        "Pu+8izwvc3Bhbj48c3BhbiBzdHlsZT0iY29sb3I6dmFyKC0tYWNjKSI+Q3LDqWVyIHVuIENsaWVu"
        "dDwvc3Bhbj48L2E+CiAgICAgICAgPGEgY2xhc3M9Im5hdiIgZGF0YS1wPSJjbGllbnRzIiBvbmNs"
        "aWNrPSJuYXYoJ2NsaWVudHMnKTtsb2FkQ2xpZW50cygpIj48c3BhbiBjbGFzcz0iaWMiPuKXjjwv"
        "c3Bhbj4gTWVzIENsaWVudHM8L2E+CiAgICAgIDwvbmF2PgogICAgICA8ZGl2IGNsYXNzPSJzLWZv"
        "b3QiPgogICAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7"
        "Z2FwOi40cmVtO21hcmdpbi1ib3R0b206LjNyZW0iPjxzcGFuIGNsYXNzPSJkb3QgZGciPjwvc3Bh"
        "bj48c3BhbiBjbGFzcz0icy11c2VyIiBpZD0ic3UiPnJldmVuZGV1cjwvc3Bhbj48L2Rpdj4KICAg"
        "ICAgICA8ZGl2IGNsYXNzPSJtdXRlZCBzbSBtb25vIiBpZD0ibHRpbWUiPjwvZGl2PgogICAgICAg"
        "IDxkaXYgaWQ9ImV4cGluZm8iIHN0eWxlPSJtYXJnaW4tdG9wOi4zNXJlbTtmb250LXNpemU6Ljcy"
        "cmVtO2NvbG9yOnZhcigtLXllbGxvdykiPjwvZGl2PgogICAgICAgIDxkaXYgc3R5bGU9Im1hcmdp"
        "bi10b3A6LjY1cmVtIj48YnV0dG9uIGNsYXNzPSJidG4gYnRuLXIgYnRuLXNtIiBvbmNsaWNrPSJs"
        "b2dvdXQoKSIgc3R5bGU9IndpZHRoOjEwMCU7anVzdGlmeS1jb250ZW50OmNlbnRlciI+4oqXIETD"
        "qWNvbm5leGlvbjwvYnV0dG9uPjwvZGl2PgogICAgICA8L2Rpdj4KICAgIDwvYXNpZGU+CgogICAg"
        "PG1haW4gY2xhc3M9Im1haW4iPgogICAgICA8ZGl2IGNsYXNzPSJ0b3BiYXIiPgogICAgICAgIDxk"
        "aXYgY2xhc3M9ImZsZXggYWljIGcxIj48YnV0dG9uIGNsYXNzPSJtYnRuIiBpZD0ibWJ0biI+4piw"
        "PC9idXR0b24+PGRpdiBjbGFzcz0idGItdGl0bGUiIGlkPSJwdGl0bGUiPjxzcGFuPuKsoTwvc3Bh"
        "bj4gRGFzaGJvYXJkPC9kaXY+PC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0idGItYWN0cyI+CiAg"
        "ICAgICAgICA8c3BhbiBjbGFzcz0iYiBicCIgaWQ9InR1Ij5SRVNFTExFUjwvc3Bhbj4KICAgICAg"
        "ICAgIDxzcGFuIGNsYXNzPSJiIGJ5IGhpZGRlbiIgaWQ9ImV4cGJhZGdlIj48L3NwYW4+CiAgICAg"
        "ICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXAgYnRuLXNtIiBvbmNsaWNrPSJuYXYoJ2NyZWF0"
        "ZScpIiBzdHlsZT0ibGV0dGVyLXNwYWNpbmc6LjA0ZW0iPu+8iyBDcsOpZXIgQ2xpZW50PC9idXR0"
        "b24+CiAgICAgICAgPC9kaXY+CiAgICAgIDwvZGl2PgoKICAgICAgPCEtLSBQQUdFIERBU0hCT0FS"
        "RCAtLT4KICAgICAgPGRpdiBjbGFzcz0icGFnZSBhY3RpdmUiIGlkPSJwYWdlLWRhc2giPgogICAg"
        "ICAgIDxkaXYgY2xhc3M9InB0aXRsZSI+RGFzaGJvYXJkPC9kaXY+CiAgICAgICAgPGRpdiBjbGFz"
        "cz0icHN1YiI+VnVlIGQnZW5zZW1ibGUgZGUgdm90cmUgY29tcHRlIHJldmVuZGV1cjwvZGl2Pgog"
        "ICAgICAgIDxkaXYgY2xhc3M9InNncmlkIj4KICAgICAgICAgIDxkaXYgY2xhc3M9InNjYXJkIHAi"
        "PjxkaXYgY2xhc3M9InNjYXJkLWxibCI+Q2xpZW50cyBDcsOpw6lzPC9kaXY+PGRpdiBjbGFzcz0i"
        "c2NhcmQtdmFsIiBpZD0iczAiPuKAlDwvZGl2PjxkaXYgY2xhc3M9InNjYXJkLWljbyI+4peOPC9k"
        "aXY+PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJzY2FyZCBjIj48ZGl2IGNsYXNzPSJzY2Fy"
        "ZC1sYmwiPkxpbWl0ZSBNYXg8L2Rpdj48ZGl2IGNsYXNzPSJzY2FyZC12YWwiIGlkPSJzMSI+4oCU"
        "PC9kaXY+PGRpdiBjbGFzcz0ic2NhcmQtaWNvIj7irKE8L2Rpdj48L2Rpdj4KICAgICAgICAgIDxk"
        "aXYgY2xhc3M9InNjYXJkIGciPjxkaXYgY2xhc3M9InNjYXJkLWxibCI+UGxhY2VzIFJlc3RhbnRl"
        "czwvZGl2PjxkaXYgY2xhc3M9InNjYXJkLXZhbCIgaWQ9InMyIj7igJQ8L2Rpdj48ZGl2IGNsYXNz"
        "PSJzY2FyZC1pY28iPis8L2Rpdj48L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9InNjYXJkIHki"
        "PjxkaXYgY2xhc3M9InNjYXJkLWxibCI+RGF0YSBUb3RhbGU8L2Rpdj48ZGl2IGNsYXNzPSJzY2Fy"
        "ZC12YWwiIGlkPSJzMyI+4oCUPC9kaXY+PGRpdiBjbGFzcz0ic2NhcmQtaWNvIj7ih4U8L2Rpdj48"
        "L2Rpdj4KICAgICAgICA8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJxYmFyIj4KICAgICAgICAg"
        "IDxkaXYgY2xhc3M9InFyb3ciPjxzcGFuIGNsYXNzPSJxayI+UXVvdGEgdXRpbGlzYXRldXJzPC9z"
        "cGFuPjxzcGFuIGNsYXNzPSJxdiIgaWQ9InF2Ij7igJQ8L3NwYW4+PC9kaXY+CiAgICAgICAgICA8"
        "ZGl2IGNsYXNzPSJwcmciIHN0eWxlPSJoZWlnaHQ6OHB4Ij48ZGl2IGNsYXNzPSJwcmctYiIgaWQ9"
        "InFiIiBzdHlsZT0id2lkdGg6MCUiPjwvZGl2PjwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICAg"
        "IDxkaXYgY2xhc3M9InFiYXIiIGlkPSJkYXRhLXF1b3RhLWJhciI+CiAgICAgICAgICA8ZGl2IHN0"
        "eWxlPSJjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOi43OHJlbSI+Q2hhcmdlbWVudCBxdW90"
        "YSBkYXRhLi4uPC9kaXY+CiAgICAgICAgPC9kaXY+CiAgICAgICAgPGRpdiBpZD0idHVubmVsLWlu"
        "Zm8iIHN0eWxlPSJtYXJnaW4tdG9wOi41cmVtO3BhZGRpbmc6LjVyZW0gLjc1cmVtO2JhY2tncm91"
        "bmQ6cmdiYSgwLDIzMCw4MCwuMDYpO2JvcmRlci1yYWRpdXM6NnB4O2JvcmRlcjoxcHggc29saWQg"
        "cmdiYSgwLDIzMCw4MCwuMTIpO2Rpc3BsYXk6bm9uZSI+PC9kaXY+CiAgICAgICAgPGRpdiBjbGFz"
        "cz0iY2FyZCI+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJjaCI+PGRpdiBjbGFzcz0iY3QiPuKXjiBN"
        "ZXMgQ2xpZW50cyBSw6ljZW50czwvZGl2PjxidXR0b24gY2xhc3M9ImJ0biBidG4tcCBidG4tc20i"
        "IG9uY2xpY2s9Im5hdignY2xpZW50cycpO2xvYWRDbGllbnRzKCkiPlZvaXIgdG91dDwvYnV0dG9u"
        "PjwvZGl2PgogICAgICAgICAgPGRpdiBjbGFzcz0iY2IiIHN0eWxlPSJwYWRkaW5nOjAiPjxkaXYg"
        "Y2xhc3M9InR3Ij48dGFibGU+CiAgICAgICAgICAgIDx0aGVhZD48dHI+PHRoPlVzZXJuYW1lPC90"
        "aD48dGg+VHVubmVsPC90aD48dGg+RGF0YTwvdGg+PHRoPkV4cGlyZTwvdGg+PHRoPlN0YXR1dDwv"
        "dGg+PC90cj48L3RoZWFkPgogICAgICAgICAgICA8dGJvZHkgaWQ9ImRjIj48dHI+PHRkIGNvbHNw"
        "YW49IjUiIHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjJyZW07Y29sb3I6dmFyKC0t"
        "bXV0ZWQpIj5DaGFyZ2VtZW50Li4uPC90ZD48L3RyPjwvdGJvZHk+CiAgICAgICAgICA8L3RhYmxl"
        "PjwvZGl2PjwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICA8L2Rpdj4KCiAgICAgIDwhLS0gUEFH"
        "RSBDUsOJRVIgQ0xJRU5UIC0tPgogICAgICA8ZGl2IGNsYXNzPSJwYWdlIiBpZD0icGFnZS1jcmVh"
        "dGUiPgogICAgICAgIDxkaXYgY2xhc3M9InB0aXRsZSI+Q3LDqWVyIHVuIENsaWVudDwvZGl2Pgog"
        "ICAgICAgIDxkaXYgY2xhc3M9InBzdWIiPkFqb3V0ZXIgdW4gdXRpbGlzYXRldXIgdHVubmVsIGRh"
        "bnMgdm90cmUgcXVvdGE8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJjYXJkIiBzdHlsZT0ibWF4"
        "LXdpZHRoOjcwMHB4Ij4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNoIj48ZGl2IGNsYXNzPSJjdCI+"
        "77yLIE5vdXZlYXUgQ2xpZW50IFR1bm5lbDwvZGl2PjxzcGFuIGNsYXNzPSJiIGJwIj5SRVNFTExF"
        "Ujwvc3Bhbj48L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImNiIj4KICAgICAgICAgICAgPGRp"
        "diBjbGFzcz0ic3NlcCI+MSDigJQgVHlwZSBkZSB0dW5uZWw8L2Rpdj4KICAgICAgICAgICAgPGRp"
        "diBjbGFzcz0idGdyaWQiPgogICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRjMiB4cmF5IiBkYXRh"
        "LXQ9InZsZXNzIiBvbmNsaWNrPSJzZWxUKHRoaXMsJ3ZsZXNzJykiPjxkaXYgY2xhc3M9InRjaSI+"
        "4qyhPC9kaXY+PGRpdiBjbGFzcz0idGxiIj5WTEVTUzwvZGl2PjxkaXYgY2xhc3M9InRzYiI+WHJh"
        "eTwvZGl2PjwvZGl2PgogICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRjMiB4cmF5IiBkYXRhLXQ9"
        "InZtZXNzIiBvbmNsaWNrPSJzZWxUKHRoaXMsJ3ZtZXNzJykiPjxkaXYgY2xhc3M9InRjaSI+4qyh"
        "PC9kaXY+PGRpdiBjbGFzcz0idGxiIj5WTUVTUzwvZGl2PjxkaXYgY2xhc3M9InRzYiI+WHJheTwv"
        "ZGl2PjwvZGl2PgogICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRjMiB4cmF5IiBkYXRhLXQ9InRy"
        "b2phbiIgb25jbGljaz0ic2VsVCh0aGlzLCd0cm9qYW4nKSI+PGRpdiBjbGFzcz0idGNpIj7irKE8"
        "L2Rpdj48ZGl2IGNsYXNzPSJ0bGIiPlRST0pBTjwvZGl2PjxkaXYgY2xhc3M9InRzYiI+WHJheTwv"
        "ZGl2PjwvZGl2PgogICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRjMiBzc2giIGRhdGEtdD0ic3No"
        "LW11bHRpIiBvbmNsaWNrPSJzZWxUKHRoaXMsJ3NzaC1tdWx0aScpIj48ZGl2IGNsYXNzPSJ0Y2ki"
        "PuKMmDwvZGl2PjxkaXYgY2xhc3M9InRsYiI+U1NIIE1VTFRJUExFPC9kaXY+PGRpdiBjbGFzcz0i"
        "dHNiIj5XUyDCtyBTU0wgwrcgU2xvd0ROUyDCtyBVRFA8L2Rpdj48L2Rpdj4KICAgICAgICAgICAg"
        "ICA8ZGl2IGNsYXNzPSJ0YzIgdWRwIiBkYXRhLXQ9InVkcC16aXZwbiIgb25jbGljaz0ic2VsVCh0"
        "aGlzLCd1ZHAteml2cG4nKSI+PGRpdiBjbGFzcz0idGNpIj7irKI8L2Rpdj48ZGl2IGNsYXNzPSJ0"
        "bGIiPlVEUCBaSVZQTjwvZGl2PjxkaXYgY2xhc3M9InRzYiI+Q3VzdG9tPC9kaXY+PC9kaXY+CiAg"
        "ICAgICAgICAgICAgPGRpdiBjbGFzcz0idGMyIHVkcCIgZGF0YS10PSJ1ZHAtaHlzdGVyaWEiIG9u"
        "Y2xpY2s9InNlbFQodGhpcywndWRwLWh5c3RlcmlhJykiPjxkaXYgY2xhc3M9InRjaSI+4qyiPC9k"
        "aXY+PGRpdiBjbGFzcz0idGxiIj5IWVNURVJJQTwvZGl2PjxkaXYgY2xhc3M9InRzYiI+VURQPC9k"
        "aXY+PC9kaXY+CiAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGMyIiBkYXRhLXQ9InYycmF5LWZh"
        "c3RkbnMiIG9uY2xpY2s9InNlbFQodGhpcywndjJyYXktZmFzdGRucycpIj48ZGl2IGNsYXNzPSJ0"
        "Y2kiPuKXiDwvZGl2PjxkaXYgY2xhc3M9InRsYiI+VjJSYXkgRmFzdEROUzwvZGl2PjxkaXYgY2xh"
        "c3M9InRzYiI+RmFzdEROUzwvZGl2PjwvZGl2PgogICAgICAgICAgICA8L2Rpdj4KICAgICAgICAg"
        "ICAgPGRpdiBpZD0idHNlbCIgc3R5bGU9Im1hcmdpbi1ib3R0b206Ljg3NXJlbTtkaXNwbGF5Om5v"
        "bmUiPjxzcGFuIGNsYXNzPSJtdXRlZCBzbSI+U8OpbGVjdGlvbm7DqSA6IDwvc3Bhbj48c3BhbiBp"
        "ZD0idHN2IiBjbGFzcz0iYiBicCIgc3R5bGU9ImZvbnQtc2l6ZTouOHJlbSI+PC9zcGFuPjwvZGl2"
        "PgogICAgICAgICAgICA8ZGl2IGlkPSJ1dWlkLWluZm8iIHN0eWxlPSJkaXNwbGF5Om5vbmU7bWFy"
        "Z2luOi4yNXJlbSAwIC43NXJlbTtwYWRkaW5nOi41cmVtIC43NXJlbTtiYWNrZ3JvdW5kOnJnYmEo"
        "MCwyMDAsMjU1LC4wNik7Ym9yZGVyLXJhZGl1czo2cHg7Ym9yZGVyLWxlZnQ6M3B4IHNvbGlkIHZh"
        "cigtLWN5YW4pO2ZvbnQtc2l6ZTouNzhyZW07Y29sb3I6dmFyKC0tbXV0ZWQpIj4KICAgICAgICAg"
        "ICAgICDihLnvuI8gPHN0cm9uZz5VVUlEIGfDqW7DqXLDqSBhdXRvbWF0aXF1ZW1lbnQ8L3N0cm9u"
        "Zz4g4oCUIEF1Y3VuIG1vdCBkZSBwYXNzZSByZXF1aXMgcG91ciBjZSB0eXBlIGRlIHR1bm5lbC4g"
        "TCdVVUlEIHNlcmEgYWZmaWNow6kgYXByw6hzIGxhIGNyw6lhdGlvbi4KICAgICAgICAgICAgPC9k"
        "aXY+CiAgICAgICAgICAgIDxkaXYgY2xhc3M9InNzZXAiPjIg4oCUIEluZm9ybWF0aW9uczwvZGl2"
        "PgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJmZ3JpZCI+CiAgICAgICAgICAgICAgPGRpdiBjbGFz"
        "cz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPlVzZXJuYW1lICo8L2xhYmVsPjxpbnB1dCBjbGFzcz0i"
        "ZmMiIGlkPSJjdSIgcGxhY2Vob2xkZXI9ImV4OiBjbGllbnRfYWJjIj48L2Rpdj4KICAgICAgICAg"
        "ICAgICA8ZGl2IGlkPSJwYXNzLXJvdyIgY2xhc3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5Nb3Qg"
        "ZGUgcGFzc2UgPHNwYW4gY2xhc3M9Im11dGVkIj4oYXV0byBzaSB2aWRlKTwvc3Bhbj4gPHNwYW4g"
        "aWQ9InBhc3MtaGludCIgc3R5bGU9ImZvbnQtc2l6ZTouN3JlbTtjb2xvcjp2YXIoLS1jeWFuKTtm"
        "b250LXdlaWdodDo0MDAiPjwvc3Bhbj48L2xhYmVsPjxkaXYgY2xhc3M9ImZsZXggZzEiPjxpbnB1"
        "dCBjbGFzcz0iZmMiIGlkPSJjcCIgcGxhY2Vob2xkZXI9IihhdXRvLWfDqW7DqXLDqSkiIHN0eWxl"
        "PSJmbGV4OjEiPjxidXR0b24gY2xhc3M9ImJ0biBidG4tZ2ggYnRuLXNtIiBvbmNsaWNrPSJnZW5Q"
        "KCkiIHRpdGxlPSJHw6luw6lyZXIiPuKfszwvYnV0dG9uPjwvZGl2PjwvZGl2PgogICAgICAgICAg"
        "ICAgIDxkaXYgY2xhc3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5FeHBpcmF0aW9uICo8L2xhYmVs"
        "PjxpbnB1dCBjbGFzcz0iZmMiIHR5cGU9ImRhdGV0aW1lLWxvY2FsIiBpZD0iY2UiPjwvZGl2Pgog"
        "ICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5RdW90YSBEYXRh"
        "IChHbykgPHNwYW4gY2xhc3M9Im11dGVkIj4oMD1pbGxpbWl0w6kpPC9zcGFuPjwvbGFiZWw+PGlu"
        "cHV0IGNsYXNzPSJmYyIgdHlwZT0ibnVtYmVyIiBpZD0iY2RsIiBtaW49IjAiIHN0ZXA9IjAuMDEi"
        "IHZhbHVlPSIwIiBwbGFjZWhvbGRlcj0iMCA9IGlsbGltaXTDqSI+PC9kaXY+CiAgICAgICAgICAg"
        "ICAgPGRpdiBjbGFzcz0iZmciIHN0eWxlPSJncmlkLWNvbHVtbjoxLy0xIj48bGFiZWwgY2xhc3M9"
        "ImZsIj5Ob3RlIDxzcGFuIGNsYXNzPSJtdXRlZCI+KG9wdGlvbm5lbCk8L3NwYW4+PC9sYWJlbD48"
        "aW5wdXQgY2xhc3M9ImZjIiBpZD0iY24iIHBsYWNlaG9sZGVyPSJDb21tZW50YWlyZS4uLiI+PC9k"
        "aXY+CiAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJmbGV4IGcyIG10"
        "MSIgc3R5bGU9Im1hcmdpbi10b3A6MS4yNXJlbTtmbGV4LXdyYXA6d3JhcCI+CiAgICAgICAgICAg"
        "ICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1wIiBpZD0iY3N1YiIgb25jbGljaz0iY3JlYXRlQygp"
        "IiBzdHlsZT0icGFkZGluZzouNnJlbSAxLjRyZW0iPjxzcGFuIGlkPSJjc3VibCI+4qyhIENyw6ll"
        "ciBsZSBDbGllbnQ8L3NwYW4+PC9idXR0b24+CiAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0i"
        "YnRuIGJ0bi1naCIgb25jbGljaz0icmVzZXRGKCkiPuKclSBSw6lpbml0aWFsaXNlcjwvYnV0dG9u"
        "PgogICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDwvZGl2PgogICAgICAgIDwvZGl2PgogICAg"
        "ICAgIDxkaXYgY2xhc3M9InJlc2NhcmQgaGlkZGVuIiBpZD0iY3JlcyI+CiAgICAgICAgICA8ZGl2"
        "IGNsYXNzPSJyaCI+PGRpdiBjbGFzcz0icnQiPuKckyBDbGllbnQgY3LDqcOpIGF2ZWMgc3VjY8Oo"
        "czwvZGl2PjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJkb2N1bWVudC5nZXRFbGVtZW50"
        "QnlJZCgnY3JlcycpLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpIj7inJU8L2J1dHRvbj48L2Rpdj4K"
        "ICAgICAgICAgIDxkaXYgY2xhc3M9InJib2R5IiBpZD0iY3Jlc2JvZHkiPjwvZGl2PgogICAgICAg"
        "IDwvZGl2PgogICAgICA8L2Rpdj4KCiAgICAgIDwhLS0gUEFHRSBNRVMgQ0xJRU5UUyAtLT4KICAg"
        "ICAgPGRpdiBjbGFzcz0icGFnZSIgaWQ9InBhZ2UtY2xpZW50cyI+CiAgICAgICAgPGRpdiBjbGFz"
        "cz0icHRpdGxlIj5NZXMgQ2xpZW50czwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9InBzdWIiPkfD"
        "qXJleiB2b3MgdXRpbGlzYXRldXJzIHR1bm5lbDwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImNh"
        "cmQiPgogICAgICAgICAgPGRpdiBjbGFzcz0iY2giPgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJz"
        "Ym94Ij48aW5wdXQgdHlwZT0idGV4dCIgaWQ9ImNzcmNoIiBwbGFjZWhvbGRlcj0iUmVjaGVyY2hl"
        "ci4uLiIgb25pbnB1dD0iZmlsdGVyQygpIj48L2Rpdj4KICAgICAgICAgICAgPGJ1dHRvbiBjbGFz"
        "cz0iYnRuIGJ0bi1wIGJ0bi1zbSIgb25jbGljaz0ibmF2KCdjcmVhdGUnKSI+77yLIENyw6llcjwv"
        "YnV0dG9uPgogICAgICAgICAgPC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJjYiIgc3R5bGU9"
        "InBhZGRpbmc6MCI+PGRpdiBjbGFzcz0idHciPjx0YWJsZT4KICAgICAgICAgICAgPHRoZWFkPjx0"
        "cj48dGg+IzwvdGg+PHRoPlVzZXJuYW1lPC90aD48dGg+UGFzc3dvcmQ8L3RoPjx0aD5VVUlEPC90"
        "aD48dGg+VHVubmVsPC90aD48dGg+4oaRIFVwbG9hZDwvdGg+PHRoPuKGkyBEb3dubG9hZDwvdGg+"
        "PHRoPlF1b3RhIERhdGE8L3RoPjx0aD5FeHBpcmU8L3RoPjx0aD5TdGF0dXQ8L3RoPjx0aD5BY3Rp"
        "b25zPC90aD48L3RyPjwvdGhlYWQ+CiAgICAgICAgICAgIDx0Ym9keSBpZD0iY3RibCI+PHRyPjx0"
        "ZCBjb2xzcGFuPSIxMSIgc3R5bGU9InRleHQtYWxpZ246Y2VudGVyO3BhZGRpbmc6M3JlbTtjb2xv"
        "cjp2YXIoLS1tdXRlZCkiPkNoYXJnZW1lbnQuLi48L3RkPjwvdHI+PC90Ym9keT4KICAgICAgICAg"
        "IDwvdGFibGU+PC9kaXY+PC9kaXY+CiAgICAgICAgPC9kaXY+CiAgICAgIDwvZGl2PgogICAgPC9t"
        "YWluPgogIDwvZGl2Pgo8L2Rpdj4KCjwhLS0gTU9EQUwgRURJVCBDTElFTlQgLS0+CjxkaXYgY2xh"
        "c3M9Im1vIiBpZD0ibWVjIj4KICA8ZGl2IGNsYXNzPSJtb2RhbCIgc3R5bGU9Im1heC13aWR0aDo2"
        "MDBweCI+CiAgICA8ZGl2IGNsYXNzPSJtaCI+PGRpdiBjbGFzcz0ibXQiPuKcjiBNb2RpZmllciBD"
        "bGllbnQgLyBUdW5uZWw8L2Rpdj48YnV0dG9uIGNsYXNzPSJidG4gYnRuLWdoIGJ0bi1pYyIgb25j"
        "bGljaz0iY2xvc2VNKCdtZWMnKSI+4pyVPC9idXR0b24+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJt"
        "YiI+CiAgICAgIDxpbnB1dCB0eXBlPSJoaWRkZW4iIGlkPSJlY2lkIj4KICAgICAgPGRpdiBzdHls"
        "ZT0iYmFja2dyb3VuZDpyZ2JhKDAsMjMwLDgwLC4wNyk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDAs"
        "MjMwLDgwLC4yKTtib3JkZXItcmFkaXVzOjZweDtwYWRkaW5nOi41NXJlbSAuOXJlbTttYXJnaW4t"
        "Ym90dG9tOi44cmVtO2ZvbnQtc2l6ZTouNzRyZW07Y29sb3I6dmFyKC0tZGltKSI+CiAgICAgICAg"
        "4pqhIE1vZGlmaWVyIHVzZXJuYW1lIC8gbW90IGRlIHBhc3NlIC8gVVVJRCByZWNyw6llcmEgYXV0"
        "b21hdGlxdWVtZW50IGxlIHR1bm5lbCBWUE4uCiAgICAgIDwvZGl2PgogICAgICA8ZGl2IGNsYXNz"
        "PSJmZ3JpZCI+CiAgICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPlVzZXJu"
        "YW1lPC9sYWJlbD48aW5wdXQgY2xhc3M9ImZjIiBpZD0iZWN1IiBwbGFjZWhvbGRlcj0iKGluY2hh"
        "bmfDqSBzaSB2aWRlKSI+PC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFz"
        "cz0iZmwiPk1vdCBkZSBwYXNzZTwvbGFiZWw+PGRpdiBjbGFzcz0iZmxleCBnMSI+PGlucHV0IGNs"
        "YXNzPSJmYyIgaWQ9ImVjcHciIHR5cGU9InBhc3N3b3JkIiBwbGFjZWhvbGRlcj0iKGluY2hhbmfD"
        "qSBzaSB2aWRlKSIgc3R5bGU9ImZsZXg6MSI+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1naCBidG4t"
        "c20iIG9uY2xpY2s9InRvZ2dsZVB3KCdlY3B3Jyx0aGlzKSIgdHlwZT0iYnV0dG9uIiB0YWJpbmRl"
        "eD0iLTEiIHN0eWxlPSJmb250LXNpemU6MXJlbTtsaW5lLWhlaWdodDoxIj7wn5GBPC9idXR0b24+"
        "PC9kaXY+PC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0iZmciIHN0eWxlPSJncmlkLWNvbHVtbjox"
        "Ly0xIj48bGFiZWwgY2xhc3M9ImZsIj5VVUlEIDxzbWFsbCBjbGFzcz0ibXV0ZWQiPihYcmF5L1Yy"
        "UmF5IOKAlCB2aWRlID0gaW5jaGFuZ8OpKTwvc21hbGw+PC9sYWJlbD4KICAgICAgICAgIDxkaXYg"
        "c3R5bGU9ImRpc3BsYXk6ZmxleDtnYXA6LjRyZW0iPgogICAgICAgICAgICA8aW5wdXQgY2xhc3M9"
        "ImZjIiBpZD0iZWN1dWlkIiBwbGFjZWhvbGRlcj0iKGluY2hhbmfDqSBzaSB2aWRlKSIgc3R5bGU9"
        "ImZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZTouNzRyZW07ZmxleDoxIj4KICAgICAg"
        "ICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1naCIgb25jbGljaz0iZG9jdW1lbnQuZ2V0RWxl"
        "bWVudEJ5SWQoJ2VjdXVpZCcpLnZhbHVlPWdlblVVSUR2NCgpIiB0aXRsZT0iR8OpbsOpcmVyIG5v"
        "dXZlYXUgVVVJRCIgc3R5bGU9IndoaXRlLXNwYWNlOm5vd3JhcDtwYWRkaW5nOjAgLjdyZW0iPuKf"
        "syBVVUlEPC9idXR0b24+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICA8L2Rpdj4KICAgICAgICA8"
        "ZGl2IGNsYXNzPSJmZyI+PGxhYmVsIGNsYXNzPSJmbCI+VHVubmVsICh0eXBlKTwvbGFiZWw+PGlu"
        "cHV0IGNsYXNzPSJmYyIgaWQ9ImVjdCIgZGlzYWJsZWQgc3R5bGU9Im9wYWNpdHk6LjUiPjwvZGl2"
        "PgogICAgICAgIDxkaXYgY2xhc3M9ImZnIj48bGFiZWwgY2xhc3M9ImZsIj5FeHBpcmUgbGUgPHNt"
        "YWxsIGNsYXNzPSJtdXRlZCI+KGpvdXJzIC8gaGV1cmVzIC8gbWluKTwvc21hbGw+PC9sYWJlbD48"
        "aW5wdXQgY2xhc3M9ImZjIiB0eXBlPSJkYXRldGltZS1sb2NhbCIgaWQ9ImVjeCI+PC9kaXY+CiAg"
        "ICAgICAgPGRpdiBjbGFzcz0iZmciPjxsYWJlbCBjbGFzcz0iZmwiPlF1b3RhIERhdGEgKEdvKSA8"
        "c3BhbiBjbGFzcz0ibXV0ZWQiPigwPWlsbGltaXTDqSk8L3NwYW4+PC9sYWJlbD48aW5wdXQgY2xh"
        "c3M9ImZjIiB0eXBlPSJudW1iZXIiIGlkPSJlY2RsIiBtaW49IjAiIHN0ZXA9IjAuMDEiIHBsYWNl"
        "aG9sZGVyPSIwID0gaWxsaW1pdMOpIj48L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJmZyI+PGxh"
        "YmVsIGNsYXNzPSJmbCI+U3RhdHV0PC9sYWJlbD48c2VsZWN0IGNsYXNzPSJmYyIgaWQ9ImVjYSI+"
        "PG9wdGlvbiB2YWx1ZT0iMSI+QWN0aWY8L29wdGlvbj48b3B0aW9uIHZhbHVlPSIwIj5Ew6lzYWN0"
        "aXbDqTwvb3B0aW9uPjwvc2VsZWN0PjwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImZnIiBzdHls"
        "ZT0iZ3JpZC1jb2x1bW46MS8tMSI+PGxhYmVsIGNsYXNzPSJmbCI+Tm90ZTwvbGFiZWw+PGlucHV0"
        "IGNsYXNzPSJmYyIgaWQ9ImVjbiI+PC9kaXY+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgICA8"
        "ZGl2IGNsYXNzPSJtZiI+PGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1naCIgb25jbGljaz0iY2xvc2VN"
        "KCdtZWMnKSI+QW5udWxlcjwvYnV0dG9uPjxidXR0b24gY2xhc3M9ImJ0biBidG4tcCIgb25jbGlj"
        "az0ic2F2ZUMoKSI+RW5yZWdpc3RyZXI8L2J1dHRvbj48L2Rpdj4KICA8L2Rpdj4KPC9kaXY+Cgo8"
        "ZGl2IGNsYXNzPSJ0YyIgaWQ9InRvYXN0QyI+PC9kaXY+Cgo8c2NyaXB0IG5vbmNlPSJfX05PTkNF"
        "X18iPgpmdW5jdGlvbiBlc2Mocyl7Y29uc3QgZD1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYn"
        "KTtkLmFwcGVuZENoaWxkKGRvY3VtZW50LmNyZWF0ZVRleHROb2RlKHM/PycnKSk7cmV0dXJuIGQu"
        "aW5uZXJIVE1MO30KY29uc3QgQVBJID0gewogIF9yZWZyZXNoaW5nOiBudWxsLAogIGgoKSB7IHJl"
        "dHVybiB7J0NvbnRlbnQtVHlwZSc6J2FwcGxpY2F0aW9uL2pzb24nfTsgfSwKICBhc3luYyBfcmVm"
        "cmVzaCgpeyBpZighdGhpcy5fcmVmcmVzaGluZykgdGhpcy5fcmVmcmVzaGluZz1mZXRjaCgnL2Fw"
        "aS9hdXRoL3JlZnJlc2gnLHttZXRob2Q6J1BPU1QnLGNyZWRlbnRpYWxzOidpbmNsdWRlJ30pLmZp"
        "bmFsbHkoKCk9Pnt0aGlzLl9yZWZyZXNoaW5nPW51bGw7fSk7IGNvbnN0IHI9YXdhaXQgdGhpcy5f"
        "cmVmcmVzaGluZzsgcmV0dXJuIHIub2s7IH0sCiAgYXN5bmMgcmVxKG0sdSxkKXsgY29uc3QgZG9G"
        "ZXRjaD0oKT0+e2NvbnN0IG89e21ldGhvZDptLGhlYWRlcnM6dGhpcy5oKCksY3JlZGVudGlhbHM6"
        "J2luY2x1ZGUnfTtpZihkKW8uYm9keT1KU09OLnN0cmluZ2lmeShkKTtyZXR1cm4gZmV0Y2godSxv"
        "KTt9OyBsZXQgcj1hd2FpdCBkb0ZldGNoKCk7IGlmKHIuc3RhdHVzPT09NDAxICYmICF1LnN0YXJ0"
        "c1dpdGgoJy9hcGkvYXV0aC8nKSl7IGlmKGF3YWl0IHRoaXMuX3JlZnJlc2goKS5jYXRjaCgoKT0+"
        "ZmFsc2UpKSByPWF3YWl0IGRvRmV0Y2goKTsgfSBjb25zdCBqPWF3YWl0IHIuanNvbigpLmNhdGNo"
        "KCgpPT4oe30pKTsgaWYoIXIub2spdGhyb3cgbmV3IEVycm9yKGouZXJyb3J8fGBIVFRQICR7ci5z"
        "dGF0dXN9YCk7IHJldHVybiBqOyB9LAogIGdldDp1PT5BUEkucmVxKCdHRVQnLHUpLCBwb3N0Oih1"
        "LGQpPT5BUEkucmVxKCdQT1NUJyx1LGQpLCBwdXQ6KHUsZCk9PkFQSS5yZXEoJ1BVVCcsdSxkKSwg"
        "ZGVsOnU9PkFQSS5yZXEoJ0RFTEVURScsdSksCn07CmNvbnN0IGZtdEI9KGIsZD0yKT0+e2lmKCFi"
        "fHxiPT0wKXJldHVybicwIEInO2NvbnN0IGs9MTAyNCxzPVsnQicsJ0tCJywnTUInLCdHQicsJ1RC"
        "J10saT1NYXRoLmZsb29yKE1hdGgubG9nKGIpL01hdGgubG9nKGspKTtyZXR1cm4oYi9NYXRoLnBv"
        "dyhrLGkpKS50b0ZpeGVkKGQpKycgJytzW2ldO307CmNvbnN0IGZtdEQ9ZD0+ZD9uZXcgRGF0ZShk"
        "KS50b0xvY2FsZURhdGVTdHJpbmcoJ2ZyLUZSJyk6Jy0nOwpjb25zdCBmbXREVD1kPT5kP25ldyBE"
        "YXRlKGQpLnRvTG9jYWxlRGF0ZVN0cmluZygnZnItRlInKSsnICcrbmV3IERhdGUoZCkudG9Mb2Nh"
        "bGVUaW1lU3RyaW5nKCdmci1GUicse2hvdXI6JzItZGlnaXQnLG1pbnV0ZTonMi1kaWdpdCd9KTon"
        "LSc7CmNvbnN0IGlzRXhwPWQ9Pm5ldyBEYXRlKGQpPG5ldyBEYXRlKCk7CmNvbnN0IGRMZWZ0PWQ9"
        "Pk1hdGguY2VpbCgobmV3IERhdGUoZCktbmV3IERhdGUoKSkvKDEwMDAqNjAqNjAqMjQpKTsKY29u"
        "c3QgdG9EYXk9KCk9Pm5ldyBEYXRlKCkudG9JU09TdHJpbmcoKS5zcGxpdCgnVCcpWzBdOwpjb25z"
        "dCBkSW5wPWQ9PnsKICBpZighZClyZXR1cm4gJyc7CiAgY29uc3QgZHQ9bmV3IERhdGUoZCksIHA9"
        "bj0+U3RyaW5nKG4pLnBhZFN0YXJ0KDIsJzAnKTsKICByZXR1cm4gZHQuZ2V0RnVsbFllYXIoKSsn"
        "LScrcChkdC5nZXRNb250aCgpKzEpKyctJytwKGR0LmdldERhdGUoKSkrJ1QnK3AoZHQuZ2V0SG91"
        "cnMoKSkrJzonK3AoZHQuZ2V0TWludXRlcygpKTsKfTsKY29uc3QgZm10RExlZnQ9ZD0+ewogIGlm"
        "KCFkKXJldHVybiAnJzsKICBjb25zdCBtcz1uZXcgRGF0ZShkKS1uZXcgRGF0ZSgpOwogIGlmKG1z"
        "PD0wKXJldHVybiAnPHNwYW4gY2xhc3M9ImIgYnIiPkVYUElSw4k8L3NwYW4+JzsKICBjb25zdCBq"
        "PU1hdGguZmxvb3IobXMvODY0MDAwMDApLGg9TWF0aC5mbG9vcigobXMlODY0MDAwMDApLzM2MDAw"
        "MDApLG09TWF0aC5mbG9vcigobXMlMzYwMDAwMCkvNjAwMDApOwogIGlmKGo+MClyZXR1cm4gaisn"
        "aiAnK2grJ2ggJyttKydtJzsKICBpZihoPjApcmV0dXJuIGgrJ2ggJyttKydtJzsKICByZXR1cm4g"
        "bSsnbSc7Cn07CmNvbnN0IFRDPXt2bGVzczonYmMnLHZtZXNzOidicCcsdHJvamFuOidieScsJ3Nz"
        "aC1tdWx0aSc6J2JnJywnc3NoLXdzJzonYmcnLCdzc2gtc2xvd2Rucyc6J2JnJywnc3NoLXNzbCc6"
        "J2JnJywnc3NoLXVkcCc6J2JnJywndWRwLXppdnBuJzonYnInLCd1ZHAtaHlzdGVyaWEnOidicics"
        "J3YycmF5LWZhc3RkbnMnOidicCd9Owpjb25zdCB0YmFkZ2U9dD0+YDxzcGFuIGNsYXNzPSJiICR7"
        "VENbdF18fCdiYyd9Ij4ke3R9PC9zcGFuPmA7CmNvbnN0IFRvYXN0PXtzaG93KG1zZyx0eXBlPSdp"
        "JyxkdXI9MzUwMCl7Y29uc3QgaWM9e3M6J+KckycsZTon4pyXJyxpOifihLknfTtjb25zdCB0PWRv"
        "Y3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpO3QuY2xhc3NOYW1lPWB0b2FzdCAke3R5cGV9YDt0"
        "LmlubmVySFRNTD1gPHNwYW4+JHtpY1t0eXBlXX08L3NwYW4+JHtlc2MobXNnKX1gO2RvY3VtZW50"
        "LmdldEVsZW1lbnRCeUlkKCd0b2FzdEMnKS5hcHBlbmRDaGlsZCh0KTtzZXRUaW1lb3V0KCgpPT50"
        "LnJlbW92ZSgpLGR1cik7fSxzOm09PlRvYXN0LnNob3cobSwncycpLGU6bT0+VG9hc3Quc2hvdyht"
        "LCdlJyksaTptPT5Ub2FzdC5zaG93KG0sJ2knKX07CmNvbnN0IG9wZW5NPWlkPT5kb2N1bWVudC5n"
        "ZXRFbGVtZW50QnlJZChpZCk/LmNsYXNzTGlzdC5hZGQoJ29wZW4nKTsKY29uc3QgY2xvc2VNPWlk"
        "PT5kb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk/LmNsYXNzTGlzdC5yZW1vdmUoJ29wZW4nKTsK"
        "CmZ1bmN0aW9uIG5hdihpZCl7CiAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnBhZ2UnKS5m"
        "b3JFYWNoKHA9PnAuY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJykpOwogIGRvY3VtZW50LnF1ZXJ5"
        "U2VsZWN0b3JBbGwoJy5uYXYnKS5mb3JFYWNoKG49Pm4uY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZl"
        "JykpOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdwYWdlLScraWQpPy5jbGFzc0xpc3QuYWRk"
        "KCdhY3RpdmUnKTsKICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKGBbZGF0YS1wPSIke2lkfSJdYCk/"
        "LmNsYXNzTGlzdC5hZGQoJ2FjdGl2ZScpOwogIGNvbnN0IHQ9e2Rhc2g6J0Rhc2hib2FyZCcsY3Jl"
        "YXRlOidDcsOpZXIgdW4gQ2xpZW50JyxjbGllbnRzOidNZXMgQ2xpZW50cyd9OwogIGRvY3VtZW50"
        "LmdldEVsZW1lbnRCeUlkKCdwdGl0bGUnKS5pbm5lckhUTUw9YDxzcGFuPuKsoTwvc3Bhbj4gJHt0"
        "W2lkXXx8aWR9YDsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2lkZWJhcicpPy5jbGFzc0xp"
        "c3QucmVtb3ZlKCdvcGVuJyk7CiAgaWYgKGlkID09PSAnY3JlYXRlJykgZmlsdGVyQWxsb3dlZFR1"
        "bm5lbHMoYWxsb3dlZFR1bm5lbHMpOwp9Cgphc3luYyBmdW5jdGlvbiBsb2dvdXQoKXt0cnl7YXdh"
        "aXQgZmV0Y2goJy9hcGkvYXV0aC9sb2dvdXQnLHttZXRob2Q6J1BPU1QnLGNyZWRlbnRpYWxzOidp"
        "bmNsdWRlJ30pO31jYXRjaHt9IGxvY2FsU3RvcmFnZS5jbGVhcigpO2xvY2F0aW9uLmhyZWY9Jy8n"
        "O30KCmFzeW5jIGZ1bmN0aW9uIGRvTG9naW4oKXsKICBjb25zdCB1PWRvY3VtZW50LmdldEVsZW1l"
        "bnRCeUlkKCdsdScpLnZhbHVlLnRyaW0oKTsKICBjb25zdCBwPWRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdscCcpLnZhbHVlOwogIGNvbnN0IGVycj1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbGVy"
        "cicpO2Vyci5zdHlsZS5kaXNwbGF5PSdub25lJzsKICBpZighdXx8IXApe2Vyci50ZXh0Q29udGVu"
        "dD0nUmVtcGxpc3NleiB0b3VzIGxlcyBjaGFtcHMuJztlcnIuc3R5bGUuZGlzcGxheT0nYmxvY2sn"
        "O3JldHVybjt9CiAgY29uc3QgYnRuPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdsYnRuJyk7YnRu"
        "LmlubmVySFRNTD0nPHNwYW4gY2xhc3M9InNwaW4iPjwvc3Bhbj4nOwogIHRyeXsKICAgIGNvbnN0"
        "IGQ9YXdhaXQgQVBJLnBvc3QoJy9hcGkvYXV0aC9yZXNlbGxlci9sb2dpbicse3VzZXJuYW1lOnUs"
        "cGFzc3dvcmQ6cH0pOwogICAgbG9jYWxTdG9yYWdlLmNsZWFyKCk7aW5pdFBhbmVsKGQudXNlcm5h"
        "bWUpOwogIH1jYXRjaChlKXtlcnIudGV4dENvbnRlbnQ9ZS5tZXNzYWdlO2Vyci5zdHlsZS5kaXNw"
        "bGF5PSdibG9jayc7fQogIGZpbmFsbHl7YnRuLmlubmVySFRNTD0nPHNwYW4+U0UgQ09OTkVDVEVS"
        "PC9zcGFuPic7fQp9CmRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ2tleXByZXNzJyxlPT57aWYo"
        "ZS5rZXk9PT0nRW50ZXInJiYhZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ0xTJykuY2xhc3NMaXN0"
        "LmNvbnRhaW5zKCdoaWRkZW4nKSlkb0xvZ2luKCk7fSk7CgpmdW5jdGlvbiBpbml0UGFuZWwodW5h"
        "bWUpewogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdMUycpLmNsYXNzTGlzdC5hZGQoJ2hpZGRl"
        "bicpOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdQUycpLmNsYXNzTGlzdC5yZW1vdmUoJ2hp"
        "ZGRlbicpOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzdScpLnRleHRDb250ZW50PXVuYW1l"
        "fHwncmV2ZW5kZXVyJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndHUnKS50ZXh0Q29udGVu"
        "dD0odW5hbWV8fCdSRVNFTExFUicpLnRvVXBwZXJDYXNlKCk7CiAgZG9jdW1lbnQuZ2V0RWxlbWVu"
        "dEJ5SWQoJ2NlJykuc2V0QXR0cmlidXRlKCdtaW4nLHRvRGF5KCkpOwogIHNldEludGVydmFsKCgp"
        "PT57ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2x0aW1lJykudGV4dENvbnRlbnQ9bmV3IERhdGUo"
        "KS50b0xvY2FsZVRpbWVTdHJpbmcoJ2ZyLUZSJyk7fSwxMDAwKTsKICBsb2FkRGFzaCgpOwp9Cgpk"
        "b2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbWJ0bicpPy5hZGRFdmVudExpc3RlbmVyKCdjbGljaycs"
        "KCk9PmRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzaWRlYmFyJykuY2xhc3NMaXN0LnRvZ2dsZSgn"
        "b3BlbicpKTsKZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLGU9Pntjb25zdCBzPWRv"
        "Y3VtZW50LmdldEVsZW1lbnRCeUlkKCdzaWRlYmFyJyk7aWYocyYmIXMuY29udGFpbnMoZS50YXJn"
        "ZXQpJiZlLnRhcmdldC5pZCE9PSdtYnRuJylzLmNsYXNzTGlzdC5yZW1vdmUoJ29wZW4nKTt9KTsK"
        "Ci8vIFbDqXJpZmljYXRpb24gZGUgc2Vzc2lvbiBhdSBjaGFyZ2VtZW50IChjb29raWUgaHR0cE9u"
        "bHkgKyByZWZyZXNoIGF1dG8pCihhc3luYyBmdW5jdGlvbiBjaGVja0F1dGgoKSB7CiAgbG9jYWxT"
        "dG9yYWdlLmNsZWFyKCk7CiAgdHJ5IHsKICAgIGNvbnN0IG1lID0gYXdhaXQgQVBJLmdldCgnL2Fw"
        "aS9hdXRoL21lJyk7CiAgICBpZiAobWUucm9sZSA9PT0gJ3Jlc2VsbGVyJykgaW5pdFBhbmVsKG1l"
        "LnVzZXJuYW1lKTsKICB9IGNhdGNoKGUpIHsgLyogcGFzIGRlIHNlc3Npb24g4oaSIGFmZmljaGVy"
        "IGxvZ2luICovIH0KfSkoKTsKCi8vIERBU0hCT0FSRAphc3luYyBmdW5jdGlvbiBsb2FkRGFzaCgp"
        "ewogIHRyeXsKICAgIGNvbnN0IG1lPWF3YWl0IEFQSS5nZXQoJy9hcGkvcmVzZWxsZXIvbWUnKTsK"
        "ICAgIGNvbnN0IHJlbT1tZS5tYXhfdXNlcnMtbWUudXNlZF91c2VyczsKICAgIGNvbnN0IHBjdD1t"
        "ZS5tYXhfdXNlcnM+MD9NYXRoLm1pbigxMDAsKG1lLnVzZWRfdXNlcnMvbWUubWF4X3VzZXJzKSox"
        "MDApOjA7CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnczAnKS50ZXh0Q29udGVudD1tZS51"
        "c2VkX3VzZXJzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3MxJykudGV4dENvbnRlbnQ9"
        "bWUubWF4X3VzZXJzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3MyJykudGV4dENvbnRl"
        "bnQ9cmVtOwogICAgY29uc3QgdG90YWxCeXRlcz1OdW1iZXIobWUudG90YWxfYnl0ZXN8fDApOwog"
        "ICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3MzJykudGV4dENvbnRlbnQ9Zm10Qih0b3RhbEJ5"
        "dGVzKTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdxdicpLnRleHRDb250ZW50PWAke21l"
        "LnVzZWRfdXNlcnN9IC8gJHttZS5tYXhfdXNlcnN9YDsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdxYicpLnN0eWxlLndpZHRoPXBjdCsnJSc7CiAgICAvLyBRdW90YSBkYXRhIHJldmVuZGV1"
        "cgogICAgY29uc3QgZGF0YUVsPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkYXRhLXF1b3RhLWJh"
        "cicpOwogICAgaWYoZGF0YUVsKXsKICAgICAgY29uc3QgdXNlZEdiPXRvdGFsQnl0ZXMvKDEwMjQq"
        "KjMpOwogICAgICBpZihtZS5kYXRhX2xpbWl0X2diPjApewogICAgICAgIGNvbnN0IGRwY3Q9TWF0"
        "aC5taW4oMTAwLCh1c2VkR2IvbWUuZGF0YV9saW1pdF9nYikqMTAwKS50b0ZpeGVkKDApOwogICAg"
        "ICAgIGNvbnN0IGNscz1kcGN0Pj05MD8nY3JpdCc6ZHBjdD49NzA/J3dhcm4nOicnOwogICAgICAg"
        "IGRhdGFFbC5pbm5lckhUTUw9YDxkaXYgc3R5bGU9ImRpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRl"
        "bnQ6c3BhY2UtYmV0d2VlbjttYXJnaW4tYm90dG9tOjRweCI+PHNwYW4gc3R5bGU9ImNvbG9yOnZh"
        "cigtLW11dGVkKTtmb250LXNpemU6Ljc4cmVtIj5EYXRhIGNvbnNvbW3DqWU8L3NwYW4+PHNwYW4g"
        "c3R5bGU9ImZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZTouNzhyZW07Y29sb3I6dmFy"
        "KC0tYWNjKSI+JHt1c2VkR2IudG9GaXhlZCgyKX0gLyAke21lLmRhdGFfbGltaXRfZ2J9IEdCPC9z"
        "cGFuPjwvZGl2PjxkaXYgY2xhc3M9InByZyIgc3R5bGU9ImhlaWdodDo4cHgiPjxkaXYgY2xhc3M9"
        "InByZy1iICR7Y2xzfSIgc3R5bGU9IndpZHRoOiR7ZHBjdH0lIj48L2Rpdj48L2Rpdj48ZGl2IHN0"
        "eWxlPSJ0ZXh0LWFsaWduOnJpZ2h0O2ZvbnQtc2l6ZTouN3JlbTtjb2xvcjp2YXIoLS1tdXRlZCk7"
        "bWFyZ2luLXRvcDoycHgiPiR7ZHBjdH0lIHV0aWxpc8OpPC9kaXY+YDsKICAgICAgfSBlbHNlIHsK"
        "ICAgICAgICBkYXRhRWwuaW5uZXJIVE1MPWA8ZGl2IHN0eWxlPSJkaXNwbGF5OmZsZXg7anVzdGlm"
        "eS1jb250ZW50OnNwYWNlLWJldHdlZW47bWFyZ2luLWJvdHRvbTo0cHgiPjxzcGFuIHN0eWxlPSJj"
        "b2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOi43OHJlbSI+RGF0YSBjb25zb21tw6llPC9zcGFu"
        "PjxzcGFuIHN0eWxlPSJmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6Ljc4cmVtO2Nv"
        "bG9yOnZhcigtLWFjYykiPiR7dXNlZEdiLnRvRml4ZWQoMil9IEdCIDxzcGFuIHN0eWxlPSJjb2xv"
        "cjp2YXIoLS1jeWFuKSI+4oieIGlsbGltaXTDqTwvc3Bhbj48L3NwYW4+PC9kaXY+PGRpdiBjbGFz"
        "cz0icHJnIiBzdHlsZT0iaGVpZ2h0OjhweCI+PGRpdiBjbGFzcz0icHJnLWIiIHN0eWxlPSJ3aWR0"
        "aDoke01hdGgubWluKDEwMCx1c2VkR2IqMTApfSUiPjwvZGl2PjwvZGl2PmA7CiAgICAgIH0KICAg"
        "IH0KICAgIGNvbnN0IGR5PWRMZWZ0KG1lLmV4cGlyZXNfYXQpOwogICAgY29uc3QgYmFkZ2U9ZG9j"
        "dW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2V4cGJhZGdlJyk7CiAgICBpZihkeTw9Nyl7YmFkZ2UudGV4"
        "dENvbnRlbnQ9ZHk8PTA/J0VYUElSw4knOmAke2R5fWogcmVzdGFudHNgO2JhZGdlLmNsYXNzTGlz"
        "dC5yZW1vdmUoJ2hpZGRlbicpO30KICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdleHBpbmZv"
        "JykudGV4dENvbnRlbnQ9ZHk8PTA/J+KaoCBDb21wdGUgZXhwaXLDqSc6ZHk8PTc/YOKaoCBFeHBp"
        "cmUgZGFucyAke2R5fSBqb3Vyc2A6Jyc7CiAgICAvLyBQYXJzZXIgYWxsb3dlZF90dW5uZWxzIGVu"
        "IHByZW1pZXIKICAgIGlmIChtZS5hbGxvd2VkX3R1bm5lbHMgJiYgdHlwZW9mIG1lLmFsbG93ZWRf"
        "dHVubmVscyA9PT0gJ3N0cmluZycpIHsKICAgICAgdHJ5IHsgbWUuYWxsb3dlZF90dW5uZWxzID0g"
        "SlNPTi5wYXJzZShtZS5hbGxvd2VkX3R1bm5lbHMpOyB9IGNhdGNoKGUpIHsgbWUuYWxsb3dlZF90"
        "dW5uZWxzID0gbnVsbDsgfQogICAgfQogICAgaWYgKCFBcnJheS5pc0FycmF5KG1lLmFsbG93ZWRf"
        "dHVubmVscykgfHwgbWUuYWxsb3dlZF90dW5uZWxzLmxlbmd0aCA9PT0gMCkgeyBtZS5hbGxvd2Vk"
        "X3R1bm5lbHMgPSBudWxsOyB9CiAgICBhbGxvd2VkVHVubmVscyA9IG1lLmFsbG93ZWRfdHVubmVs"
        "czsKCiAgICAvLyBBZmZpY2hlciBkYW5zIGxlIGRhc2hib2FyZAogICAgY29uc3QgdHVubmVsSW5m"
        "b0VsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3R1bm5lbC1pbmZvJyk7CiAgICBpZiAodHVu"
        "bmVsSW5mb0VsKSB7CiAgICAgIGlmIChhbGxvd2VkVHVubmVscyAmJiBhbGxvd2VkVHVubmVscy5s"
        "ZW5ndGgpIHsKICAgICAgICB0dW5uZWxJbmZvRWwuaW5uZXJIVE1MID0gJzxzcGFuIHN0eWxlPSJm"
        "b250LXNpemU6LjcycmVtO2NvbG9yOnZhcigtLW11dGVkKSI+VHVubmVscyA6IDwvc3Bhbj4nICsK"
        "ICAgICAgICAgIGFsbG93ZWRUdW5uZWxzLm1hcCh0ID0+ICc8c3BhbiBjbGFzcz0iYiIgc3R5bGU9"
        "ImJhY2tncm91bmQ6cmdiYSgwLDIzMCw4MCwuMTUpO2NvbG9yOnZhcigtLWFjYyk7Zm9udC1zaXpl"
        "Oi42OHJlbTtwYWRkaW5nOi4xcmVtIC4zNXJlbTtib3JkZXItcmFkaXVzOjNweDttYXJnaW46LjFy"
        "ZW0iPicgKyBlc2ModCkgKyAnPC9zcGFuPicpLmpvaW4oJyAnKTsKICAgICAgfSBlbHNlIHsKICAg"
        "ICAgICB0dW5uZWxJbmZvRWwuaW5uZXJIVE1MID0gJzxzcGFuIHN0eWxlPSJmb250LXNpemU6Ljcy"
        "cmVtO2NvbG9yOnZhcigtLW11dGVkKSI+VHVubmVscyA6IDwvc3Bhbj48c3BhbiBzdHlsZT0iZm9u"
        "dC1zaXplOi43MnJlbTtjb2xvcjp2YXIoLS1hY2MpIj5Ub3VzIOKckzwvc3Bhbj4nOwogICAgICB9"
        "CiAgICAgIHR1bm5lbEluZm9FbC5zdHlsZS5kaXNwbGF5ID0gJyc7CiAgICB9CiAgICBmaWx0ZXJB"
        "bGxvd2VkVHVubmVscyhhbGxvd2VkVHVubmVscyk7CiAgICBjb25zdCBjbGllbnRzPWF3YWl0IEFQ"
        "SS5nZXQoJy9hcGkvcmVzZWxsZXIvY2xpZW50cycpOwogICAgYWxsQ2xpZW50cz1jbGllbnRzOwog"
        "ICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2RjJykuaW5uZXJIVE1MPWNsaWVudHMuc2xpY2Uo"
        "MCw1KS5tYXAoYz0+YDx0cj48dGQgY2xhc3M9Im5tIj4ke2VzYyhjLnVzZXJuYW1lKX08L3RkPjx0"
        "ZD4ke3RiYWRnZShlc2MoYy50dW5uZWxfdHlwZSkpfTwvdGQ+PHRkPiR7Zm10QihwYXJzZUludChj"
        "LnRvdGFsX3VwbG9hZHx8MCkrcGFyc2VJbnQoYy50b3RhbF9kb3dubG9hZHx8MCkpfTwvdGQ+PHRk"
        "PiR7ZXNjKGZtdERUKGMuZXhwaXJlc19hdCkpfSA8c3BhbiBjbGFzcz0ibXV0ZWQgc20iPiR7ZXNj"
        "KGZtdERMZWZ0KGMuZXhwaXJlc19hdCkpfTwvc3Bhbj4ke2lzRXhwKGMuZXhwaXJlc19hdCk/Jzxz"
        "cGFuIGNsYXNzPSJiIGJyIiBzdHlsZT0ibWFyZ2luLWxlZnQ6LjNyZW0iPkVYUDwvc3Bhbj4nOicn"
        "fTwvdGQ+PHRkPiR7Yy5pc19hY3RpdmUmJiFpc0V4cChjLmV4cGlyZXNfYXQpPyc8c3BhbiBjbGFz"
        "cz0iYiBiZyI+QUNUSUY8L3NwYW4+JzpjLnF1b3RhX2Jsb2NrZWQ/JzxzcGFuIGNsYXNzPSJiIGJy"
        "Ij7wn5qrIFFVT1RBPC9zcGFuPic6JzxzcGFuIGNsYXNzPSJiIGJyIj5PRkY8L3NwYW4+J308L3Rk"
        "PjwvdHI+YCkuam9pbignJyl8fCc8dHI+PHRkIGNvbHNwYW49IjUiIHN0eWxlPSJ0ZXh0LWFsaWdu"
        "OmNlbnRlcjtwYWRkaW5nOjEuNXJlbTtjb2xvcjp2YXIoLS1tdXRlZCkiPkF1Y3VuIGNsaWVudCBj"
        "csOpw6k8L3RkPjwvdHI+JzsKICB9Y2F0Y2goZSl7VG9hc3QuZShlLm1lc3NhZ2UpO30KfQoKCi8v"
        "IEZpbHRyZXIgbGVzIGNhcnRlcyB0dW5uZWwgc2Vsb24gbGVzIGRyb2l0cyBkdSByZXZlbmRldXIK"
        "ZnVuY3Rpb24gZmlsdGVyQWxsb3dlZFR1bm5lbHMoYWxsb3dlZCkgewogIGNvbnN0IGNhcmRzID0g"
        "ZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnRjMltkYXRhLXRdJyk7CiAgaWYgKCFjYXJkcy5s"
        "ZW5ndGgpIHJldHVybjsKCiAgLy8gUGFyc2Ugc2kgc3RyaW5nCiAgaWYgKGFsbG93ZWQgJiYgdHlw"
        "ZW9mIGFsbG93ZWQgPT09ICdzdHJpbmcnKSB7CiAgICB0cnkgeyBhbGxvd2VkID0gSlNPTi5wYXJz"
        "ZShhbGxvd2VkKTsgfSBjYXRjaCB7IGFsbG93ZWQgPSBudWxsOyB9CiAgfQoKICAvLyBudWxsIG91"
        "IHZpZGUgPSB0b3VzIGF1dG9yaXPDqXMKICBpZiAoIWFsbG93ZWQgfHwgIUFycmF5LmlzQXJyYXko"
        "YWxsb3dlZCkgfHwgYWxsb3dlZC5sZW5ndGggPT09IDApIHsKICAgIGNhcmRzLmZvckVhY2goYyA9"
        "PiB7IGMuc3R5bGUuZGlzcGxheSA9ICcnOyB9KTsKICAgIHJldHVybjsKICB9CgogIC8vIHNzaC1t"
        "dWx0aSBkYW5zIGFsbG93ZWQgY291dnJlIHRvdXRlcyBsZXMgdmFyaWFudGVzIFNTSAogIGNvbnN0"
        "IFNTSF9WQVJJQU5UUyA9IFsnc3NoLW11bHRpJywnc3NoLXdzJywnc3NoLXNsb3dkbnMnLCdzc2gt"
        "c3NsJywnc3NoLXVkcCddOwogIGNvbnN0IHNzaEFsbG93ZWQgPSBhbGxvd2VkLmluY2x1ZGVzKCdz"
        "c2gtbXVsdGknKTsKCiAgY2FyZHMuZm9yRWFjaChjID0+IHsKICAgIGNvbnN0IHQgPSBjLmdldEF0"
        "dHJpYnV0ZSgnZGF0YS10Jyk7CiAgICBjb25zdCBpc1NTSCA9IFNTSF9WQVJJQU5UUy5pbmNsdWRl"
        "cyh0KTsKICAgIGNvbnN0IG9rID0gYWxsb3dlZC5pbmNsdWRlcyh0KSB8fCAoaXNTU0ggJiYgc3No"
        "QWxsb3dlZCk7CiAgICBjLnN0eWxlLmRpc3BsYXkgPSBvayA/ICcnIDogJ25vbmUnOwogIH0pOwoK"
        "ICAvLyBTaSBsZSB0dW5uZWwgc8OpbGVjdGlvbm7DqSBuJ2VzdCBwbHVzIGF1dG9yaXPDqSDihpIg"
        "cmVzZXQKICBpZiAoc2VsVHVubmVsKSB7CiAgICBjb25zdCBpc1NTSCA9IFNTSF9WQVJJQU5UUy5p"
        "bmNsdWRlcyhzZWxUdW5uZWwpOwogICAgaWYgKCFhbGxvd2VkLmluY2x1ZGVzKHNlbFR1bm5lbCkg"
        "JiYgIShpc1NTSCAmJiBzc2hBbGxvd2VkKSkgewogICAgICByZXNldEYoKTsKICAgIH0KICB9Cn0K"
        "Ci8vIFR1bm5lbHMgYXV0b3Jpc8OpcyAobnVsbCA9IHRvdXMpCmxldCBhbGxvd2VkVHVubmVscyA9"
        "IG51bGw7CgovLyBUVU5ORUwgU0VMRUNUT1IKbGV0IHNlbFR1bm5lbD0nJzsKCmZ1bmN0aW9uIHNl"
        "bFQoZWwsIHQpIHsKICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcudGMyJykuZm9yRWFjaChj"
        "PT5jLmNsYXNzTGlzdC5yZW1vdmUoJ3NlbCcpKTsKICBlbC5jbGFzc0xpc3QuYWRkKCdzZWwnKTsg"
        "c2VsVHVubmVsPXQ7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RzdicpLnRleHRDb250ZW50"
        "PXQudG9VcHBlckNhc2UoKTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndHNlbCcpLnN0eWxl"
        "LmRpc3BsYXk9J2Jsb2NrJzsKICBjb25zdCB1dWlkSW5mbyA9IGRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCd1dWlkLWluZm8nKTsKICBjb25zdCBwYXNzUm93ICA9IGRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdwYXNzLXJvdycpOwogIGNvbnN0IHBhc3NIaW50ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5"
        "SWQoJ3Bhc3MtaGludCcpOwogIGNvbnN0IHhyYXlUeXBlcyAgPSBbJ3ZtZXNzJywndmxlc3MnLCd0"
        "cm9qYW4nXTsKICBjb25zdCB2MnJheVR5cGVzID0gWyd2MnJheS1mYXN0ZG5zJ107CiAgY29uc3Qg"
        "cGFzc1R5cGVzICA9IFsnc3NoLW11bHRpJywnc3NoLXdzJywnc3NoLXNzbCcsJ3NzaC1zbG93ZG5z"
        "Jywnc3NoLXVkcCcsJ3VkcC16aXZwbicsJ3VkcC1oeXN0ZXJpYSddOwogIGlmICh4cmF5VHlwZXMu"
        "aW5jbHVkZXModCkgfHwgdjJyYXlUeXBlcy5pbmNsdWRlcyh0KSkgewogICAgaWYodXVpZEluZm8p"
        "IHV1aWRJbmZvLnN0eWxlLmRpc3BsYXk9J2Jsb2NrJzsKICAgIGlmKHBhc3NSb3cpICBwYXNzUm93"
        "LnN0eWxlLmRpc3BsYXk9J25vbmUnOwogICAgaWYocGFzc0hpbnQpIHBhc3NIaW50LnRleHRDb250"
        "ZW50ID0gdjJyYXlUeXBlcy5pbmNsdWRlcyh0KSA/ICdVVUlEIGF1dG8gKFZMRVNTIFRDUCBwb3J0"
        "IDU0MDEpJyA6ICdVVUlEIGfDqW7DqXLDqSBhdXRvbWF0aXF1ZW1lbnQnOwogIH0gZWxzZSB7CiAg"
        "ICBpZih1dWlkSW5mbykgdXVpZEluZm8uc3R5bGUuZGlzcGxheT0nbm9uZSc7CiAgICBpZihwYXNz"
        "Um93KSAgcGFzc1Jvdy5zdHlsZS5kaXNwbGF5PSdmbGV4JzsKICAgIGlmKHBhc3NIaW50KSBwYXNz"
        "SGludC50ZXh0Q29udGVudCA9IHQuc3RhcnRzV2l0aCgndWRwJykgPyAnUGFzc3dvcmQgVURQICh1"
        "c2Vycy5saXN0KScgOiAnTW90IGRlIHBhc3NlIFNTSCBMaW51eCc7CiAgfQp9CgpmdW5jdGlvbiBn"
        "ZW5QKCl7Y29uc3QgYz0nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXpBQkNERUZHSElKS0xNTk9Q"
        "UVJTVFVWV1hZWjAxMjM0NTY3ODlAIyEnO2xldCBwPScnO2ZvcihsZXQgaT0wO2k8MTI7aSsrKXAr"
        "PWNbTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpKmMubGVuZ3RoKV07ZG9jdW1lbnQuZ2V0RWxlbWVu"
        "dEJ5SWQoJ2NwJykudmFsdWU9cDt9CgpmdW5jdGlvbiB0b2dnbGVQdyhpZCxidG4pe2NvbnN0IGlu"
        "cD1kb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7aWYoaW5wLnR5cGU9PT0ncGFzc3dvcmQnKXtp"
        "bnAudHlwZT0ndGV4dCc7YnRuLnRleHRDb250ZW50PSfwn5mIJ31lbHNle2lucC50eXBlPSdwYXNz"
        "d29yZCc7YnRuLnRleHRDb250ZW50PSfwn5GBJ319CgpmdW5jdGlvbiByZXNldEYoKXsKICBzZWxU"
        "dW5uZWw9Jyc7IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJy50YzInKS5mb3JFYWNoKGM9PmMu"
        "Y2xhc3NMaXN0LnJlbW92ZSgnc2VsJykpOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0c2Vs"
        "Jykuc3R5bGUuZGlzcGxheT0nbm9uZSc7CiAgY29uc3QgdWk9ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5"
        "SWQoJ3V1aWQtaW5mbycpOyBpZih1aSkgdWkuc3R5bGUuZGlzcGxheT0nbm9uZSc7CiAgY29uc3Qg"
        "cHI9ZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3Bhc3Mtcm93Jyk7ICBpZihwcikgcHIuc3R5bGUu"
        "ZGlzcGxheT0nZmxleCc7CiAgWydjdScsJ2NwJywnY2UnLCdjbiddLmZvckVhY2goaT0+ZG9jdW1l"
        "bnQuZ2V0RWxlbWVudEJ5SWQoaSkudmFsdWU9JycpOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlk"
        "KCdjcmVzJykuY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7Cn0KCi8vIOKUgOKUgOKUgCBHw6luw6hy"
        "ZSBsaWVuIHZtZXNzIGJhc2U2NCDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIAKZnVuY3Rpb24gYjY0KG9iail7IHJldHVybiBidG9hKHVuZXNjYXBlKGVuY29k"
        "ZVVSSUNvbXBvbmVudChKU09OLnN0cmluZ2lmeShvYmopKSkpOyB9CmZ1bmN0aW9uIGJ1aWxkVm1l"
        "c3NMaW5rKG5hbWUsIGRvbWFpbiwgcG9ydCwgdXVpZCwgbmV0LCBwYXRoXywgdGxzKXsKICByZXR1"
        "cm4gJ3ZtZXNzOi8vJytiNjQoe3Y6JzInLHBzOm5hbWUsYWRkOmRvbWFpbixwb3J0OlN0cmluZyhw"
        "b3J0KSxpZDp1dWlkLGFpZDowLG5ldCx0eXBlOidub25lJyxob3N0OmRvbWFpbixwYXRoOnBhdGhf"
        "LHRscyxzbmk6dGxzPT09J3Rscyc/ZG9tYWluOicnfSk7Cn0KCi8vIOKUgOKUgOKUgCBSZW5kdSBk"
        "dSBtZXNzYWdlIHNlbG9uIGxlIHR5cGUgZGUgdHVubmVsIOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKU"
        "gOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgOKUgApmdW5jdGlvbiByZW5kZXJUdW5uZWxSZXN1"
        "bHQocmVzKSB7CiAgY29uc3QgViAgPSByZXMudnBzSW5mbyB8fCB7fTsKICBjb25zdCBUUiA9IHJl"
        "cy50dW5uZWxSZXN1bHQgfHwge307CiAgY29uc3QgQ0kgPSBUUi5jb25maWdfaW5mbyB8fCB7fTsK"
        "ICBjb25zdCBkb21haW4gICAgID0gQ0kuZG9tYWluICAgICB8fCBWLmRvbWFpbiAgICAgICAgfHwg"
        "J+KAlCc7CiAgY29uc3QgeHJheURvbWFpbiA9IFYueHJheV9kb21haW4gfHwgZG9tYWluOwogIGNv"
        "bnN0IHYyRG9tYWluICAgPSBWLnYycmF5X2RvbWFpbnx8IGRvbWFpbjsKICBjb25zdCBob3N0SXAg"
        "ICAgID0gVi5ob3N0X2lwICAgICB8fCAn4oCUJzsKICBjb25zdCBzbG93S2V5ICAgID0gVi5zbG93"
        "ZG5zX2tleSB8fCBDSS5zbG93ZG5zX2tleSAgfHwgJ+KAlCc7CiAgY29uc3Qgc2xvd05zICAgICA9"
        "IFYuc2xvd2Ruc19ucyAgfHwgQ0kuc2xvd2Ruc19ucyAgIHx8ICfigJQnOwogIGNvbnN0IHUgICA9"
        "IHJlcy51c2VybmFtZTsKICBjb25zdCBwdyAgPSByZXMucGFzc3dvcmQ7CiAgY29uc3QgdXVpZD0g"
        "cmVzLnV1aWQ7CiAgY29uc3QgZXhwID0gKHJlcy5leHBpcmVzX2F0fHwnJykuc3BsaXQoJ1QnKVsw"
        "XTsKICBjb25zdCBleHBIID0gcmVzLmV4cGlyZXNfYXQKICAgID8gbmV3IERhdGUocmVzLmV4cGly"
        "ZXNfYXQpLnRvTG9jYWxlRGF0ZVN0cmluZygnZnItRlInKSsnICcKICAgICAgK25ldyBEYXRlKHJl"
        "cy5leHBpcmVzX2F0KS50b0xvY2FsZVRpbWVTdHJpbmcoJ2ZyLUZSJyx7aG91cjonMi1kaWdpdCcs"
        "bWludXRlOicyLWRpZ2l0J30pCiAgICA6ICfigJQnOwogIGNvbnN0IHQgICA9IHJlcy50dW5uZWxf"
        "dHlwZTsKICBjb25zdCBvayAgPSBUUi5vayAhPT0gZmFsc2U7CiAgY29uc3QgZGxHYiA9IHJlcy5k"
        "YXRhX2xpbWl0X2diIHx8IDA7CiAgY29uc3QgcXVvdGFMaW5lID0gZGxHYiA+IDAKICAgID8gYDxk"
        "aXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCfk4ogUXVvdGEgRGF0YTwvc3Bh"
        "bj48c3BhbiBjbGFzcz0idHItdiIgc3R5bGU9ImNvbG9yOnZhcigtLWN5YW4pIj4ke2RsR2J9IEdv"
        "PC9zcGFuPjwvZGl2PmAKICAgIDogYDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRy"
        "LWsiPvCfk4ogUXVvdGEgRGF0YTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiBtdXRlZCI+SWxsaW1p"
        "dMOpIOKInjwvc3Bhbj48L2Rpdj5gOwogIGNvbnN0IHN0YXR1c0xpbmUgPSBvawogICAgPyBgPGRp"
        "diBjbGFzcz0idHItc3RhdHVzIG9rIj7inIUgSW5qZWN0w6kgZGFucyBsYSBjb25maWd1cmF0aW9u"
        "IHN5c3TDqG1lPC9kaXY+YAogICAgOiBgPGRpdiBjbGFzcz0idHItc3RhdHVzIHdhcm4iPuKaoO+4"
        "jyBWw6lyaWZpZXogbGVzIGxvZ3Mg4oCUIHNlcnZpY2UgcGV1dC3DqnRyZSBhcnLDqnTDqTwvZGl2"
        "PmA7CgogIC8vIOKUgOKUgCBVRFAgWklWUE4g4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSACiAgaWYgKHQgPT09ICd1ZHAteml2cG4nKSB7CiAgICBjb25zdCBwb3J0ID0gQ0kucG9y"
        "dCB8fCAnNTY2Nyc7CiAgICBjb25zdCBvYmZzID0gQ0kub2JmcyB8fCAneml2cG4nOwogICAgcmV0"
        "dXJuIGA8ZGl2IGNsYXNzPSJ0ci1ibG9jayB1ZHAiPgogICAgICA8ZGl2IGNsYXNzPSJ0ci10aXRs"
        "ZSI+4pyFIPCdl6jwnZen8J2XnPCdl5/wnZec8J2XpvCdl5TwnZen8J2XmPCdl6jwnZelIPCdl5bw"
        "nZel8J2XmPCdl5g8L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc2VwIj48L2Rpdj4KICAgICAg"
        "PGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+MkCBEb21haW5lPC9zcGFu"
        "PjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2VzYyhkb21haW4pfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJj"
        "cGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKGRvbWFpbil9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4K"
        "ICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+OrSBPYmZzPC9z"
        "cGFuPjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2VzYyhvYmZzKX08L3NwYW4+PC9kaXY+CiAgICAgIDxk"
        "aXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCfkaQgVXNlcm5hbWU8L3NwYW4+"
        "PHNwYW4gY2xhc3M9InRyLXYgaGkiPiR7ZXNjKHUpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0"
        "biIgb25jbGljaz0iY3AoJyR7ZXNjKHUpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxk"
        "aXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCflJAgUGFzc3dvcmQ8L3NwYW4+"
        "PHNwYW4gY2xhc3M9InRyLXYgcHciPiR7ZXNjKHB3KX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3Bi"
        "dG4iIG9uY2xpY2s9ImNwKCcke2VzYyhwdyl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAg"
        "PGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+ThSBFeHBpcmU8L3NwYW4+"
        "PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKGV4cEgpfTwvc3Bhbj48L2Rpdj4KICAgICAgJHtxdW90"
        "YUxpbmV9CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCflIwg"
        "UG9ydDwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2MocG9ydCl9PC9zcGFuPjwvZGl2Pgog"
        "ICAgICA8ZGl2IGNsYXNzPSJ0ci1zZXAiPjwvZGl2PgogICAgICAke3N0YXR1c0xpbmV9CiAgICA8"
        "L2Rpdj5gOwogIH0KCiAgLy8g4pSA4pSAIFVEUCBIWVNURVJJQSDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIAKICBpZiAodCA9PT0gJ3VkcC1oeXN0ZXJpYScpIHsKICAgIGNvbnN0IHBvcnRSYW5n"
        "ZSA9IENJLnBvcnRfcmFuZ2UgfHwgYCR7Q0kucG9ydHx8JzIwMDAwJ30tNTAwMDBgOwogICAgY29u"
        "c3Qgb2JmcyAgICAgID0gQ0kub2JmcyB8fCAnaHlzdGVyaWEnOwogICAgcmV0dXJuIGA8ZGl2IGNs"
        "YXNzPSJ0ci1ibG9jayB1ZHAiPgogICAgICA8ZGl2IGNsYXNzPSJ0ci10aXRsZSI+4pyFIPCdl6jw"
        "nZen8J2XnPCdl5/wnZec8J2XpvCdl5TwnZen8J2XmPCdl6jwnZelIPCdl5bwnZel8J2XmPCdl5g8"
        "L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc2VwIj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0i"
        "dHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+MkCBEb21haW5lPC9zcGFuPjxzcGFuIGNsYXNz"
        "PSJ0ci12Ij4ke2VzYyhkb21haW4pfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGlj"
        "az0iY3AoJyR7ZXNjKGRvbWFpbil9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBj"
        "bGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+OrSBPYmZzPC9zcGFuPjxzcGFuIGNs"
        "YXNzPSJ0ci12Ij4ke2VzYyhvYmZzKX08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRy"
        "LXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCfkaQgVXNlcm5hbWU8L3NwYW4+PHNwYW4gY2xhc3M9"
        "InRyLXYgaGkiPiR7ZXNjKHUpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0i"
        "Y3AoJyR7ZXNjKHUpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRy"
        "LXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCflJAgUGFzc3dvcmQ8L3NwYW4+PHNwYW4gY2xhc3M9"
        "InRyLXYgcHciPiR7ZXNjKHB3KX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9"
        "ImNwKCcke2VzYyhwdyl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0i"
        "dHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+ThSBFeHBpcmU8L3NwYW4+PHNwYW4gY2xhc3M9"
        "InRyLXYiPiR7ZXNjKGV4cEgpfTwvc3Bhbj48L2Rpdj4KICAgICAgJHtxdW90YUxpbmV9CiAgICAg"
        "IDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCflIwgUG9ydDwvc3Bhbj48"
        "c3BhbiBjbGFzcz0idHItdiI+JHtlc2MocG9ydFJhbmdlKX08L3NwYW4+PC9kaXY+CiAgICAgIDxk"
        "aXYgY2xhc3M9InRyLXNlcCI+PC9kaXY+CiAgICAgICR7c3RhdHVzTGluZX0KICAgIDwvZGl2PmA7"
        "CiAgfQoKICAvLyDilIDilIAgWFJBWSA6IFZNRVNTIC8gVkxFU1MgLyBUUk9KQU4g4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSACiAgaWYgKFsndm1lc3MnLCd2bGVzcycsJ3Ryb2phbiddLmlu"
        "Y2x1ZGVzKHQpKSB7CiAgICBjb25zdCBwcm90byAgICA9IHQudG9VcHBlckNhc2UoKTsKICAgIGNv"
        "bnN0IHBvcnRUbHMgID0gODQ0MywgcG9ydE50bHMgPSA4ODgwOwogICAgY29uc3QgcGF0aE1hcCAg"
        "PSB7dm1lc3M6Jy92bWVzcycsIHZsZXNzOicvdmxlc3MnLCB0cm9qYW46Jy90cm9qYW4nfTsKICAg"
        "IGNvbnN0IGdycGNNYXAgID0ge3ZtZXNzOid2bWVzcy1ncnBjJywgdmxlc3M6J3ZsZXNzLWdycGMn"
        "LCB0cm9qYW46J3Ryb2phbi1ncnBjJ307CiAgICBjb25zdCB3c1BhdGggICA9IHBhdGhNYXBbdF0g"
        "fHwgYC8ke3R9YDsKICAgIGNvbnN0IGdycGNOYW1lID0gZ3JwY01hcFt0XSB8fCBgJHt0fS1ncnBj"
        "YDsKICAgIGNvbnN0IHhodHRwUGF0aCA9IHQgPT09ICd0cm9qYW4nID8gJy90cm9qYW4teGh0dHAn"
        "IDogKHQgPT09ICd2bGVzcycgPyAnL3ZsZXNzLXhodHRwJyA6ICcnKTsKICAgIGNvbnN0IGh1cFBh"
        "dGggICA9IHQgPT09ICd2bGVzcycgPyAnL3ZsZXNzLWh1cGdyYWRlJyA6ICcnOwogICAgbGV0IGxp"
        "bmtUbHM9JycsIGxpbmtOdGxzPScnLCBsaW5rR3JwYz0nJzsKICAgIGxldCBsaW5rVGNwVGxzPScn"
        "LCBsaW5rVGNwTnRscz0nJywgbGlua1hodHRwPScnLCBsaW5rSHVwPScnOwogICAgaWYgKHQgPT09"
        "ICd2bWVzcycpIHsKICAgICAgbGlua1RscyAgPSBidWlsZFZtZXNzTGluayh1LCB4cmF5RG9tYWlu"
        "LCBwb3J0VGxzLCAgdXVpZCwgJ3dzJywgICB3c1BhdGgsICd0bHMnKTsKICAgICAgbGlua050bHMg"
        "PSBidWlsZFZtZXNzTGluayh1LCB4cmF5RG9tYWluLCBwb3J0TnRscywgdXVpZCwgJ3dzJywgICB3"
        "c1BhdGgsICdub25lJyk7CiAgICAgIGxpbmtHcnBjID0gYnVpbGRWbWVzc0xpbmsodSwgeHJheURv"
        "bWFpbiwgcG9ydFRscywgIHV1aWQsICdncnBjJywgZ3JwY05hbWUsICd0bHMnKTsKICAgIH0gZWxz"
        "ZSBpZiAodCA9PT0gJ3Ryb2phbicpIHsKICAgICAgY29uc3QgcHcgPSB1dWlkOwogICAgICBsaW5r"
        "VGxzICA9IGAke3R9Oi8vJHtwd31AJHt4cmF5RG9tYWlufToke3BvcnRUbHN9P3NlY3VyaXR5PXRs"
        "cyZ0eXBlPXdzJnBhdGg9JHt3c1BhdGh9Jmhvc3Q9JHt4cmF5RG9tYWlufSZzbmk9JHt4cmF5RG9t"
        "YWlufSMke3V9YDsKICAgICAgbGlua050bHMgPSBgJHt0fTovLyR7cHd9QCR7eHJheURvbWFpbn06"
        "JHtwb3J0TnRsc30/c2VjdXJpdHk9bm9uZSZ0eXBlPXdzJnBhdGg9JHt3c1BhdGh9Jmhvc3Q9JHt4"
        "cmF5RG9tYWlufSMke3V9YDsKICAgICAgbGlua0dycGMgPSBgJHt0fTovLyR7cHd9QCR7eHJheURv"
        "bWFpbn06JHtwb3J0VGxzfT9tb2RlPWdycGMmc2VjdXJpdHk9dGxzJnNlcnZpY2VOYW1lPSR7Z3Jw"
        "Y05hbWV9IyR7dX1gOwogICAgICBsaW5rVGNwVGxzID0gYCR7dH06Ly8ke3B3fUAke3hyYXlEb21h"
        "aW59OiR7cG9ydFRsc30/c2VjdXJpdHk9dGxzJnR5cGU9dGNwJmhlYWRlclR5cGU9bm9uZSZzbmk9"
        "JHt4cmF5RG9tYWlufSMke3V9LVRDUC1UTFNgOwogICAgICBsaW5rVGNwTnRscyA9IGAke3R9Oi8v"
        "JHtwd31AJHt4cmF5RG9tYWlufToke3BvcnROdGxzfT9zZWN1cml0eT1ub25lJnR5cGU9dGNwJmhl"
        "YWRlclR5cGU9bm9uZSMke3V9LVRDUGA7CiAgICAgIGxpbmtYaHR0cCA9IGAke3R9Oi8vJHtwd31A"
        "JHt4cmF5RG9tYWlufToke3BvcnRUbHN9P3NlY3VyaXR5PXRscyZ0eXBlPXhodHRwJnBhdGg9JHt4"
        "aHR0cFBhdGh9Jmhvc3Q9JHt4cmF5RG9tYWlufSZzbmk9JHt4cmF5RG9tYWlufSMke3V9LVhIVFRQ"
        "YDsKICAgIH0gZWxzZSB7CiAgICAgIGxpbmtUbHMgID0gYCR7dH06Ly8ke3V1aWR9QCR7eHJheURv"
        "bWFpbn06JHtwb3J0VGxzfT9zZWN1cml0eT10bHMmdHlwZT13cyZwYXRoPSR7d3NQYXRofSZob3N0"
        "PSR7eHJheURvbWFpbn0mc25pPSR7eHJheURvbWFpbn0jJHt1fWA7CiAgICAgIGxpbmtOdGxzID0g"
        "YCR7dH06Ly8ke3V1aWR9QCR7eHJheURvbWFpbn06JHtwb3J0TnRsc30/c2VjdXJpdHk9bm9uZSZ0"
        "eXBlPXdzJnBhdGg9JHt3c1BhdGh9Jmhvc3Q9JHt4cmF5RG9tYWlufSMke3V9YDsKICAgICAgbGlu"
        "a0dycGMgPSBgJHt0fTovLyR7dXVpZH1AJHt4cmF5RG9tYWlufToke3BvcnRUbHN9P21vZGU9Z3Jw"
        "YyZzZWN1cml0eT10bHMmc2VydmljZU5hbWU9JHtncnBjTmFtZX0jJHt1fWA7CiAgICAgIGxpbmtU"
        "Y3BUbHMgPSBgJHt0fTovLyR7dXVpZH1AJHt4cmF5RG9tYWlufToke3BvcnRUbHN9P3NlY3VyaXR5"
        "PXRscyZ0eXBlPXRjcCZoZWFkZXJUeXBlPW5vbmUmc25pPSR7eHJheURvbWFpbn0jJHt1fS1UQ1At"
        "VExTYDsKICAgICAgbGlua1RjcE50bHMgPSBgJHt0fTovLyR7dXVpZH1AJHt4cmF5RG9tYWlufTok"
        "e3BvcnROdGxzfT9zZWN1cml0eT1ub25lJnR5cGU9dGNwJmhlYWRlclR5cGU9bm9uZSMke3V9LVRD"
        "UGA7CiAgICAgIGxpbmtYaHR0cCA9IGAke3R9Oi8vJHt1dWlkfUAke3hyYXlEb21haW59OiR7cG9y"
        "dFRsc30/c2VjdXJpdHk9dGxzJmVuY3J5cHRpb249bm9uZSZ0eXBlPXhodHRwJnBhdGg9JHt4aHR0"
        "cFBhdGh9Jmhvc3Q9JHt4cmF5RG9tYWlufSZzbmk9JHt4cmF5RG9tYWlufSMke3V9LVhIVFRQYDsK"
        "ICAgICAgbGlua0h1cCA9IGAke3R9Oi8vJHt1dWlkfUAke3hyYXlEb21haW59OiR7cG9ydFRsc30/"
        "c2VjdXJpdHk9dGxzJmVuY3J5cHRpb249bm9uZSZ0eXBlPWh0dHB1cGdyYWRlJnBhdGg9JHtodXBQ"
        "YXRofSZob3N0PSR7eHJheURvbWFpbn0mc25pPSR7eHJheURvbWFpbn0jJHt1fS1IVVBgOwogICAg"
        "fQogICAgY29uc3QgY29weUxpbmsgPSAobGJsLCBsaW5rKSA9PgogICAgICBgPGRpdiBjbGFzcz0i"
        "dHItbGluay1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1sayI+JHtsYmx9PC9zcGFuPjxzcGFuIGNsYXNz"
        "PSJ0ci1sdiI+JHtlc2MobGluayl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNr"
        "PSJjcChcYCR7ZXNjKGxpbmspfVxgKSI+8J+TizwvYnV0dG9uPjwvZGl2PmA7CiAgICBsZXQgZXh0"
        "cmFMaW5rcyA9ICcnOwogICAgbGV0IHBhdGhJbmZvUm93cyA9ICcnOwogICAgaWYgKHQgPT09ICd0"
        "cm9qYW4nKSB7CiAgICAgIHBhdGhJbmZvUm93cyA9IGAKICAgICAgPGRpdiBjbGFzcz0idHItcm93"
        "Ij48c3BhbiBjbGFzcz0idHItayI+8J+agCBYSFRUUDwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+"
        "VExTIFske2VzYyh4aHR0cFBhdGgpfV08L3NwYW4+PC9kaXY+YDsKICAgICAgZXh0cmFMaW5rcyA9"
        "IGAKICAgICAgPGRpdiBjbGFzcz0idHItc3ViaGVhZGVyIj5UQ1A8L2Rpdj4KICAgICAgJHtjb3B5"
        "TGluaygnQyBUTFMgVENQJywgbGlua1RjcFRscyl9CiAgICAgICR7Y29weUxpbmsoJ0MgTm9uLVRM"
        "UyBUQ1AnLCBsaW5rVGNwTnRscyl9CiAgICAgIDxkaXYgY2xhc3M9InRyLXN1YmhlYWRlciI+WEhU"
        "VFA8L2Rpdj4KICAgICAgJHtjb3B5TGluaygnQyBYSFRUUCBUTFMnLCBsaW5rWGh0dHApfWA7CiAg"
        "ICB9IGVsc2UgaWYgKHQgPT09ICd2bGVzcycpIHsKICAgICAgcGF0aEluZm9Sb3dzID0gYAogICAg"
        "ICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5qAIFhIVFRQPC9zcGFu"
        "PjxzcGFuIGNsYXNzPSJ0ci12Ij5UTFMgWyR7ZXNjKHhodHRwUGF0aCl9XTwvc3Bhbj48L2Rpdj4K"
        "ICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+4qyGIEhVUDwvc3Bh"
        "bj48c3BhbiBjbGFzcz0idHItdiI+VExTIFske2VzYyhodXBQYXRoKX1dPC9zcGFuPjwvZGl2PmA7"
        "CiAgICAgIGV4dHJhTGlua3MgPSBgCiAgICAgIDxkaXYgY2xhc3M9InRyLXN1YmhlYWRlciI+VENQ"
        "PC9kaXY+CiAgICAgICR7Y29weUxpbmsoJ0MgVExTIFRDUCcsIGxpbmtUY3BUbHMpfQogICAgICAk"
        "e2NvcHlMaW5rKCdDIE5vbi1UTFMgVENQJywgbGlua1RjcE50bHMpfQogICAgICA8ZGl2IGNsYXNz"
        "PSJ0ci1zdWJoZWFkZXIiPlhIVFRQPC9kaXY+CiAgICAgICR7Y29weUxpbmsoJ0MgWEhUVFAgVExT"
        "JywgbGlua1hodHRwKX0KICAgICAgPGRpdiBjbGFzcz0idHItc3ViaGVhZGVyIj5IVFRQVXBncmFk"
        "ZTwvZGl2PgogICAgICAke2NvcHlMaW5rKCdDIEhVUCBUTFMnLCBsaW5rSHVwKX1gOwogICAgfQog"
        "ICAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJ0ci1ibG9jayB4cmF5Ij4KICAgICAgPGRpdiBjbGFzcz0i"
        "dHItdGl0bGUiPvCfp6kgJHtlc2MocHJvdG8pfSDigJQgJHtlc2ModSl9PC9kaXY+CiAgICAgIDxk"
        "aXYgY2xhc3M9InRyLXNlcCI+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4g"
        "Y2xhc3M9InRyLWsiPvCfk4QgVXRpbGlzYXRldXI8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYgaGki"
        "PiR7ZXNjKHUpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNj"
        "KHUpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNw"
        "YW4gY2xhc3M9InRyLWsiPvCfjJAgRG9tYWluZTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtl"
        "c2MoeHJheURvbWFpbnx8ZG9tYWluKX08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRy"
        "LXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCflIwgUG9ydHM8L3NwYW4+PHNwYW4gY2xhc3M9InRy"
        "LXYiPlRMUyBbJHtwb3J0VGxzfV0gfCBOb24tVExTIFske3BvcnROdGxzfV0gfCBnUlBDIFske3Bv"
        "cnRUbHN9XTwvc3Bhbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFz"
        "cz0idHItayI+8J+UkSBVVUlEPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12IHV1Ij4ke2VzYyh1dWlk"
        "KX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyh1dWlkKX0n"
        "KSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFuIGNs"
        "YXNzPSJ0ci1rIj7wn5OBIFBhdGhzIFdTPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12Ij5UTFMgWyR7"
        "ZXNjKHdzUGF0aCl9XSB8IE5vbi1UTFMgWyR7ZXNjKHdzUGF0aCl9XTwvc3Bhbj48L2Rpdj4KICAg"
        "ICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+ToSBnUlBDPC9zcGFu"
        "PjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2VzYyhncnBjTmFtZSl9PC9zcGFuPjwvZGl2PgogICAgICAk"
        "e3BhdGhJbmZvUm93c30KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHIt"
        "ayI+8J+ThSBFeHBpcmU8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKGV4cEgpfTwvc3Bh"
        "bj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc2VwIj48L2Rpdj4KICAgICAgPGRpdiBjbGFz"
        "cz0idHItbGlua3MtaGVhZGVyIj7il4/ilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHi"
        "lIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHilIHi"
        "lIHilIHilIHilIHilIHilIHil488L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc3ViaGVhZGVy"
        "Ij5XZWJTb2NrZXQ8L2Rpdj4KICAgICAgJHtjb3B5TGluaygnQyBUTFMgV1MnLCBsaW5rVGxzKX0K"
        "ICAgICAgJHtjb3B5TGluaygnQyBOb24tVExTIFdTJywgbGlua050bHMpfQogICAgICA8ZGl2IGNs"
        "YXNzPSJ0ci1zdWJoZWFkZXIiPmdSUEM8L2Rpdj4KICAgICAgJHtjb3B5TGluaygnQyBnUlBDIFRM"
        "UycsIGxpbmtHcnBjKX0KICAgICAgJHtleHRyYUxpbmtzfQogICAgICA8ZGl2IGNsYXNzPSJ0ci1s"
        "aW5rcy1oZWFkZXIiPuKXj+KUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKU"
        "geKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKU"
        "geKUgeKUgeKUgeKXjzwvZGl2PgogICAgICAke3N0YXR1c0xpbmV9CiAgICA8L2Rpdj5gOwogIH0K"
        "CiAgLy8g4pSA4pSAIFNTSCBNVUxUSVBMRSDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKICBp"
        "ZiAodCA9PT0gJ3NzaC1tdWx0aScgfHwgdC5zdGFydHNXaXRoKCdzc2gnKSkgewogICAgY29uc3Qg"
        "aGFzU2xvd0RucyA9IHNsb3dLZXkgJiYgc2xvd0tleSAhPT0gJ+KAlCc7CiAgICByZXR1cm4gYDxk"
        "aXYgY2xhc3M9InRyLWJsb2NrIHNzaCI+CiAgICAgIDxkaXYgY2xhc3M9InRyLXRpdGxlIj7inKgg"
        "8J2ZifCdmYrwnZmQ8J2ZkfCdmYDwnZi88J2ZkCDwnZmQ8J2Zj/CdmYTwnZmH8J2ZhPCdmY7wnZi8"
        "8J2Zj/CdmYDwnZmQ8J2ZjSDwnZi+8J2ZjfCdmYDwnZmAPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9"
        "InRyLXNlcCI+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRy"
        "LWsiPvCfjI0gRG9tYWluZTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2MoZG9tYWluKX08"
        "L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyhkb21haW4pfScp"
        "Ij7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xh"
        "c3M9InRyLWsiPvCfk4wgSVAgSG9zdDwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2MoaG9z"
        "dElwKX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyhob3N0"
        "SXApfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNw"
        "YW4gY2xhc3M9InRyLWsiPvCfkaQgVXRpbGlzYXRldXI8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYg"
        "aGkiPiR7ZXNjKHUpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7"
        "ZXNjKHUpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+"
        "PHNwYW4gY2xhc3M9InRyLWsiPvCflJEgTW90IGRlIHBhc3NlPC9zcGFuPjxzcGFuIGNsYXNzPSJ0"
        "ci12IHB3Ij4ke2VzYyhwdyl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJj"
        "cCgnJHtlc2MocHcpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRy"
        "LXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCfk4UgRXhwaXJlPC9zcGFuPjxzcGFuIGNsYXNzPSJ0"
        "ci12Ij4ke2VzYyhleHBIKX08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXNlcCI+"
        "PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXNlY3Rpb24tdGl0bGUiPvCfk7IgQVBQUyA6IEhU"
        "VFAgSW5qZWN0b3IsIENVU1RPTSwgU09DS1NJUCwgU1NDIFpJVlBO4oCmPC9kaXY+CiAgICAgIDxk"
        "aXYgY2xhc3M9InRyLWxpbmstcm93Ij48c3BhbiBjbGFzcz0idHItbGsiPuKeoe+4jyBTU0ggV1M8"
        "L3NwYW4+PHNwYW4gY2xhc3M9InRyLWx2Ij4ke2VzYyhkb21haW4pfTo4MEAke2VzYyh1KX06JHtl"
        "c2MocHcpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKGRv"
        "bWFpbil9OjgwQCR7ZXNjKHUpfToke2VzYyhwdyl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAg"
        "ICAgPGRpdiBjbGFzcz0idHItbGluay1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1sayI+4p6h77iPIFNT"
        "TC9UTFM8L3NwYW4+PHNwYW4gY2xhc3M9InRyLWx2Ij4ke2VzYyhkb21haW4pfTo0NDRAJHtlc2Mo"
        "dSl9OiR7ZXNjKHB3KX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCck"
        "e2VzYyhkb21haW4pfTo0NDRAJHtlc2ModSl9OiR7ZXNjKHB3KX0nKSI+8J+TizwvYnV0dG9uPjwv"
        "ZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1saW5rLXJvdyI+PHNwYW4gY2xhc3M9InRyLWxrIj7i"
        "nqHvuI8gUFJPWFkgV1M8L3NwYW4+PHNwYW4gY2xhc3M9InRyLWx2Ij4ke2VzYyhkb21haW4pfTo5"
        "MDkwQCR7ZXNjKHUpfToke2VzYyhwdyl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNs"
        "aWNrPSJjcCgnJHtlc2MoZG9tYWluKX06OTA5MEAke2VzYyh1KX06JHtlc2MocHcpfScpIj7wn5OL"
        "PC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLWxpbmstcm93Ij48c3BhbiBjbGFz"
        "cz0idHItbGsiPuKeoe+4jyBTU0ggVURQPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci1sdiI+JHtlc2Mo"
        "ZG9tYWluKX06MS02NTUzNUAke2VzYyh1KX06JHtlc2MocHcpfTwvc3Bhbj48YnV0dG9uIGNsYXNz"
        "PSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKGRvbWFpbil9OjEtNjU1MzVAJHtlc2ModSl9OiR7"
        "ZXNjKHB3KX0nKSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1saW5r"
        "LXJvdyI+PHNwYW4gY2xhc3M9InRyLWxrIj7inqHvuI8gSENSIENVU1RPTTwvc3Bhbj48c3BhbiBj"
        "bGFzcz0idHItbHYiPjgxODA8L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNw"
        "KCc4MTgwJykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItbGluay1y"
        "b3ciPjxzcGFuIGNsYXNzPSJ0ci1sayI+4p6h77iPIEJIVFRQIChXUyk8L3NwYW4+PHNwYW4gY2xh"
        "c3M9InRyLWx2Ij44MTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJzgx"
        "JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItbGluay1yb3ciPjxz"
        "cGFuIGNsYXNzPSJ0ci1sayI+4p6h77iPIFZQTiBEVFVOTkVMPC9zcGFuPjxzcGFuIGNsYXNzPSJ0"
        "ci1sdiI+NzQ0Mzwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJzc0NDMn"
        "KSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1saW5rLXJvdyI+PHNw"
        "YW4gY2xhc3M9InRyLWxrIj7inqHvuI8gU1NIIFhIVFRQIChUTFMpPC9zcGFuPjxzcGFuIGNsYXNz"
        "PSJ0ci1sdiI+OTkwPC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnOTkw"
        "JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc2VwIj48L2Rpdj4K"
        "ICAgICAgPGRpdiBjbGFzcz0idHItc2VjdGlvbi10aXRsZSI+8J+TnCBQQVlMT0FEIFdTPC9kaXY+"
        "CiAgICAgIDxkaXYgY2xhc3M9InRyLXBheWxvYWQiPkdFVCAvIEhUVFAvMS4xW2NybGZdSG9zdDog"
        "W2hvc3RdW2NybGZdQ29ubmVjdGlvbjogVXBncmFkZVtjcmxmXVVzZXItQWdlbnQ6IFt1YV1bY3Js"
        "Zl1VcGdyYWRlOiB3ZWJzb2NrZXRbY3JsZl1bY3JsZl08L2Rpdj4KICAgICAgPGJ1dHRvbiBjbGFz"
        "cz0iY3BidG4iIG9uY2xpY2s9ImNwKCdHRVQgLyBIVFRQLzEuMVtjcmxmXUhvc3Q6IFtob3N0XVtj"
        "cmxmXUNvbm5lY3Rpb246IFVwZ3JhZGVbY3JsZl1Vc2VyLUFnZW50OiBbdWFdW2NybGZdVXBncmFk"
        "ZTogd2Vic29ja2V0W2NybGZdW2NybGZdJykiPvCfk4sgQ29waWVyIHBheWxvYWQ8L2J1dHRvbj4K"
        "ICAgICAgJHtoYXNTbG93RG5zID8gYDxkaXYgY2xhc3M9InRyLXNlcCI+PC9kaXY+CiAgICAgIDxk"
        "aXYgY2xhc3M9InRyLXNlY3Rpb24tdGl0bGUiPvCfmoAgQ09ORklHIEZBU1RETlMgKHBvcnQgNTMw"
        "MCk8L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+U"
        "kCBQdWIgS0VZPC9zcGFuPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJ0ci1wdWJrZXkiPiR7ZXNj"
        "KHNsb3dLZXkpfTwvZGl2PgogICAgICA8YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3Ao"
        "JyR7ZXNjKHNsb3dLZXkpfScpIj7wn5OLIENvcGllciBjbMOpPC9idXR0b24+CiAgICAgIDxkaXYg"
        "Y2xhc3M9InRyLXJvdyIgc3R5bGU9Im1hcmdpbi10b3A6LjVyZW0iPjxzcGFuIGNsYXNzPSJ0ci1r"
        "Ij7wn4yQIE5hbWVTZXJ2ZXI8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKHNsb3dOcyl9"
        "PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2Moc2xvd05zKX0n"
        "KSI+8J+TizwvYnV0dG9uPjwvZGl2PmAgOiAnJ30KICAgICAgPGRpdiBjbGFzcz0idHItc2VwIj48"
        "L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItc3RhdHVzIG9rIj7inIUg8J2YvvCdmYrwnZmI8J2Z"
        "i/CdmY/wnZmAIPCdmL7wnZmN8J2ZgPCdmYAg8J2YvPCdmZHwnZmA8J2YviDwnZmO8J2ZkPCdmL7w"
        "nZi+8J2ZgPCdmY48L2Rpdj4KICAgIDwvZGl2PmA7CiAgfQoKICAvLyDilIDilIAgVjJSQVkgRkFT"
        "VEROUyDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDilIDi"
        "lIDilIDilIDilIDilIDilIDilIDilIDilIDilIAKICBpZiAodCA9PT0gJ3YycmF5LWZhc3RkbnMn"
        "KSB7CiAgICBjb25zdCB2RG9tYWluICAgPSB2MkRvbWFpbiB8fCBkb21haW47CiAgICBjb25zdCB2"
        "bGVzc0xpbmsgPSBgdmxlc3M6Ly8ke3V1aWR9QCR7dkRvbWFpbn06NTQwMT90eXBlPXRjcCZlbmNy"
        "eXB0aW9uPW5vbmUmaG9zdD0ke3ZEb21haW59IyR7dX0tVkxFU1MtVENQYDsKICAgIGNvbnN0IHYy"
        "cmF5S2V5ID0gVi5zbG93ZG5zX2tleV92MnJheSB8fCBDSS5zbG93ZG5zX2tleV92MnJheSAgfHwg"
        "J+KAlCc7CiAgICBjb25zdCB2MnJheU5zICA9IFYuc2xvd2Ruc19uc192MnJheSAgfHwgQ0kuc2xv"
        "d2Ruc19uc192MnJheSAgIHx8ICfigJQnOwogICAgY29uc3QgaGFzU2xvd0RucyA9ICh2MnJheUtl"
        "eSAmJiB2MnJheUtleSAhPT0gJ+KAlCcpIHx8ICh2MnJheU5zICYmIHYycmF5TnMgIT09ICfigJQn"
        "KTsKICAgIHJldHVybiBgPGRpdiBjbGFzcz0idHItYmxvY2sgdjJyYXkiPgogICAgICA8ZGl2IGNs"
        "YXNzPSJ0ci10aXRsZSI+8J+nqSBWTEVTUyBUQ1AgKyBGQVNURE5TPC9kaXY+CiAgICAgIDxkaXYg"
        "Y2xhc3M9InRyLXNlcCI+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xh"
        "c3M9InRyLWsiPvCfk4QgVXRpbGlzYXRldXI8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYgaGkiPiR7"
        "ZXNjKHUpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKHUp"
        "fScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4g"
        "Y2xhc3M9InRyLWsiPvCfjJAgRG9tYWluZTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2Mo"
        "dkRvbWFpbil9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2Mo"
        "dkRvbWFpbil9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcm93"
        "Ij48c3BhbiBjbGFzcz0idHItayI+8J+UjCBQb3J0czwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+"
        "RmFzdEROUyBVRFA6IDU0MDAgfCBWMlJheSBUQ1A6IDU0MDE8L3NwYW4+PC9kaXY+CiAgICAgIDxk"
        "aXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xhc3M9InRyLWsiPvCflJEgVVVJRDwvc3Bhbj48c3Bh"
        "biBjbGFzcz0idHItdiB1dSI+JHtlc2ModXVpZCl9PC9zcGFuPjxidXR0b24gY2xhc3M9ImNwYnRu"
        "IiBvbmNsaWNrPSJjcCgnJHtlc2ModXVpZCl9JykiPvCfk4s8L2J1dHRvbj48L2Rpdj4KICAgICAg"
        "PGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFzcz0idHItayI+8J+ThSBFeHBpcmU8L3NwYW4+"
        "PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKGV4cEgpfTwvc3Bhbj48L2Rpdj4KICAgICAgJHtxdW90"
        "YUxpbmV9CiAgICAgICR7aGFzU2xvd0RucyA/IGA8ZGl2IGNsYXNzPSJ0ci1zZXAiPjwvZGl2Pgog"
        "ICAgICA8ZGl2IGNsYXNzPSJ0ci1zZWN0aW9uLXRpdGxlIj7ilIHilIHilIHilIHilIEgQ09ORklH"
        "IFNMT1dETlMgUE9SVCA1NDAwIOKUgeKUgeKUgeKUgeKUgTwvZGl2PgogICAgICA8ZGl2IGNsYXNz"
        "PSJ0ci1yb3ciPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn5SQIENsw6kgcHVibGlxdWUgRmFzdEROUzwv"
        "c3Bhbj48L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0idHItcHVia2V5Ij4ke2VzYyh2MnJheUtleSl9"
        "PC9kaXY+CiAgICAgIDxidXR0b24gY2xhc3M9ImNwYnRuIiBvbmNsaWNrPSJjcCgnJHtlc2ModjJy"
        "YXlLZXkpfScpIj7wn5OLIENvcGllciBjbMOpPC9idXR0b24+CiAgICAgIDxkaXYgY2xhc3M9InRy"
        "LXJvdyIgc3R5bGU9Im1hcmdpbi10b3A6LjVyZW0iPjxzcGFuIGNsYXNzPSJ0ci1rIj7wn4yQIE5h"
        "bWVTZXJ2ZXI8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7ZXNjKHYycmF5TnMpfTwvc3Bhbj48"
        "YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKHYycmF5TnMpfScpIj7wn5OL"
        "PC9idXR0b24+PC9kaXY+YCA6ICcnfQogICAgICA8ZGl2IGNsYXNzPSJ0ci1zZXAiPjwvZGl2Pgog"
        "ICAgICA8ZGl2IGNsYXNzPSJ0ci1saW5rcy1oZWFkZXIiPuKXj+KUgeKUgeKUgeKUgeKUgeKUgeKU"
        "geKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKU"
        "geKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKUgeKXjzwvZGl2PgogICAgICA8ZGl2IGNsYXNz"
        "PSJ0ci1saW5rLXJvdyI+PHNwYW4gY2xhc3M9InRyLWxrIj7ilIMgTGllbiBWTEVTUzwvc3Bhbj48"
        "c3BhbiBjbGFzcz0idHItbHYiPiR7ZXNjKHZsZXNzTGluayl9PC9zcGFuPjxidXR0b24gY2xhc3M9"
        "ImNwYnRuIiBvbmNsaWNrPSJjcChcYCR7ZXNjKHZsZXNzTGluayl9XGApIj7wn5OLPC9idXR0b24+"
        "PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InRyLWxpbmtzLWhlYWRlciI+4peP4pSB4pSB4pSB4pSB"
        "4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB"
        "4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pSB4pePPC9kaXY+CiAgICAgICR7"
        "c3RhdHVzTGluZX0KICAgIDwvZGl2PmA7CiAgfQoKICAvLyDilIDilIAgRmFsbGJhY2sgZ8OpbsOp"
        "cmlxdWUg4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA4pSA"
        "4pSA4pSA4pSA4pSA4pSACiAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJ0ci1ibG9jayI+CiAgICAke2Rv"
        "bWFpbiAmJiBkb21haW4gIT09ICfigJQnID8gYDxkaXYgY2xhc3M9InRyLXJvdyI+PHNwYW4gY2xh"
        "c3M9InRyLWsiPvCfjJAgRG9tYWluZTwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiI+JHtlc2MoZG9t"
        "YWluKX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyhkb21h"
        "aW4pfScpIj7wn5OLPC9idXR0b24+PC9kaXY+YCA6ICcnfQogICAgPGRpdiBjbGFzcz0idHItcm93"
        "Ij48c3BhbiBjbGFzcz0idHItayI+VXNlcm5hbWU8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYgaGki"
        "PiR7ZXNjKHUpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNj"
        "KHUpfScpIj7wn5OLPC9idXR0b24+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxzcGFu"
        "IGNsYXNzPSJ0ci1rIj5QYXNzd29yZDwvc3Bhbj48c3BhbiBjbGFzcz0idHItdiBwdyI+JHtlc2Mo"
        "cHcpfTwvc3Bhbj48YnV0dG9uIGNsYXNzPSJjcGJ0biIgb25jbGljaz0iY3AoJyR7ZXNjKHB3KX0n"
        "KSI+8J+TizwvYnV0dG9uPjwvZGl2PgogICAgJHt1dWlkP2A8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxz"
        "cGFuIGNsYXNzPSJ0ci1rIj5VVUlEPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12IHV1Ij4ke2VzYyh1"
        "dWlkKX08L3NwYW4+PGJ1dHRvbiBjbGFzcz0iY3BidG4iIG9uY2xpY2s9ImNwKCcke2VzYyh1dWlk"
        "KX0nKSI+8J+TizwvYnV0dG9uPjwvZGl2PmA6Jyd9CiAgICA8ZGl2IGNsYXNzPSJ0ci1yb3ciPjxz"
        "cGFuIGNsYXNzPSJ0ci1rIj5UdW5uZWw8L3NwYW4+PHNwYW4gY2xhc3M9InRyLXYiPiR7dGJhZGdl"
        "KGVzYyh0KSl9PC9zcGFuPjwvZGl2PgogICAgPGRpdiBjbGFzcz0idHItcm93Ij48c3BhbiBjbGFz"
        "cz0idHItayI+RXhwaXJlPC9zcGFuPjxzcGFuIGNsYXNzPSJ0ci12Ij4ke2VzYyhleHBIKX08L3Nw"
        "YW4+PC9kaXY+CiAgICAke3F1b3RhTGluZX0KICAgICR7c3RhdHVzTGluZX0KICA8L2Rpdj5gOwp9"
        "Cgphc3luYyBmdW5jdGlvbiBjcmVhdGVDKCl7CiAgY29uc3QgdT1kb2N1bWVudC5nZXRFbGVtZW50"
        "QnlJZCgnY3UnKS52YWx1ZS50cmltKCk7CiAgY29uc3QgcD1kb2N1bWVudC5nZXRFbGVtZW50QnlJ"
        "ZCgnY3AnKS52YWx1ZS50cmltKCk7CiAgY29uc3QgZT1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgn"
        "Y2UnKS52YWx1ZTsKICBjb25zdCBuPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjbicpLnZhbHVl"
        "LnRyaW0oKTsKICBjb25zdCBkbD1wYXJzZUZsb2F0KGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdj"
        "ZGwnKS52YWx1ZSl8fDA7CiAgaWYoIXNlbFR1bm5lbCkgcmV0dXJuIFRvYXN0LmUoJ1PDqWxlY3Rp"
        "b25uZXogdW4gdHlwZSBkZSB0dW5uZWwnKTsKICBpZighdSkgcmV0dXJuIFRvYXN0LmUoJ0xlIHVz"
        "ZXJuYW1lIGVzdCBvYmxpZ2F0b2lyZScpOwogIGlmKCFlKSByZXR1cm4gVG9hc3QuZSgiTGEgZGF0"
        "ZSBkJ2V4cGlyYXRpb24gZXN0IG9ibGlnYXRvaXJlIik7CiAgY29uc3QgYnRuPWRvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCdjc3ViJyk7YnRuLmlubmVySFRNTD0nPHNwYW4gY2xhc3M9InNwaW4iPjwv"
        "c3Bhbj4gQ3LDqWF0aW9uLi4uJztidG4uZGlzYWJsZWQ9dHJ1ZTsKICB0cnl7CiAgICBjb25zdCBy"
        "ZXM9YXdhaXQgQVBJLnBvc3QoJy9hcGkvcmVzZWxsZXIvY2xpZW50cycse3VzZXJuYW1lOnUscGFz"
        "c3dvcmQ6cHx8dW5kZWZpbmVkLHR1bm5lbF90eXBlOnNlbFR1bm5lbCxleHBpcmVzX2F0OmUsbm90"
        "ZTpufHx1bmRlZmluZWQsZGF0YV9saW1pdF9nYjpkbH0pOwogICAgY29uc3QgcmVzRWw9ZG9jdW1l"
        "bnQuZ2V0RWxlbWVudEJ5SWQoJ2NyZXMnKTtyZXNFbC5jbGFzc0xpc3QucmVtb3ZlKCdoaWRkZW4n"
        "KTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjcmVzYm9keScpLmlubmVySFRNTCA9IHJl"
        "bmRlclR1bm5lbFJlc3VsdChyZXMpOwogICAgVG9hc3QucyhgQ2xpZW50ICIke3Jlcy51c2VybmFt"
        "ZX0iIGNyw6nDqSAhYCk7CiAgICByZXNFbC5zY3JvbGxJbnRvVmlldyh7YmVoYXZpb3I6J3Ntb290"
        "aCcsYmxvY2s6J25lYXJlc3QnfSk7CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY3UnKS52"
        "YWx1ZT0nJztkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY3AnKS52YWx1ZT0nJztkb2N1bWVudC5n"
        "ZXRFbGVtZW50QnlJZCgnY24nKS52YWx1ZT0nJztkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY2Rs"
        "JykudmFsdWU9JzAnOwogICAgbG9hZERhc2goKTsKICAgIGxvYWRDbGllbnRzKCk7CiAgfWNhdGNo"
        "KGUpe1RvYXN0LmUoZS5tZXNzYWdlKTt9CiAgZmluYWxseXtidG4uaW5uZXJIVE1MPSc8c3Bhbj7i"
        "rKEgQ3LDqWVyIGxlIENsaWVudDwvc3Bhbj4nO2J0bi5kaXNhYmxlZD1mYWxzZTt9Cn0KCmZ1bmN0"
        "aW9uIGNwKHQpIHsKICBpZiAobmF2aWdhdG9yLmNsaXBib2FyZCAmJiBuYXZpZ2F0b3IuY2xpcGJv"
        "YXJkLndyaXRlVGV4dCkgewogICAgbmF2aWdhdG9yLmNsaXBib2FyZC53cml0ZVRleHQodCkKICAg"
        "ICAgLnRoZW4oKCkgPT4gVG9hc3QucygnQ29wacOpICEnKSkKICAgICAgLmNhdGNoKCgpID0+IGNw"
        "RmFsbGJhY2sodCkpOwogICAgcmV0dXJuOwogIH0KICBjcEZhbGxiYWNrKHQpOwp9CmZ1bmN0aW9u"
        "IGNwRmFsbGJhY2sodCkgewogIHRyeSB7CiAgICBjb25zdCB0YSA9IGRvY3VtZW50LmNyZWF0ZUVs"
        "ZW1lbnQoJ3RleHRhcmVhJyk7CiAgICB0YS52YWx1ZSA9IHQ7CiAgICB0YS5zZXRBdHRyaWJ1dGUo"
        "J3JlYWRvbmx5JywgJycpOwogICAgdGEuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDt0"
        "b3A6LTk5OTlweDtsZWZ0Oi05OTk5cHg7b3BhY2l0eTowO3BvaW50ZXItZXZlbnRzOm5vbmUnOwog"
        "ICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZCh0YSk7CiAgICB0YS5mb2N1cygpOwogICAgdGEu"
        "c2VsZWN0KCk7CiAgICB0YS5zZXRTZWxlY3Rpb25SYW5nZSgwLCB0YS52YWx1ZS5sZW5ndGgpOwog"
        "ICAgY29uc3Qgb2sgPSBkb2N1bWVudC5leGVjQ29tbWFuZCgnY29weScpOwogICAgZG9jdW1lbnQu"
        "Ym9keS5yZW1vdmVDaGlsZCh0YSk7CiAgICBpZiAob2spIFRvYXN0LnMoJ0NvcGnDqSAhJyk7CiAg"
        "ICBlbHNlIFRvYXN0LmUoJ0NvcGllIMOpY2hvdcOpZSDigJQgc8OpbGVjdGlvbm5leiBldCBjb3Bp"
        "ZXogbWFudWVsbGVtZW50Jyk7CiAgfSBjYXRjaChlKSB7CiAgICBUb2FzdC5lKCdDb3BpZSDDqWNo"
        "b3XDqWUg4oCUIHPDqWxlY3Rpb25uZXogZXQgY29waWV6IG1hbnVlbGxlbWVudCcpOwogIH0KfQoK"
        "Ly8gTUVTIENMSUVOVFMKbGV0IGFsbENsaWVudHM9W107CmFzeW5jIGZ1bmN0aW9uIGxvYWRDbGll"
        "bnRzKCl7CiAgdHJ5e2FsbENsaWVudHM9YXdhaXQgQVBJLmdldCgnL2FwaS9yZXNlbGxlci9jbGll"
        "bnRzJyk7cmVuZGVyQ2xpZW50cyhhbGxDbGllbnRzKTt9Y2F0Y2goZSl7VG9hc3QuZShlLm1lc3Nh"
        "Z2UpO30KfQpmdW5jdGlvbiByZW5kZXJDbGllbnRzKGRhdGEpewogIGNvbnN0IHRiPWRvY3VtZW50"
        "LmdldEVsZW1lbnRCeUlkKCdjdGJsJyk7CiAgaWYoIWRhdGEubGVuZ3RoKXt0Yi5pbm5lckhUTUw9"
        "Jzx0cj48dGQgY29sc3Bhbj0iMTEiIHN0eWxlPSJ0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjNy"
        "ZW07Y29sb3I6dmFyKC0tbXV0ZWQpIj5BdWN1biBjbGllbnQ8L3RkPjwvdHI+JztyZXR1cm47fQog"
        "IHRiLmlubmVySFRNTD1kYXRhLm1hcChjPT57CiAgICBjb25zdCBleD1pc0V4cChjLmV4cGlyZXNf"
        "YXQpLGR5PWRMZWZ0KGMuZXhwaXJlc19hdCk7CiAgICBsZXQgc3Q7CiAgICBpZihjLnF1b3RhX2Js"
        "b2NrZWQpIHN0PSc8c3BhbiBjbGFzcz0iYiBiciIgdGl0bGU9IlF1b3RhIGRhdGEgZMOpcGFzc8Op"
        "Ij7wn5qrIFFVT1RBPC9zcGFuPic7CiAgICBlbHNlIGlmKCFjLmlzX2FjdGl2ZSkgc3Q9JzxzcGFu"
        "IGNsYXNzPSJiIGJyIj5PRkY8L3NwYW4+JzsKICAgIGVsc2UgaWYoZXgpIHN0PSc8c3BhbiBjbGFz"
        "cz0iYiBiciI+RVhQSVLDiTwvc3Bhbj4nOwogICAgZWxzZSBpZihkeTw9Mykgc3Q9YDxzcGFuIGNs"
        "YXNzPSJiIGJ5Ij4ke2R5fWo8L3NwYW4+YDsKICAgIGVsc2Ugc3Q9JzxzcGFuIGNsYXNzPSJiIGJn"
        "Ij5BQ1RJRjwvc3Bhbj4nOwogICAgY29uc3QgdXNlZEdiPShOdW1iZXIoYy50b3RhbF91cGxvYWQp"
        "K051bWJlcihjLnRvdGFsX2Rvd25sb2FkKSkvKDEwMjQqKjMpOwogICAgbGV0IHF1b3RhSHRtbDsK"
        "ICAgIGlmKGMuZGF0YV9saW1pdF9nYj4wKXsKICAgICAgY29uc3QgcGN0PU1hdGgubWluKDEwMCwo"
        "dXNlZEdiL2MuZGF0YV9saW1pdF9nYikqMTAwKS50b0ZpeGVkKDApOwogICAgICBjb25zdCBjbHM9"
        "cGN0Pj05MD8nY3JpdCc6cGN0Pj03MD8nd2Fybic6Jyc7CiAgICAgIHF1b3RhSHRtbD1gPGRpdiBz"
        "dHlsZT0iZm9udC1zaXplOi43MnJlbTt3aGl0ZS1zcGFjZTpub3dyYXAiPjxkaXYgY2xhc3M9InBy"
        "ZyIgc3R5bGU9IndpZHRoOjU1cHgiPjxkaXYgY2xhc3M9InByZy1iICR7Y2xzfSIgc3R5bGU9Indp"
        "ZHRoOiR7cGN0fSUiPjwvZGl2PjwvZGl2PjxzcGFuIGNsYXNzPSJtdXRlZCI+JHt1c2VkR2IudG9G"
        "aXhlZCgxKX0vJHtjLmRhdGFfbGltaXRfZ2J9R0I8L3NwYW4+PC9kaXY+YDsKICAgIH0gZWxzZSB7"
        "CiAgICAgIHF1b3RhSHRtbD1gPHNwYW4gY2xhc3M9Im11dGVkIiBzdHlsZT0iZm9udC1zaXplOi43"
        "MnJlbSI+JHt1c2VkR2IudG9GaXhlZCgxKX1HQiA8c3BhbiBzdHlsZT0iY29sb3I6dmFyKC0tYWNj"
        "KSI+4oiePC9zcGFuPjwvc3Bhbj5gOwogICAgfQogICAgcmV0dXJuIGA8dHI+CiAgICAgIDx0ZCBj"
        "bGFzcz0ibXV0ZWQiPiR7Yy5pZH08L3RkPgogICAgICA8dGQgY2xhc3M9Im5tIj4ke2VzYyhjLnVz"
        "ZXJuYW1lKX08L3RkPgogICAgICA8dGQ+PGNvZGUgc3R5bGU9ImNvbG9yOnZhcigtLXllbGxvdyk7"
        "Zm9udC1zaXplOi43M3JlbSI+JHtlc2MoYy5wYXNzd29yZHx8J+KAlCcpfTwvY29kZT48L3RkPgog"
        "ICAgICA8dGQ+PGNvZGUgc3R5bGU9ImNvbG9yOnZhcigtLWRpbSk7Zm9udC1zaXplOi43cmVtIiB0"
        "aXRsZT0iJHtlc2MoYy51dWlkfHwnJyl9Ij4ke2MudXVpZD9lc2MoYy51dWlkLnN1YnN0cmluZygw"
        "LDEyKSkrJ+KApic6J+KAlCd9PC9jb2RlPjwvdGQ+CiAgICAgIDx0ZD4ke3RiYWRnZShlc2MoYy50"
        "dW5uZWxfdHlwZSkpfTwvdGQ+CiAgICAgIDx0ZD4ke2ZtdEIoYy50b3RhbF91cGxvYWQpfTwvdGQ+"
        "CiAgICAgIDx0ZD4ke2ZtdEIoYy50b3RhbF9kb3dubG9hZCl9PC90ZD4KICAgICAgPHRkPiR7cXVv"
        "dGFIdG1sfTwvdGQ+CiAgICAgIDx0ZD4ke2VzYyhmbXREVChjLmV4cGlyZXNfYXQpKX0gPHNwYW4g"
        "Y2xhc3M9Im11dGVkIHNtIj4ke2VzYyhmbXRETGVmdChjLmV4cGlyZXNfYXQpKX08L3NwYW4+PC90"
        "ZD4KICAgICAgPHRkPiR7c3R9PC90ZD4KICAgICAgPHRkPjxkaXYgY2xhc3M9ImFjdGciPgogICAg"
        "ICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tcCBidG4tc20gYnRuLWljIiBvbmNsaWNrPSJvcGVu"
        "RUMoJHtjLmlkfSwnJHtlc2MoYy51c2VybmFtZSl9JywnJHtlc2MoYy50dW5uZWxfdHlwZSl9Jywn"
        "JHtlc2MoZElucChjLmV4cGlyZXNfYXQpKX0nLCR7Yy5pc19hY3RpdmV9LCcke2VzYygoYy5ub3Rl"
        "fHwnJykucmVwbGFjZSgvJy9nLCdgJykpfScsJHtjLmRhdGFfbGltaXRfZ2J8fDB9LCcke2VzYyhj"
        "LnV1aWR8fCcnKX0nKSI+4pyOPC9idXR0b24+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0"
        "bi1yIGJ0bi1zbSBidG4taWMiIG9uY2xpY2s9ImRlbEMoJHtjLmlkfSwnJHtlc2MoYy51c2VybmFt"
        "ZSl9JykiPuKclTwvYnV0dG9uPgogICAgICA8L2Rpdj48L3RkPgogICAgPC90cj5gOwogIH0pLmpv"
        "aW4oJycpOwp9CmZ1bmN0aW9uIGZpbHRlckMoKXtjb25zdCBxPWRvY3VtZW50LmdldEVsZW1lbnRC"
        "eUlkKCdjc3JjaCcpLnZhbHVlLnRvTG93ZXJDYXNlKCk7cmVuZGVyQ2xpZW50cyhhbGxDbGllbnRz"
        "LmZpbHRlcihjPT5jLnVzZXJuYW1lLnRvTG93ZXJDYXNlKCkuaW5jbHVkZXMocSl8fGMudHVubmVs"
        "X3R5cGUuaW5jbHVkZXMocSkpKTt9CmZ1bmN0aW9uIGdlblVVSUR2NCgpewogIHJldHVybiAneHh4"
        "eHh4eHgteHh4eC00eHh4LXl4eHgteHh4eHh4eHh4eHh4Jy5yZXBsYWNlKC9beHldL2csYz0+ewog"
        "ICAgY29uc3Qgcj1NYXRoLnJhbmRvbSgpKjE2fDAsdj1jPT09J3gnP3I6KHImMHgzfDB4OCk7cmV0"
        "dXJuIHYudG9TdHJpbmcoMTYpOwogIH0pOwp9CmZ1bmN0aW9uIG9wZW5FQyhpZCx1LHQseCxhLG4s"
        "ZGwsdXVpZCl7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VjaWQnKS52YWx1ZT1pZDsKICBk"
        "b2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWN1JykudmFsdWU9Jyc7ICAgICAgZG9jdW1lbnQuZ2V0"
        "RWxlbWVudEJ5SWQoJ2VjdScpLnBsYWNlaG9sZGVyPXV8fCcoaW5jaGFuZ8OpIHNpIHZpZGUpJzsK"
        "ICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWNwdycpLnZhbHVlPScnOwogIGRvY3VtZW50Lmdl"
        "dEVsZW1lbnRCeUlkKCdlY3V1aWQnKS52YWx1ZT0nJzsgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJ"
        "ZCgnZWN1dWlkJykucGxhY2Vob2xkZXI9dXVpZHx8JyhpbmNoYW5nw6kgc2kgdmlkZSknOwogIGRv"
        "Y3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY3QnKS52YWx1ZT10OwogIGRvY3VtZW50LmdldEVsZW1l"
        "bnRCeUlkKCdlY3gnKS52YWx1ZT14OwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY2EnKS52"
        "YWx1ZT1hOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY24nKS52YWx1ZT1ufHwnJzsKICBk"
        "b2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWNkbCcpLnZhbHVlPWRsfHwwOwogIG9wZW5NKCdtZWMn"
        "KTsKfQphc3luYyBmdW5jdGlvbiBzYXZlQygpewogIGNvbnN0IGlkPWRvY3VtZW50LmdldEVsZW1l"
        "bnRCeUlkKCdlY2lkJykudmFsdWU7CiAgY29uc3QgZD17CiAgICBleHBpcmVzX2F0OiAgIGRvY3Vt"
        "ZW50LmdldEVsZW1lbnRCeUlkKCdlY3gnKS52YWx1ZSwKICAgIGlzX2FjdGl2ZTogICAgcGFyc2VJ"
        "bnQoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VjYScpLnZhbHVlKSwKICAgIG5vdGU6ICAgICAg"
        "ICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VjbicpLnZhbHVlLAogICAgZGF0YV9saW1pdF9n"
        "YjpwYXJzZUZsb2F0KGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY2RsJykudmFsdWUpfHwwCiAg"
        "fTsKICBjb25zdCB1ICAgPWRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlY3UnKS52YWx1ZS50cmlt"
        "KCk7ICAgIGlmKHUpICAgIGQudXNlcm5hbWU9dTsKICBjb25zdCBwdyAgPWRvY3VtZW50LmdldEVs"
        "ZW1lbnRCeUlkKCdlY3B3JykudmFsdWUudHJpbSgpOyAgIGlmKHB3KSAgIGQucGFzc3dvcmQ9cHc7"
        "CiAgY29uc3QgdXVpZD1kb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWN1dWlkJykudmFsdWUudHJp"
        "bSgpOyBpZih1dWlkKSBkLnV1aWQ9dXVpZDsKICB0cnl7CiAgICBjb25zdCByPWF3YWl0IEFQSS5w"
        "dXQoYC9hcGkvcmVzZWxsZXIvY2xpZW50cy8ke2lkfWAsZCk7CiAgICBUb2FzdC5zKHIudHVubmVs"
        "Q2hhbmdlZD8n4pyTIENsaWVudCArIHR1bm5lbCByZWNyw6nDqSc6J+KckyBDbGllbnQgbWlzIMOg"
        "IGpvdXInKTsKICAgIGNsb3NlTSgnbWVjJyk7CiAgICBsb2FkQ2xpZW50cygpOwogICAgbG9hZERh"
        "c2goKTsKICB9Y2F0Y2goZSl7VG9hc3QuZShlLm1lc3NhZ2UpO30KfQphc3luYyBmdW5jdGlvbiBk"
        "ZWxDKGlkLHUpewogIGlmKCFjb25maXJtKGBTdXBwcmltZXIgIiR7dX0iIGV0IHLDqXZvcXVlciBz"
        "ZXMgYWNjw6hzIHR1bm5lbCA/YCkpcmV0dXJuOwogIHRyeXsKICAgIGF3YWl0IEFQSS5kZWwoYC9h"
        "cGkvcmVzZWxsZXIvY2xpZW50cy8ke2lkfWApOwogICAgVG9hc3QucyhgIiR7dX0iIHN1cHByaW3D"
        "qWApOwogICAgbG9hZENsaWVudHMoKTsKICAgIGxvYWREYXNoKCk7CiAgfWNhdGNoKGUpe1RvYXN0"
        "LmUoZS5tZXNzYWdlKTt9Cn0KPC9zY3JpcHQ+CjwvYm9keT4KPC9odG1sPgo="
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
        "eJytV9ty20YSfedXdGAqJCJBkJyss6EMlxybiVWRbJVIVWWLYlhDYChOhFswAG2HZipP+YCt/YB9"
        "XH0H/yRfsqcHF5KxU0lVogcKmMvp7tNXPPjInarYnQo9bz0g76/84f43Z1+/uLimy6cv++e0eEi/"
        "/vwfepaEofRzSYHUpHORK52rHwq8BJLyTMyUT93B4IX9N8i/zFTsq1RSj5KYMpGmSQbJoaTn/fPh"
        "UwoK8pMozWWRUSozDVVEnEOrxL9b31MgYg0UV+a+e6du51HhFhrH3Mf87wl1/bmIUurgLejYByRz"
        "mDoAvG5gNcWzXEyxBKBpVuT6kM5/u086gdRMRkrT+r90xD+ABilYDNb3kcgycSvJxSvWs1sJMGaL"
        "gQ8oSGKfisY+7KSFKoFnQuVsWZCB7/X9TMUqVwsZScgLBbSIdcJYHbEQRoVpkuQkCkpFLENWlaL1"
        "fS4qG0nqnPwiKkK4bXZAMxVKZ4s4mQNsFhZ6zuxt1MiTIofRTMxPnx5poGdUEupoPXfgdf9OZgek"
        "QiOBDQKQnwAmY1XFQvoUdsQMwTFnJnKZRSoWIXUn7Ar+CSbTtxBiH7Ye4C4UNyaA2ihiEio+ZbxI"
        "FHULDZQJRx8uUD8262/ZBI5KExwDoHTz9X24vveTVEn4d3B9sXOTvA0Z0LbIGMDbYezwL0exSZ7J"
        "9dW5Z52eNi+np1Zr0H921R/y8lX/8tXVcFIu8Nb1oH81+ersvO9Z70XvYQhvWa2L/vDp5PnZ1QdO"
        "WC3DQLW7EJkbqml9gh0GW+PcHBwOPKvdDQSyqrO/9y9nL3L2Atp70du76O0NOrbVakV3gcrISclq"
        "N7BY1jIOSh67Ni1bRGHiw6GZ1Cle+J/X7vpFFpKjyXEi8cbJVSTp+Iicb+ny1WAIwGVDyMoVqXIz"
        "yRngchlBqFh0Aygi5wVZz5BiCCVn+DaVPUKmhMqH35LY/R7Zt33yjVOiOFr6mcx71F6WxK6aUwFE"
        "H1v08IkbyIUbF2Fo07t3qF6FxAHkaELWqL0cDlZj+vWXfwOB7ek5cWIMQ9bJlYWToxGAeMVCkNAn"
        "HSu5s3qM0vmExuPWqsWRrJC7yO6y1vgIR28hQq5YVYKFdY4GHRxjB1IXeiMcaaFQJbQiMQXbud2K"
        "ZC4mMyXDYIfzGXxYh4PLhpkjWHxYKenMoOfMgk5sJsCLLKYj7N2CKnL6ZH3XXppLK88qj25xQ+9o"
        "LkVAzjGe/CIHfx4gHzpsoF+2gwnCqtKpEteEMMRupDY6s9e8ztIyEWT1Rh0onencO6a50BMEpPBY"
        "wUD6oQCBjqDL/svnk2sPUsqnQf85Xlo49HqOOkZnXw28zrsOBLGumWEyFoi4CTyUn6AqGedDvR+h"
        "Xr3L2n38MVfSXMXG/bWGaZbkCaMExOwTeqoMVVweMZsI8I1HdjDNtl3Js9rmFTFCFmiq+NiRyFJ+"
        "H413K7BRuREA7Cf6bnTkfDHeb1d+NSBH5hwrXD3W7l82ybty28safHUIjSZ83EQHmDBX293Hf+bK"
        "llIlxPtKVZps8RrIEM5td7slt07Jrl1iYdXs02O0UdtmhcrzFcQDGibF9wk3XiRNlGSK8wXeN4W8"
        "KeJoz3B87bGyO6zvJXUlElGYUUUXvr/+n65QtSzCsq36ykEP0Umh0TEwzcTEfQcS4ETkMN5LBdED"
        "zRBEIbr9TqM5NJhlkO573S1P2ieb2K13Astu7ZqOUlLb3gRJpWaRhomoOiXCCY02hlm6MbBszUxH"
        "qNiY7tnLy+shrMsWqDg2zxqvY4bA5VfXQ+wdVsgfmhS4ahlab8Nkys26SPcZwKYTnscgphnJwGsD"
        "ncIJFSpTZ7pufTGoRpO69VZCPYwYOSTUc8FhlTptUxTIkT+AEhOeXDf2PevAMieqt+WNVXN8Y/Vu"
        "rK1gvbEOsLlFGw4cYanWtllsLw37q1WJXFajo5NNOTo267vNYYRB1+HSO6bGy7Tfblzpot199s9/"
        "fP4I/rz4EgMn28wdiUle2SwKPpT0eKdgtmrDOuNVp9WUTNNxkzujCAYWsFPrZgg6pvEJ5XMZ1xWg"
        "as+ALltkmY0GgkuDDLX8HZPG9LTw4f1qnMcK6zRTjeAK5wNyS1UnqiQxyfBIyBm45KMy9Een45XV"
        "VONaOiaBOjFG7YnCEXryXgWqAMz+pghVOP48SgJ69OjRn7y22+Ga5l865I/o6ZsxtIxkpP08KTAw"
        "89dRXXK0mc2RdmVScjPP8MjXKirRO3eRMSxuPq4q5qsPMP6ewjAgqmzZTOzSpur7gqsbEKzthvwB"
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
        q = "SELECT id,reseller_id FROM clients WHERE username='%s';" % user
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
        q = "UPDATE clients SET %s WHERE username='%s';" % (','.join(sets), user)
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
    record_deleted_user_usage(user)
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

def _reseller_user_names(rid):
    if not USERDIR.exists(): return []
    return [f.name for f in USERDIR.iterdir() if f.is_file() and _meta_get(f.name, "reseller") == str(rid)]

def reseller_quota_allows(rid, user, new_quota):
    if new_quota is None or float(new_quota) <= 0:
        return True
    r = reseller_get(rid)
    if not r:
        return False
    total = 0.0
    for u in _reseller_user_names(rid):
        if u == user:
            q = float(new_quota)
        else:
            q = float(_meta_get(u, "quota") or "0")
        if q > 0:
            total += q
    if user is None:
        # For a new user, add its quota to the existing total
        total += float(new_quota)
    return total <= r["data_quota_gb"] + 1e-9

def set_user_quota(user, quota):
    if not (USERDIR/user).exists(): return False
    init_reseller_db()
    rid = _meta_get(user, "reseller")
    conn = sqlite3.connect(str(RESELLER_DB))
    conn.execute("BEGIN IMMEDIATE")
    try:
        if rid:
            try:
                q = float(quota) if quota not in (None, "", "0") else 0.0
            except (TypeError, ValueError):
                conn.rollback(); return False
            if not reseller_quota_allows(int(rid), user, q):
                conn.rollback(); return False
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
        conn.commit()
    except:
        conn.rollback(); raise
    finally:
        conn.close()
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
        "hcr": Path(DTUNNEL_INSTALL_DIR).exists(),
        "bhttp": Path(DTUNNEL_INSTALL_DIR).exists(),
        "xhttp": Path(DTUNNEL_INSTALL_DIR).exists(),
        "dtun": Path(DTUNNEL_INSTALL_DIR).exists(),
        "bot":Path("/usr/local/bin/kighmu").exists() and sh("systemctl is-active kighmu-bot 2>/dev/null")=="active"}
    pl=["SSH / DROPBEAR","WS-EPRO (SSH-WS)","SSL / TLS","XRAY (VMESS/VLESS/TROJAN)","V2RAY-DNS (VLESS+TROJAN)",
        "BADVPN (UDPGW)","UDP CUSTOM","SLOWDNS","HYSTERIA","ZIVPN","OpenVPN","HCR CUSTOM","BHTTP (WS)","SSH XHTTP","VPN DTUNNEL",
        "INSTALL ALL MISSING","UNINSTALL ALL ACTIVE","TELEGRAM BOT"]
    pw=max(len(l) for l in pl)
    def pil(i,l,s,w):
        sc=f"{C['GREEN']}[ON]{C['RST']} " if s else f"{C['RED']}[OFF]{C['RST']}"
        ac=f"{C['YELLOW']}⇨{C['RST']} {C['RED']}[ Uninstall ]{C['RST']}" if s else f"{C['YELLOW']}⇨{C['RST']} {C['GREEN']}[ Install ]{C['RST']}"
        return f" {C['GREEN']}[{i}]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{l:<{pw}}{C['RST']}  {sc}   {ac}"
    L=[];push_header(L,"full",f" {C['YELLOW']}○{C['RST']} {C['WHITE']}MENU :{C['RST']} {C['WHITE']}PROTOCOL INSTALLER{C['RST']}")
    sv=list(st.values())
    L+=[pil(f"{i+1:02d}",pl[i],sv[i] if i<len(sv) else False,pw) for i in range(15)]
    L+=["%SEP%",f" {C['GREEN']}[16]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}{pl[15]}{C['RST']}",
        f" {C['GREEN']}[17]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['WHITE']}{pl[16]:<{pw}}{C['RST']}  {C['RED']}[!]{C['RST']}"]
    haproxy_st = f"{C['GREEN']}[ON]{C['RST']}" if _svc_ready("haproxy") else f"{C['RED']}[OFF]{C['RST']}"
    bst = st["bot"]
    L+=[f" {C['GREEN']}[18]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['GREEN']}INSTALL TELEGRAM BOT{C['RST']}",
        f" {C['GREEN']}[19]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['RED']}UNINSTALL TELEGRAM BOT{C['RST']}" + (f"  {C['GREEN']}[ON]{C['RST']}" if bst else f"  {C['RED']}[OFF]{C['RST']}"),
        f" {C['GREEN']}[20]{C['RST']} {C['YELLOW']}⇨{C['RST']} {C['CYAN']}PANEL WEB{C['RST']}" + (f"  {C['GREEN']}[ON]{C['RST']}" if panel_web_installed() else f"  {C['RED']}[OFF]{C['RST']}"),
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
        elif CH in ("12",): proto_action("HCR CUSTOM (8180)", install_dtunnel_tunnels, uninstall_dtunnel_tunnels)
        elif CH in ("13",): proto_action("BHTTP (WS) (81)", install_dtunnel_tunnels, uninstall_dtunnel_tunnels)
        elif CH in ("14",): proto_action("SSH XHTTP (990, TLS)", install_dtunnel_tunnels, uninstall_dtunnel_tunnels)
        elif CH in ("15",): proto_action("VPN DTUNNEL (7443)", install_dtunnel_tunnels, uninstall_dtunnel_tunnels)
        elif CH in ("16","17"): (install_all_missing if CH=="16" else uninstall_all_active)();press_enter()
        elif CH=="18": install_telegram_bot()
        elif CH=="19":
            print(f" {C['YELLOW']}⚠{C['RST']} {C['WHITE']}Cette action va supprimer :{C['RST']}")
            print(f" {C['GRAY']}  • Le service kighmu-bot{C['RST']}")
            print(f" {C['GRAY']}  • Le binaire et la config (token Telegram){C['RST']}")
            print(f" {C['GRAY']}  • Les crontabs et le package python-telegram-bot{C['RST']}")
            if input(f" {C['RED']}► Tapez 'yes' pour confirmer :{C['RST']} ").strip().lower() == "yes":
                uninstall_telegram_bot()
        elif CH=="20": menu_panel_web()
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
        f" {C['YELLOW']}○{C['RST']} {C['WHITE']}SSH SERVER TUNNELS{C['RST']}",
        f"   {C['YELLOW']}[1] HCR CUSTOM ........{C['RST']}",f"%FREE%   Port 8180","",
        f"   {C['YELLOW']}[2] BHTTP (WS) .........{C['RST']}",f"%FREE%   Port 81","",
        f"   {C['YELLOW']}[3] VPN DTUNNEL .......{C['RST']}",f"%FREE%   Port 7443","",
        f"   {C['YELLOW']}[4] SSH XHTTP (TLS) ....{C['RST']}",f"%FREE%   Port 990","",
        "%SEP%",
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
        cur = cr.rstrip("\n")
        newcr = (cur + "\n" if cur else "") + "@reboot test -x /usr/local/bin/kighmu-bot && /usr/bin/python3 /usr/local/bin/kighmu-bot --watchdog >/dev/null 2>&1 || true\n"
        subprocess.run(["crontab", "-"], input=newcr, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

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
    conn.execute("""CREATE TABLE IF NOT EXISTS reseller_anchor (
        telegram_id INTEGER PRIMARY KEY,
        max_users INTEGER NOT NULL,
        data_quota_gb REAL NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS reseller_usage (
        rid INTEGER PRIMARY KEY,
        total_bytes REAL NOT NULL DEFAULT 0.0
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS deleted_users (
        user TEXT PRIMARY KEY
    )""")
    conn.execute("INSERT OR IGNORE INTO reseller_anchor (telegram_id,max_users,data_quota_gb) SELECT telegram_id,max_users,data_quota_gb FROM resellers")
    for r in conn.execute("SELECT id FROM resellers").fetchall():
        if not conn.execute("SELECT 1 FROM reseller_usage WHERE rid=?", (r[0],)).fetchone():
            used = reseller_data_used(r[0])
            conn.execute("INSERT INTO reseller_usage (rid,total_bytes) VALUES (?,?)", (r[0], used))
    conn.commit(); conn.close()

def get_reseller_anchor(tg_id):
    init_reseller_db()
    conn = sqlite3.connect(str(RESELLER_DB)); conn.row_factory = sqlite3.Row
    r = conn.execute("SELECT max_users,data_quota_gb FROM reseller_anchor WHERE telegram_id=?", (tg_id,)).fetchone()
    conn.close()
    return dict(r) if r else None

def record_deleted_user_usage(user):
    rid = _meta_get(user, "reseller")
    if not rid:
        return
    used = _user_used_bytes(user)
    if used:
        init_reseller_db()
        conn = sqlite3.connect(str(RESELLER_DB))
        conn.execute("INSERT OR IGNORE INTO deleted_users (user) VALUES (?)", (user,))
        conn.execute("""INSERT INTO reseller_usage (rid,total_bytes) VALUES (?,?)
                        ON CONFLICT(rid) DO UPDATE SET total_bytes=total_bytes+excluded.total_bytes""", (int(rid), used))
        conn.commit(); conn.close()

def reseller_add(name, tg_id, token, exp, max_u, quota, tunnels, access_code=""):
    init_reseller_db()
    anc = get_reseller_anchor(tg_id)
    if anc is not None:
        max_u = anc["max_users"]
        quota = anc["data_quota_gb"]
    conn = sqlite3.connect(str(RESELLER_DB))
    c = conn.cursor()
    c.execute("INSERT INTO resellers (client_name,telegram_id,bot_token,expires_at,max_users,data_quota_gb,tunnels,access_code) VALUES (?,?,?,?,?,?,?,?)",
              (name, tg_id, token, exp, max_u, quota, json.dumps(tunnels), access_code))
    rid = c.lastrowid; conn.commit(); conn.close()
    return rid

def reseller_get(rid):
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
    r = conn.execute("SELECT telegram_id,max_users,data_quota_gb FROM resellers WHERE id=?", (rid,)).fetchone()
    if r:
        conn.execute("INSERT OR REPLACE INTO reseller_anchor (telegram_id,max_users,data_quota_gb) VALUES (?,?,?)",
                      (r[0], r[1], r[2]))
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
def svc_active_bot(n):return subprocess.run(["systemctl", "is-active", n], capture_output=True, text=True).stdout.strip()=="active"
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
        "*SSH SERVER TUNNELS*\n\n1" + chr(0xFE0F) + chr(0x20E3) + " HCR CUSTOM : 8180\n2" + chr(0xFE0F) + chr(0x20E3) + " BHTTP (WS) : 81\n3" + chr(0xFE0F) + chr(0x20E3) + " VPN DTUNNEL : 7443\n4" + chr(0xFE0F) + chr(0x20E3) + " SSH XHTTP (TLS) : 990\n\n"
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
            r=reseller_get(rid)
            if not r:await reply_cls(update,ctx,"❌ Reseller not found." ,reply_markup=back_kb("resellers"));return
            floor=max(r["max_users"], reseller_user_count(rid))
            if int(text)<floor:await reply_cls(update,ctx,f"❌ max users cannot be reduced below `{floor}` (current limit and/or account count).",reply_markup=back_kb("resellers"));return
            conn=sqlite3.connect(str(RESELLER_DB))
            conn.execute("UPDATE resellers SET max_users=? WHERE id=?",(int(text),rid))
            conn.commit();conn.close()
            r=reseller_get(rid);await reply_cls(update,ctx,f"✅ `{r['client_name']}` max users → `{text}`",reply_markup=back_kb("resellers"));ctx.user_data.clear()
        elif step=="edit_quota":
            if not re.match(r'^[0-9]+\.?[0-9]*$',text):await reply_cls(update,ctx,"❌ Invalid number:");return
            rid=ctx.user_data.get("edit_rid",0);init_reseller_db()
            r=reseller_get(rid)
            if not r:await reply_cls(update,ctx,"❌ Reseller not found." ,reply_markup=back_kb("resellers"));return
            used_gb=reseller_data_used(rid)/(1024**3)
            floor=max(r["data_quota_gb"], used_gb)
            try:
                hconn=sqlite3.connect(str(RESELLER_DB))
                hrow=hconn.execute("SELECT total_bytes FROM reseller_usage WHERE rid=?", (rid,)).fetchone()
                hconn.close()
                if hrow:
                    floor=max(floor, hrow[0]/(1024**3))
            except: pass
            if float(text)<floor:await reply_cls(update,ctx,f"❌ data quota cannot be reduced below `{floor:.2f} GB`.",reply_markup=back_kb("resellers"));return
            conn=sqlite3.connect(str(RESELLER_DB))
            conn.execute("UPDATE resellers SET data_quota_gb=? WHERE id=?",(float(text),rid))
            conn.commit();conn.close()
            r=reseller_get(rid);await reply_cls(update,ctx,f"✅ `{r['client_name']}` quota → `{text} GB`",reply_markup=back_kb("resellers"));ctx.user_data.clear()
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

def create_reseller_user_transaction(rid, rp, user, days, pwd, limit, quota):
    conn = sqlite3.connect(str(RESELLER_DB))
    conn.execute("BEGIN IMMEDIATE")
    try:
        r = reseller_get(rid)
        if not r:
            conn.rollback(); return False
        uc = reseller_user_count(rid)
        if uc >= r["max_users"]:
            conn.rollback(); return False
        if quota and not reseller_quota_allows(rid, None, float(quota)):
            conn.rollback(); return False
        rc = create_user(rp, user, int(days), pwd, limit, quota)
        if rc != 0:
            conn.rollback(); return False
        conn.commit()
        return True
    except Exception:
        conn.rollback(); raise
    finally:
        conn.close()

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
        if not create_reseller_user_transaction(rid, rp, user, int(days), pwd, "1", quota):
            await update.message.reply_text("❌ Cannot create user due to quota or user limit.",reply_markup=back_kb("users"),parse_mode="Markdown")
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



