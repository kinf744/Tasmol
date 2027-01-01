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
