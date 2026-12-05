"""Pare-feu : activation et blocage de ports entrants (réversible)."""
import ipaddress

from .utils import IS_WIN, has, is_admin, ps, run

TAG = "SentinelPC"
NEED_ADMIN = (False, "droits administrateur requis")


def _backend():
    if IS_WIN:
        return "windows"
    if has("ufw"):
        return "ufw"
    if has("iptables"):
        return "iptables"
    return None


def status():
    b = _backend()
    if b == "windows":
        _, out = ps("(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $true}).Count")
        try:
            n = int(out.strip().split()[-1])
            return {"backend": b, "active": n > 0, "detail": f"{n}/3 profils actifs"}
        except (ValueError, IndexError):
            return {"backend": b, "active": None, "detail": "état inconnu"}
    if b == "ufw":
        _, out = run(["ufw", "status"])
        if "Status: active" in out:
            return {"backend": b, "active": True, "detail": "ufw actif"}
        if "inactive" in out:
            return {"backend": b, "active": False, "detail": "ufw inactif"}
        return {"backend": b, "active": None, "detail": "état inconnu (droits administrateur requis ?)"}
    if b == "iptables":
        rc, out = run(["iptables", "-S", "INPUT"])
        if rc == 0:
            return {"backend": b, "active": "-P INPUT DROP" in out, "detail": "iptables"}
        return {"backend": b, "active": None, "detail": "état inconnu"}
    return {"backend": None, "active": None, "detail": "aucun pare-feu détecté"}


def enable():
    if not is_admin():
        return NEED_ADMIN
    b = _backend()
    if b == "windows":
        rc, out = run(["netsh", "advfirewall", "set", "allprofiles", "state", "on"])
        run(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
        return rc == 0, "pare-feu activé (connexions entrantes bloquées par défaut)" if rc == 0 else out.strip()
    if b == "ufw":
        run(["ufw", "default", "deny", "incoming"])
        run(["ufw", "default", "allow", "outgoing"])
        rc, out = run(["ufw", "--force", "enable"])
        return rc == 0, "pare-feu ufw activé (entrant refusé par défaut)" if rc == 0 else out.strip()
    return False, "aucun pare-feu géré : installez ufw (sudo apt install ufw)"


def _ipt(port, proto, add):
    ok = True
    for tool in ("iptables", "ip6tables"):
        if not has(tool):
            continue
        rule = ["-p", proto, "--dport", str(port), "-m", "comment", "--comment", TAG, "-j", "DROP"]
        exists = run([tool, "-C", "INPUT", *rule])[0] == 0
        if add and not exists:
            ok &= run([tool, "-I", "INPUT", *rule])[0] == 0
        elif not add and exists:
            ok &= run([tool, "-D", "INPUT", *rule])[0] == 0
    return ok


def block_inbound(port, proto="tcp"):
    if not is_admin():
        return NEED_ADMIN
    b = _backend()
    if b == "windows":
        name = f"{TAG}_{proto}_{port}"
        rc, out = run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                       "action=block", f"protocol={proto.upper()}", f"localport={port}", "profile=any"])
        return rc == 0, out.strip()
    if b == "ufw":
        rc, out = run(["ufw", "deny", "in", f"{port}/{proto}"])
        return rc == 0, out.strip()
    if b == "iptables":
        ok = _ipt(port, proto, True)
        return ok, "règle iptables ajoutée" if ok else "échec iptables"
    return False, "aucun pare-feu géré"


def unblock_inbound(port, proto="tcp"):
    if not is_admin():
        return NEED_ADMIN
    b = _backend()
    if b == "windows":
        rc, out = run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={TAG}_{proto}_{port}"])
        return rc == 0, out.strip()
    if b == "ufw":
        rc, out = run(["ufw", "delete", "deny", f"{port}/{proto}"])
        return rc == 0, out.strip()
    if b == "iptables":
        ok = _ipt(port, proto, False)
        return ok, "règle iptables retirée" if ok else "échec iptables"
    return False, "aucun pare-feu géré"


def _valid_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_loopback or a.is_unspecified or a.is_multicast)
    except ValueError:
        return False


def _ipt_src(ip, add):
    tool = "ip6tables" if ":" in ip else "iptables"
    if not has(tool):
        return False
    rule = ["-s", ip, "-m", "comment", "--comment", TAG, "-j", "DROP"]
    exists = run([tool, "-C", "INPUT", *rule])[0] == 0
    if add and not exists:
        return run([tool, "-I", "INPUT", *rule])[0] == 0
    if not add and exists:
        return run([tool, "-D", "INPUT", *rule])[0] == 0
    return True


def block_ip(ip):
    if not _valid_ip(ip):
        return False, "adresse IP invalide"
    if not is_admin():
        return NEED_ADMIN
    b = _backend()
    if b == "windows":
        rc, out = run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={TAG}_ip_{ip}", "dir=in",
                       "action=block", f"remoteip={ip}", "profile=any"])
        return rc == 0, out.strip()
    if b == "ufw":
        rc, out = run(["ufw", "insert", "1", "deny", "from", ip])
        return rc == 0, out.strip()
    if b == "iptables":
        ok = _ipt_src(ip, True)
        return ok, "IP bloquée" if ok else "échec iptables"
    return False, "aucun pare-feu géré"


def unblock_ip(ip):
    if not _valid_ip(ip):
        return False, "adresse IP invalide"
    if not is_admin():
        return NEED_ADMIN
    b = _backend()
    if b == "windows":
        rc, out = run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={TAG}_ip_{ip}"])
        return rc == 0, out.strip()
    if b == "ufw":
        rc, out = run(["ufw", "delete", "deny", "from", ip])
        return rc == 0, out.strip()
    if b == "iptables":
        ok = _ipt_src(ip, False)
        return ok, "IP débloquée" if ok else "échec iptables"
    return False, "aucun pare-feu géré"
