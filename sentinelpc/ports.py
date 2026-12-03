"""Analyse des ports ouverts et fermeture (via règles de pare-feu réversibles)."""
import socket

import psutil

from . import firewall

RISKY = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 69: "TFTP", 110: "POP3", 111: "RPC",
    135: "RPC Windows", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    445: "SMB", 512: "rexec", 513: "rlogin", 514: "rsh", 1433: "MS SQL", 1521: "Oracle",
    2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    5985: "WinRM", 5986: "WinRM", 6379: "Redis", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}
LOCAL = {"127.0.0.1", "::1"}
ORDER = {"high": 0, "medium": 1, "blocked": 2, "low": 3}


def _proc(pid):
    if not pid:
        return "?"
    try:
        return psutil.Process(pid).name()
    except Exception:  # noqa: BLE001
        return "?"


def _svc(port, proto):
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return ""


def scan_listening(allowed=(), blocked=()):
    allowed, blocked = set(allowed), set(blocked)
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:  # noqa: BLE001
        conns = []
    rows = {}
    for c in conns:
        if not c.laddr:
            continue
        tcp = c.type == socket.SOCK_STREAM
        if tcp and c.status != psutil.CONN_LISTEN:
            continue
        if not tcp and c.raddr:
            continue
        ip, port = c.laddr.ip, c.laddr.port
        exposed = ip not in LOCAL and not ip.startswith("127.")
        proto = "tcp" if tcp else "udp"
        key = (proto, port, c.pid)
        if key in rows:
            rows[key]["exposed"] = rows[key]["exposed"] or exposed
            continue
        rows[key] = {"proto": proto, "port": port, "addr": ip, "pid": c.pid,
                     "process": _proc(c.pid), "exposed": exposed}
    out = []
    for r in rows.values():
        r["service"] = RISKY.get(r["port"]) or _svc(r["port"], r["proto"])
        if (r["proto"], r["port"]) in blocked:
            r["risk"] = "blocked"
        elif not r["exposed"] or r["port"] in allowed:
            r["risk"] = "low"
        elif r["port"] in RISKY:
            r["risk"] = "high"
        elif r["proto"] == "tcp":
            r["risk"] = "medium"
        else:
            r["risk"] = "low"
        out.append(r)
    out.sort(key=lambda r: (ORDER[r["risk"]], r["port"]))
    return out


def close_port(settings, proto, port):
    ok, msg = firewall.block_inbound(port, proto)
    if ok:
        settings.add_blocked(proto, port)
    return ok, msg


def reopen_port(settings, proto, port):
    ok, msg = firewall.unblock_inbound(port, proto)
    if ok:
        settings.remove_blocked(proto, port)
    return ok, msg


def close_risky(settings):
    rows = scan_listening(settings.allowed_ports(), settings.blocked_set())
    targets = sorted({(r["proto"], r["port"]) for r in rows if r["risk"] == "high"})
    if not targets:
        return True, "aucun port à risque exposé"
    done, fail = [], []
    for proto, port in targets:
        ok, _ = close_port(settings, proto, port)
        (done if ok else fail).append(f"{proto}/{port}")
    msg = f"{len(done)} port(s) fermé(s) : {', '.join(done)}" if done else "aucun port fermé"
    if fail:
        msg += f" — échec : {', '.join(fail)}"
    return not fail, msg


def reopen_all(settings):
    n = 0
    for proto, port in sorted(settings.blocked_set()):
        if reopen_port(settings, proto, port)[0]:
            n += 1
    return n
