"""Détection des tentatives de connexion par force brute (SSH, session locale, RDP)."""
import ipaddress
import re
from collections import Counter

from .utils import IS_LINUX, IS_WIN, has, ps, run

PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?\S+ from (\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"Invalid user \S* from (\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"authentication failure;.*rhost=(\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"Connection closed by authenticating user \S+ (\d{1,3}(?:\.\d{1,3}){3})"),
]


def _is_public_or_lan(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_loopback or a.is_unspecified or a.is_multicast)
    except ValueError:
        return False


def failed_logins(hours=1):
    """Retourne {"total": n, "by_ip": [(ip, n), ...], "source": str, "error": str}."""
    ips, source, error = [], "", ""
    if IS_LINUX:
        text = ""
        if has("journalctl"):
            rc, out = run(["journalctl", "-q", "--no-pager", "--since", f"{hours} hour ago",
                           "-u", "ssh", "-u", "sshd", "-t", "sshd", "-t", "sudo", "-t", "login"], timeout=30)
            if rc == 0:
                text, source = out, "journalctl"
        if not source:
            try:
                with open("/var/log/auth.log", encoding="utf-8", errors="replace") as f:
                    text, source = f.read()[-2_000_000:], "/var/log/auth.log"
            except OSError:
                error = "journaux illisibles (droits administrateur requis ?)"
        for line in text.splitlines():
            for pat in PATTERNS:
                m = pat.search(line)
                if m:
                    ips.append(m.group(1))
                    break
    elif IS_WIN:
        script = (f"Get-WinEvent -FilterHashtable @{{LogName='Security';Id=4625;StartTime=(Get-Date).AddHours(-{int(hours)})}} "
                  "-MaxEvents 1000 -ErrorAction SilentlyContinue | ForEach-Object { $_.Properties[19].Value }")
        rc, out = ps(script, timeout=60)
        source = "Journal de sécurité Windows"
        if rc != 0 and not out.strip():
            error = "journal illisible (droits administrateur requis ?)"
        ips = [l.strip() for l in out.splitlines() if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", l.strip())]
    ips = [i for i in ips if _is_public_or_lan(i)]
    c = Counter(ips)
    return {"total": len(ips), "by_ip": c.most_common(), "source": source, "error": error}
