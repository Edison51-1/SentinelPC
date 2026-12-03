"""Réseau : connectivité, connexions actives, trafic, DNS chiffré, contrôle ARP."""
import os
import re
import socket
import tempfile

import psutil

from .utils import IS_LINUX, IS_WIN, has, is_admin, ps, run

SUSPECT_PORTS = {4444, 5555, 1337, 31337, 6666, 6667, 12345, 54321}
DNS_PROVIDERS = {
    "quad9": (["9.9.9.9", "149.112.112.112"], "dns.quad9.net", "https://dns.quad9.net/dns-query"),
    "cloudflare": (["1.1.1.1", "1.0.0.1"], "cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
}
RESOLVED_CONF = "/etc/systemd/resolved.conf.d/sentinelpc.conf"


def has_internet(timeout=2.0):
    for host in (("1.1.1.1", 443), ("9.9.9.9", 443), ("8.8.8.8", 53)):
        try:
            socket.create_connection(host, timeout=timeout).close()
            return True
        except OSError:
            continue
    return False


def connections():
    """Connexions TCP établies avec le processus associé et un indicateur de suspicion."""
    try:
        conns = psutil.net_connections(kind="tcp")
    except Exception:  # noqa: BLE001
        return []
    out, tmp = [], tempfile.gettempdir().lower()
    for c in conns:
        if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
            continue
        name, exe = "?", ""
        if c.pid:
            try:
                p = psutil.Process(c.pid)
                name, exe = p.name(), (p.exe() or "")
            except Exception:  # noqa: BLE001
                pass
        flags = []
        if c.raddr.port in SUSPECT_PORTS:
            flags.append(f"port {c.raddr.port} souvent utilisé par des portes dérobées")
        if exe and (exe.lower().startswith(tmp) or "/tmp/" in exe.lower()):
            flags.append("programme lancé depuis un dossier temporaire")
        out.append({"process": name, "pid": c.pid, "local": f"{c.laddr.ip}:{c.laddr.port}",
                    "remote": f"{c.raddr.ip}:{c.raddr.port}", "flag": "; ".join(flags)})
    out.sort(key=lambda r: (not r["flag"], r["process"]))
    return out


def traffic_sample():
    c = psutil.net_io_counters()
    return c.bytes_sent, c.bytes_recv


def arp_check():
    """Heuristique : une même adresse MAC pour plusieurs IP du réseau local peut indiquer un ARP spoofing."""
    if IS_LINUX and has("ip"):
        _, out = run(["ip", "neigh"])
        pairs = re.findall(r"^(\d+\.\d+\.\d+\.\d+)\s.*lladdr\s+([0-9a-f:]{17})", out, re.M | re.I)
    else:
        _, out = run(["arp", "-a"])
        pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:[-:][0-9a-f]{2}){5})", out, re.I)
    macs = {}
    for ip, mac in pairs:
        if ip.endswith(".255") or ip.startswith(("224.", "239.")):
            continue
        macs.setdefault(mac.lower().replace("-", ":"), set()).add(ip)
    dup = {m: ips for m, ips in macs.items() if len(ips) > 1}
    if dup:
        txt = "; ".join(f"{m} ↔ {', '.join(sorted(i))}" for m, i in dup.items())
        return False, f"adresse MAC partagée par plusieurs IP (possible usurpation ARP, ou routeur normal) : {txt}"
    return True, f"aucune anomalie ARP ({len(pairs)} voisins)"


def _resolved_active():
    return IS_LINUX and has("systemctl") and run(["systemctl", "is-active", "systemd-resolved"])[1].strip() == "active"


def enable_secure_dns(provider="quad9"):
    if not is_admin():
        return False, "droits administrateur requis"
    ips, host, doh = DNS_PROVIDERS.get(provider, DNS_PROVIDERS["quad9"])
    if IS_WIN:
        addr = ",".join(f"'{i}'" for i in ips)
        script = (f"Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object "
                  f"{{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ({addr}) }}; "
                  f"try {{ foreach($i in @({addr})) {{ Add-DnsClientDohServerAddress -ServerAddress $i "
                  f"-DohTemplate '{doh}' -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction Stop }} }} catch {{}}")
        rc, out = ps(script)
        return rc == 0, f"DNS {provider} appliqué (DoH si Windows 11)" if rc == 0 else out.strip()
    if _resolved_active():
        try:
            os.makedirs(os.path.dirname(RESOLVED_CONF), exist_ok=True)
            with open(RESOLVED_CONF, "w", encoding="utf-8") as f:
                f.write("[Resolve]\nDNS=" + " ".join(f"{i}#{host}" for i in ips) +
                        "\nDNSOverTLS=yes\nDNSSEC=allow-downgrade\nDomains=~.\n")
            rc, out = run(["systemctl", "restart", "systemd-resolved"])
            return rc == 0, f"DNS-over-TLS {provider} activé" if rc == 0 else out.strip()
        except OSError as e:
            return False, str(e)
    return False, "systemd-resolved inactif : DNS chiffré non appliqué"


def disable_secure_dns():
    if not is_admin():
        return False, "droits administrateur requis"
    if IS_WIN:
        rc, out = ps("Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object "
                     "{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }")
        return rc == 0, "DNS rétabli (automatique)" if rc == 0 else out.strip()
    if os.path.exists(RESOLVED_CONF):
        os.remove(RESOLVED_CONF)
        run(["systemctl", "restart", "systemd-resolved"])
        return True, "configuration DNS Sentinel retirée"
    return True, "rien à retirer"
