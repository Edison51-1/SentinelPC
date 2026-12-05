"""Appareils connectés au réseau local (détection d'intrus sur le Wi-Fi)."""
import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor

import psutil

from .utils import IS_LINUX, IS_WIN, has, run


def local_network():
    for name, addrs in psutil.net_if_addrs().items():
        if name.startswith(("lo", "docker", "veth", "br-", "virbr", "tun", "tap")):
            continue
        for a in addrs:
            if a.family == socket.AF_INET and a.netmask and not a.address.startswith(("127.", "169.254.")):
                net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                if net.is_private:
                    if net.prefixlen < 24:
                        net = ipaddress.ip_network(f"{a.address}/24", strict=False)
                    return a.address, net
    return None, None


def _ping(ip):
    cmd = ["ping", "-n", "1", "-w", "700", ip] if IS_WIN else ["ping", "-c", "1", "-W", "1", ip]
    return run(cmd, timeout=4)[0] == 0


def _arp_table():
    pairs = []
    if IS_LINUX and has("ip"):
        _, out = run(["ip", "neigh"])
        pairs = re.findall(r"^(\d+\.\d+\.\d+\.\d+)\s.*lladdr\s+([0-9a-f:]{17})", out, re.M | re.I)
    else:
        _, out = run(["arp", "-a"])
        pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:[-:][0-9a-f]{2}){5})", out, re.I)
    return {ip: mac.lower().replace("-", ":") for ip, mac in pairs}


def _name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def scan_devices(known=()):
    me, net = local_network()
    if not net:
        return [], "Aucun réseau local détecté"
    hosts = [str(h) for h in net.hosts()]
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(_ping, hosts))
    arp = _arp_table()
    alive = [ip for ip in hosts if ip in arp]
    with ThreadPoolExecutor(32) as ex:
        names = dict(zip(alive, ex.map(_name, alive)))
    known = {k.lower() for k in known}
    rows = [{"ip": ip, "mac": arp[ip], "host": names.get(ip, ""), "me": False, "known": arp[ip] in known}
            for ip in alive]
    rows.insert(0, {"ip": me, "mac": "", "host": "Ce PC", "me": True, "known": True})
    return rows, f"Réseau {net}"
