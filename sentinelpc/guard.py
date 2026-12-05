"""Protection automatique : s'active dès que le PC se connecte à Internet."""
import threading
import time

import ipaddress

from . import firewall, intrusion, network, ports
from .utils import is_admin


class ProtectionGuard:
    def __init__(self, settings):
        self.s = settings
        self.events = []          # (timestamp, ok, message)
        self.online = None
        self.running = False
        self.last_activation = None
        self._thread = None
        self._watch_thread = None
        self._base_ports = None
        self._alerted = set()

    def log(self, ok, msg):
        self.events.append((time.time(), ok, msg))

    def start(self):
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self._watch_thread = threading.Thread(target=self._watch_loop, daemon=True)
        self._watch_thread.start()

    def stop(self):
        self.running = False

    def _loop(self):
        while self.running:
            on = network.has_internet()
            if on and self.online is not True:
                self.log(True, "Connexion Internet détectée : activation de la protection")
                self.activate()
            elif not on and self.online is True:
                self.log(False, "Connexion Internet perdue")
            self.online = on
            for _ in range(10):
                if not self.running:
                    return
                time.sleep(0.5)

    def _watch_loop(self):
        tick = 0
        while self.running:
            try:
                if self.s.get("watch_new_ports") and tick % 30 == 0:
                    self._watch_ports()
                if tick % 90 == 45:
                    self._watch_intrusion()
            except Exception as e:  # noqa: BLE001
                self.log(False, f"Surveillance : {e}")
            tick += 1
            time.sleep(1)

    def _watch_ports(self):
        rows = ports.scan_listening(self.s.allowed_ports(), self.s.blocked_set())
        cur = {(r["proto"], r["port"]): r for r in rows if r["exposed"]}
        if self._base_ports is None:
            self._base_ports = set(cur)
            return
        for key in set(cur) - self._base_ports:
            r = cur[key]
            self.log(False, f"Nouveau port exposé : {key[0]}/{key[1]} ({r['process']})")
            if r["risk"] == "high" and self.s.get("auto_close_ports") and is_admin():
                ok, msg = ports.close_port(self.s, key[0], key[1])
                self.log(ok, f"Port {key[0]}/{key[1]} {'bloqué' if ok else 'non bloqué : ' + msg}")
        self._base_ports |= set(cur)

    def _watch_intrusion(self):
        res = intrusion.failed_logins(1)
        thr = max(3, int(self.s.get("brute_threshold") or 8))
        blocked = set(self.s.get("blocked_ips") or [])
        for ip, n in res["by_ip"]:
            if n < thr or ip in blocked:
                continue
            if self.s.get("auto_block_bruteforce") and is_admin():
                ok, msg = firewall.block_ip(ip)
                if ok:
                    blocked.add(ip)
                    self.s.set("blocked_ips", sorted(blocked))
                self.log(ok, f"Brute force : {ip} ({n} échecs) {'bloquée' if ok else 'non bloquée : ' + msg}")
            elif ip not in self._alerted:
                self._alerted.add(ip)
                self.log(False, f"Brute force probable depuis {ip} ({n} échecs en 1 h)")

    def activate(self):
        results = []
        admin = is_admin()

        def step(name, fn):
            try:
                ok, msg = fn()
            except Exception as e:  # noqa: BLE001
                ok, msg = False, str(e)
            self.log(ok, f"{name} : {msg}")
            results.append((name, ok, msg))

        step("Pare-feu", firewall.enable)
        if self.s.get("auto_close_ports"):
            step("Ports à risque", (lambda: ports.close_risky(self.s)) if admin
                 else (lambda: (False, "droits administrateur requis")))
        if self.s.get("secure_dns"):
            provider = "quad9" if self.s.get("block_malicious") else "cloudflare"
            step("DNS chiffré", lambda: network.enable_secure_dns(provider))
        step("Réseau local (ARP)", network.arp_check)
        self.last_activation = time.time()
        return results
