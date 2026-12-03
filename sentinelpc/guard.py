"""Protection automatique : s'active dès que le PC se connecte à Internet."""
import threading
import time

from . import firewall, network, ports
from .utils import is_admin


class ProtectionGuard:
    def __init__(self, settings):
        self.s = settings
        self.events = []          # (timestamp, ok, message)
        self.online = None
        self.running = False
        self.last_activation = None
        self._thread = None

    def log(self, ok, msg):
        self.events.append((time.time(), ok, msg))

    def start(self):
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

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
