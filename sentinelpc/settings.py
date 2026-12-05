"""Paramètres de l'application (fichier JSON dans ~/.sentinelpc)."""
import json
import os
import threading

from .utils import APP_DIR

DEFAULTS = {
    "auto_protect": True,        # protection automatique dès la connexion à Internet
    "auto_close_ports": True,    # bloquer automatiquement les ports à risque
    "secure_dns": True,          # DNS chiffré (DoT/DoH)
    "block_malicious": True,     # DNS filtrant (Quad9) qui bloque les domaines malveillants
    "block_tracking": False,     # blocage de domaines de pistage/télémétrie via le fichier hosts
    "clear_traces": False,       # nettoyer les temporaires à la fermeture
    "lock_minutes": 5,           # verrouillage auto du coffre
    "scan_interval": "daily",    # manual | daily | weekly
    "scan_on_start": True,
    "life_alert": 20,            # alerte si durée de vie < x %
    "theme": "dark",
    "start_with_system": False,
    "notifications": True,
    "allowed_ports": [],         # ports que l'utilisateur autorise
    "blocked_ports": [],         # "tcp/23" : règles posées par Sentinel PC
    "auto_block_bruteforce": True,  # bloquer les IP qui tentent de forcer une connexion
    "brute_threshold": 8,
    "watch_new_ports": True,         # alerte si un nouveau port s'ouvre
    "blocked_ips": [],
    "known_devices": [],            # adresses MAC des appareils déjà vus sur le réseau
    "watch_dirs": [],               # dossiers surveillés (intégrité)
    "last_scan": 0,
}


class Settings:
    def __init__(self, path=None):
        self.path = path or os.path.join(APP_DIR, "settings.json")
        self._d = dict(DEFAULTS)
        self._lock = threading.RLock()
        self.load()

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            for k, v in data.items():
                if k in DEFAULTS:
                    self._d[k] = v
        except (OSError, ValueError):
            pass

    def save(self):
        with self._lock:
            try:
                with open(self.path, "w", encoding="utf-8") as f:
                    json.dump(self._d, f, indent=2, ensure_ascii=False)
            except OSError:
                pass

    def get(self, key):
        with self._lock:
            return self._d.get(key, DEFAULTS.get(key))

    def set(self, key, value):
        with self._lock:
            self._d[key] = value
        self.save()

    def allowed_ports(self):
        out = set()
        for p in self.get("allowed_ports") or []:
            try:
                out.add(int(p))
            except (TypeError, ValueError):
                pass
        return out

    def blocked_set(self):
        out = set()
        for s in self.get("blocked_ports") or []:
            try:
                proto, port = s.split("/")
                out.add((proto, int(port)))
            except ValueError:
                pass
        return out

    def add_blocked(self, proto, port):
        cur = set(self.get("blocked_ports") or [])
        cur.add(f"{proto}/{port}")
        self.set("blocked_ports", sorted(cur))

    def remove_blocked(self, proto, port):
        cur = set(self.get("blocked_ports") or [])
        cur.discard(f"{proto}/{port}")
        self.set("blocked_ports", sorted(cur))
