"""Coffre de mots de passe chiffré (AES-256-GCM, clé dérivée par scrypt)."""
import base64
import hashlib
import json
import os
import re
import secrets
import string
import urllib.request

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .utils import APP_DIR

PATH = os.path.join(APP_DIR, "vault.bin")
COMMON = {"123456", "password", "12345678", "qwerty", "azerty", "111111", "123456789", "motdepasse",
          "abc123", "000000", "iloveyou", "admin", "welcome", "letmein", "azerty123", "password1"}


def _b64(b):
    return base64.b64encode(b).decode()


def _kdf(master, salt):
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(master.encode())


class Vault:
    def __init__(self, path=PATH):
        self.path, self.entries, self._key, self._salt = path, [], None, None

    def exists(self):
        return os.path.exists(self.path)

    @property
    def unlocked(self):
        return self._key is not None

    def create(self, master):
        self._salt, self.entries = os.urandom(16), []
        self._key = _kdf(master, self._salt)
        self.save()

    def unlock(self, master):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            salt = base64.b64decode(d["salt"])
            key = _kdf(master, salt)
            data = AESGCM(key).decrypt(base64.b64decode(d["nonce"]), base64.b64decode(d["data"]), None)
            self.entries, self._salt, self._key = json.loads(data), salt, key
            return True
        except (InvalidTag, ValueError, KeyError, OSError):
            return False

    def lock(self):
        self._key, self.entries = None, []

    def save(self):
        nonce = os.urandom(12)
        blob = AESGCM(self._key).encrypt(nonce, json.dumps(self.entries).encode(), None)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"v": 1, "salt": _b64(self._salt), "nonce": _b64(nonce), "data": _b64(blob)}, f)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def add(self, site, user, password, note=""):
        self.entries.append({"site": site, "user": user, "password": password, "note": note})
        self.save()

    def delete(self, index):
        if 0 <= index < len(self.entries):
            del self.entries[index]
            self.save()


def generate_password(length=20):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(max(12, length)))
        if (re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw) and re.search(r"\d", pw)
                and re.search(r"[^\w]", pw)):
            return pw


def strength(pw):
    """Retourne (score 0-4, libellé)."""
    if pw.lower() in COMMON or len(pw) < 8:
        return 0, "Très faible"
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w]"))
    score = classes + (1 if len(pw) >= 12 else 0) + (1 if len(pw) >= 16 else 0) - 1
    if re.search(r"(.)\1{3,}|0123|1234|abcd|azer|qwer", pw.lower()):
        score -= 1
    score = max(0, min(4, score))
    return score, ["Très faible", "Faible", "Moyen", "Fort", "Très fort"][score]


def hibp_count(pw):
    """Nombre de fuites connues (k-anonymat : seuls 5 caractères du hash SHA-1 quittent le PC). None si hors ligne."""
    sha = hashlib.sha1(pw.encode()).hexdigest().upper()  # noqa: S324 - exigé par l'API HIBP
    try:
        req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{sha[:5]}",
                                     headers={"User-Agent": "SentinelPC"})
        with urllib.request.urlopen(req, timeout=8) as r:
            for line in r.read().decode().splitlines():
                h, _, n = line.partition(":")
                if h == sha[5:]:
                    return int(n)
        return 0
    except Exception:  # noqa: BLE001
        return None


def audit(entries):
    weak = [e["site"] for e in entries if strength(e["password"])[0] <= 1]
    seen, reused = {}, set()
    for e in entries:
        seen.setdefault(e["password"], []).append(e["site"])
    for sites in seen.values():
        if len(sites) > 1:
            reused.update(sites)
    return {"weak": weak, "reused": sorted(reused)}
