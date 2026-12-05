"""Intégrité des fichiers critiques : détecte toute modification suspecte (persistance, hosts, clés SSH...)."""
import hashlib
import json
import os

from .audit import real_home
from .utils import APP_DIR, IS_WIN

BASELINE = os.path.join(APP_DIR, "integrity.json")


def _targets():
    files, dirs = [], []
    if IS_WIN:
        files += [r"C:\Windows\System32\drivers\etc\hosts"]
        dirs += [os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
                 r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"]
    else:
        h = real_home()
        files += ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/hosts", "/etc/crontab",
                  "/etc/ssh/sshd_config", "/etc/ld.so.preload", os.path.join(h, ".ssh", "authorized_keys"),
                  os.path.join(h, ".bashrc"), os.path.join(h, ".profile"), os.path.join(h, ".zshrc")]
        dirs += ["/etc/cron.d", "/etc/sudoers.d", "/etc/systemd/system", os.path.join(h, ".config", "autostart")]
    return files, dirs


def _hash(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def snapshot(extra_dirs=()):
    files, dirs = _targets()
    snap, count = {}, 0
    for p in files:
        if os.path.isfile(p):
            d = _hash(p)
            if d:
                snap[p] = d
    for d in list(dirs) + list(extra_dirs):
        if not d or not os.path.isdir(d):
            continue
        for root, _sub, names in os.walk(d, followlinks=False):
            for n in names:
                p = os.path.join(root, n)
                try:
                    if os.path.islink(p) or os.path.getsize(p) > 20 * 1024 * 1024:
                        continue
                except OSError:
                    continue
                dig = _hash(p)
                if dig:
                    snap[p] = dig
                    count += 1
                if count > 5000:
                    return snap
    return snap


def save_baseline(snap):
    with open(BASELINE, "w", encoding="utf-8") as f:
        json.dump(snap, f)


def load_baseline():
    try:
        with open(BASELINE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def create_baseline(extra_dirs=()):
    snap = snapshot(extra_dirs)
    save_baseline(snap)
    return len(snap)


def check(extra_dirs=()):
    old = load_baseline()
    if old is None:
        return None
    new = snapshot(extra_dirs)
    return {"modified": sorted(p for p in new if p in old and new[p] != old[p]),
            "added": sorted(p for p in new if p not in old),
            "removed": sorted(p for p in old if p not in new)}
