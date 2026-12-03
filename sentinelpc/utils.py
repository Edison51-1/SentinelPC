"""Utilitaires communs (exécution de commandes, droits admin, formats)."""
import ctypes
import os
import shutil
import subprocess
import sys

IS_WIN = sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")
APP_DIR = os.path.join(os.path.expanduser("~"), ".sentinelpc")
os.makedirs(APP_DIR, exist_ok=True)


def is_admin():
    try:
        if IS_WIN:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def run(cmd, timeout=20):
    """Exécute une commande (liste). Retourne (code, sortie). Ne lève jamais."""
    try:
        kw = {}
        if IS_WIN:
            kw["creationflags"] = 0x08000000  # pas de fenêtre console
        env = dict(os.environ, LC_ALL="C", LANG="C")
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", env=env, **kw)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "commande introuvable"
    except subprocess.TimeoutExpired:
        return 124, "délai dépassé"
    except Exception as e:  # noqa: BLE001
        return 1, str(e)


def ps(script, timeout=30):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


def has(cmd):
    return shutil.which(cmd) is not None


def human(n):
    n = float(n)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} Po"
