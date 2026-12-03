"""Confidentialité : blocage de domaines de pistage/télémétrie via le fichier hosts."""
import os
import re
import shutil

from .utils import APP_DIR, IS_WIN, is_admin

HOSTS = r"C:\Windows\System32\drivers\etc\hosts" if IS_WIN else "/etc/hosts"
BEGIN, END = "# >>> SentinelPC tracking block", "# <<< SentinelPC tracking block"
DOMAINS = [
    "www.google-analytics.com", "ssl.google-analytics.com", "stats.g.doubleclick.net",
    "googleads.g.doubleclick.net", "pagead2.googlesyndication.com", "www.googletagservices.com",
    "static.hotjar.com", "script.hotjar.com", "sb.scorecardresearch.com",
    "vortex.data.microsoft.com", "vortex-win.data.microsoft.com", "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com", "oca.telemetry.microsoft.com", "settings-win.data.microsoft.com",
]


def _read():
    with open(HOSTS, encoding="utf-8", errors="replace") as f:
        return f.read()


def tracking_enabled():
    try:
        return BEGIN in _read()
    except OSError:
        return False


def set_tracking_block(enable):
    if not is_admin():
        return False, "droits administrateur requis"
    try:
        bak = os.path.join(APP_DIR, "hosts.bak")
        if not os.path.exists(bak):
            shutil.copy2(HOSTS, bak)
        text = re.sub(rf"\n?{re.escape(BEGIN)}.*?{re.escape(END)}\n?", "\n", _read(), flags=re.S)
        text = text.rstrip("\n") + "\n"
        if enable:
            block = "\n".join([BEGIN] + [f"0.0.0.0 {d}" for d in DOMAINS] + [END])
            text += "\n" + block + "\n"
        with open(HOSTS, "w", encoding="utf-8") as f:
            f.write(text)
        return True, f"{len(DOMAINS)} domaines de pistage bloqués" if enable else "blocage retiré"
    except OSError as e:
        return False, str(e)
