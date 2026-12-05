"""Audit de sécurité : contrôles de configuration, avec corrections sûres quand c'est possible."""
import json
import os
import re
import stat
import time

import psutil

from . import firewall
from .utils import IS_LINUX, IS_WIN, has, is_admin, ps, run


def chk(id_, title, status, detail="", fix=None, advice=""):
    return {"id": id_, "title": title, "status": status, "detail": detail, "fix": fix, "advice": advice}


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def real_home():
    """Dossier de l'utilisateur réel, même si le programme tourne en administrateur."""
    try:
        import pwd
        uid = os.environ.get("PKEXEC_UID")
        if uid:
            return pwd.getpwuid(int(uid)).pw_dir
        if os.environ.get("SUDO_USER"):
            return pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir
    except (ImportError, KeyError, ValueError):
        pass
    return os.path.expanduser("~")


# ------------------------------------------------------------ contrôles communs
def check_firewall():
    st = firewall.status()
    if st["active"]:
        return chk("firewall", "Pare-feu", "ok", st["detail"])
    if st["active"] is False:
        return chk("firewall", "Pare-feu", "bad", "Le pare-feu est désactivé", "enable_firewall",
                   "Activez-le : le bouton Corriger le fait (droits administrateur requis).")
    return chk("firewall", "Pare-feu", "unknown", st["detail"], advice="Lancez le logiciel en administrateur.")


def check_updates():
    if IS_LINUX and has("apt"):
        _, out = run(["apt", "list", "--upgradable"], timeout=45)
        lines = [l for l in out.splitlines() if "upgradable" in l]
        sec = [l for l in lines if "security" in l.lower()]
        if not lines:
            return chk("updates", "Mises à jour du système", "ok", "Aucune mise à jour en attente")
        return chk("updates", "Mises à jour du système", "bad" if len(sec) >= 5 else "warn",
                   f"{len(lines)} mises à jour en attente dont {len(sec)} de sécurité",
                   advice="sudo apt update && sudo apt full-upgrade")
    if IS_WIN:
        _, out = ps("(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1)"
                    ".InstalledOn.ToString('yyyy-MM-dd')")
        m = re.search(r"\d{4}-\d{2}-\d{2}", out)
        if m:
            days = (time.time() - time.mktime(time.strptime(m.group(0), "%Y-%m-%d"))) / 86400
            st = "bad" if days > 120 else "warn" if days > 60 else "ok"
            return chk("updates", "Mises à jour du système", st, f"Dernier correctif installé il y a {days:.0f} jours",
                       advice="Paramètres > Windows Update > Rechercher les mises à jour")
    return chk("updates", "Mises à jour du système", "unknown", "Non vérifiable ici")


def check_encryption():
    if IS_LINUX and has("lsblk"):
        _, out = run(["lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"])
        try:
            data = json.loads(out)
        except ValueError:
            return chk("encryption", "Chiffrement du disque", "unknown", "lsblk illisible")
        found = []

        def walk(nodes):
            for n in nodes:
                if n.get("type") == "crypt" or n.get("fstype") == "crypto_LUKS":
                    found.append(n["name"])
                walk(n.get("children") or [])
        walk(data.get("blockdevices", []))
        if found:
            return chk("encryption", "Chiffrement du disque", "ok", "Volume chiffré (LUKS) détecté")
        return chk("encryption", "Chiffrement du disque", "warn", "Aucun volume chiffré : données lisibles si le PC est volé",
                   advice="Activez le chiffrement LUKS à l'installation du système, ou chiffrez vos dossiers sensibles.")
    if IS_WIN:
        _, out = ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus")
        o = out.strip().lower()
        if o in ("on", "1"):
            return chk("encryption", "Chiffrement du disque", "ok", "BitLocker actif sur le disque système")
        if o in ("off", "0"):
            return chk("encryption", "Chiffrement du disque", "warn", "BitLocker désactivé",
                       advice="Panneau de configuration > Chiffrement de lecteur BitLocker")
    return chk("encryption", "Chiffrement du disque", "unknown", "Non vérifiable (droits administrateur requis ?)")


def check_antivirus():
    if IS_WIN:
        _, out = ps("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
                    "AntivirusSignatureAge | ConvertTo-Json")
        try:
            d = json.loads(out)
        except ValueError:
            return chk("antivirus", "Antivirus", "unknown", "Microsoft Defender non lisible")
        if not d.get("AntivirusEnabled") or not d.get("RealTimeProtectionEnabled"):
            return chk("antivirus", "Antivirus", "bad", "Protection en temps réel désactivée",
                       advice="Sécurité Windows > Protection contre les virus et menaces")
        age = d.get("AntivirusSignatureAge") or 0
        return chk("antivirus", "Antivirus", "ok" if age <= 7 else "warn",
                   f"Defender actif, signatures vieilles de {age} jour(s)")
    if has("clamscan") or has("clamdscan"):
        return chk("antivirus", "Antivirus", "ok", "ClamAV installé")
    return chk("antivirus", "Antivirus", "warn", "Aucun antivirus détecté",
               advice="sudo apt install clamav clamav-daemon  puis  sudo freshclam")


def check_wifi():
    title = "Sécurité du Wi-Fi"
    if IS_WIN:
        _, out = run(["netsh", "wlan", "show", "interfaces"])
        m = re.search(r"^\s*(?:Authentication|Authentification)\s*:\s*(.+)$", out, re.M | re.I)
        if not m:
            return chk("wifi", title, "ok", "Pas de Wi-Fi connecté")
        auth = m.group(1).strip().lower()
        if "open" in auth or "ouvert" in auth or "wep" in auth:
            return chk("wifi", title, "bad", f"Réseau non sécurisé ({m.group(1).strip()})",
                       advice="Évitez ce réseau ou utilisez un VPN ; configurez le routeur en WPA2/WPA3.")
        if "wpa-" in auth and "wpa2" not in auth and "wpa3" not in auth:
            return chk("wifi", title, "warn", "Chiffrement WPA1 obsolète")
        return chk("wifi", title, "ok", m.group(1).strip())
    if has("nmcli"):
        _, out = run(["nmcli", "-t", "-f", "ACTIVE,SSID,SECURITY", "dev", "wifi"])
        for line in out.splitlines():
            if line.startswith("yes:"):
                sec = line.rsplit(":", 1)[-1].strip()
                if sec in ("", "--") or "WEP" in sec:
                    return chk("wifi", title, "bad", "Réseau Wi-Fi sans chiffrement fiable",
                               advice="Évitez ce réseau ou utilisez un VPN ; configurez le routeur en WPA2/WPA3.")
                if "WPA2" not in sec and "WPA3" not in sec:
                    return chk("wifi", title, "warn", f"Chiffrement faible ({sec})")
                return chk("wifi", title, "ok", sec)
        return chk("wifi", title, "ok", "Pas de Wi-Fi connecté (ou connexion filaire)")
    return chk("wifi", title, "unknown", "Non vérifiable")


def check_uptime():
    days = (time.time() - psutil.boot_time()) / 86400
    if days > 30:
        return chk("uptime", "Redémarrage", "warn", f"Allumé depuis {days:.0f} jours : correctifs noyau/pilotes peut-être inactifs",
                   advice="Redémarrez le PC pour appliquer les mises à jour.")
    return chk("uptime", "Redémarrage", "ok", f"Allumé depuis {days:.1f} jours")


def check_secureboot():
    if IS_LINUX and has("mokutil"):
        _, out = run(["mokutil", "--sb-state"])
        if "enabled" in out.lower():
            return chk("secureboot", "Démarrage sécurisé (Secure Boot)", "ok", "Activé")
        if "disabled" in out.lower():
            return chk("secureboot", "Démarrage sécurisé (Secure Boot)", "warn", "Désactivé",
                       advice="À activer dans le BIOS/UEFI si votre système le supporte.")
    if IS_WIN:
        _, out = ps("Confirm-SecureBootUEFI")
        if out.strip().lower() == "true":
            return chk("secureboot", "Démarrage sécurisé (Secure Boot)", "ok", "Activé")
        if out.strip().lower() == "false":
            return chk("secureboot", "Démarrage sécurisé (Secure Boot)", "warn", "Désactivé",
                       advice="À activer dans le BIOS/UEFI.")
    return None


# ------------------------------------------------------------ Linux
def check_ssh():
    title = "Serveur SSH"
    active = False
    for unit in ("ssh", "sshd"):
        if run(["systemctl", "is-active", unit])[1].strip() == "active":
            active = True
    if not active:
        return chk("ssh", title, "ok", "Aucun serveur SSH actif")
    text = (_read("/etc/ssh/sshd_config") or "")
    try:
        for fn in sorted(os.listdir("/etc/ssh/sshd_config.d")):
            text += "\n" + (_read(os.path.join("/etc/ssh/sshd_config.d", fn)) or "")
    except OSError:
        pass
    root = re.search(r"^\s*PermitRootLogin\s+(\S+)", text, re.M | re.I)
    pwd = re.search(r"^\s*PasswordAuthentication\s+(\S+)", text, re.M | re.I)
    if root and root.group(1).lower() == "yes":
        return chk("ssh", title, "bad", "Connexion directe en root autorisée",
                   advice="Dans /etc/ssh/sshd_config : PermitRootLogin no, puis sudo systemctl restart ssh")
    if not pwd or pwd.group(1).lower() == "yes":
        return chk("ssh", title, "warn", "SSH actif avec mot de passe autorisé (exposé au brute force)",
                   advice="Utilisez des clés SSH et mettez PasswordAuthentication no.")
    return chk("ssh", title, "ok", "SSH actif, durci (clés uniquement)")


def check_accounts_linux():
    title = "Comptes utilisateurs"
    problems = []
    for line in (_read("/etc/passwd") or "").splitlines():
        f = line.split(":")
        if len(f) > 3 and f[2] == "0" and f[0] != "root":
            problems.append(f"compte « {f[0]} » avec les droits root")
    shadow = _read("/etc/shadow")
    if shadow:
        for line in shadow.splitlines():
            f = line.split(":")
            if len(f) > 1 and f[1] == "":
                problems.append(f"compte « {f[0]} » sans mot de passe")
    sudo_txt = _read("/etc/sudoers") or ""
    try:
        for fn in os.listdir("/etc/sudoers.d"):
            sudo_txt += "\n" + (_read(os.path.join("/etc/sudoers.d", fn)) or "")
    except OSError:
        pass
    if re.search(r"^[^#\n]*NOPASSWD", sudo_txt, re.M):
        problems.append("sudo sans mot de passe configuré")
    if problems:
        bad = any("root" in p or "sans mot" in p for p in problems)
        return chk("accounts", title, "bad" if bad else "warn", "; ".join(problems),
                   advice="Vérifiez /etc/passwd, /etc/shadow et /etc/sudoers.d.")
    return chk("accounts", title, "ok", "Aucune anomalie")


def check_perms_linux():
    title = "Permissions des fichiers sensibles"
    problems, home = [], real_home()
    try:
        if os.stat("/etc/shadow").st_mode & 0o007:
            problems.append("/etc/shadow lisible par tous")
    except OSError:
        pass
    ssh = os.path.join(home, ".ssh")
    fixable = False
    if os.path.isdir(ssh):
        if os.stat(ssh).st_mode & 0o077:
            problems.append("dossier ~/.ssh trop ouvert")
            fixable = True
        for fn in os.listdir(ssh):
            if fn.startswith("id_") and not fn.endswith(".pub"):
                if os.stat(os.path.join(ssh, fn)).st_mode & 0o077:
                    problems.append(f"clé privée {fn} lisible par d'autres")
                    fixable = True
    if problems:
        return chk("perms", title, "bad" if "shadow" in " ".join(problems) else "warn", "; ".join(problems),
                   "fix_ssh_perms" if fixable else None, "chmod 700 ~/.ssh && chmod 600 ~/.ssh/id_*")
    return chk("perms", title, "ok", "Permissions correctes")


# ------------------------------------------------------------ Windows
def check_windows_misc():
    out = []
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System") as k:
            if winreg.QueryValueEx(k, "EnableLUA")[0] == 0:
                out.append(chk("uac", "Contrôle de compte (UAC)", "bad", "UAC désactivé",
                               advice="Panneau de configuration > Comptes d'utilisateurs > Paramètres UAC"))
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server") as k:
            if winreg.QueryValueEx(k, "fDenyTSConnections")[0] == 0:
                out.append(chk("rdp", "Bureau à distance (RDP)", "warn", "Activé : cible fréquente d'attaques",
                               advice="Désactivez-le si vous ne l'utilisez pas : Paramètres > Système > Bureau à distance"))
    except (ImportError, OSError):
        pass
    _, g = ps("(Get-LocalUser -Name Guest -ErrorAction SilentlyContinue).Enabled")
    if g.strip().lower() == "true":
        out.append(chk("guest", "Compte invité", "warn", "Le compte Invité est activé", "disable_guest"))
    _, s = ps("(Get-SmbServerConfiguration).EnableSMB1Protocol")
    if s.strip().lower() == "true":
        out.append(chk("smb1", "Protocole SMBv1", "bad", "SMBv1 activé (faille utilisée par les rançongiciels)",
                       advice="Désactivez-le : Fonctionnalités Windows > Prise en charge du partage de fichiers SMB 1.0"))
    return out


# ------------------------------------------------------------ orchestration
def run_audit():
    res = [check_firewall(), check_updates()]
    if IS_LINUX:
        res += [check_ssh(), check_accounts_linux(), check_perms_linux()]
    if IS_WIN:
        res += check_windows_misc()
    res += [check_antivirus(), check_encryption(), check_wifi()]
    sb = check_secureboot()
    if sb:
        res.append(sb)
    res.append(check_uptime())
    return res


def fix(fix_id):
    if fix_id == "enable_firewall":
        return firewall.enable()
    if not is_admin():
        return False, "droits administrateur requis"
    if fix_id == "fix_ssh_perms":
        ssh, n = os.path.join(real_home(), ".ssh"), 0
        try:
            os.chmod(ssh, 0o700)
            for fn in os.listdir(ssh):
                p = os.path.join(ssh, fn)
                if os.path.isfile(p) and not fn.endswith(".pub"):
                    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
                    n += 1
            return True, f"permissions corrigées ({n} fichier(s))"
        except OSError as e:
            return False, str(e)
    if fix_id == "disable_guest":
        rc, out = run(["net", "user", "guest", "/active:no"])
        return rc == 0, "compte Invité désactivé" if rc == 0 else out.strip()
    return False, "correction inconnue"
