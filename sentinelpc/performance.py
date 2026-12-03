"""Performance : nettoyage, démarrage, processus, mode performance, lancement au démarrage."""
import os
import stat
import sys
import time

import psutil

from .utils import APP_DIR, IS_LINUX, IS_WIN, has, is_admin, ps, run

HOME = os.path.expanduser("~")


def _cats():
    cats = {}
    if IS_WIN:
        cats["temp"] = ("Fichiers temporaires", [os.environ.get("TEMP", ""), r"C:\Windows\Temp"], 24 * 3600)
        cats["cache"] = ("Cache des miniatures", [os.path.join(os.environ.get("LOCALAPPDATA", ""),
                                                              "Microsoft", "Windows", "Explorer")], 3600)
    else:
        cats["temp"] = ("Fichiers temporaires", ["/tmp", "/var/tmp"], 24 * 3600)
        cats["cache"] = ("Cache (miniatures, pip)", [os.path.join(HOME, ".cache", "thumbnails"),
                                                    os.path.join(HOME, ".cache", "pip")], 3600)
        cats["trash"] = ("Corbeille", [os.path.join(HOME, ".local", "share", "Trash", "files"),
                                       os.path.join(HOME, ".local", "share", "Trash", "info")], 0)
    return cats


def _files(cat_key):
    _, roots, min_age = _cats()[cat_key]
    now = time.time()
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for dp, _dirs, names in os.walk(root, followlinks=False):
            for n in names:
                if cat_key == "cache" and IS_WIN and not n.lower().startswith(("thumbcache", "iconcache")):
                    continue
                p = os.path.join(dp, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
                    continue
                if now - st.st_mtime < min_age:
                    continue
                yield p, st.st_size


def scan_temp():
    res = {}
    for key, (label, _r, _a) in _cats().items():
        n = size = 0
        for _p, s in _files(key):
            n += 1
            size += s
        res[key] = {"label": label, "files": n, "bytes": size}
    return res


def clean(keys):
    freed = files = errors = 0
    for key in keys:
        if key not in _cats():
            continue
        for p, s in list(_files(key)):
            try:
                os.remove(p)
                freed += s
                files += 1
            except OSError:
                errors += 1
        for root in _cats()[key][1]:
            for dp, _d, _n in os.walk(root, topdown=False) if root and os.path.isdir(root) else []:
                if dp != root:
                    try:
                        os.rmdir(dp)
                    except OSError:
                        pass
    return {"freed": freed, "files": files, "errors": errors}


# ------------------------------------------------------------ démarrage
def _desktop(path):
    d = {"Name": "", "Exec": "", "Hidden": "false"}
    keys = ("Name", "Exec", "Hidden", "X-GNOME-Autostart-enabled")
    in_entry = False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("["):
                    in_entry = line == "[Desktop Entry]"
                elif in_entry and "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    if k in keys and (k not in d or not d[k]):
                        d[k] = v
    except OSError:
        pass
    d["Name"] = d["Name"] or os.path.basename(path)
    return d


def startup_items():
    items = []
    if IS_WIN:
        import winreg
        for hive, scope in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            try:
                with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                    i = 0
                    while True:
                        try:
                            name, val, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        items.append({"name": name, "command": str(val), "scope": scope, "id": f"{scope}|{name}"})
                        i += 1
            except OSError:
                pass
    else:
        seen = set()
        for base, scope in ((os.path.join(HOME, ".config", "autostart"), "utilisateur"),
                            ("/etc/xdg/autostart", "système")):
            if not os.path.isdir(base):
                continue
            for fn in sorted(os.listdir(base)):
                if not fn.endswith(".desktop") or fn in seen:
                    continue
                seen.add(fn)
                d = _desktop(os.path.join(base, fn))
                if d["Hidden"].lower() == "true" or d.get("X-GNOME-Autostart-enabled", "true").lower() == "false":
                    continue
                items.append({"name": d["Name"], "command": d["Exec"], "scope": scope, "id": fn})
    return items


def disable_startup(item):
    try:
        if IS_WIN:
            import winreg
            scope, name = item["id"].split("|", 1)
            hive = winreg.HKEY_CURRENT_USER if scope == "HKCU" else winreg.HKEY_LOCAL_MACHINE
            with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
            return True, "désactivé"
        user_dir = os.path.join(HOME, ".config", "autostart")
        os.makedirs(user_dir, exist_ok=True)
        target = os.path.join(user_dir, item["id"])
        src = target if os.path.exists(target) else os.path.join("/etc/xdg/autostart", item["id"])
        with open(src, encoding="utf-8", errors="replace") as f:
            lines = [l for l in f.read().splitlines() if not l.startswith("Hidden=")]
        lines.append("Hidden=true")
        with open(target, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return True, "désactivé"
    except OSError as e:
        return False, str(e)


def set_autostart(enabled):
    """Lance Sentinel PC à l'ouverture de session."""
    cmd = f'"{sys.executable}"' if getattr(sys, "frozen", False) else \
        f'"{sys.executable}" "{os.path.abspath(sys.argv[0])}"'
    try:
        if IS_WIN:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                                0, winreg.KEY_SET_VALUE) as k:
                if enabled:
                    winreg.SetValueEx(k, "SentinelPC", 0, winreg.REG_SZ, cmd)
                else:
                    try:
                        winreg.DeleteValue(k, "SentinelPC")
                    except OSError:
                        pass
        else:
            path = os.path.join(HOME, ".config", "autostart", "sentinelpc.desktop")
            if enabled:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f"[Desktop Entry]\nType=Application\nName=Sentinel PC\nExec={cmd}\n")
            elif os.path.exists(path):
                os.remove(path)
        return True, "ok"
    except OSError as e:
        return False, str(e)


# ------------------------------------------------------------ processus & mode performance
def top_processes(n=12):
    procs = list(psutil.process_iter(["pid", "name"]))
    for p in procs:
        try:
            p.cpu_percent(None)
        except Exception:  # noqa: BLE001
            pass
    time.sleep(0.6)
    rows = []
    for p in procs:
        try:
            rows.append({"pid": p.pid, "name": p.info["name"], "cpu": p.cpu_percent(None),
                         "mem": p.memory_info().rss / 1048576})
        except Exception:  # noqa: BLE001
            continue
    rows.sort(key=lambda r: (r["cpu"], r["mem"]), reverse=True)
    return rows[:n]


def set_performance_mode(on):
    if not is_admin():
        return False, "droits administrateur requis"
    if IS_WIN:
        rc, out = run(["powercfg", "/setactive", "SCHEME_MIN" if on else "SCHEME_BALANCED"])
        return rc == 0, "plan d'alimentation changé" if rc == 0 else out.strip()
    n = 0
    for i in range(psutil.cpu_count() or 1):
        p = f"/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_governor"
        try:
            with open(p, "w", encoding="utf-8") as f:
                f.write("performance" if on else "schedutil")
            n += 1
        except OSError:
            continue
    return n > 0, f"gouverneur CPU changé sur {n} cœur(s)" if n else "gouverneur CPU non modifiable ici"
