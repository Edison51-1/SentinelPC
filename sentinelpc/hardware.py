"""Diagnostic matériel : CPU, RAM, disques (SMART), batterie, GPU."""
import glob
import json
import os
import platform
import re
import tempfile
import time

import psutil

from .utils import IS_LINUX, IS_WIN, has, ps, run


def comp(name, status, value, detail="", life=None, pct=None):
    """status : ok | warn | bad | unknown. life = % de vie restante, pct = % d'usage."""
    return {"name": name, "status": status, "value": value, "detail": detail,
            "life": life, "pct": pct}


def system_info():
    boot = psutil.boot_time()
    return {"os": f"{platform.system()} {platform.release()}", "host": platform.node(),
            "arch": platform.machine(), "uptime_h": round((time.time() - boot) / 3600, 1)}


# ---------------------------------------------------------------- CPU
def _cpu_name():
    if IS_LINUX:
        try:
            with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        return line.split(":", 1)[1].strip()
        except OSError:
            pass
    elif IS_WIN:
        rc, out = ps("(Get-CimInstance Win32_Processor | Select-Object -First 1).Name")
        if rc == 0 and out.strip():
            return out.strip()
    return platform.processor() or platform.machine()


def cpu_temp():
    if hasattr(psutil, "sensors_temperatures"):
        try:
            temps = psutil.sensors_temperatures() or {}
        except Exception:  # noqa: BLE001
            temps = {}
        vals = []
        for name, entries in temps.items():
            for e in entries:
                label = (e.label or "").lower()
                if e.current and 0 < e.current < 130 and (
                        name in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "acpitz")
                        or "core" in label or "package" in label or "tctl" in label):
                    vals.append(e.current)
        if vals:
            return max(vals)
    if IS_WIN:
        rc, out = ps("(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature "
                     "| Select-Object -First 1).CurrentTemperature")
        try:
            return float(out.strip()) / 10 - 273.15
        except ValueError:
            pass
    return None


def check_cpu():
    usage = psutil.cpu_percent(interval=0.6)
    temp = cpu_temp()
    freq = psutil.cpu_freq()
    status = "ok"
    if temp is not None and temp >= 90:
        status = "bad"
    elif (temp is not None and temp >= 80) or usage >= 95:
        status = "warn"
    value = f"{temp:.0f} °C" if temp is not None else f"{usage:.0f} % de charge"
    detail = (f"{_cpu_name()} — {psutil.cpu_count(False) or '?'} cœurs / {psutil.cpu_count()} threads, "
              f"charge {usage:.0f} %" + (f", {freq.current:.0f} MHz" if freq else ""))
    if temp is None:
        detail += " (température non disponible)"
    return comp("Processeur", status, value, detail, pct=temp if temp is not None else usage)


# ---------------------------------------------------------------- RAM
def check_ram():
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    status = "bad" if vm.percent >= 95 else "warn" if vm.percent >= 85 else "ok"
    g = 1024 ** 3
    detail = (f"{vm.used / g:.1f} / {vm.total / g:.1f} Go utilisés, swap {sw.percent:.0f} %. "
              "Le test des barrettes (erreurs) nécessite memtest au redémarrage.")
    return comp("Mémoire RAM", status, f"{vm.used / g:.1f} / {vm.total / g:.1f} Go", detail, pct=vm.percent)


# ---------------------------------------------------------------- Disques
def check_volumes():
    worst, lines = 0, []
    for p in psutil.disk_partitions(all=False):
        if p.fstype in ("", "squashfs", "iso9660") or "loop" in p.device or "cdrom" in p.opts:
            continue
        try:
            u = psutil.disk_usage(p.mountpoint)
        except OSError:
            continue
        worst = max(worst, u.percent)
        lines.append(f"{p.mountpoint} {u.percent:.0f} %")
    if not lines:
        return comp("Espace disque", "unknown", "Indisponible")
    status = "bad" if worst >= 95 else "warn" if worst >= 90 else "ok"
    return comp("Espace disque", status, f"{worst:.0f} % (volume le plus plein)", ", ".join(lines), pct=worst)


def _parse_smartctl(j, dev):
    attrs = {a["id"]: a for a in j.get("ata_smart_attributes", {}).get("table", [])}
    nvme = j.get("nvme_smart_health_information_log") or {}
    life = None
    if nvme.get("percentage_used") is not None:
        life = max(0, 100 - nvme["percentage_used"])
    else:
        for i in (231, 233, 202, 177):
            if i in attrs:
                life = max(0, min(100, attrs[i].get("value", 100)))
                break
    return {
        "name": j.get("model_name") or dev,
        "passed": (j.get("smart_status") or {}).get("passed"),
        "hours": (j.get("power_on_time") or {}).get("hours"),
        "temp": (j.get("temperature") or {}).get("current"),
        "life": life,
        "realloc": (attrs.get(5, {}).get("raw") or {}).get("value", 0),
        "pending": (attrs.get(197, {}).get("raw") or {}).get("value", 0),
        "hdd": bool(j.get("rotation_rate")),
    }


def smart_disks():
    """Retourne (liste_de_disques, message_erreur)."""
    disks = []
    if has("smartctl"):
        rc, txt = run(["smartctl", "--scan", "-j"])
        try:
            devs = [d["name"] for d in json.loads(txt).get("devices", [])]
        except ValueError:
            devs = []
        for d in devs:
            _, out = run(["smartctl", "-a", "-j", d], timeout=40)
            try:
                disks.append(_parse_smartctl(json.loads(out), d))
            except ValueError:
                continue
        if disks:
            return disks, ""
        return [], "smartctl n'a rien retourné (droits administrateur requis ?)"
    if IS_WIN:
        script = ("Get-PhysicalDisk | ForEach-Object { $r = $_ | Get-StorageReliabilityCounter; "
                  "[pscustomobject]@{Name=$_.FriendlyName;Health=$_.HealthStatus;Wear=$r.Wear;"
                  "Temp=$r.Temperature;Hours=$r.PowerOnHours;Media=$_.MediaType} } | ConvertTo-Json")
        rc, out = ps(script)
        try:
            data = json.loads(out)
        except ValueError:
            return [], "lecture SMART impossible (droits administrateur requis ?)"
        for d in data if isinstance(data, list) else [data]:
            wear = d.get("Wear")
            disks.append({"name": d.get("Name"), "passed": d.get("Health") == "Healthy",
                          "hours": d.get("Hours"), "temp": d.get("Temp"),
                          "life": None if wear is None else max(0, 100 - int(wear)),
                          "realloc": 0, "pending": 0, "hdd": d.get("Media") == "HDD"})
        return disks, ""
    return [], "installez smartmontools : sudo apt install smartmontools"


def check_disks(life_alert=20):
    disks, err = smart_disks()
    if not disks:
        return [comp("Santé des disques", "unknown", "Indisponible", err)]
    res = []
    for d in disks:
        life, status = d["life"], "ok"
        notes = []
        if d["passed"] is False:
            status = "bad"
            notes.append("le disque signale une défaillance SMART")
        if life is not None:
            if life <= life_alert:
                status = "bad"
            elif life < life_alert * 2 and status == "ok":
                status = "warn"
        if d["realloc"] or d["pending"]:
            notes.append(f"{d['realloc']} secteurs réalloués, {d['pending']} en attente")
            if status == "ok":
                status = "warn"
        if d["temp"] is not None and d["temp"] >= 60 and status == "ok":
            status = "warn"
        bits = []
        if d["hours"] is not None:
            bits.append(f"{d['hours']} h de fonctionnement")
        if d["temp"] is not None:
            bits.append(f"{d['temp']} °C")
        if life is None:
            bits.append("pas d'indicateur d'usure (disque mécanique)" if d["hdd"] else "usure inconnue")
        value = f"{life:.0f} % de vie" if life is not None else ("Sain" if status == "ok" else "À surveiller")
        res.append(comp(f"Disque {d['name']}", status, value, ", ".join(bits + notes), life=life))
    return res


# ---------------------------------------------------------------- Batterie
def _read_int(path):
    try:
        with open(path, encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _battery_wear():
    """Retourne (santé % ou None, cycles ou None)."""
    if IS_LINUX:
        for bat in glob.glob("/sys/class/power_supply/BAT*"):
            full = _read_int(bat + "/energy_full") or _read_int(bat + "/charge_full")
            design = _read_int(bat + "/energy_full_design") or _read_int(bat + "/charge_full_design")
            cycles = _read_int(bat + "/cycle_count")
            if full and design:
                return min(100.0, full / design * 100), cycles
    elif IS_WIN:
        path = os.path.join(tempfile.gettempdir(), "sentinelpc_battery.xml")
        run(["powercfg", "/batteryreport", "/xml", "/output", path], timeout=30)
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                xml = f.read()
            d = re.search(r"<DesignCapacity>(\d+)</DesignCapacity>", xml)
            f_ = re.search(r"<FullChargeCapacity>(\d+)</FullChargeCapacity>", xml)
            c = re.search(r"<CycleCount>(\d+)</CycleCount>", xml)
            if d and f_ and int(d.group(1)):
                return min(100.0, int(f_.group(1)) / int(d.group(1)) * 100), int(c.group(1)) if c else None
        except OSError:
            pass
    return None, None


def check_battery():
    if not hasattr(psutil, "sensors_battery"):
        return None
    try:
        b = psutil.sensors_battery()
    except Exception:  # noqa: BLE001
        b = None
    if b is None:
        return None
    health, cycles = _battery_wear()
    status = "ok"
    if health is not None:
        status = "bad" if health < 50 else "warn" if health < 80 else "ok"
    detail = f"charge {b.percent:.0f} %, {'branchée' if b.power_plugged else 'sur batterie'}"
    if cycles:
        detail += f", {cycles} cycles"
    if health is None:
        detail += " (usure non disponible)"
    return comp("Batterie", status, f"{health:.0f} % de vie" if health is not None else f"{b.percent:.0f} %",
                detail, life=health, pct=b.percent)


# ---------------------------------------------------------------- GPU
def check_gpu():
    if has("nvidia-smi"):
        rc, out = run(["nvidia-smi", "--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total",
                       "--format=csv,noheader,nounits"])
        if rc == 0 and out.strip():
            try:
                name, temp, util, mu, mt = [x.strip() for x in out.strip().splitlines()[0].split(",")]
                t = float(temp)
                status = "bad" if t >= 90 else "warn" if t >= 85 else "ok"
                return comp("Carte graphique", status, f"{t:.0f} °C",
                            f"{name}, charge {util} %, VRAM {mu}/{mt} Mo", pct=t)
            except ValueError:
                pass
    names = []
    if IS_WIN:
        rc, out = ps("(Get-CimInstance Win32_VideoController).Name")
        names = [x.strip() for x in out.splitlines() if x.strip()] if rc == 0 else []
    elif has("lspci"):
        _, out = run(["lspci"])
        names = [l.split(": ", 1)[-1] for l in out.splitlines() if re.search(r"VGA|3D|Display", l)]
    if names:
        return comp("Carte graphique", "ok", "Détectée", "; ".join(names) + " (température non lisible)")
    return comp("Carte graphique", "unknown", "Non détectée")


def run_diagnostic(life_alert=20):
    comps = [check_cpu(), check_ram()]
    comps += check_disks(life_alert)
    comps.append(check_volumes())
    bat = check_battery()
    if bat:
        comps.append(bat)
    comps.append(check_gpu())
    return {"system": system_info(), "components": comps}
