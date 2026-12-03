"""Ligne de commande : python main.py <commande>"""
import argparse
import json

from . import firewall, network, performance, ports, service
from .guard import ProtectionGuard
from .settings import Settings
from .utils import human, is_admin

ICON = {"ok": "[OK]  ", "warn": "[WARN]", "bad": "[CRIT]", "unknown": "[ ?  ]"}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinelpc", description="Sentinel PC — diagnostic et protection")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="analyse complète du PC")
    s.add_argument("--json", action="store_true")
    sub.add_parser("ports", help="liste les ports ouverts")
    c = sub.add_parser("close-risky", help="bloque les ports à risque (admin)")
    c.add_argument("--yes", action="store_true", help="confirmer")
    sub.add_parser("reopen", help="retire les règles posées par Sentinel PC (admin)")
    sub.add_parser("protect", help="active la protection maintenant (admin)")
    cl = sub.add_parser("clean", help="nettoie les fichiers temporaires")
    cl.add_argument("--yes", action="store_true", help="supprimer réellement")
    sub.add_parser("startup", help="applications lancées au démarrage")
    a = ap.parse_args(argv)
    st = Settings()

    if a.cmd == "scan":
        r = service.full_scan(st)
        if a.json:
            print(json.dumps(r, indent=2, ensure_ascii=False, default=str))
            return 0
        print(f"Système : {r['system']['os']} — allumé depuis {r['system']['uptime_h']} h")
        for c in r["components"]:
            print(f"{ICON[c['status']]} {c['name']:<28} {c['value']:<26} {c['detail']}")
        print(f"\nPare-feu : {r['firewall']['detail']}")
        print(f"Ports à risque : {sum(p['risk'] == 'high' for p in r['ports'])} / {len(r['ports'])} ouverts")
        print(f"\nScore de santé : {r['score']}/100")
        for i in r["issues"]:
            print(" -", i)
    elif a.cmd == "ports":
        for p in ports.scan_listening(st.allowed_ports(), st.blocked_set()):
            print(f"{p['risk']:<8} {p['proto']}/{p['port']:<6} {p['addr']:<16} {p['process']:<18} {p['service']}")
    elif a.cmd == "close-risky":
        if not is_admin():
            print("Droits administrateur requis.")
            return 1
        if not a.yes:
            for p in ports.scan_listening(st.allowed_ports(), st.blocked_set()):
                if p["risk"] == "high":
                    print(f"Serait bloqué : {p['proto']}/{p['port']} ({p['service']}, {p['process']})")
            print("Relancez avec --yes pour appliquer.")
            return 0
        print(ports.close_risky(st)[1])
    elif a.cmd == "reopen":
        print(f"{ports.reopen_all(st)} règle(s) retirée(s)")
    elif a.cmd == "protect":
        g = ProtectionGuard(st)
        for name, ok, msg in g.activate():
            print(("[OK]   " if ok else "[ECHEC]"), name, ":", msg)
    elif a.cmd == "clean":
        info = performance.scan_temp()
        for k, v in info.items():
            print(f"{v['label']:<28} {v['files']:>6} fichiers  {human(v['bytes'])}")
        if a.yes:
            r = performance.clean([k for k in info if k != "trash"])
            print(f"{human(r['freed'])} libérés ({r['files']} fichiers, {r['errors']} ignorés)")
        else:
            print("Relancez avec --yes pour supprimer (la corbeille n'est jamais vidée par la CLI).")
    elif a.cmd == "startup":
        for i in performance.startup_items():
            print(f"{i['scope']:<12} {i['name']:<30} {i['command']}")
    return 0
