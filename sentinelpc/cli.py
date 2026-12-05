"""Ligne de commande : python main.py <commande>"""
import argparse
import json

from . import audit, firewall, integrity, intrusion, lan, network, performance, ports, report, service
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
    sub.add_parser("audit", help="audit de sécurité")
    sub.add_parser("intrusions", help="tentatives de connexion par force brute (dernière heure)")
    sub.add_parser("lan", help="appareils connectés au réseau local")
    ig = sub.add_parser("integrity", help="intégrité des fichiers critiques")
    ig.add_argument("--init", action="store_true", help="créer la référence")
    rp = sub.add_parser("report", help="exporter un rapport HTML")
    rp.add_argument("path", nargs="?", default="rapport-sentinelpc.html")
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
            print(" -", i["text"])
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
    elif a.cmd == "audit":
        for c in audit.run_audit():
            print(f"{ICON[c['status']]} {c['title']:<36} {c['detail']}")
    elif a.cmd == "intrusions":
        r = intrusion.failed_logins(1)
        print(f"{r['total']} échec(s) de connexion ({r['source'] or 'source indisponible'}) {r['error']}")
        for ip, n in r["by_ip"][:15]:
            print(f"  {ip:<18} {n}")
    elif a.cmd == "lan":
        rows, msg = lan.scan_devices(st.get("known_devices"))
        print(msg)
        for d in rows:
            print(f"  {d['ip']:<16} {d['mac']:<18} {d['host']}")
    elif a.cmd == "integrity":
        if a.init:
            print(f"Référence créée : {integrity.create_baseline(st.get('watch_dirs'))} fichiers")
        else:
            r = integrity.check(st.get("watch_dirs"))
            if r is None:
                print("Aucune référence : lancez  integrity --init")
            else:
                for k in ("modified", "added", "removed"):
                    for p in r[k]:
                        print(f"{k:<9} {p}")
                if not any(r.values()):
                    print("Aucun changement")
    elif a.cmd == "report":
        print("Rapport :", report.export_html(a.path, service.full_scan(st)))
    return 0
