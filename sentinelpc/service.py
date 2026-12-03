"""Analyse complète : matériel + sécurité, avec score global."""
import time

from . import firewall, hardware, network, ports


def full_scan(settings):
    diag = hardware.run_diagnostic(settings.get("life_alert"))
    pl = ports.scan_listening(settings.allowed_ports(), settings.blocked_set())
    fw = firewall.status()
    conns = network.connections()
    score, issues = 100, []
    for c in diag["components"]:
        if c["status"] == "bad":
            score -= 15
            issues.append(f"{c['name']} : {c['value']}")
        elif c["status"] == "warn":
            score -= 6
            issues.append(f"{c['name']} à surveiller : {c['value']}")
    high = [p for p in pl if p["risk"] == "high"]
    if high:
        score -= min(32, 8 * len(high))
        issues.append(f"{len(high)} port(s) à risque exposé(s)")
    if fw["active"] is False:
        score -= 15
        issues.append("Pare-feu désactivé")
    susp = [c for c in conns if c["flag"]]
    if susp:
        score -= min(10, 5 * len(susp))
        issues.append(f"{len(susp)} connexion(s) suspecte(s)")
    settings.set("last_scan", time.time())
    return {"time": time.time(), "system": diag["system"], "components": diag["components"], "ports": pl,
            "firewall": fw, "connections": conns, "score": max(0, score), "issues": issues,
            "internet": network.has_internet()}
