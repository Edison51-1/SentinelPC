"""Analyse complète : matériel + sécurité, avec score global."""
import time

from . import audit, firewall, hardware, network, ports


def issue(text, action=None):
    return {"text": text, "action": action}


def full_scan(settings):
    diag = hardware.run_diagnostic(settings.get("life_alert"))
    pl = ports.scan_listening(settings.allowed_ports(), settings.blocked_set())
    fw = firewall.status()
    conns = network.connections()
    checks = audit.run_audit()
    score, issues = 100, []
    for c in diag["components"]:
        if c["status"] == "bad":
            score -= 15
            issues.append(issue(f"{c['name']} : {c['value']}", "goto:1"))
        elif c["status"] == "warn":
            score -= 6
            issues.append(issue(f"{c['name']} à surveiller : {c['value']}", "goto:1"))
    high = [p for p in pl if p["risk"] == "high"]
    if high:
        score -= min(32, 8 * len(high))
        issues.append(issue(f"{len(high)} port(s) à risque exposé(s) : " +
                            ", ".join(sorted({f"{p['proto']}/{p['port']}" for p in high})), "close_ports"))
    susp = [c for c in conns if c["flag"]]
    if susp:
        score -= min(10, 5 * len(susp))
        issues.append(issue(f"{len(susp)} connexion(s) suspecte(s)", "goto:3"))
    pen = 0
    for c in checks:
        if c["status"] == "bad":
            pen += 8
        elif c["status"] == "warn":
            pen += 3
        else:
            continue
        issues.append(issue(f"{c['title']} : {c['detail']}", c["fix"] or "goto:2"))
    score -= min(30, pen)
    settings.set("last_scan", time.time())
    return {"time": time.time(), "system": diag["system"], "components": diag["components"], "ports": pl,
            "firewall": fw, "connections": conns, "audit": checks, "score": max(0, score), "issues": issues,
            "internet": network.has_internet()}
