"""Export du rapport de sécurité en HTML."""
import html
import time

STATUS = {"ok": ("Bon", "#0d9488"), "warn": ("À surveiller", "#b45309"), "bad": ("Critique", "#b91c1c"),
          "unknown": ("Inconnu", "#475467")}


def _rows(items, cols):
    out = []
    for it in items:
        label, color = STATUS.get(it["status"], STATUS["unknown"])
        cells = "".join(f"<td>{html.escape(str(it.get(c, '')))}</td>" for c in cols)
        out.append(f"<tr><td style='color:{color};font-weight:700'>{label}</td>{cells}</tr>")
    return "\n".join(out)


def export_html(path, scan):
    s = scan["system"]
    comps = _rows(scan["components"], ("name", "value", "detail"))
    audit = _rows(scan.get("audit", []), ("title", "detail", "advice"))
    risky = [p for p in scan["ports"] if p["risk"] == "high"]
    ports = "\n".join(f"<tr><td>{p['proto'].upper()}/{p['port']}</td><td>{html.escape(p['service'] or '')}</td>"
                      f"<td>{html.escape(p['process'])}</td><td>{html.escape(p['addr'])}</td></tr>" for p in risky) \
        or "<tr><td colspan='4'>Aucun port à risque exposé</td></tr>"
    issues = "".join(f"<li>{html.escape(i['text'])}</li>" for i in scan["issues"]) or "<li>Aucun problème détecté</li>"
    doc = f"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Rapport Sentinel PC</title>
<style>body{{font:15px system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 16px;color:#101828}}
h1{{margin-bottom:4px}}h2{{margin-top:32px;border-bottom:2px solid #0d9488;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #d5dcea;padding:6px 10px;text-align:left;vertical-align:top}}
th{{background:#f4f6fb}}.score{{font-size:40px;font-weight:700;color:#0d9488}}</style></head><body>
<h1>Rapport de sécurité — Sentinel PC</h1>
<p>{html.escape(s['host'])} — {html.escape(s['os'])} — {time.strftime('%d/%m/%Y %H:%M', time.localtime(scan['time']))}</p>
<div class="score">{scan['score']} / 100</div>
<h2>Points à corriger</h2><ul>{issues}</ul>
<h2>Audit de sécurité</h2><table><tr><th>État</th><th>Contrôle</th><th>Détail</th><th>Conseil</th></tr>{audit}</table>
<h2>Composants</h2><table><tr><th>État</th><th>Composant</th><th>Valeur</th><th>Détails</th></tr>{comps}</table>
<h2>Ports à risque exposés</h2><table><tr><th>Port</th><th>Service</th><th>Processus</th><th>Adresse</th></tr>{ports}</table>
<p style="color:#475467;margin-top:32px">Rapport généré automatiquement. Aucun outil ne garantit une protection totale.</p>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path
