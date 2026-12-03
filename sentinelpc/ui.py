"""Interface graphique PySide6 de Sentinel PC."""
import sys
import threading
import time

from PySide6.QtCore import QObject, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QColor, QGuiApplication
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
                               QDialogButtonBox, QFormLayout, QFrame, QGridLayout, QHBoxLayout,
                               QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget,
                               QMainWindow, QMessageBox, QProgressBar, QPushButton, QSpinBox,
                               QStackedWidget, QStyle, QSystemTrayIcon, QTableWidget,
                               QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)

from . import APP_NAME, firewall, guard as guardmod, hardware, network, performance, ports, privacy, service
from .settings import Settings
from .utils import human, is_admin
from .vault import Vault, audit, generate_password, hibp_count, strength

PALETTES = {
    "dark": dict(bg="#0b1220", side="#0e1626", panel="#121a2b", border="#22304a", text="#e6edf7",
                 muted="#9fb0c8", accent="#2dd4bf", on_accent="#06222b", hover="#16233a",
                 ok="#2dd4bf", warn="#fbbf24", bad="#f87171"),
    "light": dict(bg="#f4f6fb", side="#e9eef7", panel="#ffffff", border="#d5dcea", text="#101828",
                  muted="#475467", accent="#0d9488", on_accent="#ffffff", hover="#e3e9f5",
                  ok="#0d9488", warn="#b45309", bad="#b91c1c"),
}
PAL = dict(PALETTES["dark"])
STATUS_TXT = {"ok": "Bon", "warn": "À surveiller", "bad": "Critique", "unknown": "Inconnu"}
RISK_TXT = {"high": "Élevé", "medium": "Moyen", "blocked": "Bloqué", "low": "Faible"}
RISK_KEY = {"high": "bad", "medium": "warn", "blocked": "ok", "low": "ok"}


def qss(p):
    return f"""
* {{ font-family: 'Inter','Segoe UI','Noto Sans',sans-serif; font-size: 13px; color: {p['text']}; }}
QMainWindow, QWidget#root, QStackedWidget, QWidget#page {{ background: {p['bg']}; }}
QListWidget#nav {{ background: {p['side']}; border: 0; border-right: 1px solid {p['border']}; padding: 8px; outline: 0; }}
QListWidget#nav::item {{ height: 44px; padding-left: 12px; border-radius: 8px; color: {p['muted']}; }}
QListWidget#nav::item:selected {{ background: {p['hover']}; color: {p['accent']}; }}
QLabel#brand {{ background: {p['side']}; font-size: 18px; font-weight: 700; padding: 20px 20px 6px 20px; }}
QLabel#title {{ font-size: 24px; font-weight: 700; }}
QLabel#h2 {{ font-size: 15px; font-weight: 700; }}
QLabel#muted {{ color: {p['muted']}; }}
QLabel#big {{ font-size: 22px; font-weight: 700; }}
QLabel#banner {{ background: {p['warn']}; color: #1a1300; padding: 8px 14px; font-weight: 600; }}
QFrame#card {{ background: {p['panel']}; border: 1px solid {p['border']}; border-radius: 12px; }}
QFrame#card QLabel {{ background: transparent; }}
QPushButton {{ background: {p['hover']}; border: 1px solid {p['border']}; border-radius: 8px; min-height: 36px; padding: 0 16px; font-weight: 500; }}
QPushButton:hover {{ border-color: {p['accent']}; }}
QPushButton:disabled {{ color: {p['muted']}; }}
QPushButton#primary {{ background: {p['accent']}; color: {p['on_accent']}; border: 0; font-weight: 700; }}
QPushButton#primary:disabled {{ background: {p['border']}; color: {p['muted']}; }}
QTableWidget {{ background: {p['panel']}; border: 1px solid {p['border']}; border-radius: 8px; gridline-color: {p['border']}; selection-background-color: {p['hover']}; selection-color: {p['text']}; }}
QHeaderView::section {{ background: {p['side']}; color: {p['muted']}; border: 0; padding: 6px; font-weight: 600; }}
QLineEdit, QComboBox, QSpinBox {{ background: {p['hover']}; border: 1px solid {p['border']}; border-radius: 8px; min-height: 34px; padding: 0 8px; }}
QComboBox QAbstractItemView {{ background: {p['panel']}; selection-background-color: {p['hover']}; }}
QCheckBox {{ min-height: 40px; spacing: 10px; }}
QCheckBox::indicator {{ width: 20px; height: 20px; }}
QProgressBar {{ background: {p['border']}; border: 0; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; }}
QTabWidget::pane {{ border: 0; }}
QTabBar::tab {{ background: transparent; color: {p['muted']}; padding: 8px 16px; border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {p['accent']}; border-bottom: 2px solid {p['accent']}; }}
QListWidget {{ background: {p['panel']}; border: 1px solid {p['border']}; border-radius: 8px; }}
QDialog {{ background: {p['bg']}; }}
"""


# --------------------------------------------------------------- tâches en arrière-plan
class _Bus(QObject):
    call = Signal(object, object)

    def __init__(self):
        super().__init__()
        self.call.connect(self._invoke)

    @Slot(object, object)
    def _invoke(self, fn, arg):
        fn(arg)


BUS = None


def run_async(fn, on_done, on_fail=None, *args):
    def job():
        try:
            r = fn(*args)
        except Exception as e:  # noqa: BLE001
            if on_fail:
                BUS.call.emit(on_fail, str(e))
            return
        BUS.call.emit(on_done, r)
    threading.Thread(target=job, daemon=True).start()


# --------------------------------------------------------------- aides
def card():
    f = QFrame()
    f.setObjectName("card")
    return f


def label(text="", name=None, wrap=False):
    l = QLabel(text)
    if name:
        l.setObjectName(name)
    l.setWordWrap(wrap)
    return l


def button(text, primary=False, slot=None):
    b = QPushButton(text)
    if primary:
        b.setObjectName("primary")
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    if slot:
        b.clicked.connect(lambda _=False: slot())
    return b


def make_table(headers, stretch=None):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.verticalHeader().setVisible(False)
    h = t.horizontalHeader()
    h.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    if stretch is not None:
        h.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return t


def fill(t, rows, color_col=None, color_of=None):
    t.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, v in enumerate(row):
            it = QTableWidgetItem(str(v))
            if color_col == c and color_of:
                it.setForeground(QColor(PAL[color_of(r)]))
            t.setItem(r, c, it)


def bar(value, status):
    b = QProgressBar()
    b.setRange(0, 100)
    b.setValue(int(max(0, min(100, value or 0))))
    b.setTextVisible(False)
    b.setStyleSheet(f"QProgressBar::chunk {{ background: {PAL[status if status in PAL else 'accent']}; border-radius: 3px; }}")
    return b


def page_shell(title, subtitle=""):
    w = QWidget()
    w.setObjectName("page")
    lay = QVBoxLayout(w)
    lay.setContentsMargins(24, 20, 24, 20)
    lay.setSpacing(14)
    lay.addWidget(label(title, "title"))
    if subtitle:
        lay.addWidget(label(subtitle, "muted", True))
    return w, lay


# --------------------------------------------------------------- pages
class DashboardPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.shell, lay = page_shell("Tableau de bord")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(self.shell)
        top = QHBoxLayout()
        self.sub = label("Aucune analyse pour l'instant", "muted")
        top.addWidget(self.sub, 1)
        self.scan_btn = button("Lancer l'analyse complète", True, win.scan_all)
        top.addWidget(self.scan_btn)
        lay.addLayout(top)
        row = QHBoxLayout()
        self.health = self._tile("Santé globale du PC")
        self.prot = self._tile("Protection réseau")
        self.ports = self._tile("Ports ouverts")
        for t in (self.health, self.prot, self.ports):
            row.addWidget(t["frame"], 1)
        lay.addLayout(row)
        lay.addWidget(label("Composants et durée de vie", "h2"))
        self.grid = QGridLayout()
        self.grid.setSpacing(12)
        lay.addLayout(self.grid)
        lay.addStretch(1)
        acts = QHBoxLayout()
        acts.addWidget(button("Fermer les ports à risque", True, win.close_risky))
        acts.addWidget(button("Nettoyer les fichiers temporaires", slot=lambda: win.goto(5)))
        acts.addWidget(button("Optimiser le démarrage", slot=lambda: win.goto(5)))
        self.perf_btn = button("Mode performance", slot=self.toggle_perf)
        self.perf_on = False
        acts.addWidget(self.perf_btn)
        acts.addStretch(1)
        lay.addLayout(acts)

    def _tile(self, title):
        f = card()
        v = QVBoxLayout(f)
        t = {"frame": f, "title": label(title, "muted"), "value": label("—", "big"),
             "bar": bar(0, "accent"), "note": label("", "muted", True)}
        for k in ("title", "value", "bar", "note"):
            v.addWidget(t[k])
        return t

    def _set_tile(self, t, value, pct, status, note):
        t["value"].setText(value)
        t["note"].setText(note)
        t["bar"].setValue(int(pct))
        t["bar"].setStyleSheet(f"QProgressBar::chunk {{ background: {PAL[status]}; border-radius: 3px; }}")

    def toggle_perf(self):
        self.perf_on = not self.perf_on
        self.win.set_perf_mode(self.perf_on, self.perf_btn)

    def on_scan(self, r):
        self.sub.setText(f"Dernière analyse : {time.strftime('%H:%M:%S', time.localtime(r['time']))} — {r['system']['os']}")
        sc = r["score"]
        self._set_tile(self.health, f"{sc} / 100", sc, "ok" if sc >= 80 else "warn" if sc >= 55 else "bad",
                       f"{len(r['issues'])} point(s) à corriger" if r["issues"] else "Aucun problème détecté")
        fw = r["firewall"]
        active = fw["active"]
        self._set_tile(self.prot, "Active" if active else "Inactive" if active is False else "Inconnue",
                       100 if active else 0 if active is False else 50,
                       "ok" if active else "bad" if active is False else "warn",
                       ("Connecté à Internet. " if r["internet"] else "Hors ligne. ") + fw["detail"][:1].upper() + fw["detail"][1:])
        high = [p for p in r["ports"] if p["risk"] == "high"]
        self._set_tile(self.ports, f"{len(high)} à risque", 100 if not high else max(10, 100 - 25 * len(high)),
                       "bad" if high else "ok", f"{len(r['ports'])} ports à l'écoute au total")
        while self.grid.count():
            w = self.grid.takeAt(0).widget()
            if w:
                w.deleteLater()
        for i, c in enumerate(r["components"]):
            f = card()
            v = QVBoxLayout(f)
            v.addWidget(label(c["name"], "muted"))
            v.addWidget(label(c["value"], "big", True))
            pct = c["life"] if c["life"] is not None else (c["pct"] or 0)
            v.addWidget(bar(pct, c["status"] if c["status"] != "unknown" else "warn"))
            v.addWidget(label(STATUS_TXT[c["status"]] + (f" — {c['detail']}" if c["detail"] else ""), "muted", True))
            self.grid.addWidget(f, i // 3, i % 3)


class ComponentsPage(QWidget):
    def __init__(self, win):
        super().__init__()
        shell, lay = page_shell("Composants", "État de chaque composant et durée de vie estimée.")
        o = QVBoxLayout(self)
        o.setContentsMargins(0, 0, 0, 0)
        o.addWidget(shell)
        self.info = label("", "muted", True)
        lay.addWidget(self.info)
        self.t = make_table(["Composant", "État", "Valeur", "Détails"], 3)
        lay.addWidget(self.t, 1)
        lay.addWidget(button("Actualiser", slot=win.scan_all), 0, Qt.AlignmentFlag.AlignLeft)

    def on_scan(self, r):
        s = r["system"]
        self.info.setText(f"{s['host']} — {s['os']} ({s['arch']}) — allumé depuis {s['uptime_h']} h")
        fill(self.t, [(c["name"], STATUS_TXT[c["status"]], c["value"], c["detail"]) for c in r["components"]],
             1, lambda i: r["components"][i]["status"] if r["components"][i]["status"] != "unknown" else "muted")


class PortsPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self.rows = win, []
        shell, lay = page_shell("Ports et réseau",
                                "Fermer un port ajoute une règle de pare-feu réversible ; le programme reste lancé mais n'est plus joignable de l'extérieur.")
        o = QVBoxLayout(self)
        o.setContentsMargins(0, 0, 0, 0)
        o.addWidget(shell)
        tabs = QTabWidget()
        lay.addWidget(tabs, 1)
        p1 = QWidget()
        v = QVBoxLayout(p1)
        self.t = make_table(["Risque", "Protocole", "Port", "Adresse", "Processus", "Service"], 4)
        v.addWidget(self.t, 1)
        h = QHBoxLayout()
        h.addWidget(button("Fermer le port sélectionné", True, self.close_sel))
        h.addWidget(button("Fermer tous les ports à risque", slot=win.close_risky))
        h.addWidget(button("Autoriser ce port", slot=self.allow_sel))
        h.addWidget(button("Rouvrir les ports fermés", slot=win.reopen_all))
        h.addStretch(1)
        v.addLayout(h)
        tabs.addTab(p1, "Ports ouverts")
        p2 = QWidget()
        v2 = QVBoxLayout(p2)
        self.ct = make_table(["Processus", "PID", "Local", "Distant", "Alerte"], 4)
        v2.addWidget(self.ct, 1)
        tabs.addTab(p2, "Connexions actives")

    def on_scan(self, r):
        self.rows = r["ports"]
        fill(self.t, [(RISK_TXT[p["risk"]], p["proto"].upper(), p["port"],
                       p["addr"] + ("" if p["exposed"] else " (local)"), p["process"], p["service"])
                      for p in self.rows], 0, lambda i: RISK_KEY[self.rows[i]["risk"]])
        self.conns = r["connections"]
        fill(self.ct, [(c["process"], c["pid"] or "", c["local"], c["remote"], c["flag"] or "—") for c in self.conns],
             4, lambda i: "bad" if self.conns[i]["flag"] else "muted")

    def _sel(self):
        i = self.t.currentRow()
        return self.rows[i] if 0 <= i < len(self.rows) else None

    def close_sel(self):
        p = self._sel()
        if not p:
            return self.win.toast("Sélectionnez un port dans la liste.")
        if QMessageBox.question(self, "Fermer le port", f"Bloquer {p['proto'].upper()}/{p['port']} ({p['process']}) ?"
                                ) != QMessageBox.StandardButton.Yes:
            return
        run_async(lambda: ports.close_port(self.win.settings, p["proto"], p["port"]), self.win.after_action_tuple)

    def allow_sel(self):
        p = self._sel()
        if not p:
            return self.win.toast("Sélectionnez un port dans la liste.")
        cur = set(self.win.settings.get("allowed_ports") or [])
        cur.add(p["port"])
        self.win.settings.set("allowed_ports", sorted(cur))
        self.win.toast(f"Port {p['port']} autorisé (ignoré par la protection automatique).")
        self.win.scan_all()


class ProtectionPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self._last = win, (0, 0, 0.0)
        shell, lay = page_shell("Protection",
                                "Pare-feu, DNS chiffré et surveillance du trafic. S'active seule dès la connexion à Internet.")
        o = QVBoxLayout(self)
        o.setContentsMargins(0, 0, 0, 0)
        o.addWidget(shell)
        row = QHBoxLayout()
        self.fw, self.net, self.up, self.down = (self._tile(row, t) for t in
                                                 ("Pare-feu", "Internet", "Envoi", "Réception"))
        lay.addLayout(row)
        h = QHBoxLayout()
        self.act = button("Activer la protection maintenant", True, self.activate)
        h.addWidget(self.act)
        h.addWidget(button("Vérifier le réseau local (ARP)", slot=self.arp))
        h.addStretch(1)
        lay.addLayout(h)
        lay.addWidget(label("Journal de protection", "h2"))
        self.log = QListWidget()
        lay.addWidget(self.log, 1)
        self._seen = 0
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(1000)

    def _tile(self, row, title):
        f = card()
        v = QVBoxLayout(f)
        v.addWidget(label(title, "muted"))
        val = label("—", "big")
        v.addWidget(val)
        row.addWidget(f, 1)
        return val

    def tick(self):
        s, r = network.traffic_sample()
        now = time.time()
        ps_, pr, pt = self._last
        if pt:
            dt = max(0.001, now - pt)
            self.up.setText(human((s - ps_) / dt) + "/s")
            self.down.setText(human((r - pr) / dt) + "/s")
        self._last = (s, r, now)
        g = self.win.guard
        self.net.setText("En ligne" if g.online else "Hors ligne" if g.online is False else "—")
        while self._seen < len(g.events):
            ts, ok, msg = g.events[self._seen]
            self._seen += 1
            self.log.insertItem(0, f"{time.strftime('%H:%M:%S', time.localtime(ts))}  {'✔' if ok else '✖'}  {msg}")
            if not ok and self.win.settings.get("notifications"):
                self.win.notify("Sentinel PC", msg)

    def on_scan(self, r):
        a = r["firewall"]["active"]
        self.fw.setText("Actif" if a else "Inactif" if a is False else "Inconnu")

    def activate(self):
        self.act.setEnabled(False)
        run_async(self.win.guard.activate, self._done, self._done)

    def _done(self, _):
        self.act.setEnabled(True)
        self.win.scan_all()

    def arp(self):
        run_async(network.arp_check, lambda r: self.log.insertItem(0, f"{time.strftime('%H:%M:%S')}  {'✔' if r[0] else '⚠'}  ARP : {r[1]}"))


class AddDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Nouveau mot de passe")
        f = QFormLayout(self)
        self.site, self.user, self.pw, self.note = QLineEdit(), QLineEdit(), QLineEdit(), QLineEdit()
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        gen = button("Générer", slot=lambda: self.pw.setText(generate_password()))
        show = QCheckBox("Afficher")
        show.toggled.connect(lambda c: self.pw.setEchoMode(QLineEdit.EchoMode.Normal if c else QLineEdit.EchoMode.Password))
        f.addRow("Site / appli", self.site)
        f.addRow("Identifiant", self.user)
        f.addRow("Mot de passe", self.pw)
        row = QHBoxLayout()
        row.addWidget(gen)
        row.addWidget(show)
        f.addRow("", row)
        f.addRow("Note", self.note)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)


class PasswordsPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self.vault = win, Vault()
        shell, lay = page_shell("Mots de passe", "Coffre chiffré (AES-256-GCM). Rien ne quitte votre PC.")
        o = QVBoxLayout(self)
        o.setContentsMargins(0, 0, 0, 0)
        o.addWidget(shell)
        self.stack = QStackedWidget()
        lay.addWidget(self.stack, 1)
        # 0 : création
        c = QWidget()
        v = QVBoxLayout(c)
        v.addWidget(label("Créez votre mot de passe maître. Il ne peut pas être récupéré s'il est perdu.", "muted", True))
        self.m1, self.m2 = QLineEdit(), QLineEdit()
        for m, ph in ((self.m1, "Mot de passe maître (12 caractères minimum)"), (self.m2, "Confirmer")):
            m.setEchoMode(QLineEdit.EchoMode.Password)
            m.setPlaceholderText(ph)
            v.addWidget(m)
        self.cmsg = label("", "muted")
        v.addWidget(self.cmsg)
        v.addWidget(button("Créer le coffre", True, self.create), 0, Qt.AlignmentFlag.AlignLeft)
        v.addStretch(1)
        self.stack.addWidget(c)
        # 1 : déverrouillage
        u = QWidget()
        v = QVBoxLayout(u)
        self.um = QLineEdit()
        self.um.setEchoMode(QLineEdit.EchoMode.Password)
        self.um.setPlaceholderText("Mot de passe maître")
        self.um.returnPressed.connect(self.unlock)
        self.umsg = label("", "muted")
        v.addWidget(self.um)
        v.addWidget(self.umsg)
        v.addWidget(button("Déverrouiller", True, self.unlock), 0, Qt.AlignmentFlag.AlignLeft)
        v.addStretch(1)
        self.stack.addWidget(u)
        # 2 : coffre ouvert
        w = QWidget()
        v = QVBoxLayout(w)
        self.t = make_table(["Site / appli", "Identifiant", "Force", "Note"], 3)
        v.addWidget(self.t, 1)
        h = QHBoxLayout()
        for text, fn, prim in (("Ajouter", self.add, True), ("Copier le mot de passe", self.copy, False),
                               ("Vérifier les fuites", self.leak, False), ("Audit du coffre", self.audit, False),
                               ("Supprimer", self.delete, False), ("Verrouiller", self.lock, False)):
            h.addWidget(button(text, prim, fn))
        h.addStretch(1)
        v.addLayout(h)
        self.vmsg = label("", "muted", True)
        v.addWidget(self.vmsg)
        self.stack.addWidget(w)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.lock)
        self.refresh_state()

    def refresh_state(self):
        self.stack.setCurrentIndex(2 if self.vault.unlocked else 1 if self.vault.exists() else 0)
        if self.vault.unlocked:
            self.reload()
            self.touch()

    def touch(self):
        mins = int(self.win.settings.get("lock_minutes") or 0)
        if mins > 0 and self.vault.unlocked:
            self.timer.start(mins * 60000)

    def create(self):
        a, b = self.m1.text(), self.m2.text()
        if len(a) < 12:
            return self.cmsg.setText("12 caractères minimum.")
        if a != b:
            return self.cmsg.setText("Les deux mots de passe sont différents.")
        self.vault.create(a)
        self.m1.clear()
        self.m2.clear()
        self.refresh_state()

    def unlock(self):
        if self.vault.unlock(self.um.text()):
            self.um.clear()
            self.umsg.setText("")
            self.refresh_state()
        else:
            self.umsg.setText("Mot de passe maître incorrect.")

    def lock(self):
        self.vault.lock()
        self.t.setRowCount(0)
        self.refresh_state()

    def reload(self):
        fill(self.t, [(e["site"], e["user"], strength(e["password"])[1], e["note"]) for e in self.vault.entries])

    def _idx(self):
        i = self.t.currentRow()
        if not 0 <= i < len(self.vault.entries):
            self.vmsg.setText("Sélectionnez une ligne.")
            return None
        return i

    def add(self):
        self.touch()
        d = AddDialog(self)
        if d.exec() == QDialog.DialogCode.Accepted and d.site.text() and d.pw.text():
            self.vault.add(d.site.text(), d.user.text(), d.pw.text(), d.note.text())
            self.reload()

    def delete(self):
        i = self._idx()
        if i is not None and QMessageBox.question(self, "Supprimer", "Supprimer cette entrée ?") == QMessageBox.StandardButton.Yes:
            self.vault.delete(i)
            self.reload()

    def copy(self):
        i = self._idx()
        if i is None:
            return
        pw = self.vault.entries[i]["password"]
        cb = QGuiApplication.clipboard()
        cb.setText(pw)
        QTimer.singleShot(20000, lambda: cb.clear() if cb.text() == pw else None)
        self.vmsg.setText("Copié. Le presse-papiers sera vidé dans 20 secondes.")
        self.touch()

    def leak(self):
        i = self._idx()
        if i is None:
            return
        self.vmsg.setText("Vérification en cours (seuls 5 caractères du hash sont envoyés)…")
        run_async(hibp_count, self._leak_done, None, self.vault.entries[i]["password"])

    def _leak_done(self, n):
        self.vmsg.setText("Impossible de vérifier (hors ligne ?)." if n is None else
                          f"⚠ Ce mot de passe apparaît dans {n} fuites : changez-le." if n else
                          "Ce mot de passe n'apparaît dans aucune fuite connue.")

    def audit(self):
        a = audit(self.vault.entries)
        self.vmsg.setText(f"Faibles : {', '.join(a['weak']) or 'aucun'} — Réutilisés : {', '.join(a['reused']) or 'aucun'}")
        self.touch()


class PerformancePage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self.startup, self.cats = win, [], []
        shell, lay = page_shell("Performance", "Nettoyage, démarrage et processus.")
        o = QVBoxLayout(self)
        o.setContentsMargins(0, 0, 0, 0)
        o.addWidget(shell)
        tabs = QTabWidget()
        lay.addWidget(tabs, 1)
        p = QWidget()
        v = QVBoxLayout(p)
        self.ct = make_table(["Catégorie", "Fichiers", "Taille"], 0)
        self.ct.setSelectionMode(QAbstractItemView.SelectionMode.MultiSelection)
        v.addWidget(self.ct, 1)
        self.cmsg = label("Sélectionnez les catégories à nettoyer. Les fichiers récents (moins de 24 h) sont conservés.", "muted", True)
        v.addWidget(self.cmsg)
        h = QHBoxLayout()
        h.addWidget(button("Analyser", slot=self.scan))
        h.addWidget(button("Nettoyer la sélection", True, self.clean))
        h.addStretch(1)
        v.addLayout(h)
        tabs.addTab(p, "Nettoyage")
        p = QWidget()
        v = QVBoxLayout(p)
        self.st = make_table(["Application", "Portée", "Commande"], 2)
        v.addWidget(self.st, 1)
        h = QHBoxLayout()
        h.addWidget(button("Actualiser", slot=self.load_startup))
        h.addWidget(button("Désactiver au démarrage", True, self.disable))
        h.addStretch(1)
        v.addLayout(h)
        tabs.addTab(p, "Démarrage")
        p = QWidget()
        v = QVBoxLayout(p)
        self.pt = make_table(["Processus", "PID", "CPU %", "Mémoire"], 0)
        v.addWidget(self.pt, 1)
        v.addWidget(button("Actualiser", slot=self.procs), 0, Qt.AlignmentFlag.AlignLeft)
        tabs.addTab(p, "Processus")
        self.scan()
        self.load_startup()
        self.procs()

    def scan(self):
        run_async(performance.scan_temp, self._scan_done)

    def _scan_done(self, r):
        self.cats = list(r.keys())
        fill(self.ct, [(v["label"], v["files"], human(v["bytes"])) for v in r.values()])

    def clean(self):
        keys = [self.cats[i.row()] for i in self.ct.selectionModel().selectedRows()]
        if not keys:
            return self.cmsg.setText("Aucune catégorie sélectionnée.")
        if QMessageBox.question(self, "Nettoyer", "Supprimer définitivement ces fichiers ?") != QMessageBox.StandardButton.Yes:
            return
        run_async(lambda: performance.clean(keys), lambda r: (self.cmsg.setText(
            f"{human(r['freed'])} libérés ({r['files']} fichiers, {r['errors']} ignorés car utilisés)."), self.scan()))

    def load_startup(self):
        run_async(performance.startup_items, self._startup_done)

    def _startup_done(self, items):
        self.startup = items
        fill(self.st, [(i["name"], i["scope"], i["command"]) for i in items])

    def disable(self):
        i = self.st.currentRow()
        if not 0 <= i < len(self.startup):
            return self.win.toast("Sélectionnez une application.")
        ok, msg = performance.disable_startup(self.startup[i])
        self.win.toast(msg if not ok else f"{self.startup[i]['name']} : désactivé au démarrage")
        self.load_startup()

    def procs(self):
        run_async(performance.top_processes, lambda rows: fill(
            self.pt, [(r["name"], r["pid"], f"{r['cpu']:.1f}", f"{r['mem']:.0f} Mo") for r in rows]))


class SettingsPage(QWidget):
    CHECKS = [
        ("auto_protect", "Activer la protection dès la connexion à Internet"),
        ("auto_close_ports", "Fermer automatiquement les ports à risque"),
        ("secure_dns", "Chiffrer les requêtes DNS (DNS-over-TLS / DoH)"),
        ("block_malicious", "Bloquer les sites malveillants (DNS filtrant Quad9)"),
        ("block_tracking", "Bloquer des domaines de pistage et de télémétrie"),
        ("clear_traces", "Effacer les fichiers temporaires à la fermeture"),
        ("scan_on_start", "Analyser le PC à l'ouverture de l'application"),
        ("start_with_system", "Démarrer avec le système"),
        ("notifications", "Notifications"),
    ]

    def __init__(self, win):
        super().__init__()
        self.win, s = win, win.settings
        shell, lay = page_shell("Paramètres")
        o = QVBoxLayout(self)
        o.setContentsMargins(0, 0, 0, 0)
        o.addWidget(shell)
        f = card()
        v = QVBoxLayout(f)
        self.boxes = {}
        for key, text in self.CHECKS:
            cb = QCheckBox(text)
            cb.setChecked(bool(s.get(key)))
            cb.toggled.connect(lambda c, k=key: self.changed(k, c))
            self.boxes[key] = cb
            v.addWidget(cb)
        lay.addWidget(f)
        f2 = card()
        form = QFormLayout(f2)
        self.interval = QComboBox()
        self.interval.addItems(["Manuelle", "Chaque jour", "Chaque semaine"])
        self.interval.setCurrentIndex({"manual": 0, "daily": 1, "weekly": 2}.get(s.get("scan_interval"), 1))
        self.interval.currentIndexChanged.connect(lambda i: s.set("scan_interval", ["manual", "daily", "weekly"][i]))
        self.theme = QComboBox()
        self.theme.addItems(["Sombre", "Clair"])
        self.theme.setCurrentIndex(0 if s.get("theme") == "dark" else 1)
        self.theme.currentIndexChanged.connect(self.set_theme)
        self.life = QSpinBox()
        self.life.setRange(5, 60)
        self.life.setSuffix(" %")
        self.life.setValue(int(s.get("life_alert")))
        self.life.valueChanged.connect(lambda x: s.set("life_alert", x))
        self.lock = QSpinBox()
        self.lock.setRange(0, 120)
        self.lock.setSuffix(" min (0 = jamais)")
        self.lock.setValue(int(s.get("lock_minutes")))
        self.lock.valueChanged.connect(lambda x: s.set("lock_minutes", x))
        self.allowed = QLineEdit(", ".join(str(p) for p in sorted(s.allowed_ports())))
        self.allowed.setPlaceholderText("ex. 22, 8080")
        self.allowed.editingFinished.connect(self.save_ports)
        form.addRow("Fréquence d'analyse", self.interval)
        form.addRow("Alerte durée de vie sous", self.life)
        form.addRow("Verrouillage auto du coffre", self.lock)
        form.addRow("Ports autorisés", self.allowed)
        form.addRow("Thème", self.theme)
        form.addRow("Langue", label("Français"))
        lay.addWidget(f2)
        lay.addStretch(1)

    def save_ports(self):
        out = []
        for x in self.allowed.text().replace(";", ",").split(","):
            x = x.strip()
            if x.isdigit() and 0 < int(x) < 65536:
                out.append(int(x))
        self.win.settings.set("allowed_ports", sorted(set(out)))

    def set_theme(self, i):
        self.win.settings.set("theme", "dark" if i == 0 else "light")
        self.win.apply_theme()

    def changed(self, key, on):
        s, w = self.win.settings, self.win
        s.set(key, on)
        if key == "auto_protect":
            w.guard.start() if on else w.guard.stop()
        elif key == "start_with_system":
            ok, msg = performance.set_autostart(on)
            w.toast("Démarrage automatique " + ("mis à jour" if ok else f"impossible : {msg}"))
        elif key == "block_tracking":
            run_async(lambda: privacy.set_tracking_block(on), w.after_action_tuple)
        elif key in ("secure_dns", "block_malicious"):
            if s.get("secure_dns"):
                prov = "quad9" if s.get("block_malicious") else "cloudflare"
                run_async(lambda: network.enable_secure_dns(prov), w.after_action_tuple)
            else:
                run_async(network.disable_secure_dns, w.after_action_tuple)


# --------------------------------------------------------------- fenêtre principale
NAMES = ["Tableau de bord", "Composants", "Ports et réseau", "Protection", "Mots de passe", "Performance", "Paramètres"]


class MainWindow(QMainWindow):
    def __init__(self, settings):
        super().__init__()
        self.settings, self.scan_result, self.scanning = settings, None, False
        self.setWindowTitle(APP_NAME)
        self.resize(1200, 760)
        self.guard = guardmod.ProtectionGuard(settings)
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        side = QVBoxLayout()
        side.setSpacing(0)
        side.addWidget(label(APP_NAME, "brand"))
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(220)
        self.nav.addItems(NAMES)
        side.addWidget(self.nav, 1)
        h.addLayout(side)
        right = QVBoxLayout()
        right.setSpacing(0)
        if not is_admin():
            right.addWidget(label("Mode lecture : lancez Sentinel PC en administrateur pour appliquer les protections "
                                  "(pare-feu, ports, DNS).", "banner", True))
        self.stack = QStackedWidget()
        self.pages = [DashboardPage(self), ComponentsPage(self), PortsPage(self), ProtectionPage(self),
                      PasswordsPage(self), PerformancePage(self), SettingsPage(self)]
        for p in self.pages:
            self.stack.addWidget(p)
        right.addWidget(self.stack, 1)
        h.addLayout(right, 1)
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon), self)
            self.tray.show()
        self.apply_theme()
        if settings.get("auto_protect"):
            self.guard.start()
        due = {"manual": None, "daily": 86400, "weekly": 604800}.get(settings.get("scan_interval"))
        overdue = due and time.time() - float(settings.get("last_scan") or 0) > due
        if settings.get("scan_on_start") or overdue:
            QTimer.singleShot(300, self.scan_all)
        self.hourly = QTimer(self)
        self.hourly.timeout.connect(self._maybe_scan)
        self.hourly.start(3600 * 1000)

    def _maybe_scan(self):
        due = {"daily": 86400, "weekly": 604800}.get(self.settings.get("scan_interval"))
        if due and time.time() - float(self.settings.get("last_scan") or 0) > due:
            self.scan_all()

    def apply_theme(self):
        PAL.clear()
        PAL.update(PALETTES[self.settings.get("theme") if self.settings.get("theme") in PALETTES else "dark"])
        QApplication.instance().setStyleSheet(qss(PAL))
        if self.scan_result:
            self.on_scan(self.scan_result)

    def goto(self, i):
        self.nav.setCurrentRow(i)

    def toast(self, msg):
        self.statusBar().showMessage(msg, 8000)

    def notify(self, title, msg):
        if self.tray and self.settings.get("notifications"):
            self.tray.showMessage(title, msg, QSystemTrayIcon.MessageIcon.Information, 5000)

    def scan_all(self):
        if self.scanning:
            return
        self.scanning = True
        self.pages[0].scan_btn.setEnabled(False)
        self.toast("Analyse en cours…")
        run_async(service.full_scan, self.on_scan, self.on_fail, self.settings)

    def on_fail(self, msg):
        self.scanning = False
        self.pages[0].scan_btn.setEnabled(True)
        self.toast(f"Erreur : {msg}")

    def on_scan(self, r):
        self.scanning = False
        self.scan_result = r
        self.pages[0].scan_btn.setEnabled(True)
        for p in self.pages:
            if hasattr(p, "on_scan"):
                p.on_scan(r)
        self.toast(f"Analyse terminée — score {r['score']}/100")
        if r["issues"] and self.settings.get("notifications") and self.isVisible():
            self.notify("Sentinel PC", f"{len(r['issues'])} point(s) à corriger")

    def after_action_tuple(self, res):
        ok, msg = res
        self.toast(("✔ " if ok else "✖ ") + (msg or ""))
        self.scan_all()

    def close_risky(self):
        if QMessageBox.question(self, "Fermer les ports à risque",
                                "Bloquer en entrée tous les ports à risque exposés ? (réversible)") != QMessageBox.StandardButton.Yes:
            return
        run_async(lambda: ports.close_risky(self.settings), self.after_action_tuple)

    def reopen_all(self):
        run_async(lambda: ports.reopen_all(self.settings), lambda n: (self.toast(f"{n} règle(s) retirée(s)"), self.scan_all()))

    def set_perf_mode(self, on, btn):
        def done(res):
            ok, msg = res
            btn.setText("Mode performance : activé" if on and ok else "Mode performance")
            self.toast(("✔ " if ok else "✖ ") + msg)
        run_async(lambda: performance.set_performance_mode(on), done)

    def closeEvent(self, e):
        if self.settings.get("clear_traces"):
            performance.clean(["temp", "cache"])
        self.guard.stop()
        e.accept()


def run_gui():
    global BUS
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    BUS = _Bus()
    win = MainWindow(Settings())
    win.show()
    return app.exec()
