"""Interface graphique PySide6 de Sentinel PC (v1.1)."""
import os
import sys
import threading
import time
from collections import deque

import psutil
from PySide6.QtCore import QByteArray, QObject, QPointF, QRectF, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QColor, QGuiApplication, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
                               QDialogButtonBox, QFileDialog, QFormLayout, QFrame, QGridLayout,
                               QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget,
                               QListWidgetItem, QMainWindow, QMessageBox, QProgressBar, QPushButton,
                               QScrollArea, QSizePolicy, QSpinBox, QStackedWidget, QStyle,
                               QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTabWidget,
                               QVBoxLayout, QWidget)

from . import (APP_NAME, __version__, audit as auditmod, firewall, guard as guardmod, integrity,
               intrusion, lan, network, performance, ports, privacy, report, service)
from .settings import Settings
from .utils import human, is_admin
from .vault import Vault, audit, generate_password, hibp_count, strength

PALETTES = {
    "dark": dict(bg="#0a101c", side="#0d1424", panel="#111a2c", border="#1f2d47", text="#e8eef8",
                 muted="#93a4c0", accent="#2dd4bf", on_accent="#04211f", hover="#17243b",
                 ok="#34d399", warn="#fbbf24", bad="#f87171"),
    "light": dict(bg="#f3f6fb", side="#e8eef8", panel="#ffffff", border="#d3dbe9", text="#0f1b2d",
                  muted="#4a5a75", accent="#0d9488", on_accent="#ffffff", hover="#e1e9f6",
                  ok="#0f766e", warn="#b45309", bad="#b91c1c"),
}
PAL = dict(PALETTES["dark"])
STATUS_TXT = {"ok": "Bon", "warn": "À surveiller", "bad": "Critique", "unknown": "Inconnu"}
RISK_TXT = {"high": "Élevé", "medium": "Moyen", "blocked": "Bloqué", "low": "Faible"}
RISK_KEY = {"high": "bad", "medium": "warn", "blocked": "ok", "low": "ok"}
NAV = [("Tableau de bord", "dashboard"), ("Composants", "cpu"), ("Audit sécurité", "audit"),
       ("Ports et réseau", "network"), ("Protection", "shield"), ("Mots de passe", "key"),
       ("Performance", "zap"), ("Paramètres", "gear")]
ICONS = {
    "dashboard": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    "cpu": '<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M19 9h3M19 14h3M2 9h3M2 14h3"/>',
    "audit": '<path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>',
    "network": '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>',
    "key": '<circle cx="7.5" cy="15.5" r="5.5"/><path d="M21 2l-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/>',
    "zap": '<path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>',
    "gear": '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
}


def svg_pixmap(name, color, size=20):
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" '
           f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</svg>')
    r = QSvgRenderer(QByteArray(svg.encode()))
    pm = QPixmap(size * 2, size * 2)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    r.render(p)
    p.end()
    pm.setDevicePixelRatio(2)
    return pm


def tint(hex_, a):
    c = QColor(hex_)
    return f"rgba({c.red()},{c.green()},{c.blue()},{a})"


def qss(p):
    return f"""
* {{ font-family: 'Inter','Segoe UI','Noto Sans',sans-serif; font-size: 13px; color: {p['text']}; }}
QMainWindow, QWidget#root, QStackedWidget, QWidget#page, QScrollArea, QScrollArea > QWidget > QWidget {{ background: {p['bg']}; }}
QScrollArea {{ border: 0; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {p['border']}; border-radius: 4px; min-height: 30px; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QListWidget#nav {{ background: {p['side']}; border: 0; border-right: 1px solid {p['border']}; padding: 10px 10px; outline: 0; }}
QListWidget#nav::item {{ height: 42px; padding-left: 10px; margin-bottom: 2px; border-radius: 10px; color: {p['muted']}; }}
QListWidget#nav::item:hover {{ background: {p['hover']}; }}
QListWidget#nav::item:selected {{ background: {tint(p['accent'], 0.14)}; color: {p['accent']}; font-weight: 600; }}
QLabel#brand {{ background: {p['side']}; font-size: 17px; font-weight: 700; padding: 22px 20px 8px 20px; }}
QLabel#ver {{ background: {p['side']}; color: {p['muted']}; font-size: 11px; padding: 0 20px 10px 20px; }}
QLabel#title {{ font-size: 26px; font-weight: 700; }}
QLabel#h2 {{ font-size: 15px; font-weight: 700; }}
QLabel#muted {{ color: {p['muted']}; }}
QLabel#big {{ font-size: 22px; font-weight: 700; }}
QLabel#banner {{ background: {p['warn']}; color: #1a1300; padding: 9px 16px; font-weight: 600; }}
QFrame#card {{ background: {p['panel']}; border: 1px solid {p['border']}; border-radius: 14px; }}
QFrame#card QLabel {{ background: transparent; }}
QFrame#row {{ background: {p['hover']}; border-radius: 10px; }}
QFrame#row QLabel {{ background: transparent; }}
QPushButton {{ background: {p['hover']}; border: 1px solid {p['border']}; border-radius: 10px; min-height: 38px; padding: 0 16px; font-weight: 500; }}
QPushButton:hover {{ border-color: {p['accent']}; }}
QPushButton:pressed {{ background: {p['border']}; }}
QPushButton:disabled {{ color: {p['muted']}; }}
QPushButton#primary {{ background: {p['accent']}; color: {p['on_accent']}; border: 0; font-weight: 700; }}
QPushButton#primary:hover {{ background: {tint(p['accent'], 0.85)}; }}
QPushButton#primary:disabled {{ background: {p['border']}; color: {p['muted']}; }}
QPushButton#small {{ min-height: 30px; padding: 0 12px; border-radius: 8px; }}
QTableWidget {{ background: {p['panel']}; border: 1px solid {p['border']}; border-radius: 10px; gridline-color: transparent; selection-background-color: {tint(p['accent'], 0.14)}; selection-color: {p['text']}; }}
QTableWidget::item {{ padding: 6px; border-bottom: 1px solid {p['border']}; }}
QHeaderView::section {{ background: {p['side']}; color: {p['muted']}; border: 0; padding: 8px; font-weight: 600; }}
QLineEdit, QComboBox, QSpinBox {{ background: {p['hover']}; border: 1px solid {p['border']}; border-radius: 10px; min-height: 36px; padding: 0 10px; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {p['accent']}; }}
QComboBox QAbstractItemView {{ background: {p['panel']}; selection-background-color: {p['hover']}; }}
QCheckBox {{ min-height: 40px; spacing: 10px; }}
QCheckBox::indicator {{ width: 20px; height: 20px; border-radius: 6px; border: 1px solid {p['border']}; background: {p['hover']}; }}
QCheckBox::indicator:checked {{ background: {p['accent']}; border-color: {p['accent']}; }}
QProgressBar {{ background: {p['border']}; border: 0; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; }}
QTabWidget::pane {{ border: 0; }}
QTabBar::tab {{ background: transparent; color: {p['muted']}; padding: 9px 16px; margin-right: 4px; border-bottom: 2px solid transparent; font-weight: 500; }}
QTabBar::tab:selected {{ color: {p['accent']}; border-bottom: 2px solid {p['accent']}; }}
QListWidget {{ background: {p['panel']}; border: 1px solid {p['border']}; border-radius: 10px; }}
QStatusBar {{ background: {p['side']}; color: {p['muted']}; }}
QDialog {{ background: {p['bg']}; }}
QToolTip {{ background: {p['panel']}; color: {p['text']}; border: 1px solid {p['border']}; }}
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


# --------------------------------------------------------------- widgets
class ScoreGauge(QWidget):
    def __init__(self):
        super().__init__()
        self.value, self.status = 0, "ok"
        self.setMinimumSize(190, 190)

    def set_value(self, v, status):
        self.value, self.status = v, status
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        side = min(self.width(), self.height()) - 24
        rect = QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        pen = QPen(QColor(PAL["border"]), 14, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawArc(rect, 225 * 16, -270 * 16)
        pen.setColor(QColor(PAL[self.status]))
        p.setPen(pen)
        p.drawArc(rect, 225 * 16, int(-270 * 16 * self.value / 100))
        p.setPen(QColor(PAL["text"]))
        f = p.font()
        f.setPointSize(30)
        f.setBold(True)
        p.setFont(f)
        p.drawText(rect.adjusted(0, -8, 0, -8), Qt.AlignmentFlag.AlignCenter, str(int(self.value)))
        f.setPointSize(10)
        f.setBold(False)
        p.setFont(f)
        p.setPen(QColor(PAL["muted"]))
        p.drawText(rect.adjusted(0, 46, 0, 46), Qt.AlignmentFlag.AlignCenter, "sur 100")


class Sparkline(QWidget):
    def __init__(self, color="accent"):
        super().__init__()
        self.data, self.color = deque([0] * 60, maxlen=60), color
        self.setMinimumHeight(54)

    def push(self, v):
        self.data.append(max(0, min(100, v)))
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        pts = [QPointF(i * w / (len(self.data) - 1), h - 4 - (h - 8) * v / 100) for i, v in enumerate(self.data)]
        path = QPainterPath(pts[0])
        for pt in pts[1:]:
            path.lineTo(pt)
        fill = QPainterPath(path)
        fill.lineTo(w, h)
        fill.lineTo(0, h)
        g = QLinearGradient(0, 0, 0, h)
        c = QColor(PAL[self.color])
        c.setAlpha(80)
        g.setColorAt(0, c)
        c.setAlpha(0)
        g.setColorAt(1, c)
        p.fillPath(fill, g)
        p.setPen(QPen(QColor(PAL[self.color]), 2))
        p.drawPath(path)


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


def pill(text, status):
    l = QLabel(text)
    col = PAL.get(status, PAL["muted"]) if status in ("ok", "warn", "bad") else PAL["muted"]
    l.setStyleSheet(f"background:{tint(col, 0.16)};color:{col};border-radius:10px;padding:3px 10px;font-weight:600;font-size:12px")
    l.setAlignment(Qt.AlignmentFlag.AlignCenter)
    l.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
    return l


def button(text, primary=False, slot=None, small=False):
    b = QPushButton(text)
    if primary:
        b.setObjectName("primary")
    elif small:
        b.setObjectName("small")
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
    t.setShowGrid(False)
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setDefaultSectionSize(38)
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
                f = it.font()
                f.setBold(True)
                it.setFont(f)
            t.setItem(r, c, it)


def bar(value, status):
    b = QProgressBar()
    b.setRange(0, 100)
    b.setValue(int(max(0, min(100, value or 0))))
    b.setTextVisible(False)
    b.setStyleSheet(f"QProgressBar::chunk {{ background: {PAL.get(status, PAL['accent'])}; border-radius: 3px; }}")
    return b


def page_shell(title, subtitle=""):
    """Retourne (widget_de_la_page, layout_du_contenu, layout_de_l_en-tête)."""
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    w = QWidget()
    w.setObjectName("page")
    scroll.setWidget(w)
    lay = QVBoxLayout(w)
    lay.setContentsMargins(28, 24, 28, 24)
    lay.setSpacing(16)
    head = QHBoxLayout()
    left = QVBoxLayout()
    left.setSpacing(2)
    left.addWidget(label(title, "title"))
    if subtitle:
        left.addWidget(label(subtitle, "muted", True))
    head.addLayout(left, 1)
    lay.addLayout(head)
    return scroll, lay, head


def mount(page, scroll):
    o = QVBoxLayout(page)
    o.setContentsMargins(0, 0, 0, 0)
    o.addWidget(scroll)


# --------------------------------------------------------------- pages
class DashboardPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self.net_last = win, (0, 0, 0.0)
        shell, lay, head = page_shell("Tableau de bord", "Vue d'ensemble de la santé et de la sécurité du PC")
        mount(self, shell)
        self.scan_btn = button("Lancer l'analyse complète", True, win.scan_all)
        head.addWidget(self.scan_btn, 0, Qt.AlignmentFlag.AlignTop)
        row = QHBoxLayout()
        row.setSpacing(14)
        # santé
        c1 = card()
        v = QVBoxLayout(c1)
        v.addWidget(label("Santé du PC", "h2"))
        self.gauge = ScoreGauge()
        v.addWidget(self.gauge, 1)
        self.gnote = label("Analyse en attente…", "muted", True)
        self.gnote.setAlignment(Qt.AlignmentFlag.AlignCenter)
        v.addWidget(self.gnote)
        row.addWidget(c1, 4)
        # protection
        c2 = card()
        self.prot_l = QVBoxLayout(c2)
        self.prot_l.addWidget(label("Protection", "h2"))
        self.prot_rows = QVBoxLayout()
        self.prot_l.addLayout(self.prot_rows)
        self.prot_l.addStretch(1)
        row.addWidget(c2, 5)
        # activité
        c3 = card()
        v = QVBoxLayout(c3)
        v.addWidget(label("Activité en direct", "h2"))
        self.cpu_l, self.ram_l, self.net_l = label("Processeur", "muted"), label("Mémoire", "muted"), label("Réseau", "muted")
        self.cpu_s, self.ram_s = Sparkline("accent"), Sparkline("warn")
        for w in (self.cpu_l, self.cpu_s, self.ram_l, self.ram_s, self.net_l):
            v.addWidget(w)
        row.addWidget(c3, 4)
        lay.addLayout(row)
        # points à corriger
        self.issues_card = card()
        self.issues_l = QVBoxLayout(self.issues_card)
        lay.addWidget(self.issues_card)
        # composants
        lay.addWidget(label("Composants et durée de vie", "h2"))
        self.grid = QGridLayout()
        self.grid.setSpacing(12)
        lay.addLayout(self.grid)
        acts = QHBoxLayout()
        acts.addWidget(button("Fermer les ports à risque", True, win.close_risky))
        acts.addWidget(button("Nettoyer les fichiers temporaires", slot=lambda: win.goto(6)))
        acts.addWidget(button("Optimiser le démarrage", slot=lambda: win.goto(6)))
        self.perf_btn = button("Mode performance", slot=self.toggle_perf)
        self.perf_on = False
        acts.addWidget(self.perf_btn)
        acts.addStretch(1)
        lay.addLayout(acts)
        lay.addStretch(1)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(1000)
        psutil.cpu_percent(None)

    def tick(self):
        cpu = psutil.cpu_percent(None)
        vm = psutil.virtual_memory().percent
        self.cpu_s.push(cpu)
        self.ram_s.push(vm)
        self.cpu_l.setText(f"Processeur : {cpu:.0f} %")
        self.ram_l.setText(f"Mémoire : {vm:.0f} %")
        s, r = network.traffic_sample()
        now = time.time()
        ps_, pr, pt = self.net_last
        if pt:
            dt = max(0.001, now - pt)
            self.net_l.setText(f"Réseau : envoi {human((s - ps_) / dt)}/s — réception {human((r - pr) / dt)}/s")
        self.net_last = (s, r, now)

    def toggle_perf(self):
        self.perf_on = not self.perf_on
        self.win.set_perf_mode(self.perf_on, self.perf_btn)

    @staticmethod
    def _clear(layout):
        while layout.count():
            it = layout.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
            elif it.layout():
                DashboardPage._clear(it.layout())

    def _prot_row(self, name, text, status):
        r = QHBoxLayout()
        r.addWidget(label(name))
        r.addStretch(1)
        r.addWidget(pill(text, status))
        w = QWidget()
        w.setLayout(r)
        self.prot_rows.addWidget(w)

    def on_scan(self, r):
        sc = r["score"]
        st = "ok" if sc >= 80 else "warn" if sc >= 55 else "bad"
        self.gauge.set_value(sc, st)
        n = len(r["issues"])
        self.gnote.setText(f"{n} point(s) à corriger" if n else "Aucun problème détecté")
        self.cpu_l.setText("Processeur")
        self._clear(self.prot_rows)
        fw = r["firewall"]["active"]
        self._prot_row("Pare-feu", "Actif" if fw else "Inactif" if fw is False else "Inconnu", "ok" if fw else "bad" if fw is False else "warn")
        self._prot_row("Internet", "En ligne" if r["internet"] else "Hors ligne", "ok" if r["internet"] else "warn")
        high = sum(p["risk"] == "high" for p in r["ports"])
        self._prot_row("Ports à risque", str(high) if high else "Aucun", "bad" if high else "ok")
        self._prot_row("DNS chiffré", "Activé" if self.win.settings.get("secure_dns") else "Désactivé",
                       "ok" if self.win.settings.get("secure_dns") else "warn")
        self._prot_row("Surveillance continue", "Active" if self.win.guard.running else "Arrêtée",
                       "ok" if self.win.guard.running else "warn")
        for cid, name in (("antivirus", "Antivirus"), ("encryption", "Disque chiffré")):
            c = next((x for x in r.get("audit", []) if x["id"] == cid), None)
            if c:
                self._prot_row(name, STATUS_TXT[c["status"]], c["status"] if c["status"] != "unknown" else "warn")
        # points à corriger
        self._clear(self.issues_l)
        self.issues_l.addWidget(label("Points à corriger", "h2"))
        if not r["issues"]:
            self.issues_l.addWidget(pill("Tout est en ordre", "ok"), 0, Qt.AlignmentFlag.AlignLeft)
        for it in r["issues"][:8]:
            row = QFrame()
            row.setObjectName("row")
            h = QHBoxLayout(row)
            h.setContentsMargins(12, 6, 12, 6)
            h.addWidget(label(it["text"], wrap=True), 1)
            act = it["action"]
            h.addWidget(button("Corriger" if act and not act.startswith("goto") else "Voir", small=True,
                               slot=lambda a=act: self.win.do_action(a)))
            self.issues_l.addWidget(row)
        if len(r["issues"]) > 8:
            self.issues_l.addWidget(label(f"… et {len(r['issues']) - 8} autre(s) dans l'onglet Audit sécurité", "muted"))
        # composants
        self._clear(self.grid)
        for i, c in enumerate(r["components"]):
            f = card()
            v = QVBoxLayout(f)
            top = QHBoxLayout()
            top.addWidget(label(c["name"], "muted"), 1)
            top.addWidget(pill(STATUS_TXT[c["status"]], c["status"]))
            v.addLayout(top)
            v.addWidget(label(c["value"], "big", True))
            pct = c["life"] if c["life"] is not None else (c["pct"] or 0)
            v.addWidget(bar(pct, c["status"] if c["status"] != "unknown" else "warn"))
            if c["detail"]:
                v.addWidget(label(c["detail"], "muted", True))
            self.grid.addWidget(f, i // 3, i % 3)


class ComponentsPage(QWidget):
    def __init__(self, win):
        super().__init__()
        shell, lay, head = page_shell("Composants", "État de chaque composant et durée de vie estimée")
        mount(self, shell)
        head.addWidget(button("Actualiser", slot=win.scan_all), 0, Qt.AlignmentFlag.AlignTop)
        self.info = label("", "muted", True)
        lay.addWidget(self.info)
        self.t = make_table(["Composant", "État", "Valeur", "Détails"], 3)
        self.t.setMinimumHeight(380)
        lay.addWidget(self.t, 1)

    def on_scan(self, r):
        s = r["system"]
        self.info.setText(f"{s['host']} — {s['os']} ({s['arch']}) — allumé depuis {s['uptime_h']} h")
        fill(self.t, [(c["name"], STATUS_TXT[c["status"]], c["value"], c["detail"]) for c in r["components"]],
             1, lambda i: r["components"][i]["status"] if r["components"][i]["status"] != "unknown" else "warn")


class AuditPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self.checks, self.changes = win, [], None
        shell, lay, head = page_shell("Audit sécurité", "Configuration du système et intégrité des fichiers critiques")
        mount(self, shell)
        self.summary = QHBoxLayout()
        head.addLayout(self.summary)
        tabs = QTabWidget()
        lay.addWidget(tabs, 1)
        # audit
        p = QWidget()
        v = QVBoxLayout(p)
        self.t = make_table(["État", "Contrôle", "Détail"], 2)
        self.t.setMinimumHeight(340)
        self.t.itemSelectionChanged.connect(self.show_advice)
        v.addWidget(self.t, 1)
        self.advice = label("Sélectionnez un contrôle pour voir le conseil.", "muted", True)
        v.addWidget(self.advice)
        h = QHBoxLayout()
        h.addWidget(button("Relancer l'audit", True, win.scan_all))
        h.addWidget(button("Corriger le point sélectionné", slot=self.fix_sel))
        h.addWidget(button("Exporter le rapport (HTML)", slot=self.export))
        h.addStretch(1)
        v.addLayout(h)
        tabs.addTab(p, "Audit de sécurité")
        # intégrité
        p = QWidget()
        v = QVBoxLayout(p)
        v.addWidget(label("Surveille les fichiers sensibles (comptes, sudo, SSH, hosts, tâches planifiées, démarrage) et vos dossiers : "
                          "toute modification, ajout ou suppression est signalé.", "muted", True))
        self.it = make_table(["Changement", "Fichier"], 1)
        self.it.setMinimumHeight(260)
        v.addWidget(self.it, 1)
        self.imsg = label("", "muted", True)
        v.addWidget(self.imsg)
        h = QHBoxLayout()
        h.addWidget(button("Vérifier maintenant", True, self.verify))
        h.addWidget(button("Créer / mettre à jour la référence", slot=self.baseline))
        h.addWidget(button("Ajouter un dossier à surveiller", slot=self.add_dir))
        h.addStretch(1)
        v.addLayout(h)
        tabs.addTab(p, "Intégrité des fichiers")
        self.refresh_dirs()

    def refresh_dirs(self):
        d = self.win.settings.get("watch_dirs") or []
        self.imsg.setText("Dossiers surveillés en plus : " + (", ".join(d) if d else "aucun"))

    def on_scan(self, r):
        self.checks = r.get("audit", [])
        fill(self.t, [(STATUS_TXT[c["status"]], c["title"], c["detail"]) for c in self.checks], 0,
             lambda i: self.checks[i]["status"] if self.checks[i]["status"] != "unknown" else "warn")
        while self.summary.count():
            w = self.summary.takeAt(0).widget()
            if w:
                w.deleteLater()
        for st in ("bad", "warn", "ok"):
            n = sum(c["status"] == st for c in self.checks)
            self.summary.addWidget(pill(f"{n} {STATUS_TXT[st].lower()}", st))

    def show_advice(self):
        i = self.t.currentRow()
        if 0 <= i < len(self.checks):
            c = self.checks[i]
            txt = c["advice"] or "Rien à faire pour ce contrôle."
            self.advice.setText(f"{c['title']} — {txt}" + ("  (correction automatique disponible)" if c["fix"] else ""))

    def fix_sel(self):
        i = self.t.currentRow()
        if not 0 <= i < len(self.checks):
            return self.win.toast("Sélectionnez un contrôle.")
        c = self.checks[i]
        if not c["fix"]:
            return self.win.toast("Pas de correction automatique : " + (c["advice"] or "rien à corriger"))
        self.win.do_action(c["fix"])

    def export(self):
        if not self.win.scan_result:
            return self.win.toast("Lancez d'abord une analyse.")
        path, _ = QFileDialog.getSaveFileName(self, "Exporter le rapport", os.path.join(os.path.expanduser("~"), "rapport-sentinelpc.html"), "HTML (*.html)")
        if path:
            report.export_html(path, self.win.scan_result)
            self.win.toast(f"Rapport enregistré : {path}")

    def baseline(self):
        run_async(lambda: integrity.create_baseline(self.win.settings.get("watch_dirs")),
                  lambda n: (self.win.toast(f"Référence créée ({n} fichiers)"), self.it.setRowCount(0)))

    def verify(self):
        run_async(lambda: integrity.check(self.win.settings.get("watch_dirs")), self._verified)

    def _verified(self, r):
        if r is None:
            return self.win.toast("Aucune référence : cliquez d'abord sur « Créer / mettre à jour la référence ».")
        rows = [("Modifié", p) for p in r["modified"]] + [("Ajouté", p) for p in r["added"]] + [("Supprimé", p) for p in r["removed"]]
        fill(self.it, rows, 0, lambda i: "bad" if rows[i][0] != "Ajouté" else "warn")
        self.win.toast("Aucun changement détecté." if not rows else f"{len(rows)} changement(s) détecté(s) !")

    def add_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Dossier à surveiller")
        if d:
            cur = list(self.win.settings.get("watch_dirs") or [])
            if d not in cur:
                cur.append(d)
            self.win.settings.set("watch_dirs", cur)
            self.refresh_dirs()
            self.win.toast("Dossier ajouté : recréez la référence pour l'inclure.")


class PortsPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self.rows, self.devices, self.intr = win, [], [], []
        shell, lay, head = page_shell("Ports et réseau",
                                      "Fermer un port ajoute une règle de pare-feu réversible : le programme reste lancé mais n'est plus joignable de l'extérieur")
        mount(self, shell)
        tabs = QTabWidget()
        lay.addWidget(tabs, 1)
        p1 = QWidget()
        v = QVBoxLayout(p1)
        self.t = make_table(["Risque", "Protocole", "Port", "Adresse", "Processus", "Service"], 4)
        self.t.setMinimumHeight(320)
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
        self.ct.setMinimumHeight(320)
        v2.addWidget(self.ct, 1)
        tabs.addTab(p2, "Connexions actives")
        p3 = QWidget()
        v3 = QVBoxLayout(p3)
        self.dmsg = label("Détecte tous les appareils connectés à votre réseau Wi-Fi/Ethernet pour repérer un intrus.", "muted", True)
        v3.addWidget(self.dmsg)
        self.dt = make_table(["Statut", "Adresse IP", "Adresse MAC", "Nom"], 3)
        self.dt.setMinimumHeight(280)
        v3.addWidget(self.dt, 1)
        h = QHBoxLayout()
        self.scan_lan_btn = button("Rechercher les appareils", True, self.scan_lan)
        h.addWidget(self.scan_lan_btn)
        h.addWidget(button("Marquer tous comme connus", slot=self.trust_all))
        h.addStretch(1)
        v3.addLayout(h)
        tabs.addTab(p3, "Appareils du réseau")
        p4 = QWidget()
        v4 = QVBoxLayout(p4)
        self.imsg = label("Tentatives de connexion échouées (SSH, session, RDP) sur la dernière heure.", "muted", True)
        v4.addWidget(self.imsg)
        self.xt = make_table(["Adresse IP", "Tentatives", "Statut"], 0)
        self.xt.setMinimumHeight(280)
        v4.addWidget(self.xt, 1)
        h = QHBoxLayout()
        h.addWidget(button("Actualiser", True, self.load_intr))
        h.addWidget(button("Bloquer l'IP sélectionnée", slot=self.block_sel))
        h.addWidget(button("Débloquer toutes les IP", slot=self.unblock_all))
        h.addStretch(1)
        v4.addLayout(h)
        tabs.addTab(p4, "Tentatives d'intrusion")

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

    def scan_lan(self):
        self.scan_lan_btn.setEnabled(False)
        self.dmsg.setText("Recherche en cours (10 à 20 secondes)…")
        run_async(lambda: lan.scan_devices(self.win.settings.get("known_devices")), self._lan_done,
                  lambda e: (self.scan_lan_btn.setEnabled(True), self.dmsg.setText(f"Erreur : {e}")))

    def _lan_done(self, res):
        self.scan_lan_btn.setEnabled(True)
        self.devices, msg = res
        new = [d for d in self.devices if not d["known"]]
        self.dmsg.setText(f"{msg} — {len(self.devices)} appareil(s), {len(new)} nouveau(x)" +
                          (" : vérifiez qu'ils vous appartiennent." if new else "."))
        fill(self.dt, [("Ce PC" if d["me"] else "Connu" if d["known"] else "NOUVEAU", d["ip"], d["mac"], d["host"])
                       for d in self.devices], 0, lambda i: "ok" if self.devices[i]["known"] else "warn")
        if new and self.win.settings.get("notifications"):
            self.win.notify("Sentinel PC", f"{len(new)} nouvel(le) appareil(s) sur le réseau")

    def trust_all(self):
        macs = set(self.win.settings.get("known_devices") or [])
        macs |= {d["mac"] for d in self.devices if d["mac"]}
        self.win.settings.set("known_devices", sorted(macs))
        self.win.toast("Appareils marqués comme connus.")
        self.scan_lan()

    def load_intr(self):
        self.imsg.setText("Lecture des journaux…")
        run_async(lambda: intrusion.failed_logins(1), self._intr_done)

    def _intr_done(self, r):
        self.intr = r["by_ip"]
        blocked = set(self.win.settings.get("blocked_ips") or [])
        self.imsg.setText(f"{r['total']} échec(s) de connexion sur 1 h ({r['source'] or 'source indisponible'}) {r['error']}")
        fill(self.xt, [(ip, n, "Bloquée" if ip in blocked else "—") for ip, n in self.intr], 1,
             lambda i: "bad" if self.intr[i][1] >= int(self.win.settings.get("brute_threshold")) else "warn")

    def block_sel(self):
        i = self.xt.currentRow()
        if not 0 <= i < len(self.intr):
            return self.win.toast("Sélectionnez une adresse IP.")
        ip = self.intr[i][0]

        def job():
            ok, msg = firewall.block_ip(ip)
            if ok:
                cur = set(self.win.settings.get("blocked_ips") or [])
                cur.add(ip)
                self.win.settings.set("blocked_ips", sorted(cur))
            return ok, msg or f"IP {ip} bloquée"
        run_async(job, lambda res: (self.win.toast(("✔ " if res[0] else "✖ ") + res[1]), self.load_intr()))

    def unblock_all(self):
        def job():
            n = 0
            for ip in list(self.win.settings.get("blocked_ips") or []):
                if firewall.unblock_ip(ip)[0]:
                    n += 1
            self.win.settings.set("blocked_ips", [])
            return n
        run_async(job, lambda n: (self.win.toast(f"{n} IP débloquée(s)"), self.load_intr()))


class ProtectionPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win, self._last = win, (0, 0, 0.0)
        shell, lay, head = page_shell("Protection",
                                      "Pare-feu, DNS chiffré et surveillance continue : s'active seule dès la connexion à Internet")
        mount(self, shell)
        row = QHBoxLayout()
        row.setSpacing(14)
        self.fw, self.net, self.up, self.down = (self._tile(row, t) for t in ("Pare-feu", "Internet", "Envoi", "Réception"))
        lay.addLayout(row)
        h = QHBoxLayout()
        self.act = button("Activer la protection maintenant", True, self.activate)
        h.addWidget(self.act)
        h.addWidget(button("Vérifier le réseau local (ARP)", slot=self.arp))
        h.addStretch(1)
        lay.addLayout(h)
        lay.addWidget(label("Journal de protection", "h2"))
        self.log = QListWidget()
        self.log.setMinimumHeight(300)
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
            self.log.insertItem(0, f"{time.strftime('%H:%M:%S', time.localtime(ts))}   {'✔' if ok else '⚠'}   {msg}")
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
        run_async(network.arp_check, lambda r: self.log.insertItem(0, f"{time.strftime('%H:%M:%S')}   {'✔' if r[0] else '⚠'}   ARP : {r[1]}"))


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
        shell, lay, head = page_shell("Mots de passe", "Coffre chiffré (AES-256-GCM) : rien ne quitte votre PC")
        mount(self, shell)
        self.stack = QStackedWidget()
        self.stack.setMinimumHeight(420)
        lay.addWidget(self.stack, 1)
        c = card()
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
        u = card()
        v = QVBoxLayout(u)
        self.um = QLineEdit()
        self.um.setEchoMode(QLineEdit.EchoMode.Password)
        self.um.setPlaceholderText("Mot de passe maître")
        self.um.returnPressed.connect(self.unlock)
        self.umsg = label("", "muted")
        v.addWidget(label("Coffre verrouillé", "h2"))
        v.addWidget(self.um)
        v.addWidget(self.umsg)
        v.addWidget(button("Déverrouiller", True, self.unlock), 0, Qt.AlignmentFlag.AlignLeft)
        v.addStretch(1)
        self.stack.addWidget(u)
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
        shell, lay, head = page_shell("Performance", "Nettoyage, applications au démarrage et processus")
        mount(self, shell)
        tabs = QTabWidget()
        lay.addWidget(tabs, 1)
        p = QWidget()
        v = QVBoxLayout(p)
        self.ct = make_table(["Catégorie", "Fichiers", "Taille"], 0)
        self.ct.setSelectionMode(QAbstractItemView.SelectionMode.MultiSelection)
        self.ct.setMinimumHeight(200)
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
        self.st.setMinimumHeight(260)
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
        self.pt.setMinimumHeight(260)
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
        ("watch_new_ports", "Alerter quand un nouveau port s'ouvre"),
        ("auto_block_bruteforce", "Bloquer automatiquement les IP qui tentent de forcer une connexion"),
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
        shell, lay, head = page_shell("Paramètres", "Protection, confidentialité et apparence")
        mount(self, shell)
        f = card()
        v = QVBoxLayout(f)
        v.addWidget(label("Protection et confidentialité", "h2"))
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
        form.setVerticalSpacing(10)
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
        self.brute = QSpinBox()
        self.brute.setRange(3, 50)
        self.brute.setSuffix(" échecs / heure")
        self.brute.setValue(int(s.get("brute_threshold")))
        self.brute.valueChanged.connect(lambda x: s.set("brute_threshold", x))
        self.allowed = QLineEdit(", ".join(str(p) for p in sorted(s.allowed_ports())))
        self.allowed.setPlaceholderText("ex. 22, 8080")
        self.allowed.editingFinished.connect(self.save_ports)
        form.addRow("Fréquence d'analyse", self.interval)
        form.addRow("Alerte durée de vie sous", self.life)
        form.addRow("Seuil de blocage brute force", self.brute)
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
class MainWindow(QMainWindow):
    def __init__(self, settings):
        super().__init__()
        self.settings, self.scan_result, self.scanning = settings, None, False
        self.setWindowTitle(APP_NAME)
        self.resize(1280, 820)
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
        side.addWidget(label(f"Version {__version__}", "ver"))
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(230)
        self.nav.setIconSize(self.nav.iconSize().expandedTo(self.nav.iconSize()))
        for name, _ic in NAV:
            self.nav.addItem(QListWidgetItem(name))
        side.addWidget(self.nav, 1)
        h.addLayout(side)
        right = QVBoxLayout()
        right.setSpacing(0)
        if not is_admin():
            right.addWidget(label("Mode lecture : lancez Sentinel PC en administrateur pour appliquer les protections "
                                  "(pare-feu, ports, DNS).", "banner", True))
        self.stack = QStackedWidget()
        self.pages = [DashboardPage(self), ComponentsPage(self), AuditPage(self), PortsPage(self),
                      ProtectionPage(self), PasswordsPage(self), PerformancePage(self), SettingsPage(self)]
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

    def _nav_icons(self):
        for i, (_n, ic) in enumerate(NAV):
            from PySide6.QtGui import QIcon
            icon = QIcon()
            icon.addPixmap(svg_pixmap(ic, PAL["muted"]), QIcon.Mode.Normal)
            icon.addPixmap(svg_pixmap(ic, PAL["accent"]), QIcon.Mode.Selected)
            self.nav.item(i).setIcon(icon)

    def apply_theme(self):
        PAL.clear()
        PAL.update(PALETTES[self.settings.get("theme") if self.settings.get("theme") in PALETTES else "dark"])
        QApplication.instance().setStyleSheet(qss(PAL))
        self._nav_icons()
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

    def do_action(self, action):
        if not action:
            return
        if action.startswith("goto:"):
            return self.goto(int(action.split(":")[1]))
        if action == "close_ports":
            return self.close_risky()
        run_async(lambda: auditmod.fix(action), self.after_action_tuple)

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
