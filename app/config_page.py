"""
app/config_page.py
The Config page: API keys (with how to get each one), settings and detection rules.

Three tabs:

* **API keys** - one card per online service: what it gives, the free plan,
  step-by-step how to get the key, links to the sign-up and key pages, and a
  field to save, test or remove the key.  Keys go to the OS keyring only.
* **Settings** - dark or light mode, how folders are scanned, where scans are
  saved, how long to wait for a service.  Every change is saved at once.
* **Detection rules** - the whitelist and the risk-score weights (YAML files).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from PyQt6.QtCore import QObject, Qt, QThread, QUrl, pyqtSignal
from PyQt6.QtGui import QCursor, QDesktopServices
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app import theme
from core import settings
from core.enrichment.keys import delete_api_key, get_api_key, set_api_key
from core.enrichment.manager import _PROVIDER_CLASSES
from core.scan_csv import data_dir

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
WHITELIST_PATH: Path = _DATA_DIR / "whitelist.yaml"
WEIGHTS_PATH: Path = _DATA_DIR / "scoring_weights.yaml"


@dataclass(frozen=True)
class Service:
    slug: str
    name: str
    gives: str
    free_plan: str
    steps: tuple[str, ...]
    signup_url: str
    key_url: str
    needs_key: bool = True        # False: the key is optional


SERVICES: tuple[Service, ...] = (
    Service(
        "virustotal", "VirusTotal",
        "Verdicts of about 70 antivirus engines and URL scanners for IPs, domains, links and file hashes.",
        "Free community key: 4 lookups a minute, 500 a day.",
        ("Open the sign-up page and create a free account (or sign in with Google).",
         "Confirm the e-mail VirusTotal sends you, then sign in.",
         "Click your profile picture (top right) and choose API key.",
         "Copy the key, paste it below, press Save, then Test."),
        "https://www.virustotal.com/gui/join-us", "https://www.virustotal.com/gui/my-apikey"),
    Service(
        "abuseipdb", "AbuseIPDB",
        "How often an IP address was reported for spam, scanning or attacks (abuse confidence 0-100 %).",
        "Free plan: 1,000 IP checks a day.",
        ("Open the sign-up page and register a free account.",
         "Confirm your e-mail address and sign in.",
         "Open Account > API (the key page button below).",
         "Press Create Key, give it a name (e.g. MailIntel) and copy the key.",
         "Paste it below, press Save, then Test."),
        "https://www.abuseipdb.com/register", "https://www.abuseipdb.com/account/api"),
    Service(
        "otx", "AlienVault OTX",
        "Community threat reports (pulses) that mention an IP, domain, link or file hash.",
        "Free; generous limits for single lookups.",
        ("Open the sign-up page and create a free OTX account.",
         "Confirm your e-mail address and sign in.",
         "Open Settings (the key page button below); your OTX Key is shown at the top.",
         "Copy the key, paste it below, press Save, then Test."),
        "https://otx.alienvault.com/accounts/signup", "https://otx.alienvault.com/settings"),
    Service(
        "abusech", "abuse.ch (URLhaus, ThreatFox, MalwareBazaar)",
        "Known malware links, indicators of compromise and malware file hashes.",
        "Free Auth-Key, one key for all three abuse.ch services.",
        ("Open the abuse.ch Authentication Portal.",
         "Sign in with an existing Google, GitHub, LinkedIn or X account.",
         "In the Optional section, press Generate Key next to Auth-Key.",
         "Copy the key, paste it below, press Save, then Test."),
        "https://auth.abuse.ch/", "https://auth.abuse.ch/"),
    Service(
        "ipinfo", "IPinfo (optional)",
        "Location and network of an IP. Without a token MailIntel uses ipwho.is, which needs no key.",
        "Free plan: 50,000 lookups a month (more than ipwho.is allows).",
        ("Open the sign-up page and create a free IPinfo account.",
         "Confirm your e-mail address and sign in.",
         "Open the token page (button below) and copy your access token.",
         "Paste it below, press Save, then Test."),
        "https://ipinfo.io/signup", "https://ipinfo.io/account/token", needs_key=False),
)

KEYLESS: tuple[tuple[str, str, str], ...] = (
    ("ipinfo", "ipwho.is", "Location of an IP (used while no IPinfo token is saved)"),
    ("shodan", "Shodan InternetDB", "Open ports, software and tags of an IP"),
    ("rdap", "RDAP", "Who registered a domain and when"),
)


def test_service(slug: str, key: str | None) -> tuple[bool, str]:
    """Ask the service once with ``key``; (works, message)."""
    try:
        return _PROVIDER_CLASSES[slug](api_key=key).test_connectivity()
    except Exception as exc:  # noqa: BLE001 - shown to the user
        return False, str(exc)


def masked(key: str) -> str:
    return key[:4] + "••••" + key[-4:] if len(key) > 10 else "••••••••"


class _TestThread(QThread):
    done = pyqtSignal(str, bool, str)       # slug, works, message

    def __init__(self, slug: str, key: str | None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._slug, self._key = slug, key

    def run(self) -> None:
        ok, msg = test_service(self._slug, self._key)
        self.done.emit(self._slug, ok, msg)


# ----------------------------------------------------------------------------- styles
_CARD = "QFrame#cfgCard { background: #202530; border: 1px solid #2a3140; border-radius: 10px; }"
_PRIMARY = """
    QPushButton { background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff;
                  border-radius: 6px; font-weight: 700; font-size: 11px; padding: 0px 14px; }
    QPushButton:hover { background: #00f0ff; color: #0a0e17; }
    QPushButton:disabled { color: #64748b; border-color: #334155; background: transparent; }
"""
_PLAIN = """
    QPushButton { background: #1e2432; color: #cbd5e1; border: 1px solid #2d3748;
                  border-radius: 6px; font-weight: 600; font-size: 11px; padding: 0px 12px; }
    QPushButton:hover { background: #283144; color: #f1f5f9; }
    QPushButton:disabled { color: #475569; }
"""
_LINK = """
    QPushButton { background: transparent; color: #38bdf8; border: none; font-size: 11px;
                  font-weight: 600; padding: 0px 4px; text-align: left; }
    QPushButton:hover { color: #00f0ff; text-decoration: underline; }
"""
_TOGGLE = """
    QPushButton { background: #1e2432; color: #94a3b8; border: 1px solid #2d3748; border-radius: 8px;
                  font-size: 13px; font-weight: 700; padding: 10px 22px; }
    QPushButton:checked { background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff; }
    QPushButton:hover { border: 1px solid #00f0ff; }
"""
_INPUT = """
    QLineEdit, QSpinBox { background: #12141a; border: 1px solid #2d3545; border-radius: 6px;
                          padding: 6px 10px; color: #f1f5f9; font-size: 12px; }
    QLineEdit:focus, QSpinBox:focus { border: 1px solid #00f0ff; }
"""
_OK, _WARN, _BAD, _MUTED = "#10b981", "#f59e0b", "#f43f5e", "#64748b"


def _label(text: str, style: str, wrap: bool = True) -> QLabel:
    lbl = QLabel(text)
    lbl.setStyleSheet(style)
    lbl.setWordWrap(wrap)
    return lbl


def _button(text: str, style: str, slot: Any, height: int = 32) -> QPushButton:
    btn = QPushButton(text)
    btn.setStyleSheet(style)
    btn.setFixedHeight(height)
    btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
    btn.clicked.connect(slot)
    return btn


def _card(title: str, subtitle: str = "") -> tuple[QFrame, QVBoxLayout]:
    card = QFrame()
    card.setObjectName("cfgCard")
    card.setStyleSheet(_CARD)
    box = QVBoxLayout(card)
    box.setContentsMargins(18, 14, 18, 16)
    box.setSpacing(8)
    box.addWidget(_label(title, "color: #f1f5f9; font-size: 15px; font-weight: 800;"))
    if subtitle:
        box.addWidget(_label(subtitle, "color: #94a3b8; font-size: 11px;"))
    return card, box


def _scrolled(content: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setStyleSheet("QScrollArea { background: transparent; }")
    content.setObjectName("contentContainer")
    scroll.setWidget(content)
    return scroll


class ConfigPage(QWidget):
    """Config page.  Signals tell the window to redraw after a change."""

    keys_changed = pyqtSignal()
    theme_changed = pyqtSignal(str)
    rules_changed = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("contentContainer")
        self.key_inputs: dict[str, QLineEdit] = {}
        self.key_status: dict[str, QLabel] = {}
        self.test_buttons: dict[str, QPushButton] = {}
        self.remove_buttons: dict[str, QPushButton] = {}
        self.keyless_status: dict[str, QLabel] = {}
        self._threads: dict[str, _TestThread] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(10)
        title = QLabel("Configuration")
        title.setObjectName("headerTitle")
        layout.addWidget(title)
        sub = QLabel("Set and test the API keys of the online services, change how MailIntel works, "
                     "and switch between dark and light mode.")
        sub.setObjectName("headerSubtitle")
        layout.addWidget(sub)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setStyleSheet("""
            QTabBar::tab { background: transparent; color: #94a3b8; padding: 8px 18px;
                           font-weight: 700; border-bottom: 2px solid transparent; }
            QTabBar::tab:selected { color: #00f0ff; border-bottom: 2px solid #00f0ff; }
            QTabWidget::pane { border: none; }
        """)
        self.tabs.addTab(self._keys_tab(), "🔑  API keys")
        self.tabs.addTab(self._settings_tab(), "⚙  Settings")
        self.tabs.addTab(self._rules_tab(), "🧩  Detection rules")
        layout.addWidget(self.tabs, 1)
        self.refresh()

    # ------------------------------------------------------------------ API keys
    def _keys_tab(self) -> QScrollArea:
        content = QWidget()
        box = QVBoxLayout(content)
        box.setContentsMargins(0, 14, 8, 8)
        box.setSpacing(14)

        intro, ibox = _card("How API keys work")
        for line in (
            "1. Every service below is free. Pick one, follow its steps to get a key, paste the key "
            "in its field and press Save.",
            "2. Press Test to check the key: MailIntel asks the service once and shows the answer here.",
            "3. Keys are kept in the Windows Credential Manager (OS keyring), never in the project folder, "
            "the CSV files or GitHub. Remove deletes a key again.",
            "4. Only indicators (IPs, domains, links, file hashes) are sent to a service, never the text "
            "of a mail. Lookups start only when you ask for them (Dash or Intel page).",
        ):
            ibox.addWidget(_label(line, "color: #cbd5e1; font-size: 12px;"))
        box.addWidget(intro)

        grid = QGridLayout()
        grid.setSpacing(14)
        for n, service in enumerate(SERVICES):
            grid.addWidget(self._service_card(service), n // 2, n % 2)
        grid.addWidget(self._keyless_card(), len(SERVICES) // 2, len(SERVICES) % 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        box.addLayout(grid)
        box.addStretch()
        return _scrolled(content)

    def _service_card(self, service: Service) -> QFrame:
        card, box = _card(service.name)
        badge = "Optional key" if not service.needs_key else "Free key needed"
        box.addWidget(_label(f"{badge}  ·  {service.free_plan}", f"color: {_WARN if service.needs_key else _OK};"
                                                                  " font-size: 11px; font-weight: 700;"))
        box.addWidget(_label(service.gives, "color: #cbd5e1; font-size: 12px;"))
        box.addWidget(_label("HOW TO GET THE KEY", "color: #64748b; font-size: 10px; font-weight: 800;"
                                                   " margin-top: 4px;"))
        for n, step in enumerate(service.steps, 1):
            box.addWidget(_label(f"{n}.  {step}", "color: #94a3b8; font-size: 11px;"))

        links = QHBoxLayout()
        links.setSpacing(6)
        links.addWidget(_button("↗ Open sign-up page", _LINK,
                                lambda: QDesktopServices.openUrl(QUrl(service.signup_url)), 24))
        if service.key_url != service.signup_url:
            links.addWidget(_button("↗ Open key page", _LINK,
                                    lambda: QDesktopServices.openUrl(QUrl(service.key_url)), 24))
        links.addStretch()
        box.addLayout(links)

        row = QHBoxLayout()
        row.setSpacing(6)
        field = QLineEdit()
        field.setEchoMode(QLineEdit.EchoMode.Password)
        field.setPlaceholderText(f"Paste your {service.name.split(' (')[0]} key here")
        field.setFixedHeight(32)
        field.setStyleSheet(_INPUT)
        field.returnPressed.connect(lambda s=service.slug: self.save_key(s))
        row.addWidget(field, 1)
        eye = _button("👁", _PLAIN, lambda: None)
        eye.setCheckable(True)
        eye.setToolTip("Show or hide the key you typed")
        eye.toggled.connect(lambda on, f=field: f.setEchoMode(
            QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password))
        row.addWidget(eye)
        row.addWidget(_button("Save", _PRIMARY, lambda _=False, s=service.slug: self.save_key(s)))
        test = _button("Test", _PLAIN, lambda _=False, s=service.slug: self.test_key(s))
        row.addWidget(test)
        remove = _button("Remove", _PLAIN, lambda _=False, s=service.slug: self.remove_key(s))
        row.addWidget(remove)
        box.addLayout(row)

        status = _label("", f"color: {_MUTED}; font-size: 11px;")
        box.addWidget(status)
        box.addStretch()
        self.key_inputs[service.slug] = field
        self.key_status[service.slug] = status
        self.test_buttons[service.slug] = test
        self.remove_buttons[service.slug] = remove
        return card

    def _keyless_card(self) -> QFrame:
        card, box = _card("Services that need no key",
                          "Always ready. Test checks that this computer can reach them.")
        for slug, name, gives in KEYLESS:
            row = QHBoxLayout()
            text = QVBoxLayout()
            text.setSpacing(0)
            text.addWidget(_label(name, "color: #e2e8f0; font-size: 12px; font-weight: 700;"))
            text.addWidget(_label(gives, "color: #94a3b8; font-size: 11px;"))
            status = _label("Ready", f"color: {_OK}; font-size: 11px; font-weight: 600;")
            text.addWidget(status)
            row.addLayout(text, 1)
            key = f"keyless:{slug}"
            btn = _button("Test", _PLAIN, lambda _=False, k=key: self.test_key(k))
            row.addWidget(btn, 0, Qt.AlignmentFlag.AlignTop)
            box.addLayout(row)
            self.keyless_status[key] = status
            self.test_buttons[key] = btn
        box.addStretch()
        return card

    def _set_status(self, slug: str, text: str, color: str) -> None:
        label = self.key_status.get(slug) or self.keyless_status[slug]
        label.setText(text)
        label.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 600;")

    def _show_key_state(self, slug: str) -> None:
        key = get_api_key(slug)
        self.remove_buttons[slug].setEnabled(bool(key))
        if key:
            self._set_status(slug, f"✓ Key saved ({masked(key)}). Press Test to check it.", _OK)
        elif slug == "ipinfo":
            self._set_status(slug, "No token saved: locations come from ipwho.is (no key needed).", _MUTED)
        else:
            self._set_status(slug, "✕ No key saved yet: this service is switched off.", _WARN)

    def save_key(self, slug: str) -> None:
        field = self.key_inputs[slug]
        key = field.text().strip()
        if not key:
            self._set_status(slug, "Paste a key in the field first.", _WARN)
            return
        if any(ch.isspace() for ch in key):
            self._set_status(slug, "A key has no spaces: check what you pasted.", _BAD)
            return
        if not set_api_key(slug, key):
            QMessageBox.critical(self, "Key not saved", "The OS keyring did not accept the key.")
            return
        field.clear()
        self._show_key_state(slug)
        self.keys_changed.emit()

    def remove_key(self, slug: str) -> None:
        if not get_api_key(slug):
            return
        answer = QMessageBox.question(self, "Remove key", f"Remove the saved key for {slug}?")
        if answer != QMessageBox.StandardButton.Yes:
            return
        delete_api_key(slug)
        self._show_key_state(slug)
        self.keys_changed.emit()

    def test_key(self, slug: str) -> None:
        """Test the typed key, else the saved one (in the background)."""
        if slug in self._threads:
            return
        provider = slug.split(":", 1)[-1]
        key: str | None = None
        if not slug.startswith("keyless:"):
            key = self.key_inputs[slug].text().strip() or get_api_key(slug)
            if not key and slug != "ipinfo":
                self._set_status(slug, "No key to test: paste one or save one first.", _WARN)
                return
        self.test_buttons[slug].setEnabled(False)
        self._set_status(slug, "Testing…", _MUTED)
        thread = _TestThread(provider, key, self)
        thread.done.connect(lambda _p, ok, msg, s=slug: self._tested(s, ok, msg))
        thread.finished.connect(lambda s=slug: self._threads.pop(s, None))
        self._threads[slug] = thread
        thread.start()

    def _tested(self, slug: str, ok: bool, msg: str) -> None:
        self.test_buttons[slug].setEnabled(True)
        typed = slug in self.key_inputs and self.key_inputs[slug].text().strip()
        note = " (typed key, not saved yet)" if typed else ""
        self._set_status(slug, f"{'✓ Works' if ok else '✕ Failed'}{note}: {msg}", _OK if ok else _BAD)

    # ------------------------------------------------------------------ settings
    def _settings_tab(self) -> QScrollArea:
        content = QWidget()
        box = QVBoxLayout(content)
        box.setContentsMargins(0, 14, 8, 8)
        box.setSpacing(14)

        card, cbox = _card("Appearance", "Choose how MailIntel looks. The change is applied at once.")
        row = QHBoxLayout()
        self.theme_group = QButtonGroup(self)
        self.theme_buttons: dict[str, QPushButton] = {}
        for name, text in (("dark", "🌙  Dark mode"), ("light", "☀  Light mode")):
            btn = QPushButton(text)
            btn.setCheckable(True)
            btn.setStyleSheet(_TOGGLE)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            btn.clicked.connect(lambda _=False, n=name: self.set_theme(n))
            self.theme_group.addButton(btn)
            self.theme_buttons[name] = btn
            row.addWidget(btn)
        row.addStretch()
        cbox.addLayout(row)
        box.addWidget(card)

        card, cbox = _card("Scanning", "Used by the next scan (Select .eml Folder & Analyze).")
        self.subfolders_box = QCheckBox("Also read .eml files in subfolders")
        self.subfolders_box.toggled.connect(lambda on: self._save({"scan_subfolders": on}))
        cbox.addWidget(self.subfolders_box)
        size_row = QHBoxLayout()
        size_row.addWidget(_label("Skip mail files larger than", "color: #cbd5e1; font-size: 12px;", False))
        self.max_size_spin = QSpinBox()
        self.max_size_spin.setRange(*settings.LIMITS["max_file_mb"])
        self.max_size_spin.setSuffix(" MB")
        self.max_size_spin.setStyleSheet(_INPUT)
        self.max_size_spin.valueChanged.connect(lambda v: self._save({"max_file_mb": v}))
        size_row.addWidget(self.max_size_spin)
        size_row.addWidget(_label("(protects against huge or broken files)", "color: #64748b; font-size: 11px;",
                                  False))
        size_row.addStretch()
        cbox.addLayout(size_row)
        self.save_scans_box = QCheckBox("Save every scan as two CSV files (mail + IOC), so it can be opened again")
        self.save_scans_box.toggled.connect(lambda on: self._save({"save_scans": on}))
        cbox.addWidget(self.save_scans_box)
        cbox.addWidget(_label("Folder for saved scans", "color: #cbd5e1; font-size: 12px; margin-top: 6px;"))
        folder_row = QHBoxLayout()
        self.folder_field = QLineEdit()
        self.folder_field.setReadOnly(True)
        self.folder_field.setStyleSheet(_INPUT)
        folder_row.addWidget(self.folder_field, 1)
        folder_row.addWidget(_button("Change…", _PLAIN, self.choose_folder))
        folder_row.addWidget(_button("Open", _PLAIN, self.open_folder))
        folder_row.addWidget(_button("Use default", _PLAIN, lambda: self._save({"data_dir": ""})))
        cbox.addLayout(folder_row)
        box.addWidget(card)

        card, cbox = _card("Online lookups", "Used by VirusTotal, AbuseIPDB, OTX, abuse.ch, IP location, "
                                             "Shodan and RDAP.")
        wait_row = QHBoxLayout()
        wait_row.addWidget(_label("Wait at most", "color: #cbd5e1; font-size: 12px;", False))
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(*settings.LIMITS["lookup_timeout"])
        self.timeout_spin.setSuffix(" seconds")
        self.timeout_spin.setStyleSheet(_INPUT)
        self.timeout_spin.valueChanged.connect(lambda v: self._save({"lookup_timeout": v}))
        wait_row.addWidget(self.timeout_spin)
        wait_row.addWidget(_label("for a service to answer before giving up", "color: #cbd5e1; font-size: 12px;",
                                  False))
        wait_row.addStretch()
        cbox.addLayout(wait_row)
        box.addWidget(card)

        card, cbox = _card("Where things are kept")
        self.where_label = _label("", "color: #94a3b8; font-size: 11px;")
        self.where_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cbox.addWidget(self.where_label)
        bottom = QHBoxLayout()
        bottom.addWidget(_button("Restore default settings", _PLAIN, self.restore_defaults))
        self.saved_label = _label("", f"color: {_OK}; font-size: 11px; font-weight: 600;", False)
        bottom.addWidget(self.saved_label)
        bottom.addStretch()
        cbox.addLayout(bottom)
        box.addWidget(card)

        for check in (self.subfolders_box, self.save_scans_box):
            check.setStyleSheet("QCheckBox { color: #e2e8f0; font-size: 12px; }")
        box.addStretch()
        return _scrolled(content)

    def _save(self, values: dict[str, Any]) -> None:
        if getattr(self, "_loading", False):
            return
        settings.save(values)
        self.saved_label.setText("✓ Saved")
        self._show_settings()

    def _show_settings(self) -> None:
        values = settings.load()
        self._loading = True
        try:
            self.theme_buttons[values["theme"]].setChecked(True)
            self.subfolders_box.setChecked(values["scan_subfolders"])
            self.max_size_spin.setValue(values["max_file_mb"])
            self.save_scans_box.setChecked(values["save_scans"])
            self.timeout_spin.setValue(values["lookup_timeout"])
            folder = data_dir()
            default = " (default)" if not values["data_dir"] else ""
            self.folder_field.setText(f"{folder}{default}")
            self.where_label.setText(
                f"Settings: {settings.settings_path()}\n"
                f"Saved scans: {folder}\n"
                "API keys: Windows Credential Manager (OS keyring), under the name \"mailintel\"\n"
                f"Detection rules: {WHITELIST_PATH.parent}")
        finally:
            self._loading = False

    def set_theme(self, name: str) -> None:
        self._save({"theme": name})
        if theme.current_theme() != name:
            theme.apply_theme(name)
            self.theme_changed.emit(name)

    def choose_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Folder for saved scans", str(data_dir()))
        if folder:
            self._save({"data_dir": folder})

    def open_folder(self) -> None:
        folder = data_dir()
        folder.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def restore_defaults(self) -> None:
        settings.reset()
        self._show_settings()
        self.saved_label.setText("✓ Default settings restored")
        if theme.current_theme() != settings.DEFAULTS["theme"]:
            theme.apply_theme(settings.DEFAULTS["theme"])
            self.theme_changed.emit(settings.DEFAULTS["theme"])

    # ------------------------------------------------------------------ detection rules
    def _rules_tab(self) -> QScrollArea:
        content = QWidget()
        box = QVBoxLayout(content)
        box.setContentsMargins(0, 14, 8, 8)
        box.setSpacing(14)
        self.whitelist_editor, self.whitelist_status = self._yaml_card(
            box, "Whitelist (data/whitelist.yaml)",
            "Domains that are never reported as indicators in a given place, e.g. google.com in the "
            "Received chain. A domain listed for one place is still reported elsewhere (a google.com link "
            "in the body is kept). Add your own mail servers here to cut noise.",
            WHITELIST_PATH)
        self.weights_editor, self.weights_status = self._yaml_card(
            box, "Risk score weights (data/scoring_weights.yaml)",
            "How many points each finding adds to the risk score (0-100) and the limits of every factor. "
            "Change a number, press Save, and the scores on Dash are worked out again.",
            WEIGHTS_PATH)
        box.addStretch()
        return _scrolled(content)

    def _yaml_card(self, box: QVBoxLayout, title: str, text: str, path: Path) -> tuple[QPlainTextEdit, QLabel]:
        card, cbox = _card(title, text)
        editor = QPlainTextEdit()
        editor.setMinimumHeight(260)
        cbox.addWidget(editor)
        row = QHBoxLayout()
        status = _label("", f"color: {_OK}; font-size: 11px; font-weight: 600;", False)
        row.addWidget(_button("Save", _PRIMARY, lambda: self.save_yaml(editor, path, status)))
        row.addWidget(_button("Undo changes", _PLAIN, lambda: self.load_yaml(editor, path, status)))
        row.addWidget(_button("Open in editor", _PLAIN,
                              lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))))
        row.addWidget(status)
        row.addStretch()
        cbox.addLayout(row)
        box.addWidget(card)
        return editor, status

    def load_yaml(self, editor: QPlainTextEdit, path: Path, status: QLabel | None = None) -> None:
        if path.is_file():
            editor.setPlainText(path.read_text(encoding="utf-8"))
        editor.document().setModified(False)
        if status is not None:
            status.setText("")

    def save_yaml(self, editor: QPlainTextEdit, path: Path, status: QLabel) -> bool:
        text = editor.toPlainText()
        try:
            yaml.safe_load(text)
        except yaml.YAMLError as exc:
            status.setText("")
            QMessageBox.critical(self, "Not saved", f"The text is not valid YAML, nothing was saved:\n\n{exc}")
            return False
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
        editor.document().setModified(False)
        status.setText(f"✓ Saved {path.name}")
        self.rules_changed.emit()
        return True

    # ------------------------------------------------------------------
    def refresh(self) -> None:
        """Show the saved keys, settings and rules files."""
        for service in SERVICES:
            if service.slug not in self._threads:
                self._show_key_state(service.slug)
        self._show_settings()
        self.saved_label.setText("")
        for editor, path, status in ((self.whitelist_editor, WHITELIST_PATH, self.whitelist_status),
                                     (self.weights_editor, WEIGHTS_PATH, self.weights_status)):
            if not editor.document().isModified():       # never throw away unsaved edits
                self.load_yaml(editor, path, status)
