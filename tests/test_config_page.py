"""Settings file, dark/light theme and the Config page (keys, settings, detection rules)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app import theme
from core import settings
from core.scan_csv import data_dir


@pytest.fixture
def fake_keyring(monkeypatch):
    """Keys in a dict instead of the real OS keyring."""
    store: dict[str, str] = {}
    import app.config_page as cp

    monkeypatch.setattr(cp, "get_api_key", lambda slug: store.get(slug))
    monkeypatch.setattr(cp, "set_api_key", lambda slug, key: store.__setitem__(slug, key) or True)
    monkeypatch.setattr(cp, "delete_api_key", lambda slug: store.pop(slug, None) is not None)
    return store


def test_settings_defaults_save_and_bad_values():
    assert settings.load() == settings.DEFAULTS
    settings.save({"theme": "light", "max_file_mb": 9999, "unknown": 1, "save_scans": "yes"})
    values = settings.load()
    assert values["theme"] == "light"
    assert values["max_file_mb"] == 500                      # clamped to the allowed range
    assert values["save_scans"] is True                      # wrong kind -> default
    assert "unknown" not in json.loads(settings.settings_path().read_text(encoding="utf-8"))
    settings.settings_path().write_text("{not json", encoding="utf-8")
    assert settings.load() == settings.DEFAULTS              # a broken file never stops the program


def test_saved_scan_folder_follows_the_setting(monkeypatch, tmp_path):
    monkeypatch.delenv("MAILINTEL_DATA_DIR")
    settings.save({"data_dir": str(tmp_path / "my_scans")})
    assert data_dir() == tmp_path / "my_scans"
    settings.save({"data_dir": ""})
    assert data_dir().name == "scan_data"


def test_lookup_timeout_setting_reaches_the_providers():
    from core.enrichment.shodan import ShodanInternetDBProvider

    settings.save({"lookup_timeout": 42})
    assert ShodanInternetDBProvider()._timeout == 42.0
    assert ShodanInternetDBProvider(timeout=3)._timeout == 3


def test_light_translation_swaps_each_colour_once():
    qss = "background: #1a1d24; color: #e2e8f0; border: 1px solid #334155; x: #cbd5e1; " \
          "y: rgba(0, 240, 255, 0.2); z: #123456"
    light = theme.translate(qss, "light")
    assert "#f3f5f8" in light and "#1e293b" in light
    assert "border: 1px solid #cbd5e1" in light and "x: #334155" in light   # swapped, not swapped back
    assert "rgba(8, 145, 178, 0.2)" in light and "#123456" in light          # unknown colours stay
    assert theme.translate(qss, "dark") == qss


def test_theme_switch_restyles_and_restores_widgets(qtbot):
    from PyQt6.QtWidgets import QLabel

    label = QLabel("x")
    qtbot.addWidget(label)
    label.setStyleSheet("color: #94a3b8;")
    try:
        theme.apply_theme("light")
        assert label.styleSheet() == "color: #475569;"
        later = QLabel("made in light mode")
        qtbot.addWidget(later)
        later.setStyleSheet("color: #00f0ff;")
        assert later.styleSheet() == "color: #0891b2;"
        assert theme.color("#00f0ff").name() == "#0891b2"
    finally:
        theme.apply_theme("dark")
    assert label.styleSheet() == "color: #94a3b8;"
    assert later.styleSheet() == "color: #00f0ff;"
    assert theme.color("#00f0ff").name() == "#00f0ff"


def test_config_page_keys(qtbot, fake_keyring, monkeypatch):
    import app.config_page as cp

    page = cp.ConfigPage()
    qtbot.addWidget(page)
    assert [page.tabs.tabText(i).split()[-1] for i in range(page.tabs.count())] == [
        "keys", "Settings", "scoring", "rules"]
    assert "No key saved" in page.key_status["virustotal"].text()
    assert not page.remove_buttons["virustotal"].isEnabled()

    page.key_inputs["virustotal"].setText("bad key")
    page.save_key("virustotal")
    assert "no spaces" in page.key_status["virustotal"].text() and not fake_keyring

    with qtbot.waitSignal(page.keys_changed):
        page.key_inputs["virustotal"].setText("  abcd1234567890wxyz ")
        page.save_key("virustotal")
    assert fake_keyring == {"virustotal": "abcd1234567890wxyz"}
    assert page.key_inputs["virustotal"].text() == ""
    assert "abcd••••wxyz" in page.key_status["virustotal"].text()

    calls = []
    monkeypatch.setattr(cp, "test_service", lambda slug, key: (calls.append((slug, key)), (True, "API key valid"))[1])
    page.test_key("virustotal")
    qtbot.waitUntil(lambda: "Works" in page.key_status["virustotal"].text())
    assert calls == [("virustotal", "abcd1234567890wxyz")]
    page.test_key("keyless:shodan")
    qtbot.waitUntil(lambda: "Works" in page.keyless_status["keyless:shodan"].text())
    assert calls[-1] == ("shodan", None)

    from PyQt6.QtWidgets import QMessageBox

    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    page.remove_key("virustotal")
    assert not fake_keyring and "No key saved" in page.key_status["virustotal"].text()


def test_every_service_has_instructions_and_links():
    from app.config_page import SERVICES
    from core.enrichment.manager import _PROVIDER_CLASSES

    for service in SERVICES:
        assert service.slug in _PROVIDER_CLASSES
        assert len(service.steps) >= 3 and service.signup_url.startswith("https://")


def test_config_page_settings_and_theme(qtbot, fake_keyring):
    from app.config_page import ConfigPage

    page = ConfigPage()
    qtbot.addWidget(page)
    assert page.theme_buttons["dark"].isChecked()
    page.max_size_spin.setValue(40)
    page.subfolders_box.setChecked(False)
    page.timeout_spin.setValue(30)
    values = settings.load()
    assert (values["max_file_mb"], values["scan_subfolders"], values["lookup_timeout"]) == (40, False, 30)
    try:
        with qtbot.waitSignal(page.theme_changed):
            page.theme_buttons["light"].click()
        assert settings.get("theme") == "light" and theme.current_theme() == "light"
        page.restore_defaults()
        assert theme.current_theme() == "dark" and settings.load() == settings.DEFAULTS
        assert page.max_size_spin.value() == 25 and page.theme_buttons["dark"].isChecked()
    finally:
        theme.apply_theme("dark")


def test_config_page_rules_keep_bad_yaml_out(qtbot, fake_keyring, monkeypatch, tmp_path):
    from PyQt6.QtWidgets import QMessageBox

    import app.config_page as cp

    path = tmp_path / "whitelist.yaml"
    path.write_text("infrastructure: {}\n", encoding="utf-8")
    page = cp.ConfigPage()
    qtbot.addWidget(page)
    monkeypatch.setattr(QMessageBox, "critical", lambda *a, **k: None)
    page.whitelist_editor.setPlainText("a: [unclosed")
    assert not page.save_yaml(page.whitelist_editor, path, page.whitelist_status)
    assert path.read_text(encoding="utf-8") == "infrastructure: {}\n"
    page.whitelist_editor.setPlainText("infrastructure:\n  domains: [corp.example]\n")
    with qtbot.waitSignal(page.rules_changed):
        assert page.save_yaml(page.whitelist_editor, path, page.whitelist_status)
    assert "corp.example" in path.read_text(encoding="utf-8")
    page.whitelist_editor.setPlainText("unsaved edit")
    page.whitelist_editor.document().setModified(True)      # as typing does
    page.refresh()                                          # unsaved edits are kept
    assert page.whitelist_editor.toPlainText() == "unsaved edit"


def test_window_redraws_in_light_mode(qtbot, tmp_path):
    import shutil

    from app.dashboard import PAGE_CONFIG, DashboardWindow
    from core.scan import scan_folder

    folder = tmp_path / "m"
    folder.mkdir()
    shutil.copy(Path(__file__).parent / "fixtures" / "01_phishing_link.eml", folder)
    window = DashboardWindow()
    qtbot.addWidget(window)
    window.show_scan(scan_folder(folder))
    window.select_nav_button(PAGE_CONFIG)
    try:
        window.config_page.theme_buttons["light"].click()
        colours = {window.ioc_table.item(r, 1).foreground().color().name()
                   for r in range(window.ioc_table.rowCount()) if window.ioc_table.item(r, 1)}
        assert "#94a3b8" not in colours                       # table text redrawn in light colours
    finally:
        theme.apply_theme("dark")
