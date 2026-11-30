"""
tests/conftest.py
Global pytest configuration for MailIntel.
Ensures QtWebEngineWidgets is initialized before any QApplication is instantiated.
"""
import os

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = "--disable-gpu --no-sandbox --disable-software-rasterizer"

try:
    from PyQt6.QtCore import QCoreApplication, Qt
    QCoreApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts, True)
    from PyQt6.QtWebEngineWidgets import QWebEngineView  # noqa: F401
except ImportError:
    pass


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _scan_data_in_tmp(tmp_path, monkeypatch):
    """Scans made by tests save their CSV files in the test's temp folder, never in the project."""
    data = tmp_path / "scan_data"
    monkeypatch.setenv("MAILINTEL_DATA_DIR", str(data))
    monkeypatch.setenv("MAILINTEL_SETTINGS", str(tmp_path / "settings.json"))   # never the user's own file
    return data
