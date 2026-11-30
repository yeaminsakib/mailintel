"""
main.py
MailIntel Application Entry Point
Initializes PyQt6 QApplication, applies a global Threat Intelligence dark theme (QSS),
and launches the main dashboard window.

All scanning runs on a background QThread (ScanWorker) so the UI never blocks.
There is no database: the finished scan is handed to the window as an in-memory
session and saved as two CSV files (mail + IOC) in scan_data/.
"""

import sys

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication, QFileDialog, QMessageBox

from app import theme
from app.dashboard import DashboardWindow
from app.workers import ScanWorker
from core import settings
from core.scan import ScanSession


def handle_select_folder_and_analyze(window: DashboardWindow) -> None:
    """Controller for 'Select .eml Folder & Analyze'.

    Opens a QFileDialog, spins up a ScanWorker thread, wires
    progress/finished/error signals to the dashboard, and starts
    the background scan.  The UI remains responsive throughout.
    """
    folder_path = QFileDialog.getExistingDirectory(
        window,
        "Select .eml Folder for DFIR Threat Analysis",
        "",
        QFileDialog.Option.ShowDirsOnly,
    )

    if not folder_path:
        return

    window.show_scan_progress()

    # Parented to the window so Qt handles cleanup; the scan follows the Config page settings
    prefs = settings.load()
    worker = ScanWorker(
        folder_path=folder_path,
        parent=window,
        recursive=prefs["scan_subfolders"],
        max_file_bytes=prefs["max_file_mb"] * 1024 * 1024,
        save=prefs["save_scans"],
    )
    window.cancel_button.clicked.connect(worker.cancel)
    worker.progress.connect(window.update_scan_progress)

    def on_finished(session: ScanSession) -> None:
        window.show_scan(session)
        window._scan_worker = None  # type: ignore[attr-defined]

    def on_error(msg: str) -> None:
        window.hide_scan_progress()
        QMessageBox.critical(window, "Scan Error", msg)
        window._scan_worker = None  # type: ignore[attr-defined]

    worker.finished.connect(on_finished)
    worker.error.connect(on_error)

    # Keep a reference so the thread isn't garbage-collected
    window._scan_worker = worker  # type: ignore[attr-defined]
    worker.start()


def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName("MailIntel")
    app.setFont(QFont("Segoe UI", 10))
    theme.apply_theme(settings.get("theme"))     # dark or light, chosen on the Config page

    # The window starts empty; data appears after a folder is scanned.
    window = DashboardWindow()
    window.analyze_button.clicked.connect(lambda: handle_select_folder_and_analyze(window))
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
