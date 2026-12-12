"""
app/map_dialog.py
A window that shows where an IP is, on a map drawn from OpenStreetMap tiles.

The map is plain pictures put together here (no web page, no JavaScript, no WebGL),
so it works on any computer with internet access. Only the tile numbers, which
follow from the coordinates, are sent to OpenStreetMap: never the IP or anything
from a mail.
"""
from __future__ import annotations

from typing import Any

from PyQt6.QtCore import QPointF, QRectF, Qt, QThread, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QCursor, QDesktopServices, QFont, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import QApplication, QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from core.ipintel import MapLinks, map_links
from core.maptiles import ATTRIBUTION, MAX_ZOOM, MIN_ZOOM, TileFetcher, fetch_tiles, tile_plan

MAP_W, MAP_H = 940, 520


class _TileThread(QThread):
    done = pyqtSignal(int, object, str)        # zoom, [(TilePlace, bytes)], error

    def __init__(self, fetch: Any, lat: float, lon: float, zoom: int, parent=None) -> None:
        super().__init__(parent)
        self._fetch, self._lat, self._lon, self._zoom = fetch, lat, lon, zoom

    def run(self) -> None:
        try:
            tiles = fetch_tiles(tile_plan(self._lat, self._lon, self._zoom, MAP_W, MAP_H), self._fetch)
            self.done.emit(self._zoom, tiles, "")
        except Exception as exc:  # noqa: BLE001 - shown in the window
            self.done.emit(self._zoom, [], f"{type(exc).__name__}: {exc}")


def compose_map(tiles: list[tuple[Any, bytes]]) -> QPixmap:
    """Put the tiles together and draw the pin in the middle."""
    canvas = QPixmap(MAP_W, MAP_H)
    canvas.fill(QColor("#d4dadc"))
    p = QPainter(canvas)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    for place, data in tiles:
        tile = QPixmap()
        if tile.loadFromData(data):
            p.drawPixmap(place.left, place.top, tile)
    cx, cy = MAP_W / 2, MAP_H / 2
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(225, 29, 72, 45))
    p.drawEllipse(QPointF(cx, cy), 46, 46)                  # "somewhere around here"
    p.setPen(QPen(QColor("#ffffff"), 3))
    p.setBrush(QColor("#e11d48"))
    p.drawEllipse(QPointF(cx, cy), 10, 10)
    p.setPen(QColor("#1f2937"))
    p.setFont(QFont("Segoe UI", 8))
    box = QRectF(MAP_W - 190, MAP_H - 20, 186, 18)
    p.fillRect(box, QColor(255, 255, 255, 200))
    p.drawText(box, Qt.AlignmentFlag.AlignCenter, ATTRIBUTION)
    p.end()
    return canvas


class MapDialog(QDialog):
    """Map of one IP's location, with zoom and buttons to open a full map site."""

    def __init__(self, ip: str, lat: float, lon: float, place: str = "", parent: QWidget | None = None,
                 load: bool = True, fetch: Any = None) -> None:
        super().__init__(parent)
        self.ip, self.lat, self.lon = ip, lat, lon
        self.zoom = 10
        self.links: MapLinks = map_links(lat, lon)
        self._load = load
        self._fetch = fetch or (TileFetcher() if load else None)
        self._thread: _TileThread | None = None
        self.setWindowTitle(f"Location of {ip}")
        self.setObjectName("contentContainer")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)
        title = QLabel(f"{ip}  -  {place}" if place else ip)
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setStyleSheet("color: #f1f5f9; font-size: 18px; font-weight: 800;")
        layout.addWidget(title)
        self.coords_label = QLabel(f"Coordinates: {lat:.5f}, {lon:.5f}")
        self.coords_label.setStyleSheet("color: #94a3b8; font-size: 12px;")
        self.coords_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.coords_label)

        self.canvas = QLabel("Loading the map...")
        self.canvas.setFixedSize(MAP_W, MAP_H)
        self.canvas.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.canvas.setStyleSheet("background: #1a1d24; color: #94a3b8; font-size: 13px; border-radius: 6px;")
        layout.addWidget(self.canvas, 0, Qt.AlignmentFlag.AlignHCenter)

        note = QLabel("IP locations are approximate: usually the city of the provider or data centre, not a "
                      "person's address. Only the map position is sent to OpenStreetMap, never the IP.")
        note.setWordWrap(True)
        note.setStyleSheet("color: #64748b; font-size: 11px;")
        layout.addWidget(note)

        row = QHBoxLayout()
        self.zoom_out_btn = self._button(row, "−", self.zoom_out, "Zoom out")
        self.zoom_label = QLabel()
        self.zoom_label.setStyleSheet("color: #94a3b8; font-size: 12px; padding: 0 6px;")
        row.addWidget(self.zoom_label)
        self.zoom_in_btn = self._button(row, "+", self.zoom_in, "Zoom in")
        row.addSpacing(16)
        self._button(row, "🗺️ Open in OpenStreetMap", lambda: QDesktopServices.openUrl(QUrl(self.links.openstreetmap)))
        self._button(row, "📍 Open in Google Maps", lambda: QDesktopServices.openUrl(QUrl(self.links.google)))
        self._button(row, "📋 Copy coordinates", self.copy_coordinates)
        row.addStretch()
        self._button(row, "Close", self.close)
        layout.addLayout(row)
        self.load_map()

    def _button(self, row: QHBoxLayout, text: str, slot: Any, tip: str = "") -> QPushButton:
        btn = QPushButton(text)
        btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        btn.setFixedHeight(32)
        if tip:
            btn.setToolTip(tip)
        btn.clicked.connect(slot)
        row.addWidget(btn)
        return btn

    # ------------------------------------------------------------------ map
    def load_map(self) -> None:
        self.zoom_label.setText(f"zoom {self.zoom}")
        self.zoom_out_btn.setEnabled(self.zoom > MIN_ZOOM)
        self.zoom_in_btn.setEnabled(self.zoom < MAX_ZOOM)
        if not self._load or self._fetch is None:
            return
        if self._thread is not None and self._thread.isRunning():
            return
        if self.canvas.pixmap().isNull():          # first load; on zoom the old map stays until the new one is ready
            self.canvas.setText("Loading the map...")
        self._thread = _TileThread(self._fetch, self.lat, self.lon, self.zoom, self)
        self._thread.done.connect(self.show_tiles)
        self._thread.start()

    def show_tiles(self, zoom: int, tiles: list, error: str) -> None:
        if zoom != self.zoom:
            self.load_map()                    # zoom changed while loading
            return
        if error:
            self.canvas.setPixmap(QPixmap())
            self.canvas.setText(f"The map could not be loaded (no internet?).\n{error}\n\n"
                                "Use Open in OpenStreetMap or Google Maps instead.")
            return
        self.canvas.setPixmap(compose_map(tiles))

    def zoom_in(self) -> None:
        if self.zoom < MAX_ZOOM:
            self.zoom += 1
            self.load_map()

    def zoom_out(self) -> None:
        if self.zoom > MIN_ZOOM:
            self.zoom -= 1
            self.load_map()

    def copy_coordinates(self) -> None:
        QApplication.clipboard().setText(f"{self.lat:.5f}, {self.lon:.5f}")

    def closeEvent(self, event) -> None:  # noqa: N802 (Qt override)
        if self._thread is not None:
            self._thread.wait(3000)
        super().closeEvent(event)
