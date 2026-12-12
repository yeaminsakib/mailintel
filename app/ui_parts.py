"""
app/ui_parts.py
The look of the Config page: button, field and card styles and small builders.
"""
from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import QFrame, QLabel, QPushButton, QScrollArea, QVBoxLayout, QWidget

CARD = "QFrame#cfgCard { background: #202530; border: 1px solid #2a3140; border-radius: 10px; }"
PRIMARY = """
    QPushButton { background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff;
                  border-radius: 6px; font-weight: 700; font-size: 11px; padding: 0px 14px; }
    QPushButton:hover { background: #00f0ff; color: #0a0e17; }
    QPushButton:disabled { color: #64748b; border-color: #334155; background: transparent; }
"""
PLAIN = """
    QPushButton { background: #1e2432; color: #cbd5e1; border: 1px solid #2d3748;
                  border-radius: 6px; font-weight: 600; font-size: 11px; padding: 0px 12px; }
    QPushButton:hover { background: #283144; color: #f1f5f9; }
    QPushButton:disabled { color: #475569; }
"""
LINK = """
    QPushButton { background: transparent; color: #38bdf8; border: none; font-size: 11px;
                  font-weight: 600; padding: 0px 4px; text-align: left; }
    QPushButton:hover { color: #00f0ff; text-decoration: underline; }
"""
TOGGLE = """
    QPushButton { background: #1e2432; color: #94a3b8; border: 1px solid #2d3748; border-radius: 8px;
                  font-size: 13px; font-weight: 700; padding: 10px 22px; }
    QPushButton:checked { background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff; }
    QPushButton:hover { border: 1px solid #00f0ff; }
"""
INPUT = """
    QLineEdit, QSpinBox { background: #12141a; border: 1px solid #2d3545; border-radius: 6px;
                          padding: 6px 10px; color: #f1f5f9; font-size: 12px; }
    QSpinBox:disabled { color: #475569; border: 1px solid #1e2432; }
    QLineEdit:focus, QSpinBox:focus { border: 1px solid #00f0ff; }
"""
OK, WARN, BAD, MUTED = "#10b981", "#f59e0b", "#f43f5e", "#64748b"


def label(text: str, style: str, wrap: bool = True) -> QLabel:
    lbl = QLabel(text)
    lbl.setStyleSheet(style)
    lbl.setWordWrap(wrap)
    return lbl


def button(text: str, style: str, slot: Any, height: int = 32) -> QPushButton:
    btn = QPushButton(text)
    btn.setStyleSheet(style)
    btn.setFixedHeight(height)
    btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
    btn.clicked.connect(slot)
    return btn


def card(title: str, subtitle: str = "") -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("cfgCard")
    frame.setStyleSheet(CARD)
    box = QVBoxLayout(frame)
    box.setContentsMargins(18, 14, 18, 16)
    box.setSpacing(8)
    box.addWidget(label(title, "color: #f1f5f9; font-size: 15px; font-weight: 800;"))
    if subtitle:
        box.addWidget(label(subtitle, "color: #94a3b8; font-size: 11px;"))
    return frame, box


def scrolled(content: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setStyleSheet("QScrollArea { background: transparent; }")
    content.setObjectName("contentContainer")
    scroll.setWidget(content)
    return scroll
