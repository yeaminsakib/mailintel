"""
app/risk_rules_page.py
Config > Risk scoring: the user's own points per finding and the scores that
mean Low, Medium and High risk.

One row is drawn for every entry of ``core.scoring.rules.FINDINGS``, so a new
finding shows up here without a change to this file.  Nothing is applied until
Save changes is pressed; rules that contradict each other are not saved.
"""
from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from app.ui_parts import BAD, INPUT, MUTED, OK, PLAIN, PRIMARY, WARN, button, card, label, scrolled
from core.scoring.rules import (
    FINDINGS,
    LIMITS,
    MAX_WEIGHT,
    Finding,
    RiskRules,
    RulesError,
    default_rules,
    load_rules,
    reset_rules,
    save_rules,
)

_LEVEL_COLORS = {"LOW": "#10b981", "MEDIUM": "#eab308", "HIGH": "#f97316"}
_TEXT = "color: #cbd5e1; font-size: 12px;"
_SMALL = "color: #94a3b8; font-size: 11px;"
_HEAD = "color: #64748b; font-size: 10px; font-weight: 800;"


class _Spin(QSpinBox):
    """A number field that the mouse wheel does not change while the page is scrolled."""

    def __init__(self, suffix: str = "") -> None:
        super().__init__()
        self.setRange(0, MAX_WEIGHT)
        self.setSuffix(suffix)
        self.setFixedWidth(96)
        self.setStyleSheet(INPUT)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802 - Qt name
        if event is not None:
            event.ignore()


class RiskRulesPanel(QWidget):
    """The form.  ``saved`` is emitted after the rules were saved or reset."""

    saved = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("contentContainer")
        self.checks: dict[str, QCheckBox] = {}
        self.weights: dict[str, _Spin] = {}
        self.default_labels: dict[str, QLabel] = {}
        self.limits: dict[str, _Spin] = {}
        self._rows: dict[str, list[QWidget]] = {}       # what belongs to a finding, for the search
        self._group_titles: dict[str, QLabel] = {}
        self._loading = False
        self._shown = RiskRules()             # the rules as last loaded (tells edits apart)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 14, 0, 0)
        outer.setSpacing(10)
        intro, _ = card(
            "Custom Risk Scoring Rules",
            "Configure how each finding contributes to the overall risk score. Enable or disable individual "
            "findings, assign custom weights, and define your own Low, Medium, and High Risk thresholds.")
        outer.addWidget(intro)

        content = QWidget()
        columns = QHBoxLayout(content)
        columns.setContentsMargins(0, 0, 8, 8)
        columns.setSpacing(14)
        columns.addWidget(self._findings_card(), 3)
        right = QVBoxLayout()
        right.setSpacing(14)
        right.addWidget(self._levels_card())
        right.addWidget(self._limits_card())
        right.addWidget(self._help_card())
        right.addStretch()
        columns.addLayout(right, 2)
        outer.addWidget(scrolled(content), 1)
        outer.addWidget(self._buttons())
        self.load()

    # ------------------------------------------------------------------ building the form
    def _findings_card(self) -> QFrame:
        frame, box = card("Finding weights",
                          "Tick a finding to count it. Its points are added to the score when it is found.")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search findings…")
        self.search.setStyleSheet(INPUT)
        self.search.textChanged.connect(self._filter)
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(0, 1)
        for column, text in enumerate(("FINDING", "DEFAULT", "YOUR POINTS")):
            grid.addWidget(label(text, _HEAD, False), 0, column)
        row = 1
        group = ""
        for finding in FINDINGS:
            if finding.group != group:
                group = finding.group
                title = label(group, "color: #00f0ff; font-size: 12px; font-weight: 800; margin-top: 10px;")
                self._group_titles[group] = title
                grid.addWidget(title, row, 0, 1, 3)
                row += 1
            self._finding_row(grid, row, finding)
            row += 1
        box.addWidget(self.search)
        box.addLayout(grid)
        box.addStretch()
        return frame

    def _filter(self, text: str) -> None:
        """Show only the findings that contain the words (the others keep their values)."""
        words = text.lower().split()
        groups: set[str] = set()
        for finding in FINDINGS:
            fits = all(w in f"{finding.name} {finding.description} {finding.group}".lower() for w in words)
            for widget in self._rows[finding.key]:
                widget.setVisible(fits)
            if fits:
                groups.add(finding.group)
        for group, title in self._group_titles.items():
            title.setVisible(group in groups)

    def _finding_row(self, grid: QGridLayout, row: int, finding: Finding) -> None:
        left = QWidget()
        text = QVBoxLayout(left)
        text.setContentsMargins(0, 0, 0, 0)
        text.setSpacing(1)
        check = QCheckBox(finding.name)
        check.setStyleSheet("QCheckBox { color: #e2e8f0; font-size: 12px; font-weight: 700; }")
        text.addWidget(check)
        text.addWidget(label(finding.description, _SMALL + " margin-left: 22px;"))
        grid.addWidget(left, row, 0)
        default = label("", _SMALL, False)
        grid.addWidget(default, row, 1, Qt.AlignmentFlag.AlignVCenter)
        spin = _Spin()
        spin.setAccessibleName(f"Points for {finding.name}")
        grid.addWidget(spin, row, 2, Qt.AlignmentFlag.AlignVCenter)
        self._rows[finding.key] = [left, default, spin]
        self.checks[finding.key], self.weights[finding.key], self.default_labels[finding.key] = check, spin, default
        check.toggled.connect(lambda on, s=spin: s.setEnabled(on))
        check.toggled.connect(lambda _on, f=finding: self._weight_edited(f))
        spin.valueChanged.connect(lambda _v, f=finding: self._weight_edited(f))

    def _levels_card(self) -> QFrame:
        frame, box = card("Risk levels", "Which scores (0-100) mean Low, Medium and High risk. The ranges always "
                                         "join up: changing one end moves its neighbour.")
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(8)
        self.low_max, self.medium_min, self.medium_max, self.high_min = _Spin(), _Spin(), _Spin(), _Spin()
        for spin, name in ((self.low_max, "Low risk maximum"), (self.medium_min, "Medium risk minimum"),
                           (self.medium_max, "Medium risk maximum"), (self.high_min, "High risk minimum")):
            spin.setAccessibleName(name)
        fixed = {"LOW": label("0", _TEXT, False), "HIGH": label(str(MAX_WEIGHT), _TEXT, False)}
        for row, (name, first, last) in enumerate((("LOW", fixed["LOW"], self.low_max),
                                                   ("MEDIUM", self.medium_min, self.medium_max),
                                                   ("HIGH", self.high_min, fixed["HIGH"]))):
            grid.addWidget(label(f"● {name.title()} Risk", f"color: {_LEVEL_COLORS[name]}; font-size: 12px;"
                                                           " font-weight: 800;", False), row, 0)
            grid.addWidget(first, row, 1, Qt.AlignmentFlag.AlignRight)
            grid.addWidget(label("to", _SMALL, False), row, 2)
            grid.addWidget(last, row, 3)
        grid.setColumnStretch(4, 1)
        box.addLayout(grid)
        self.level_note = label("", _SMALL)
        box.addWidget(self.level_note)

        for spin, partner, step in ((self.low_max, self.medium_min, 1), (self.medium_min, self.low_max, -1),
                                    (self.medium_max, self.high_min, 1), (self.high_min, self.medium_max, -1)):
            spin.valueChanged.connect(lambda v, p=partner, d=step: self._level_edited(v, p, d))
        return frame

    def _limits_card(self) -> QFrame:
        frame, box = card("Shared limits", "Some findings often appear together. These limits stop them from "
                                           "filling the score on their own.")
        for limit in LIMITS:
            row = QHBoxLayout()
            text = QVBoxLayout()
            text.setSpacing(1)
            text.addWidget(label(limit.name, "color: #e2e8f0; font-size: 12px; font-weight: 700;"))
            text.addWidget(label(limit.description, _SMALL))
            row.addLayout(text, 1)
            spin = _Spin()
            spin.setAccessibleName(f"Limit for {limit.name}")
            spin.valueChanged.connect(self._edited)
            row.addWidget(spin, 0, Qt.AlignmentFlag.AlignVCenter)
            self.limits[limit.key] = spin
            box.addLayout(row)
        return frame

    @staticmethod
    def _help_card() -> QFrame:
        frame, box = card("How the score is made")
        for line in (
            "1. The points of every ticked finding in a mail are added. The result is never above 100.",
            "2. Some findings are graded: VirusTotal, AbuseIPDB, a new domain and \"seen in many mails\" give "
            "a part of their points when the signal is weak.",
            "3. Of several dangerous attachments, only the one with the most points counts.",
            "4. A mail also gets half the score of its riskiest indicator.",
            "5. A finding that is not ticked gives no points, but it is still detected and shown. To stop looking "
            "for it, switch the rule off in the Detection rules tab.",
            "6. Findings of newer detection rules are not ticked at first: you decide which of them count.",
        ):
            box.addWidget(label(line, _SMALL))
        return frame

    def _buttons(self) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 8, 0)
        self.save_button = button("Save Changes", PRIMARY, self.save)
        self.reset_button = button("Reset to Default", PLAIN, self.reset)
        row.addWidget(self.save_button)
        row.addWidget(self.reset_button)
        self.status = label("", "")
        row.addWidget(self.status, 1)
        return bar

    # ------------------------------------------------------------------ form <-> rules
    def load(self) -> None:
        """Show the saved rules."""
        self._show(load_rules())
        self._say("", MUTED)

    def _show(self, rules: RiskRules) -> None:
        default = default_rules()
        self._loading = True
        try:
            for finding in FINDINGS:
                key = finding.key
                self.weights[key].setValue(round(rules.weights[key]))
                self.checks[key].setChecked(rules.is_on(key))
                self.weights[key].setEnabled(rules.is_on(key))
                self.default_labels[key].setText(
                    f"{default.weights[key]:g}" + ("" if default.is_on(key) else " (off)"))
            for key, spin in self.limits.items():
                spin.setValue(round(rules.limit(key)))
            for spin, value in ((self.low_max, rules.low_max), (self.medium_min, rules.medium_min),
                                (self.medium_max, rules.medium_max), (self.high_min, rules.high_min)):
                spin.setValue(value)
        finally:
            self._loading = False
        self._shown = self.rules()
        self._show_ranges()

    def rules(self) -> RiskRules:
        """The rules as they are in the form now."""
        return RiskRules(
            weights={key: float(spin.value()) for key, spin in self.weights.items()},
            enabled={key: check.isChecked() for key, check in self.checks.items()},
            limits={key: float(spin.value()) for key, spin in self.limits.items()},
            low_max=self.low_max.value(), high_min=self.high_min.value())

    def has_unsaved_changes(self) -> bool:
        return self.rules() != self._shown

    # ------------------------------------------------------------------ editing
    def _weight_edited(self, finding: Finding) -> None:
        """A weight above its shared limit would have no effect: raise the limit with it."""
        if self._loading:
            return
        if finding.limit and self.checks[finding.key].isChecked():
            limit = self.limits[finding.limit]
            limit.setValue(max(limit.value(), self.weights[finding.key].value()))
        self._edited()

    def _level_edited(self, value: int, partner: _Spin, step: int) -> None:
        if self._loading:
            return
        self._loading = True
        partner.setValue(value + step)
        self._loading = False
        self._show_ranges()
        self._edited()

    def _edited(self, *_args: Any) -> None:
        if self._loading:
            return
        problems = self.rules().problems()
        if problems:
            self._say(problems[0], BAD)
        elif self.has_unsaved_changes():
            self._say("Not saved yet. Press Save Changes to use these rules.", WARN)
        else:
            self._say("", MUTED)

    def _show_ranges(self) -> None:
        rules = self.rules()
        problems = RiskRules(default_rules().weights, {}, default_rules().limits,
                             rules.low_max, rules.high_min).problems()
        if problems:
            self.level_note.setText(problems[0])
            self.level_note.setStyleSheet(f"color: {BAD}; font-size: 11px; font-weight: 600;")
        else:
            self.level_note.setText(f"Low 0-{rules.low_max}   ·   Medium {rules.medium_min}-{rules.medium_max}   ·   "
                                    f"High {rules.high_min}-{MAX_WEIGHT}")
            self.level_note.setStyleSheet(_SMALL)

    def _say(self, text: str, color: str) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 600;")

    # ------------------------------------------------------------------ buttons
    def save(self) -> bool:
        rules = self.rules()
        try:
            save_rules(rules)
        except RulesError as exc:
            self._say("Not saved. " + exc.problems[0], BAD)
            QMessageBox.warning(self, "Rules not saved", "Please change this first:\n\n" + "\n\n".join(exc.problems))
            return False
        except OSError as exc:
            self._say(f"Not saved: the file could not be written ({exc}).", BAD)
            return False
        self._shown = rules
        self.saved.emit()
        self._say("✓ Saved. All scores and risk levels now use your rules.", OK)
        return True

    def reset(self) -> None:
        answer = QMessageBox.question(self, "Reset to Default",
                                      "Replace your points, switches and risk levels with the default rules?")
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            rules = reset_rules()
        except OSError as exc:
            self._say(f"Not reset: the file could not be removed ({exc}).", BAD)
            return
        self._show(rules)
        self.saved.emit()
        self._say("✓ Default rules restored.", OK)
