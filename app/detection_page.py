"""
app/detection_page.py
Config > Detection rules: which rules run and how, custom rules, whitelist and blacklist.

Six parts: Rules, Advanced rules, Custom rules, Whitelist, Blacklist, Configuration.
Every rule of ``core.detection.catalog`` is one line of a table; its options are drawn
on the right from the same entry, so a new rule needs no change here.

Rules and Configuration are applied with Save Changes.  Custom rules and the two lists
are saved at once, because each of their actions is one complete change.
"""
from __future__ import annotations

import html
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.theme import color as theme_color
from app.ui_parts import BAD, INPUT, MUTED, OK, PLAIN, PRIMARY, WARN, button, card, label, scrolled
from core import audit
from core.detection.catalog import (
    CATEGORIES,
    OTHER_CATEGORY,
    RULE_BY_KEY,
    RULES,
    SEVERITIES,
    UNAVAILABLE,
    Option,
    Rule,
)
from core.detection.config import (
    MAX_CONDITIONS,
    NUMBER_TARGETS,
    SENSITIVITIES,
    TARGETS,
    WHITELIST_POLICIES,
    Condition,
    ConfigError,
    CustomRule,
    DetectionConfig,
    ItemChoice,
    clean_other,
    load_config,
    option_items,
    reset_config,
    save_config,
)
from core.detection.lists import (
    BLACKLIST,
    CLASSIFICATIONS,
    KINDS,
    NEUTRAL,
    WHITELIST,
    ConflictError,
    Entry,
    ListError,
    add_entry,
    broad_warning,
    change_entry,
    guess_kind,
    load_lists,
    make_entry,
    remove_entry,
)
from core.detection.matching import NUMBER_OPERATORS, TEXT_OPERATORS
from core.scoring.rules import load_rules

SEVERITY_COLORS = {"High": "#f43f5e", "Medium": "#f59e0b", "Low": "#94a3b8"}
NOT_AVAILABLE = "Not available"
MAX_ROWS = 1000                              # lines drawn in the list tables (search finds the rest)
_SMALL = "color: #94a3b8; font-size: 11px;"
_TEXT = "color: #cbd5e1; font-size: 12px;"
_HEAD = "color: #64748b; font-size: 10px; font-weight: 800; margin-top: 6px;"
_CHECK = "QCheckBox { color: #e2e8f0; font-size: 12px; font-weight: 700; }"
_TABS = """
    QTabBar::tab { background: transparent; color: #94a3b8; padding: 6px 14px; font-size: 12px;
                   font-weight: 600; border-bottom: 2px solid transparent; }
    QTabBar::tab:selected { color: #00f0ff; border-bottom: 2px solid #00f0ff; }
    QTabWidget::pane { border: none; }
"""
#: tick boxes in tables and lists: a filled box is on, an empty one is off
_BOXES = """
    QTableView::indicator, QListView::indicator { width: 13px; height: 13px; border: 1px solid #64748b;
                                                  border-radius: 4px; background: transparent; }
    QTableView::indicator:checked, QListView::indicator:checked { background: #00f0ff; border: 1px solid #00f0ff; }
"""
_USER = Qt.ItemDataRole.UserRole


# ---------------------------------------------------------------------------
# Small parts
# ---------------------------------------------------------------------------

class Combo(QComboBox):
    """A drop-down that the mouse wheel does not change while the page is scrolled."""

    def __init__(self, entries: list[tuple[str, Any]], width: int = 0) -> None:
        super().__init__()
        for text, data in entries:
            self.addItem(text, data)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setFixedHeight(32)
        if width:
            self.setMinimumWidth(width)

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802 - Qt name
        if event is not None:
            event.ignore()

    def select(self, data: Any) -> None:
        self.setCurrentIndex(max(0, self.findData(data)))


class Spin(QSpinBox):
    def __init__(self, low: int, high: int, unit: str = "") -> None:
        super().__init__()
        self.setRange(low, high)
        if unit:
            self.setSuffix(f" {unit}")
        self.setFixedWidth(150)
        self.setStyleSheet(INPUT)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802 - Qt name
        if event is not None:
            event.ignore()


def field(placeholder: str = "", text: str = "") -> QLineEdit:
    edit = QLineEdit(text)
    edit.setPlaceholderText(placeholder)
    edit.setFixedHeight(32)
    edit.setStyleSheet(INPUT)
    return edit


def table(headers: list[str], stretch: int, widths: dict[int, int]) -> QTableWidget:
    made = QTableWidget(0, len(headers))
    made.setObjectName("iocTable")                       # same look as the table of the Dash page
    made.setStyleSheet(_BOXES)
    made.setHorizontalHeaderLabels(headers)
    made.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    made.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    made.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    made.setShowGrid(False)
    made.setWordWrap(False)
    side = made.verticalHeader()
    if side is not None:
        side.setVisible(False)
        side.setDefaultSectionSize(36)
    head = made.horizontalHeader()
    if head is not None:
        for column, width in widths.items():
            made.setColumnWidth(column, width)
        head.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return made


def cell(text: str, color: str = "", data: Any = None, checked: bool | None = None) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    item.setToolTip(f"<span>{html.escape(text)}</span>" if text else "")       # never read as HTML
    if color:
        item.setForeground(theme_color(color))
    if data is not None:
        item.setData(_USER, data)
    if checked is not None:
        item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
        item.setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)
    return item


def say(target: Any, text: str, color: str) -> None:
    target.setTextFormat(Qt.TextFormat.PlainText)
    target.setText(text)
    target.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 600;")


# ---------------------------------------------------------------------------
# Rules and Advanced rules
# ---------------------------------------------------------------------------

class RulesView(QWidget):
    """A table of rules and, on the right, everything about the selected one."""

    def __init__(self, panel: DetectionPanel, advanced: bool) -> None:
        super().__init__()
        self.setObjectName("contentContainer")
        self.panel = panel
        self.advanced = advanced
        self.rules = [r for r in RULES if r.advanced == advanced]
        self.selected = ""
        self._filling = False
        self.option_widgets: dict[str, Any] = {}          # of the rule on the right, by option key

        box = QVBoxLayout(self)
        box.setContentsMargins(0, 10, 0, 0)
        box.setSpacing(8)
        if advanced:
            box.addWidget(label("These rules look for attack techniques in the mail, its links, QR codes and files. "
                                "They find signs in the mail, not what happens on a computer or network. Techniques "
                                "that need other data are listed at the end as \"Not available\".", _SMALL))
        row = QHBoxLayout()
        self.search = field("Search rules…")
        self.search.textChanged.connect(self.fill)
        row.addWidget(self.search, 1)
        used = [c for c in CATEGORIES if any(r.category == c for r in self.rules)]
        self.category = Combo([("All categories", ""), *((c, c) for c in used),
                               *([(NOT_AVAILABLE, NOT_AVAILABLE)] if advanced else [])], 210)
        self.category.currentIndexChanged.connect(self.fill)
        row.addWidget(self.category)
        self.count = label("", _SMALL, False)
        row.addWidget(self.count)
        box.addLayout(row)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        self.table = table(["ON", "RULE", "CATEGORY", "SEVERITY", "RISK POINTS"], 1, {0: 58, 2: 190, 3: 104, 4: 126})
        self.table.itemChanged.connect(self._ticked)
        self.table.itemSelectionChanged.connect(self._row_selected)
        split.addWidget(self.table)
        self.side = QFrame()
        self.side_box = QVBoxLayout(self.side)
        self.side_box.setContentsMargins(8, 0, 0, 0)
        split.addWidget(self.side)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setSizes([700, 430])
        box.addWidget(split, 1)

    # ------------------------------------------------------------------ table
    def fill(self, *_args: Any) -> None:
        """Draw the table from the settings on screen."""
        config, scoring = self.panel.draft, load_rules()
        words, category = self.search.text().lower().split(), self.category.currentData()
        shown = [r for r in self.rules if category in ("", r.category)
                 and all(w in f"{r.name} {r.description} {r.category}".lower() for w in words)]
        missing = [u for u in UNAVAILABLE if self.advanced and category in ("", NOT_AVAILABLE)
                   and all(w in f"{u.name} {u.needs}".lower() for w in words)]
        self._filling = True
        self.table.setRowCount(len(shown) + len(missing))
        for row, rule in enumerate(shown):
            on = config.is_on(rule.key)
            severity = config.severity(rule.key)
            self.table.setItem(row, 0, cell("", data=rule.key, checked=on))
            self.table.setItem(row, 1, cell(rule.name, "" if on else "#64748b"))
            self.table.setItem(row, 2, cell(rule.category, "#94a3b8"))
            self.table.setItem(row, 3, cell(severity, SEVERITY_COLORS[severity]))
            points = f"{scoring.points(rule.key):g}" if scoring.is_on(rule.key) else "off"
            self.table.setItem(row, 4, cell(points, "" if points != "off" else "#64748b"))
        for row, gone in enumerate(missing, len(shown)):
            first = cell("–", "#64748b", data=f"!{gone.name}")
            self.table.setItem(row, 0, first)
            for column, text in enumerate((gone.name, NOT_AVAILABLE, "–", "–"), 1):
                self.table.setItem(row, column, cell(text, "#64748b"))
        on_count = sum(config.is_on(r.key) for r in self.rules)
        self.count.setText(f"{on_count} of {len(self.rules)} rules on")
        keys = [r.key for r in shown] + [f"!{u.name}" for u in missing]
        if keys:
            self.table.selectRow(keys.index(self.selected) if self.selected in keys else 0)
        self._filling = False
        self.selected = self.selected if self.selected in keys else (keys[0] if keys else "")
        self.show_details()

    def _ticked(self, item: QTableWidgetItem) -> None:
        if self._filling or item.column() != 0:
            return
        key = item.data(_USER)
        if key in RULE_BY_KEY:
            self.switch(key, item.checkState() == Qt.CheckState.Checked)

    def switch(self, key: str, on: bool) -> None:
        draft = self.panel.draft
        self.panel.edit(replace(draft, disabled=draft.disabled - {key} if on else draft.disabled | {key}))
        self.selected = key
        self.fill()

    def _row_selected(self) -> None:
        rows = self.table.selectedItems()
        if self._filling or not rows:
            return
        first = self.table.item(rows[0].row(), 0)
        self.selected = str(first.data(_USER)) if first else ""
        self.show_details()

    # ------------------------------------------------------------------ the selected rule
    def show_details(self) -> None:
        while self.side_box.count():
            old = self.side_box.takeAt(0)
            widget = old.widget() if old else None
            if widget is not None:
                widget.hide()
                widget.deleteLater()
        self.option_widgets = {}
        content = QWidget()
        box = QVBoxLayout(content)
        box.setContentsMargins(0, 0, 8, 0)
        rule = RULE_BY_KEY.get(self.selected)
        if rule is not None:
            box.addWidget(self._rule_card(rule))
        elif self.selected:
            box.addWidget(self._missing_card())
        else:
            box.addWidget(label("No rule matches the search.", _SMALL))
        box.addStretch()
        self.side_box.addWidget(scrolled(content))

    def _missing_card(self) -> QFrame:
        gone = next(u for u in UNAVAILABLE if f"!{u.name}" == self.selected)
        frame, box = card(gone.name)
        box.addWidget(label("Not available: this cannot be seen in a mail file, so there is nothing to switch on.",
                            f"color: {WARN}; font-size: 12px; font-weight: 600;"))
        box.addWidget(label("WHAT IT WOULD NEED", _HEAD))
        box.addWidget(label(gone.needs, _TEXT))
        if gone.instead:
            box.addWidget(label("WHAT WORKS INSTEAD", _HEAD))
            box.addWidget(label(gone.instead, _TEXT))
        return frame

    def _rule_card(self, rule: Rule) -> QFrame:
        config, scoring = self.panel.draft, load_rules()
        frame, box = card(rule.name, rule.description)
        if rule.needs:
            box.addWidget(label(rule.needs, f"color: {WARN}; font-size: 11px;"))
        row = QHBoxLayout()
        check = QCheckBox("Rule is on")
        check.setStyleSheet(_CHECK)
        check.setChecked(config.is_on(rule.key))
        check.toggled.connect(lambda on: self.switch(rule.key, on))
        row.addWidget(check)
        row.addStretch()
        row.addWidget(label("Severity", _SMALL, False))
        severity = Combo([(s, s) for s in SEVERITIES], 100)
        severity.select(config.severity(rule.key))
        severity.currentIndexChanged.connect(lambda _i: self._severity(rule, severity.currentData()))
        row.addWidget(severity)
        box.addLayout(row)
        self.severity = severity
        points = f"gives {scoring.points(rule.key):g} points" if scoring.is_on(rule.key) else "gives no points now"
        box.addWidget(label(f"Risk score: {points}. Change this in the Risk scoring tab.", _SMALL))
        for option in rule.options:
            self._option(box, rule, option)
        box.addWidget(button("Reset this rule", PLAIN, lambda: self._reset(rule), 28), 0, Qt.AlignmentFlag.AlignLeft)
        return frame

    def _severity(self, rule: Rule, value: str) -> None:
        severities = {k: v for k, v in self.panel.draft.severities.items() if k != rule.key}
        if value != rule.severity:
            severities[rule.key] = value
        self.panel.edit(replace(self.panel.draft, severities=severities))
        self.fill()

    def _reset(self, rule: Rule) -> None:
        draft = self.panel.draft
        self.panel.edit(replace(
            draft, disabled=draft.disabled - {rule.key},
            severities={k: v for k, v in draft.severities.items() if k != rule.key},
            options={k: v for k, v in draft.options.items() if k != rule.key}))
        self.fill()

    def set_option(self, rule: str, option: str, value: Any) -> None:
        """Change one option of the settings on screen (None = default)."""
        draft = self.panel.draft
        values = {k: v for k, v in draft.options.get(rule, {}).items() if k != option}
        if value is not None:
            values[option] = value
        options = {k: v for k, v in draft.options.items() if k != rule}
        if values:
            options[rule] = values
        self.panel.edit(replace(draft, options=options))

    def _option(self, box: QVBoxLayout, rule: Rule, option: Option) -> None:
        config = self.panel.draft
        box.addWidget(label(option.name.upper(), _HEAD))
        if option.kind == "number":
            spin = Spin(option.low, option.high, option.unit)
            spin.setValue(config.number(rule.key, option.key))
            default = config.default_number(rule.key, option.key)
            spin.valueChanged.connect(
                lambda v: self.set_option(rule.key, option.key, None if v == default else v))
            row = QHBoxLayout()
            row.addWidget(spin)
            row.addWidget(label(f"default {default}", _SMALL, False))
            row.addStretch()
            box.addLayout(row)
            self.option_widgets[option.key] = spin
        elif option.kind == "choice":
            combo = Combo([(text, value) for value, text in option.items])
            combo.select(config.choice(rule.key, option.key))
            combo.currentIndexChanged.connect(lambda _i: self.set_option(
                rule.key, option.key, None if combo.currentIndex() == 0 else combo.currentData()))
            box.addWidget(combo)
            self.option_widgets[option.key] = combo
        else:
            editor = ItemsEditor(rule, option, self)
            box.addWidget(editor)
            self.option_widgets[option.key] = editor


class ItemsEditor(QWidget):
    """Ready-made entries to tick, and "Other" for the user's own."""

    def __init__(self, rule: Rule, option: Option, view: RulesView) -> None:
        super().__init__()
        self.rule, self.option, self.view = rule, option, view
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(6)
        self.list = QListWidget()
        self.list.setStyleSheet("QListWidget { background: #12141a; border: 1px solid #2d3545; border-radius: 6px; "
                                "padding: 4px; } QListWidget::item { padding: 2px; }" + _BOXES)
        self.list.itemChanged.connect(self._ticked)
        box.addWidget(self.list)
        if option.other:
            row = QHBoxLayout()
            row.addWidget(label("Other:", _TEXT, False))
            self.entry = field(option.example)
            self.entry.returnPressed.connect(self.add)
            row.addWidget(self.entry, 1)
            row.addWidget(button("Add", PLAIN, self.add))
            self.remove_button = button("Remove", PLAIN, self.remove)
            self.remove_button.setToolTip("Select one of your own entries in the list first")
            row.addWidget(self.remove_button)
            box.addLayout(row)
            self.note = label("", "")
            self.note.hide()
            box.addWidget(self.note)
        self.fill()

    def choice(self) -> ItemChoice:
        return self.view.panel.draft.choice_of(self.rule.key, self.option.key)

    def fill(self) -> None:
        choice = self.choice()
        self.list.blockSignals(True)
        self.list.clear()
        for value, text in option_items(self.option):
            item = QListWidgetItem(text)
            item.setData(_USER, (value, False))
            item.setCheckState(Qt.CheckState.Unchecked if value in choice.off else Qt.CheckState.Checked)
            self.list.addItem(item)
        for value in choice.other:
            item = QListWidgetItem(f"{value}   (your entry)")
            item.setData(_USER, (value, True))
            item.setForeground(theme_color("#00f0ff"))
            self.list.addItem(item)
        if not self.list.count():
            hint = QListWidgetItem("No own entries yet")
            hint.setFlags(Qt.ItemFlag.NoItemFlags)
            self.list.addItem(hint)
        self.list.blockSignals(False)
        self.list.setFixedHeight(min(220, 14 + 34 * max(1, self.list.count())))

    def _store(self, choice: ItemChoice) -> None:
        self.view.set_option(self.rule.key, self.option.key, None if choice == ItemChoice() else choice)

    def _ticked(self, item: QListWidgetItem) -> None:
        data = item.data(_USER)
        if not data or data[1]:
            return
        choice = self.choice()
        on = item.checkState() == Qt.CheckState.Checked
        self._store(replace(choice, off=choice.off - {data[0]} if on else choice.off | {data[0]}))

    def add(self) -> None:
        config = self.view.panel.draft
        operator = config.choice(self.rule.key, "other_match") \
            if self.option.other == "pattern" and any(o.key == "other_match" for o in self.rule.options) else "contains"
        try:
            value = clean_other(self.option.other, self.entry.text(), operator)
        except ValueError as exc:
            self._say(str(exc))
            return
        choice = self.choice()
        if value in choice.other or (value in dict(option_items(self.option)) and value not in choice.off):
            self._say(f"\"{value}\" is already in the list.")
            return
        if value in choice.off:
            choice = replace(choice, off=choice.off - {value})
        else:
            choice = replace(choice, other=(*choice.other, value))
        self._store(choice)
        self.entry.clear()
        self.note.hide()
        self.fill()

    def remove(self) -> None:
        item = self.list.currentItem()
        data = item.data(_USER) if item is not None else None
        if not data or not data[1]:
            self._say("Select one of your own entries first. Ready-made entries can be unticked.")
            return
        choice = self.choice()
        self._store(replace(choice, other=tuple(v for v in choice.other if v != data[0])))
        self.note.hide()
        self.fill()

    def _say(self, text: str) -> None:
        say(self.note, text, BAD)
        self.note.show()


# ---------------------------------------------------------------------------
# Custom rules
# ---------------------------------------------------------------------------

class ConditionRow(QWidget):
    """One condition: what to look at, how to compare, with what."""

    def __init__(self, condition: Condition | None, on_remove: Callable[[ConditionRow], None]) -> None:
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.target = Combo([(text, key) for key, text in TARGETS.items()], 190)
        self.header = field("Header name")
        self.header.setFixedWidth(120)
        self.operator = Combo([], 190)
        self.value = field("Value")
        row.addWidget(self.target)
        row.addWidget(self.header)
        row.addWidget(self.operator)
        row.addWidget(self.value, 1)
        self.remove_button = button("✕", PLAIN, lambda: on_remove(self))
        self.remove_button.setToolTip("Remove this condition")
        row.addWidget(self.remove_button)
        self.target.currentIndexChanged.connect(self._target_changed)
        if condition is not None:
            self.target.select(condition.target)
        self._target_changed()
        if condition is not None:
            self.operator.select(condition.operator)
            self.value.setText(condition.value)
            self.header.setText(condition.header)

    def _target_changed(self, *_args: Any) -> None:
        number = self.target.currentData() in NUMBER_TARGETS
        wanted = NUMBER_OPERATORS if number else TEXT_OPERATORS
        if [self.operator.itemData(i) for i in range(self.operator.count())] != list(wanted):
            self.operator.clear()
            for key, text in wanted.items():
                self.operator.addItem(text, key)
        self.value.setPlaceholderText("Number" if number else "Value")
        self.header.setVisible(self.target.currentData() == "header")

    def condition(self) -> Condition:
        target = self.target.currentData()
        return Condition(target, self.operator.currentData(), self.value.text().strip(),
                         self.header.text().strip() if target == "header" else "")


class CustomRuleDialog(QDialog):
    """Create or change a custom rule."""

    def __init__(self, parent: QWidget | None, rule: CustomRule | None, others: list[CustomRule]) -> None:
        super().__init__(parent)
        self.setObjectName("contentContainer")
        self.setStyleSheet("QDialog { background: #1a1d24; }")
        self.setWindowTitle("Change custom rule" if rule else "New custom rule")
        self.resize(820, 560)
        self.old = rule
        self.others = others
        self.result_rule: CustomRule | None = None

        box = QVBoxLayout(self)
        box.setSpacing(8)
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        self.name = field("For example: Fake parcel mails", rule.name if rule else "")
        self.description = field("What the rule finds (optional)", rule.description if rule else "")
        grid.addWidget(label("Name", _SMALL, False), 0, 0)
        grid.addWidget(self.name, 0, 1, 1, 3)
        grid.addWidget(label("Description", _SMALL, False), 1, 0)
        grid.addWidget(self.description, 1, 1, 1, 3)
        self.category = Combo([*((c, c) for c in CATEGORIES), ("Other…", OTHER_CATEGORY)], 220)
        self.own_category = field("Own category")
        if rule and rule.category not in CATEGORIES:
            self.own_category.setText("" if rule.category == OTHER_CATEGORY else rule.category)
        self.category.select(rule.category if rule and rule.category in CATEGORIES else
                             OTHER_CATEGORY if rule else CATEGORIES[0])
        self.category.currentIndexChanged.connect(self._category_changed)
        grid.addWidget(label("Category", _SMALL, False), 2, 0)
        grid.addWidget(self.category, 2, 1)
        grid.addWidget(self.own_category, 2, 2, 1, 2)
        self.severity = Combo([(s, s) for s in SEVERITIES], 110)
        self.severity.select(rule.severity if rule else "Medium")
        grid.addWidget(label("Severity", _SMALL, False), 3, 0)
        grid.addWidget(self.severity, 3, 1)
        self.enabled = QCheckBox("Rule is on")
        self.enabled.setStyleSheet(_CHECK)
        self.enabled.setChecked(rule.enabled if rule else True)
        grid.addWidget(self.enabled, 3, 2)
        grid.setColumnStretch(3, 1)
        box.addLayout(grid)

        row = QHBoxLayout()
        row.addWidget(label("The rule matches when", _TEXT, False))
        self.match = Combo([("ALL conditions are true (AND)", True), ("ANY condition is true (OR)", False)], 260)
        self.match.select(rule.match_all if rule else True)
        row.addWidget(self.match)
        row.addStretch()
        box.addLayout(row)
        holder = QWidget()
        self.rows_box = QVBoxLayout(holder)
        self.rows_box.setContentsMargins(0, 0, 6, 0)
        self.rows_box.addStretch()
        box.addWidget(scrolled(holder), 1)
        self.rows: list[ConditionRow] = []
        for condition in rule.conditions if rule else (None,):
            self.add_condition(condition)
        self.add_button = button("+ Add condition", PLAIN, lambda: self.add_condition(None), 28)
        box.addWidget(self.add_button, 0, Qt.AlignmentFlag.AlignLeft)
        box.addWidget(label("Upper and lower case make no difference. Links and QR links are compared with the whole "
                            "address. In a regular expression, look-around and back-references are not allowed.",
                            _SMALL))
        self.note = label("", "")
        box.addWidget(self.note)
        buttons = QHBoxLayout()
        buttons.addStretch()
        buttons.addWidget(button("Cancel", PLAIN, self.reject))
        buttons.addWidget(button("Save rule", PRIMARY, self.save))
        box.addLayout(buttons)
        self._category_changed()

    def _category_changed(self, *_args: Any) -> None:
        self.own_category.setVisible(self.category.currentData() == OTHER_CATEGORY)

    def add_condition(self, condition: Condition | None) -> None:
        if len(self.rows) >= MAX_CONDITIONS:
            say(self.note, f"A rule can have at most {MAX_CONDITIONS} conditions.", BAD)
            return
        row = ConditionRow(condition, self.remove_condition)
        self.rows.append(row)
        self.rows_box.insertWidget(len(self.rows) - 1, row)

    def remove_condition(self, row: ConditionRow) -> None:
        if len(self.rows) == 1:
            say(self.note, "A rule needs at least one condition.", BAD)
            return
        self.rows.remove(row)
        row.hide()
        row.deleteLater()

    def rule(self) -> CustomRule:
        category = self.category.currentData()
        if category == OTHER_CATEGORY:
            category = self.own_category.text().strip() or OTHER_CATEGORY
        made = CustomRule(self.name.text().strip(), tuple(r.condition() for r in self.rows), self.match.currentData(),
                          self.description.text().strip(), category, self.severity.currentData(),
                          self.enabled.isChecked())
        return replace(made, id=self.old.id) if self.old else made

    def save(self) -> None:
        rule = self.rule()
        problems = rule.problems()
        if rule.name.lower() in {r.name.lower() for r in self.others if r.id != rule.id}:
            problems.append("Another custom rule already has this name.")
        if problems:
            say(self.note, "\n".join(problems), BAD)
            return
        self.result_rule = rule
        self.accept()


class CustomRulesView(QWidget):
    def __init__(self, panel: DetectionPanel) -> None:
        super().__init__()
        self.setObjectName("contentContainer")
        self.panel = panel
        self._filling = False
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 10, 0, 0)
        box.setSpacing(8)
        box.addWidget(label("Your own rules. To let them change the risk score, tick \"Custom rule with low / medium / "
                            "high severity\" in the Risk scoring tab. Changes here are saved at once.", _SMALL))
        row = QHBoxLayout()
        row.addWidget(button("+ New rule", PRIMARY, lambda: self.open_dialog(None)))
        self.edit_button = button("Edit", PLAIN, self.edit_selected)
        self.delete_button = button("Delete", PLAIN, self.delete_selected)
        row.addWidget(self.edit_button)
        row.addWidget(self.delete_button)
        self.note = label("", "")
        row.addWidget(self.note, 1)
        box.addLayout(row)
        self.table = table(["ON", "NAME", "CATEGORY", "SEVERITY", "CONDITIONS"], 4, {0: 58, 1: 230, 2: 190, 3: 104})
        self.table.itemChanged.connect(self._ticked)
        self.table.itemDoubleClicked.connect(lambda _item: self.edit_selected())
        box.addWidget(self.table, 1)

    def fill(self) -> None:
        rules = self.panel.saved_config.custom
        self._filling = True
        self.table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            joined = (" AND " if rule.match_all else " OR ").join(c.text() for c in rule.conditions)
            self.table.setItem(row, 0, cell("", data=rule.id, checked=rule.enabled))
            self.table.setItem(row, 1, cell(rule.name))
            self.table.setItem(row, 2, cell(rule.category, "#94a3b8"))
            self.table.setItem(row, 3, cell(rule.severity, SEVERITY_COLORS[rule.severity]))
            self.table.setItem(row, 4, cell(joined, "#94a3b8"))
        self._filling = False
        self.edit_button.setEnabled(bool(rules))
        self.delete_button.setEnabled(bool(rules))

    def selected(self) -> CustomRule | None:
        row = self.table.currentRow()
        rules = self.panel.saved_config.custom
        return rules[row] if 0 <= row < len(rules) else None

    def open_dialog(self, rule: CustomRule | None) -> None:
        dialog = CustomRuleDialog(self, rule, list(self.panel.saved_config.custom))
        if dialog.exec() and dialog.result_rule is not None:
            self.store(dialog.result_rule)

    def edit_selected(self) -> None:
        rule = self.selected()
        if rule is None:
            say(self.note, "Select a rule first.", WARN)
            return
        self.open_dialog(rule)

    def store(self, rule: CustomRule) -> None:
        """Add the rule, or replace the one with the same id."""
        rules = list(self.panel.saved_config.custom)
        ids = [r.id for r in rules]
        if rule.id in ids:
            rules[ids.index(rule.id)] = rule
        else:
            rules.append(rule)
        self._save(rules, f"✓ Saved \"{rule.name}\".")

    def delete_selected(self) -> None:
        rule = self.selected()
        if rule is None:
            say(self.note, "Select a rule first.", WARN)
            return
        answer = QMessageBox.question(self, "Delete custom rule", f"Delete the rule \"{rule.name}\"?")
        if answer == QMessageBox.StandardButton.Yes:
            self._save([r for r in self.panel.saved_config.custom if r.id != rule.id], f"✓ Deleted \"{rule.name}\".")

    def _ticked(self, item: QTableWidgetItem) -> None:
        if self._filling or item.column() != 0:
            return
        on = item.checkState() == Qt.CheckState.Checked
        rules = [replace(r, enabled=on) if r.id == item.data(_USER) else r for r in self.panel.saved_config.custom]
        self._save(rules, "✓ Saved.")

    def _save(self, rules: list[CustomRule], text: str) -> None:
        problem = self.panel.save_custom(tuple(rules))
        say(self.note, problem or text, BAD if problem else OK)
        self.fill()


# ---------------------------------------------------------------------------
# Whitelist and Blacklist
# ---------------------------------------------------------------------------

class EntryDialog(QDialog):
    """Change one entry, or move it to the other list."""

    def __init__(self, parent: QWidget | None, entry: Entry) -> None:
        super().__init__(parent)
        self.setStyleSheet("QDialog { background: #1a1d24; }")
        self.setWindowTitle("Change entry")
        self.resize(560, 260)
        self.entry = entry
        self.result_entry: Entry | None = None            # None with accept() = make it neutral
        box = QVBoxLayout(self)
        grid = QGridLayout()
        self.kind = Combo([(text, key) for key, text in KINDS.items()])
        self.kind.select(entry.kind)
        self.value = field("", entry.value)
        self.classification = Combo([(text, key) for key, text in CLASSIFICATIONS.items()])
        self.classification.select(entry.classification)
        self.below = QCheckBox("Also subdomains / pages below it")
        self.below.setStyleSheet(_CHECK)
        self.below.setChecked(entry.below)
        self.kind.currentIndexChanged.connect(self._kind_changed)
        self.note_field = field("Note (optional)", entry.note)
        for row, (text, widget) in enumerate((("Type", self.kind), ("Indicator", self.value),
                                              ("Classification", self.classification), ("", self.below),
                                              ("Note", self.note_field))):
            grid.addWidget(label(text, _SMALL, False), row, 0)
            grid.addWidget(widget, row, 1)
        box.addLayout(grid)
        self.note = label("", "")
        box.addWidget(self.note)
        row_box = QHBoxLayout()
        row_box.addStretch()
        row_box.addWidget(button("Cancel", PLAIN, self.reject))
        row_box.addWidget(button("Save", PRIMARY, self.save))
        box.addLayout(row_box)
        self._kind_changed()

    def _kind_changed(self, *_args: Any) -> None:
        self.below.setEnabled(self.kind.currentData() in ("domain", "url"))

    def save(self) -> None:
        try:
            if self.classification.currentData() == NEUTRAL:
                remove_entry(self.entry)
            else:
                new = make_entry(self.kind.currentData(), self.value.text(), self.classification.currentData(),
                                 self.below.isChecked(), self.note_field.text())
                warning = broad_warning(new) if broad_warning(new) != broad_warning(self.entry) else ""
                if warning and not confirm(self, "Trust this much?", warning + "\n\nSave it anyway?"):
                    return
                change_entry(self.entry, new)
                self.result_entry = new
        except (ListError, OSError) as exc:
            say(self.note, str(exc), BAD)
            return
        self.accept()


def confirm(parent: QWidget, title: str, text: str) -> bool:
    return QMessageBox.question(parent, title, text) == QMessageBox.StandardButton.Yes


class ListView(QWidget):
    """The whitelist or the blacklist."""

    def __init__(self, panel: DetectionPanel, classification: str) -> None:
        super().__init__()
        self.setObjectName("contentContainer")
        self.panel = panel
        self.classification = classification
        black = classification == BLACKLIST
        name = CLASSIFICATIONS[classification]
        self.rows: list[Entry] = []
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 10, 0, 0)
        box.setSpacing(8)
        frame, form = card(f"Add to {name}", (
            "Mails that contain one of these are marked and get the points of \"Indicator on your blacklist\" "
            "(Risk scoring)." if black else
            "Indicators you trust. Findings about exactly this indicator give no points. Other findings in the same "
            "mail, and reports of lookup services, still count."))
        row = QHBoxLayout()
        self.kind = Combo([("Type: automatic", ""), *((text, key) for key, text in KINDS.items())], 190)
        self.kind.currentIndexChanged.connect(self._show_below)
        row.addWidget(self.kind)
        self.value = field("Domain, link, IP address or network, file hash, e-mail address, …")
        self.value.textChanged.connect(self._show_below)
        self.value.returnPressed.connect(self.add)
        row.addWidget(self.value, 2)
        self.note_field = field("Note (optional)")
        self.note_field.returnPressed.connect(self.add)
        row.addWidget(self.note_field, 1)
        self.add_button = button(f"Add to {name}", PRIMARY, self.add)
        row.addWidget(self.add_button)
        form.addLayout(row)
        second = QHBoxLayout()
        self.below = QCheckBox("Also subdomains / pages below it")
        self.below.setStyleSheet(_CHECK)
        second.addWidget(self.below)
        self.status = label("", "")
        second.addWidget(self.status, 1)
        form.addLayout(second)
        box.addWidget(frame)

        row = QHBoxLayout()
        self.search = field(f"Search the {name.lower()}…")
        self.search.textChanged.connect(self.fill)
        row.addWidget(self.search, 1)
        self.kind_filter = Combo([("All types", ""), *((text, key) for key, text in KINDS.items())], 190)
        self.kind_filter.currentIndexChanged.connect(self.fill)
        row.addWidget(self.kind_filter)
        self.count = label("", _SMALL, False)
        row.addWidget(self.count)
        other = CLASSIFICATIONS[WHITELIST if black else BLACKLIST]
        for text, slot in (("Edit", self.edit_selected), (f"Move to {other}", self.move_selected),
                           ("Remove", self.remove_selected)):
            row.addWidget(button(text, PLAIN, slot))
        box.addLayout(row)
        self.table = table(["INDICATOR", "TYPE", "COVERS", "NOTE", "ADDED"], 0, {1: 190, 2: 150, 3: 220, 4: 150})
        self.table.itemDoubleClicked.connect(lambda _item: self.edit_selected())
        box.addWidget(self.table, 1)
        self._show_below()

    # ------------------------------------------------------------------ table
    def fill(self, *_args: Any) -> None:
        words, kind = self.search.text().lower().split(), self.kind_filter.currentData()
        entries = load_lists().of(self.classification)
        found = [e for e in reversed(entries) if kind in ("", e.kind)
                 and all(w in f"{e.value} {e.note}".lower() for w in words)]
        self.rows = found[:MAX_ROWS]
        self.table.setRowCount(len(self.rows))
        for row, entry in enumerate(self.rows):
            for column, text in enumerate((entry.value, KINDS[entry.kind], entry.scope(), entry.note,
                                           entry.added[:16].replace("T", " "))):
                self.table.setItem(row, column, cell(text, "" if column == 0 else "#94a3b8"))
        self.count.setText(f"{len(self.rows)} of {len(entries)} shown")

    def selected(self) -> Entry | None:
        row = self.table.currentRow()
        if 0 <= row < len(self.rows):
            return self.rows[row]
        say(self.status, "Select an entry in the table first.", WARN)
        return None

    # ------------------------------------------------------------------ actions
    def _kind(self) -> str:
        return self.kind.currentData() or guess_kind(self.value.text())

    def _show_below(self, *_args: Any) -> None:
        self.below.setVisible(self._kind() in ("domain", "url"))

    def add(self) -> None:
        kind = self._kind()
        try:
            entry = make_entry(kind, self.value.text(), self.classification, self.below.isChecked(),
                               self.note_field.text())
            if not self._save(entry):
                return
        except (ListError, OSError) as exc:
            say(self.status, str(exc), BAD)
            return
        text, color = f"✓ {entry.value} is on the {self.classification}.", OK
        related = load_lists().related(entry)
        if related:
            text += (f" Note: the {related[0].classification} has {related[0].value}. "
                     "Where both match, the more exact entry decides.")
            color = WARN
        self.value.clear()
        self.note_field.clear()
        self.below.setChecked(False)
        say(self.status, text, color)
        self.panel.lists_changed()

    def _save(self, entry: Entry) -> bool:
        """Store a new entry; asks before it trusts a lot or takes one from the other list."""
        known = load_lists().get(*entry.key)
        warning = broad_warning(entry) if known is None or known.classification != entry.classification else ""
        if warning and not confirm(self, "Trust this much?", warning + "\n\nAdd it anyway?"):
            return False
        try:
            add_entry(entry)
        except ConflictError as exc:
            if not confirm(self, "On the other list", f"{exc}\n\nMove it to the {entry.classification}?"):
                return False
            add_entry(entry, replace_other=True)
        return True

    def edit_selected(self) -> None:
        entry = self.selected()
        if entry is not None and EntryDialog(self, entry).exec():
            say(self.status, "✓ Saved.", OK)
            self.panel.lists_changed()

    def move_selected(self) -> None:
        entry = self.selected()
        if entry is None:
            return
        moved = replace(entry, classification=WHITELIST if entry.classification == BLACKLIST else BLACKLIST)
        warning = broad_warning(moved)
        if warning and not confirm(self, "Trust this much?", warning + "\n\nMove it anyway?"):
            return
        self._change(lambda: add_entry(moved, replace_other=True), f"✓ {entry.value} is now on the "
                                                                   f"{moved.classification}.")

    def remove_selected(self) -> None:
        entry = self.selected()
        if entry is not None and confirm(self, "Remove entry", f"Take {entry.value} off the {entry.classification}? "
                                                               "It becomes neutral."):
            self._change(lambda: remove_entry(entry), f"✓ {entry.value} is neutral again.")

    def _change(self, action: Callable[[], Any], text: str) -> None:
        try:
            action()
        except (ListError, OSError) as exc:
            say(self.status, str(exc), BAD)
            return
        say(self.status, text, OK)
        self.panel.lists_changed()


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class ConfigurationView(QWidget):
    """Sensitivity, what the whitelist does, own brands, rule files and the history."""

    def __init__(self, panel: DetectionPanel, files: QWidget | None) -> None:
        super().__init__()
        self.setObjectName("contentContainer")
        self.panel = panel
        self._filling = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 10, 0, 0)
        content = QWidget()
        box = QVBoxLayout(content)
        box.setContentsMargins(0, 0, 8, 8)
        box.setSpacing(14)

        frame, form = card("Detection sensitivity",
                           "Changes the limits of rules that count something, such as random-looking domains or hidden "
                           "text. Limits you set yourself in a rule stay as they are.")
        self.sensitivity = Combo([("Relaxed: fewer findings", SENSITIVITIES[0]), ("Normal", SENSITIVITIES[1]),
                                  ("Strict: more findings, more false alarms", SENSITIVITIES[2])], 320)
        self.sensitivity.currentIndexChanged.connect(self._edited)
        form.addWidget(self.sensitivity, 0, Qt.AlignmentFlag.AlignLeft)
        box.addWidget(frame)

        frame, form = card("What a whitelist entry does")
        self.policy = Combo([(text, key) for key, text in WHITELIST_POLICIES.items()], 320)
        self.policy.currentIndexChanged.connect(self._edited)
        form.addWidget(self.policy)
        form.addWidget(label("In both cases lookup reports (VirusTotal, abuse.ch, …) count. If an indicator matches an "
                             "entry on both lists, the more exact entry decides: a link before its domain, a domain "
                             "before its parent domain, a single IP before a network.", _SMALL))
        box.addWidget(frame)

        frame, form = card("Your own protected brands",
                           "Domains of your organisation or bank. Look-alike and brand rules compare with them, in "
                           "addition to the list that comes with MailIntel.")
        row = QHBoxLayout()
        self.brand = field("For example: bup.edu.bd")
        self.brand.returnPressed.connect(self.add_brand)
        row.addWidget(self.brand, 1)
        row.addWidget(button("Add", PLAIN, self.add_brand))
        row.addWidget(button("Remove selected", PLAIN, self.remove_brand))
        form.addLayout(row)
        self.brand_list = QListWidget()
        self.brand_list.setFixedHeight(90)
        self.brand_list.setStyleSheet("QListWidget { background: #12141a; border: 1px solid #2d3545; "
                                      "border-radius: 6px; color: #cbd5e1; }")
        form.addWidget(self.brand_list)
        self.brand_note = label("", "")
        form.addWidget(self.brand_note)
        box.addWidget(frame)

        frame, form = card("History of changes", "Every change of rules, lists and risk scoring on this user account.")
        self.history = table(["TIME", "USER", "AREA", "CHANGE"], 3, {0: 170, 1: 110, 2: 180})
        self.history.setMinimumHeight(220)
        form.addWidget(self.history)
        box.addWidget(frame)
        if files is not None:
            box.addWidget(files)
        box.addStretch()
        outer.addWidget(scrolled(content))

    def fill(self) -> None:
        config = self.panel.draft
        self._filling = True
        self.sensitivity.select(config.sensitivity)
        self.policy.select(config.whitelist_policy)
        self.brand_list.clear()
        self.brand_list.addItems(config.brands)
        self._filling = False
        self.fill_history()

    def fill_history(self) -> None:
        rows = audit.read(200)
        self.history.setRowCount(len(rows))
        for row, line in enumerate(rows):
            for column, text in enumerate((line["time"][:19].replace("T", " "), line["user"], line["area"],
                                           line["change"])):
                self.history.setItem(row, column, cell(text, "#94a3b8" if column < 3 else ""))

    def _edited(self, *_args: Any) -> None:
        if not self._filling:
            self.panel.edit(replace(self.panel.draft, sensitivity=self.sensitivity.currentData(),
                                    whitelist_policy=self.policy.currentData()))

    def add_brand(self) -> None:
        try:
            domain = clean_other("domain", self.brand.text())
        except ValueError as exc:
            say(self.brand_note, str(exc), BAD)
            return
        brands = self.panel.draft.brands
        if domain in brands:
            say(self.brand_note, f"{domain} is already in the list.", WARN)
            return
        self.panel.edit(replace(self.panel.draft, brands=(*brands, domain)))
        self.brand.clear()
        say(self.brand_note, "", MUTED)
        self.fill()

    def remove_brand(self) -> None:
        item = self.brand_list.currentItem()
        if item is None:
            say(self.brand_note, "Select a brand first.", WARN)
            return
        self.panel.edit(replace(self.panel.draft,
                                brands=tuple(b for b in self.panel.draft.brands if b != item.text())))
        self.fill()


# ---------------------------------------------------------------------------
# The whole tab
# ---------------------------------------------------------------------------

class DetectionPanel(QWidget):
    """``saved`` is emitted after every change that can alter results."""

    saved = pyqtSignal()

    def __init__(self, files: QWidget | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("contentContainer")
        self.saved_config = load_config()
        self.draft = self.saved_config                # what is on the screen

        box = QVBoxLayout(self)
        box.setContentsMargins(0, 8, 0, 0)
        box.setSpacing(6)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setStyleSheet(_TABS)
        self.rules_view = RulesView(self, False)
        self.advanced_view = RulesView(self, True)
        self.custom_view = CustomRulesView(self)
        self.white_view = ListView(self, WHITELIST)
        self.black_view = ListView(self, BLACKLIST)
        self.configuration = ConfigurationView(self, files)
        for view, name in ((self.rules_view, "Rules"), (self.advanced_view, "Advanced rules"),
                           (self.custom_view, "Custom rules"), (self.white_view, "Whitelist"),
                           (self.black_view, "Blacklist"), (self.configuration, "Configuration")):
            self.tabs.addTab(view, name)
        self.tabs.currentChanged.connect(self._tab_changed)
        box.addWidget(self.tabs, 1)

        self.bar = QWidget()
        row = QHBoxLayout(self.bar)
        row.setContentsMargins(0, 0, 8, 0)
        self.save_button = button("Save Changes", PRIMARY, self.save)
        self.reset_button = button("Reset to Default", PLAIN, self.reset)
        row.addWidget(self.save_button)
        row.addWidget(self.reset_button)
        self.status = label("", "")
        row.addWidget(self.status, 1)
        box.addWidget(self.bar)
        self._drawn: set[int] = set()
        self._fill_current()

    # ------------------------------------------------------------------ showing
    def load(self) -> None:
        """Show the saved settings."""
        self.saved_config = self.draft = load_config()
        say(self.status, "", MUTED)
        self.redraw()

    def redraw(self) -> None:
        """Every part is drawn again when it is looked at."""
        self._drawn.clear()
        self._fill_current()

    def _tab_changed(self, _index: int) -> None:
        view = self.tabs.currentWidget()
        self.bar.setVisible(view in (self.rules_view, self.advanced_view, self.configuration))
        if view is self.configuration:
            self.configuration.fill_history()
        self._fill_current()

    def _fill_current(self) -> None:
        index, view = self.tabs.currentIndex(), self.tabs.currentWidget()
        if index not in self._drawn and view is not None:
            self._drawn.add(index)
            view.fill()  # type: ignore[attr-defined]

    # ------------------------------------------------------------------ editing
    def has_unsaved_changes(self) -> bool:
        return self.draft.to_dict() != self.saved_config.to_dict()

    def edit(self, config: DetectionConfig) -> None:
        """Change the settings on screen (stored with Save Changes)."""
        self.draft = config
        self._drawn &= {self.tabs.currentIndex()}
        problems = config.problems()
        if problems:
            say(self.status, problems[0], BAD)
        elif self.has_unsaved_changes():
            say(self.status, "Not saved yet. Press Save Changes to use these rules.", WARN)
        else:
            say(self.status, "", MUTED)

    def save(self) -> bool:
        try:
            save_config(self.draft)
        except ConfigError as exc:
            say(self.status, "Not saved. " + exc.problems[0], BAD)
            QMessageBox.warning(self, "Rules not saved", "Please change this first:\n\n" + "\n\n".join(exc.problems[:8]))
            return False
        except OSError as exc:
            say(self.status, f"Not saved: the file could not be written ({exc}).", BAD)
            return False
        self.saved_config = self.draft
        self.configuration.fill_history()
        self.saved.emit()
        say(self.status, "✓ Saved. The open scan was checked again with these rules.", OK)
        return True

    def reset(self) -> None:
        if not confirm(self, "Reset to Default", "Switch every rule and option back to its default?\n\nYour custom "
                                                 "rules, brands, whitelist and blacklist are kept."):
            return
        try:
            reset_config()
        except (ConfigError, OSError) as exc:
            say(self.status, f"Not reset: {exc}", BAD)
            return
        self.load()
        self.saved.emit()
        say(self.status, "✓ Default rules restored.", OK)

    def save_custom(self, rules: tuple[CustomRule, ...]) -> str:
        """Store the custom rules at once (other unsaved edits stay unsaved); returns the problem, or ""."""
        config = replace(load_config(), custom=rules)
        try:
            save_config(config)
        except ConfigError as exc:
            return exc.problems[0]
        except OSError as exc:
            return f"Not saved: the file could not be written ({exc})."
        self.saved_config = config
        self.draft = replace(self.draft, custom=rules)
        self.saved.emit()
        return ""

    def lists_changed(self) -> None:
        self.white_view.fill()
        self.black_view.fill()
        self.saved.emit()

