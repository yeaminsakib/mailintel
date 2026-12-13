"""The Detection rules screen, and classifying findings from the Dashboard."""
from __future__ import annotations

from email.message import EmailMessage

import pytest
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QMessageBox

from app.detection_page import DetectionPanel, EntryDialog, ListView, RulesView, WhitelistView
from core import audit
from core.detection.catalog import RULE_BY_KEY, RULES, UNAVAILABLE
from core.detection.config import DetectionConfig, load_config
from core.detection.lists import BLACKLIST, WHITELIST, load_lists, remove_entry
from core.parser.eml_parser import parse_eml_bytes
from core.scan import ScanSession


@pytest.fixture
def panel(qtbot) -> DetectionPanel:
    made = DetectionPanel()
    qtbot.addWidget(made)
    return made


@pytest.fixture
def answer(monkeypatch):
    """What the user answers to a question; keeps the texts of the questions."""
    asked: list[str] = []
    reply = {"button": QMessageBox.StandardButton.Yes}

    def question(_parent, _title, text, *a, **k):
        asked.append(text)
        return reply["button"]

    monkeypatch.setattr(QMessageBox, "question", question)
    return asked, reply


def names(view: RulesView) -> list[str]:
    return [view.table.item(r, 1).text() for r in range(view.table.rowCount())]


def pick(view: RulesView, rule: str) -> None:
    view.selected = rule
    view.fill()


class TestRules:
    def test_every_rule_is_listed_once(self, panel: DetectionPanel) -> None:
        panel.tabs.setCurrentWidget(panel.advanced_view)
        shown = names(panel.rules_view) + names(panel.advanced_view)
        assert shown == [r.name for r in RULES if not r.advanced] + [r.name for r in RULES if r.advanced] + \
            [u.name for u in UNAVAILABLE]

    def test_every_rule_can_be_opened(self, panel: DetectionPanel) -> None:
        for view in (panel.rules_view, panel.advanced_view):
            for rule in view.rules:
                pick(view, rule.key)
                assert set(view.option_widgets) == {o.key for o in rule.options}

    def test_unavailable_techniques_have_no_switch(self, panel: DetectionPanel) -> None:
        view = panel.advanced_view
        view.fill()
        for row in range(view.table.rowCount()):
            listed = view.table.item(row, 2).text() != "Not available"
            assert bool(view.table.item(row, 0).flags() & Qt.ItemFlag.ItemIsUserCheckable) is listed or not listed
            if not listed:
                assert view.table.item(row, 0).data(Qt.ItemDataRole.CheckStateRole) is None

    def test_switch_off_save_and_reopen(self, panel: DetectionPanel, qtbot) -> None:
        item = panel.rules_view.table.item(0, 0)
        key = item.data(Qt.ItemDataRole.UserRole)
        item.setCheckState(Qt.CheckState.Unchecked)
        assert panel.has_unsaved_changes() and load_config().is_on(key)          # nothing before Save
        with qtbot.waitSignal(panel.saved):
            assert panel.save()
        assert not load_config().is_on(key) and not panel.has_unsaved_changes()
        again = DetectionPanel()
        qtbot.addWidget(again)
        assert again.rules_view.table.item(0, 0).checkState() == Qt.CheckState.Unchecked

    def test_other_entry(self, panel: DetectionPanel) -> None:
        pick(panel.rules_view, "url_shortener")
        editor = panel.rules_view.option_widgets["services"]
        editor.entry.setText("no domain")
        editor.add()
        assert "not a domain" in editor.note.text() and not panel.has_unsaved_changes()
        editor.entry.setText("go.corp-a.com")
        editor.add()
        editor.entry.setText("GO.corp-a.com")
        editor.add()
        assert "already" in editor.note.text()
        editor.list.item(0).setCheckState(Qt.CheckState.Unchecked)
        assert panel.save()
        assert "go.corp-a.com" in load_config().items("url_shortener", "services")
        assert "bit.ly" not in load_config().items("url_shortener", "services")
        editor.list.setCurrentRow(editor.list.count() - 1)
        editor.remove()
        assert "go.corp-a.com" not in panel.draft.items("url_shortener", "services")

    def test_numbers_choices_severity_and_reset_of_one_rule(self, panel: DetectionPanel) -> None:
        view = panel.advanced_view
        pick(view, "hidden_text")
        view.option_widgets["least"].setValue(50)
        view.severity.select("High")
        assert panel.draft.number("hidden_text", "least") == 50 and panel.draft.severity("hidden_text") == "High"
        view._reset(RULE_BY_KEY["hidden_text"])
        assert not panel.has_unsaved_changes()
        pick(view, "web_sqli")
        view.option_widgets["scope"].select("links_text")
        assert panel.draft.choice("web_sqli", "scope") == "links_text"

    def test_search_and_category(self, panel: DetectionPanel) -> None:
        view = panel.rules_view
        view.search.setText("short link")
        assert "Short link" in names(view) and len(names(view)) < 5
        view.search.setText("")
        view.category.select("QR codes")
        assert names(view) == [r.name for r in RULES if r.category == "QR codes" and not r.advanced]
        view.search.setText("nothing like this")
        assert names(view) == []

    def test_reset_asks_first(self, panel: DetectionPanel, answer) -> None:
        asked, reply = answer
        panel.rules_view.switch("spf_fail", False)
        panel.save()
        reply["button"] = QMessageBox.StandardButton.No
        panel.reset()
        assert not load_config().is_on("spf_fail")
        reply["button"] = QMessageBox.StandardButton.Yes
        panel.reset()
        assert load_config() == DetectionConfig() and len(asked) == 2

    def test_sensitivity_policy_brands_and_history(self, panel: DetectionPanel) -> None:
        panel.tabs.setCurrentWidget(panel.configuration)
        view = panel.configuration
        view.sensitivity.select("Strict")
        view.policy.select("label")
        view.brand.setText("my-bank.com")
        view.add_brand()
        assert panel.save()
        saved = load_config()
        assert (saved.sensitivity, saved.whitelist_policy, saved.brands) == ("Strict", "label", ("my-bank.com",))
        assert view.history.rowCount() == len(audit.read()) == 3


class TestCustom:
    def make(self, panel: DetectionPanel, monkeypatch, fill) -> None:
        """Press "New rule" / "Edit" and fill the dialog without showing it."""
        from app import detection_page as dp

        def run(dialog) -> int:
            fill(dialog)
            dialog.save()
            return int(dialog.result_rule is not None)

        monkeypatch.setattr(dp.CustomRuleDialog, "exec", run)

    def test_create_edit_switch_delete(self, panel: DetectionPanel, monkeypatch, answer) -> None:
        def new(dialog) -> None:
            dialog.name.setText("Parcels")
            dialog.category.select("Other")
            dialog.own_category.setText("My own")
            dialog.rows[0].target.select("subject")
            dialog.rows[0].value.setText("parcel")
            dialog.add_condition(None)
            dialog.rows[1].target.select("link_count")
            dialog.rows[1].operator.select("at_least")
            dialog.rows[1].value.setText("2")

        panel.tabs.setCurrentWidget(panel.custom_view)
        view = panel.custom_view
        self.make(panel, monkeypatch, new)
        view.open_dialog(None)
        rule = load_config().custom[0]
        assert (rule.name, rule.category, len(rule.conditions)) == ("Parcels", "My own", 2)
        view.table.item(0, 0).setCheckState(Qt.CheckState.Unchecked)
        assert not load_config().custom[0].enabled
        self.make(panel, monkeypatch, lambda d: d.name.setText("Fake parcels"))
        view.table.selectRow(0)
        view.edit_selected()
        assert load_config().custom[0].name == "Fake parcels" and load_config().custom[0].id == rule.id
        view.table.selectRow(0)
        view.delete_selected()
        assert load_config().custom == () and view.table.rowCount() == 0

    def test_wrong_rule_stays_open_with_a_message(self, panel: DetectionPanel, monkeypatch) -> None:
        notes: list[str] = []

        def bad(dialog) -> None:
            dialog.rows[0].operator.select("regex")
            dialog.rows[0].value.setText("(")
            dialog.save()
            notes.append(dialog.note.text())

        self.make(panel, monkeypatch, bad)
        panel.custom_view.open_dialog(None)
        assert "name" in notes[0] and "Condition 1" in notes[0] and load_config().custom == ()

    def test_unsaved_rule_changes_are_not_saved_by_the_way(self, panel: DetectionPanel) -> None:
        panel.rules_view.switch("spf_fail", False)
        assert panel.save_custom(()) == ""
        assert load_config().is_on("spf_fail") and not panel.draft.is_on("spf_fail")


class TestLists:
    def add(self, view: ListView, value: str, kind: str = "") -> str:
        view.kind.select(kind)
        view.value.setText(value)
        view.add_button.click()
        return view.status.text()

    def test_add_search_filter_remove(self, panel: DetectionPanel, answer) -> None:
        panel.tabs.setCurrentWidget(panel.black_view)
        view = panel.black_view
        for value in ("evil-site.com", "hxxp://evil-site[.]com/a", "8.8.8.8", "ab" * 32, "bob@evil-site.com"):
            assert "✓" in self.add(view, value)
        assert view.table.rowCount() == 5 and {e.kind for e in load_lists().entries} == {
            "domain", "url", "ip", "hash", "email"}
        assert "already" in self.add(view, "evil-site.com")
        assert "not an IP" in self.add(view, "hello", "ip")
        view.search.setText("8.8")
        assert view.table.rowCount() == 1
        view.search.setText("")
        view.kind_filter.select("hash")
        assert view.table.rowCount() == 1
        view.table.selectRow(0)
        view.remove_selected()
        assert len(load_lists().entries) == 4

    def test_blacklist_is_manual_and_has_no_tick_boxes(self, panel: DetectionPanel) -> None:
        panel.scan_indicators = lambda: [("domain", "found-site.com", True)]
        view = panel.black_view
        view.fill()
        assert view.table.rowCount() == 0                                        # findings are never listed
        self.add(view, "evil-site.com")
        assert load_lists().classify("domain", "evil-site.com").classification == BLACKLIST
        cells = [view.table.item(0, c) for c in range(view.table.columnCount())]
        assert not any(c.data(Qt.ItemDataRole.CheckStateRole) is not None for c in cells)
        assert view.headers[-2:] == ["DATE ADDED", "STATUS"] and cells[4].text() and cells[5].text() == "Active"
        assert not hasattr(view, "save_button")

    def test_whitelist_needs_tick_and_save(self, panel: DetectionPanel) -> None:
        view = panel.white_view
        for value in ("site-a.com", "site-b.com", "site-c.com"):
            assert "Tick it" in self.add(view, value)
        assert [self.status(view, n) for n in "abc"] == [(False, "Not whitelisted")] * 3
        self.tick(view, "a", True)
        self.tick(view, "c", True)
        assert self.status(view, "a") == (True, "Not saved yet") and not load_lists().active
        view.save_button.click()
        assert {e.value for e in load_lists().active} == {"site-a.com", "site-c.com"}
        again = DetectionPanel().white_view                                      # a new start of the program
        again.fill()
        assert [self.status(again, n) for n in "abc"] == [(True, "Whitelisted"), (False, "Not whitelisted"),
                                                          (True, "Whitelisted")]
        self.tick(view, "a", False)
        view.save_button.click()
        assert [e.value for e in load_lists().active] == ["site-c.com"] and len(load_lists().entries) == 3

    def status(self, view: WhitelistView, name: str) -> tuple[bool, str]:
        row = next(r for r, e in enumerate(view.rows) if e.value == f"site-{name}.com")
        return view.table.item(row, 0).checkState() == Qt.CheckState.Checked, view.table.item(row, 5).text()

    def tick(self, view: WhitelistView, name: str, on: bool) -> None:
        row = next(r for r, e in enumerate(view.rows) if e.value == f"site-{name}.com")
        view.table.item(row, 0).setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)

    def test_select_shown_respects_search_and_filter(self, panel: DetectionPanel) -> None:
        view = panel.white_view
        for value in ("site-a.com", "site-b.com", "other-c.com"):
            self.add(view, value)
        view.search.setText("site-")
        view.tick_shown(True)
        view.search.setText("")                                                  # ticks stay while searching
        assert len(view.pending) == 2 and view.save()
        view.show_filter.select("on")
        assert view.table.rowCount() == 2
        view.tick_shown(False)
        assert view.save() and not load_lists().active

    def test_indicators_of_the_scan_are_offered_not_stored(self, panel: DetectionPanel, answer) -> None:
        asked, reply = answer
        self.add(panel.black_view, "evil-site.com")
        panel.scan_indicators = lambda: [("domain", "site-a.com", False), ("domain", "site-b.com", True),
                                         ("domain", "evil-site.com", False), ("url", "http://site-a.com/x", False)]
        view = panel.white_view
        view.fill()
        assert [e.value for e in view.rows] == ["site-a.com", "site-b.com", "site-a.com/x"]
        assert not load_lists().of(WHITELIST)
        self.tick(view, "a", True)
        assert view.save() and [e.value for e in load_lists().active if e.classification == WHITELIST] == ["site-a.com"]
        self.tick(view, "b", True)
        reply["button"] = QMessageBox.StandardButton.No
        assert not view.save() and "malicious" in asked[-1] and len(load_lists().of(WHITELIST)) == 1

    def test_conflict_asks_and_never_trusts_by_itself(self, panel: DetectionPanel, answer) -> None:
        asked, reply = answer
        self.add(panel.black_view, "evil-site.com")
        reply["button"] = QMessageBox.StandardButton.No
        self.add(panel.white_view, "evil-site.com")
        assert "on the blacklist" in asked[-1] and load_lists().of(WHITELIST) == []
        reply["button"] = QMessageBox.StandardButton.Yes
        self.add(panel.white_view, "evil-site.com")
        assert load_lists().of(BLACKLIST) == [] and not load_lists().active

    def test_broad_whitelist_entry_asks_when_it_is_saved(self, panel: DetectionPanel, answer) -> None:
        asked, reply = answer
        reply["button"] = QMessageBox.StandardButton.No
        assert "many different people" in self.add(panel.white_view, "google.com") and not asked
        panel.white_view.tick_shown(True)
        assert not panel.white_view.save() and "many different people" in asked[0] and not load_lists().active

    def test_entry_can_be_edited(self, panel: DetectionPanel, qtbot) -> None:
        self.add(panel.black_view, "evil-site.com")
        dialog = EntryDialog(panel, load_lists().entries[0])
        qtbot.addWidget(dialog)
        dialog.value.setText("evil-place.com")
        dialog.note_field.setText("seen twice")
        dialog.save()
        entry = load_lists().entries[0]
        assert (entry.value, entry.note, entry.classification) == ("evil-place.com", "seen twice", BLACKLIST)


class TestDashboard:
    @pytest.fixture
    def window(self, qtbot, monkeypatch):
        from app.dashboard import DashboardWindow

        made = DashboardWindow()
        qtbot.addWidget(made)
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = "Ann <ann@corp-a.com>", "bob@corp-b.com", "Hi"
        msg.set_content("See http://paypa1.com/x now")
        session = ScanSession(folder="t")
        session.add_mail(parse_eml_bytes(msg.as_bytes()))
        made.show_scan(session)
        return made

    def column(self, window, value: str) -> str:
        table = window.ioc_table
        return next(table.item(r, 6).text() for r in range(table.rowCount()) if table.item(r, 0).text() == value)

    def test_lists_change_the_open_scan(self, window) -> None:
        panel = window.config_page.detection_panel
        before = max(window._load_mail_scores.values())
        assert self.column(window, "paypa1.com") == "Unclassified" and load_lists().entries == ()
        window.open_list(BLACKLIST, "domain", "paypa1.com")
        view = panel.black_view
        assert panel.tabs.currentWidget() is view and view.value.text() == "paypa1.com"
        assert load_lists().entries == ()                                        # only the button stores it
        view.add_button.click()
        assert self.column(window, "paypa1.com") == "Blacklisted"
        assert max(window._load_mail_scores.values()) > before
        remove_entry(load_lists().entries[0])
        window.open_list(WHITELIST, "domain", "paypa1.com")
        view = panel.white_view
        assert {e.value for e in view.rows} == {"paypa1.com", "paypa1.com/x"} and load_lists().entries == ()
        view.tick(next(e for e in view.rows if e.kind == "domain"), True)
        assert view.save() and self.column(window, "paypa1.com") == "Whitelisted"
        assert max(window._load_mail_scores.values()) < before
        view.tick(next(e for e in view.rows if e.kind == "domain"), False)
        assert view.save() and self.column(window, "paypa1.com") == "Unclassified"
        assert max(window._load_mail_scores.values()) == before

    def test_menu_leads_to_two_separate_screens(self, window) -> None:
        from PyQt6.QtWidgets import QMenu

        menu = QMenu()
        window.add_list_actions(menu, "domain", "paypa1.com")
        texts = [a.text() for a in menu.actions() if not a.isSeparator()]
        assert "Unclassified" in texts[0] and "Whitelist" in texts[1] and "Blacklist" in texts[2]

    def test_switching_a_rule_off_changes_the_open_scan(self, window) -> None:
        panel = window.config_page.detection_panel
        before = max(window._load_mail_scores.values())
        panel.rules_view.switch("homoglyph_domain", False)
        assert panel.save()
        assert max(window._load_mail_scores.values()) < before

    def test_mail_view_shows_the_detections(self, window) -> None:
        from PyQt6.QtWidgets import QLabel

        table = window.ioc_table
        row = next(r for r in range(table.rowCount()) if table.item(r, 0).text() == "paypa1.com")
        table.selectRow(row)
        texts = [w.text() for w in window.findChildren(QLabel)]
        assert any(t.startswith("DETECTION RESULTS") for t in texts)
