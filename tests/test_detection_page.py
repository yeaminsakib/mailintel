"""The Detection rules screen, and classifying findings from the Dashboard."""
from __future__ import annotations

from email.message import EmailMessage

import pytest
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QMessageBox

from app.detection_page import DetectionPanel, EntryDialog, ListView, RulesView
from core import audit
from core.detection.catalog import RULE_BY_KEY, RULES, UNAVAILABLE
from core.detection.config import DetectionConfig, load_config
from core.detection.lists import BLACKLIST, NEUTRAL, WHITELIST, load_lists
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

    def test_conflict_asks_before_moving(self, panel: DetectionPanel, answer) -> None:
        asked, reply = answer
        self.add(panel.black_view, "evil-site.com")
        reply["button"] = QMessageBox.StandardButton.No
        self.add(panel.white_view, "evil-site.com")
        assert "on the blacklist" in asked[-1] and load_lists().of(WHITELIST) == []
        reply["button"] = QMessageBox.StandardButton.Yes
        self.add(panel.white_view, "evil-site.com")
        assert load_lists().of(BLACKLIST) == [] and len(load_lists().of(WHITELIST)) == 1

    def test_broad_whitelist_entry_asks(self, panel: DetectionPanel, answer) -> None:
        asked, reply = answer
        reply["button"] = QMessageBox.StandardButton.No
        self.add(panel.white_view, "google.com")
        assert "many different people" in asked[0] and load_lists().entries == ()

    def test_entry_can_be_edited_moved_and_made_neutral(self, panel: DetectionPanel, answer, qtbot) -> None:
        self.add(panel.black_view, "evil-site.com")
        panel.black_view.table.selectRow(0)
        panel.black_view.move_selected()
        assert load_lists().entries[0].classification == WHITELIST
        dialog = EntryDialog(panel, load_lists().entries[0])
        qtbot.addWidget(dialog)
        dialog.value.setText("evil-place.com")
        dialog.note_field.setText("checked")
        dialog.save()
        assert (load_lists().entries[0].value, load_lists().entries[0].note) == ("evil-place.com", "checked")
        dialog = EntryDialog(panel, load_lists().entries[0])
        qtbot.addWidget(dialog)
        dialog.classification.select(NEUTRAL)
        dialog.save()
        assert load_lists().entries == ()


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

    def test_classify_a_finding_and_see_it_at_once(self, window) -> None:
        before = max(window._load_mail_scores.values())
        assert self.column(window, "paypa1.com") == "Neutral"
        assert window.classify_indicator("domain", "paypa1.com", BLACKLIST)
        assert self.column(window, "paypa1.com") == "Blacklist"
        assert max(window._load_mail_scores.values()) > before
        window.classify_indicator("domain", "paypa1.com", WHITELIST)
        assert max(window._load_mail_scores.values()) < before
        window.classify_indicator("domain", "paypa1.com", NEUTRAL)
        assert load_lists().entries == () and max(window._load_mail_scores.values()) == before

    def test_menu_has_the_three_classes(self, window) -> None:
        from PyQt6.QtWidgets import QMenu

        menu = QMenu()
        sub = window.classification_menu(menu, "domain", "paypa1.com")
        assert [a.text() for a in sub.actions()] == ["Whitelist", "Blacklist", "Neutral"]
        assert sub.actions()[2].isChecked()

    def test_whitelisting_a_reported_indicator_asks(self, window, answer) -> None:
        asked, reply = answer
        ioc = next(i for i in window.session.iocs.values() if i["value"] == "paypa1.com")
        window.session.enrichments[ioc["id"]] = [{"provider": "otx", "verdict": "malicious", "score": 9, "raw": {}}]
        reply["button"] = QMessageBox.StandardButton.No
        assert not window.classify_indicator("domain", "paypa1.com", WHITELIST)
        assert "malicious" in asked[0] and load_lists().entries == ()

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
