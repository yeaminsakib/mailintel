"""
tests/test_scan.py
Folder scanning into an in-memory session (core/scan.py), shared by the GUI
worker and the CLI, plus the places that use it: ScanWorker, the CLI and the
clustering cap.  Nothing is written to disk.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from app.workers import ScanWorker
from cli.main import app as cli_app
from core import scan as scan_module
from core.correlation import CampaignClusterer
from core.parser.models import ParsedEmail
from core.scan import (
    EMPTY,
    ERROR,
    TOO_LARGE,
    UNREADABLE,
    discover_eml_files,
    scan_folder,
)


def _eml(path: Path, n: int = 1, body: str | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = body if body is not None else f"Visit http://evil{n}.org/login now"
    path.write_text(
        f"From: sender{n}@evil{n}.org\nTo: victim@corp.com\nSubject: Test {n}\n\n{text}\n",
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# discover_eml_files
# ---------------------------------------------------------------------------

class TestDiscover:
    def test_recursive_by_default_and_sorted(self, tmp_path: Path) -> None:
        _eml(tmp_path / "b.eml", 1)
        _eml(tmp_path / "sub" / "a.eml", 2)
        _eml(tmp_path / "sub" / "deep" / "c.eml", 3)
        found = discover_eml_files(tmp_path)
        assert len(found) == 3
        assert found == sorted(found, key=lambda p: str(p).lower())

    def test_non_recursive_only_top_level(self, tmp_path: Path) -> None:
        _eml(tmp_path / "top.eml", 1)
        _eml(tmp_path / "sub" / "nested.eml", 2)
        assert [p.name for p in discover_eml_files(tmp_path, recursive=False)] == ["top.eml"]

    def test_extension_match_is_case_insensitive_and_exact(self, tmp_path: Path) -> None:
        _eml(tmp_path / "UPPER.EML", 1)
        _eml(tmp_path / "Mixed.Eml", 2)
        (tmp_path / "notes.txt").write_text("x", encoding="utf-8")
        (tmp_path / "mail.eml.bak").write_text("x", encoding="utf-8")
        (tmp_path / "eml").write_text("x", encoding="utf-8")
        assert sorted(p.name for p in discover_eml_files(tmp_path)) == ["Mixed.Eml", "UPPER.EML"]

    def test_limit(self, tmp_path: Path) -> None:
        for i in range(5):
            _eml(tmp_path / f"m{i}.eml", i)
        assert len(discover_eml_files(tmp_path, limit=2)) == 2

    def test_missing_folder_is_reported_not_raised(self, tmp_path: Path) -> None:
        problems: list = []
        assert discover_eml_files(tmp_path / "nope", problems=problems) == []
        assert problems and problems[0].kind == UNREADABLE

    def test_symlinked_folders_are_not_followed(self, tmp_path: Path) -> None:
        real = tmp_path / "real"
        _eml(real / "a.eml", 1)
        link = tmp_path / "scan" / "link"
        link.parent.mkdir()
        try:
            os.symlink(real, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not available on this system")
        assert discover_eml_files(tmp_path / "scan") == []


# ---------------------------------------------------------------------------
# scan_folder
# ---------------------------------------------------------------------------

class TestScanFolder:
    def test_mails_and_indicators_are_kept_in_memory(self, tmp_path: Path) -> None:
        _eml(tmp_path / "a.eml", 1)
        _eml(tmp_path / "sub" / "b.eml", 2)
        session = scan_folder(tmp_path)
        report = session.report
        assert (report.files_found, report.new_emails, report.duplicates) == (2, 2, 0)
        assert session.mail_count == 2 and [m["id"] for m in session.mails] == [1, 2]
        assert session.folder == str(tmp_path) and session.started_at
        values = {i["value"] for i in session.iocs.values()}
        assert {"http://evil1.org/login", "evil2.org", "sender1@evil1.org"} <= values
        assert list(tmp_path.rglob("*.db*")) == []                          # nothing on disk

    def test_a_new_scan_starts_from_nothing(self, tmp_path: Path) -> None:
        _eml(tmp_path / "a.eml", 1)
        first = scan_folder(tmp_path)
        second = scan_folder(tmp_path)
        assert second.report.new_emails == 1 and second.report.duplicates == 0
        assert first is not second and second.mail_count == 1

    def test_identical_content_under_two_names_is_a_duplicate(self, tmp_path: Path) -> None:
        _eml(tmp_path / "a.eml", 1)
        _eml(tmp_path / "copy_of_a.eml", 1)
        session = scan_folder(tmp_path)
        assert (session.report.new_emails, session.report.duplicates) == (1, 1)
        assert session.mail_count == 1

    def test_frequency_counts_mails_and_links_keep_every_context(self, tmp_path: Path) -> None:
        _eml(tmp_path / "a.eml", 1, body="See http://evil1.org/a and http://evil1.org/b")
        _eml(tmp_path / "b.eml", 1, body="Again http://evil1.org/c")
        session = scan_folder(tmp_path)
        domain = next(i for i in session.iocs.values() if i["value"] == "evil1.org")
        assert domain["frequency"] == 2                                     # 2 mails, not 4 places
        contexts = {r["context"] for r in session.iocs_for_mail(1) if r["value"] == "evil1.org"}
        assert contexts == {"url_domain", "sender_domain"}
        assert session.ioc_mail_map()[domain["id"]] == [1, 2]
        assert [m["id"] for m in session.mails_for_ioc(domain["id"])] == [2, 1]   # newest first

    def test_find_iocs_filters(self, tmp_path: Path) -> None:
        _eml(tmp_path / "a.eml", 1)
        session = scan_folder(tmp_path)
        assert {i["type"] for i in session.find_iocs(ioc_type="url")} == {"url"}
        assert "url" not in {i["type"] for i in session.find_iocs(exclude_types=["url"])}
        assert [i["value"] for i in session.find_iocs(search="SENDER1")] == ["sender1@evil1.org"]
        some = session.find_iocs()[0]["id"]
        assert some not in {i["id"] for i in session.find_iocs(exclude_ids={some})}

    def test_lookups_are_kept_per_provider(self, tmp_path: Path) -> None:
        _eml(tmp_path / "a.eml", 1)
        session = scan_folder(tmp_path)
        session.add_enrichment(1, "rdap", {"x": 1}, verdict="clean")
        session.add_enrichment(1, "rdap", {"x": 2}, verdict="malicious", score=90)
        session.add_enrichment(1, "otx", {}, verdict="suspicious")
        rows = session.enrichments_for(1)
        assert [r["provider"] for r in rows] == ["otx", "rdap"]
        assert next(r for r in rows if r["provider"] == "rdap")["raw"] == {"x": 2}
        stats = session.enrichment_stats()
        assert stats["rdap"]["malicious"] == 1 and stats["otx"]["suspicious"] == 1

    def test_empty_file_is_skipped_and_reported(self, tmp_path: Path) -> None:
        _eml(tmp_path / "ok.eml", 1)
        (tmp_path / "empty.eml").write_bytes(b"")
        report = scan_folder(tmp_path).report
        assert (report.new_emails, report.skipped, report.failed) == (1, 1, 0)
        assert [p.kind for p in report.problems] == [EMPTY]
        assert report.problems[0].name == "empty.eml"

    def test_oversized_file_is_skipped_without_being_read(self, tmp_path: Path, monkeypatch) -> None:
        big = _eml(tmp_path / "big.eml", 1, body="x" * 5000)
        _eml(tmp_path / "small.eml", 2)
        read_paths: list[str] = []
        real_parse = scan_module.parse_eml_file

        def spy(path, read_qr=True):
            read_paths.append(Path(path).name)
            return real_parse(path, read_qr)

        monkeypatch.setattr(scan_module, "parse_eml_file", spy)
        report = scan_folder(tmp_path, max_file_bytes=1000).report
        assert report.skipped == 1 and report.new_emails == 1
        assert report.problems[0].kind == TOO_LARGE and "limit" in report.problems[0].reason
        assert big.name not in read_paths           # never opened
        assert read_paths == ["small.eml"]

    def test_unreadable_file_is_a_failure(self, tmp_path: Path, monkeypatch) -> None:
        _eml(tmp_path / "a.eml", 1)
        monkeypatch.setattr(scan_module, "parse_eml_file", lambda p, read_qr=True: ParsedEmail(filepath=str(p)))
        report = scan_folder(tmp_path).report
        assert (report.failed, report.new_emails) == (1, 0)
        assert report.problems[0].kind == UNREADABLE

    def test_one_failing_file_does_not_stop_the_scan(self, tmp_path: Path, monkeypatch) -> None:
        for i in (1, 2, 3):
            _eml(tmp_path / f"m{i}.eml", i)
        real_add = scan_module.ScanSession.add_mail

        def flaky(self, parsed, whitelist=None, engine=None):
            if parsed.filepath.endswith("m2.eml"):
                raise RuntimeError("boom")
            return real_add(self, parsed, whitelist, engine)

        monkeypatch.setattr(scan_module.ScanSession, "add_mail", flaky)
        session = scan_folder(tmp_path)
        assert (session.report.new_emails, session.report.failed) == (2, 1)
        problem = session.report.problems[0]
        assert problem.kind == ERROR and "boom" in problem.reason and problem.name == "m2.eml"

    def test_progress_and_cancel(self, tmp_path: Path) -> None:
        for i in range(4):
            _eml(tmp_path / f"m{i}.eml", i)
        seen: list[tuple[int, int, str]] = []
        session = scan_folder(
            tmp_path,
            progress=lambda cur, tot, name: seen.append((cur, tot, name)),
            should_cancel=lambda: len(seen) >= 2,
        )
        assert session.report.cancelled
        assert [s[0] for s in seen] == [1, 2] and all(s[1] == 4 for s in seen)
        assert session.mail_count == 2          # what was read is kept

    def test_report_counts_add_up_and_serialise(self, tmp_path: Path) -> None:
        _eml(tmp_path / "a.eml", 1)
        (tmp_path / "z.eml").write_bytes(b"")
        report = scan_folder(tmp_path).report
        assert report.files_processed == report.files_found == 2
        data = report.to_dict()
        assert data["emails_new"] == 1 and data["files_skipped"] == 1 and data["problems_total"] == 1
        assert data["problems"][0]["kind"] == EMPTY

    def test_problem_list_in_dict_is_capped_but_total_is_kept(self, tmp_path: Path) -> None:
        for i in range(5):
            (tmp_path / f"e{i}.eml").write_bytes(b"")
        data = scan_folder(tmp_path).report.to_dict(max_problems=2)
        assert len(data["problems"]) == 2 and data["problems_total"] == 5

    def test_real_fixtures(self) -> None:
        fixtures = Path(__file__).parent / "fixtures"
        report = scan_folder(fixtures).report
        assert report.files_found >= 11
        assert report.new_emails + report.duplicates + report.skipped + report.failed == report.files_found
        assert any(p.kind == EMPTY for p in report.problems)        # 11_empty.eml


# ---------------------------------------------------------------------------
# ScanWorker (GUI thread wrapper)
# ---------------------------------------------------------------------------

class TestScanWorker:
    def _run(self, folder: Path, **kw):
        worker = ScanWorker(str(folder), **kw)
        results: list = []
        worker.finished.connect(results.append)
        worker.run()
        assert len(results) == 1
        return results[0]

    def test_scans_subfolders_and_reports_problems(self, tmp_path: Path) -> None:
        scan_dir = tmp_path / "mail"
        _eml(scan_dir / "top.eml", 1)
        _eml(scan_dir / "inbox" / "nested.eml", 2)
        (scan_dir / "inbox" / "empty.eml").write_bytes(b"")
        session = self._run(scan_dir)
        result = session.report.to_dict()
        assert result["emails_new"] == 2 and session.mail_count == 2
        assert result["files_skipped"] == 1 and result["files_failed"] == 0
        assert result["problems_total"] == 1 and result["problems"][0]["name"] == "empty.eml"
        assert session.iocs

    def test_non_recursive_option(self, tmp_path: Path) -> None:
        scan_dir = tmp_path / "mail"
        _eml(scan_dir / "top.eml", 1)
        _eml(scan_dir / "inbox" / "nested.eml", 2)
        assert self._run(scan_dir, recursive=False).mail_count == 1

    def test_empty_folder_gives_an_empty_session(self, tmp_path: Path) -> None:
        (tmp_path / "mail").mkdir()
        session = self._run(tmp_path / "mail")
        assert session.mail_count == 0 and session.report.files_found == 0

    def test_size_limit_option(self, tmp_path: Path) -> None:
        scan_dir = tmp_path / "mail"
        _eml(scan_dir / "a.eml", 1, body="y" * 4000)
        result = self._run(scan_dir, max_file_bytes=500).report.to_dict()
        assert result["files_skipped"] == 1 and result["emails_new"] == 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class TestCliScan:
    runner = CliRunner()

    def _invoke(self, folder: Path, *extra: str):
        return self.runner.invoke(cli_app, ["scan", str(folder), *extra])

    def test_recursive_by_default_and_nothing_stored(self, tmp_path: Path) -> None:
        mail = tmp_path / "mail"
        _eml(mail / "a.eml", 1)
        _eml(mail / "sub" / "b.eml", 2)
        _eml(mail / "sub" / "copy.eml", 2)
        result = self._invoke(mail)
        assert result.exit_code == 0
        assert "Found 3 .eml files" in result.stdout
        assert "2 emails read (1 duplicate files skipped)" in result.stdout
        assert list(tmp_path.rglob("*.db*")) == []

    def test_db_option_is_gone(self, tmp_path: Path) -> None:
        mail = tmp_path / "mail"
        _eml(mail / "a.eml", 1)
        assert self._invoke(mail, "--db", str(tmp_path / "x.db")).exit_code != 0

    def test_no_recursive_flag(self, tmp_path: Path) -> None:
        mail = tmp_path / "mail"
        _eml(mail / "a.eml", 1)
        _eml(mail / "sub" / "b.eml", 2)
        result = self._invoke(mail, "--no-recursive")
        assert "Found 1 .eml files" in result.stdout

    def test_problem_table_is_printed(self, tmp_path: Path) -> None:
        mail = tmp_path / "mail"
        _eml(mail / "a.eml", 1)
        (mail / "empty.eml").write_bytes(b"")
        result = self._invoke(mail)
        assert result.exit_code == 0
        assert "Files not read" in result.stdout and "empty.eml" in result.stdout
        assert "1 skipped" in result.stdout

    def test_max_size_option(self, tmp_path: Path) -> None:
        mail = tmp_path / "mail"
        _eml(mail / "a.eml", 1, body="z" * 5000)
        result = self._invoke(mail, "--max-size-mb", "0.001")
        assert "too_large" in result.stdout


# ---------------------------------------------------------------------------
# Clustering cap
# ---------------------------------------------------------------------------

class TestClusteringCap:
    def _emails(self, n: int) -> list[dict]:
        return [
            {"id": i, "filename": f"{i}.eml",
             "headers_json": {"subject": "Same subject for all", "from_addr": "a@x.org"},
             "first_hop_ip": "198.51.100.7"}
            for i in range(1, n + 1)
        ]

    def test_only_most_recent_emails_are_clustered(self) -> None:
        clusterer = CampaignClusterer(max_emails=3)
        campaigns = clusterer.cluster_emails(self._emails(5), {})
        assert clusterer.last_truncated == 2
        clustered = {eid for c in campaigns for eid in c.email_ids}
        assert clustered <= {3, 4, 5}

    def test_no_truncation_below_the_cap_and_cap_can_be_disabled(self) -> None:
        small = CampaignClusterer(max_emails=10)
        small.cluster_emails(self._emails(5), {})
        assert small.last_truncated == 0
        unlimited = CampaignClusterer(max_emails=0)
        unlimited.cluster_emails(self._emails(5), {})
        assert unlimited.last_truncated == 0

    def test_default_cap_is_2000(self) -> None:
        assert CampaignClusterer().max_emails == 2000
