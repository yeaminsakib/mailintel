"""
tests/test_cli.py
Tests for the Typer CLI (scan in memory, evaluate).  Nothing is written to disk.
"""
from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from cli.main import app

runner = CliRunner()


def _sample(folder: Path, name: str = "sample.eml", url: str = "http://evil-phishing.org/login") -> Path:
    eml = folder / name
    eml.write_text(
        "From: attacker@malicious-domain.com\n"
        "To: victim@company.com\n"
        "Subject: Urgent Invoice Required\n"
        "Date: Mon, 12 Oct 2026 10:00:00 +0000\n"
        f"Message-ID: <{name}@malicious-domain.com>\n\n"
        f"Please check this link: {url} and download file.\n",
        encoding="utf-8",
    )
    return eml


def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "MailIntel" in result.stdout
    assert "scan" in result.stdout and "evaluate" in result.stdout
    assert "report" not in result.stdout.split("Commands")[-1]          # report command removed


def test_cli_scan_help_has_no_storage_or_export_options():
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    assert "--enrich" in result.stdout
    for gone in ("--export", "--db", "--output", "--analyst"):
        assert gone not in result.stdout


def test_cli_scan_sample_eml(tmp_path: Path, _scan_data_in_tmp: Path):
    mail = tmp_path / "mail"
    mail.mkdir()
    _sample(mail)
    result = runner.invoke(app, ["scan", str(mail)])
    assert result.exit_code == 0
    assert "Scan Complete" in result.stdout and "1 emails read" in result.stdout
    assert "Top Correlated Threat Indicators" in result.stdout
    assert "evil-phishing[.]org" in result.stdout                       # defanged
    assert "attacker[@]" in result.stdout                               # "[@]" not eaten as markup
    assert "0 campaigns (0 of 1 mails linked, 1 stand alone)" in " ".join(result.stdout.split())
    assert "Saved:" in result.stdout
    assert len(list((_scan_data_in_tmp / "mail").glob("mails_*.csv"))) == 1
    assert len(list((_scan_data_in_tmp / "ioc").glob("iocs_*.csv"))) == 1
    assert not list(tmp_path.rglob("*.db"))


def test_cli_no_save_and_data_dir(tmp_path: Path, _scan_data_in_tmp: Path):
    mail = tmp_path / "mail"
    mail.mkdir()
    _sample(mail)
    assert runner.invoke(app, ["scan", str(mail), "--no-save"]).exit_code == 0
    assert not _scan_data_in_tmp.exists()
    other = tmp_path / "elsewhere"
    assert runner.invoke(app, ["scan", str(mail), "--data-dir", str(other)]).exit_code == 0
    assert list((other / "mail").glob("mails_*.csv")) and list((other / "ioc").glob("iocs_*.csv"))


def test_cli_scan_empty_folder(tmp_path: Path):
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    result = runner.invoke(app, ["scan", str(empty_dir)])
    assert result.exit_code == 0
    assert "No .eml files found" in result.stdout


def test_cli_scan_limit(tmp_path: Path):
    _sample(tmp_path, "test1.eml", "http://phish.net/a")
    _sample(tmp_path, "test2.eml", "http://malware.org/b")
    result = runner.invoke(app, ["scan", str(tmp_path), "--limit", "1"])
    assert result.exit_code == 0
    assert "Found 1 .eml files" in result.stdout


def test_cli_scan_with_enrichment_mocked(tmp_path: Path):
    from unittest.mock import MagicMock, patch

    _sample(tmp_path, url="https://bad-actor.org")
    with patch("cli.main.EnrichmentManager") as mock_mgr_cls:
        mock_instance = MagicMock()
        mock_instance.enrich_ioc.return_value = [MagicMock()]
        mock_mgr_cls.return_value = mock_instance

        result = runner.invoke(app, ["scan", str(tmp_path), "--enrich"])
        assert result.exit_code == 0
        assert "Enriched" in result.stdout
        session = mock_mgr_cls.call_args.args[0]                          # lookups kept with the scan
        assert session.mail_count == 1
