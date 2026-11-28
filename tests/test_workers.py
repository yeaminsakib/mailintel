"""
tests/test_workers.py
Tests for app/workers.py (ScanWorker, EnrichWorker) and app/theme.py.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from app.theme import DARK_THEME_QSS
from app.workers import EnrichWorker, ScanWorker
from core.enrichment.models import EnrichmentResult


def test_theme_qss_defined():
    """Verify DARK_THEME_QSS is non-empty and contains key styling tokens."""
    assert isinstance(DARK_THEME_QSS, str)
    assert len(DARK_THEME_QSS) > 100
    assert "#1a1d24" in DARK_THEME_QSS
    assert "#00f0ff" in DARK_THEME_QSS
    assert "QMainWindow" in DARK_THEME_QSS


def test_scan_worker_non_directory(tmp_path: Path):
    """ScanWorker emits error if folder does not exist."""
    not_dir = tmp_path / "does_not_exist"
    worker = ScanWorker(str(not_dir))

    errors = []
    worker.error.connect(errors.append)
    worker.run()

    assert len(errors) == 1
    assert "Not a directory" in errors[0]


def test_scan_worker_empty_folder(tmp_path: Path):
    """ScanWorker completes cleanly with 0 scanned when no .eml files exist."""
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    worker = ScanWorker(str(empty_dir))

    results = []
    worker.finished.connect(results.append)
    worker.run()

    assert len(results) == 1
    assert results[0].report.emails_read == 0
    assert results[0].report.cancelled is False


def test_scan_worker_successful_scan(tmp_path: Path):
    """ScanWorker processes .eml files, emits progress, and finishes."""
    scan_dir = tmp_path / "emails"
    scan_dir.mkdir()
    (scan_dir / "msg1.eml").write_text("From: a@b.com\nSubject: Test 1\n\nhttp://link1.com\n", encoding="utf-8")
    (scan_dir / "msg2.eml").write_text("From: c@d.com\nSubject: Test 2\n\nhttp://link2.com\n", encoding="utf-8")

    worker = ScanWorker(str(scan_dir))

    progress_events = []
    results = []
    worker.progress.connect(lambda cur, tot, name: progress_events.append((cur, tot, name)))
    worker.finished.connect(results.append)

    worker.run()

    assert len(progress_events) == 2
    assert len(results) == 1
    report = results[0].report.to_dict()
    assert report["emails_scanned"] == 2
    assert report["emails_new"] == 2
    assert report["cancelled"] is False
    assert results[0].mail_count == 2
    assert list(tmp_path.rglob("*.db*")) == []             # nothing written to disk


def test_scan_worker_cancellation(tmp_path: Path):
    """ScanWorker respects cancel() call."""
    scan_dir = tmp_path / "cancel_emails"
    scan_dir.mkdir()
    for i in range(5):
        (scan_dir / f"msg{i}.eml").write_text(f"From: user{i}@test.com\nSubject: T\n\nHello\n", encoding="utf-8")

    worker = ScanWorker(str(scan_dir))

    # Cancel before run
    worker.cancel()
    results = []
    worker.finished.connect(results.append)
    worker.run()

    assert len(results) == 1
    assert results[0].report.cancelled is True


def test_enrich_worker_returns_lookups_and_score():
    """EnrichWorker asks the providers, re-scores, and only returns the results."""
    worker = EnrichWorker(ioc_id=7, ioc_type="domain", ioc_value="evil-phish.net", frequency=2)

    found = EnrichmentResult(provider="otx", ioc_type="domain", ioc_value="evil-phish.net",
                             verdict="malicious", score=80.0, tags=["phishing"], raw={"pulses": 3})
    failed = EnrichmentResult(provider="rdap", ioc_type="domain", ioc_value="evil-phish.net", error="timeout")
    with patch("core.enrichment.manager.EnrichmentManager.enrich_ioc") as mock_enrich:
        mock_enrich.return_value = [found, failed]
        results = []
        worker.finished.connect(results.append)
        worker.run()

    assert mock_enrich.call_args.kwargs["force_refresh"] is True
    assert len(results) == 1
    data = results[0]
    assert (data["ioc_id"], data["ioc_type"]) == (7, "domain")
    assert [lk["provider"] for lk in data["lookups"]] == ["otx"]           # failed lookups are dropped
    assert data["lookups"][0]["raw"]["_tags"] == ["phishing"]
    assert "score" in data and "breakdown" in data
