"""
app/workers.py
QThread-based background workers for MailIntel.

Rule: no business logic here — this module only wires Qt signals/slots
to functions in core/.  A scan is returned as an in-memory
:class:`core.scan.ScanSession` and saved as two CSV files (core.scan_csv).

Workers
-------
ScanWorker
    Scans a folder of .eml files and saves the result as CSV.  Supports
    cancellation via :meth:`cancel`.

EnrichWorker
    Looks one indicator up at the threat-intel providers and re-scores it.

IpLookupWorker
    Looks a list of IP addresses up at the chosen providers (IP page).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import QThread, pyqtSignal

from core.scan import MAX_EML_BYTES, FileProblem, ScanSession, discover_eml_files, scan_folder
from core.scan_csv import save_scan


class ScanWorker(QThread):
    """Background thread for .eml folder scanning.

    Signals
    -------
    progress(current: int, total: int, filename: str)
        Emitted for each file.
    finished(session: ScanSession)
        Emitted when the scan completes (normally or cancelled).  The report
        is ``session.report``; ``session.mail_csv`` / ``ioc_csv`` are the saved
        files (``session.save_error`` says why saving failed).
    error(message: str)
        Emitted if an unrecoverable exception occurs.
    """

    progress: pyqtSignal = pyqtSignal(int, int, str)   # current, total, filename
    finished: pyqtSignal = pyqtSignal(object)           # ScanSession
    error:    pyqtSignal = pyqtSignal(str)              # error message

    def __init__(
        self,
        folder_path: str,
        parent: Any = None,
        *,
        recursive: bool = True,
        max_file_bytes: int = MAX_EML_BYTES,
        save: bool = True,
        data_dir: str | None = None,
    ) -> None:
        super().__init__(parent)
        self._save = save
        self._data_dir = data_dir
        self._folder_path = folder_path
        self._recursive = recursive
        self._max_file_bytes = max_file_bytes
        self._cancelled = False

    def cancel(self) -> None:
        """Request cancellation.  The worker will stop after the current file."""
        self._cancelled = True

    def run(self) -> None:
        """Entry point — runs in the worker thread."""
        try:
            self._scan()
        except Exception as exc:  # noqa: BLE001
            self.error.emit(str(exc))

    def _scan(self) -> None:
        folder = Path(self._folder_path)
        if not folder.is_dir():
            self.error.emit(f"Not a directory: {self._folder_path}")
            return
        problems: list[FileProblem] = []
        files = discover_eml_files(folder, recursive=self._recursive, problems=problems)
        if not files:
            session = ScanSession(folder=str(folder))
            session.report.problems = problems
            self.finished.emit(session)
            return
        session = scan_folder(
            folder,
            files=files,
            max_file_bytes=self._max_file_bytes,
            progress=self.progress.emit,
            should_cancel=lambda: self._cancelled,
        )
        session.report.problems = problems + session.report.problems
        if self._save and session.mail_count:
            try:
                save_scan(session, Path(self._data_dir) if self._data_dir else None)
            except OSError as exc:  # the scan is still shown; the window reports the problem
                session.save_error = str(exc)
        self.finished.emit(session)


class EnrichWorker(QThread):
    """Background thread for live IOC enrichment and risk re-scoring.

    The results are only returned; the window adds them to its scan session
    in the GUI thread.

    Signals
    -------
    finished(data: dict)
        ``ioc_id``, ``ioc_type``, ``ioc_value``, ``lookups`` (provider / raw /
        verdict / score of each successful result), ``enrichments`` (the same
        as scorer input), ``score``, ``breakdown``, ``behaviour_tags``.
    error(message: str)
        Emitted if an exception occurs.
    """

    finished: pyqtSignal = pyqtSignal(dict)
    error:    pyqtSignal = pyqtSignal(str)

    def __init__(
        self,
        ioc_id: int,
        ioc_type: str,
        ioc_value: str,
        frequency: int = 1,
        parent: Any = None,
        refresh: bool = True,
    ) -> None:
        """``refresh=False``: use the saved lookups of an IP address, ask online only what is missing."""
        super().__init__(parent)
        self._refresh = refresh
        self._ioc_id = ioc_id
        self._ioc_type = ioc_type
        self._ioc_value = ioc_value
        self._frequency = frequency

    def run(self) -> None:
        try:
            from core.enrichment.manager import EnrichmentManager, lookup_fields
            from core.enrichment.store import lookup_store
            from core.scoring.risk_score import RiskScorer

            results = EnrichmentManager(store=lookup_store()).enrich_ioc(
                ioc_id=self._ioc_id,
                ioc_type=self._ioc_type,
                ioc_value=self._ioc_value,
                force_refresh=self._refresh,
            )
            lookups = [lookup_fields(r) for r in results if r.success]
            enrichments = [{"provider": lk["provider"], "verdict": lk["verdict"], "score": lk["score"],
                            "raw": lk["raw"]} for lk in lookups]
            score_obj = RiskScorer().score_ioc(
                ioc_type=self._ioc_type,
                ioc_value=self._ioc_value,
                enrichment_results=enrichments,
                frequency=self._frequency,
            )
            self.finished.emit({
                "ioc_id": self._ioc_id,
                "ioc_type": self._ioc_type,
                "ioc_value": self._ioc_value,
                "lookups": lookups,
                "enrichments": enrichments,
                "score": score_obj.score,
                "breakdown": [
                    {"factor": f.factor, "points": f.points, "reason": f.reason}
                    for f in score_obj.breakdown
                ],
                "behaviour_tags": score_obj.behaviour_tags,
            })
        except Exception as exc:  # noqa: BLE001
            self.error.emit(str(exc))


class IpLookupWorker(QThread):
    """Look IPs up one after the other; cancellable between IPs.

    Saved lookups (CSV file) are used first, so only new IPs cost API quota;
    ``refresh=True`` asks the services again.  ``from_file`` and ``online`` count the answers.

    Signals
    -------
    looked_up(ip: str, results: dict)
        ``provider -> EnrichmentResult`` of one IP.
    progress(done: int, total: int, ip: str)
    finished_all(cancelled: bool)
    """

    looked_up: pyqtSignal = pyqtSignal(str, dict)
    progress: pyqtSignal = pyqtSignal(int, int, str)
    finished_all: pyqtSignal = pyqtSignal(bool)

    def __init__(self, ips: list[tuple[str, str]], providers: list[str], parent: Any = None,
                 refresh: bool = False) -> None:
        super().__init__(parent)
        self._refresh = refresh
        self.from_file = self.online = self.failed = 0
        self.problem = ""                     # the CSV file could not be written
        self._ips = list(ips)                 # (ip, ioc_type)
        self._providers = list(providers)
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:
        from core.enrichment.manager import EnrichmentManager
        from core.enrichment.store import lookup_store

        store = lookup_store()
        manager = EnrichmentManager(providers=self._providers, store=store)
        total = len(self._ips)
        for done, (ip, ioc_type) in enumerate(self._ips):
            if self._cancel:
                break
            self.progress.emit(done, total, ip)
            try:
                results = manager.enrich_ioc(0, ioc_type, ip, provider_names=self._providers,
                                             force_refresh=self._refresh)
            except Exception:  # noqa: BLE001 - the manager already turns provider errors into results
                results = []
            self.from_file += sum(r.cached for r in results)
            self.online += sum(r.success and not r.cached for r in results)
            self.failed += sum(not r.success for r in results)
            self.looked_up.emit(ip, {r.provider: r for r in results})
        store.flush()
        self.problem = store.problem
        self.progress.emit(total, total, "")
        self.finished_all.emit(self._cancel)
