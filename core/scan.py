"""
core/scan.py
Scan a folder of ``.eml`` files into a :class:`ScanSession` held in memory.

MailIntel stores nothing on disk: a scan's mails, indicators, attachments and
any threat-intel lookups done afterwards live in the session only.  Scanning
another folder replaces it; closing the app drops it.

* ``discover_eml_files`` - find ``.eml`` files (recursive, case-insensitive,
  symlinks not followed, sorted).
* ``scan_folder``        - parse every file and return a :class:`ScanSession`
  whose ``report`` says what happened to every file: read, duplicate (same
  content twice in the folder), skipped (empty / too large) or failed.

Safety limit: files larger than ``MAX_EML_BYTES`` are skipped *before* they are
read.  Pure business logic: no Qt imports, safe to call from any thread.
"""
from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.detection.engine import Detection, DetectionEngine
from core.ioc.collect import collect_iocs
from core.ioc.flags import compute_flags
from core.ioc.whitelist import WhitelistPolicy
from core.parser.eml_parser import parse_eml_file
from core.parser.models import ParsedEmail
from core.parser.text import body_text_for_storage

logger = logging.getLogger(__name__)

#: Largest ``.eml`` file that will be read (bytes).
MAX_EML_BYTES: int = 25 * 1024 * 1024

#: ``progress(current, total, filename)``
ProgressCallback = Callable[[int, int, str], None]

# Problem kinds
EMPTY = "empty"
TOO_LARGE = "too_large"
UNREADABLE = "unreadable"
ERROR = "error"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class FileProblem:
    """A file (or folder) that was not read, and why."""

    path: str
    kind: str       # EMPTY, TOO_LARGE, UNREADABLE or ERROR
    reason: str

    @property
    def name(self) -> str:
        return Path(self.path).name or self.path

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "name": self.name, "kind": self.kind, "reason": self.reason}


@dataclass
class ScanReport:
    """What happened to the files of one scan."""

    files_found: int = 0
    new_emails: int = 0       # mails read
    duplicates: int = 0       # same file content met again in this folder
    skipped: int = 0          # empty or too large
    failed: int = 0           # unreadable or an error while parsing
    cancelled: bool = False
    problems: list[FileProblem] = field(default_factory=list)

    @property
    def emails_read(self) -> int:
        return self.new_emails + self.duplicates

    @property
    def files_processed(self) -> int:
        return self.emails_read + self.skipped + self.failed

    def to_dict(self, max_problems: int = 100) -> dict[str, Any]:
        """Plain-dict form for Qt signals / JSON."""
        return {
            "files_found": self.files_found,
            "files_processed": self.files_processed,
            "emails_scanned": self.emails_read,
            "emails_new": self.new_emails,
            "emails_duplicate": self.duplicates,
            "files_skipped": self.skipped,
            "files_failed": self.failed,
            "cancelled": self.cancelled,
            "problems": [p.to_dict() for p in self.problems[:max_problems]],
            "problems_total": len(self.problems),
        }


def mail_row(parsed: ParsedEmail, mail_id: int, seen_at: str) -> dict[str, Any]:
    """One mail as a plain dict (header / auth / Received data kept as JSON text)."""
    flags = compute_flags(parsed.headers, parsed.auth_results)
    first_hop = parsed.first_external_hop
    return {
        "id": mail_id,
        "file_sha256": parsed.file_sha256,
        "filename": Path(parsed.filepath).name if parsed.filepath else "",
        "filepath": parsed.filepath,
        "headers_json": json.dumps(asdict(parsed.headers)),
        "auth_json": json.dumps(asdict(parsed.auth_results)),
        "received_json": json.dumps([asdict(h) for h in parsed.received_chain]),
        "raw_headers_json": json.dumps(parsed.raw_headers),
        "first_hop_ip": first_hop.from_ip if first_hop and first_hop.from_ip else "",
        "url_count": len(parsed.urls),
        "attach_count": len(parsed.attachments),
        "first_seen": seen_at,
        "last_seen": seen_at,
        "subject": parsed.headers.subject,
        "from_addr": parsed.headers.from_addr,
        "body_text": body_text_for_storage(parsed.body_plain, parsed.body_html),
        "reply_to_mismatch": int(flags.reply_to_mismatch),
        "return_path_mismatch": int(flags.return_path_mismatch),
        "flags_json": json.dumps(flags.to_dict()),
        "evidence_json": json.dumps(parsed.evidence),
    }


@dataclass
class ScanSession:
    """Everything known about the current scan (memory only)."""

    folder: str = ""
    started_at: str = ""
    report: ScanReport = field(default_factory=ScanReport)
    mails: list[dict[str, Any]] = field(default_factory=list)
    iocs: dict[int, dict[str, Any]] = field(default_factory=dict)          # ioc id -> indicator
    links: dict[int, list[tuple[int, str]]] = field(default_factory=dict)   # mail id -> [(ioc id, context)]
    attachments: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    enrichments: dict[int, list[dict[str, Any]]] = field(default_factory=dict)  # ioc id -> lookups
    mail_csv: str = ""        # where this scan was saved (core.scan_csv), "" = not saved
    ioc_csv: str = ""
    save_error: str = ""      # why saving failed, "" = no problem
    _ioc_ids: dict[tuple[str, str], int] = field(default_factory=dict, repr=False)
    _detections: dict[int, list[Detection]] = field(default_factory=dict, repr=False)   # mail id -> results
    _detections_for: str = field(default="", repr=False)     # the rules and lists they were made with

    # ---------------------------------------------------------------- building
    def add_mail(self, parsed: ParsedEmail, whitelist: WhitelistPolicy | None = None,
                 engine: DetectionEngine | None = None) -> dict[str, Any]:
        """Add one parsed mail with its indicators and attachments; return its row."""
        seen_at = _now()
        mail = mail_row(parsed, len(self.mails) + 1, seen_at)
        self.mails.append(mail)
        mail_id = int(mail["id"])
        self.attachments[mail_id] = [
            {"email_id": mail_id, "filename": a.filename, "mime_type": a.mime_type, "size": a.size,
             "md5": a.hashes.md5, "sha1": a.hashes.sha1, "sha256": a.hashes.sha256, "facts": a.facts}
            for a in parsed.attachments
        ]
        self.links[mail_id] = []
        for ioc_type, value, context in collect_iocs(parsed, whitelist, engine.lists if engine else None):
            self.add_link(mail_id, ioc_type, value, context, seen_at)
        if engine is not None:
            self.detections_for(mail_id, engine)
        return mail

    def add_link(self, mail_id: int, ioc_type: str, value: str, context: str, seen_at: str = "") -> int:
        """Record that mail *mail_id* contains an indicator (found at *context*); return the ioc id.

        ``frequency`` counts the mails that contain the indicator, not the places.
        """
        seen_at = seen_at or _now()
        ioc_id = self._ioc_ids.get((ioc_type, value))
        if ioc_id is None:
            ioc_id = len(self._ioc_ids) + 1
            self._ioc_ids[(ioc_type, value)] = ioc_id
            self.iocs[ioc_id] = {"id": ioc_id, "type": ioc_type, "value": value, "frequency": 0,
                                 "first_seen": seen_at, "last_seen": seen_at}
        links = self.links.setdefault(int(mail_id), [])
        if all(i != ioc_id for i, _ in links):
            self.iocs[ioc_id]["frequency"] += 1
            self.iocs[ioc_id]["last_seen"] = seen_at
        if (ioc_id, context) not in links:
            links.append((ioc_id, context))
        return ioc_id

    def add_enrichment(self, ioc_id: int, provider: str, raw: dict[str, Any],
                       verdict: str = "unknown", score: float | None = None) -> None:
        """Keep one provider lookup of an indicator (replaces the provider's previous one)."""
        rows = [r for r in self.enrichments.get(ioc_id, []) if r["provider"] != provider]
        rows.insert(0, {"ioc_id": ioc_id, "provider": provider, "verdict": verdict, "score": score,
                        "raw": raw, "raw_json": json.dumps(raw, default=str), "fetched_at": _now()})
        self.enrichments[ioc_id] = rows

    # ---------------------------------------------------------------- detection rules
    def detections_for(self, mail_id: int, engine: DetectionEngine) -> list[Detection]:
        """What the detection rules find in a mail (worked out once for the same rules and lists)."""
        if self._detections_for != engine.fingerprint:
            self._detections, self._detections_for = {}, engine.fingerprint
        mail_id = int(mail_id)
        if mail_id not in self._detections:
            mail = self.mail(mail_id)
            self._detections[mail_id] = [] if mail is None else engine.detect(
                mail, self.iocs_for_mail(mail_id), self.attachments_for(mail_id))
        return self._detections[mail_id]

    # ---------------------------------------------------------------- reading
    @property
    def mail_count(self) -> int:
        return len(self.mails)

    def mail(self, mail_id: int) -> dict[str, Any] | None:
        index = int(mail_id) - 1
        return self.mails[index] if 0 <= index < len(self.mails) else None

    def iocs_for_mail(self, mail_id: int) -> list[dict[str, Any]]:
        """Indicators of one mail (one row per place it was found), most frequent first."""
        rows = [{**self.iocs[ioc_id], "email_id": int(mail_id), "context": context}
                for ioc_id, context in self.links.get(int(mail_id), [])]
        return sorted(rows, key=lambda r: -int(r["frequency"]))

    def iocs_by_mail(self, mail_ids: list[int] | None = None) -> dict[int, list[dict[str, Any]]]:
        ids = [int(m["id"]) for m in self.mails] if mail_ids is None else [int(i) for i in mail_ids]
        return {i: self.iocs_for_mail(i) for i in ids}

    def ioc_mail_map(self) -> dict[int, list[int]]:
        """``ioc id -> [mail ids]`` (which mails contain which indicator)."""
        result: dict[int, list[int]] = {}
        for mail_id, links in self.links.items():
            for ioc_id in dict.fromkeys(i for i, _ in links):
                result.setdefault(ioc_id, []).append(mail_id)
        return result

    def mails_for_ioc(self, ioc_id: int) -> list[dict[str, Any]]:
        """Mails that contain an indicator, newest first, with ``ioc_context``."""
        result = []
        for mail in reversed(self.mails):
            contexts = [c for i, c in self.links.get(int(mail["id"]), []) if i == int(ioc_id)]
            if contexts:
                result.append({**mail, "ioc_context": ",".join(dict.fromkeys(contexts))})
        return result

    def attachments_for(self, mail_id: int) -> list[dict[str, Any]]:
        return list(self.attachments.get(int(mail_id), []))

    def attachments_by_mail(self, mail_ids: list[int]) -> dict[int, list[dict[str, Any]]]:
        return {int(i): self.attachments_for(i) for i in mail_ids}

    def enrichments_for(self, ioc_id: int) -> list[dict[str, Any]]:
        return list(self.enrichments.get(int(ioc_id), []))

    def find_iocs(
        self,
        *,
        ioc_type: str = "",
        search: str = "",
        exclude_types: list[str] | None = None,
        exclude_ids: set[int] | None = None,
    ) -> list[dict[str, Any]]:
        """Indicators matching the filters, most frequent first (then oldest first)."""
        wanted = ioc_type.lower() if ioc_type and ioc_type.lower() != "all" else ""
        excluded = {t.lower() for t in exclude_types or []} if not wanted else set()
        needle = search.strip().lower()
        rows = [
            ioc for ioc in self.iocs.values()
            if (not wanted or ioc["type"] == wanted)
            and ioc["type"] not in excluded
            and (not needle or needle in ioc["value"].lower())
            and int(ioc["id"]) not in (exclude_ids or set())
        ]
        return sorted(rows, key=lambda r: (-int(r["frequency"]), int(r["id"])))

    def enrichment_stats(self) -> dict[str, dict[str, Any]]:
        """Lookups per provider: total / malicious / suspicious / clean / last time."""
        stats: dict[str, dict[str, Any]] = {}
        for rows in self.enrichments.values():
            for row in rows:
                s = stats.setdefault(row["provider"], {"total": 0, "malicious": 0, "suspicious": 0,
                                                       "clean": 0, "last_fetched": ""})
                s["total"] += 1
                if row["verdict"] in ("malicious", "suspicious", "clean"):
                    s[row["verdict"]] += 1
                s["last_fetched"] = max(s["last_fetched"], row["fetched_at"])
        return stats


def discover_eml_files(
    folder: str | Path,
    *,
    recursive: bool = True,
    limit: int = 0,
    problems: list[FileProblem] | None = None,
) -> list[Path]:
    """Return the ``.eml`` files below *folder*, sorted by path.

    * the extension match is case-insensitive (``.EML`` works on Linux too);
    * symlinks (files and folders) are not followed, so link loops are harmless;
    * folders that cannot be read are appended to *problems* when given;
    * ``limit > 0`` keeps only the first *limit* files.
    """
    root = Path(folder)

    def on_error(exc: OSError) -> None:
        if problems is not None:
            problems.append(FileProblem(str(getattr(exc, "filename", root)), UNREADABLE,
                                        f"cannot read folder: {exc.strerror or exc}"))

    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=on_error, followlinks=False):
        if not recursive:
            dirnames[:] = []
        for name in filenames:
            if name.lower().endswith(".eml"):
                full = Path(dirpath) / name
                if not full.is_symlink():
                    found.append(full)
    found.sort(key=lambda p: str(p).lower())
    return found[:limit] if limit > 0 else found


def scan_folder(
    folder: str | Path,
    *,
    files: list[Path] | None = None,
    recursive: bool = True,
    limit: int = 0,
    max_file_bytes: int = MAX_EML_BYTES,
    progress: ProgressCallback | None = None,
    should_cancel: Callable[[], bool] | None = None,
    whitelist: WhitelistPolicy | None = None,
    engine: DetectionEngine | None = None,
) -> ScanSession:
    """Parse every ``.eml`` below *folder* into a new in-memory :class:`ScanSession`.

    Pass *files* (from :func:`discover_eml_files`) to avoid walking twice.  A file
    whose content (SHA-256) was already read in this scan counts as a duplicate.
    *engine* holds the detection rules and lists (default: the user's saved ones).
    """
    session = ScanSession(folder=str(folder), started_at=_now())
    report = session.report
    if files is None:
        files = discover_eml_files(folder, recursive=recursive, limit=limit, problems=report.problems)
    report.files_found = len(files)
    seen: set[str] = set()
    if engine is None:
        engine = DetectionEngine()

    for index, path in enumerate(files, start=1):
        if should_cancel is not None and should_cancel():
            report.cancelled = True
            break
        if progress is not None:
            progress(index, len(files), path.name)

        problem = _check_file(path, max_file_bytes)
        if problem is not None:
            _record(report, problem)
            continue
        try:
            parsed = parse_eml_file(path, engine.reads_qr)
            if not parsed.file_sha256:  # parse_eml_file returns this when the file cannot be read
                _record(report, FileProblem(str(path), UNREADABLE, "file could not be read"))
                continue
            if parsed.file_sha256 in seen:
                report.duplicates += 1
                continue
            session.add_mail(parsed, whitelist, engine)
        except Exception as exc:  # one bad file must never stop the scan
            logger.debug("Failed to read %s: %s", path, exc, exc_info=True)
            _record(report, FileProblem(str(path), ERROR, f"{type(exc).__name__}: {exc}"))
            continue
        seen.add(parsed.file_sha256)
        report.new_emails += 1
    return session


def _check_file(path: Path, max_file_bytes: int) -> FileProblem | None:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return FileProblem(str(path), UNREADABLE, f"cannot stat file: {exc.strerror or exc}")
    if size == 0:
        return FileProblem(str(path), EMPTY, "file is empty (0 bytes)")
    if size > max_file_bytes:
        return FileProblem(
            str(path), TOO_LARGE,
            f"file is {size / 1_048_576:.1f} MB, limit is {max_file_bytes / 1_048_576:.0f} MB",
        )
    return None


def _record(report: ScanReport, problem: FileProblem) -> None:
    report.problems.append(problem)
    if problem.kind in (EMPTY, TOO_LARGE):
        report.skipped += 1
    else:
        report.failed += 1
