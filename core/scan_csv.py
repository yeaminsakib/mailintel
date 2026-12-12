"""
core/scan_csv.py
Every scan is saved as two CSV files instead of a database.

Layout (the central folder is ``scan_data/`` in the project, or the
``MAILINTEL_DATA_DIR`` environment variable)::

    scan_data/
        mail/mails_2026-11-28_19-45-03.csv   one row per mail: header fields, full
                                             header data (JSON) and the full body
        ioc/iocs_2026-11-28_19-45-03.csv     one row per indicator found in a mail
                                             (type, value, where, which mail)

Both files of a scan carry the same date-time stamp.  :func:`load_scan` reads a
mail file (and optionally an IOC file) back into a :class:`ScanSession`, which
is what the Graph page draws.

Spreadsheet safety: a cell that starts with ``= + - @`` (or a tab / carriage
return / apostrophe) gets a leading apostrophe, so Excel / LibreOffice show it
as text instead of running it as a formula.  :func:`load_scan` removes that
apostrophe again, so the data comes back unchanged.
"""
from __future__ import annotations

import csv
import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from core.detection.engine import DetectionEngine
from core.scan import ScanSession

#: Project root (the folder that holds ``core/``).
_PROJECT_ROOT = Path(__file__).resolve().parent.parent

MAIL_DIR = "mail"
IOC_DIR = "ioc"
MAIL_PREFIX = "mails_"
IOC_PREFIX = "iocs_"
STAMP_FORMAT = "%Y-%m-%d_%H-%M-%S"

#: Columns of a mail file, in order.  The ``*_json`` columns keep the full parsed
#: data so a file can be loaded back exactly; the others are for reading.
MAIL_COLUMNS: list[str] = [
    "mail_id", "file_name", "file_path", "sha256", "scanned_at",
    "date", "from", "to", "cc", "reply_to", "return_path", "subject", "message_id",
    "first_hop_ip", "spf", "dkim", "dmarc",
    "reply_to_mismatch", "return_path_mismatch", "url_count", "attachment_count",
    "attachments_json", "flags_json", "received_json", "auth_json", "headers_json",
    "raw_headers_json", "body", "evidence_json", "detections_json",
]

#: Columns of an IOC file: one row per (mail, indicator, place found).
IOC_COLUMNS: list[str] = ["mail_id", "mail_file", "mail_sha256", "type", "value", "context", "classification"]

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "'")


@dataclass
class SavedScan:
    """The two files of one saved scan."""

    stamp: str            # e.g. "2026-11-28_19-45-03"
    mail_csv: Path
    ioc_csv: Path


def data_dir() -> Path:
    """The central folder: ``MAILINTEL_DATA_DIR``, else the folder chosen on the Config page,
    else ``<project>/scan_data``."""
    override = os.environ.get("MAILINTEL_DATA_DIR", "").strip()
    if override:
        return Path(override)
    from core import settings

    chosen = settings.get("data_dir")
    return Path(chosen) if chosen else _PROJECT_ROOT / "scan_data"


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def _uncell(text: str) -> str:
    return text[1:] if text.startswith("'") else text


def _json(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _free_stamp(root: Path, when: datetime) -> str:
    """A date-time stamp not used yet in this folder (``_2``, ``_3`` ... for the same second)."""
    base = when.strftime(STAMP_FORMAT)
    stamp, n = base, 1
    while (root / MAIL_DIR / f"{MAIL_PREFIX}{stamp}.csv").exists() or \
            (root / IOC_DIR / f"{IOC_PREFIX}{stamp}.csv").exists():
        n += 1
        stamp = f"{base}_{n}"
    return stamp


def save_scan(session: ScanSession, root: Path | None = None, when: datetime | None = None,
              engine: DetectionEngine | None = None) -> SavedScan:
    """Write *session* as ``mail/mails_<stamp>.csv`` and ``ioc/iocs_<stamp>.csv`` below *root*.

    The paths are also stored on the session (``mail_csv`` / ``ioc_csv``).  The mail
    file also has what the detection rules found (``detections_json``, for reading) and
    the facts they work with (``evidence_json``), so :func:`load_scan` can run the rules
    that are active then.
    """
    engine = engine or DetectionEngine()
    root = Path(root) if root is not None else data_dir()
    (root / MAIL_DIR).mkdir(parents=True, exist_ok=True)
    (root / IOC_DIR).mkdir(parents=True, exist_ok=True)
    stamp = _free_stamp(root, when or datetime.now())
    mail_path = root / MAIL_DIR / f"{MAIL_PREFIX}{stamp}.csv"
    ioc_path = root / IOC_DIR / f"{IOC_PREFIX}{stamp}.csv"

    # utf-8-sig: Excel recognises the encoding; newline="" lets csv quote multi-line bodies
    with mail_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(MAIL_COLUMNS)
        for mail in session.mails:
            headers = _json(mail.get("headers_json"))
            auth = _json(mail.get("auth_json"))
            attachments = [{k: a.get(k) for k in ("filename", "mime_type", "size", "md5", "sha1", "sha256", "facts")}
                           for a in session.attachments_for(int(mail["id"]))]
            row = {
                "mail_id": mail["id"], "file_name": mail.get("filename", ""),
                "file_path": mail.get("filepath", ""), "sha256": mail.get("file_sha256", ""),
                "scanned_at": mail.get("first_seen", ""),
                "date": headers.get("date", ""), "from": headers.get("from_addr") or mail.get("from_addr", ""),
                "to": headers.get("to", ""), "cc": headers.get("cc", ""),
                "reply_to": headers.get("reply_to", ""), "return_path": headers.get("return_path", ""),
                "subject": headers.get("subject") or mail.get("subject", ""),
                "message_id": headers.get("message_id", ""), "first_hop_ip": mail.get("first_hop_ip", ""),
                "spf": auth.get("spf", ""), "dkim": auth.get("dkim", ""), "dmarc": auth.get("dmarc", ""),
                "reply_to_mismatch": int(mail.get("reply_to_mismatch") or 0),
                "return_path_mismatch": int(mail.get("return_path_mismatch") or 0),
                "url_count": int(mail.get("url_count") or 0),
                "attachment_count": int(mail.get("attach_count") or 0),
                "attachments_json": json.dumps(attachments),
                "flags_json": mail.get("flags_json") or "{}",
                "received_json": mail.get("received_json") or "[]",
                "auth_json": mail.get("auth_json") or "{}",
                "headers_json": mail.get("headers_json") or "{}",
                "raw_headers_json": mail.get("raw_headers_json") or "[]",
                "body": mail.get("body_text", ""),
                "evidence_json": mail.get("evidence_json") or "{}",
                "detections_json": json.dumps([d.to_dict() for d in session.detections_for(int(mail["id"]), engine)]),
            }
            writer.writerow([_cell(row[c]) for c in MAIL_COLUMNS])

    with ioc_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(IOC_COLUMNS)
        for mail in session.mails:
            mail_id = int(mail["id"])
            for ioc_id, context in session.links.get(mail_id, []):
                ioc = session.iocs[ioc_id]
                writer.writerow([_cell(v) for v in (mail_id, mail.get("filename", ""), mail.get("file_sha256", ""),
                                                    ioc["type"], ioc["value"], context,
                                                    engine.classify(ioc["type"], ioc["value"]).classification)])

    session.mail_csv, session.ioc_csv = str(mail_path), str(ioc_path)
    return SavedScan(stamp, mail_path, ioc_path)


def _stamp_of(path: Path, prefix: str) -> str:
    return path.stem[len(prefix):] if path.stem.startswith(prefix) else path.stem


def stamp_label(stamp: str) -> str:
    """``2026-11-28_19-45-03`` -> ``2026-11-28 19:45:03`` (a ``_2`` suffix is kept)."""
    parts = stamp.split("_")
    if len(parts) >= 2:
        label = f"{parts[0]} {parts[1].replace('-', ':')}"
        return label + (f" ({'_'.join(parts[2:])})" if len(parts) > 2 else "")
    return stamp


def list_saved(root: Path | None = None) -> tuple[list[Path], list[Path]]:
    """``(mail files, ioc files)`` of the central folder, newest first."""
    root = Path(root) if root is not None else data_dir()

    def files(sub: str, prefix: str) -> list[Path]:
        folder = root / sub
        found = [p for p in folder.glob(f"{prefix}*.csv") if p.is_file()] if folder.is_dir() else []
        return sorted(found, key=lambda p: (_stamp_of(p, prefix), p.name), reverse=True)

    return files(MAIL_DIR, MAIL_PREFIX), files(IOC_DIR, IOC_PREFIX)


def matching_ioc_file(mail_csv: Path, ioc_files: list[Path]) -> Path | None:
    """The IOC file with the same stamp as *mail_csv*, if there is one."""
    stamp = _stamp_of(Path(mail_csv), MAIL_PREFIX)
    return next((p for p in ioc_files if _stamp_of(p, IOC_PREFIX) == stamp), None)


def _rows(path: Path) -> list[dict[str, str]]:
    csv.field_size_limit(1 << 30)          # full mail bodies can be long
    with Path(path).open(encoding="utf-8-sig", newline="") as fh:
        return [{k: _uncell(v or "") for k, v in row.items() if k is not None} for row in csv.DictReader(fh)]


def _int(text: str) -> int:
    try:
        return int(text)
    except (TypeError, ValueError):
        return 0


def load_scan(mail_csv: Path | str, ioc_csv: Path | str | None = None) -> ScanSession:
    """Read a saved scan back into a :class:`ScanSession` (the IOC file is optional).

    Raises ``ValueError`` when *mail_csv* is not a MailIntel mail file.
    """
    rows = _rows(Path(mail_csv))
    if rows and not {"mail_id", "headers_json", "body"} <= set(rows[0]):
        raise ValueError(f"{Path(mail_csv).name} is not a MailIntel mail file")
    session = ScanSession(folder=str(Path(mail_csv).parent), mail_csv=str(mail_csv), ioc_csv=str(ioc_csv or ""))
    session.started_at = rows[0].get("scanned_at", "") if rows else ""
    by_sha: dict[str, int] = {}
    for row in rows:
        mail_id = _int(row.get("mail_id", "")) or len(session.mails) + 1
        mail = {
            "id": mail_id, "file_sha256": row.get("sha256", ""), "filename": row.get("file_name", ""),
            "filepath": row.get("file_path", ""), "headers_json": row.get("headers_json") or "{}",
            "auth_json": row.get("auth_json") or "{}", "received_json": row.get("received_json") or "[]",
            "raw_headers_json": row.get("raw_headers_json") or "[]",       # older files: no column
            "first_hop_ip": row.get("first_hop_ip", ""), "url_count": _int(row.get("url_count", "")),
            "attach_count": _int(row.get("attachment_count", "")),
            "first_seen": row.get("scanned_at", ""), "last_seen": row.get("scanned_at", ""),
            "subject": row.get("subject", ""), "from_addr": row.get("from", ""), "body_text": row.get("body", ""),
            "reply_to_mismatch": _int(row.get("reply_to_mismatch", "")),
            "return_path_mismatch": _int(row.get("return_path_mismatch", "")),
            "flags_json": row.get("flags_json") or "{}",
            "evidence_json": row.get("evidence_json") or "{}",             # older files: no column
        }
        session.mails.append(mail)
        session.links.setdefault(mail_id, [])
        try:
            attachments = json.loads(row.get("attachments_json") or "[]")
        except ValueError:
            attachments = []
        session.attachments[mail_id] = [{"email_id": mail_id, **a} for a in attachments if isinstance(a, dict)]
        if row.get("sha256"):
            by_sha[row["sha256"]] = mail_id
    session.report.new_emails = len(session.mails)
    session.report.files_found = len(session.mails)

    known = {int(m["id"]) for m in session.mails}
    if ioc_csv:
        for row in _rows(Path(ioc_csv)):
            mail_id = by_sha.get(row.get("mail_sha256", "")) or _int(row.get("mail_id", ""))
            if mail_id in known and row.get("type") and row.get("value"):
                session.add_link(mail_id, row["type"], row["value"], row.get("context", ""), session.started_at)
    return session
