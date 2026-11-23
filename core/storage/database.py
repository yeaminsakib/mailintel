"""
core/storage/database.py
Database access layer for MailIntel.

All reads and writes go through the :class:`Database` class.  It owns a
single ``sqlite3.Connection`` and exposes intent-revealing methods rather
than raw SQL.

Thread safety
-------------
SQLite connections are **not** thread-safe by default.  The worker thread
creates its own ``Database`` instance pointing at the same file; SQLite's
WAL mode allows concurrent readers alongside the single writer.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.ioc.flags import compute_flags
from core.parser.models import AttachmentInfo, ParsedEmail
from core.parser.text import body_text_for_storage

from .schema import EMAILS_V2_COLUMNS, SCHEMA_SQL, SCHEMA_VERSION

# Default DB path — resolved relative to the project root so tests can
# override it trivially by passing a tmp_path / :memory: connection.
#: Filters of the mail list: key -> SQL condition on the ``emails`` table.
#: ``flags_json`` conditions use SQLite's JSON functions; rows written before
#: schema v2 have ``{}`` there and simply do not match.
MAIL_FLAG_FILTERS: dict[str, str] = {
    "all": "",
    "reply_to_mismatch": "reply_to_mismatch = 1",
    "return_path_mismatch": "return_path_mismatch = 1",
    "display_name_spoof": "json_extract(flags_json, '$.display_name_spoof') = 1",
    "auth_failure": "json_array_length(json_extract(flags_json, '$.auth_failures')) > 0",
    "has_attachment": "attach_count > 0",
    "lure_subject": "json_array_length(json_extract(flags_json, '$.subject_patterns')) > 0",
}

_DEFAULT_DB_PATH: Path = (
    Path(__file__).resolve().parent.parent.parent / "mailintel.db"
)


#: Allowed case states; "open" and "in_progress" count as active.
CASE_STATUSES: tuple[str, ...] = ("open", "in_progress", "closed", "archived")
#: Allowed case priorities.
CASE_PRIORITIES: tuple[str, ...] = ("low", "medium", "high", "critical")


def case_code(case_id: int) -> str:
    """The Case ID shown to the analyst, e.g. ``CASE-0007``."""
    return f"CASE-{int(case_id):04d}"


def _now() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Thin wrapper around ``sqlite3.Connection`` for MailIntel storage.

    Parameters
    ----------
    db_path : str or Path or ``None``
        Path to the SQLite file.  Pass ``':memory:'`` for an in-memory DB
        (useful in tests).  Defaults to ``mailintel.db`` in the project root.
    commit_interval : int
        When > 0, auto-commit is deferred and commits happen every
        *commit_interval* write operations.  This batches IO during large
        scans.  Call :meth:`batch_commit` to flush pending writes.
        When 0 (default), every write commits immediately.
    """

    def __init__(
        self,
        db_path: str | Path | None = None,
        commit_interval: int = 0,
    ) -> None:
        if db_path is None:
            db_path = _DEFAULT_DB_PATH
        self._path = str(db_path)
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._commit_interval = max(0, commit_interval)
        self._pending_writes = 0
        self._apply_schema()

    # ------------------------------------------------------------------
    # Schema
    # ------------------------------------------------------------------

    def _apply_schema(self) -> None:
        """Create missing tables, then upgrade older databases in place."""
        self._conn.executescript(SCHEMA_SQL)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Bring a database created by an older version up to ``SCHEMA_VERSION``.

        The version lives in ``PRAGMA user_version``.  Steps are idempotent
        (columns are added only if missing), so an interrupted upgrade can
        simply be run again.
        """
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version < 2:
            existing = {row["name"] for row in self._conn.execute("PRAGMA table_info(emails)")}
            for name, definition in EMAILS_V2_COLUMNS.items():
                if name not in existing:  # names/definitions are module constants
                    self._conn.execute(f"ALTER TABLE emails ADD COLUMN {name} {definition}")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_attachments_email ON attachments(email_id)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_attachments_sha256 ON attachments(sha256)")
        if version < SCHEMA_VERSION:
            self._conn.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)}")

    def schema_version(self) -> int:
        """Return the schema version recorded in the database."""
        return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    def close(self) -> None:
        """Flush pending writes and close the underlying connection."""
        self.batch_commit()
        self._conn.close()

    # ------------------------------------------------------------------
    # Batched commit helpers
    # ------------------------------------------------------------------

    def _auto_commit(self) -> None:
        """Commit immediately or defer, depending on ``commit_interval``."""
        if self._commit_interval == 0:
            self._conn.commit()
        else:
            self._pending_writes += 1
            if self._pending_writes >= self._commit_interval:
                self._conn.commit()
                self._pending_writes = 0

    def batch_commit(self) -> None:
        """Force-commit any pending writes.  Safe to call at any time."""
        if self._pending_writes > 0:
            self._conn.commit()
            self._pending_writes = 0

    # ------------------------------------------------------------------
    # emails
    # ------------------------------------------------------------------

    def upsert_email(self, parsed: ParsedEmail) -> int:
        """Insert or update an email record; return its row id.

        The dedup key is ``file_sha256``.  If the email already exists,
        only ``last_seen`` and aggregate counts are updated.

        Parameters
        ----------
        parsed : ParsedEmail
            Fully parsed email from :mod:`core.parser`.

        Returns
        -------
        int
            The ``id`` of the (possibly pre-existing) emails row.
        """
        now = _now()
        headers_json = json.dumps(asdict(parsed.headers))
        auth_json    = json.dumps(asdict(parsed.auth_results))
        received_json = json.dumps([asdict(h) for h in parsed.received_chain])
        first_hop_ip = (
            parsed.first_external_hop.from_ip
            if parsed.first_external_hop and parsed.first_external_hop.from_ip
            else ""
        )

        flags = compute_flags(parsed.headers, parsed.auth_results)
        body_text = body_text_for_storage(parsed.body_plain, parsed.body_html)

        cur = self._conn.execute(
            """
            INSERT INTO emails
                (file_sha256, filename, filepath, headers_json, auth_json,
                 received_json, first_hop_ip, url_count, attach_count,
                 first_seen, last_seen,
                 subject, from_addr, body_text,
                 reply_to_mismatch, return_path_mismatch, flags_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (file_sha256) DO UPDATE SET
                last_seen    = excluded.last_seen,
                url_count    = excluded.url_count,
                attach_count = excluded.attach_count,
                subject      = excluded.subject,
                from_addr    = excluded.from_addr,
                body_text    = excluded.body_text,
                reply_to_mismatch    = excluded.reply_to_mismatch,
                return_path_mismatch = excluded.return_path_mismatch,
                flags_json   = excluded.flags_json
            RETURNING id
            """,
            (
                parsed.file_sha256,
                Path(parsed.filepath).name if parsed.filepath else "",
                parsed.filepath,
                headers_json,
                auth_json,
                received_json,
                first_hop_ip,
                len(parsed.urls),
                len(parsed.attachments),
                now,
                now,
                parsed.headers.subject,
                parsed.headers.from_addr,
                body_text,
                int(flags.reply_to_mismatch),
                int(flags.return_path_mismatch),
                json.dumps(flags.to_dict()),
            ),
        )
        row = cur.fetchone()
        self._auto_commit()
        return row[0]

    def replace_attachments(
        self, email_id: int, attachments: list[AttachmentInfo]
    ) -> None:
        """Store attachment metadata + hashes for an email (idempotent)."""
        self._conn.execute("DELETE FROM attachments WHERE email_id = ?", (email_id,))
        self._conn.executemany(
            """
            INSERT INTO attachments (email_id, filename, mime_type, size, md5, sha1, sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (email_id, a.filename, a.mime_type, a.size,
                 a.hashes.md5, a.hashes.sha1, a.hashes.sha256)
                for a in attachments
            ],
        )
        self._auto_commit()

    def get_attachments_for_email(self, email_id: int) -> list[dict[str, Any]]:
        """Return attachment rows of one email, in stored order."""
        cur = self._conn.execute(
            "SELECT * FROM attachments WHERE email_id = ? ORDER BY id", (email_id,)
        )
        return [dict(r) for r in cur.fetchall()]

    def get_attachments_for_emails(self, email_ids: list[int]) -> dict[int, list[dict[str, Any]]]:
        """Return attachment rows grouped by email id (one query per 500 ids)."""
        result: dict[int, list[dict[str, Any]]] = {}
        for start in range(0, len(email_ids), 500):
            chunk = email_ids[start:start + 500]
            placeholders = ",".join("?" for _ in chunk)
            cur = self._conn.execute(
                f"SELECT * FROM attachments WHERE email_id IN ({placeholders}) ORDER BY id",
                tuple(chunk),
            )
            for r in cur.fetchall():
                row = dict(r)
                result.setdefault(row["email_id"], []).append(row)
        return result

    # ------------------------------------------------------------------
    # mail list (search + flag filters)
    # ------------------------------------------------------------------

    def _mail_filter_sql(self, query: str, flag: str) -> tuple[str, list[Any]]:
        if flag not in MAIL_FLAG_FILTERS:
            raise ValueError(f"unknown mail filter: {flag!r}")
        clauses: list[str] = []
        params: list[Any] = []
        if flag != "all":
            clauses.append(MAIL_FLAG_FILTERS[flag])
        query = query.strip()
        if query:
            # '!' is the LIKE escape character, so % and _ in the query are literal
            escaped = query.replace("!", "!!").replace("%", "!%").replace("_", "!_")
            like = f"%{escaped}%"
            clauses.append(
                "(subject LIKE ? ESCAPE '!' OR from_addr LIKE ? ESCAPE '!' OR filename LIKE ? ESCAPE '!')"
            )
            params.extend([like, like, like])
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

    def search_emails(
        self, query: str = "", flag: str = "all", limit: int = 500, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Return mails for the mail list, newest first.

        *query* matches subject, sender or file name (case-insensitive, literal
        text - ``%`` and ``_`` are not wildcards).  *flag* is a key of
        :data:`MAIL_FLAG_FILTERS`.
        """
        where, params = self._mail_filter_sql(query, flag)
        cur = self._conn.execute(
            f"""
            SELECT id, file_sha256, filename, filepath, subject, from_addr,
                   headers_json, auth_json, first_hop_ip, url_count, attach_count,
                   reply_to_mismatch, return_path_mismatch, flags_json,
                   first_seen, last_seen
            FROM emails{where}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            (*params, int(limit), int(offset)),
        )
        return [dict(r) for r in cur.fetchall()]

    def count_emails(self, query: str = "", flag: str = "all") -> int:
        """Number of mails matching the same filters as :meth:`search_emails`."""
        where, params = self._mail_filter_sql(query, flag)
        return int(self._conn.execute(f"SELECT COUNT(*) FROM emails{where}", params).fetchone()[0])

    def email_exists(self, file_sha256: str) -> bool:
        """Return True if an email with this SHA-256 is already stored."""
        cur = self._conn.execute(
            "SELECT 1 FROM emails WHERE file_sha256 = ? LIMIT 1",
            (file_sha256,),
        )
        return cur.fetchone() is not None

    def get_all_emails(self) -> list[dict[str, Any]]:
        """Return all email rows as plain dicts."""
        cur = self._conn.execute("SELECT * FROM emails ORDER BY first_seen DESC")
        return [dict(r) for r in cur.fetchall()]

    def get_email_count(self) -> int:
        """Return total number of unique emails stored."""
        cur = self._conn.execute("SELECT COUNT(*) FROM emails")
        return cur.fetchone()[0]

    def get_recent_emails(self, limit: int = 150) -> list[dict[str, Any]]:
        """Return most recently ingested emails ordered by id descending."""
        cur = self._conn.execute(
            """
            SELECT id, file_sha256, filename, filepath, headers_json,
                   auth_json, received_json, first_hop_ip, url_count,
                   attach_count, first_seen, last_seen,
                   subject, from_addr, reply_to_mismatch, return_path_mismatch,
                   flags_json
            FROM emails
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(r) for r in cur.fetchall()]

    # ------------------------------------------------------------------
    # iocs
    # ------------------------------------------------------------------

    def upsert_ioc(self, ioc_type: str, value: str) -> int:
        """Insert a new IOC or update its ``last_seen``/``frequency``.

        Parameters
        ----------
        ioc_type : str
            One of ``'ipv4'``, ``'ipv6'``, ``'domain'``, ``'url'``,
            ``'email'``, ``'hash_md5'``, ``'hash_sha1'``, ``'hash_sha256'``.
        value : str
            The IOC value (normalised by the caller).

        Returns
        -------
        int
            Row id of the (possibly pre-existing) iocs row.
        """
        now = _now()
        cur = self._conn.execute(
            """
            INSERT INTO iocs (type, value, frequency, first_seen, last_seen)
            VALUES (?, ?, 1, ?, ?)
            ON CONFLICT (type, value) DO UPDATE SET
                frequency = frequency + 1,
                last_seen = excluded.last_seen
            RETURNING id
            """,
            (ioc_type, value, now, now),
        )
        row = cur.fetchone()
        self._auto_commit()
        return row[0]

    def get_all_iocs(self) -> list[dict[str, Any]]:
        """Return all IOC rows ordered by frequency descending."""
        cur = self._conn.execute(
            "SELECT * FROM iocs ORDER BY frequency DESC"
        )
        return [dict(r) for r in cur.fetchall()]

    def get_ioc_count(self) -> int:
        """Return total number of unique IOCs stored."""
        cur = self._conn.execute("SELECT COUNT(*) FROM iocs")
        return cur.fetchone()[0]

    def get_ioc_count_by_type(self, ioc_type: str) -> int:
        """Return count of IOCs of a given type."""
        cur = self._conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE type = ?", (ioc_type,)
        )
        return cur.fetchone()[0]

    def get_filtered_iocs(
        self,
        ioc_type: str = "",
        search: str = "",
        limit: int = 500,
        offset: int = 0,
        exclude_types: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Return IOC rows matching type and search filters, ordered by frequency.

        Parameters
        ----------
        ioc_type : str
            If non-empty, restrict results to this IOC type (e.g. ``'ipv4'``).
        search : str
            Substring filter applied to the ``value`` column.
        limit : int
            Maximum number of rows to return.
        offset : int
            Row offset for pagination.
        exclude_types : list[str] | None
            IOC types to exclude from the results (e.g. ``['url']``).
            Only applied when ``ioc_type`` is empty (i.e. "All Types" mode).
        """
        query = "SELECT * FROM iocs WHERE 1=1"
        params: list[Any] = []
        if ioc_type and ioc_type.lower() != "all":
            query += " AND type = ?"
            params.append(ioc_type.lower())
        elif exclude_types:
            # Exclude specified types when showing all types
            placeholders = ",".join("?" * len(exclude_types))
            query += f" AND type NOT IN ({placeholders})"
            params.extend([t.lower() for t in exclude_types])
        if search:
            query += " AND value LIKE ?"
            params.append(f"%{search}%")
        query += " ORDER BY frequency DESC, id ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        cur = self._conn.execute(query, tuple(params))
        return [dict(r) for r in cur.fetchall()]

    # ------------------------------------------------------------------
    # email_iocs
    # ------------------------------------------------------------------

    def link_email_ioc(
        self, email_id: int, ioc_id: int, context: str = ""
    ) -> None:
        """Create an email↔IOC association (idempotent).

        Parameters
        ----------
        email_id : int
        ioc_id : int
        context : str
            Provenance label such as ``'body_url'``, ``'header_ip'``,
            ``'attachment_sha256'``.
        """
        self._conn.execute(
            """
            INSERT OR IGNORE INTO email_iocs (email_id, ioc_id, context)
            VALUES (?, ?, ?)
            """,
            (email_id, ioc_id, context),
        )
        self._auto_commit()

    def get_iocs_for_email(self, email_id: int) -> list[dict[str, Any]]:
        """Return all IOCs linked to a given email."""
        cur = self._conn.execute(
            """
            SELECT i.*, ei.context
            FROM iocs i
            JOIN email_iocs ei ON ei.ioc_id = i.id
            WHERE ei.email_id = ?
            ORDER BY i.frequency DESC
            """,
            (email_id,),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_iocs_for_emails(
        self, email_ids: list[int]
    ) -> dict[int, list[dict[str, Any]]]:
        """Return all IOC records grouped by email_id for a list of email IDs."""
        if not email_ids:
            return {}
        placeholders = ",".join("?" for _ in email_ids)
        cur = self._conn.execute(
            f"""
            SELECT i.id, i.type, i.value, i.frequency, i.first_seen, i.last_seen,
                   ei.email_id, ei.context
            FROM iocs i
            JOIN email_iocs ei ON ei.ioc_id = i.id
            WHERE ei.email_id IN ({placeholders})
            ORDER BY i.frequency DESC
            """,
            tuple(email_ids),
        )
        result: dict[int, list[dict[str, Any]]] = {}
        for r in cur.fetchall():
            row_dict = dict(r)
            eid = row_dict["email_id"]
            result.setdefault(eid, []).append(row_dict)
        return result

    def get_emails_for_ioc(self, ioc_id: int, limit: int = 50) -> list[dict[str, Any]]:
        """Return emails associated with a specific IOC."""
        cur = self._conn.execute(
            """
            SELECT e.id, e.filename, e.filepath, e.first_seen, ei.context
            FROM emails e
            JOIN email_iocs ei ON ei.email_id = e.id
            WHERE ei.ioc_id = ?
            ORDER BY e.first_seen DESC
            LIMIT ?
            """,
            (ioc_id, limit),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_email_with_iocs(self, email_id: int) -> dict[str, Any]:
        """Return an email row with its IOCs collapsed into typed lists.

        The returned dict has the base email columns plus:
        ``ioc_ips``, ``ioc_domains``, ``ioc_urls``, ``ioc_emails``,
        ``ioc_hashes`` — each a comma-separated string.
        """
        cur = self._conn.execute("SELECT * FROM emails WHERE id = ?", (email_id,))
        row = cur.fetchone()
        if row is None:
            return {}
        record = dict(row)
        iocs = self.get_iocs_for_email(email_id)
        record.update(_collapse_iocs(iocs))
        return record

    def get_all_emails_with_iocs(self) -> list[dict[str, Any]]:
        """Return every email with its IOCs collapsed — for CSV export."""
        emails = self.get_all_emails()
        for email in emails:
            iocs = self.get_iocs_for_email(email["id"])
            email.update(_collapse_iocs(iocs))
        self._add_attachment_names(emails)
        return emails

    def _add_attachment_names(self, emails: list[dict[str, Any]]) -> None:
        """Add ``attachment_names`` ("a.pdf; b.exe") to each email dict, using bulk queries."""
        grouped = self.get_attachments_for_emails([int(e["id"]) for e in emails])
        for email in emails:
            email["attachment_names"] = "; ".join(a["filename"] for a in grouped.get(int(email["id"]), []))

    def get_emails_for_case_with_iocs(self, case_id: int) -> list[dict[str, Any]]:
        """Return all emails linked to a case with collapsed IOCs."""
        emails = self.get_emails_for_case(case_id)
        for email in emails:
            iocs = self.get_iocs_for_email(email["id"])
            email.update(_collapse_iocs(iocs))
        self._add_attachment_names(emails)
        return emails

    # ------------------------------------------------------------------
    # enrichments
    # ------------------------------------------------------------------

    def upsert_enrichment(
        self,
        ioc_id: int,
        provider: str,
        raw_json: str,
        verdict: str = "unknown",
        score: float | None = None,
    ) -> None:
        """Insert or replace an enrichment result for an IOC.

        Parameters
        ----------
        ioc_id : int
        provider : str
            Provider name, e.g. ``'virustotal'``.
        raw_json : str
            Full provider API response serialised as JSON.
        verdict : str
            Normalised verdict (``'malicious'``, ``'suspicious'``,
            ``'clean'``, ``'unknown'``).
        score : float or None
            Numeric score if the provider exposes one.
        """
        now = _now()
        self._conn.execute(
            """
            INSERT INTO enrichments
                (ioc_id, provider, raw_json, verdict, score, fetched_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (ioc_id, provider) DO UPDATE SET
                raw_json   = excluded.raw_json,
                verdict    = excluded.verdict,
                score      = excluded.score,
                fetched_at = excluded.fetched_at
            """,
            (ioc_id, provider, raw_json, verdict, score, now),
        )
        self._auto_commit()

    def get_enrichments_for_ioc(self, ioc_id: int) -> list[dict[str, Any]]:
        """Return all enrichment results for a given IOC.

        Each row also carries ``raw``: the provider response parsed from
        ``raw_json``.  The risk scorer reads ``raw``; without it stored
        VirusTotal / AbuseIPDB / RDAP results contributed nothing to a score.
        """
        cur = self._conn.execute(
            "SELECT * FROM enrichments WHERE ioc_id = ? ORDER BY fetched_at DESC",
            (ioc_id,),
        )
        rows = []
        for r in cur.fetchall():
            row = dict(r)
            row["raw"] = _json_object(row.get("raw_json"))
            rows.append(row)
        return rows

    def get_enrichment_stats(self) -> dict[str, dict[str, Any]]:
        """Return aggregate enrichment statistics grouped by provider."""
        cur = self._conn.execute(
            """
            SELECT
                provider,
                COUNT(*) AS total,
                SUM(CASE WHEN verdict = 'malicious' THEN 1 ELSE 0 END) AS malicious,
                SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END) AS suspicious,
                SUM(CASE WHEN verdict = 'clean'      THEN 1 ELSE 0 END) AS clean,
                MAX(fetched_at) AS last_fetched
            FROM enrichments
            GROUP BY provider
            """
        )
        results: dict[str, dict[str, Any]] = {}
        for r in cur.fetchall():
            results[r["provider"]] = {
                "total": r["total"] or 0,
                "malicious": r["malicious"] or 0,
                "suspicious": r["suspicious"] or 0,
                "clean": r["clean"] or 0,
                "last_fetched": r["last_fetched"] or "",
            }
        return results

    # ------------------------------------------------------------------
    # cases
    # ------------------------------------------------------------------

    def create_case(
        self,
        title: str,
        description: str = "",
        notes: str = "",
        priority: str = "medium",
    ) -> int:
        """Create a new investigation case and return its id."""
        now = _now()
        cur = self._conn.execute(
            """
            INSERT INTO cases (title, description, notes, status, priority,
                               created_at, updated_at)
            VALUES (?, ?, ?, 'open', ?, ?, ?)
            RETURNING id
            """,
            (title, description, notes, priority, now, now),
        )
        row = cur.fetchone()
        self._auto_commit()
        return row[0]

    def update_case_status(self, case_id: int, status: str) -> None:
        """Update a case's status (``'open'``, ``'closed'``, ``'archived'``)."""
        self._conn.execute(
            "UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
            (status, _now(), case_id),
        )
        self._auto_commit()

    def update_case(
        self,
        case_id: int,
        *,
        title: str | None = None,
        description: str | None = None,
        notes: str | None = None,
        status: str | None = None,
        priority: str | None = None,
    ) -> None:
        """Change any of a case's editable fields (``None`` = keep the stored value)."""
        if title is not None and not title.strip():
            raise ValueError("a case needs a name")
        if status is not None and status not in CASE_STATUSES:
            raise ValueError(f"unknown case status {status!r}")
        if priority is not None and priority not in CASE_PRIORITIES:
            raise ValueError(f"unknown case priority {priority!r}")
        fields = {"title": title.strip() if title is not None else None, "description": description,
                  "notes": notes, "status": status, "priority": priority}
        changes = {k: v for k, v in fields.items() if v is not None}
        if not changes:
            return
        assignments = ", ".join(f"{column} = ?" for column in changes)
        self._conn.execute(
            f"UPDATE cases SET {assignments}, updated_at = ? WHERE id = ?",
            (*changes.values(), _now(), case_id),
        )
        self._auto_commit()

    def update_case_notes(self, case_id: int, notes: str) -> None:
        """Append or replace analyst notes on a case."""
        self._conn.execute(
            "UPDATE cases SET notes = ?, updated_at = ? WHERE id = ?",
            (notes, _now(), case_id),
        )
        self._auto_commit()

    def get_all_cases(self) -> list[dict[str, Any]]:
        """Return all cases ordered by creation date descending."""
        cur = self._conn.execute("SELECT * FROM cases ORDER BY created_at DESC")
        return [dict(r) for r in cur.fetchall()]

    def get_case(self, case_id: int) -> dict[str, Any] | None:
        """Return a single case by id, or None if not found."""
        cur = self._conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,))
        row = cur.fetchone()
        return dict(row) if row else None

    def get_case_stats(self) -> dict[str, int]:
        """Return aggregate case statistics for KPI cards.

        Returns
        -------
        dict
            Keys: ``open`` (open or in progress = still active), ``closed``,
            ``archived``, ``high_priority`` (high or critical), ``total``.
        """
        cur = self._conn.execute(
            """
            SELECT
                COUNT(*)                                      AS total,
                SUM(CASE WHEN status IN ('open', 'in_progress') THEN 1 ELSE 0 END) AS open,
                SUM(CASE WHEN status = 'closed'   THEN 1 ELSE 0 END) AS closed,
                SUM(CASE WHEN status = 'archived' THEN 1 ELSE 0 END) AS archived,
                SUM(CASE WHEN priority IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_priority
            FROM cases
            """
        )
        row = cur.fetchone()
        return {
            "total":         row["total"]         or 0,
            "open":          row["open"]          or 0,
            "closed":        row["closed"]        or 0,
            "archived":      row["archived"]      or 0,
            "high_priority": row["high_priority"] or 0,
        }

    def add_email_to_case(self, case_id: int, email_id: int) -> None:
        """Associate an email with a case (idempotent)."""
        self._conn.execute(
            """
            INSERT OR IGNORE INTO case_emails (case_id, email_id, added_at)
            VALUES (?, ?, ?)
            """,
            (case_id, email_id, _now()),
        )
        self._auto_commit()

    def remove_email_from_case(self, case_id: int, email_id: int) -> None:
        """Unlink one mail from a case (the mail itself stays stored)."""
        self._conn.execute(
            "DELETE FROM case_emails WHERE case_id = ? AND email_id = ?", (case_id, email_id))
        self._auto_commit()

    def get_case_mails(self, case_id: int) -> list[dict[str, Any]]:
        """Mails of a case with when they were added and the first scan that loaded them.

        Extra keys: ``case_added_at``, ``scan_id``, ``scanned_at``, ``scan_folder``
        (the scan keys are ``None`` for mails stored before scans were recorded).
        """
        cur = self._conn.execute(
            """
            SELECT e.*, ce.added_at AS case_added_at,
                   l.id AS scan_id, l.started_at AS scanned_at, l.folder AS scan_folder
            FROM case_emails ce
            JOIN emails e ON e.id = ce.email_id
            LEFT JOIN loads l ON l.id = (
                SELECT MIN(le.load_id) FROM load_emails le WHERE le.email_id = e.id)
            WHERE ce.case_id = ?
            ORDER BY ce.added_at DESC, e.id DESC
            """,
            (case_id,),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_case_iocs(self, case_id: int) -> list[dict[str, Any]]:
        """Indicators found in the mails of a case; ``case_mails`` = in how many of them."""
        cur = self._conn.execute(
            """
            SELECT i.*, COUNT(DISTINCT ei.email_id) AS case_mails
            FROM iocs i
            JOIN email_iocs ei ON ei.ioc_id = i.id
            JOIN case_emails ce ON ce.email_id = ei.email_id
            WHERE ce.case_id = ?
            GROUP BY i.id
            ORDER BY case_mails DESC, i.type, i.value
            """,
            (case_id,),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_cases_for_email(self, email_id: int) -> list[dict[str, Any]]:
        """Cases that already contain a mail."""
        cur = self._conn.execute(
            """
            SELECT c.* FROM cases c JOIN case_emails ce ON ce.case_id = c.id
            WHERE ce.email_id = ? ORDER BY c.id
            """,
            (email_id,),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_emails_for_case(self, case_id: int) -> list[dict[str, Any]]:
        """Return all emails linked to a specific case."""
        cur = self._conn.execute(
            """
            SELECT e.*
            FROM emails e
            JOIN case_emails ce ON ce.email_id = e.id
            WHERE ce.case_id = ?
            ORDER BY e.first_seen DESC
            """,
            (case_id,),
        )
        return [dict(r) for r in cur.fetchall()]

    # ------------------------------------------------------------------
    # loads (one row per folder load; the Dashboard shows one load)
    # ------------------------------------------------------------------

    def create_load(
        self,
        folder: str,
        *,
        started_at: str,
        files_found: int = 0,
        emails_new: int = 0,
        emails_duplicate: int = 0,
        files_skipped: int = 0,
        files_failed: int = 0,
        cancelled: bool = False,
    ) -> int:
        """Record one folder load and return its id."""
        cur = self._conn.execute(
            """
            INSERT INTO loads (folder, started_at, finished_at, files_found, emails_new,
                               emails_duplicate, files_skipped, files_failed, cancelled)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (folder, started_at, _now(), files_found, emails_new, emails_duplicate,
             files_skipped, files_failed, int(cancelled)),
        )
        self._auto_commit()
        if cur.lastrowid is None:  # SQLite always sets it after an INSERT; keeps the type exact
            raise RuntimeError("could not record the load")
        return int(cur.lastrowid)

    def add_emails_to_load(self, load_id: int, email_ids: list[int]) -> None:
        """Link mails to a load (idempotent)."""
        self._conn.executemany(
            "INSERT OR IGNORE INTO load_emails (load_id, email_id) VALUES (?, ?)",
            [(load_id, int(e)) for e in email_ids],
        )
        self._auto_commit()

    def get_load(self, load_id: int) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM loads WHERE id = ?", (load_id,)).fetchone()
        return dict(row) if row else None

    def get_loads(self) -> list[dict[str, Any]]:
        """All loads, newest first, with their mail count."""
        cur = self._conn.execute(
            """
            SELECT l.*, (SELECT COUNT(*) FROM load_emails le WHERE le.load_id = l.id) AS email_count
            FROM loads l ORDER BY l.id DESC
            """
        )
        return [dict(r) for r in cur.fetchall()]

    def get_load_email_count(self, load_id: int) -> int:
        cur = self._conn.execute("SELECT COUNT(*) FROM load_emails WHERE load_id = ?", (load_id,))
        return int(cur.fetchone()[0])

    def get_load_email_ids(self, load_id: int) -> list[int]:
        cur = self._conn.execute(
            "SELECT email_id FROM load_emails WHERE load_id = ? ORDER BY email_id", (load_id,))
        return [int(r[0]) for r in cur.fetchall()]

    def get_load_iocs(
        self,
        load_id: int,
        *,
        ioc_type: str = "",
        search: str = "",
        exclude_types: list[str] | None = None,
        exclude_ids: set[int] | list[int] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Indicators found in the mails of one load.

        Each row has ``load_frequency``: in how many mails *of this load* the
        indicator occurs (the stored ``frequency`` counts all stored mails).
        Sorted by ``load_frequency`` (most first), then id.
        """
        where = ["le.load_id = ?"]
        params: list[Any] = [load_id]
        if ioc_type and ioc_type.lower() != "all":
            where.append("i.type = ?")
            params.append(ioc_type.lower())
        elif exclude_types:
            where.append(f"i.type NOT IN ({','.join('?' * len(exclude_types))})")
            params.extend(t.lower() for t in exclude_types)
        if search.strip():
            escaped = search.strip().replace("!", "!!").replace("%", "!%").replace("_", "!_")
            where.append("i.value LIKE ? ESCAPE '!'")
            params.append(f"%{escaped}%")
        if exclude_ids:
            ids = [int(i) for i in exclude_ids]
            where.append(f"i.id NOT IN ({','.join('?' * len(ids))})")
            params.extend(ids)
        sql = f"""
            SELECT i.*, COUNT(DISTINCT ei.email_id) AS load_frequency
            FROM iocs i
            JOIN email_iocs ei ON ei.ioc_id = i.id
            JOIN load_emails le ON le.email_id = ei.email_id
            WHERE {' AND '.join(where)}
            GROUP BY i.id
            ORDER BY load_frequency DESC, i.id ASC
        """
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend([int(limit), int(offset)])
        return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def count_load_iocs(self, load_id: int, exclude_ids: set[int] | list[int] | None = None) -> int:
        """Number of different indicators in a load (ignoring *exclude_ids*)."""
        return len(self.get_load_iocs(load_id, exclude_ids=exclude_ids))

    def get_load_emails(self, load_id: int) -> list[dict[str, Any]]:
        """Full rows of every mail of one load."""
        cur = self._conn.execute(
            """
            SELECT e.* FROM emails e
            JOIN load_emails le ON le.email_id = e.id
            WHERE le.load_id = ?
            ORDER BY e.id
            """,
            (load_id,),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_load_ioc_email_map(self, load_id: int) -> dict[int, list[int]]:
        """``ioc_id -> [email ids]`` for the mails of one load (which mails contain which indicator)."""
        cur = self._conn.execute(
            """
            SELECT DISTINCT ei.ioc_id, ei.email_id
            FROM email_iocs ei
            JOIN load_emails le ON le.email_id = ei.email_id
            WHERE le.load_id = ?
            ORDER BY ei.ioc_id, ei.email_id
            """,
            (load_id,),
        )
        result: dict[int, list[int]] = {}
        for ioc_id, email_id in cur.fetchall():
            result.setdefault(int(ioc_id), []).append(int(email_id))
        return result

    def get_load_emails_for_ioc(self, load_id: int, ioc_id: int) -> list[dict[str, Any]]:
        """Full rows of the mails of one load that contain an indicator (newest first)."""
        cur = self._conn.execute(
            """
            SELECT e.*, GROUP_CONCAT(DISTINCT ei.context) AS ioc_context
            FROM emails e
            JOIN load_emails le ON le.email_id = e.id
            JOIN email_iocs ei ON ei.email_id = e.id
            WHERE le.load_id = ? AND ei.ioc_id = ?
            GROUP BY e.id
            ORDER BY e.id DESC
            """,
            (load_id, ioc_id),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_email_count_for_case(self, case_id: int) -> int:
        """Return count of emails linked to a specific case."""
        cur = self._conn.execute(
            "SELECT COUNT(*) FROM case_emails WHERE case_id = ?",
            (case_id,),
        )
        return cur.fetchone()[0]

    def delete_case(self, case_id: int) -> None:
        """Delete an investigation case and its mail links (the mails stay stored)."""
        self._conn.execute("DELETE FROM case_emails WHERE case_id = ?", (case_id,))
        self._conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        self._auto_commit()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _json_object(text: str | None) -> dict[str, Any]:
    """Parse *text* as a JSON object; ``{}`` if it is empty, invalid or not an object."""
    try:
        value = json.loads(text or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _collapse_iocs(iocs: list[dict[str, Any]]) -> dict[str, str]:
    """Collapse a list of IOC rows into typed comma-separated strings.

    Returns keys: ``ioc_ips``, ``ioc_domains``, ``ioc_urls``,
    ``ioc_emails``, ``ioc_hashes``.
    """
    ips: list[str] = []
    domains: list[str] = []
    urls: list[str] = []
    emails: list[str] = []
    hashes: list[str] = []

    for ioc in iocs:
        ioc_type = ioc.get("type", "")
        value = ioc.get("value", "")
        if ioc_type in ("ipv4", "ipv6"):
            ips.append(value)
        elif ioc_type == "domain":
            domains.append(value)
        elif ioc_type == "url":
            urls.append(value)
        elif ioc_type == "email":
            emails.append(value)
        elif ioc_type.startswith("hash_"):
            hashes.append(value)

    return {
        "ioc_ips":     ", ".join(ips),
        "ioc_domains": ", ".join(domains),
        "ioc_urls":    ", ".join(urls),
        "ioc_emails":  ", ".join(emails),
        "ioc_hashes":  ", ".join(hashes),
    }
