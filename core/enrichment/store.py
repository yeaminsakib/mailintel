"""
core/enrichment/store.py
Results of IP lookups, kept in one CSV file so the same IP is not asked twice.

File: ``<data folder>/lookups/ip_lookups.csv`` (beside the saved scans), one row per
IP address and service.  The first columns are for reading (location, network, what
the service says); ``result_json`` holds the result itself, without the long lists
nobody needs (the answer of every single antivirus engine, the text of every report).

Only successful lookups are kept, so a missing API key or a network error is tried
again.  A row stays until the user asks online again; ``looked_up_at`` shows its age.

The file may be opened or deleted at any time.  If it cannot be written (Excel locks an
open file) the new rows wait in memory and are written with the next lookup.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import logging
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from core.scan_csv import _cell, _rows, data_dir

from .models import EnrichmentResult

logger = logging.getLogger(__name__)

COLUMNS = ["ip", "type", "service", "looked_up_at", "verdict", "score", "location", "network", "details", "result_json"]
IP_TYPES = ("ipv4", "ipv6")
#: long lists inside an answer that no page and no score uses
_NOT_KEPT = (("data", "attributes", "last_analysis_results"), ("pulse_info", "pulses"), ("data", "reports"))

Key = tuple[str, str]                        # (ip, service)


def store_path(folder: Path | str | None = None) -> Path:
    return (Path(folder) if folder else data_dir()) / "lookups" / "ip_lookups.csv"


def _ip(value: str) -> str:
    """One spelling per address."""
    try:
        return ipaddress.ip_address(value.strip().strip("[]")).compressed
    except ValueError:
        return ""


def _without_long_lists(raw: dict[str, Any]) -> dict[str, Any]:
    kept = dict(raw)
    for path in _NOT_KEPT:
        part = kept
        for name in path[:-1]:
            if not isinstance(part.get(name), dict):
                break
            part[name] = dict(part[name])            # never change the caller's answer
            part = part[name]
        else:
            part.pop(path[-1], None)
    return kept


class LookupStore:
    """The saved lookups.  Safe to use from the window and from a worker thread."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.problem = ""                             # why the last write failed, in plain words
        self._lock = threading.RLock()
        self._rows: dict[Key, dict[str, str]] = {}
        self._waiting: dict[Key, dict[str, str]] = {}  # not written yet
        self._seen: tuple[int, int] | None = None     # state of the file when it was read

    # ------------------------------------------------------------------ reading
    def _state(self) -> tuple[int, int] | None:
        try:
            info = self.path.stat()
        except OSError:
            return None
        return info.st_mtime_ns, info.st_size

    def _refresh(self) -> None:
        """Read the file again if it was changed (or deleted) outside."""
        state = self._state()
        if state == self._seen:
            return
        rows: dict[Key, dict[str, str]] = {}
        if state is not None:
            try:
                for row in _rows(self.path):
                    ip = _ip(row.get("ip", ""))
                    if ip and row.get("service"):
                        rows[ip, row["service"]] = {c: row.get(c, "") for c in COLUMNS} | {"ip": ip}
            except (OSError, ValueError, csv.Error) as exc:
                logger.warning("Saved IP lookups %s not read: %s", self.path, exc)
                return                                # try again next time, keep what is known
        self._rows, self._seen = rows, state

    def get(self, ip: str, service: str) -> EnrichmentResult | None:
        """The saved result of one service for an IP, or ``None``."""
        with self._lock:
            self._refresh()
            key = (_ip(ip), service)
            row = self._waiting.get(key) or self._rows.get(key)
        if row is None:
            return None
        try:
            stored = json.loads(row["result_json"])
            score = float(row["score"]) if row["score"] else None
        except ValueError:
            return None                               # damaged row: ask online again
        if not isinstance(stored, dict) or not isinstance(stored.get("raw"), dict):
            return None
        return EnrichmentResult(provider=service, ioc_type=row["type"], ioc_value=ip, verdict=row["verdict"] or "unknown",
                                score=score, tags=[str(t) for t in stored.get("tags") or []], raw=stored["raw"],
                                cached=True, looked_up_at=row["looked_up_at"])

    def all_for(self, ip: str) -> dict[str, EnrichmentResult]:
        """``service -> result`` of everything saved about an IP."""
        with self._lock:
            self._refresh()
            address = _ip(ip)
            services = [s for a, s in {**self._rows, **self._waiting} if a == address] if address else []
        found = {service: self.get(ip, service) for service in services}
        return {service: result for service, result in found.items() if result is not None}

    # ------------------------------------------------------------------ writing
    def put(self, result: EnrichmentResult) -> None:
        """Keep a successful lookup of an IP; it replaces the older one of the same service."""
        from core.ipintel import summarize  # (imports the scan modules)

        ip = _ip(result.ioc_value)
        if not result.success or not ip:
            return
        info = summarize({result.provider: result})
        raw = {k: v for k, v in _without_long_lists(result.raw).items() if not k.startswith("_")}
        row = {"ip": ip, "type": result.ioc_type, "service": result.provider,
               "looked_up_at": result.looked_up_at or datetime.now().isoformat(timespec="seconds"),
               "verdict": result.verdict, "score": "" if result.score is None else str(result.score),
               "location": info.location, "network": info.network,
               "details": info.abuse or info.virustotal or info.shodan or ", ".join(result.tags[:8]),
               "result_json": json.dumps({"tags": result.tags, "raw": raw}, ensure_ascii=False)}
        with self._lock:
            self._waiting[ip, result.provider] = row
            self.flush()

    def flush(self) -> bool:
        """Write the waiting rows.  ``False`` (and :attr:`problem`) if the file cannot be written."""
        with self._lock:
            if not self._waiting:
                return True
            self._refresh()
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if self._rows and not self._rows.keys() & self._waiting.keys():
                    with self.path.open("a", encoding="utf-8", newline="") as fh:
                        self._write(fh, self._waiting)
                else:                                 # new file, or rows to replace
                    if not self._rows and self.path.is_file():       # nothing readable in it: never throw it away
                        os.replace(self.path, self.path.with_name("ip_lookups.old.csv"))
                    tmp = self.path.with_suffix(".tmp")
                    with tmp.open("w", encoding="utf-8-sig", newline="") as fh:
                        csv.writer(fh).writerow(COLUMNS)
                        self._write(fh, {**self._rows, **self._waiting})
                    os.replace(tmp, self.path)
            except OSError as exc:
                self.problem = f"{self.path.name} could not be written. Close it if it is open in Excel."
                logger.warning("Saved IP lookups %s not written: %s", self.path, exc)
                return False
            self._rows.update(self._waiting)
            self._waiting.clear()
            self._seen = self._state()
            self.problem = ""
            return True

    @staticmethod
    def _write(fh: Any, rows: dict[Key, dict[str, str]]) -> None:
        csv.writer(fh).writerows([_cell(row[c]) for c in COLUMNS] for row in rows.values())


_stores: dict[Path, LookupStore] = {}
_stores_lock = threading.Lock()


def lookup_store(folder: Path | str | None = None) -> LookupStore:
    """The store of the data folder (one object per file, so waiting rows are not lost)."""
    path = store_path(folder)
    with _stores_lock:
        return _stores.setdefault(path, LookupStore(path))
