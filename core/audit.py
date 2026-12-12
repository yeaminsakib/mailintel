"""
core/audit.py
History of changes to security settings (rules, whitelist, blacklist, scoring).

One JSON line per change in ``audit_log.jsonl`` beside the settings file: when, which
user account, what.  Lines are only ever added; at about 2 MB the file is renamed
to ``audit_log.old.jsonl`` and a new one starts.
"""
from __future__ import annotations

import getpass
import json
import logging
import os
from datetime import datetime
from pathlib import Path

from core import settings

logger = logging.getLogger(__name__)

MAX_BYTES = 2_000_000


def audit_path() -> Path:
    return settings.settings_path().with_name("audit_log.jsonl")


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no user name on this system
        return "unknown"


def record(area: str, change: str) -> None:
    """Add one line.  A problem with the log never stops the change itself."""
    path = audit_path()
    line = json.dumps({"time": datetime.now().astimezone().isoformat(timespec="seconds"), "user": _user(),
                       "area": area, "change": change}, ensure_ascii=False)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file() and path.stat().st_size > MAX_BYTES:
            os.replace(path, path.with_name("audit_log.old.jsonl"))
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError as exc:
        logger.warning("History %s not written: %s", path, exc)


def read(limit: int = 300) -> list[dict[str, str]]:
    """The latest changes, newest first."""
    try:
        lines = audit_path().read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError):
        return []
    out = []
    for line in reversed(lines[-limit:]):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append({key: str(row.get(key, "")) for key in ("time", "user", "area", "change")})
    return out
