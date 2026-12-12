"""
core/settings.py
The user's settings (theme, scanning, lookups), kept in one small JSON file.

The file is ``~/.mailintel/settings.json`` (or ``MAILINTEL_SETTINGS``).  API keys
are NOT kept here: they live in the OS keyring (core/enrichment/keys.py).
A missing, unreadable or partly wrong file never stops the program: every value
that is missing or of the wrong kind falls back to its default.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

THEMES = ("dark", "light")

DEFAULTS: dict[str, Any] = {
    "theme": "dark",            # "dark" or "light"
    "scan_subfolders": True,    # also read .eml files in subfolders
    "max_file_mb": 25,          # skip larger .eml files
    "save_scans": True,         # save every scan as two CSV files
    "data_dir": "",             # folder for saved scans ("" = <project>/scan_data)
    "lookup_timeout": 15,       # seconds to wait for an online service
}

# allowed range of the number settings
LIMITS: dict[str, tuple[int, int]] = {"max_file_mb": (1, 500), "lookup_timeout": (5, 120)}


def settings_path() -> Path:
    override = os.environ.get("MAILINTEL_SETTINGS", "").strip()
    return Path(override) if override else Path.home() / ".mailintel" / "settings.json"


#: the rule files that come with the program
_SHIPPED = Path(__file__).resolve().parent.parent / "data"


def user_rule_file(name: str) -> Path:
    """Where the user's own version of a rule file is kept."""
    return settings_path().with_name(name)


def rule_file(name: str) -> Path:
    """The rule file in use: the user's own version if there is one, else the shipped one."""
    own = user_rule_file(name)
    return own if own.is_file() else _SHIPPED / name


def _clean(name: str, value: Any) -> Any:
    """``value`` if it is valid for ``name``, else the default."""
    default = DEFAULTS[name]
    if isinstance(default, bool):
        return value if isinstance(value, bool) else default
    if isinstance(default, int):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return default
        low, high = LIMITS.get(name, (0, 10**9))
        return int(min(max(value, low), high))
    if name == "theme":
        return value if value in THEMES else default
    return value.strip() if isinstance(value, str) else default


def load() -> dict[str, Any]:
    """All settings, defaults filled in."""
    values = dict(DEFAULTS)
    path = settings_path()
    try:
        stored = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (OSError, ValueError) as exc:
        logger.warning("Settings file %s not read: %s", path, exc)
        stored = {}
    if isinstance(stored, dict):
        for name in DEFAULTS:
            if name in stored:
                values[name] = _clean(name, stored[name])
    return values


def get(name: str) -> Any:
    return load()[name]


def save(values: dict[str, Any]) -> dict[str, Any]:
    """Store the known settings in ``values`` (others are kept); returns all settings."""
    merged = load()
    for name, value in values.items():
        if name in DEFAULTS:
            merged[name] = _clean(name, value)
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


def reset() -> dict[str, Any]:
    """Back to the defaults."""
    return save(dict(DEFAULTS))
