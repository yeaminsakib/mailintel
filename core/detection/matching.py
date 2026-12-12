"""
core/detection/matching.py
The comparisons a user can choose for a pattern or a custom rule.

Only these fixed comparisons exist: a rule is data, never program code.
"""
from __future__ import annotations

import re
from functools import lru_cache

from .safe_regex import PatternError, SafeRegex

#: operator -> text on the screen
TEXT_OPERATORS: dict[str, str] = {
    "contains": "contains",
    "not_contains": "does not contain",
    "equals": "is exactly",
    "starts_with": "starts with",
    "ends_with": "ends with",
    "wildcard": "matches pattern (* and ?)",
    "regex": "matches regular expression",
}
NUMBER_OPERATORS: dict[str, str] = {
    "at_least": "is at least",
    "at_most": "is at most",
    "number_equals": "is exactly (number)",
}
OPERATORS: dict[str, str] = {**TEXT_OPERATORS, **NUMBER_OPERATORS}

MAX_VALUE_CHARS = 300


@lru_cache(maxsize=512)
def compiled(pattern: str) -> SafeRegex:
    """The compiled pattern (kept, because a scan uses it for every mail)."""
    return SafeRegex(pattern)


def _wildcard(value: str) -> str:
    """``*.zip`` -> a regular expression for the whole value."""
    return "^" + "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in value) + "$"


def check_value(operator: str, value: str) -> str:
    """Why *value* cannot be used with *operator*, or ``""``."""
    if operator not in OPERATORS:
        return f"Unknown comparison: {operator}."
    if not value.strip():
        return "Enter a value to compare with."
    if len(value) > MAX_VALUE_CHARS:
        return f"The value is too long (at most {MAX_VALUE_CHARS} characters)."
    if operator in NUMBER_OPERATORS:
        return "" if re.fullmatch(r"[0-9]{1,9}", value.strip()) else "Enter a whole number, for example 3."
    if operator in ("regex", "wildcard"):
        if operator == "wildcard" and not value.strip("*? "):
            return "The pattern needs at least one character besides * and ?."
        try:
            compiled(value if operator == "regex" else _wildcard(value.strip()))
        except PatternError as exc:
            return str(exc)
    return ""


def matches(operator: str, value: str, text: str) -> bool:
    """Compare one text with a value (capital and small letters are the same)."""
    if operator == "regex":
        return compiled(value).search(text)
    if operator == "wildcard":
        return compiled(_wildcard(value.strip())).search(text)
    wanted, given = value.strip().lower(), text.lower()
    if operator == "contains":
        return wanted in given
    if operator == "equals":
        return wanted == given.strip()
    if operator == "starts_with":
        return given.lstrip().startswith(wanted)
    if operator == "ends_with":
        return given.rstrip().endswith(wanted)
    raise ValueError(f"not a text comparison: {operator}")


def number_matches(operator: str, value: str, number: int) -> bool:
    wanted = int(value)
    if operator == "at_least":
        return number >= wanted
    if operator == "at_most":
        return number <= wanted
    return number == wanted
