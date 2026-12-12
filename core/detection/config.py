"""
core/detection/config.py
The user's detection settings: which rules run, their options, and custom rules.

Kept in ``detection_rules.json`` beside the settings file (``~/.mailintel/``), so every
user account of the computer has its own.  Only what differs from the default is
stored.  A missing or partly wrong file never stops a scan: what is not usable
falls back to its default.  Rules are data (texts, numbers, fixed comparisons),
never program code.
"""
from __future__ import annotations

import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from core import audit, settings
from core.ioc.normalize import normalize_domain

from .catalog import OTHER_CATEGORY, RULE_BY_KEY, RULES, SEVERITIES, Option
from .matching import NUMBER_OPERATORS, TEXT_OPERATORS, check_value

logger = logging.getLogger(__name__)

SENSITIVITIES = ("Relaxed", "Normal", "Strict")
#: what a whitelist entry does
WHITELIST_POLICIES: dict[str, str] = {
    "trust": "Trust: findings about the indicator are shown as \"whitelisted\" and give no points",
    "label": "Label only: show the mark, but count the findings as usual",
}
MAX_CUSTOM_RULES = 200
MAX_CONDITIONS = 10
MAX_OTHER = 200

#: what a custom rule can look at -> text on the screen
TEXT_TARGETS: dict[str, str] = {
    "url": "Link (URL)",
    "domain": "Domain",
    "ip": "IP address",
    "subject": "Subject",
    "body": "Mail text",
    "from": "Sender (name and address)",
    "reply_to": "Reply-To",
    "to": "Recipient (To, Cc)",
    "attachment_name": "Attachment name",
    "attachment_type": "Attachment type (real content)",
    "file_hash": "File hash",
    "qr": "QR code content",
    "header": "Other header...",
}
NUMBER_TARGETS: dict[str, str] = {
    "link_count": "Number of links",
    "attachment_count": "Number of attachments",
    "attachment_size": "Largest attachment (KB)",
    "recipient_count": "Number of recipients",
}
TARGETS: dict[str, str] = {**TEXT_TARGETS, **NUMBER_TARGETS}


class ConfigError(ValueError):
    """The settings cannot be used; ``problems`` says what to change."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("\n".join(problems))
        self.problems = problems


# ---------------------------------------------------------------------------
# Custom rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Condition:
    target: str
    operator: str
    value: str
    header: str = ""              # name of the header for target "header"

    def problem(self) -> str:
        if self.target not in TARGETS:
            return "Choose what to look at."
        allowed = NUMBER_OPERATORS if self.target in NUMBER_TARGETS else TEXT_OPERATORS
        if self.operator not in allowed:
            return f"\"{TARGETS[self.target]}\" cannot be compared that way."
        if self.target == "header" and not re.fullmatch(r"[A-Za-z0-9\-]{1,80}", self.header):
            return "Enter the name of the header, for example X-Mailer."
        return check_value(self.operator, self.value)

    def text(self) -> str:
        name = f"Header {self.header}" if self.target == "header" else TARGETS.get(self.target, self.target)
        return f"{name} {(TEXT_OPERATORS | NUMBER_OPERATORS).get(self.operator, self.operator)} \"{self.value}\""


@dataclass(frozen=True)
class CustomRule:
    name: str
    conditions: tuple[Condition, ...]
    match_all: bool = True                        # AND, else OR
    description: str = ""
    category: str = OTHER_CATEGORY
    severity: str = "Medium"
    enabled: bool = True
    id: str = field(default_factory=lambda: f"custom_{uuid.uuid4().hex[:12]}")

    def problems(self) -> list[str]:
        out = []
        if not self.name.strip():
            out.append("Give the rule a name.")
        elif len(self.name) > 100:
            out.append("The name is too long (at most 100 characters).")
        if len(self.description) > 500:
            out.append("The description is too long (at most 500 characters).")
        if not self.category.strip() or len(self.category) > 60:
            out.append("Enter a category (at most 60 characters).")
        if self.severity not in SEVERITIES:
            out.append("Choose Low, Medium or High.")
        if not self.conditions:
            out.append("Add at least one condition.")
        if len(self.conditions) > MAX_CONDITIONS:
            out.append(f"A rule can have at most {MAX_CONDITIONS} conditions.")
        for number, condition in enumerate(self.conditions, 1):
            problem = condition.problem()
            if problem:
                out.append(f"Condition {number}: {problem}")
        return out

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "description": self.description, "category": self.category,
                "severity": self.severity, "enabled": self.enabled, "match": "all" if self.match_all else "any",
                "conditions": [{"target": c.target, "operator": c.operator, "value": c.value,
                                **({"header": c.header} if c.header else {})} for c in self.conditions]}


def custom_rule_from(data: Any) -> CustomRule | None:
    """A stored custom rule, or None if it cannot be used."""
    if not isinstance(data, dict) or not isinstance(data.get("conditions"), list):
        return None

    def text(source: dict[str, Any], key: str, default: str = "") -> str:
        value = source.get(key, default)
        return value if isinstance(value, str) else default

    conditions = tuple(Condition(text(c, "target"), text(c, "operator"), text(c, "value"), text(c, "header"))
                       for c in data["conditions"] if isinstance(c, dict))
    rule = CustomRule(name=text(data, "name"), conditions=conditions, match_all=data.get("match") != "any",
                      description=text(data, "description"), category=text(data, "category", "Other"),
                      severity=text(data, "severity", "Medium"), enabled=data.get("enabled") is not False)
    if re.fullmatch(r"custom_[0-9a-f]{12}", text(data, "id")):
        rule = replace(rule, id=data["id"])
    return None if rule.problems() else rule


# ---------------------------------------------------------------------------
# The user's own entries in an option ("Other")
# ---------------------------------------------------------------------------

def clean_other(kind: str, value: str, operator: str = "contains") -> str:
    """The entry in its stored form.  Raises ``ValueError`` with a plain message."""
    text = value.strip()
    if not text:
        raise ValueError("Enter a value first.")
    if len(text) > 300:
        raise ValueError("The value is too long (at most 300 characters).")
    if kind == "pattern":
        problem = check_value(operator, text)
        if problem:
            raise ValueError(problem)
        return text
    text = text.lower()
    if kind == "domain":
        domain = normalize_domain(text)
        if domain is None:
            raise ValueError(f"\"{value.strip()}\" is not a domain. Example: short.example.com")
        return domain
    if kind == "service":
        host, _, path = re.sub(r"^https?://", "", text).partition("/")
        domain = normalize_domain(host)
        if domain is None or any(ch.isspace() for ch in path):
            raise ValueError(f"\"{value.strip()}\" is not a site. Example: files.example.com/raw")
        return f"{domain}/{path}".rstrip("/")
    if kind in ("extension", "ending"):
        text = "." + text.lstrip("*.")
        if not re.fullmatch(r"\.[a-z0-9\-]{1,20}", text):
            raise ValueError(f"\"{value.strip()}\" is not a valid ending. Example: .apk")
        return text
    if kind == "port":
        if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
            raise ValueError("A port is a number from 1 to 65535.")
        return str(int(text))
    if len(text) < 2:
        raise ValueError("Use at least 2 characters, or the rule matches almost every mail.")
    return text


# ---------------------------------------------------------------------------
# Defaults that live in scoring_weights.yaml
# ---------------------------------------------------------------------------

def _file_value(source: str) -> Any:
    section, key = source.split(".")
    return _weights_file().get(section, {}).get(key)


_weights: tuple[tuple[str, float], dict[str, Any]] | None = None


def _weights_file() -> dict[str, Any]:
    """The scoring file, read again only after a change (it is asked for with every mail)."""
    global _weights
    from core.scoring.rules import load_weights_file

    path = settings.rule_file("scoring_weights.yaml")
    try:
        key = (str(path), path.stat().st_mtime)
    except OSError:
        key = (str(path), 0.0)
    if _weights is None or _weights[0] != key:
        _weights = (key, load_weights_file(path))
    return _weights[1]


def option_items(option: Option) -> tuple[tuple[str, str], ...]:
    """The ready-made entries of an option as ``(value, label)``."""
    if option.kind == "items" and option.from_file:
        value = _file_value(option.from_file)
        return tuple((str(v), str(v)) for v in value) if isinstance(value, list) else ()
    return option.items


# ---------------------------------------------------------------------------
# The settings
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ItemChoice:
    """What the user changed in a list: ready-made entries switched off, and own entries."""

    off: frozenset[str] = frozenset()
    other: tuple[str, ...] = ()


@dataclass(frozen=True)
class DetectionConfig:
    """Complete detection settings (only differences from the default are stored)."""

    disabled: frozenset[str] = frozenset()                      # rules switched off
    severities: dict[str, str] = field(default_factory=dict)    # changed severities
    options: dict[str, dict[str, Any]] = field(default_factory=dict)   # rule -> option -> ItemChoice | int | str
    custom: tuple[CustomRule, ...] = ()
    sensitivity: str = "Normal"
    whitelist_policy: str = "trust"
    brands: tuple[str, ...] = ()                                # the user's own protected brands

    # ---------------------------------------------------------------- reading
    def is_on(self, key: str) -> bool:
        """True for an active rule (and for keys that are no detection rule)."""
        return key not in self.disabled

    def severity(self, key: str) -> str:
        return self.severities.get(key) or RULE_BY_KEY[key].severity

    def items(self, rule: str, option: str) -> list[str]:
        """Active entries of a list: ready-made ones still ticked plus the user's own."""
        choice = self.choice_of(rule, option)
        presets = [value for value, _ in option_items(RULE_BY_KEY[rule].option(option)) if value not in choice.off]
        return presets + [v for v in choice.other if v not in presets]

    def choice_of(self, rule: str, option: str) -> ItemChoice:
        value = self.options.get(rule, {}).get(option)
        return value if isinstance(value, ItemChoice) else ItemChoice()

    def number(self, rule: str, option: str) -> int:
        value = self.options.get(rule, {}).get(option)
        return value if isinstance(value, int) else self.default_number(rule, option)

    def default_number(self, rule: str, option: str) -> int:
        opt = RULE_BY_KEY[rule].option(option)
        if opt.from_file:
            value = _file_value(opt.from_file)
            if isinstance(value, int) and not isinstance(value, bool):
                return min(max(value, opt.low), opt.high)
            return {"distance": 2, "days": 90}.get(option, opt.low)
        return opt.default[SENSITIVITIES.index(self.sensitivity)]

    def choice(self, rule: str, option: str) -> str:
        value = self.options.get(rule, {}).get(option)
        return value if isinstance(value, str) else RULE_BY_KEY[rule].option(option).items[0][0]

    # ---------------------------------------------------------------- checking
    def problems(self) -> list[str]:
        """What is wrong, in plain words (empty = fine)."""
        out: list[str] = []
        if self.sensitivity not in SENSITIVITIES:
            out.append("Choose Relaxed, Normal or Strict.")
        if self.whitelist_policy not in WHITELIST_POLICIES:
            out.append("Choose what a whitelist entry does.")
        out += [f"{b} is not a valid brand domain." for b in self.brands if normalize_domain(b) != b]
        for key, severity in self.severities.items():
            if key in RULE_BY_KEY and severity not in SEVERITIES:
                out.append(f"{RULE_BY_KEY[key].name}: choose Low, Medium or High.")
        for key, options in self.options.items():
            rule = RULE_BY_KEY.get(key)
            for name, value in options.items() if rule else ():
                assert rule is not None
                option = next((o for o in rule.options if o.key == name), None)
                problem = self._option_problem(key, option, value) if option else ""
                if problem:
                    out.append(f"{rule.name}: {problem}")
        if len(self.custom) > MAX_CUSTOM_RULES:
            out.append(f"At most {MAX_CUSTOM_RULES} custom rules.")
        names = [r.name.strip().lower() for r in self.custom]
        out += [f"Two custom rules have the name \"{n}\"." for n in sorted({n for n in names if names.count(n) > 1})]
        for custom in self.custom:
            out += [f"{custom.name or 'Custom rule'}: {p}" for p in custom.problems()]
        return out

    def _option_problem(self, rule: str, option: Option, value: Any) -> str:
        if option.kind == "number":
            if isinstance(value, bool) or not isinstance(value, int) or not option.low <= value <= option.high:
                return f"{option.name} must be a number from {option.low} to {option.high}."
            return ""
        if option.kind == "choice":
            return "" if value in dict(option.items) else f"{option.name}: choose one of the entries."
        if not isinstance(value, ItemChoice):
            return f"{option.name} is not a list."
        if value.other and not option.other:
            return f"{option.name} cannot have own entries."
        if len(value.other) > MAX_OTHER:
            return f"{option.name}: at most {MAX_OTHER} own entries."
        operator = self.choice(rule, "other_match") if option.other == "pattern" and \
            any(o.key == "other_match" for o in RULE_BY_KEY[rule].options) else "contains"
        for entry in value.other:
            try:
                clean_other(option.other, entry, operator)
            except ValueError as exc:
                return f"\"{entry}\": {exc}"
        return ""

    # ---------------------------------------------------------------- storing
    def to_dict(self) -> dict[str, Any]:
        rules: dict[str, Any] = {}
        for rule in RULES:
            row: dict[str, Any] = {}
            if rule.key in self.disabled:
                row["enabled"] = False
            if self.severities.get(rule.key, rule.severity) != rule.severity:
                row["severity"] = self.severities[rule.key]
            options = {}
            for name, value in self.options.get(rule.key, {}).items():
                if isinstance(value, ItemChoice):
                    if value != ItemChoice():
                        options[name] = {"off": sorted(value.off), "other": list(value.other)}
                else:
                    options[name] = value
            if options:
                row["options"] = options
            if row:
                rules[rule.key] = row
        return {"version": 1, "sensitivity": self.sensitivity, "whitelist_policy": self.whitelist_policy,
                "brands": list(self.brands), "rules": rules, "custom": [c.to_dict() for c in self.custom]}


def config_from(stored: Any) -> DetectionConfig:
    """Settings from their stored form; unusable parts become the default."""
    if not isinstance(stored, dict):
        return DetectionConfig()
    disabled, severities, options = set(), {}, {}
    rows = stored.get("rules")
    for key, row in rows.items() if isinstance(rows, dict) else ():
        rule = RULE_BY_KEY.get(key)
        if rule is None or not isinstance(row, dict):
            continue
        if row.get("enabled") is False:
            disabled.add(key)
        if row.get("severity") in SEVERITIES:
            severities[key] = row["severity"]
        values: dict[str, Any] = {}
        stored_options = row.get("options")
        given: dict[str, Any] = stored_options if isinstance(stored_options, dict) else {}
        for option in sorted(rule.options, key=lambda o: o.kind != "choice"):      # "other_match" is needed first
            if option.key not in given:
                continue
            value = given[option.key]
            if option.kind == "items":
                if not isinstance(value, dict):
                    continue
                off, other = value.get("off"), value.get("other")
                value = ItemChoice(frozenset(v for v in off if isinstance(v, str)) if isinstance(off, list)
                                   else frozenset(), ())
                for entry in other if isinstance(other, list) else ():
                    trial = replace(value, other=(*value.other, entry)) if isinstance(entry, str) else value
                    if not DetectionConfig(options={key: values})._option_problem(key, option, trial):
                        value = trial
            elif DetectionConfig()._option_problem(key, option, value):
                continue
            values[option.key] = value
        if values:
            options[key] = values
    custom: list[CustomRule] = []
    entries = stored.get("custom")
    for data in entries[:MAX_CUSTOM_RULES] if isinstance(entries, list) else ():
        made = custom_rule_from(data)
        if made is None:
            logger.warning("A custom rule was left out because it is not valid: %s", str(data)[:200])
        elif made.name.lower() not in {c.name.lower() for c in custom}:
            custom.append(made)
    brands = stored.get("brands")
    sensitivity, policy = stored.get("sensitivity"), stored.get("whitelist_policy")
    return DetectionConfig(
        disabled=frozenset(disabled), severities=severities, options=options, custom=tuple(custom),
        sensitivity=sensitivity if sensitivity in SENSITIVITIES else "Normal",
        whitelist_policy=policy if policy in WHITELIST_POLICIES else "trust",
        brands=tuple(b for b in brands if isinstance(b, str) and normalize_domain(b) == b)
        if isinstance(brands, list) else ())


def config_path() -> Path:
    return settings.settings_path().with_name("detection_rules.json")


def load_config() -> DetectionConfig:
    """The user's detection settings (defaults when there are none)."""
    path = config_path()
    try:
        return config_from(json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {})
    except (OSError, ValueError, yaml.YAMLError) as exc:
        logger.warning("Detection settings %s not read: %s", path, exc)
        return DetectionConfig()


def _changes(old: DetectionConfig, new: DetectionConfig) -> list[str]:
    """What was changed, one line each, for the history."""
    before, after = old.to_dict(), new.to_dict()
    out = []
    for key in ("sensitivity", "whitelist_policy", "brands"):
        if before[key] != after[key]:
            out.append(f"{key.replace('_', ' ')}: {before[key] or '-'} -> {after[key] or '-'}")
    for rule in RULES:
        a, b = before["rules"].get(rule.key, {}), after["rules"].get(rule.key, {})
        if a.get("enabled", True) != b.get("enabled", True):
            out.append(f"rule \"{rule.name}\" switched {'on' if b.get('enabled', True) else 'OFF'}")
        if a.get("severity") != b.get("severity"):
            out.append(f"rule \"{rule.name}\": severity {old.severity(rule.key)} -> {new.severity(rule.key)}")
        if a.get("options") != b.get("options"):
            out.append(f"rule \"{rule.name}\": options changed")
    a, b = {c["id"]: c for c in before["custom"]}, {c["id"]: c for c in after["custom"]}
    out += [f"custom rule \"{b[i]['name']}\" added" for i in b.keys() - a.keys()]
    out += [f"custom rule \"{a[i]['name']}\" deleted" for i in a.keys() - b.keys()]
    for i in a.keys() & b.keys():
        if a[i] != b[i]:
            only_switch = {**a[i], "enabled": b[i]["enabled"]} == b[i]
            what = f"switched {'on' if b[i]['enabled'] else 'OFF'}" if only_switch else "changed"
            out.append(f"custom rule \"{b[i]['name']}\" {what}")
    return out


def save_config(config: DetectionConfig) -> None:
    """Store the settings.  Raises :class:`ConfigError` if they cannot be used."""
    problems = config.problems()
    if problems:
        raise ConfigError(problems)
    old = load_config()
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(config.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    for line in _changes(old, config):
        audit.record("Detection rules", line)


def reset_config() -> DetectionConfig:
    """Back to the default rules and options; custom rules and own brands are kept."""
    old = load_config()
    fresh = DetectionConfig(custom=old.custom, brands=old.brands)
    save_config(fresh)
    return fresh
