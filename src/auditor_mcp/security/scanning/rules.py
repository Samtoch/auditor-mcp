"""Loading the scanning ruleset from TOML."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from auditor_mcp.security.scanning.findings import Category, Location, Severity

DEFAULT_RULES_FILE = "default_rules.toml"


# --- validators: extra checks that cut false positives -----------------------


def luhn_valid(text: str) -> bool:
    """Payment card checksum. Random 16-digit numbers fail it 90% of the time."""
    digits = [int(ch) for ch in text if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def iban_valid(text: str) -> bool:
    """IBAN mod-97 checksum (ISO 13616)."""
    compact = text.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    try:
        number = int("".join(str(int(ch, 36)) for ch in rearranged))
    except ValueError:
        return False
    return number % 97 == 1


VALIDATORS: dict[str, Callable[[str], bool]] = {"luhn": luhn_valid, "iban": iban_valid}


# --- rules ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    category: Category
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    by_location: dict[Location, Severity] = field(default_factory=dict)
    validator: Callable[[str], bool] | None = None

    def severity_at(self, location: Location) -> Severity:
        return self.by_location.get(location, self.severity)

    def accepts(self, matched: str) -> bool:
        return self.validator is None or self.validator(matched)


@dataclass(frozen=True, slots=True)
class Ruleset:
    version: str
    rules: tuple[Rule, ...]
    source: str  # where it was loaded from, for the logs

    def by_id(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)


def load_ruleset(path: Path | None = None) -> Ruleset:
    """Load a ruleset file, or the built-in default when ``path`` is None."""
    if path is None:
        text = resources.files(__package__).joinpath(DEFAULT_RULES_FILE).read_text("utf-8")
        source = f"built-in:{DEFAULT_RULES_FILE}"
    else:
        text = path.read_text(encoding="utf-8")
        source = str(path)
    return parse_ruleset(tomllib.loads(text), source)


def parse_ruleset(data: dict, source: str = "<inline>") -> Ruleset:
    version = str(data.get("version", "")).strip()
    if not version:
        raise ValueError(f"Ruleset {source} needs a 'version'.")

    rules: list[Rule] = []
    seen: set[str] = set()
    for raw in data.get("rule", []):
        rule = _parse_rule(raw, source)
        if rule.id in seen:
            raise ValueError(f"Ruleset {source}: duplicate rule id {rule.id}.")
        seen.add(rule.id)
        rules.append(rule)
    if not rules:
        raise ValueError(f"Ruleset {source} has no rules.")
    return Ruleset(version=version, rules=tuple(rules), source=source)


def _parse_rule(raw: dict, source: str) -> Rule:
    rule_id = str(raw.get("id", "")).strip()
    if not rule_id:
        raise ValueError(f"Ruleset {source}: every rule needs an 'id'.")
    try:
        flags = 0 if raw.get("case_sensitive", False) else re.IGNORECASE
        validator_name = raw.get("validator")
        if validator_name is not None and validator_name not in VALIDATORS:
            raise ValueError(f"unknown validator {validator_name!r}")
        return Rule(
            id=rule_id,
            category=Category(raw["category"]),
            title=str(raw.get("title", rule_id)),
            severity=Severity.parse(raw.get("severity", "medium")),
            pattern=re.compile(raw["pattern"], flags | re.DOTALL),
            by_location={
                Location(loc): Severity.parse(sev)
                for loc, sev in raw.get("by_location", {}).items()
            },
            validator=VALIDATORS[validator_name] if validator_name else None,
        )
    except (KeyError, ValueError, re.error) as exc:
        raise ValueError(f"Ruleset {source}: rule {rule_id} is invalid: {exc}") from exc
