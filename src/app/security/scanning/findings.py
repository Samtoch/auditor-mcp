"""What the content scanner reports: findings, their severity and where they were found."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any


class Category(StrEnum):
    INJECTION = "injection"  # text that tries to instruct the model
    CROSS_TOOL = "cross_tool_reference"  # a definition naming another server's tools
    SENSITIVE_RESOURCE = "sensitive_resource"  # ~/.ssh, .env, agent config files, ...
    SECRET = "secret"  # keys, tokens, passwords
    PERSONAL_DATA = "personal_data"  # emails, card numbers, national insurance numbers
    OBFUSCATION = "obfuscation"  # hidden characters, look-alike letters, encoded text


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"Unknown severity {value!r}; use one of: {names}.") from None

    @property
    def label(self) -> str:
        return self.name.lower()


class Location(StrEnum):
    """Where the scanned text came from. Severity depends on it."""

    DEFINITION = "definition"  # a tool's name, description or schema
    ARGUMENTS = "arguments"  # what the model is sending to a tool
    RESULT = "result"  # what a tool is sending back to the model


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule that matched somewhere in the scanned content.

    Attributes:
        rule_id: Stable identifier of the rule, e.g. ``INJ-002``.
        category: What kind of problem the rule detects.
        severity: Severity after adjusting for the location (and obfuscation).
        location: Definition, arguments or result.
        path: Where inside the content, e.g. ``description``,
            ``input_schema.properties.city.description``, ``arguments.notes``
            or ``content[0].text``.
        evidence: A short excerpt for a human reviewer. Secrets are masked,
            never stored in full.
        title: The rule's one-line description.
        span: Character offsets in the original text, when the match was
            found there. ``None`` for matches found only after normalising or
            decoding, whose offsets don't map back to the original.
        decoded_from: How the matched text was hidden (``base64``,
            ``url-encoding``, ``unicode-tags``, ``normalised``), if it was.
    """

    rule_id: str
    category: Category
    severity: Severity
    location: Location
    path: str
    evidence: str
    title: str
    span: tuple[int, int] | None = None
    decoded_from: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.label,
            "location": self.location.value,
            "path": self.path,
            "evidence": self.evidence,
            "title": self.title,
        }
        if self.decoded_from:
            data["decoded_from"] = self.decoded_from
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            rule_id=data["rule_id"],
            category=Category(data["category"]),
            severity=Severity.parse(data["severity"]),
            location=Location(data["location"]),
            path=data.get("path", ""),
            evidence=data.get("evidence", ""),
            title=data.get("title", ""),
            decoded_from=data.get("decoded_from"),
        )


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Everything one scan found, plus what is needed to reproduce it."""

    location: Location
    findings: tuple[Finding, ...] = ()
    ruleset_version: str = ""
    scanned_chars: int = 0
    truncated: bool = False  # True if some text was over the size limit and not fully scanned
    skipped_content_types: tuple[str, ...] = field(default=())  # e.g. images, which aren't scanned

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    @property
    def rule_ids(self) -> list[str]:
        return sorted({f.rule_id for f in self.findings})

    def at_least(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= severity]

    def of(self, category: Category) -> list[Finding]:
        return [f for f in self.findings if f.category is category]

    def summary(self) -> dict[str, Any]:
        """Compact, log-friendly form of the report."""
        top = self.max_severity
        data: dict[str, Any] = {
            "ruleset_version": self.ruleset_version,
            "finding_count": len(self.findings),
            "max_severity": top.label if top is not None else None,
            "findings": [f.to_dict() for f in self.findings],
            "scanned_chars": self.scanned_chars,
        }
        if self.truncated:
            data["truncated"] = True
        if self.skipped_content_types:
            data["skipped_content_types"] = list(self.skipped_content_types)
        return data
