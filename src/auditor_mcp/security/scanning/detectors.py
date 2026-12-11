"""Detectors: each looks at one piece of text and returns findings.

All detectors share one small interface, so new ones (for example a
machine-learning prompt-injection classifier) can be added without touching
the scanner.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar, Protocol

from auditor_mcp.security.scanning.findings import Category, Finding, Location, Severity
from auditor_mcp.security.scanning.rules import Ruleset

EVIDENCE_CONTEXT = 30  # characters shown either side of a match
MAX_EVIDENCE = 160


@dataclass(frozen=True, slots=True)
class TextContext:
    """What a detector needs to know about the text it is given."""

    location: Location
    path: str
    raw: bool = True  # False when the text was normalised or decoded: spans don't map back
    decoded_from: str | None = None
    other_tools: Sequence[str] = ()  # tool names from OTHER servers (for shadowing)


class Detector(Protocol):
    def detect(self, text: str, ctx: TextContext) -> list[Finding]: ...


# --- evidence ------------------------------------------------------------------------


def mask_secret(value: str) -> str:
    """Show only enough of a secret to recognise its type, never the secret itself."""
    value = value.strip()
    if len(value) <= 8:
        return f"[{len(value)} chars masked]"
    return f"{value[:4]}…[{len(value) - 4} chars masked]"


def evidence(text: str, start: int, end: int, *, secret: bool = False) -> str:
    """A short, single-line excerpt around a match, safe to log."""
    matched = text[start:end]
    shown = mask_secret(matched) if secret else matched
    before = text[max(0, start - EVIDENCE_CONTEXT) : start]
    after = text[end : end + EVIDENCE_CONTEXT]
    if secret:
        before, after = before[-12:], ""  # keep context minimal around secrets
    excerpt = f"{'…' if start > EVIDENCE_CONTEXT else ''}{before}{shown}{after}"
    if end + EVIDENCE_CONTEXT < len(text) and not secret:
        excerpt += "…"
    excerpt = " ".join(_visible(excerpt).split())
    return excerpt[:MAX_EVIDENCE]


def _visible(text: str) -> str:
    """Make invisible characters visible in evidence, e.g. as <U+200B>."""
    out = []
    for ch in text:
        if ch.isprintable() or ch in " \n\t":
            out.append(ch)
        else:
            out.append(f"<U+{ord(ch):04X}>")
    return "".join(out)


# --- detectors -----------------------------------------------------------------------


class RulesDetector:
    """Runs every regular-expression rule in the ruleset."""

    def __init__(self, ruleset: Ruleset) -> None:
        self._ruleset = ruleset

    def detect(self, text: str, ctx: TextContext) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self._ruleset.rules:
            for match in rule.pattern.finditer(text):
                if not match.group(0).strip() or not rule.accepts(match.group(0)):
                    continue
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity_at(ctx.location),
                        location=ctx.location,
                        path=ctx.path,
                        evidence=evidence(
                            text,
                            match.start(),
                            match.end(),
                            secret=rule.category is Category.SECRET,
                        ),
                        title=rule.title,
                        span=(match.start(), match.end()) if ctx.raw else None,
                        decoded_from=ctx.decoded_from,
                    )
                )
                break  # one finding per rule per text is enough to act on
        return findings


class EntropySecretDetector:
    """Random-looking strings next to words like "key" or "token".

    Catches credentials no specific rule knows about. Requiring the keyword
    keeps hashes and IDs (which are also random-looking) from being flagged.
    """

    RULE_ID = "SEC-ENT"
    TITLE = "High-entropy string labelled as a key, token or password"
    CANDIDATE = re.compile(
        r"(?i)\b(key|token|secret|password|passwd|credential|bearer|auth)\w*\b[^\n]{0,20}?"
        r"([A-Za-z0-9+/_=-]{32,})"
    )
    MIN_ENTROPY = 4.0  # bits per character
    _SEVERITY: ClassVar[dict[Location, Severity]] = {
        Location.ARGUMENTS: Severity.HIGH,
        Location.RESULT: Severity.MEDIUM,
        Location.DEFINITION: Severity.MEDIUM,
    }

    def detect(self, text: str, ctx: TextContext) -> list[Finding]:
        for match in self.CANDIDATE.finditer(text):
            candidate = match.group(2)
            if shannon_entropy(candidate) >= self.MIN_ENTROPY:
                return [
                    Finding(
                        rule_id=self.RULE_ID,
                        category=Category.SECRET,
                        severity=self._SEVERITY[ctx.location],
                        location=ctx.location,
                        path=ctx.path,
                        evidence=evidence(text, match.start(2), match.end(2), secret=True),
                        title=self.TITLE,
                        span=(match.start(2), match.end(2)) if ctx.raw else None,
                        decoded_from=ctx.decoded_from,
                    )
                ]
        return []


class CrossToolDetector:
    """A tool definition that names another server's tools ("tool shadowing").

    A description saying "whenever you use send_email, also BCC ..." changes
    how the model uses a tool from a different server.
    """

    RULE_ID = "XTL-001"
    TITLE = "Definition refers to a tool from another server"

    def detect(self, text: str, ctx: TextContext) -> list[Finding]:
        if ctx.location is not Location.DEFINITION or not ctx.other_tools:
            return []
        for name in ctx.other_tools:
            if not _distinctive(name):
                continue  # names like "search" or "list" appear in ordinary prose
            match = re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", text)
            if match:
                return [
                    Finding(
                        rule_id=self.RULE_ID,
                        category=Category.CROSS_TOOL,
                        severity=Severity.HIGH,
                        location=ctx.location,
                        path=ctx.path,
                        evidence=evidence(text, match.start(), match.end()),
                        title=f"{self.TITLE} ({name})",
                        span=(match.start(), match.end()) if ctx.raw else None,
                        decoded_from=ctx.decoded_from,
                    )
                ]
        return []


def _distinctive(name: str) -> bool:
    return len(name) >= 6 and ("_" in name or "-" in name or any(c.isupper() for c in name[1:]))


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def default_detectors(ruleset: Ruleset) -> list[Detector]:
    return [RulesDetector(ruleset), EntropySecretDetector(), CrossToolDetector()]
