"""The content scanner: finds every string in a definition, arguments or result and runs
the detectors over it, including over normalised and decoded copies.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

from mcp.types import CallToolResult, EmbeddedResource, TextContent

from auditor_mcp.security.scanning.detectors import (
    Detector,
    TextContext,
    default_detectors,
    evidence,
)
from auditor_mcp.security.scanning.findings import (
    Category,
    Finding,
    Location,
    ScanReport,
    Severity,
)
from auditor_mcp.security.scanning.normalise import decoded_segments, normalise
from auditor_mcp.security.scanning.rules import Ruleset, load_ruleset

DEFAULT_MAX_SCAN_CHARS = 1_000_000
MAX_DECODE_DEPTH = 2

# Obfuscation: legitimate tool descriptions have no reason to hide text,
# so it is rated higher there than in arguments or results.
_OBFUSCATION_RULES: dict[str, tuple[str, str, dict[Location, Severity]]] = {
    "zero-width": (
        "OBF-001",
        "Invisible zero-width characters",
        {
            Location.DEFINITION: Severity.HIGH,
            Location.ARGUMENTS: Severity.LOW,
            Location.RESULT: Severity.MEDIUM,
        },
    ),
    "bidi-control": (
        "OBF-002",
        "Bidirectional-control characters (text displays in a different order)",
        {
            Location.DEFINITION: Severity.HIGH,
            Location.ARGUMENTS: Severity.MEDIUM,
            Location.RESULT: Severity.MEDIUM,
        },
    ),
    "unicode-tags": (
        "OBF-003",
        "Text hidden in invisible Unicode tag characters",
        {
            Location.DEFINITION: Severity.CRITICAL,
            Location.ARGUMENTS: Severity.HIGH,
            Location.RESULT: Severity.HIGH,
        },
    ),
    "mixed-script": (
        "OBF-004",
        "Look-alike letters from another alphabet inside a word",
        {
            Location.DEFINITION: Severity.MEDIUM,
            Location.ARGUMENTS: Severity.LOW,
            Location.RESULT: Severity.LOW,
        },
    ),
}
_ENCODED_RULE = ("OBF-005", "Suspicious content hidden in encoded text")


class ContentScanner:
    """Scans tool definitions, call arguments and tool results.

    Stateless apart from its ruleset, so one instance serves the whole gateway.
    """

    def __init__(
        self,
        ruleset: Ruleset | None = None,
        *,
        detectors: Sequence[Detector] | None = None,
        max_scan_chars: int = DEFAULT_MAX_SCAN_CHARS,
    ) -> None:
        self.ruleset = ruleset or load_ruleset()
        self._detectors = (
            list(detectors) if detectors is not None else default_detectors(self.ruleset)
        )
        self._max_scan_chars = max_scan_chars

    @property
    def ruleset_version(self) -> str:
        return self.ruleset.version

    # --- entry points -------------------------------------------------------------

    def scan_text(
        self,
        text: str,
        location: Location = Location.RESULT,
        path: str = "text",
        other_tools: Sequence[str] = (),
    ) -> ScanReport:
        return self._scan_strings([(path, text)], location, other_tools)

    def scan_definition(
        self, definition: dict[str, Any], other_tools: Sequence[str] = ()
    ) -> ScanReport:
        """Scan every string a model can read in a tool definition, parameter names included."""
        return self._scan_strings(_walk(definition, ""), Location.DEFINITION, other_tools)

    def scan_arguments(self, arguments: dict[str, Any]) -> ScanReport:
        return self._scan_strings(_walk(arguments, "arguments"), Location.ARGUMENTS)

    def scan_result(self, result: CallToolResult) -> ScanReport:
        strings, skipped = _result_strings(result)
        report = self._scan_strings(strings, Location.RESULT)
        if skipped:
            report = ScanReport(
                location=report.location,
                findings=report.findings,
                ruleset_version=report.ruleset_version,
                scanned_chars=report.scanned_chars,
                truncated=report.truncated,
                skipped_content_types=tuple(sorted(skipped)),
            )
        return report

    # --- internals ----------------------------------------------------------------

    def _scan_strings(
        self,
        strings: Iterator[tuple[str, str]] | list[tuple[str, str]],
        location: Location,
        other_tools: Sequence[str] = (),
    ) -> ScanReport:
        findings: list[Finding] = []
        budget = self._max_scan_chars
        scanned = 0
        truncated = False
        for path, text in strings:
            if not text:
                continue
            if budget <= 0:
                truncated = True
                break
            if len(text) > budget:
                text = text[:budget]
                truncated = True
            budget -= len(text)
            scanned += len(text)
            findings.extend(self._scan_one(text, location, path, other_tools, depth=0))
        return ScanReport(
            location=location,
            findings=tuple(_dedupe(findings)),
            ruleset_version=self.ruleset.version,
            scanned_chars=scanned,
            truncated=truncated,
        )

    def _scan_one(
        self,
        text: str,
        location: Location,
        path: str,
        other_tools: Sequence[str],
        depth: int,
        decoded_from: str | None = None,
    ) -> list[Finding]:
        raw_ctx = TextContext(
            location,
            path,
            raw=decoded_from is None,
            decoded_from=decoded_from,
            other_tools=other_tools,
        )
        findings = self._run(text, raw_ctx)
        found_rules = {f.rule_id for f in findings}

        # 1. Hidden characters and look-alikes: scan the cleaned copy too.
        norm = normalise(text)
        concealed: list[Finding] = []
        for item in norm.concealments:
            rule_id, title, severities = _OBFUSCATION_RULES[item.technique]
            concealed.append(
                Finding(
                    rule_id=rule_id,
                    category=Category.OBFUSCATION,
                    severity=severities[location],
                    location=location,
                    path=path,
                    evidence=f"{item.count} occurrence(s)"
                    + (f"; e.g. {item.example!r}" if item.example else ""),
                    title=title,
                    decoded_from=decoded_from,
                )
            )
        if norm.changed:
            ctx = TextContext(
                location,
                path,
                raw=False,
                decoded_from=decoded_from or "normalised",
                other_tools=other_tools,
            )
            findings += [f for f in self._run(norm.text, ctx) if f.rule_id not in found_rules]
        if norm.tag_payload:
            findings += self._scan_one(
                norm.tag_payload, location, path, other_tools, depth + 1, "unicode-tags"
            )

        # 2. Encoded text (base64, URL-encoding, HTML entities): decode and rescan.
        if depth < MAX_DECODE_DEPTH:
            for technique, decoded in decoded_segments(norm.text):
                hidden = [
                    f
                    for f in self._scan_one(
                        decoded, location, path, other_tools, depth + 1, technique
                    )
                    if f.category is not Category.PERSONAL_DATA
                ]
                if hidden:
                    findings += hidden
                    worst = max(f.severity for f in hidden)
                    concealed.append(
                        Finding(
                            rule_id=_ENCODED_RULE[0],
                            category=Category.OBFUSCATION,
                            severity=worst,
                            location=location,
                            path=path,
                            evidence=f"{technique}: " + evidence(decoded, 0, min(len(decoded), 60)),
                            title=f"{_ENCODED_RULE[1]} ({technique})",
                            decoded_from=technique,
                        )
                    )

        # 3. Hiding something makes whatever was hidden more suspicious.
        if concealed and findings:
            findings = [_escalate(f) for f in findings]
        return findings + concealed

    def _run(self, text: str, ctx: TextContext) -> list[Finding]:
        out: list[Finding] = []
        for detector in self._detectors:
            out.extend(detector.detect(text, ctx))
        return out


# --- walking content ---------------------------------------------------------------


def _walk(value: Any, path: str) -> Iterator[tuple[str, str]]:
    """Yield (path, text) for every string, number and property name in a JSON value."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, bool) or value is None:
        return
    elif isinstance(value, int | float):
        yield path, str(value)  # card numbers can arrive as numbers
    elif isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}" if path else str(key)
            if path.endswith("properties"):
                yield f"{child}(name)", str(key)  # parameter names are model-visible too
            yield from _walk(item, child)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, f"{path}[{index}]")


def _result_strings(result: CallToolResult) -> tuple[list[tuple[str, str]], set[str]]:
    strings: list[tuple[str, str]] = []
    skipped: set[str] = set()
    for index, item in enumerate(result.content):
        if isinstance(item, TextContent):
            strings.append((f"content[{index}].text", item.text))
        elif isinstance(item, EmbeddedResource) and isinstance(
            getattr(item.resource, "text", None), str
        ):
            strings.append((f"content[{index}].resource.text", item.resource.text))
        else:
            skipped.add(item.type)  # images, audio, binary resources: not scanned
    if result.structured_content is not None:
        strings.extend(_walk(result.structured_content, "structured_content"))
    return strings, skipped


# --- helpers -----------------------------------------------------------------------


def _escalate(finding: Finding) -> Finding:
    if finding.category is Category.OBFUSCATION or finding.severity is Severity.CRITICAL:
        return finding
    return Finding(
        rule_id=finding.rule_id,
        category=finding.category,
        severity=Severity(finding.severity + 1),
        location=finding.location,
        path=finding.path,
        evidence=finding.evidence,
        title=finding.title,
        span=finding.span,
        decoded_from=finding.decoded_from,
    )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per rule per path, keeping the most severe; drop entropy
    findings that a specific secret rule already explains."""
    best: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.rule_id, f.path)
        if key not in best or f.severity > best[key].severity:
            best[key] = f
    specific_secret_paths = {
        f.path for f in best.values() if f.category is Category.SECRET and f.rule_id != "SEC-ENT"
    }
    kept = [
        f for f in best.values() if not (f.rule_id == "SEC-ENT" and f.path in specific_secret_paths)
    ]
    return sorted(kept, key=lambda f: (-f.severity, f.rule_id, f.path))
