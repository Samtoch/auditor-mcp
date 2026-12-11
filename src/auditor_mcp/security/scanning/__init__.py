"""Content scanning (roadmap item 15).

Scans tool definitions, call arguments and tool results for instructions
aimed at the model, secrets, sensitive file references, personal data and
hidden text. The scanner only reports; the gateway decides what to do with
a report, according to the ``[scanning]`` section of gateway.toml.
"""

from auditor_mcp.security.scanning.actions import Redactor, withhold_result, wrap_result
from auditor_mcp.security.scanning.findings import (
    Category,
    Finding,
    Location,
    ScanReport,
    Severity,
)
from auditor_mcp.security.scanning.rules import Rule, Ruleset, load_ruleset
from auditor_mcp.security.scanning.scanner import ContentScanner

__all__ = [
    "Category",
    "ContentScanner",
    "Finding",
    "Location",
    "Redactor",
    "Rule",
    "Ruleset",
    "ScanReport",
    "Severity",
    "load_ruleset",
    "withhold_result",
    "wrap_result",
]
