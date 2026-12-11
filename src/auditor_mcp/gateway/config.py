"""Gateway configuration, read from a TOML file (``gateway.toml`` by default).

Example::

    [gateway]
    state_dir = "state"     # pins.json lives here
    log_dir = "logs"        # gateway.jsonl lives here

    [servers.weather]
    command = "C:\\\\Users\\\\HP\\\\.local\\\\bin\\\\uv.exe"
    args = ["--directory", "C:\\\\pyProjects\\\\mcp-projects\\\\weather", "run", "weather.py"]

    [scanning]              # optional; content scanning (see ScanningConfig)
    mode = "monitor"

Relative paths are resolved against the folder containing the config file.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from auditor_mcp.security.scanning.findings import Severity

CONFIG_ENV_VAR = "AUDITOR_GATEWAY_CONFIG"
DEFAULT_CONFIG_NAME = "gateway.toml"
NAMESPACE_SEPARATOR = "__"
_SERVER_NAME = re.compile(r"^[A-Za-z0-9-]+$")  # no underscores: keeps "__" unambiguous


@dataclass(frozen=True, slots=True)
class DownstreamServer:
    name: str
    command: str
    args: list[str] = field(default_factory=list)
    cwd: Path | None = None
    env: dict[str, str] | None = None


@dataclass(frozen=True, slots=True)
class ScanningConfig:
    """The [scanning] section: what the gateway does with content-scan findings.

    In ``monitor`` mode everything is scanned and logged but nothing is
    blocked, wrapped or redacted, so false positives can be measured first.
    ``enforce`` applies the actions below.
    """

    enabled: bool = True
    mode: Literal["monitor", "enforce"] = "monitor"
    ruleset: Path | None = None  # None = the built-in default_rules.toml
    max_scan_chars: int = 1_000_000
    block_arguments_at: Severity = Severity.CRITICAL
    result_injection_at: Severity = Severity.HIGH
    on_result_injection: Literal["wrap", "withhold"] = "wrap"
    redact_secrets_in_results: bool = True
    approval_requires_ack_at: Severity = Severity.HIGH

    @property
    def enforcing(self) -> bool:
        return self.enabled and self.mode == "enforce"


@dataclass(frozen=True, slots=True)
class GatewayConfig:
    servers: list[DownstreamServer]
    state_dir: Path
    log_dir: Path
    call_timeout_seconds: float = 60.0
    scanning: ScanningConfig = field(default_factory=ScanningConfig)

    @property
    def pins_file(self) -> Path:
        return self.state_dir / "pins.json"

    @property
    def events_file(self) -> Path:
        return self.log_dir / "gateway.jsonl"

    @classmethod
    def load(cls, path: Path | None = None) -> GatewayConfig:
        path = (path or default_config_path()).resolve()
        if not path.exists():
            raise FileNotFoundError(
                f"Gateway config not found: {path}. Copy gateway.example.toml to gateway.toml."
            )
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        base = path.parent

        def resolve(value: str | None, default: str) -> Path:
            p = Path(value or default)
            return p if p.is_absolute() else (base / p).resolve()

        gateway = data.get("gateway", {})
        servers = [
            _parse_server(name, spec, base) for name, spec in data.get("servers", {}).items()
        ]
        return cls(
            servers=servers,
            state_dir=resolve(gateway.get("state_dir"), "state"),
            log_dir=resolve(gateway.get("log_dir"), "logs"),
            call_timeout_seconds=float(gateway.get("call_timeout_seconds", 60)),
            scanning=_parse_scanning(data.get("scanning", {}), base),
        )


def default_config_path() -> Path:
    return Path(os.environ.get(CONFIG_ENV_VAR, Path.cwd() / DEFAULT_CONFIG_NAME))


def _parse_server(name: str, spec: dict, base: Path) -> DownstreamServer:
    if not _SERVER_NAME.match(name):
        raise ValueError(f"Invalid server name {name!r}: use letters, digits and hyphens only.")
    if "command" not in spec:
        raise ValueError(f"Server {name!r} needs a 'command'.")
    cwd = Path(spec["cwd"]) if "cwd" in spec else None
    if cwd is not None and not cwd.is_absolute():
        cwd = (base / cwd).resolve()
    return DownstreamServer(
        name=name,
        command=spec["command"],
        args=[str(a) for a in spec.get("args", [])],
        cwd=cwd,
        env={str(k): str(v) for k, v in spec["env"].items()} if "env" in spec else None,
    )


def _parse_scanning(spec: dict, base: Path) -> ScanningConfig:
    defaults = ScanningConfig()
    mode = spec.get("mode", defaults.mode)
    if mode not in ("monitor", "enforce"):
        raise ValueError(f"[scanning] mode must be 'monitor' or 'enforce', not {mode!r}.")
    on_injection = spec.get("on_result_injection", defaults.on_result_injection)
    if on_injection not in ("wrap", "withhold"):
        raise ValueError(
            f"[scanning] on_result_injection must be 'wrap' or 'withhold', not {on_injection!r}."
        )
    ruleset = spec.get("ruleset")
    ruleset_path = None
    if ruleset:
        ruleset_path = Path(ruleset)
        if not ruleset_path.is_absolute():
            ruleset_path = (base / ruleset_path).resolve()
    return ScanningConfig(
        enabled=bool(spec.get("enabled", defaults.enabled)),
        mode=mode,
        ruleset=ruleset_path,
        max_scan_chars=int(spec.get("max_scan_chars", defaults.max_scan_chars)),
        block_arguments_at=Severity.parse(
            spec.get("block_arguments_at", defaults.block_arguments_at)
        ),
        result_injection_at=Severity.parse(
            spec.get("result_injection_at", defaults.result_injection_at)
        ),
        on_result_injection=on_injection,
        redact_secrets_in_results=bool(
            spec.get("redact_secrets_in_results", defaults.redact_secrets_in_results)
        ),
        approval_requires_ack_at=Severity.parse(
            spec.get("approval_requires_ack_at", defaults.approval_requires_ack_at)
        ),
    )
