"""Optional project config at .agentdrift/config.yaml."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .diff import Override
from .model import Severity

TEMPLATE = """\
# agentdrift configuration. Every key is optional.

# Exit non-zero from `agentdrift check` when any change is at or above this severity.
# One of: info, low, medium, high, critical.
fail_on: high

# Also snapshot ~/.claude (user agents, commands, skills, settings), ~/.claude.json MCP servers,
# and the machine's managed-settings.json. Useful on a workstation, not in CI.
include_user: false

# Ask each approved MCP server for its live tool list (tools/list) and flag changed tool
# descriptions or schemas. Starts stdio servers, so only enable it where that is safe.
live_mcp: false

# Private SSH key used to sign approvals and rejections (default: git's user.signingkey, then
# ~/.ssh/id_ed25519, id_ecdsa, id_rsa). Who may approve is listed in .agentdrift/allowed_signers;
# add yourself with `agentdrift signers add`.
# signing_key: ~/.ssh/id_ed25519

# Show tool calls that Claude Code and Copilot recorded as denied in the dashboard's history
# (reads local session transcripts; only tool, redacted command preview, reason, time, project).
agent_logs: false

# Review partner: on a pending change, Claude explains what changed and why it matters, and drafts
# a decision note for you to edit. It never approves or rejects. Only runs when you press "Brief me".
#   auto: the Claude CLI if installed, else the Claude API      cli: the Claude CLI signed in here
#   api:  the Claude API (pip install anthropic; ANTHROPIC_API_KEY or `ant auth login`)    off: hide it
# partner: auto
# partner_model: claude-opus-5-5   # default: "opus" for the CLI, claude-opus-5-5 for the API

# Desktop agent (`agentdrift desktop`): raise a notification when a new change at or above this
# severity needs review. One of: critical, high, medium, low, info, off. The tray icon always counts
# everything waiting; this only decides what is worth interrupting someone for.
notify_on: high

# Surface ids (glob) to leave out entirely, e.g. "memory:docs/**".
ignore: []

# Change the severity of matching findings. Each entry may match on surface, kind, field
# and change (all globs); the first matching entry wins.
severity_overrides:
  - field: other.color
    severity: info
  # - kind: claude_code.memory
  #   field: prompt
  #   severity: low
"""


@dataclass
class Config:
    fail_on: Severity = Severity.HIGH
    include_user: bool = False
    live_mcp: bool = False
    ignore: list[str] = field(default_factory=list)
    overrides: list[Override] = field(default_factory=list)
    signing_key: str | None = None
    agent_logs: bool = False
    partner: str = "auto"
    partner_model: str | None = None
    notify_on: Severity | None = Severity.HIGH   # None: the desktop agent never notifies

    @classmethod
    def load(cls, path: Path) -> "Config":
        if not path.is_file():
            return cls()
        data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected a mapping at the top level")
        overrides = []
        for entry in data.get("severity_overrides") or []:
            if not isinstance(entry, dict) or "severity" not in entry:
                raise ValueError(f"{path}: each severity_overrides entry needs a 'severity'")
            overrides.append(
                Override(
                    severity=Severity.parse(entry["severity"]),
                    surface=str(entry.get("surface", "*")),
                    kind=str(entry.get("kind", "*")),
                    field=str(entry.get("field", "*")),
                    change=str(entry.get("change", "*")),
                )
            )
        return cls(
            fail_on=Severity.parse(data.get("fail_on", "high")),
            include_user=bool(data.get("include_user", False)),
            live_mcp=bool(data.get("live_mcp", False)),
            ignore=[str(p) for p in data.get("ignore") or []],
            overrides=overrides,
            signing_key=str(data["signing_key"]) if data.get("signing_key") else None,
            agent_logs=bool(data.get("agent_logs", False)),
            partner=_partner(path, data.get("partner", "auto")),
            partner_model=str(data["partner_model"]) if data.get("partner_model") else None,
            notify_on=_notify_on(path, data.get("notify_on", "high")),
        )


def _notify_on(path: Path, value: Any) -> Severity | None:
    if value is False or str(value).strip().lower() in {"off", "none", "never"}:
        return None
    try:
        return Severity.parse(value)
    except ValueError:
        raise ValueError(f"{path}: notify_on must be one of critical, high, medium, low, info, off") from None


def _partner(path: Path, value: Any) -> str:
    text = "off" if value is False else str(value or "auto").strip().lower()
    if text not in {"auto", "cli", "api", "off"}:
        raise ValueError(f"{path}: partner must be one of auto, cli, api, off")
    return text
