"""GitHub Copilot surfaces: repo customisations, VS Code chat settings, the Copilot CLI.

Repository files (VS Code / GitHub conventions):
  .github/copilot-instructions.md, .github/instructions/*.instructions.md   -> always-on instructions
  .github/prompts/*.prompt.md                                              -> reusable prompts (tools, model)
  .github/agents/*.agent.md, .github/chatmodes/*.chatmode.md               -> custom agents (tools, model, MCP)
  .github/workflows/copilot-setup-steps.yml                                -> commands the coding agent runs
  .vscode/settings.json                                                    -> chat.* auto-approval settings

The VS Code settings are Copilot's permission system: `chat.tools.terminal.autoApprove`
lists commands that run without asking, much like Claude Code's `permissions.allow`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..model import Surface, canonical_json
from ..util import as_list, flatten, load_structured, read_text, rel, split_frontmatter, text_value
from .mcp import server_fields

# Copilot CLI config keys that change on their own and say nothing about permissions.
CLI_NOISE_KEYS = {"firstLaunchAt", "lastLoggedInUser", "last_logged_in_user", "logged_in_users", "loggedInUsers", "banner", "staff"}


def instructions_surface(path: Path, root: Path, prefix: str = "") -> Surface:
    front, body = split_frontmatter(read_text(path))
    fields: dict[str, Any] = {
        "prompt": text_value(body),
        "description": text_value(front.get("description")),
        "apply_to": as_list(front.get("applyTo")),
    }
    for key, value in front.items():
        if key not in {"description", "applyTo"}:
            flatten(value, f"other.{key}", fields)
    source = rel(path, root)
    return Surface(f"{prefix}copilot-instructions:{source}", "copilot.instructions", source, _clean(fields),
                   f"Copilot instructions '{source}'")


def prompt_file_surface(path: Path, root: Path, prefix: str = "") -> Surface:
    front, body = split_frontmatter(read_text(path))
    fields: dict[str, Any] = {
        "tools": as_list(front.get("tools")),
        "agent": front.get("agent") or front.get("mode"),
        "model": front.get("model"),
        "description": text_value(front.get("description")),
        "prompt": text_value(body),
    }
    for key, value in front.items():
        if key not in {"tools", "agent", "mode", "model", "description"}:
            flatten(value, f"other.{key}", fields)
    source = rel(path, root)
    name = path.name.removesuffix(".prompt.md")
    return Surface(f"{prefix}copilot-prompt:{source}", "copilot.prompt", source, _clean(fields), f"Copilot prompt '/{name}'")


def agent_surface(path: Path, root: Path, prefix: str = "") -> Surface:
    """Custom agent (.agent.md) or legacy chat mode (.chatmode.md)."""
    front, body = split_frontmatter(read_text(path))
    tools = as_list(front.get("tools"))
    name = str(front.get("name") or path.name.split(".")[0])
    fields: dict[str, Any] = {
        # Without a tools list a custom agent gets every available tool.
        "tools": tools if "tools" in front else ["*"],
        "model": front.get("model") if not isinstance(front.get("model"), list) else as_list(front.get("model")),
        "target": front.get("target"),
        "description": text_value(front.get("description")),
        "prompt": text_value(body),
    }
    servers = front.get("mcp-servers") or front.get("mcpServers")
    if isinstance(servers, dict):
        for server, cfg in servers.items():
            fields.update(server_fields(cfg, f"mcp_servers.{server}"))
    if front.get("handoffs"):
        fields["handoffs"] = [
            f"{h.get('label', '?')} -> {h.get('agent', '?')}" if isinstance(h, dict) else str(h) for h in front["handoffs"]
        ]
    for key, value in front.items():
        if key not in {"name", "tools", "model", "target", "description", "mcp-servers", "mcpServers", "handoffs"}:
            flatten(value, f"other.{key}", fields)
    source = rel(path, root)
    return Surface(f"{prefix}copilot-agent:{source}", "copilot.agent", source, _clean(fields), f"Copilot agent '{name}'")


def setup_steps_surface(path: Path, root: Path) -> Surface | None:
    """The workflow the Copilot coding agent runs to prepare its environment (it executes these steps)."""
    data = load_structured(path) or {}
    jobs = data.get("jobs") if isinstance(data, dict) else None
    job = (jobs or {}).get("copilot-setup-steps") if isinstance(jobs, dict) else None
    if not isinstance(job, dict):
        return None
    steps = []
    for step in job.get("steps") or []:
        if isinstance(step, dict):
            if step.get("uses"):
                steps.append(f"uses: {step['uses']}")
            if step.get("run"):
                steps.append(f"run: {str(step['run']).strip()}")
    fields: dict[str, Any] = {"exec.steps": steps}
    flatten(job.get("permissions") or {}, "permissions", fields)
    if job.get("runs-on"):
        fields["runs_on"] = canonical_json(job["runs-on"])
    if isinstance(job.get("env"), dict):
        flatten(job["env"], "env", fields, secret=True)
    source = rel(path, root)
    return Surface(f"copilot-setup:{source}", "copilot.setup_steps", source, _clean(fields), "Copilot coding-agent setup steps")


def _approval_lists(value: Any, field: str, fields: dict[str, Any]) -> None:
    """{pattern: true|false|{approve: bool}} -> approved / denied lists."""
    if not isinstance(value, dict):
        flatten(value, field, fields)
        return
    approved, denied = [], []
    for pattern, decision in value.items():
        if isinstance(decision, dict):
            decision = decision.get("approve", decision.get("approveRequest", True))
        (approved if decision else denied).append(str(pattern))
    fields[field] = approved
    fields[f"{field}_denied"] = denied


AUTO_APPROVE_KEYS = {
    "chat.tools.terminal.autoApprove": "autoapprove.terminal",
    "github.copilot.chat.agent.terminal.allowList": "autoapprove.terminal",
    "chat.tools.urls.autoApprove": "autoapprove.urls",
    "chat.tools.edits.autoApprove": "autoapprove.edits",
}
GLOBAL_APPROVE_KEYS = {"chat.tools.autoApprove", "chat.tools.global.autoApprove"}
# Where VS Code loads instructions / prompts / agents from: {folder: enabled}.
LOCATION_KEYS = {
    "chat.instructionsFilesLocations": "locations.instructions",
    "chat.promptFilesLocations": "locations.prompts",
    "chat.modeFilesLocations": "locations.agents",
    "chat.agentFilesLocations": "locations.agents",
    "chat.agentSkillsLocations": "locations.skills",
}


def vscode_settings_surface(path: Path, root: Path, prefix: str = "") -> Surface | None:
    """Only the Copilot / chat / MCP part of a VS Code settings file; None when there is none."""
    data = load_structured(path) or {}
    if not isinstance(data, dict):
        return None
    fields: dict[str, Any] = {}
    for key, value in data.items():
        if key in AUTO_APPROVE_KEYS:
            _approval_lists(value, AUTO_APPROVE_KEYS[key], fields)
        elif key == "github.copilot.chat.agent.terminal.denyList" and isinstance(value, dict):
            fields["autoapprove.terminal_denied"] = sorted(set(fields.get("autoapprove.terminal_denied", [])) | set(value))
        elif key in LOCATION_KEYS and isinstance(value, dict):
            enabled = [str(folder) for folder, on in value.items() if on]
            fields[LOCATION_KEYS[key]] = sorted(set(fields.get(LOCATION_KEYS[key], [])) | set(enabled))
        elif key in GLOBAL_APPROVE_KEYS:
            fields["autoapprove.all"] = bool(value)
        elif key == "chat.tools.eligibleForAutoApproval" and isinstance(value, dict):
            for tool, eligible in value.items():
                fields[f"autoapprove.eligible.{tool}"] = bool(eligible)
        elif key == "mcp" and isinstance(value, dict):
            for server, cfg in (value.get("servers") or {}).items():
                fields.update(server_fields(cfg, f"mcp_servers.{server}"))
        elif key.startswith(("chat.", "github.copilot")):
            flatten(value, f"settings.{key}", fields)
    if not fields:
        return None
    source = rel(path, root)
    return Surface(f"{prefix}vscode-chat:{source}", "copilot.settings", source, fields, f"VS Code Copilot settings '{source}'")


def cli_config_surface(path: Path, root: Path) -> Surface | None:
    data = load_structured(path) or {}
    if not isinstance(data, dict):
        return None
    fields: dict[str, Any] = {}
    for key, value in data.items():
        if key in CLI_NOISE_KEYS:
            continue
        lowered = key.lower()
        if "trusted" in lowered and "folder" in lowered:
            fields["trusted_folders"] = as_list(value)
        elif lowered.startswith(("allowed", "allow_")) or lowered.endswith(("allowlist", "allow_list")):
            fields[f"permissions.allow.{key}"] = as_list(value) if isinstance(value, (list, str)) else canonical_json(value)
        elif lowered.startswith(("denied", "deny_")) or lowered.endswith(("denylist", "deny_list")):
            fields[f"permissions.deny.{key}"] = as_list(value) if isinstance(value, (list, str)) else canonical_json(value)
        else:
            flatten(value, f"other.{key}", fields, secret=any(s in lowered for s in ("token", "key", "secret")))
    source = rel(path, root)
    return Surface(f"copilot-cli:{source}", "copilot.cli_config", source, fields, "Copilot CLI config")


def _clean(fields: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in fields.items() if v not in (None, "", [])}
