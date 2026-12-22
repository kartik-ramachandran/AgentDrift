"""Claude Code surfaces: subagents, slash commands, skills, settings (permissions/hooks), CLAUDE.md."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from ..model import Surface
from .mcp import server_fields
from ..util import as_list, flatten, hook_items, load_structured, read_text, rel, split_frontmatter, text_value

SCRIPT_SUFFIXES = {".py", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".exe"}
_INLINE_BASH_RE = re.compile(r"!`([^`]+)`")

# Settings keys whose values are commands Claude Code will execute.
EXEC_SETTINGS_KEYS = {"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "statusLine", "fileSuggestion"}
MCP_SETTINGS_KEYS = {"enableAllProjectMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers", "allowedMcpServers", "deniedMcpServers"}
SUBAGENT_KNOWN_KEYS = {"name", "description", "tools", "disallowedTools", "model", "permissionMode", "mcpServers", "hooks", "skills", "__body__"}


def subagent_surface(path: Path, root: Path, scope_prefix: str = "") -> Surface:
    front, body = split_frontmatter(read_text(path))
    name = str(front.get("name") or path.stem)
    tools_raw = front.get("tools")
    tools = as_list(tools_raw)
    fields: dict[str, Any] = {
        # Omitting `tools` makes a subagent inherit every tool, including MCP tools.
        "tools": tools if tools else ["*"],
        "disallowed_tools": as_list(front.get("disallowedTools")),
        "model": front.get("model"),
        "permission_mode": front.get("permissionMode"),
        "description": text_value(front.get("description")),
        "prompt": text_value(body),
        "hooks": hook_items(front.get("hooks")),
        "skills": as_list(front.get("skills")),
    }
    mcp = front.get("mcpServers")
    if isinstance(mcp, dict):
        for server, cfg in mcp.items():
            _mcp_server_fields(cfg, f"mcp_servers.{server}", fields)
    elif mcp is not None:
        fields["mcp_servers"] = as_list(mcp)
    for key, value in front.items():
        if key not in SUBAGENT_KNOWN_KEYS:
            flatten(value, f"other.{key}", fields)
    source = rel(path, root)
    return Surface(
        id=f"{scope_prefix}subagent:{source}",
        kind="claude_code.subagent",
        source=source,
        fields=_drop_empty(fields),
        label=f"subagent '{name}'",
    )


def command_surface(path: Path, root: Path, scope_prefix: str = "") -> Surface:
    front, body = split_frontmatter(read_text(path))
    source = rel(path, root)
    fields: dict[str, Any] = {
        "allowed_tools": as_list(front.get("allowed-tools")),
        "model": front.get("model"),
        "description": text_value(front.get("description")),
        "prompt": text_value(body),
        "exec.inline_bash": _INLINE_BASH_RE.findall(body or ""),
    }
    for key, value in front.items():
        if key not in {"allowed-tools", "model", "description", "__body__"}:
            flatten(value, f"other.{key}", fields)
    return Surface(
        id=f"{scope_prefix}command:{source}",
        kind="claude_code.command",
        source=source,
        fields=_drop_empty(fields),
        label=f"command '/{path.stem}'",
    )


def skill_surface(skill_md: Path, root: Path, scope_prefix: str = "") -> Surface:
    front, body = split_frontmatter(read_text(skill_md))
    skill_dir = skill_md.parent
    name = str(front.get("name") or skill_dir.name)
    fields: dict[str, Any] = {
        "allowed_tools": as_list(front.get("allowed-tools")),
        "model": front.get("model"),
        "description": text_value(front.get("description")),
        "prompt": text_value(body),
        "exec.inline_bash": _INLINE_BASH_RE.findall(body or ""),
    }
    for key, value in front.items():
        if key not in {"name", "allowed-tools", "model", "description", "__body__"}:
            flatten(value, f"other.{key}", fields)
    for file in sorted(skill_dir.rglob("*")):
        if not file.is_file() or file == skill_md:
            continue
        rel_name = file.relative_to(skill_dir).as_posix()
        digest = "sha256:" + hashlib.sha256(file.read_bytes()).hexdigest()[:16]
        prefix = "exec.files" if file.suffix.lower() in SCRIPT_SUFFIXES else "files"
        fields[f"{prefix}.{rel_name}"] = digest
    source = rel(skill_md, root)
    return Surface(
        id=f"{scope_prefix}skill:{source}",
        kind="claude_code.skill",
        source=source,
        fields=_drop_empty(fields),
        label=f"skill '{name}'",
    )


def settings_surface(path: Path, root: Path, scope_prefix: str = "") -> Surface:
    data = load_structured(path) or {}
    if not isinstance(data, dict):
        data = {}
    fields: dict[str, Any] = {}
    perms = data.get("permissions") or {}
    if isinstance(perms, dict):
        for key in ("allow", "deny", "ask", "additionalDirectories"):
            if key in perms:
                fields[f"permissions.{key}"] = as_list(perms.get(key))
        for key, value in perms.items():
            if key not in {"allow", "deny", "ask", "additionalDirectories"}:
                flatten(value, f"permissions.{key}", fields)
    if "hooks" in data:
        fields["hooks"] = hook_items(data["hooks"])
    if isinstance(data.get("env"), dict):
        flatten(data["env"], "env", fields, secret=True)
    if isinstance(data.get("mcpServers"), dict):
        for server, cfg in data["mcpServers"].items():
            _mcp_server_fields(cfg, f"mcp_servers.{server}", fields)
    for key, value in data.items():
        if key in {"permissions", "hooks", "env", "mcpServers", "$schema"}:
            continue
        if key in EXEC_SETTINGS_KEYS:
            flatten(value, f"exec.{key}", fields)
        elif key in MCP_SETTINGS_KEYS:
            flatten(value, f"mcp.{key}", fields)
        elif key in {"model", "sandbox", "disableAllHooks", "allowManagedHooksOnly", "allowManagedPermissionRulesOnly"}:
            flatten(value, key, fields)
        else:
            flatten(value, f"other.{key}", fields)
    source = rel(path, root)
    return Surface(
        id=f"{scope_prefix}settings:{source}",
        kind="claude_code.settings",
        source=source,
        fields=fields,
        label=f"settings '{source}'",
    )


def memory_surface(path: Path, root: Path, scope_prefix: str = "") -> Surface:
    source = rel(path, root)
    return Surface(
        id=f"{scope_prefix}memory:{source}",
        kind="claude_code.memory",
        source=source,
        fields={"prompt": text_value(read_text(path))},
        label=f"instructions '{source}'",
    )


def _mcp_server_fields(cfg: Any, prefix: str, fields: dict[str, Any]) -> None:
    fields.update(server_fields(cfg, prefix))


def _drop_empty(fields: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in fields.items() if v not in (None, [], "")}
