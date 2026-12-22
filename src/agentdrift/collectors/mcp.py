"""MCP server configurations: .mcp.json, .vscode/mcp.json, .cursor/mcp.json, claude_desktop_config.json, ~/.claude.json."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..model import Surface, canonical_json
from ..util import flatten, load_structured, rel

# Fields that decide *what code runs* or *where requests go*. Changing them is a new server in all but name.
LAUNCH_KEYS = ("transport", "command", "args", "url", "cwd")


def server_fields(cfg: Any, prefix: str = "") -> dict[str, Any]:
    p = f"{prefix}." if prefix else ""
    fields: dict[str, Any] = {}
    if not isinstance(cfg, dict):
        fields[f"{p}config"] = canonical_json(cfg)
        return fields
    transport = cfg.get("type") or cfg.get("transport") or ("http" if cfg.get("url") else "stdio")
    fields[f"{p}transport"] = str(transport)
    if "command" in cfg:
        fields[f"{p}command"] = str(cfg["command"])
    if "args" in cfg:
        # Argument order matters, so keep it as one ordered value rather than a set.
        fields[f"{p}args"] = canonical_json([str(a) for a in (cfg.get("args") or [])])
    for key in ("url", "cwd"):
        if key in cfg:
            fields[f"{p}{key}"] = str(cfg[key])
    for key in ("env", "headers"):
        if isinstance(cfg.get(key), dict):
            flatten(cfg[key], f"{p}{key}", fields, secret=True)
    for key, value in cfg.items():
        if key not in {"type", "transport", "command", "args", "url", "cwd", "env", "headers"}:
            flatten(value, f"{p}other.{key}", fields, secret=key in {"auth", "oauth", "token", "apiKey"})
    return fields


def mcp_config_surfaces(
    path: Path,
    root: Path,
    scope_prefix: str = "",
    servers_key: str | None = None,
    raw_out: dict[str, Any] | None = None,
) -> list[Surface]:
    data = load_structured(path) or {}
    if not isinstance(data, dict):
        return []
    key = servers_key or ("servers" if path.parent.name == ".vscode" else "mcpServers")
    servers = data.get(key) or {}
    if not isinstance(servers, dict):
        return []
    surfaces = [_surface(name, cfg, path, root, scope_prefix) for name, cfg in servers.items()]
    if raw_out is not None:
        raw_out.update({s.id: cfg for s, cfg in zip(surfaces, servers.values())})
    return surfaces


def claude_json_surfaces(path: Path, project_root: Path, raw_out: dict[str, Any] | None = None) -> list[Surface]:
    """User-scope ~/.claude.json: global mcpServers plus the entry for this project."""
    try:
        data = load_structured(path) or {}
    except Exception:
        return []
    surfaces: list[Surface] = []
    raw = raw_out if raw_out is not None else {}
    for name, cfg in (data.get("mcpServers") or {}).items():
        surfaces.append(_surface(name, cfg, path, project_root, "user:"))
        raw[surfaces[-1].id] = cfg
    projects = data.get("projects") or {}
    wanted = {str(project_root.resolve()).replace("\\", "/").lower()}
    for proj_path, proj in projects.items():
        if str(proj_path).replace("\\", "/").lower() in wanted and isinstance(proj, dict):
            for name, cfg in (proj.get("mcpServers") or {}).items():
                surfaces.append(_surface(name, cfg, path, project_root, "local:", source_suffix=" (project entry)"))
                raw[surfaces[-1].id] = cfg
    return surfaces


def _surface(name: str, cfg: Any, path: Path, root: Path, scope_prefix: str, source_suffix: str = "") -> Surface:
    source = rel(path, root)
    return Surface(
        id=f"{scope_prefix}mcp:{source}#{name}",
        kind="mcp.server",
        source=source + source_suffix,
        fields=server_fields(cfg),
        label=f"MCP server '{name}'",
    )
