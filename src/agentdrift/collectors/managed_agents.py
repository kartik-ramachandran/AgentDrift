"""Claude Managed Agents resource files (the `ant apply` layout): agents, environments, deployments.

Tool configuration is resolved to its *effective* state - which tools are enabled and under
which permission policy - so that moving a setting between `default_config` and `configs`
without changing behaviour is not reported, while a real loosening is.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..model import Surface, canonical_json
from ..util import as_list, flatten, load_structured, rel, text_value

AGENT_TOOLSET_TOOLS = ("bash", "read", "write", "edit", "glob", "grep", "web_fetch", "web_search")
RESOURCE_NAME_RE = re.compile(r"^(agent|environment|deployment)(?:[-_.][^/\\]*)?\.(md|ya?ml|json)$", re.I)
RESOURCE_DIRS = {"agents": "agent", "environments": "environment", "deployments": "deployment"}

# Strictest first. A move to the right is a loosening.
POLICY_ORDER = {"always_ask": 0, "auto": 1, "always_allow": 2}


def guess_kind(path: Path) -> str | None:
    """Kind from the file name / parent directory, mirroring how `ant apply` recognises files."""
    match = RESOURCE_NAME_RE.match(path.name)
    if match:
        return match.group(1).lower()
    if path.suffix.lower() in {".md", ".yaml", ".yml", ".json"}:
        return RESOURCE_DIRS.get(path.parent.name.lower())
    return None


def load_resource(path: Path) -> tuple[str, dict[str, Any]] | None:
    """Return (kind, data) when the file really is a Managed Agents resource, else None."""
    try:
        data = load_structured(path)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    declared = str(data.get("type", "")).lower()
    kind = declared if declared in {"agent", "environment", "deployment"} else guess_kind(path)
    named = declared == "agent" or bool(RESOURCE_NAME_RE.match(path.name))
    if kind == "agent" and _looks_like_agent(data, named):
        return kind, data
    if kind == "environment" and _looks_like_environment(data):
        return kind, data
    if kind == "deployment" and "agent" in data:
        return kind, data
    return None


def _looks_like_agent(data: dict[str, Any], named: bool) -> bool:
    """Managed Agents config, as opposed to a Claude Code subagent that also has `model` and a body.

    Claude Code subagents list tools as names ("Read, Grep" or ["Read"]); Managed Agents use typed
    toolsets. Without typed tools or a `system` key, only a file *named* like a resource
    (agent.md, agent-x.yaml, or `type: agent`) counts.
    """
    if "model" not in data:
        return False
    tools = data.get("tools")
    if isinstance(tools, str) or (isinstance(tools, list) and tools and all(isinstance(t, str) for t in tools)):
        return False
    has_typed_tools = isinstance(tools, list) and any(isinstance(t, dict) and "type" in t for t in tools)
    return has_typed_tools or "system" in data or (named and bool(text_value(data.get("__body__"))))


def _looks_like_environment(data: dict[str, Any]) -> bool:
    config = data.get("config")
    if not isinstance(config, dict):
        return False
    return config.get("type") in {"cloud", "self_hosted"} or "networking" in config


def agent_fields(data: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    model = data.get("model")
    if isinstance(model, dict):
        flatten(model, "model", fields)
    elif model is not None:
        fields["model"] = str(model)
    prompt = text_value(data.get("system")) or text_value(data.get("__body__"))
    if prompt:
        fields["prompt"] = prompt
    if data.get("description"):
        fields["description"] = text_value(data["description"])

    enabled: list[str] = []
    for tool in data.get("tools") or []:
        if not isinstance(tool, dict):
            enabled.append(str(tool))
            continue
        ttype = str(tool.get("type", ""))
        if ttype.startswith("agent_toolset"):
            fields["toolset.agent"] = ttype
            _resolve_toolset(tool, "agent", AGENT_TOOLSET_TOOLS, "always_allow", enabled, fields)
        elif ttype == "mcp_toolset":
            server = str(tool.get("mcp_server_name", "?"))
            _resolve_toolset(tool, f"mcp:{server}", (), "always_ask", enabled, fields, wildcard=True)
        elif ttype == "custom":
            name = str(tool.get("name", "?"))
            enabled.append(f"custom:{name}")
            if tool.get("description"):
                fields[f"custom.{name}.description"] = text_value(tool["description"])
            if "input_schema" in tool:
                fields[f"custom.{name}.input_schema"] = canonical_json(tool["input_schema"])
            policy = _policy(tool)
            if policy:
                fields[f"policy.custom:{name}"] = policy
        else:
            name = str(tool.get("name", ttype))
            enabled.append(f"{ttype}:{name}" if name != ttype else ttype)
            rest = {k: v for k, v in tool.items() if k not in {"type", "name"}}
            if rest:
                flatten(rest, f"tool.{name}", fields)
    fields["tools"] = enabled

    for server in data.get("mcp_servers") or []:
        if isinstance(server, dict):
            name = str(server.get("name", "?"))
            for key, value in server.items():
                if key != "name":
                    flatten(value, f"mcp_servers.{name}.{key}", fields, secret=key in {"headers", "authorization_token"})
    if "skills" in data:
        fields["skills"] = as_list(data["skills"])
    known = {"name", "model", "system", "__body__", "description", "tools", "mcp_servers", "skills", "type", "metadata"}
    for key, value in data.items():
        if key not in known:
            flatten(value, key, fields)
    return {k: v for k, v in fields.items() if v not in (None, "")}


def _policy(cfg: dict[str, Any] | None) -> str | None:
    if not isinstance(cfg, dict):
        return None
    policy = cfg.get("permission_policy")
    if isinstance(policy, dict):
        return str(policy.get("type")) if policy.get("type") else None
    return str(policy) if policy else None


def _resolve_toolset(
    tool: dict[str, Any],
    prefix: str,
    known: tuple[str, ...],
    default_policy: str,
    enabled: list[str],
    fields: dict[str, Any],
    wildcard: bool = False,
) -> None:
    default = tool.get("default_config") or {}
    default_enabled = bool(default.get("enabled", True))
    default_pol = _policy(default) or default_policy
    configs = {str(c.get("name")): c for c in tool.get("configs") or [] if isinstance(c, dict) and c.get("name")}
    if wildcard and default_enabled:
        # Every tool the server offers now or adds later, unless listed below.
        enabled.append(f"{prefix}:*")
        fields[f"policy.{prefix}:*"] = default_pol
    for name in sorted(set(known) | set(configs)):
        cfg = configs.get(name, {})
        if bool(cfg.get("enabled", default_enabled)):
            enabled.append(f"{prefix}:{name}")
            fields[f"policy.{prefix}:{name}"] = _policy(cfg) or default_pol


def environment_fields(data: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    flatten({k: v for k, v in data.items() if k not in {"__body__", "type"}}, "", fields)
    return fields


def deployment_fields(data: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    body = text_value(data.get("__body__"))
    if body:
        fields["prompt"] = body
    flatten({k: v for k, v in data.items() if k not in {"__body__", "type"}}, "", fields)
    return fields


def managed_surface(path: Path, root: Path) -> Surface | None:
    loaded = load_resource(path)
    if not loaded:
        return None
    kind, data = loaded
    name = str(data.get("name") or (path.parent.name if path.stem.lower() == kind else path.stem))
    builder = {"agent": agent_fields, "environment": environment_fields, "deployment": deployment_fields}[kind]
    source = rel(path, root)
    return Surface(
        id=f"managed-{kind}:{source}",
        kind=f"managed_agents.{kind}",
        source=source,
        fields=builder(data),
        label=f"managed {kind} '{name}'",
    )
