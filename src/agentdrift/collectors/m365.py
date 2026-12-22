"""Microsoft 365 Copilot declarative agents (Microsoft 365 Agents Toolkit / Teams Toolkit projects).

declarativeAgent.json holds the agent's instructions and capabilities (web search, SharePoint,
Graph connectors, code interpreter ...); each action points to an API plugin file (ai-plugin.json)
whose function descriptions, endpoints and auth decide what the agent can call.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from ..model import Surface, canonical_json
from ..util import as_list, flatten, load_structured, read_text, rel, text_value

_FILE_REF_RE = re.compile(r"^\$\[file\(['\"](.+?)['\"]\)\]$")


def is_declarative_agent(path: Path, data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    schema = str(data.get("$schema", "")).lower()
    named = path.name.lower().startswith("declarativeagent")
    return ("declarative-agent" in schema or named) and ("instructions" in data or "capabilities" in data)


def _resolve(value: Any, base: Path) -> Any:
    """Agents Toolkit lets text fields point at a file: "$[file('instructions.txt')]"."""
    if isinstance(value, str):
        match = _FILE_REF_RE.match(value.strip())
        if match:
            target = (base / match.group(1)).resolve()
            try:
                return read_text(target)
            except OSError:
                return f"<missing file {match.group(1)}>"
    return value


def declarative_agent_surface(path: Path, root: Path) -> Surface | None:
    data = load_structured(path)
    if not is_declarative_agent(path, data):
        return None
    base = path.parent
    fields: dict[str, Any] = {
        "prompt": text_value(_resolve(data.get("instructions"), base)),
        "description": text_value(_resolve(data.get("description"), base)),
        "conversation_starters": [
            str(s.get("text") or s.get("title")) if isinstance(s, dict) else str(s) for s in data.get("conversation_starters") or []
        ],
    }
    tools: list[str] = []
    for capability in data.get("capabilities") or []:
        if not isinstance(capability, dict):
            continue
        name = str(capability.get("name", "?"))
        tools.append(f"capability:{name}")
        for key, value in capability.items():
            if key == "name":
                continue
            if isinstance(value, list):
                # e.g. WebSearch.sites, OneDriveAndSharePoint.items_by_url, GraphConnectors.connections
                fields[f"capability.{name}.{key}"] = [
                    canonical_json(v) if isinstance(v, (dict, list)) else str(v) for v in value
                ]
            else:
                flatten(value, f"capability.{name}.{key}", fields)

    for action in data.get("actions") or []:
        if not isinstance(action, dict):
            continue
        action_id = str(action.get("id", "?"))
        plugin_path = (base / str(action.get("file", ""))).resolve()
        fields[f"action.{action_id}.file"] = str(action.get("file", ""))
        try:
            plugin = load_structured(plugin_path)
        except Exception:
            fields[f"action.{action_id}.error"] = "plugin file missing or unreadable"
            continue
        _plugin_fields(plugin, action_id, plugin_path.parent, tools, fields)

    fields["tools"] = tools
    known = {"$schema", "version", "name", "description", "instructions", "conversation_starters", "capabilities", "actions"}
    for key, value in data.items():
        if key not in known:
            flatten(value, key, fields)
    source = rel(path, root)
    name = str(data.get("name") or path.parent.name)
    return Surface(
        f"m365-agent:{source}", "m365.declarative_agent", source,
        {k: v for k, v in fields.items() if v not in (None, "")}, f"M365 Copilot agent '{name}'",
    )


def _plugin_fields(plugin: Any, action_id: str, base: Path, tools: list[str], fields: dict[str, Any]) -> None:
    if not isinstance(plugin, dict):
        return
    prefix = f"action.{action_id}"
    if plugin.get("description_for_model"):
        fields[f"{prefix}.description_for_model"] = text_value(_resolve(plugin["description_for_model"], base))
    for function in plugin.get("functions") or []:
        if not isinstance(function, dict):
            continue
        name = str(function.get("name", "?"))
        tools.append(f"action:{action_id}:{name}")
        if function.get("description"):
            fields[f"{prefix}.{name}.description"] = text_value(_resolve(function["description"], base))
        if function.get("capabilities"):
            flatten(function["capabilities"], f"{prefix}.{name}.capabilities", fields)
    for index, runtime in enumerate(plugin.get("runtimes") or []):
        if not isinstance(runtime, dict):
            continue
        rp = f"{prefix}.runtime{index}"
        fields[f"{rp}.type"] = str(runtime.get("type", ""))
        auth = runtime.get("auth") or {}
        fields[f"{rp}.auth"] = str(auth.get("type", "None")) if isinstance(auth, dict) else str(auth)
        spec = runtime.get("spec") or {}
        if isinstance(spec, dict):
            url = spec.get("url") or spec.get("local_endpoint")
            if url:
                fields[f"{rp}.spec_url"] = str(url)
                local = (base / str(url))
                if "://" not in str(url) and local.is_file():
                    # The API's server URLs and operations live in the spec file itself.
                    digest = hashlib.sha256(local.read_bytes()).hexdigest()[:16]
                    fields[f"{rp}.spec_file"] = f"sha256:{digest}"
        if runtime.get("run_for_functions"):
            fields[f"{rp}.functions"] = as_list(runtime["run_for_functions"])
