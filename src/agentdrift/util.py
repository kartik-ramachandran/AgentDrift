"""Parsing helpers shared by collectors."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

import yaml

from .model import canonical_json, secret_hash

_FRONTMATTER_RE = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)(.*)\Z", re.S)
_LOOSE_KEY_RE = re.compile(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$")


class ParseError(Exception):
    pass


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig", errors="replace")


def split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Return (frontmatter, body). Missing frontmatter -> ({}, text).

    Claude Code frontmatter is often not strict YAML (e.g. an unquoted description that
    contains ``: ``), so fall back to a forgiving ``key: value`` parser when YAML fails.
    """
    match = _FRONTMATTER_RE.match(text)
    if not match:
        return {}, text
    raw, body = match.group(1), match.group(2)
    try:
        data = yaml.safe_load(raw) or {}
        if not isinstance(data, dict):
            raise ParseError("frontmatter is not a mapping")
    except (yaml.YAMLError, ParseError):
        data = _loose_frontmatter(raw)
    return data, body


def _loose_frontmatter(raw: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    current: str | None = None
    for line in raw.splitlines():
        match = _LOOSE_KEY_RE.match(line)
        if match and not line[:1].isspace():
            current = match.group(1)
            data[current] = match.group(2).strip().strip("'\"")
        elif current and line.strip():
            stripped = line.strip()
            if stripped.startswith("- "):
                existing = data.get(current)
                items = existing if isinstance(existing, list) else ([] if not existing else [existing])
                items.append(stripped[2:].strip().strip("'\""))
                data[current] = items
            elif isinstance(data.get(current), str):
                data[current] = (data[current] + " " + stripped).strip()
    return data


def load_structured(path: Path) -> Any:
    """Load JSON / YAML (by extension) or Markdown-with-frontmatter."""
    text = read_text(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return json.loads(_strip_jsonc(text))
    if suffix in {".yaml", ".yml"}:
        return yaml.safe_load(text)
    if suffix == ".md":
        front, body = split_frontmatter(text)
        return {**front, "__body__": body}
    raise ParseError(f"unsupported file type: {path}")


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (VS Code style mcp.json)."""
    out, i, in_str, esc = [], 0, False, False
    while i < len(text):
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < len(text) and text[i] not in "\r\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def as_list(value: Any) -> list[str]:
    """Normalise "Read, Grep" / ["Read", "Grep"] / None into a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in _split_tool_string(value) if part.strip()]
    if isinstance(value, (list, tuple, set)):
        result: list[str] = []
        for item in value:
            if isinstance(item, (dict, list)):
                result.append(canonical_json(item))
            elif item is not None:
                result.append(str(item).strip())
        return [r for r in result if r]
    return [str(value)]


def _split_tool_string(value: str) -> Iterable[str]:
    """Split on commas/whitespace that are not inside parentheses: "Bash(git add, git commit), Read"."""
    depth, buf = 0, []
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch == "," or ch.isspace()):
            if buf:
                yield "".join(buf)
                buf = []
            continue
        buf.append(ch)
    if buf:
        yield "".join(buf)


def text_value(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).replace("\r\n", "\n").strip()
    return text or None


def flatten(value: Any, prefix: str, out: dict[str, Any], *, secret: bool = False) -> None:
    """Flatten nested config into dotted fields.

    dicts recurse; lists of scalars become sets; anything else becomes canonical JSON.
    """
    if isinstance(value, dict):
        if not value:
            out[prefix] = "{}"
        for key in sorted(value):
            flatten(value[key], f"{prefix}.{key}" if prefix else str(key), out, secret=secret)
    elif isinstance(value, list):
        if all(not isinstance(v, (dict, list)) for v in value):
            out[prefix] = [secret_hash(v) if secret else str(v) for v in value]
        else:
            out[prefix] = canonical_json(value)
    elif secret:
        out[prefix] = secret_hash(value)
    else:
        out[prefix] = value


def hook_items(hooks: Any) -> list[str]:
    """Flatten Claude Code hooks config into readable, diffable items."""
    items: list[str] = []
    if not isinstance(hooks, dict):
        return as_list(hooks)
    for event in sorted(hooks):
        groups = hooks[event]
        if not isinstance(groups, list):
            items.append(f"{event}: {canonical_json(groups)}")
            continue
        for group in groups:
            if not isinstance(group, dict):
                items.append(f"{event}: {canonical_json(group)}")
                continue
            matcher = group.get("matcher", "")
            for hook in group.get("hooks", []) or []:
                if isinstance(hook, dict):
                    action = hook.get("command") or hook.get("prompt") or hook.get("url") or canonical_json(hook)
                    kind = hook.get("type", "command")
                    items.append(f"{event}[{matcher}] {kind}: {action}")
                else:
                    items.append(f"{event}[{matcher}]: {hook}")
    return items


def rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        home = Path.home().resolve()
        try:
            return "~/" + path.resolve().relative_to(home).as_posix()
        except ValueError:
            return path.resolve().as_posix()
