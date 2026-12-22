"""Runtime tool denials that agents already record (opt-in: `--agent-logs`).

  Claude Code     ~/.claude/projects/*/*.jsonl   tool results carrying `toolDenialKind`
  Copilot (VS Code) workspaceStorage/*/chatSessions/*.json[l]   tool calls with isConfirmed.type == 0

Only metadata is kept: which tool, a short *redacted* preview of what it tried to touch (command,
file, URL), why it was stopped, when, and in which project. Conversation text is never read into
the result, and nothing leaves the machine.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

PREVIEW_LIMIT = 160
CLAUDE_KINDS = {
    "user-rejected": "You rejected it",
    "permission-rule": "Blocked by a deny rule",
    "automode-blocked": "Blocked by auto mode",
    "automode-unavailable": "Auto mode unavailable",
    "interrupted": "Interrupted",
    "cancelled": "Cancelled",
}
COPILOT_DENIED = 0  # VS Code ToolConfirmKind.Denied

_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?key|token|secret|password|passwd|pwd|client[_-]?secret)(\s*[=:]\s*|\s+)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1\2•••"),
    (re.compile(r"(?i)\b(authorization:\s*(?:bearer|basic|token)\s+)\S+"), r"\1•••"),
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1•••"),
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1•••@"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "•••"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "•••"),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b"), "•••"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "•••"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "•••"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "•••"),
    (re.compile(r"\b[A-Za-z0-9+/_-]{40,}={0,2}"), "•••"),  # long opaque blobs
]

# (path, mtime_ns, size) -> parsed denials; the dashboard rescans often, transcripts rarely change.
_CACHE: dict[tuple[str, int, int], list[dict[str, Any]]] = {}


def redact(text: Any) -> str:
    value = " ".join(str(text or "").split())
    for pattern, replacement in _SECRET_PATTERNS:
        value = pattern.sub(replacement, value)
    return value if len(value) <= PREVIEW_LIMIT else value[: PREVIEW_LIMIT - 1] + "…"


def collect_denials(root: Path | None = None) -> list[dict[str, Any]]:
    """All recorded denials, newest first. With `root`, only those whose project is inside it."""
    denials = [*_claude_code(), *_copilot_vscode()]
    if root is not None:
        base = os.path.normcase(str(root.resolve()))
        denials = [d for d in denials if d.get("project") and os.path.normcase(d["project"]).startswith(base)]
    denials.sort(key=lambda d: d.get("at") or "", reverse=True)
    return denials


def _cached(path: Path, parse) -> list[dict[str, Any]]:
    try:
        stat = path.stat()
    except OSError:
        return []
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    if key not in _CACHE:
        try:
            _CACHE[key] = parse(path)
        except (OSError, ValueError):
            _CACHE[key] = []
    return _CACHE[key]


# --- Claude Code ---------------------------------------------------------------------------------

def claude_projects_dir() -> Path:
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects"


def _claude_code() -> list[dict[str, Any]]:
    base = claude_projects_dir()
    if not base.is_dir():
        return []
    found: list[dict[str, Any]] = []
    for path in base.rglob("*.jsonl"):
        found.extend(_cached(path, _parse_claude_transcript))
    return found


def _lines_containing(data: bytes, needle: bytes) -> Iterator[tuple[int, bytes]]:
    """(start offset, line) for every line holding `needle`, found with bytes.find (C speed).

    Transcripts run to gigabytes; decoding them to text just to find a few lines is the slow part.
    """
    pos = data.find(needle)
    while pos != -1:
        start = data.rfind(b"\n", 0, pos) + 1
        end = data.find(b"\n", pos)
        end = len(data) if end == -1 else end
        yield start, data[start:end]
        pos = data.find(needle, end)


def _parse_claude_transcript(path: Path) -> list[dict[str, Any]]:
    data = path.read_bytes()
    if b'"toolDenialKind"' not in data:
        return []
    denials: list[dict[str, Any]] = []
    for _, raw in _lines_containing(data, b'"toolDenialKind"'):
        try:
            entry = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        content = (entry.get("message") or {}).get("content") or []
        tool_use_id = next((c.get("tool_use_id") for c in content if isinstance(c, dict) and c.get("tool_use_id")), None)
        tool, tool_input = _claude_tool_call(data, tool_use_id)
        kind = str(entry.get("toolDenialKind", ""))
        denials.append(
            {
                "source": "Claude Code",
                "at": _iso(entry.get("timestamp")),
                "project": entry.get("cwd") or "",
                "session": entry.get("sessionId") or path.stem,
                "tool": tool or "unknown tool",
                "preview": redact(_claude_preview(tool, tool_input)),
                "reason": CLAUDE_KINDS.get(kind, kind or "Denied"),
                "reason_code": kind,
                "by_person": kind == "user-rejected",
                "id": f"cc:{tool_use_id or entry.get('uuid')}",
            }
        )
    return denials


def _claude_tool_call(data: bytes, tool_use_id: str | None) -> tuple[str | None, dict[str, Any]]:
    """Find the assistant tool_use block with this id (only lines that mention it are parsed)."""
    if not tool_use_id:
        return None, {}
    for _, raw in _lines_containing(data, tool_use_id.encode()):
        if b'"tool_use"' not in raw:
            continue
        try:
            entry = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        for block in (entry.get("message") or {}).get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use" and block.get("id") == tool_use_id:
                return str(block.get("name")), block.get("input") or {}
    return None, {}


def _claude_preview(tool: str | None, tool_input: dict[str, Any]) -> str:
    if not isinstance(tool_input, dict):
        return ""
    for key in ("command", "file_path", "notebook_path", "url", "pattern", "path", "query", "skill", "description"):
        if tool_input.get(key):
            return str(tool_input[key])
    first = next((v for v in tool_input.values() if isinstance(v, str) and v.strip()), "")
    return first


# --- GitHub Copilot in VS Code -------------------------------------------------------------------

def vscode_workspace_storage() -> list[Path]:
    from .scan import vscode_user_dirs  # late import: scan imports collectors, not this module

    return [d / "workspaceStorage" for d in vscode_user_dirs() if (d / "workspaceStorage").is_dir()]


def _copilot_vscode() -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for storage in vscode_workspace_storage():
        for workspace in storage.iterdir():
            sessions = workspace / "chatSessions"
            if not sessions.is_dir():
                continue
            project = _workspace_folder(workspace / "workspace.json")
            for path in sessions.glob("*.json*"):
                for denial in _cached(path, _parse_copilot_session):
                    found.append({**denial, "project": project})
    # The same call can be stored more than once as a session is updated.
    unique = {d["id"]: d for d in found}
    return list(unique.values())


def _workspace_folder(path: Path) -> str:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    uri = data.get("folder") or data.get("workspace") or ""
    if uri.startswith("file://"):
        parsed = urllib.parse.urlparse(uri)
        local = urllib.parse.unquote(parsed.path)
        if sys.platform == "win32" and re.match(r"^/[A-Za-z]:", local):
            local = local[1:]
        return str(Path(local))
    return uri


_TIMESTAMP_RE = re.compile(rb'"timestamp"\s*:\s*(\d{10,13}|"[^"]+")')
_DENIED_MARKERS = (b'"isConfirmed":{"type":0', b'"isConfirmed": {"type": 0')


def _parse_copilot_session(path: Path) -> list[dict[str, Any]]:
    data = path.read_bytes()
    marker = next((m for m in _DENIED_MARKERS if m in data), None)
    if marker is None:
        return []
    fallback = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).replace(microsecond=0).isoformat()
    denials: list[dict[str, Any]] = []
    # Newer sessions are JSONL patches: parse only the lines that hold a denial. Older ones are a
    # single JSON document, which is then the one "line".
    for start, raw in _lines_containing(data, marker):
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        # The request a tool call belongs to carries the time; it precedes the call in the file.
        before = _TIMESTAMP_RE.findall(data, max(0, start - 2_000_000), start)
        last_ts: list[Any] = [_ts_value(before[-1]) if before else None]
        for record, ts in _walk_tool_calls(doc, last_ts):
            confirmed = record.get("isConfirmed")
            if not (isinstance(confirmed, dict) and confirmed.get("type") == COPILOT_DENIED):
                continue
            denials.append(
                {
                    "source": "GitHub Copilot",
                    "at": _iso(ts) or fallback,
                    "session": path.stem,
                    "tool": str(record.get("toolId") or "unknown tool"),
                    "preview": redact(_copilot_preview(record)),
                    "reason": "You denied it",
                    "reason_code": "denied",
                    "by_person": True,
                    "id": f"gh:{record.get('toolCallId') or id(record)}",
                }
            )
    return denials


def _ts_value(raw: bytes) -> Any:
    text = raw.decode("utf-8", errors="replace").strip('"')
    return int(text) if text.isdigit() else text


def _walk_tool_calls(node: Any, last_ts: list[Any]) -> Iterator[tuple[dict[str, Any], Any]]:
    """Depth-first, in document order, remembering the most recent request timestamp seen."""
    if isinstance(node, dict):
        if isinstance(node.get("timestamp"), (int, float, str)):
            last_ts[0] = node["timestamp"]
        if node.get("kind") == "toolInvocationSerialized":
            yield node, last_ts[0]
            return
        for value in node.values():
            yield from _walk_tool_calls(value, last_ts)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_tool_calls(value, last_ts)


def _copilot_preview(record: dict[str, Any]) -> str:
    data = record.get("toolSpecificData") or {}
    if isinstance(data, dict):
        command = data.get("commandLine")
        if isinstance(command, dict):
            return str(command.get("original") or command.get("forDisplay") or "")
        for key in ("uri", "url", "path", "filePath", "query"):
            if data.get(key):
                value = data[key]
                return str(value.get("path") if isinstance(value, dict) else value)
    message = record.get("invocationMessage") or record.get("pastTenseMessage")
    if isinstance(message, dict):
        return str(message.get("value") or "")
    return str(message or "")


def _iso(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 10_000_000_000 else value
        return datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=0).isoformat()
    text = str(value)
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except ValueError:
        return text
