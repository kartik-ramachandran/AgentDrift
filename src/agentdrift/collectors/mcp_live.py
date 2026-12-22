"""Opt-in: ask each MCP server which tools it exposes (tools/list) and snapshot them.

A server's tool names, descriptions and schemas reach the model as instructions, and they can
change on the server side without any config file changing ("rug pull" / tool poisoning).
This collector makes those visible to the same approve/check cycle.

Safety: launching a stdio server runs a command from a config file. `scan.collect` only calls
this for servers whose launch config already matches the approved baseline, unless the caller
is approving (a person running the tool on purpose).
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from typing import Any

from ..model import Surface, canonical_json
from ..util import text_value

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "agentdrift", "version": "0.1.0"}
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class LiveError(Exception):
    pass


def expand(value: str, env: dict[str, str] | None = None) -> str:
    env = env if env is not None else dict(os.environ)
    return _VAR_RE.sub(lambda m: env.get(m.group(1), m.group(2) or ""), value)


def list_tools(cfg: dict[str, Any], timeout: float = 20.0) -> dict[str, Any]:
    transport = str(cfg.get("type") or cfg.get("transport") or ("http" if cfg.get("url") else "stdio")).lower()
    if transport == "stdio":
        return _StdioSession(cfg, timeout).run()
    if transport in {"http", "streamable-http", "streamable_http"}:
        return _HttpSession(cfg, timeout).run()
    raise LiveError(f"transport '{transport}' is not supported for live listing (stdio and http are)")


def live_tools_surface(server: Surface, listing: dict[str, Any]) -> Surface:
    fields: dict[str, Any] = {}
    info = listing.get("serverInfo") or {}
    if info.get("version"):
        fields["server.version"] = str(info["version"])
    if listing.get("instructions"):
        fields["prompt"] = text_value(listing["instructions"])
    names = []
    for tool in listing.get("tools", []):
        name = str(tool.get("name", "?"))
        names.append(name)
        if tool.get("description"):
            fields[f"tool.{name}.description"] = text_value(tool["description"])
        if tool.get("title"):
            fields[f"tool.{name}.title"] = str(tool["title"])
        fields[f"tool.{name}.input_schema"] = canonical_json(tool.get("inputSchema", {}))
        if tool.get("annotations"):
            fields[f"tool.{name}.annotations"] = canonical_json(tool["annotations"])
    fields["tools"] = names
    return Surface(
        id=live_id(server.id),
        kind="mcp.live_tools",
        source=server.source,
        fields=fields,
        label=server.label.replace("MCP server", "live tools of MCP server"),
    )


def live_id(server_id: str) -> str:
    return server_id.replace("mcp:", "mcp-live:", 1)


class _Session:
    def __init__(self, cfg: dict[str, Any], timeout: float):
        self.cfg = cfg
        self.timeout = timeout
        self._next_id = 0

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        raise NotImplementedError

    def notify(self, method: str) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def new_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def run(self) -> dict[str, Any]:
        try:
            init = self.request(
                "initialize",
                {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO},
            )
            self.notify("notifications/initialized")
            tools: list[dict[str, Any]] = []
            cursor = None
            for _ in range(50):  # pagination guard
                result = self.request("tools/list", {"cursor": cursor} if cursor else {})
                tools.extend(result.get("tools", []))
                cursor = result.get("nextCursor")
                if not cursor:
                    break
            return {"serverInfo": init.get("serverInfo"), "instructions": init.get("instructions"), "tools": tools}
        finally:
            self.close()


class _StdioSession(_Session):
    def __init__(self, cfg: dict[str, Any], timeout: float):
        super().__init__(cfg, timeout)
        env = dict(os.environ)
        env.update({k: expand(str(v)) for k, v in (cfg.get("env") or {}).items()})
        command = expand(str(cfg.get("command", "")))
        resolved = shutil.which(command) or command
        args = [expand(str(a)) for a in cfg.get("args") or []]
        try:
            self.proc = subprocess.Popen(
                [resolved, *args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
                cwd=expand(str(cfg["cwd"])) if cfg.get("cwd") else None,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
        except OSError as exc:
            raise LiveError(f"could not start '{command}': {exc}") from exc
        self.lines: "queue.Queue[str | None]" = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _send(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(message) + "\n")
            self.proc.stdin.flush()
        except OSError as exc:
            raise LiveError(f"server closed its input: {exc}") from exc

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        rid = self.new_id()
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            try:
                line = self.lines.get(timeout=self.timeout)
            except queue.Empty as exc:
                raise LiveError(f"timed out after {self.timeout:.0f}s waiting for '{method}'") from exc
            if line is None:
                raise LiveError(f"server exited before answering '{method}'")
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue  # servers sometimes log to stdout
            if message.get("id") == rid and ("result" in message or "error" in message):
                if "error" in message:
                    raise LiveError(f"'{method}' failed: {message['error']}")
                return message["result"]

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


class _HttpSession(_Session):
    def __init__(self, cfg: dict[str, Any], timeout: float):
        super().__init__(cfg, timeout)
        self.url = expand(str(cfg["url"]))
        self.headers = {k: expand(str(v)) for k, v in (cfg.get("headers") or {}).items()}
        self.session_id: str | None = None

    def _post(self, message: dict[str, Any]) -> tuple[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self.headers,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
            headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        req = urllib.request.Request(self.url, data=json.dumps(message).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                self.session_id = resp.headers.get("Mcp-Session-Id") or self.session_id
                return resp.headers.get("Content-Type", ""), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise LiveError(f"HTTP {exc.code} from {self.url}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LiveError(f"could not reach {self.url}: {exc}") from exc

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        rid = self.new_id()
        ctype, body = self._post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        candidates: list[str] = []
        if "text/event-stream" in ctype:
            candidates = [line[5:].strip() for line in body.splitlines() if line.startswith("data:")]
        else:
            candidates = [body]
        for raw in candidates:
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                continue
            for item in message if isinstance(message, list) else [message]:
                if item.get("id") == rid:
                    if "error" in item:
                        raise LiveError(f"'{method}' failed: {item['error']}")
                    return item.get("result", {})
        raise LiveError(f"no answer to '{method}' in response from {self.url}")

    def notify(self, method: str) -> None:
        self._post({"jsonrpc": "2.0", "method": method})
