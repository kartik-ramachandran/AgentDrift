"""Walk a project (and optionally this machine's user config) and collect every agent surface.

Covers Claude Code, Claude Managed Agents, MCP, GitHub Copilot (repo files, VS Code, CLI),
Microsoft 365 Copilot declarative agents and Ollama.
"""

from __future__ import annotations

import fnmatch
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .collectors import claude_code, copilot, m365, managed_agents, mcp, mcp_live, ollama
from .model import Surface
from .util import read_text, rel, split_frontmatter

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "target", "bin", "obj",
    ".agentdrift", "site-packages", ".next", ".terraform", "coverage",
}
MEMORY_FILES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"}
MCP_FILES = {".mcp.json", "claude_desktop_config.json"}


@dataclass
class ScanOptions:
    include_user: bool = False
    live_mcp: bool = False
    # When True, live listing only launches servers whose config matches the approved baseline.
    live_requires_approval: bool = True
    live_timeout: float = 20.0
    ignore: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    surfaces: dict[str, Surface] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    # Surfaces that exist but could not be read this time (id -> reason); never reported as "removed".
    unverified: dict[str, str] = field(default_factory=dict)

    def add(self, surface: Surface | None) -> None:
        if surface is None:
            return
        if surface.id in self.surfaces:
            self.warnings.append(f"duplicate surface id {surface.id}; keeping the first")
            return
        self.surfaces[surface.id] = surface


def collect(root: Path, options: ScanOptions | None = None, baseline: dict[str, Surface] | None = None) -> ScanResult:
    options = options or ScanOptions()
    root = root.resolve()
    result = ScanResult()
    raw_mcp: dict[str, Any] = {}

    for path in _walk(root):
        _guard(result, path, root, lambda p=path: _classify(p, root, result, raw_mcp))

    if options.include_user:
        _collect_user(root, result, raw_mcp)

    if options.live_mcp:
        _collect_live(result, raw_mcp, options, baseline or {})

    if options.ignore:
        for sid in list(result.surfaces):
            if any(fnmatch.fnmatchcase(sid, pat) for pat in options.ignore):
                del result.surfaces[sid]
        for sid in list(result.unverified):
            if any(fnmatch.fnmatchcase(sid, pat) for pat in options.ignore):
                del result.unverified[sid]
    return result


def _walk(root: Path):
    """Every file under root once: linked directories (symlinks, Windows junctions) are not followed."""
    seen: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.endswith(".egg-info") and not _is_link(Path(dirpath) / d)
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            real = os.path.normcase(os.path.realpath(path))
            if real in seen:
                continue
            seen.add(real)
            yield path


def _is_link(path: Path) -> bool:
    try:
        return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())
    except OSError:
        return True


def _guard(result: ScanResult, path: Path, root: Path, fn: Callable[[], None]) -> None:
    try:
        fn()
    except Exception as exc:  # one unreadable file must not hide the rest
        result.warnings.append(f"could not parse {rel(path, root)}: {exc}")


def _classify(path: Path, root: Path, result: ScanResult, raw_mcp: dict[str, Any], prefix: str = "") -> None:
    parts = path.relative_to(root).parts if _is_under(path, root) else path.parts
    dirs = [p.lower() for p in parts[:-1]]
    name = path.name
    suffix = path.suffix.lower()
    in_claude = ".claude" in dirs

    if in_claude:
        idx = len(dirs) - 1 - dirs[::-1].index(".claude")
        sub = dirs[idx + 1] if idx + 1 < len(dirs) else None
        if sub == "agents" and suffix == ".md":
            result.add(claude_code.subagent_surface(path, root, prefix))
            return
        if sub == "commands" and suffix == ".md":
            result.add(claude_code.command_surface(path, root, prefix))
            return
        if sub == "skills" and name == "SKILL.md":
            result.add(claude_code.skill_surface(path, root, prefix))
            return
        if sub is None and name in {"settings.json", "settings.local.json"}:
            result.add(claude_code.settings_surface(path, root, prefix))
            return
        if sub is None and name in MEMORY_FILES:
            result.add(claude_code.memory_surface(path, root, prefix))
        return

    if _classify_other_agents(path, root, result, dirs, prefix):
        return
    if name in MEMORY_FILES:
        result.add(claude_code.memory_surface(path, root, prefix))
        return
    if name == "managed-settings.json":
        result.add(claude_code.settings_surface(path, root, prefix))
        return
    if name in MCP_FILES or (name == "mcp.json" and dirs and dirs[-1] in {".vscode", ".cursor"}):
        for surface in mcp.mcp_config_surfaces(path, root, prefix, raw_out=raw_mcp):
            result.add(surface)
        return
    if name == "SKILL.md" and "skills" in dirs:
        result.add(claude_code.skill_surface(path, root, prefix))
        return
    if managed_agents.guess_kind(path) or _has_type_marker(path):
        surface = managed_agents.managed_surface(path, root)
        if surface is not None:
            result.add(surface)
            return
        # Claude Code plugins keep subagents in a top-level agents/ directory.
        if suffix == ".md" and dirs and dirs[-1] == "agents":
            front, _ = split_frontmatter(read_text(path))
            if front.get("name") and front.get("description"):
                result.add(claude_code.subagent_surface(path, root, prefix))
    elif suffix == ".md" and dirs and dirs[-1] == "commands" and _is_plugin_dir(path.parent.parent):
        result.add(claude_code.command_surface(path, root, prefix))


def _classify_other_agents(path: Path, root: Path, result: ScanResult, dirs: list[str], prefix: str) -> bool:
    """GitHub Copilot, VS Code chat settings, Ollama Modelfiles, Microsoft 365 Copilot agents."""
    lname = path.name.lower()
    if ".github" in dirs:
        if lname == "copilot-instructions.md" or lname.endswith(".instructions.md"):
            result.add(copilot.instructions_surface(path, root, prefix))
            return True
        if lname.endswith(".prompt.md"):
            result.add(copilot.prompt_file_surface(path, root, prefix))
            return True
        if lname.endswith((".agent.md", ".chatmode.md")):
            result.add(copilot.agent_surface(path, root, prefix))
            return True
        if dirs[-1] == "workflows" and lname in {"copilot-setup-steps.yml", "copilot-setup-steps.yaml"}:
            result.add(copilot.setup_steps_surface(path, root))
            return True
    if lname == "settings.json" and dirs and dirs[-1] == ".vscode":
        result.add(copilot.vscode_settings_surface(path, root, prefix))
        return True
    if lname == "modelfile" or lname.endswith(".modelfile"):
        result.add(ollama.modelfile_surface(path, root))
        return True
    if lname.startswith("declarativeagent") and lname.endswith(".json"):
        result.add(m365.declarative_agent_surface(path, root))
        return True
    return False


def vscode_user_dirs() -> list[Path]:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return [base / product / "User" for product in ("Code", "Code - Insiders", "VSCodium")]


def _collect_copilot_user(root: Path, result: ScanResult, raw_mcp: dict[str, Any]) -> None:
    for user_dir in vscode_user_dirs():
        if not user_dir.is_dir():
            continue
        settings = [user_dir / "settings.json", *sorted(user_dir.glob("profiles/*/settings.json"))]
        for path in settings:
            if path.is_file():
                _guard(result, path, root, lambda p=path: result.add(copilot.vscode_settings_surface(p, root, "user:")))
        mcp_json = user_dir / "mcp.json"
        if mcp_json.is_file():
            _guard(result, mcp_json, root, lambda: [result.add(s) for s in mcp.mcp_config_surfaces(mcp_json, root, "user:", "servers", raw_mcp)])
        prompts = user_dir / "prompts"
        if prompts.is_dir():
            for path in sorted(prompts.rglob("*.md")):
                _guard(result, path, root, lambda p=path: _add_copilot_file(p, root, result, "user:"))

    cli_home = Path(os.environ.get("COPILOT_HOME") or Path.home() / ".copilot")
    if cli_home.is_dir():
        config = cli_home / "config.json"
        if config.is_file():
            _guard(result, config, root, lambda: result.add(copilot.cli_config_surface(config, root)))
        mcp_config = cli_home / "mcp-config.json"
        if mcp_config.is_file():
            _guard(result, mcp_config, root, lambda: [result.add(s) for s in mcp.mcp_config_surfaces(mcp_config, root, "user:", "mcpServers", raw_mcp)])
        for path in sorted((cli_home / "agents").glob("*.md")) if (cli_home / "agents").is_dir() else []:
            _guard(result, path, root, lambda p=path: result.add(copilot.agent_surface(p, root, "user:")))
        for path in sorted((cli_home / "skills").glob("*/SKILL.md")) if (cli_home / "skills").is_dir() else []:
            _guard(result, path, root, lambda p=path: result.add(claude_code.skill_surface(p, root, "user:")))


def _add_copilot_file(path: Path, root: Path, result: ScanResult, prefix: str) -> None:
    lname = path.name.lower()
    if lname.endswith(".prompt.md"):
        result.add(copilot.prompt_file_surface(path, root, prefix))
    elif lname.endswith(".instructions.md"):
        result.add(copilot.instructions_surface(path, root, prefix))
    elif lname.endswith((".agent.md", ".chatmode.md")):
        result.add(copilot.agent_surface(path, root, prefix))


def _collect_ollama(root: Path, result: ScanResult) -> None:
    directory = ollama.models_dir()
    if not directory.is_dir() and not ollama.ollama_env():
        return  # Ollama is not installed here
    _guard(result, directory, root, lambda: [result.add(s) for s in ollama.model_surfaces(directory, root)])
    _guard(result, directory, root, lambda: result.add(ollama.server_surface(root)))


def _has_type_marker(path: Path) -> bool:
    if path.suffix.lower() not in {".yaml", ".yml"} or path.stat().st_size > 512_000:
        return False
    head = read_text(path)[:4000]
    return any(line.strip() in {"type: agent", "type: environment", "type: deployment"} for line in head.splitlines())


def _is_plugin_dir(path: Path) -> bool:
    return (path / ".claude-plugin" / "plugin.json").is_file()


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def managed_settings_candidates() -> list[Path]:
    if sys.platform == "win32":
        return [Path(r"C:\Program Files\ClaudeCode\managed-settings.json"), Path(r"C:\ProgramData\ClaudeCode\managed-settings.json")]
    if sys.platform == "darwin":
        return [Path("/Library/Application Support/ClaudeCode/managed-settings.json")]
    return [Path("/etc/claude-code/managed-settings.json")]


def _collect_user(root: Path, result: ScanResult, raw_mcp: dict[str, Any]) -> None:
    home_claude = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    if home_claude.is_dir():
        for sub, builder, pattern in (
            ("agents", claude_code.subagent_surface, "**/*.md"),
            ("commands", claude_code.command_surface, "**/*.md"),
            ("skills", claude_code.skill_surface, "*/SKILL.md"),
        ):
            base = home_claude / sub
            if base.is_dir():
                for path in sorted(base.glob(pattern)):
                    _guard(result, path, root, lambda p=path, b=builder: result.add(b(p, root, "user:")))
        for name in ("settings.json", "CLAUDE.md"):
            path = home_claude / name
            if path.is_file():
                builder = claude_code.settings_surface if name.endswith(".json") else claude_code.memory_surface
                _guard(result, path, root, lambda p=path, b=builder: result.add(b(p, root, "user:")))
    claude_json = Path.home() / ".claude.json"
    if claude_json.is_file():
        _guard(result, claude_json, root, lambda: [result.add(s) for s in mcp.claude_json_surfaces(claude_json, root, raw_mcp)])
    for path in managed_settings_candidates():
        if path.is_file():
            _guard(result, path, root, lambda p=path: result.add(claude_code.settings_surface(p, root, "managed:")))
    _collect_copilot_user(root, result, raw_mcp)
    _collect_ollama(root, result)


def _collect_live(result: ScanResult, raw_mcp: dict[str, Any], options: ScanOptions, baseline: dict[str, Surface]) -> None:
    for sid, cfg in raw_mcp.items():
        server = result.surfaces.get(sid)
        if server is None:
            continue
        live_sid = mcp_live.live_id(sid)
        if options.live_requires_approval:
            approved = baseline.get(sid)
            if approved is None or approved.fingerprint() != server.fingerprint():
                result.unverified[live_sid] = "launch config is not approved yet, so the server was not started"
                continue
        try:
            listing = mcp_live.list_tools(cfg, timeout=options.live_timeout)
        except mcp_live.LiveError as exc:
            result.unverified[live_sid] = str(exc)
            continue
        result.add(mcp_live.live_tools_surface(server, listing))
