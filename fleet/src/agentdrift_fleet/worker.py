"""The fleet worker: runs on each machine (scheduled task / cron), reports agent configuration to the hub.

One run:
  1. scans this machine's user-level config (Claude Code, Copilot, Ollama, MCP ...) and each repository
     found under the configured roots, with the same collectors as `agentdrift scan`;
  2. sends fingerprints for everything, and full content only for versions the hub has not seen;
  3. adds new decisions from each repo's .agentdrift/approvals.jsonl and, if enabled, new runtime
     denials recorded by Claude Code and Copilot;
  4. if the hub cannot be reached, keeps the report in an outbox and delivers it, oldest first, next time.

The token lives in a file in the worker's state directory, never on a command line (where it would
show up in process listings and scheduled-task definitions).
"""

from __future__ import annotations

import gzip
import json
import os
import platform
import socket
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentdrift import __version__ as CORE_VERSION
from agentdrift.baseline import BASELINE_FILE, LOG_FILE, Baseline, read_decisions
from agentdrift.model import Surface
from agentdrift.scan import SKIP_DIRS, ScanOptions, collect
from agentdrift.signing import display_name, identity

from . import __version__

SCHEMA = 1
OUTBOX_LIMIT = 200
MAX_DISCOVERY_DEPTH = 3


def default_home() -> Path:
    return Path(os.environ.get("AGENTDRIFT_WORKER_HOME") or Path.home() / ".agentdrift-worker")


@dataclass
class WorkerConfig:
    hub: str
    roots: list[Path] = field(default_factory=list)
    include_user: bool = True
    agent_logs: bool = False
    home: Path = field(default_factory=default_home)
    timeout: float = 60.0

    @property
    def token_file(self) -> Path:
        return self.home / "token"

    @property
    def config_file(self) -> Path:
        return self.home / "config.json"

    @classmethod
    def load(cls, home: Path | None = None) -> "WorkerConfig":
        home = home or default_home()
        path = home / "config.json"
        if not path.is_file():
            raise ValueError(f"worker is not enrolled yet ({path} missing): run `agentdrift-fleet worker enroll` first")
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(hub=data["hub"], roots=[Path(r) for r in data.get("roots", [])], include_user=data.get("include_user", True),
                   agent_logs=data.get("agent_logs", False), home=home)

    def save(self, token: str | None = None) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(json.dumps({"hub": self.hub, "roots": [str(r) for r in self.roots],
                                                "include_user": self.include_user, "agent_logs": self.agent_logs}, indent=2), encoding="utf-8")
        if token:
            self.token_file.write_text(token, encoding="utf-8")
            _restrict(self.token_file)


def _restrict(path: Path) -> None:
    """Owner-only access to the token file (chmod on POSIX, an ACL reset on Windows)."""
    try:
        if os.name == "nt":
            import subprocess

            user = os.environ.get("USERNAME", "")
            if user:
                subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"], capture_output=True, timeout=15)
        else:
            path.chmod(0o600)
    except Exception:
        pass


# --- state -----------------------------------------------------------------------------------------

@dataclass
class WorkerState:
    machine_id: str
    sent: set[str] = field(default_factory=set)           # fingerprints the hub already has
    denials_since: str = ""                                # newest denial timestamp already delivered
    decisions_sent: dict[str, int] = field(default_factory=dict)  # repo root -> log lines delivered

    @classmethod
    def load(cls, home: Path) -> "WorkerState":
        path = home / "state.json"
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            return cls(data["machine_id"], set(data.get("sent", [])), data.get("denials_since", ""), data.get("decisions_sent", {}))
        return cls(str(uuid.uuid4()))

    def save(self, home: Path) -> None:
        home.mkdir(parents=True, exist_ok=True)
        tmp = home / "state.json.tmp"
        tmp.write_text(json.dumps({"machine_id": self.machine_id, "sent": sorted(self.sent), "denials_since": self.denials_since,
                                   "decisions_sent": self.decisions_sent}, indent=1), encoding="utf-8")
        tmp.replace(home / "state.json")


# --- discovery -------------------------------------------------------------------------------------

def discover_repos(root: Path) -> list[Path]:
    """A root that is itself a repository, or the repositories found up to three levels below it."""
    root = root.resolve()
    if (root / ".git").exists():
        return [root]
    found: list[Path] = []

    def walk(path: Path, depth: int) -> None:
        if depth > MAX_DISCOVERY_DEPTH:
            return
        try:
            children = sorted(p for p in path.iterdir() if p.is_dir() and p.name not in SKIP_DIRS and not p.name.startswith("."))
        except OSError:
            return
        for child in children:
            if (child / ".git").exists():
                found.append(child)
            else:
                walk(child, depth + 1)

    walk(root, 1)
    return found or [root]


def git_info(repo: Path) -> dict[str, str]:
    """Name, origin URL and branch, read from .git without running git."""
    info = {"name": repo.name}
    git = repo / ".git"
    try:
        if git.is_file():  # worktree / submodule: "gitdir: <path>"
            git = (repo / git.read_text(encoding="utf-8").split(":", 1)[1].strip()).resolve()
        config = (git / "config").read_text(encoding="utf-8", errors="replace")
        section = None
        for line in config.splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line
            elif section == '[remote "origin"]' and line.startswith("url"):
                info["remote"] = _strip_credentials(line.split("=", 1)[1].strip())
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref:"):
            info["branch"] = head.rsplit("/", 1)[-1]
    except (OSError, IndexError):
        pass
    return info


def _strip_credentials(url: str) -> str:
    if "://" in url and "@" in url.split("://", 1)[1].split("/", 1)[0]:
        scheme, rest = url.split("://", 1)
        return f"{scheme}://{rest.split('@', 1)[1]}"
    return url


# --- report ----------------------------------------------------------------------------------------

def build_report(cfg: WorkerConfig, state: WorkerState) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (report, bookkeeping) where bookkeeping is applied to the state once the hub accepts it."""
    who = identity()
    scopes: list[dict[str, Any]] = []
    included: set[str] = set()
    decisions: list[dict[str, Any]] = []
    decision_counts: dict[str, int] = {}

    def scope_payload(name: str, root: str, repo: dict[str, str], surfaces: dict[str, Surface], approved: dict[str, bool | None]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for sid, s in surfaces.items():
            fp = s.fingerprint()
            item: dict[str, Any] = {"kind": s.kind, "label": s.label, "source": s.source, "fingerprint": fp, "approved": approved.get(sid)}
            if fp not in state.sent:
                item["fields"] = s.fields
                included.add(fp)
            out[sid] = item
        return {"scope": name, "root": root, "repo": repo, "surfaces": out}

    if cfg.include_user:
        empty = cfg.home / "empty-root"
        empty.mkdir(parents=True, exist_ok=True)
        result = collect(empty, ScanOptions(include_user=True))
        scopes.append(scope_payload("machine", "~", {"name": "this machine"}, result.surfaces, {}))

    for root in cfg.roots:
        for repo in discover_repos(root):
            result = collect(repo, ScanOptions())
            state_dir = repo / ".agentdrift"
            approved: dict[str, bool | None] = {}
            if (state_dir / BASELINE_FILE).is_file():
                try:
                    baseline = Baseline.load(state_dir / BASELINE_FILE)
                    approved = {sid: (sid in baseline.surfaces and baseline.surfaces[sid].fingerprint() == s.fingerprint())
                                for sid, s in result.surfaces.items()}
                except (OSError, ValueError):
                    approved = {}
            info = git_info(repo)
            if result.surfaces:
                scopes.append(scope_payload(f"repo:{repo}", str(repo), info, result.surfaces, approved))
            entries = read_decisions(state_dir / LOG_FILE)
            already = state.decisions_sent.get(str(repo), 0)
            for entry in entries[already:]:
                decisions.append({"scope": f"repo:{repo}", "repo": info.get("name"), "entry": entry})
            decision_counts[str(repo)] = len(entries)

    denials: list[dict[str, Any]] = []
    newest = state.denials_since
    if cfg.agent_logs:
        from agentdrift.agentlogs import collect_denials

        for d in collect_denials(None):
            if (d.get("at") or "") > state.denials_since:
                denials.append(d)
                newest = max(newest, d.get("at") or "")

    report = {
        "schema": SCHEMA,
        "machine": {"id": state.machine_id, "hostname": socket.gethostname(), "os": f"{platform.system()} {platform.release()}",
                    "identity": display_name(who), "version": f"fleet {__version__} / core {CORE_VERSION}"},
        "collected_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "scopes": scopes,
        "decisions": decisions,
        "denials": denials,
    }
    return report, {"included": included, "denials_since": newest, "decision_counts": decision_counts}


# --- transport -------------------------------------------------------------------------------------

class HubError(Exception):
    def __init__(self, message: str, retry: bool):
        super().__init__(message)
        self.retry = retry


def send(cfg: WorkerConfig, token: str, report: dict[str, Any]) -> dict[str, Any]:
    body = gzip.compress(json.dumps(report, ensure_ascii=False, default=str).encode("utf-8"))
    req = urllib.request.Request(
        cfg.hub.rstrip("/") + "/api/v1/ingest", data=body, method="POST",
        headers={"Content-Type": "application/json", "Content-Encoding": "gzip", "Authorization": f"Bearer {token}",
                 "User-Agent": f"agentdrift-fleet/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=cfg.timeout) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        # 4xx (bad token, wrong machine, invalid report) will not fix itself by retrying.
        raise HubError(f"hub answered HTTP {exc.code}: {detail}", retry=exc.code >= 500 or exc.code == 429) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HubError(f"could not reach the hub at {cfg.hub}: {exc}", retry=True) from exc


def _outbox(cfg: WorkerConfig) -> Path:
    return cfg.home / "outbox"


def _queue(cfg: WorkerConfig, report: dict[str, Any]) -> Path:
    box = _outbox(cfg)
    box.mkdir(parents=True, exist_ok=True)
    path = box / f"{int(time.time() * 1000)}.json.gz"
    path.write_bytes(gzip.compress(json.dumps(report, default=str).encode("utf-8")))
    for old in sorted(box.glob("*.json.gz"))[:-OUTBOX_LIMIT]:
        old.unlink(missing_ok=True)
    return path


def flush_outbox(cfg: WorkerConfig, token: str, log=print) -> int:
    delivered = 0
    for path in sorted(_outbox(cfg).glob("*.json.gz")) if _outbox(cfg).is_dir() else []:
        report = json.loads(gzip.decompress(path.read_bytes()))
        send(cfg, token, report)
        path.unlink()
        delivered += 1
    if delivered:
        log(f"delivered {delivered} queued report(s)")
    return delivered


def run_once(cfg: WorkerConfig, log=print) -> int:
    """One scan + report. Exit code: 0 delivered, 1 queued for later, 2 rejected by the hub."""
    token = cfg.token_file.read_text(encoding="utf-8").strip() if cfg.token_file.is_file() else os.environ.get("AGENTDRIFT_FLEET_TOKEN", "")
    if not token:
        log("no token: run `agentdrift-fleet worker enroll` or set AGENTDRIFT_FLEET_TOKEN")
        return 2
    state = WorkerState.load(cfg.home)
    report, book = build_report(cfg, state)
    n_surfaces = sum(len(s["surfaces"]) for s in report["scopes"])
    try:
        flush_outbox(cfg, token, log)
        result = send(cfg, token, report)
    except HubError as exc:
        if not exc.retry:
            log(f"rejected: {exc}")
            return 2
        path = _queue(cfg, report)
        state.sent |= book["included"]  # the queued report carries this content
        state.denials_since = book["denials_since"]
        state.decisions_sent.update(book["decision_counts"])
        state.save(cfg.home)
        log(f"hub unreachable, queued {path.name}: {exc}")
        return 1
    state.sent |= book["included"]
    state.sent -= set(result.get("missing") or [])  # the hub lost or never got these: resend content
    state.denials_since = book["denials_since"]
    state.decisions_sent.update(book["decision_counts"])
    state.save(cfg.home)
    log(f"reported {n_surfaces} surfaces in {len(report['scopes'])} scope(s), {len(report['denials'])} new denial(s); "
        f"hub recorded {result.get('events', 0)} change event(s)")
    return 0


def run_forever(cfg: WorkerConfig, interval: float, log=print) -> None:
    while True:
        try:
            run_once(cfg, log)
        except Exception as exc:  # keep the worker alive across unexpected errors
            log(f"run failed: {exc}")
        time.sleep(interval)


def scheduled_task_command(minutes: int, home: Path) -> list[str]:
    """Windows Task Scheduler command for this user, running at logon and every N minutes."""
    python = Path(sys.executable)
    pythonw = python.with_name("pythonw.exe")
    exe = pythonw if pythonw.is_file() else python
    action = f'"{exe}" -m agentdrift_fleet worker run --once --home "{home}"'
    return ["schtasks", "/Create", "/F", "/SC", "MINUTE", "/MO", str(minutes), "/TN", "agentdrift-fleet-worker", "/TR", action]
