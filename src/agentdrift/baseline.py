"""The approved baseline (committed to the repo) and the append-only approval log."""

from __future__ import annotations

import fnmatch
import getpass
import json
import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .model import Surface

FORMAT_VERSION = 1
DEFAULT_DIR = ".agentdrift"
BASELINE_FILE = "baseline.json"
LOG_FILE = "approvals.jsonl"


@dataclass
class Approval:
    by: str
    at: str
    note: str = ""


@dataclass
class Baseline:
    surfaces: dict[str, Surface] = field(default_factory=dict)
    approvals: dict[str, Approval] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "Baseline":
        return cls.loads(path.read_text(encoding="utf-8"), str(path))

    @classmethod
    def from_git(cls, root: Path, ref: str, path: Path) -> "Baseline | None":
        """The baseline as committed at `ref` (e.g. the PR's base branch); None if absent there."""
        try:
            inside = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError as exc:
            raise ValueError("--baseline-ref needs the state directory inside --root") from exc
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "show", f"{ref}:{inside}"], capture_output=True, text=True, encoding="utf-8", timeout=30
            )
        except OSError as exc:
            raise ValueError(f"could not run git: {exc}") from exc
        if proc.returncode != 0:
            if "does not exist" in proc.stderr or "exists on disk, but not in" in proc.stderr:
                return None
            raise ValueError(f"git show {ref}:{inside} failed: {proc.stderr.strip()}")
        return cls.loads(proc.stdout, f"{ref}:{inside}")

    @classmethod
    def loads(cls, text: str, origin: str = "baseline") -> "Baseline":
        data = json.loads(text)
        if data.get("version") != FORMAT_VERSION:
            raise ValueError(f"{origin}: unsupported baseline version {data.get('version')!r}")
        baseline = cls()
        for sid, entry in data.get("surfaces", {}).items():
            baseline.surfaces[sid] = Surface.from_dict(sid, entry)
            approval = entry.get("approved") or {}
            baseline.approvals[sid] = Approval(approval.get("by", "?"), approval.get("at", "?"), approval.get("note", ""))
        return baseline

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        surfaces: dict[str, Any] = {}
        for sid in sorted(self.surfaces):
            surface = self.surfaces[sid]
            entry = surface.to_dict()
            entry["fingerprint"] = surface.fingerprint()
            approval = self.approvals.get(sid)
            if approval:
                entry["approved"] = {k: v for k, v in vars(approval).items() if v}
            surfaces[sid] = entry
        payload = {"version": FORMAT_VERSION, "generator": "agentdrift", "surfaces": surfaces}
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")
        tmp.replace(path)


@dataclass
class ApprovalChange:
    surface_id: str
    action: str  # added | updated | removed | unchanged
    before: str | None
    after: str | None


def approve(
    baseline: Baseline,
    current: dict[str, Surface],
    by: str,
    note: str = "",
    only: list[str] | None = None,
    unverified: dict[str, str] | None = None,
    exact: set[str] | None = None,
) -> list[ApprovalChange]:
    """Move the selected current surfaces into the baseline. Returns what changed.

    `only` holds glob patterns (CLI); `exact` holds literal ids (dashboard) - ids built from paths
    such as `app/[id]/CLAUDE.md` are valid globs, so a reviewed selection must not be matched as one.
    """
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    unverified = unverified or {}

    def selected(sid: str) -> bool:
        if exact is not None:
            return sid in exact
        return not only or any(fnmatch.fnmatchcase(sid, pat) or sid == pat for pat in only)

    changes: list[ApprovalChange] = []
    for sid in sorted(set(current) | set(baseline.surfaces)):
        if not selected(sid):
            continue
        old = baseline.surfaces.get(sid)
        new = current.get(sid)
        if new is None:
            if sid in unverified:
                continue  # could not read it this time; keep the last approved state
            del baseline.surfaces[sid]
            baseline.approvals.pop(sid, None)
            changes.append(ApprovalChange(sid, "removed", old.fingerprint() if old else None, None))
            continue
        if old is not None and old.fingerprint() == new.fingerprint() and old.to_dict() == new.to_dict():
            changes.append(ApprovalChange(sid, "unchanged", old.fingerprint(), new.fingerprint()))
            continue
        baseline.surfaces[sid] = new
        baseline.approvals[sid] = Approval(by=by, at=now, note=note)
        changes.append(ApprovalChange(sid, "updated" if old else "added", old.fingerprint() if old else None, new.fingerprint()))
    return changes


def append_log(
    path: Path, by: str, note: str, changes: list[ApprovalChange],
    who: dict[str, str] | None = None, key: Path | None = None,
) -> dict[str, Any] | None:
    effective = [c for c in changes if c.action != "unchanged"]
    if not effective:
        return None
    return append_decision(
        path, "approve", by, note,
        [{"surface": c.surface_id, "action": c.action, "from": c.before, "to": c.after} for c in effective],
        who=who, key=key,
    )


def append_decision(
    path: Path, decision: str, by: str, note: str, changes: list[dict[str, Any]],
    who: dict[str, str] | None = None, key: Path | None = None,
) -> dict[str, Any]:
    """One line in the decision log ("approve" or "reject"), signed when a key is available."""
    from .signing import SigningError, sign  # local import: signing has no dependency on baseline

    path.parent.mkdir(parents=True, exist_ok=True)
    entry: dict[str, Any] = {
        "at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "decision": decision,
        "by": by,
        "note": note,
        "changes": changes,
    }
    if who:
        entry["identity"] = who
    if key is not None:
        try:
            entry["signature"] = sign(entry, key)
        except SigningError as exc:
            entry["signature_error"] = str(exc)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def read_decisions(path: Path) -> list[dict[str, Any]]:
    """Every decision, oldest first. Entries written before rejections existed are approvals."""
    if not path.is_file():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict):
            entry.setdefault("decision", "approve")
            entries.append(entry)
    return entries


def open_rejections(decisions: list[dict[str, Any]], current: dict[str, str | None]) -> dict[str, dict[str, Any]]:
    """Rejections that still apply: the surface is in exactly the state that was rejected.

    `current` maps surface id -> current fingerprint (None when the surface is gone). A later
    approval of the surface, or any further change to it, ends the rejection.
    """
    latest: dict[str, dict[str, Any]] = {}
    for entry in decisions:
        for change in entry.get("changes") or []:
            sid = change.get("surface")
            if not sid:
                continue
            if entry.get("decision") == "reject":
                latest[sid] = {"by": entry.get("by"), "at": entry.get("at"), "note": entry.get("note"), "to": change.get("to")}
            else:
                latest.pop(sid, None)
    return {sid: rej for sid, rej in latest.items() if sid in current and current[sid] == rej["to"]}


def default_approver() -> str:
    """Display name of the person at this machine (git identity, else the OS account)."""
    from .signing import display_name, identity

    return display_name(identity())
