"""One place that turns "this project + this state dir" into findings, and records decisions.

The CLI and the web dashboard both go through here, so they always agree on what has drifted,
who is deciding (taken from the machine, never typed) and whether past approvals are genuine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import signing
from .baseline import (
    BASELINE_FILE, LOG_FILE, ApprovalChange, Baseline, append_decision, append_log, approve, open_rejections, read_decisions,
)
from .config import Config
from .diff import compare
from .model import Finding, Severity, Surface
from .scan import ScanOptions, ScanResult, collect


class StaleReview(Exception):
    """The surfaces changed between the moment a person reviewed them and the moment they decided."""

    def __init__(self, surface_ids: list[str]):
        super().__init__("changed since review: " + ", ".join(surface_ids))
        self.surface_ids = surface_ids


@dataclass
class Workspace:
    root: Path
    state_dir: Path
    config: Config
    options: ScanOptions

    @classmethod
    def open(cls, root: Path, state_dir: Path | None, include_user: bool | None, live_mcp: bool | None) -> "Workspace":
        root = root.resolve()
        if not root.is_dir():
            raise ValueError(f"{root} is not a directory")
        state = (state_dir if state_dir else root / ".agentdrift").resolve()
        config = Config.load(state / "config.yaml")
        options = ScanOptions(
            include_user=config.include_user if include_user is None else include_user,
            live_mcp=config.live_mcp if live_mcp is None else live_mcp,
            ignore=config.ignore,
        )
        return cls(root, state, config, options)

    # --- files ------------------------------------------------------------------------------
    @property
    def baseline_path(self) -> Path:
        return self.state_dir / BASELINE_FILE

    @property
    def log_path(self) -> Path:
        return self.state_dir / LOG_FILE

    @property
    def signers_path(self) -> Path:
        return self.state_dir / signing.SIGNERS_FILE

    def load_baseline(self) -> tuple[Baseline, bool]:
        if self.baseline_path.is_file():
            return Baseline.load(self.baseline_path), True
        return Baseline(), False

    # --- identity & signing ------------------------------------------------------------------
    def who(self) -> dict[str, str]:
        return signing.identity()

    def signing_key(self) -> Path | None:
        return signing.find_key(self.config.signing_key) if signing.ssh_keygen() else None

    def verification_enabled(self) -> bool:
        """Approvals are checked against allowed_signers once that file exists."""
        return self.signers_path.is_file()

    # --- evaluation ---------------------------------------------------------------------------
    def evaluate(self, baseline: Baseline | None = None, exists: bool | None = None) -> "Evaluation":
        if baseline is None:
            baseline, exists = self.load_baseline()
        result = collect(self.root, self.options, baseline.surfaces)
        skipped = live_entries_not_checked(baseline, self.options, result.surfaces)
        compared = {sid: s for sid, s in baseline.surfaces.items() if sid not in skipped}
        findings = compare(compared, result.surfaces, result.unverified, self.config.overrides)
        decisions = read_decisions(self.log_path)
        verified: dict[str, dict[str, Any]] = {}
        if self.verification_enabled():
            verified = self.verify_approvals(baseline, decisions)
            drifted = {f.surface_id for f in findings}
            for sid, status in verified.items():
                if status["ok"] or sid in drifted or sid not in result.surfaces:
                    continue
                surface = baseline.surfaces[sid]
                findings.append(
                    Finding(
                        Severity.HIGH, sid, surface.kind, surface.source, "unsigned_approval",
                        f"{surface.label}: the approved state is not backed by a valid signature from an allowed approver ({status['reason']})",
                    )
                )
            findings.sort(key=lambda f: (-int(f.severity), f.surface_id, f.field, f.item or ""))
        fps = {sid: s.fingerprint() for sid, s in result.surfaces.items()}
        fps.update({sid: None for sid in baseline.surfaces if sid not in result.surfaces})
        rejections = open_rejections(decisions, fps)
        return Evaluation(baseline, bool(exists), result, findings, skipped, decisions, rejections, verified)

    def verify_approvals(self, baseline: Baseline, decisions: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """For each approved surface: the latest approval of exactly that state, and who signed it."""
        cache: dict[int, str | None] = {}
        status: dict[str, dict[str, Any]] = {}
        for sid, surface in baseline.surfaces.items():
            fp = surface.fingerprint()
            entry = next(
                (e for e in reversed(decisions) if e.get("decision") == "approve"
                 and any(c.get("surface") == sid and c.get("to") == fp for c in e.get("changes") or [])),
                None,
            )
            if entry is None:
                status[sid] = {"ok": False, "reason": "no approval of this state in the log", "principal": None}
                continue
            key = id(entry)
            if key not in cache:
                cache[key] = signing.verify(entry, self.signers_path)
            principal = cache[key]
            if principal:
                status[sid] = {"ok": True, "reason": "", "principal": principal}
            else:
                reason = "approval is unsigned" if not entry.get("signature") else "signature invalid or signer not in allowed_signers"
                status[sid] = {"ok": False, "reason": reason, "principal": None}
        return status

    # --- decisions ----------------------------------------------------------------------------
    def approve(
        self,
        note: str,
        only: list[str] | None = None,
        expected: dict[str, str | None] | None = None,
        dry_run: bool = False,
    ) -> tuple[list[ApprovalChange], "Evaluation"]:
        """Approve current state as the person at this machine. With `expected` ({surface id:
        fingerprint seen, None if removed}), approve exactly those ids and refuse when any differs
        from what the person reviewed."""
        evaluation = self.evaluate()
        current = evaluation.result.surfaces
        if expected is not None:
            stale = [sid for sid, fp in expected.items() if (current[sid].fingerprint() if sid in current else None) != fp]
            if stale:
                raise StaleReview(sorted(stale))
        keep = {**evaluation.result.unverified, **evaluation.skipped}
        exact = set(expected) if expected is not None else None
        who = self.who()
        by = signing.display_name(who)
        # Re-approving an unchanged surface still matters when its old approval cannot be verified.
        refresh = {sid for sid, st in evaluation.verified.items() if not st["ok"]}
        changes = approve(evaluation.baseline, current, by=by, note=note, only=only, unverified=keep, exact=exact)
        if refresh:
            changes = [
                ApprovalChange(c.surface_id, "re-signed", c.before, c.after)
                if c.action == "unchanged" and c.surface_id in refresh else c
                for c in changes
            ]
        if not dry_run and any(c.action != "unchanged" for c in changes):
            evaluation.baseline.save(self.baseline_path)
            append_log(self.log_path, by, note, changes, who=who, key=self.signing_key())
        return changes, evaluation

    def reject(self, note: str, expected: dict[str, str | None]) -> list[dict[str, Any]]:
        """Record that a person reviewed these pending changes and does not accept them.

        A rejection changes nothing on disk except the log: the change stays unapproved (check keeps
        failing) until it is reverted, or approved later by someone who disagrees.
        """
        evaluation = self.evaluate()
        current = evaluation.result.surfaces
        pending = {f.surface_id for f in evaluation.findings if f.change != "unverified"}
        stale = sorted(
            sid for sid, fp in expected.items()
            if sid not in pending or (current[sid].fingerprint() if sid in current else None) != fp
        )
        if stale:
            raise StaleReview(stale)
        repeated = sorted(sid for sid in expected if sid in evaluation.rejections)
        if repeated:
            raise ValueError(f"already rejected in exactly this state: {', '.join(repeated)}")
        changes = [
            {
                "surface": sid,
                "action": "rejected",
                "from": evaluation.baseline.surfaces[sid].fingerprint() if sid in evaluation.baseline.surfaces else None,
                "to": fp,
            }
            for sid, fp in sorted(expected.items())
        ]
        who = self.who()
        append_decision(self.log_path, "reject", signing.display_name(who), note, changes, who=who, key=self.signing_key())
        return changes

    def add_signer(self, principal: str | None = None) -> str:
        key = self.signing_key()
        if key is None:
            raise ValueError("no SSH key found to sign with (create one with ssh-keygen, or set signing_key in config.yaml)")
        principal = principal or self.who().get("email") or self.who()["account"]
        line = signing.signer_line(principal, key)
        existing = self.signers_path.read_text(encoding="utf-8").splitlines() if self.signers_path.is_file() else []
        if signing.public_key(key).split()[1] in "\n".join(existing):
            return f"{principal} is already an allowed signer"
        self.signers_path.parent.mkdir(parents=True, exist_ok=True)
        with self.signers_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        return f"added {principal} ({signing.key_fingerprint(key)}) to {self.signers_path.name}"


@dataclass
class Evaluation:
    baseline: Baseline
    baseline_exists: bool
    result: ScanResult
    findings: list[Finding]
    skipped: dict[str, str] = field(default_factory=dict)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    rejections: dict[str, dict[str, Any]] = field(default_factory=dict)
    verified: dict[str, dict[str, Any]] = field(default_factory=dict)

    def worst_by_surface(self) -> dict[str, Severity]:
        worst: dict[str, Severity] = {}
        for finding in self.findings:
            worst[finding.surface_id] = max(worst.get(finding.surface_id, Severity.INFO), finding.severity)
        return worst


def live_entries_not_checked(baseline: Baseline, options: ScanOptions, current: dict[str, Surface]) -> dict[str, str]:
    """Approved live tool listings that this run did not re-read (no --live-mcp): leave them alone."""
    if options.live_mcp:
        return {}
    return {
        sid: "live MCP listing not requested"
        for sid, surface in baseline.surfaces.items()
        if surface.kind == "mcp.live_tools" and sid.replace("mcp-live:", "mcp:", 1) in current
    }
