"""Render findings as terminal text, JSON, Markdown (PR comments) or GitHub Actions annotations."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter, defaultdict
from typing import Iterable

from .model import Finding, Severity

ICONS = {Severity.CRITICAL: "CRIT", Severity.HIGH: "HIGH", Severity.MEDIUM: "MED ", Severity.LOW: "LOW ", Severity.INFO: "INFO"}
COLORS = {Severity.CRITICAL: "\033[1;97;41m", Severity.HIGH: "\033[1;31m", Severity.MEDIUM: "\033[33m", Severity.LOW: "\033[36m", Severity.INFO: "\033[2m"}
RESET = "\033[0m"
MD_BADGE = {Severity.CRITICAL: "🟥 critical", Severity.HIGH: "🟧 high", Severity.MEDIUM: "🟨 medium", Severity.LOW: "🟦 low", Severity.INFO: "⬜ info"}


def summary_counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {str(s): counts.get(s, 0) for s in sorted(Severity, reverse=True)}


def verdict(findings: list[Finding], fail_on: Severity) -> tuple[bool, str]:
    failing = [f for f in findings if f.severity >= fail_on]
    if not findings:
        return False, "No drift: every agent surface matches the approved baseline."
    if failing:
        return True, f"Drift needs review: {len(failing)} change(s) at or above '{fail_on}'."
    return False, f"Drift below the '{fail_on}' threshold: {len(findings)} change(s), none blocking."


def render_text(findings: list[Finding], fail_on: Severity, warnings: list[str], max_diff_lines: int = 40, color: bool | None = None) -> str:
    use_color = _want_color() if color is None else color
    paint = (lambda s, sev: f"{COLORS[sev]}{s}{RESET}") if use_color else (lambda s, sev: s)
    out: list[str] = []
    by_surface: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_surface[finding.surface_id].append(finding)
    order = sorted(by_surface, key=lambda sid: (-max(int(f.severity) for f in by_surface[sid]), sid))
    for sid in order:
        group = by_surface[sid]
        out.append(f"\n{sid}  ({group[0].source})")
        for finding in group:
            out.append(f"  {paint(ICONS[finding.severity], finding.severity)}  {finding.message}")
            if finding.diff:
                lines = finding.diff.splitlines()
                for line in lines[:max_diff_lines]:
                    out.append("        " + _color_diff_line(line, use_color))
                if len(lines) > max_diff_lines:
                    out.append(f"        ... {len(lines) - max_diff_lines} more diff lines")
    for warning in warnings:
        out.append(f"warning: {warning}")
    counts = summary_counts(findings)
    failed, text = verdict(findings, fail_on)
    out.append("")
    out.append("  ".join(f"{k}: {v}" for k, v in counts.items()))
    out.append(text)
    if findings:
        out.append("Review the changes, then record approval with: agentdrift approve --note \"why\"")
    return "\n".join(out).lstrip("\n") + "\n"


def render_json(findings: list[Finding], fail_on: Severity, warnings: list[str]) -> str:
    failed, text = verdict(findings, fail_on)
    payload = {
        "drift": bool(findings),
        "failed": failed,
        "fail_on": str(fail_on),
        "summary": summary_counts(findings),
        "verdict": text,
        "findings": [f.to_dict() for f in findings],
        "warnings": warnings,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n"


def render_markdown(findings: list[Finding], fail_on: Severity, warnings: list[str], max_diff_lines: int = 60) -> str:
    failed, text = verdict(findings, fail_on)
    head = "❌" if failed else ("⚠️" if findings else "✅")
    out = [f"## {head} Agent change detector", "", text, ""]
    if findings:
        counts = summary_counts(findings)
        out.append(" · ".join(f"**{v}** {k}" for k, v in counts.items() if v))
        out += ["", "| Severity | Surface | Change |", "|---|---|---|"]
        for f in findings:
            out.append(f"| {MD_BADGE[f.severity]} | `{f.source or f.surface_id}` | {_md_cell(f.message)} |")
        diffs = [f for f in findings if f.diff]
        for f in diffs:
            lines = f.diff.splitlines()
            shown = "\n".join(lines[:max_diff_lines])
            more = f"\n... {len(lines) - max_diff_lines} more lines" if len(lines) > max_diff_lines else ""
            out += ["", f"<details><summary>{_md_cell(f.message)}</summary>", "", "```diff", shown + more, "```", "</details>"]
        out += ["", "If these changes are intended, approve them with `agentdrift approve --note \"<reason>\"` and commit `.agentdrift/`."]
    if warnings:
        out += ["", "**Warnings**", *[f"- {w}" for w in warnings]]
    return "\n".join(out) + "\n"


def render_github(findings: list[Finding], fail_on: Severity, warnings: list[str]) -> str:
    """GitHub Actions workflow commands: one annotation per finding, on the file that changed."""
    out = []
    for f in findings:
        level = "error" if f.severity >= fail_on else "warning" if f.severity >= Severity.MEDIUM else "notice"
        location = f" file={f.source}" if f.source and not f.source.startswith(("~", "/")) and " " not in f.source else ""
        title = f"agent drift ({f.severity})"
        out.append(f"::{level}{location},title={_gh_escape(title, prop=True)}::{_gh_escape(f.message)}")
    for warning in warnings:
        out.append(f"::warning title=agentdrift::{_gh_escape(warning)}")
    out.append(verdict(findings, fail_on)[1])
    return "\n".join(out) + "\n"


RENDERERS = {"text": render_text, "json": render_json, "markdown": render_markdown, "github": render_github}


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _gh_escape(text: str, prop: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def _color_diff_line(line: str, color: bool) -> str:
    if not color:
        return line
    if line.startswith("+") and not line.startswith("+++"):
        return f"\033[32m{line}{RESET}"
    if line.startswith("-") and not line.startswith("---"):
        return f"\033[31m{line}{RESET}"
    if line.startswith("@@"):
        return f"\033[36m{line}{RESET}"
    return line


def _want_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()
