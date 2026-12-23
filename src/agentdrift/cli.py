"""agentdrift command line: scan, check, approve, reject, history, signers, serve, init."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .baseline import BASELINE_FILE, DEFAULT_DIR, LOG_FILE, Baseline, default_approver
from .config import TEMPLATE
from .model import Severity
from .report import RENDERERS, render_markdown
from .service import Workspace

EXIT_OK, EXIT_DRIFT, EXIT_ERROR = 0, 1, 2


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    if os.name == "nt":
        os.system("")  # enable ANSI colours in older Windows consoles

    parser = _parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_ERROR
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:
        print(f"agentdrift: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentdrift",
        description="Flag when an agent's tools, prompts or permissions drift from what was approved.",
    )
    parser.add_argument("--version", action="version", version=f"agentdrift {__version__}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", type=Path, default=Path("."), help="project to scan (default: current directory)")
    common.add_argument("--dir", type=Path, default=None, help=f"state directory (default: <root>/{DEFAULT_DIR})")
    common.add_argument("--user", action="store_true", default=None, help="also scan ~/.claude, ~/.claude.json and managed settings")
    common.add_argument("--live-mcp", action="store_true", default=None, help="also snapshot live MCP tool lists (starts servers)")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p = sub.add_parser("check", parents=[common], help="compare current agent config with the approved baseline")
    p.add_argument("--format", choices=sorted(RENDERERS), default="text")
    p.add_argument("--fail-on", type=Severity.parse, default=None, help="lowest severity that fails the check (default: high)")
    p.add_argument("--output", type=Path, help="also write the report to this file")
    p.add_argument("--max-diff-lines", type=int, default=40)
    p.add_argument(
        "--baseline-ref",
        metavar="GIT_REF",
        help="compare against the baseline committed at this ref (e.g. origin/main) to show what a PR asks reviewers to approve",
    )
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("approve", parents=[common], help="record the current state as approved")
    p.add_argument("--only", action="append", metavar="SURFACE", help="approve only these surface ids (glob; repeatable)")
    p.add_argument("--note", default="", help="why these changes are approved (kept in the audit log)")
    p.add_argument("--dry-run", action="store_true", help="show what would be approved without writing")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("reject", parents=[common], help="record that pending changes are not accepted")
    p.add_argument("--only", action="append", metavar="SURFACE", required=True, help="surface ids to reject (glob; repeatable)")
    p.add_argument("--note", required=True, help="why the change is rejected / what should happen instead")
    p.set_defaults(func=cmd_reject)

    p = sub.add_parser("history", parents=[common], help="show approvals and rejections")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--surface", help="only decisions touching these surface ids (glob)")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("signers", parents=[common], help="manage who may approve (.agentdrift/allowed_signers)")
    p.add_argument("action", choices=["add", "list"])
    p.add_argument("--principal", help="name to record for your key (default: git user.email)")
    p.set_defaults(func=cmd_signers)

    p = sub.add_parser("serve", parents=[common], help="review and approve drift in a local web dashboard")
    p.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default: 8765; 0 picks a free one)")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    p.add_argument("--agent-logs", action="store_true", default=None,
                   help="also show tool calls Claude Code / Copilot recorded as denied (reads local session transcripts)")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("desktop", parents=[common], help="tray icon that watches for drift and notifies you (never decides)")
    p.add_argument("--port", type=int, default=8765, help="dashboard port on 127.0.0.1 the notifications open (default: 8765)")
    p.add_argument("--interval", type=int, default=300, help="seconds between scans (default: 300, at least 30)")
    p.add_argument("--agent-logs", action="store_true", default=None, help="also show runtime denials in the dashboard it hosts")
    p.add_argument("--install", action="store_true", help="start it at every Windows sign-in, start it now in the background, and open the app")
    p.add_argument("--hub", metavar="URL", help="first setup only: the organisation's hub people sign in through (later: Settings)")
    p.add_argument("--open", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--uninstall", action="store_true", help="stop starting it at sign-in, then exit")
    p.add_argument("--once", action="store_true", help="scan once, print what it would notify about, and exit")
    p.set_defaults(func=cmd_desktop)

    p = sub.add_parser("scan", parents=[common], help="print the current inventory of agent surfaces")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("init", parents=[common], help=f"write {DEFAULT_DIR}/config.yaml")
    p.set_defaults(func=cmd_init)
    return parser


def _workspace(args: argparse.Namespace) -> Workspace:
    return Workspace.open(args.root, args.dir, args.user, args.live_mcp)


def cmd_check(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if args.baseline_ref:
        where = f"{args.baseline_ref}:{BASELINE_FILE}"
        loaded = Baseline.from_git(ws.root, args.baseline_ref, ws.baseline_path)
        evaluation = ws.evaluate(loaded or Baseline(), loaded is not None)
    else:
        where = str(ws.baseline_path)
        evaluation = ws.evaluate()
    warnings = list(evaluation.result.warnings)
    if not evaluation.baseline_exists:
        warnings.insert(0, f"no approved baseline at {where}; everything is reported as new. Run `agentdrift approve` to create one.")
    findings = evaluation.findings
    fail_on = args.fail_on or ws.config.fail_on
    renderer = RENDERERS[args.format]
    if args.format == "text":
        report = renderer(findings, fail_on, warnings, max_diff_lines=args.max_diff_lines)
    else:
        report = renderer(findings, fail_on, warnings)
    sys.stdout.write(report)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if args.format == "github" and summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(render_markdown(findings, fail_on, warnings))
    return EXIT_DRIFT if any(f.severity >= fail_on for f in findings) else EXIT_OK


def cmd_approve(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if ws.options.live_mcp:
        # A person is approving on purpose, so servers may be started even if their config is new.
        ws.options.live_requires_approval = False
        print("note: --live-mcp starts each configured MCP server to read its tool list.", file=sys.stderr)
    changes, evaluation = ws.approve(note=args.note, only=args.only, dry_run=args.dry_run)
    for warning in evaluation.result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    for sid, reason in evaluation.result.unverified.items():
        print(f"warning: {sid} not approved - {reason}", file=sys.stderr)
    effective = [c for c in changes if c.action != "unchanged"]
    if args.only and not changes:
        print(f"no surface matches {args.only}", file=sys.stderr)
        return EXIT_ERROR
    if not effective:
        print("Nothing to approve: the baseline already matches.")
        return EXIT_OK
    worst = evaluation.worst_by_surface()
    verb = "Would approve" if args.dry_run else "Approved"
    print(f"{verb} {len(effective)} change(s) as {default_approver()}:")
    for change in effective:
        sev = worst.get(change.surface_id)
        print(f"  {change.action:<9} {change.surface_id}" + (f"  [{sev}]" if sev is not None else ""))
    if not args.dry_run:
        signed = "signed" if ws.signing_key() else "NOT signed (no SSH key found)"
        print(f"Wrote {ws.baseline_path} and appended to {LOG_FILE} ({signed}). Commit both.")
    return EXIT_OK


def cmd_reject(args: argparse.Namespace) -> int:
    import fnmatch

    ws = _workspace(args)
    evaluation = ws.evaluate()
    pending = sorted({f.surface_id for f in evaluation.findings if f.change != "unverified"})
    chosen = [sid for sid in pending if any(fnmatch.fnmatchcase(sid, pat) or sid == pat for pat in args.only)]
    if not chosen:
        print(f"no pending change matches {args.only}", file=sys.stderr)
        return EXIT_ERROR
    current = evaluation.result.surfaces
    expected = {sid: current[sid].fingerprint() if sid in current else None for sid in chosen}
    ws.reject(args.note, expected)
    print(f"Rejected {len(chosen)} change(s) as {default_approver()}:")
    for sid in chosen:
        print(f"  {sid}")
    print("They stay unapproved, so `agentdrift check` keeps failing until they are reverted or approved.")
    return EXIT_OK


def cmd_history(args: argparse.Namespace) -> int:
    import fnmatch

    from .baseline import read_decisions

    ws = _workspace(args)
    entries = list(reversed(read_decisions(ws.log_path)))
    if args.surface:
        entries = [e for e in entries if any(fnmatch.fnmatchcase(c.get("surface", ""), args.surface) for c in e.get("changes") or [])]
    entries = entries[: args.limit]
    if args.format == "json":
        print(json.dumps([{k: v for k, v in e.items() if k != "signature"} | {"signed": bool(e.get("signature"))} for e in entries], indent=2))
        return EXIT_OK
    if not entries:
        print("No decisions recorded yet.")
    for e in entries:
        mark = "APPROVED" if e["decision"] == "approve" else "REJECTED"
        signed = "signed" if e.get("signature") else "unsigned"
        print(f"{e.get('at', '?')}  {mark:<8} by {e.get('by', '?')}  ({signed})")
        if e.get("note"):
            print(f"    \u201c{e['note']}\u201d")
        for c in e.get("changes") or []:
            print(f"    {c.get('action', ''):<9} {c.get('surface')}")
    return EXIT_OK


def cmd_signers(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if args.action == "add":
        print(ws.add_signer(args.principal))
        print(f"Commit {ws.signers_path} and protect it with CODEOWNERS: from now on `check` only trusts approvals signed by listed keys.")
        return EXIT_OK
    if not ws.signers_path.is_file():
        print("No allowed_signers file: approvals are recorded but not verified.")
        return EXIT_OK
    for line in ws.signers_path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            parts = line.split()
            print(f"{parts[0]}  {parts[-2] if len(parts) >= 3 else ''} {parts[-1][:24]}...")
    return EXIT_OK


def cmd_serve(args: argparse.Namespace) -> int:
    from .server import serve

    ws = _workspace(args)
    agent_logs = ws.config.agent_logs if args.agent_logs is None else args.agent_logs
    return serve(ws, port=args.port, open_browser=not args.no_browser, agent_logs=agent_logs)


def cmd_desktop(args: argparse.Namespace) -> int:
    from . import desktop

    if args.uninstall:
        desktop.set_startup(False)
        print("agentdrift desktop will no longer start when you sign in.")
        return EXIT_OK
    if args.hub:
        try:
            done = desktop.connect_hub(args.hub)
        except ValueError as exc:
            print(f"agentdrift desktop: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if done == "connected":
            print(f"This app now signs in through {args.hub.rstrip('/')}.")
    if args.root == Path(".") and (args.install or args.open):
        # installed for the whole computer: watch this person's own agent config, not whatever folder the installer ran in
        desktop.MACHINE_ROOT.mkdir(parents=True, exist_ok=True)
        args.root, args.user = desktop.MACHINE_ROOT, True
    ws = _workspace(args)
    if args.once:
        return desktop.run_once(ws)
    # the same options again when it starts at sign-in
    again = [*(["--user"] if args.user else []), *(["--live-mcp"] if args.live_mcp else []), *(["--dir", str(args.dir.resolve())] if args.dir else []),
             *(["--port", str(args.port)] if args.port != 8765 else []), *(["--interval", str(args.interval)] if args.interval != 300 else []),
             *(["--agent-logs"] if args.agent_logs else [])]
    if args.install:
        desktop.set_startup(True, desktop.startup_command(ws.root, again))
        desktop.start_detached(desktop.startup_argv(ws.root, [*again, "--open"]))
        print("agentdrift is running: look for its icon by the clock. It starts again whenever you sign in to Windows.")
        print("Sign in in the browser window that opens.")
        return EXIT_OK
    agent_logs = ws.config.agent_logs if args.agent_logs is None else args.agent_logs
    agent = desktop.DesktopAgent(ws, port=args.port, interval=args.interval, agent_logs=agent_logs, startup_args=again)
    agent.open_on_start = args.open
    return agent.run()


def cmd_scan(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    baseline, _ = ws.load_baseline()
    from .scan import collect

    result = collect(ws.root, ws.options, baseline.surfaces)
    if args.format == "json":
        payload = {
            "surfaces": {sid: s.to_dict() | {"fingerprint": s.fingerprint()} for sid, s in result.surfaces.items()},
            "unverified": result.unverified,
            "warnings": result.warnings,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return EXIT_OK
    if not result.surfaces:
        print("No agent surfaces found.")
    for sid, surface in result.surfaces.items():
        approved = baseline.surfaces.get(sid)
        status = "approved" if approved and approved.fingerprint() == surface.fingerprint() else ("changed" if approved else "new")
        print(f"{status:<9}{surface.label}  [{sid}]")
        for key, value in surface.fields.items():
            if isinstance(value, str) and ("\n" in value or len(value) > 90):
                value = f"<{len(value.splitlines())} lines, {len(value)} chars>"
            print(f"           {key}: {value}")
    for sid, reason in result.unverified.items():
        print(f"unverified {sid}: {reason}")
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return EXIT_OK


def cmd_init(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    path = ws.state_dir / "config.yaml"
    if path.exists():
        print(f"{path} already exists; leaving it as is.")
    else:
        ws.state_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(TEMPLATE, encoding="utf-8")
        print(f"Wrote {path}.")
    print("Next: review `agentdrift scan`, then run `agentdrift approve --note \"initial baseline\"` and commit .agentdrift/.")
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
