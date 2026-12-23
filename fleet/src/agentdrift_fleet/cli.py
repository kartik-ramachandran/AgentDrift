"""agentdrift-fleet: the hub (central audit service) and the worker (per-machine reporter)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .store import Store, StoreError


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    parser = _parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except (ValueError, OSError, StoreError) as exc:
        print(f"agentdrift-fleet: error: {exc}", file=sys.stderr)
        return 2


def _db(args: argparse.Namespace) -> Store:
    url = args.db or os.environ.get("AGENTDRIFT_HUB_DB")
    if not url:
        raise ValueError("give --db (postgresql://user@host/db) or set AGENTDRIFT_HUB_DB")
    return Store(url)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentdrift-fleet", description="Fleet-wide audit of AI agent configuration.")
    p.add_argument("--version", action="version", version=f"agentdrift-fleet {__version__}")
    sub = p.add_subparsers(metavar="COMMAND")

    # ---- hub
    hub = sub.add_parser("hub", help="the central audit service").add_subparsers(metavar="ACTION")
    db = argparse.ArgumentParser(add_help=False)
    db.add_argument("--db", help="postgresql://user:pass@host:5432/agentdrift (or sqlite:///path for trials); env AGENTDRIFT_HUB_DB")

    s = hub.add_parser("init", parents=[db], help="create or upgrade the database schema")
    s.set_defaults(func=cmd_hub_init)
    s = hub.add_parser("serve", parents=[db], help="run the hub (ingest + audit UI)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8780)
    s.add_argument("--auth", choices=["token", "proxy"], default="token", help="viewer sign-in: viewer tokens, or a header set by a reverse proxy")
    s.add_argument("--proxy-header", default="X-MS-CLIENT-PRINCIPAL-NAME", help="identity header trusted in --auth proxy mode")
    s.add_argument("--secure-cookies", action="store_true", help="mark cookies Secure and send HSTS (use behind HTTPS)")
    s.add_argument("--admins", default="", help="--auth proxy: comma-separated emails that get the admin role")
    s.add_argument("--auditors", default="", help="--auth proxy: comma-separated emails that get the auditor role (everyone else is a user)")
    s.set_defaults(func=cmd_hub_serve)
    s = hub.add_parser("token", parents=[db], help="create, list or revoke tokens")
    s.add_argument("action", choices=["create", "list", "revoke"])
    s.add_argument("--name", help="who or what the token is for (create) / token id (revoke)")
    s.add_argument("--role", choices=["worker", "user", "auditor", "admin", "viewer"], default="worker",
                   help="worker: a machine's reporter; user: sees own machines; auditor: reads everything; admin: everything + people & access")
    s.add_argument("--email", help="owner (worker) or person (user/auditor/admin); required for worker and user tokens")
    s.set_defaults(func=cmd_hub_token)
    s = hub.add_parser("org", parents=[db], help="create the organisation and its first owner")
    s.add_argument("action", choices=["create", "show"])
    s.add_argument("--name", help="organisation name")
    s.add_argument("--owner", help="the first owner's username")
    s.add_argument("--owner-name", help="the first owner's full name")
    s.add_argument("--email", help="the first owner's email")
    s.set_defaults(func=cmd_hub_org)
    s = hub.add_parser("account", parents=[db], help="create, list or reset people's accounts (username + password)")
    s.add_argument("action", choices=["create", "list", "reset"])
    s.add_argument("--username", help="sign-in name, e.g. jane or jane@company.com")
    s.add_argument("--group", choices=["owner", "admin", "user"], default="user",
                   help="owner: everything, incl. the owner list; admin: the fleet, admins, users and settings; user: their own machine")
    s.add_argument("--name", help="full name (default: the username)")
    s.add_argument("--email", help="work email; decides which machines a user-group member sees on the hub")
    s.set_defaults(func=cmd_hub_account)
    s = hub.add_parser("verify", parents=[db], help="check the event hash chain (tamper evidence)")
    s.set_defaults(func=cmd_hub_verify)

    # ---- worker
    worker = sub.add_parser("worker", help="the per-machine reporter").add_subparsers(metavar="ACTION")
    home = argparse.ArgumentParser(add_help=False)
    home.add_argument("--home", type=Path, help="worker state directory (default ~/.agentdrift-worker)")

    s = worker.add_parser("enroll", parents=[home], help="save hub URL, token and what to scan on this machine")
    s.add_argument("--hub", required=True, help="hub base URL, e.g. https://agentdrift.example.com")
    s.add_argument("--root", action="append", type=Path, default=[], help="folder with repositories to watch (repeatable)")
    s.add_argument("--no-user", action="store_true", help="do not report this machine's user-level config")
    s.add_argument("--agent-logs", action="store_true", help="also report tool calls Claude Code / Copilot recorded as denied")
    s.add_argument("--token-stdin", action="store_true", help="read the worker token from stdin (otherwise prompted, hidden)")
    s.set_defaults(func=cmd_worker_enroll)
    s = worker.add_parser("run", parents=[home], help="scan and report (once, or every --interval minutes)")
    s.add_argument("--once", action="store_true")
    s.add_argument("--interval", type=float, default=15.0, help="minutes between runs when not --once")
    s.set_defaults(func=cmd_worker_run)
    s = worker.add_parser("preview", parents=[home], help="print the next report without sending it")
    s.set_defaults(func=cmd_worker_preview)
    s = worker.add_parser("schedule", parents=[home], help="print (or --apply) the Windows scheduled task that runs the worker")
    s.add_argument("--every", type=int, default=15, help="minutes")
    s.add_argument("--apply", action="store_true", help="create the task now (current user, no admin needed)")
    s.set_defaults(func=cmd_worker_schedule)
    return p


# ---- hub commands
def cmd_hub_init(args: argparse.Namespace) -> int:
    store = _db(args)
    store.init()
    print(f"schema ready ({store.dialect})")
    return 0


def cmd_hub_serve(args: argparse.Namespace) -> int:
    from .hub import serve

    store = _db(args)
    store.init()
    split = lambda v: [x.strip() for x in v.split(",") if x.strip()]  # noqa: E731
    return serve(store, args.host, args.port, auth=args.auth, proxy_header=args.proxy_header, secure_cookies=args.secure_cookies,
                 admins=split(args.admins), auditors=split(args.auditors))


def cmd_hub_token(args: argparse.Namespace) -> int:
    from .hub import create_token
    from .ingest import now

    store = _db(args)
    store.init()
    if args.action == "create":
        if not args.name:
            raise ValueError("--name is required")
        if args.role == "worker" and not args.email:
            raise ValueError("worker tokens need --email: the machine's owner, who then sees it when they sign in to the hub")
        token = create_token(store, args.name, args.role, args.email)
        print(f"{args.role} token for {args.name} (shown once, store it safely):\n{token}")
        return 0
    if args.action == "revoke":
        if not args.name:
            raise ValueError("--name <token id> is required")
        with store.tx(write=True) as cx:
            cx.exec("UPDATE tokens SET revoked_at = %s WHERE id = %s AND revoked_at IS NULL", (now(), args.name))
        print(f"revoked {args.name}")
        return 0
    with store.tx() as cx:
        rows = cx.q("SELECT id, name, role, owner_email, created_at, revoked_at, machine_id FROM tokens ORDER BY created_at")
    for r in rows:
        state = f"revoked {r['revoked_at']}" if r["revoked_at"] else "active"
        print(f"{r['id']}  {r['role']:<7}  {r['name']:<28} {(r['owner_email'] or '-'):<32} {state:<28} machine={r['machine_id'] or '-'}")
    return 0


def cmd_hub_org(args: argparse.Namespace) -> int:
    from .hub import create_org, org_info

    store = _db(args)
    if args.action == "show":
        info = org_info(store)
        print(info["name"] if info["exists"] else "no organisation yet")
        return 0
    if not args.name or not args.owner:
        raise ValueError("--name and --owner are required")
    password = create_org(store, args.name, {"username": args.owner, "name": args.owner_name, "email": args.email})
    print(f"organisation {args.name!r} created; owner {args.owner}.")
    print(f"one-time password (shown once; they choose their own at first sign-in):\n{password}")
    return 0


def cmd_hub_account(args: argparse.Namespace) -> int:
    from .hub import create_account, hash_password, log_admin, norm_username, temp_password

    store = _db(args)
    if args.action == "list":
        with store.tx() as cx:
            rows = cx.q("SELECT username, name, email, grp, must_change, disabled_at, last_login FROM accounts ORDER BY grp DESC, username")
        for r in rows:
            state = "disabled" if r["disabled_at"] else "must change password" if r["must_change"] else f"last sign-in {r['last_login'] or 'never'}"
            print(f"{r['username']:<28} {r['grp']:<8} {r['name']:<24} {r['email'] or '':<30} {state}")
        return 0
    if not args.username:
        raise ValueError("--username is required")
    username = norm_username(args.username)
    with store.tx(write=True) as cx:
        if args.action == "create":
            password = create_account(store, username, args.name or username, args.group, args.email, cx=cx)
            log_admin(cx, "cli", "account.create", username, {"group": args.group, "email": args.email})
        else:
            if not cx.one("SELECT username FROM accounts WHERE username = %s", (username,)):
                raise ValueError(f"no account called {username}")
            password = temp_password()
            cx.exec("UPDATE accounts SET pass_hash = %s, must_change = 1, failed = 0, locked_until = NULL WHERE username = %s",
                    (hash_password(password), username))
            log_admin(cx, "cli", "account.reset", username, {})
    print(f"one-time password for {username} (shown once; they choose their own at first sign-in):\n{password}")
    return 0


def cmd_hub_verify(args: argparse.Namespace) -> int:
    result = _db(args).verify()
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


# ---- worker commands
def _home(args: argparse.Namespace) -> Path:
    from .worker import default_home

    return args.home or default_home()


def cmd_worker_enroll(args: argparse.Namespace) -> int:
    from .worker import WorkerConfig

    if args.token_stdin:
        token = sys.stdin.readline().strip()
    else:
        import getpass

        token = getpass.getpass("Worker token (input hidden): ").strip()
    if not token.startswith("adw_"):
        raise ValueError("that is not a worker token (they start with adw_)")
    cfg = WorkerConfig(hub=args.hub, roots=[r.resolve() for r in args.root], include_user=not args.no_user,
                       agent_logs=args.agent_logs, home=_home(args))
    cfg.save(token)
    print(f"enrolled; config in {cfg.config_file}, token in {cfg.token_file} (owner-only).")
    print("next: `agentdrift-fleet worker run --once` to test, then `agentdrift-fleet worker schedule --apply`.")
    return 0


def cmd_worker_run(args: argparse.Namespace) -> int:
    from .worker import WorkerConfig, run_forever, run_once

    cfg = WorkerConfig.load(_home(args))
    if args.once:
        return run_once(cfg)
    run_forever(cfg, args.interval * 60)
    return 0


def cmd_worker_preview(args: argparse.Namespace) -> int:
    from .worker import WorkerConfig, WorkerState, build_report

    cfg = WorkerConfig.load(_home(args))
    report, _ = build_report(cfg, WorkerState.load(cfg.home))
    print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
    return 0


def cmd_worker_schedule(args: argparse.Namespace) -> int:
    from .worker import scheduled_task_command

    cmd = scheduled_task_command(args.every, _home(args))
    print(subprocess.list2cmdline(cmd))
    if not args.apply:
        print("(not created; add --apply to create it for the current user)")
        return 0
    if os.name != "nt":
        raise ValueError("--apply creates a Windows scheduled task; on Linux/macOS add the printed command to cron/launchd")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    print(proc.stdout.strip() or proc.stderr.strip())
    return proc.returncode
