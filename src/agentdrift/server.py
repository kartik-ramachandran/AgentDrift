"""`agentdrift serve`: a local dashboard to review drift and decide on it, one deliberate action at a time.

Security model (the page can write your approved baseline, so it is treated as sensitive):
  - binds to 127.0.0.1 only;
  - every /api call needs a per-process random token that only the served page knows;
  - Host and Origin headers must be this server (blocks DNS rebinding and cross-site requests);
  - strict Content-Security-Policy with a per-process nonce; repository content is rendered as text;
  - who decides comes from this machine (git identity / OS account), never from the request, and
    each decision is signed with the approver's SSH key when one is available;
  - the decision rules (note, "I reviewed", typed confirmation for critical changes, and "decide on
    exactly what I saw") are enforced here, not only in the browser.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import sys
import threading
import urllib.error
import urllib.request
import webbrowser
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
from urllib.parse import urlparse
from collections import defaultdict
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib import resources
from typing import Any

from . import signing
from .model import Severity
from .partner import Partner, available as partner_engines, build_prompt, engine_from_env, pick_engine
from .service import StaleReview, Workspace

MAX_BODY = 1_000_000
CRITICAL_CONFIRMATION = "APPROVE"
MIN_NOTE_LENGTH = 5

ECOSYSTEMS = {
    "claude_code": "Claude Code",
    "managed_agents": "Claude Managed Agents",
    "mcp": "MCP servers",
    "copilot": "GitHub Copilot",
    "m365": "Microsoft 365 Copilot",
    "ollama": "Ollama",
}


def ecosystem(kind: str) -> str:
    return ECOSYSTEMS.get(kind.split(".", 1)[0], "Other")


class DenialFeed:
    """Runtime denials read in the background: transcripts can be gigabytes, the page must not wait."""

    def __init__(self, ws: Workspace, enabled: bool):
        self.ws = ws
        self.enabled = enabled
        self.items: list[dict[str, Any]] = []
        self.status = "off" if not enabled else "loading"
        self.error = ""
        self.loaded_at: str | None = None
        self._lock = threading.Lock()
        if enabled:
            self.refresh()

    def refresh(self) -> None:
        if not self.enabled:
            return
        threading.Thread(target=self._load, daemon=True).start()

    def _load(self) -> None:
        from .agentlogs import collect_denials

        try:
            # A project dashboard shows that project's denials; a machine-wide one shows all.
            items = collect_denials(None if self.ws.options.include_user else self.ws.root)
            with self._lock:
                self.items, self.status, self.error = items, "ready", ""
                self.loaded_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        except Exception as exc:  # pragma: no cover - surfaced in the UI
            with self._lock:
                self.status, self.error = "error", str(exc)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"status": self.status, "error": self.error, "loaded_at": self.loaded_at, "items": list(self.items)}


def build_state(ws: Workspace) -> dict[str, Any]:
    ev = ws.evaluate()
    current, approved = ev.result.surfaces, ev.baseline.surfaces
    findings: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in ev.findings:
        findings[finding.surface_id].append(finding.to_dict())
    worst = ev.worst_by_surface()

    history: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in ev.decisions:
        for change in entry.get("changes") or []:
            history[change.get("surface", "")].append(
                {"at": entry.get("at"), "by": entry.get("by"), "note": entry.get("note"), "decision": entry.get("decision"),
                 "action": change.get("action"), "signed": bool(entry.get("signature"))}
            )

    surfaces = []
    for sid in sorted(set(current) | set(approved) | set(ev.result.unverified)):
        cur, old = current.get(sid), approved.get(sid)
        pending = bool(findings.get(sid)) and any(f["change"] != "unverified" for f in findings[sid])
        if cur is None and sid in ev.result.unverified:
            status = "unverified"
        elif cur is None and sid in ev.skipped:
            status = "approved"
        elif sid in ev.rejections and pending:
            status = "rejected"
        elif pending and all(f["change"] == "unsigned_approval" for f in findings[sid]):
            status = "unsigned"
        elif cur is None:
            status = "removed"
        elif old is None:
            status = "new"
        elif pending:
            status = "changed"
        else:
            status = "approved"
        shown = cur or old
        approval = ev.baseline.approvals.get(sid)
        kind = shown.kind if shown else "mcp.live_tools"
        surfaces.append(
            {
                "id": sid,
                "label": shown.label if shown else sid,
                "kind": kind,
                "ecosystem": ecosystem(kind),
                "source": shown.source if shown else "",
                "status": status,
                "approvable": pending,
                "worst": str(worst[sid]) if sid in worst else None,
                "fingerprint": cur.fingerprint() if cur else None,
                "findings": findings.get(sid, []),
                "fields": shown.fields if shown else {},
                "unverified_reason": ev.result.unverified.get(sid),
                "approval": vars(approval) if approval and old else None,
                "verified": ev.verified.get(sid),
                "rejection": ev.rejections.get(sid),
                "history": list(reversed(history.get(sid, []))),
            }
        )
    counts = {str(s): 0 for s in sorted(Severity, reverse=True)}
    for finding in ev.findings:
        counts[str(finding.severity)] += 1
    key = ws.signing_key()
    log = []
    for entry in reversed(ev.decisions):
        item = {k: v for k, v in entry.items() if k not in {"signature", "identity"}}
        item["signed"] = bool(entry.get("signature"))
        log.append(item)
    return {
        "root": str(ws.root),
        "project": ws.root.name,
        "state_dir": str(ws.state_dir),
        "scanned_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "baseline_exists": ev.baseline_exists,
        "include_user": ws.options.include_user,
        "live_mcp": ws.options.live_mcp,
        "fail_on": str(ws.config.fail_on),
        "counts": counts,
        "surfaces": surfaces,
        "warnings": ev.result.warnings,
        "identity": signing.display_name(ws.who()),
        "account": ws.who().get("account"),
        "signing": {
            "key": str(key) if key else None,
            "fingerprint": signing.key_fingerprint(key) if key else None,
            "verifying": ws.verification_enabled(),
        },
        "log": log,
        "rules": {"min_note": MIN_NOTE_LENGTH, "critical_confirmation": CRITICAL_CONFIRMATION},
    }


class DecisionRejected(Exception):
    pass


def _validate(body: dict[str, Any]) -> tuple[list[str], dict[str, Any], str]:
    ids = body.get("surfaces")
    expected = body.get("expected")
    note = str(body.get("note") or "").strip()
    if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
        raise DecisionRejected("select at least one surface")
    if not isinstance(expected, dict) or set(expected) != set(ids):
        raise DecisionRejected("the request must carry the fingerprint you reviewed for every selected surface")
    if len(note) < MIN_NOTE_LENGTH:
        raise DecisionRejected(f"write a note of at least {MIN_NOTE_LENGTH} characters saying why")
    return ids, expected, note


def handle_approve(ws: Workspace, body: dict[str, Any]) -> dict[str, Any]:
    ids, expected, note = _validate(body)
    if body.get("reviewed") is not True:
        raise DecisionRejected("confirm that you reviewed every selected change")
    ev = ws.evaluate()
    current = ev.result.surfaces
    pending = {f.surface_id for f in ev.findings if f.change != "unverified"}
    stale = sorted(
        sid for sid in ids
        if sid not in pending or (current[sid].fingerprint() if sid in current else None) != expected[sid]
    )
    if stale:
        raise StaleReview(stale)  # checked first: what changed was never reviewed, whatever its severity
    worst = ev.worst_by_surface()
    if any(worst.get(sid, Severity.INFO) >= Severity.CRITICAL for sid in ids):
        if str(body.get("confirmation", "")).strip() != CRITICAL_CONFIRMATION:
            raise DecisionRejected(f"type {CRITICAL_CONFIRMATION} to approve critical changes")
    changes, _ = ws.approve(note=note, expected=dict(expected))
    return {"approved": [{"id": c.surface_id, "action": c.action} for c in changes if c.action != "unchanged"],
            "by": signing.display_name(ws.who()), "signed": ws.signing_key() is not None}


def handle_reject(ws: Workspace, body: dict[str, Any]) -> dict[str, Any]:
    ids, expected, note = _validate(body)
    try:
        changes = ws.reject(note, dict(expected))
    except ValueError as exc:
        raise DecisionRejected(str(exc)) from exc
    return {"rejected": [c["surface"] for c in changes], "by": signing.display_name(ws.who()), "signed": ws.signing_key() is not None}


FONTS = {"bricolage.woff2", "figtree.woff2", "figtree-ext.woff2"}  # SIL OFL 1.1, licenses alongside


def font_bytes(path: str) -> bytes | None:
    """The app's bundled fonts, by exact name only."""
    name = path.removeprefix("/fonts/")
    if name not in FONTS:
        return None
    try:
        return resources.files("agentdrift").joinpath(f"web/fonts/{name}").read_bytes()
    except (FileNotFoundError, OSError):
        return None


# --- one app, one sign-in -----------------------------------------------------------------------------
# The person at this machine signs in as themselves and gets this machine's view (review and decide).
# An admin or auditor signs in with their fleet-hub token and gets the fleet view: this server signs in
# to the hub on their behalf, keeps the hub session to itself, and relays the hub's read API.

HUB_PATH = re.compile(r"^/hubapi(/v1/[A-Za-z0-9_./%-]*)$")


# This app's own settings. Only an admin (signed in through the hub) can change them in the app;
# people in the user group sign in with the hub address an admin chose and cannot change it there.
SETTINGS_PATH = Path.home() / ".agentdrift" / "app-settings.json"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def load_settings(path: Path | None = None) -> dict[str, Any]:
    try:
        data = json.loads((path or SETTINGS_PATH).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_settings(values: dict[str, Any], path: Path | None = None) -> None:
    target = path or SETTINGS_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(values, indent=2), encoding="utf-8")
    os.replace(tmp, target)


def default_hub_url(ws: Workspace, settings_path: Path | None = None) -> str | None:
    """The hub an admin set for this app, else the hub this machine's worker was enrolled with."""
    configured = load_settings(settings_path).get("hub_url")
    if configured:
        return str(configured)
    worker = Path(os.environ.get("AGENTDRIFT_WORKER_HOME") or Path.home() / ".agentdrift-worker") / "config.json"
    try:
        return json.loads(worker.read_text(encoding="utf-8")).get("hub") or None
    except (OSError, ValueError):
        return None


def hub_url_problem(url: str) -> str | None:
    """Passwords only travel to a hub over HTTPS (plain HTTP is accepted on this machine only)."""
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.netloc or parts.path not in ("", "/") or parts.query:
        return "Enter the hub address, e.g. https://agentdrift.example.com"
    if parts.scheme == "http" and parts.hostname not in LOOPBACK:
        return "The hub must use HTTPS: passwords are sent to it."
    return None


class Session:
    def __init__(self, hub_url: str | None):
        self.hub_url = hub_url
        self.reset()

    def reset(self) -> None:
        self.view: str | None = None      # "local" | "hub"
        self.who: str | None = None
        self.role: str | None = None      # the hub group: user | auditor | admin (or "standalone")
        self.email: str | None = None
        self.username: str | None = None
        self.hub_cookie: str | None = None
        self.pending: dict[str, Any] | None = None  # signed in with a one-time password; must choose a new one
        self.org_id: str | None = None
        self.org_name: str | None = None

    def hub_info(self) -> dict[str, Any]:
        """What the hub offers the sign-in screen (cached per hub address): can people create organisations?"""
        if not self.hub_url:
            return {}
        cached = getattr(self, "_hub_info", None)
        if cached and cached[0] == self.hub_url:
            return cached[1]
        try:
            status, raw, _ = hub_call(self.hub_url, "GET", "/api/v1/org", timeout=4)
            info = json.loads(raw) if status == 200 else {}
        except (OSError, ValueError):
            return {}
        self._hub_info = (self.hub_url, info)
        return info


def hub_call(base: str, method: str, path: str, cookie: str | None = None, body: bytes | None = None, timeout: float = 30) -> tuple[int, bytes, dict[str, str]]:
    """One request to the fleet hub, as a same-origin client of it."""
    parts = urlparse(base)
    headers = {"Origin": f"{parts.scheme}://{parts.netloc}", "X-Agentdrift": "1", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = f"adh_session={cookie}"
    req = urllib.request.Request(base.rstrip("/") + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers or {})


def make_handler(ws: Workspace, token: str, nonce: str, port_ref: list[int], denials: DenialFeed, session: Session | None = None,
                 partner: Partner | None = None, settings_path: Path | None = None, desktop: bool = False):
    """`desktop`: the app the desktop agent runs. People only sign in or join there; organisations are
    created on the hub's own page."""
    session = session or Session(default_hub_url(ws, settings_path))
    partner = partner or Partner(engine_from_env(ws.config.partner), ws.config.partner_model)

    def handle_partner(_ws: Workspace, body: dict[str, Any]) -> Any:
        """Start (or return) a brief for one pending surface. It reads; it never decides."""
        sid, fingerprint = body.get("surface"), body.get("fingerprint")
        if not isinstance(sid, str) or not (fingerprint is None or isinstance(fingerprint, str)):
            raise DecisionRejected("surface and fingerprint are required")
        if not partner.enabled:
            raise DecisionRejected("The review partner is switched off (partner: off in .agentdrift/config.yaml).")
        st = build_state(ws)
        surface = next((x for x in st["surfaces"] if x["id"] == sid), None)
        if surface is None:
            return HTTPStatus.NOT_FOUND, {"error": "unknown surface"}
        if not surface["approvable"]:
            raise DecisionRejected("Nothing is waiting for a decision on this surface.")
        if surface["fingerprint"] != fingerprint:
            return HTTPStatus.CONFLICT, {"error": "This changed since the page loaded. Review it again.", "stale": [sid]}
        engine = pick_engine(body.get("engine"), partner.engine)
        if not partner_engines()[engine]:
            raise DecisionRejected("The Claude CLI is not installed on this machine." if engine == "cli"
                                   else "The Claude API engine needs the SDK: pip install anthropic")
        notes = [e["note"] for e in st["log"] if e.get("by") == st["identity"] and e.get("note")][:6]
        system, user = build_prompt(surface, notes, st["rules"]["min_note"])
        return partner.start(sid, str(fingerprint), engine, system, user, again=bool(body.get("again")))

    web = resources.files("agentdrift").joinpath("web")
    # Inlined as a data: URI (the CSP allows only data: images). Prefer the 128 px copy: the 1.3 MB
    # original would be embedded twice (sidebar + tab icon) on every page load.
    logo_file = next((web.joinpath(n) for n in ("logo-128.png", "agentdrift-logo.png") if web.joinpath(n).is_file()), None)
    logo = base64.b64encode(logo_file.read_bytes()).decode("ascii") if logo_file else ""

    def page() -> str:
        # Read on every request: the file is small, and edits show up without restarting the server.
        text = resources.files("agentdrift").joinpath("web/index.html").read_text(encoding="utf-8")
        return text.replace("__TOKEN__", token).replace("__NONCE__", nonce).replace("__MODE__", "local").replace("__LOGO__", f"data:image/png;base64,{logo}")

    csp = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
        "img-src data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )

    class Handler(BaseHTTPRequestHandler):
        server_version = "agentdrift"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet; errors still go to stderr
            if len(args) > 1 and str(args[1]).startswith(("4", "5")):
                sys.stderr.write(f"agentdrift serve: {self.command} {self.path} -> {args[1]}\n")

        def _allowed_origins(self) -> set[str]:
            port = port_ref[0]
            return {f"127.0.0.1:{port}", f"localhost:{port}"}

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in self._allowed_origins()

        def _origin_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is None:
                return self.command == "GET"
            return origin.removeprefix("http://") in self._allowed_origins()

        def _token_ok(self) -> bool:
            return secrets.compare_digest(self.headers.get("X-Agentdrift-Token", ""), token)

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: Any) -> None:
            self._send(status, json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"), "application/json; charset=utf-8")

        def _reject(self, status: int, message: str) -> None:
            self._json(status, {"error": message})

        @staticmethod
        def _hub_error(status: int, raw: bytes) -> str:
            try:
                return json.loads(raw).get("error") or "sign-in failed"
            except ValueError:
                return f"the hub answered HTTP {status}"

        def _hub_login(self, url: str, username: str, password: str) -> tuple[int, dict[str, Any], str | None]:
            try:
                status, raw, headers = hub_call(url, "POST", "/auth/login", body=json.dumps({"username": username, "password": password}).encode())
            except (OSError, ValueError) as exc:
                return HTTPStatus.BAD_GATEWAY, {"error": f"Could not reach the hub: {exc}"}, None
            if status != 200:
                return HTTPStatus.UNAUTHORIZED, {"error": self._hub_error(status, raw)}, None
            cookie = re.search(r"adh_session=([^;]+)", headers.get("Set-Cookie", "") or "")
            return HTTPStatus.OK, json.loads(raw), cookie.group(1) if cookie else None

        def _finish(self, url: str, info: dict[str, Any], cookie: str | None) -> tuple[int, dict[str, Any]]:
            """Signed in on the hub: admins and auditors get the fleet; the user group gets this machine."""
            session.reset()
            session.hub_url, session.username = url, info.get("username")
            org = info.get("org") or {}
            session.org_id, session.org_name = org.get("id"), org.get("name")
            if info.get("role") in ("owner", "admin", "auditor") and cookie:
                session.view, session.who, session.role, session.email, session.hub_cookie = "hub", info.get("who"), info.get("role"), info.get("email"), cookie
                return HTTPStatus.OK, {"view": "hub", "who": session.who, "role": session.role}
            if cookie:
                hub_call(url, "POST", "/auth/logout", cookie, b"{}")
            who = ws.who()
            # Decisions are still recorded under this machine's identity and signed with its key.
            session.view, session.who, session.role, session.email = "local", signing.display_name(who), "user", who.get("email")
            return HTTPStatus.OK, {"view": "local", "who": session.who}

        def _signin(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            kind = body.get("kind")
            if kind == "local":
                # Only before an admin has connected this app to a hub: then everyone signs in.
                if session.hub_url:
                    return HTTPStatus.FORBIDDEN, {"error": "Sign in with your username and password."}
                who = ws.who()
                session.reset()
                session.view, session.who, session.role, session.email = "local", signing.display_name(who), "standalone", who.get("email")
                return HTTPStatus.OK, {"view": "local", "who": session.who}
            if kind == "password":
                url = session.hub_url
                if not url:
                    return HTTPStatus.BAD_REQUEST, {"error": "This app is not connected to a hub yet. Ask your admin to set it up."}
                username, password = str(body.get("username") or "").strip(), str(body.get("password") or "")
                if not username or not password:
                    return HTTPStatus.BAD_REQUEST, {"error": "Enter your email and password."}
                status, info, cookie = self._hub_login(url, username, password)
                if status != HTTPStatus.OK:
                    return status, info
                # Set up from the hub's installer (address, no organisation yet): the first person to sign in
                # ties this machine to their organisation, so nobody from another one can take it over later.
                stored = load_settings(settings_path)
                first = stored.get("hub_url") == url and not stored.get("org_id")
                if info.get("must_change"):
                    session.reset()
                    session.pending = {"url": url, "cookie": cookie, "who": info.get("who"), "username": info.get("username"), "setup": first}
                    return HTTPStatus.OK, {"change_password": True, "who": info.get("who")}
                if first:
                    self._remember(url, info)
                return self._finish(url, info, cookie)
            if kind == "setup":
                # First run: an admin connects this app to the organisation's hub.
                if session.hub_url and session.role not in ("owner", "admin"):
                    return HTTPStatus.FORBIDDEN, {"error": "This app is already connected. An admin can change it in Settings."}
                url = str(body.get("hub_url") or "").strip().rstrip("/")
                problem = hub_url_problem(url)
                if problem:
                    return HTTPStatus.BAD_REQUEST, {"error": problem}
                try:
                    status, raw, _ = hub_call(url, "GET", "/api/v1/org", timeout=10)
                    org = json.loads(raw) if status == 200 else None
                except (OSError, ValueError):
                    org = None
                if org is None:
                    return HTTPStatus.BAD_GATEWAY, {"error": f"No agentdrift hub answered at {url}."}
                if not org.get("exists"):
                    if desktop:
                        return HTTPStatus.CONFLICT, {"error": "That hub has no organisation yet. Its owner creates one on the hub's page first."}
                    return HTTPStatus.CONFLICT, {"error": "That hub has no organisation yet. Create it here: you become its owner.", "no_org": True}
                status, info, cookie = self._hub_login(url, str(body.get("username") or "").strip(), str(body.get("password") or ""))
                if status != HTTPStatus.OK:
                    return status, info
                # Anyone with an account may join a machine that isn't connected yet (the hub's installer does
                # the same); changing a connected machine's hub stays with owners and admins (checked above).
                if session.hub_url and info.get("role") not in ("owner", "admin"):
                    if cookie:
                        hub_call(url, "POST", "/auth/logout", cookie, b"{}")
                    return HTTPStatus.FORBIDDEN, {"error": "Only an owner or admin can connect this app to a hub."}
                if info.get("must_change"):
                    session.reset()
                    session.pending = {"url": url, "cookie": cookie, "who": info.get("who"), "username": info.get("username"), "setup": True}
                    return HTTPStatus.OK, {"change_password": True, "who": info.get("who")}
                self._remember(url, info)
                return self._finish(url, info, cookie)
            if kind == "signup" and desktop:
                return HTTPStatus.FORBIDDEN, {"error": "Create an organisation on your hub's page. Here, sign in or join."}
            if kind == "signup":
                # "Create an organisation" on the sign-in screen: whoever creates it is its first owner.
                # Connected app: on this app's hub (the hub itself is not up to them). Not connected yet:
                # on the hub they name, which this app then uses (they own the organisation it belongs to).
                url = session.hub_url
                if not url:
                    url = str(body.get("hub_url") or "").strip().rstrip("/")
                    problem = hub_url_problem(url)
                    if problem:
                        return HTTPStatus.BAD_REQUEST, {"error": problem}
                payload = {k: body.get(k) for k in ("org", "name", "email", "password", "confirm")}
                try:
                    status, raw, headers = hub_call(url, "POST", "/auth/signup", body=json.dumps(payload).encode())
                except (OSError, ValueError) as exc:
                    return HTTPStatus.BAD_GATEWAY, {"error": f"Could not reach the hub: {exc}"}
                if status != 200:
                    return (HTTPStatus.TOO_MANY_REQUESTS if status == 429 else HTTPStatus.BAD_REQUEST if status == 400 else HTTPStatus.FORBIDDEN), {"error": self._hub_error(status, raw)}
                cookie = re.search(r"adh_session=([^;]+)", headers.get("Set-Cookie", "") or "")
                info = json.loads(raw)
                if not session.hub_url:
                    self._remember(url, info)
                return self._finish(url, info, cookie.group(1) if cookie else None)
            if kind == "new_password":
                pending = session.pending
                if not pending:
                    return HTTPStatus.BAD_REQUEST, {"error": "Sign in again."}
                new = str(body.get("new") or "")
                if new != str(body.get("confirm") or ""):
                    return HTTPStatus.BAD_REQUEST, {"error": "The two passwords are not the same."}
                try:
                    status, raw, headers = hub_call(pending["url"], "POST", "/auth/password", pending["cookie"], json.dumps({"new": new}).encode())
                except (OSError, ValueError) as exc:
                    return HTTPStatus.BAD_GATEWAY, {"error": f"Could not reach the hub: {exc}"}
                if status != 200:
                    return (HTTPStatus.UNAUTHORIZED if status == 401 else HTTPStatus.BAD_REQUEST), {"error": self._hub_error(status, raw)}
                cookie = re.search(r"adh_session=([^;]+)", headers.get("Set-Cookie", "") or "")
                info = json.loads(raw)
                if pending["setup"]:
                    self._remember(pending["url"], info)
                return self._finish(pending["url"], info, cookie.group(1) if cookie else None)
            return HTTPStatus.BAD_REQUEST, {"error": "choose how to sign in"}

        def _remember(self, url: str, info: dict[str, Any]) -> None:
            """This machine's hub, and the organisation that connected it (its owners and admins keep the settings)."""
            org = info.get("org") or {}
            save_settings({**load_settings(settings_path), "hub_url": url, "org_id": org.get("id"), "org_name": org.get("name")}, settings_path)

        def _settings(self, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
            """This app's settings: owners and admins of the organisation that connected this machine."""
            stored = load_settings(settings_path)
            if session.role not in ("owner", "admin") or session.view != "hub" or (stored.get("org_id") and stored["org_id"] != session.org_id):
                return HTTPStatus.FORBIDDEN, {"error": "Only owners and admins of this machine's organisation can change its settings."}
            if body is None:
                return HTTPStatus.OK, {"hub_url": session.hub_url, "source": "settings" if stored.get("hub_url") else "worker enrollment" if session.hub_url else None,
                                       "org": stored.get("org_name"),
                                       "path": str(settings_path or SETTINGS_PATH)}
            url = str(body.get("hub_url") or "").strip().rstrip("/")
            problem = hub_url_problem(url)
            if problem:
                return HTTPStatus.BAD_REQUEST, {"error": problem}
            try:
                status, _, _ = hub_call(url, "GET", "/healthz", timeout=10)
            except (OSError, ValueError) as exc:
                return HTTPStatus.BAD_GATEWAY, {"error": f"No agentdrift hub answered at {url}: {exc}"}
            if status != 200:
                return HTTPStatus.BAD_GATEWAY, {"error": f"No agentdrift hub answered at {url} (HTTP {status})."}
            save_settings({**stored, "hub_url": url, "org_id": stored.get("org_id") or session.org_id, "org_name": stored.get("org_name") or session.org_name}, settings_path)
            changed = url != session.hub_url
            if changed:  # the admin's session belongs to the old hub: sign in again on the new one
                if session.hub_cookie and session.hub_url:
                    try:
                        hub_call(session.hub_url, "POST", "/auth/logout", session.hub_cookie, b"{}")
                    except (OSError, ValueError):
                        pass
                session.reset()
                session.hub_url = url
            return HTTPStatus.OK, {"hub_url": url, "signed_out": changed}

        def _relay(self, method: str) -> None:
            """Fleet view: pass the hub's read API (and admin actions) through, with the hub session kept here."""
            if session.view != "hub" or not session.hub_url:
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "sign in as an admin or auditor first", "signin": True})
            path, _, query = self.path.partition("?")
            match = HUB_PATH.match(path)
            if not match or ".." in path:
                return self._reject(HTTPStatus.NOT_FOUND, "not found")
            body = None
            if method == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    return self._reject(HTTPStatus.BAD_REQUEST, "bad request size")
                body = self.rfile.read(length) if length else b"{}"
            try:
                status, raw, _ = hub_call(session.hub_url, method, "/api" + match.group(1) + (f"?{query}" if query else ""), session.hub_cookie, body)
            except (OSError, ValueError) as exc:
                return self._reject(HTTPStatus.BAD_GATEWAY, f"could not reach the hub: {exc}")
            if status == 401:
                session.reset()
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "your hub session ended; sign in again", "signin": True})
            return self._send(status, raw, "application/json; charset=utf-8")

        def do_GET(self) -> None:  # noqa: N802
            if not self._host_ok():
                return self._reject(HTTPStatus.FORBIDDEN, "unexpected Host header")
            if self.path in {"/", "/index.html"}:
                return self._send(HTTPStatus.OK, page().encode("utf-8"), "text/html; charset=utf-8")
            if self.path.startswith("/fonts/"):
                font = font_bytes(self.path)
                return self._send(HTTPStatus.OK, font, "font/woff2") if font else self._reject(HTTPStatus.NOT_FOUND, "not found")
            if not self.path.startswith(("/api/", "/hubapi/")):
                return self._reject(HTTPStatus.NOT_FOUND, "not found")
            if not self._token_ok():
                return self._reject(HTTPStatus.FORBIDDEN, "missing or wrong token")
            if self.path == "/api/session":
                who = ws.who()
                return self._json(HTTPStatus.OK, {
                    "signed_in": session.view is not None, "view": session.view, "who": session.who, "role": session.role,
                    "email": session.email, "username": session.username,
                    "hub": urlparse(session.hub_url).netloc if session.hub_url else None,  # shown, not editable
                    "hub_url": session.hub_url,
                    "org": load_settings(settings_path).get("org_name") if session.view is None else session.org_name,
                    "signup": bool(session.hub_info().get("signup")) if session.view is None and session.hub_url and not desktop else False,
                    "desktop": desktop,
                    "standalone": not session.hub_url, "pending": bool(session.pending),
                    "local": {"name": who.get("name"), "email": who.get("email"), "account": who.get("account")},
                })
            if self.path == "/api/settings":
                return self._json(*self._settings(None))
            if self.path.startswith("/hubapi/"):
                return self._relay("GET")
            if session.view != "local":
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "sign in first", "signin": True})
            if self.path == "/api/state":
                try:
                    return self._json(HTTPStatus.OK, build_state(ws))
                except Exception as exc:  # surface scan errors in the UI instead of a dead page
                    return self._reject(HTTPStatus.INTERNAL_SERVER_ERROR, f"scan failed: {exc}")
            if self.path == "/api/partner":
                return self._json(HTTPStatus.OK, partner.info())
            if self.path.startswith("/api/partner/brief?"):
                q = parse_qs(urlsplit(self.path).query)
                one = lambda k: (q.get(k) or [""])[0]  # noqa: E731
                return self._json(HTTPStatus.OK, partner.snapshot(one("surface"), one("fingerprint") or "None", pick_engine(one("engine") or None, partner.engine)))
            if self.path.startswith("/api/denials"):
                if self.path.endswith("?refresh=1") and denials.status != "loading":
                    denials.status = "loading"
                    denials.refresh()
                return self._json(HTTPStatus.OK, denials.snapshot())
            return self._reject(HTTPStatus.NOT_FOUND, "not found")

        def do_POST(self) -> None:  # noqa: N802
            if not (self._host_ok() and self._origin_ok()):
                return self._reject(HTTPStatus.FORBIDDEN, "cross-origin request refused")
            if not self._token_ok():
                return self._reject(HTTPStatus.FORBIDDEN, "missing or wrong token")
            if self.path.startswith("/hubapi/"):
                return self._relay("POST")
            if self.path == "/api/signout":
                if session.hub_cookie and session.hub_url:
                    try:
                        hub_call(session.hub_url, "POST", "/auth/logout", session.hub_cookie, b"{}")
                    except (OSError, ValueError):
                        pass
                session.reset()
                return self._json(HTTPStatus.OK, {"ok": True})
            handlers = {"/api/approve": handle_approve, "/api/reject": handle_reject, "/api/partner": handle_partner, "/api/signin": self._signin,
                        "/api/settings": self._settings}
            if self.path not in handlers:
                return self._reject(HTTPStatus.NOT_FOUND, "not found")
            if self.path not in ("/api/signin", "/api/settings") and session.view != "local":
                return self._json(HTTPStatus.UNAUTHORIZED, {"error": "sign in first", "signin": True})
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._reject(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "expected application/json")
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._reject(HTTPStatus.BAD_REQUEST, "bad request size")
            try:
                body = json.loads(self.rfile.read(length))
            except json.JSONDecodeError:
                return self._reject(HTTPStatus.BAD_REQUEST, "invalid JSON")
            if not isinstance(body, dict):
                return self._reject(HTTPStatus.BAD_REQUEST, "invalid request")
            try:
                result = handlers[self.path](body) if self.path in ("/api/signin", "/api/settings") else handlers[self.path](ws, body)
                if isinstance(result, tuple):
                    return self._json(*result)
            except DecisionRejected as exc:
                return self._reject(HTTPStatus.UNPROCESSABLE_ENTITY, str(exc))
            except StaleReview as exc:
                return self._json(
                    HTTPStatus.CONFLICT,
                    {"error": "These changed after you reviewed them. Review them again.", "stale": exc.surface_ids},
                )
            return self._json(HTTPStatus.OK, result)

    return Handler


def create_server(ws: Workspace, port: int = 8765, agent_logs: bool = False, hub_url: str | None = None,
                  settings_path: Path | None = None, desktop: bool = False) -> tuple[HTTPServer, str, str]:
    """`hub_url` overrides the admin's setting (tests and embedding only; the CLI has no such flag)."""
    token = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(16)
    port_ref = [port]
    denials = DenialFeed(ws, agent_logs)
    session = Session(hub_url or default_hub_url(ws, settings_path))
    httpd = HTTPServer(("127.0.0.1", port), make_handler(ws, token, nonce, port_ref, denials, session, settings_path=settings_path, desktop=desktop))
    port_ref[0] = httpd.server_address[1]
    return httpd, f"http://127.0.0.1:{port_ref[0]}/", token


def serve(ws: Workspace, port: int = 8765, open_browser: bool = True, agent_logs: bool = False, hub_url: str | None = None) -> int:
    try:
        httpd, url, _ = create_server(ws, port, agent_logs, hub_url)
    except OSError as exc:
        print(f"agentdrift serve: cannot listen on 127.0.0.1:{port} ({exc}). Try --port 0.", file=sys.stderr)
        return 2
    key = ws.signing_key()
    print(f"agentdrift dashboard for {ws.root}")
    print(f"  {url}   (local only; Ctrl+C to stop)")
    print(f"  deciding as {signing.display_name(ws.who())}; " + (f"signing with {key}" if key else "NOT signing (no SSH key found)"))
    if agent_logs:
        print("  runtime denials: reading Claude Code / Copilot session logs in the background")
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
