"""The fleet hub: receives worker reports and serves one audit app whose data depends on the role.

Roles
  worker   - a machine's reporter; may only POST reports. Bound to the first machine that uses it.
  user     - a person; sees only the machines they own (machines.owner_email = their email).
  auditor  - read-only view of the whole fleet.
  admin    - the whole fleet, plus People & access (issue/revoke tokens, assign machine owners);
             every admin action is written to the append-only admin log.
Scoping is applied in the queries, so a user asking for someone else's machine or change gets 404.

Sign-in
  token   - people paste a personal token (role user/auditor/admin) once; a session cookie follows
            (HttpOnly, SameSite=Strict, Secure with --secure-cookies).
  device  - the desktop app: the enrolled worker on a machine proves who its owner is and receives a
            single-use code valid for 60 s, which the app window exchanges for a user session.
  proxy   - an authenticating reverse proxy (e.g. Azure App Service / Container Apps auth) sets an
            identity header; --admins / --auditors map emails to roles, everyone else is a user.
            Only use behind a proxy that strips that header from client requests.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any
from urllib.parse import parse_qs, urlparse

from .ingest import IngestError, ingest, now
from .store import Cx, Store

MAX_BODY = 50 * 1024 * 1024
SESSION_HOURS = 12
CODE_SECONDS = 60
SEV = ["info", "low", "medium", "high", "critical"]
ROLES = ("worker", "user", "auditor", "admin")
PEOPLE = ("user", "auditor", "admin")
PREFIX = {"worker": "adw_", "user": "adu_", "auditor": "ada_", "admin": "adm_"}


# --- tokens & people ----------------------------------------------------------------------------------

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def norm_email(email: str | None) -> str | None:
    value = (email or "").strip().lower()
    return value or None


def create_token(store: Store, name: str, role: str, email: str | None = None, cx: Cx | None = None) -> str:
    if role == "viewer":
        role = "auditor"
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    email = norm_email(email)
    if role == "user" and not email:
        raise ValueError("a user token needs --email: it decides which machines that person sees")
    token = PREFIX[role] + secrets.token_urlsafe(32)
    row = (secrets.token_hex(6), name, role, hash_token(token), now(), email)
    sql = "INSERT INTO tokens (id, name, role, token_hash, created_at, owner_email) VALUES (%s, %s, %s, %s, %s, %s)"
    if cx is not None:
        cx.exec(sql, row)
    else:
        with store.tx(write=True) as c:
            c.exec(sql, row)
    return token


def find_token(store: Store, token: str, roles: tuple[str, ...]) -> dict[str, Any] | None:
    if not token:
        return None
    with store.tx() as cx:
        row = cx.one("SELECT * FROM tokens WHERE token_hash = %s AND revoked_at IS NULL", (hash_token(token),))
    return row if row and row["role"] in roles else None


def log_admin(cx: Cx, actor: str, action: str, target: str, detail: dict[str, Any] | None = None) -> None:
    cx.exec("INSERT INTO admin_log (at, actor, action, target, detail) VALUES (%s, %s, %s, %s, %s)",
            (now(), actor, action, target, json.dumps(detail or {}, ensure_ascii=False)))


@dataclass
class Viewer:
    name: str
    role: str
    email: str | None = None

    @property
    def sees_all(self) -> bool:
        return self.role in ("auditor", "admin")

    def as_dict(self) -> dict[str, Any]:
        return {"who": self.name, "role": self.role, "email": self.email}


def scope_of(store: Store, viewer: Viewer) -> list[str] | None:
    """Machine ids the viewer may see; None means every machine."""
    if viewer.sees_all:
        return None
    if not viewer.email:
        return []
    with store.tx() as cx:
        return [r["id"] for r in cx.q("SELECT id FROM machines WHERE owner_email = %s", (viewer.email,))]


def _in(scope: list[str] | None, column: str) -> tuple[str, list[Any]]:
    if scope is None:
        return "1 = 1", []
    if not scope:
        return "1 = 0", []
    return f"{column} IN ({', '.join(['%s'] * len(scope))})", list(scope)


# --- read API -----------------------------------------------------------------------------------------

def _since(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def summary(store: Store, days: int, scope: list[str] | None = None) -> dict[str, Any]:
    since = _since(days)
    m_sql, m_p = _in(scope, "id")
    e_sql, e_p = _in(scope, "machine_id")
    with store.tx() as cx:
        machines = cx.q(f"SELECT id, hostname, identity, owner_email, last_seen FROM machines WHERE {m_sql}", m_p)
        events = cx.q(f"SELECT substr(at, 1, 10) AS day, severity, change, ecosystem, machine_id FROM events "
                      f"WHERE at >= %s AND change <> 'first_seen' AND {e_sql}", [since, *e_p])
        denials = cx.q(f"SELECT substr(at, 1, 10) AS day, source, reason, by_person, machine_id FROM denials WHERE at >= %s AND {e_sql}", [since, *e_p])
        risky = cx.q(f"SELECT machine_id, risk, ecosystem FROM current_state WHERE {e_sql}", e_p)
        decisions = cx.scalar(f"SELECT COUNT(*) FROM decisions WHERE at >= %s AND {e_sql}", [since, *e_p])
        unapproved = cx.scalar(f"SELECT COUNT(*) FROM current_state WHERE approved = 'no' AND {e_sql}", e_p)
    active = _since(1)
    per_machine: dict[str, dict[str, int]] = {}
    for e in events:
        m = per_machine.setdefault(e["machine_id"], {"critical": 0, "high": 0, "changes": 0, "denials": 0})
        m["changes"] += 1
        if e["severity"] in ("critical", "high"):
            m[e["severity"]] += 1
    for d in denials:
        per_machine.setdefault(d["machine_id"], {"critical": 0, "high": 0, "changes": 0, "denials": 0})["denials"] += 1
    names = {m["id"]: m for m in machines}
    top = sorted(per_machine.items(), key=lambda kv: (-kv[1]["critical"], -kv[1]["high"], -kv[1]["changes"]))[:8]
    return {
        "days": days,
        "machines": len(machines),
        "active_24h": sum(1 for m in machines if (m["last_seen"] or "") >= active),
        "changes": len(events),
        "by_severity": _count(events, "severity"),
        "by_ecosystem": _count(events, "ecosystem"),
        "per_day": _per_day(events, days),
        "denials": len(denials),
        "denials_by_person": sum(1 for d in denials if d["by_person"]),
        "denials_per_day": _per_day([{"day": d["day"], "severity": "denial"} for d in denials], days),
        "decisions": decisions or 0,
        "unapproved_repo_surfaces": unapproved or 0,
        "risky_now": _count([r for r in risky if r["risk"] in ("critical", "high")], "risk"),
        "top_machines": [{"id": mid, "hostname": (names.get(mid) or {}).get("hostname"), "identity": (names.get(mid) or {}).get("identity"), **stats}
                         for mid, stats in top],
    }


def _count(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        out[r[key] or "unknown"] = out.get(r[key] or "unknown", 0) + 1
    return out


def _per_day(rows: list[dict[str, Any]], days: int) -> list[dict[str, Any]]:
    today = datetime.now(timezone.utc).date()
    buckets: dict[str, dict[str, int]] = {(today - timedelta(days=i)).isoformat(): {} for i in range(days - 1, -1, -1)}
    for r in rows:
        if r["day"] in buckets:
            buckets[r["day"]][r["severity"]] = buckets[r["day"]].get(r["severity"], 0) + 1
    return [{"day": d, **counts} for d, counts in buckets.items()]


def list_events(store: Store, qs: dict[str, str], scope: list[str] | None = None) -> dict[str, Any]:
    s_sql, params = _in(scope, "e.machine_id")
    where = [s_sql]
    if qs.get("since"):
        where.append("e.at >= %s"); params.append(qs["since"])
    if qs.get("until"):
        where.append("e.at <= %s"); params.append(qs["until"])
    if qs.get("severity") in SEV:
        where.append("e.severity_rank >= %s"); params.append(SEV.index(qs["severity"]))
    for key in ("machine_id", "ecosystem", "repo", "change"):
        if qs.get(key):
            where.append(f"e.{key} = %s"); params.append(qs[key])
    if qs.get("first_seen") != "1" and qs.get("change") != "first_seen":
        where.append("e.change <> 'first_seen'")
    if qs.get("q"):
        where.append("(LOWER(e.label) LIKE %s OR LOWER(e.summary) LIKE %s OR LOWER(e.source) LIKE %s OR LOWER(m.hostname) LIKE %s)")
        like = f"%{qs['q'].lower()}%"
        params += [like, like, like, like]
    if qs.get("before"):
        where.append("e.id < %s"); params.append(int(qs["before"]))
    limit = max(1, min(500, int(qs.get("limit") or 100)))
    with store.tx() as cx:
        rows = cx.q(
            "SELECT e.id, e.at, e.window_from, e.machine_id, m.hostname, m.identity, m.owner_email, e.scope, e.surface_id, e.kind, e.ecosystem, "
            "e.label, e.source, e.repo, e.change, e.severity, e.summary FROM events e LEFT JOIN machines m ON m.id = e.machine_id "
            f"WHERE {' AND '.join(where)} ORDER BY e.id DESC LIMIT {limit + 1}", params)
    return {"items": rows[:limit], "more": len(rows) > limit, "next": rows[limit - 1]["id"] if len(rows) > limit else None}


def event_detail(store: Store, event_id: int, scope: list[str] | None = None) -> dict[str, Any] | None:
    with store.tx() as cx:
        e = cx.one("SELECT e.*, m.hostname, m.identity, m.os, m.owner_email FROM events e LEFT JOIN machines m ON m.id = e.machine_id WHERE e.id = %s", (event_id,))
        if not e or (scope is not None and e["machine_id"] not in scope):
            return None
        versions = {r["fingerprint"]: r for r in cx.q("SELECT * FROM versions WHERE fingerprint IN (%s, %s)", (e["from_fp"] or "", e["to_fp"] or ""))}
        start, end = _shift(e["window_from"] or e["at"], hours=-2), _shift(e["at"], hours=2)
        denials = cx.q("SELECT * FROM denials WHERE machine_id = %s AND at >= %s AND at <= %s ORDER BY at", (e["machine_id"], start, end))
        decisions = [d for d in cx.q("SELECT * FROM decisions WHERE machine_id = %s ORDER BY at DESC LIMIT 200", (e["machine_id"],))
                     if e["surface_id"] in (d["changes"] or "")]
        history = cx.q("SELECT id, at, change, severity, summary FROM events WHERE machine_id = %s AND scope = %s AND surface_id = %s ORDER BY id DESC LIMIT 50",
                       (e["machine_id"], e["scope"], e["surface_id"]))
        s_sql, s_p = _in(scope, "c.machine_id")
        elsewhere = cx.q(f"SELECT c.machine_id, m.hostname FROM current_state c LEFT JOIN machines m ON m.id = c.machine_id "
                         f"WHERE c.fingerprint = %s AND c.machine_id <> %s AND {s_sql} LIMIT 50", [e["to_fp"] or "", e["machine_id"], *s_p])
    old = json.loads(versions[e["from_fp"]]["fields"]) if e["from_fp"] in versions else None
    new = json.loads(versions[e["to_fp"]]["fields"]) if e["to_fp"] in versions else None
    findings = json.loads(e["findings"] or "[]")
    return {"event": {k: v for k, v in e.items() if k != "findings"}, "findings": findings, "before": old, "after": new,
            "denials_nearby": denials, "decisions": decisions, "history": history, "same_config_elsewhere": elsewhere}


def _shift(iso: str, hours: int) -> str:
    try:
        return (datetime.fromisoformat(iso) + timedelta(hours=hours)).isoformat()
    except ValueError:
        return iso


def machines(store: Store, scope: list[str] | None = None) -> list[dict[str, Any]]:
    since = _since(7)
    m_sql, m_p = _in(scope, "id")
    e_sql, e_p = _in(scope, "machine_id")
    with store.tx() as cx:
        rows = cx.q(f"SELECT * FROM machines WHERE {m_sql} ORDER BY last_seen DESC", m_p)
        state = cx.q(f"SELECT machine_id, risk, approved, ecosystem FROM current_state WHERE {e_sql}", e_p)
        changes = cx.q(f"SELECT machine_id, severity FROM events WHERE at >= %s AND change <> 'first_seen' AND {e_sql}", [since, *e_p])
        denials = cx.q(f"SELECT machine_id FROM denials WHERE at >= %s AND {e_sql}", [since, *e_p])
    for m in rows:
        mine = [s for s in state if s["machine_id"] == m["id"]]
        m["surfaces"] = len(mine)
        m["risky_now"] = sum(1 for s in mine if s["risk"] in ("critical", "high"))
        m["unapproved"] = sum(1 for s in mine if s["approved"] == "no")
        m["ecosystems"] = sorted({s["ecosystem"] for s in mine})
        m["changes_7d"] = sum(1 for c in changes if c["machine_id"] == m["id"])
        m["high_7d"] = sum(1 for c in changes if c["machine_id"] == m["id"] and c["severity"] in ("critical", "high"))
        m["denials_7d"] = sum(1 for d in denials if d["machine_id"] == m["id"])
    return rows


def machine_detail(store: Store, mid: str, scope: list[str] | None = None) -> dict[str, Any] | None:
    if scope is not None and mid not in scope:
        return None
    with store.tx() as cx:
        m = cx.one("SELECT * FROM machines WHERE id = %s", (mid,))
        if not m:
            return None
        surfaces = cx.q("SELECT surface_id, scope, kind, label, source, ecosystem, repo, approved, risk, fingerprint, updated_at "
                        "FROM current_state WHERE machine_id = %s ORDER BY scope, label", (mid,))
        reports = cx.q("SELECT received_at, collected_at, scopes, surfaces, events, bytes FROM ingests WHERE machine_id = %s ORDER BY id DESC LIMIT 20", (mid,))
    return {"machine": m, "surfaces": surfaces, "reports": reports}


def list_simple(store: Store, table: str, qs: dict[str, str], scope: list[str] | None = None) -> list[dict[str, Any]]:
    s_sql, params = _in(scope, "t.machine_id")
    where = [s_sql]
    if qs.get("machine_id"):
        where.append("t.machine_id = %s"); params.append(qs["machine_id"])
    if qs.get("since"):
        where.append("t.at >= %s"); params.append(qs["since"])
    limit = max(1, min(2000, int(qs.get("limit") or 500)))
    with store.tx() as cx:
        return cx.q(f"SELECT t.*, m.hostname FROM {table} t LEFT JOIN machines m ON m.id = t.machine_id "
                    f"WHERE {' AND '.join(where)} ORDER BY t.at DESC LIMIT {limit}", params)


# --- admin API ------------------------------------------------------------------------------------------

def people(store: Store) -> dict[str, Any]:
    with store.tx() as cx:
        tokens = cx.q("SELECT t.id, t.name, t.role, t.owner_email, t.created_at, t.revoked_at, t.machine_id, m.hostname, m.last_seen "
                      "FROM tokens t LEFT JOIN machines m ON m.id = t.machine_id ORDER BY t.created_at DESC")
        owners = cx.q("SELECT id, hostname, identity, owner_email, last_seen FROM machines ORDER BY hostname")
    return {"tokens": tokens, "machines": owners}


def admin_log(store: Store) -> list[dict[str, Any]]:
    with store.tx() as cx:
        return cx.q("SELECT * FROM admin_log ORDER BY id DESC LIMIT 500")


def admin_create_token(store: Store, actor: Viewer, body: dict[str, Any]) -> dict[str, Any]:
    role = str(body.get("role", ""))
    name = str(body.get("name", "")).strip()
    email = norm_email(body.get("email"))
    if role not in ROLES:
        raise ValueError("choose a role")
    if not name:
        raise ValueError("give the token a name (a person, or a machine for worker tokens)")
    if role in ("user", "worker") and not email:
        raise ValueError("an email is required: it decides whose machines this token sees or reports for")
    with store.tx(write=True) as cx:
        token = create_token(store, name, role, email, cx=cx)
        log_admin(cx, actor.name, "token.create", name, {"role": role, "email": email})
    return {"token": token, "role": role, "name": name, "email": email}


def admin_revoke(store: Store, actor: Viewer, token_id: str) -> dict[str, Any]:
    with store.tx(write=True) as cx:
        row = cx.one("SELECT id, name, role, revoked_at FROM tokens WHERE id = %s", (token_id,))
        if not row:
            raise LookupError("no such token")
        if row["revoked_at"]:
            raise ValueError("already revoked")
        cx.exec("UPDATE tokens SET revoked_at = %s WHERE id = %s", (now(), token_id))
        log_admin(cx, actor.name, "token.revoke", row["name"], {"id": token_id, "role": row["role"]})
    return {"ok": True}


def admin_set_owner(store: Store, actor: Viewer, machine_id: str, body: dict[str, Any]) -> dict[str, Any]:
    email = norm_email(body.get("email"))
    with store.tx(write=True) as cx:
        row = cx.one("SELECT id, hostname, owner_email FROM machines WHERE id = %s", (machine_id,))
        if not row:
            raise LookupError("no such machine")
        cx.exec("UPDATE machines SET owner_email = %s WHERE id = %s", (email, machine_id))
        log_admin(cx, actor.name, "machine.owner", row["hostname"] or machine_id, {"from": row["owner_email"], "to": email})
    return {"ok": True}


# --- desktop sign-in --------------------------------------------------------------------------------------

def issue_login_code(store: Store, worker: dict[str, Any]) -> str:
    """A machine's worker token vouches for its owner: return a single-use code for the desktop app."""
    owner = norm_email(worker.get("owner_email"))
    if not owner:
        raise PermissionError("this machine has no owner yet: an admin needs to issue its worker token with an email")
    code = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(seconds=CODE_SECONDS)).replace(microsecond=0).isoformat()
    with store.tx(write=True) as cx:
        cx.exec("INSERT INTO login_codes (code_hash, owner_email, machine_id, expires_at) VALUES (%s, %s, %s, %s)",
                (hash_token(code), owner, worker.get("machine_id"), expires))
    return code


def redeem_login_code(store: Store, code: str) -> str | None:
    with store.tx(write=True) as cx:
        row = cx.one("SELECT * FROM login_codes WHERE code_hash = %s", (hash_token(code),))
        if not row or row["used_at"] or row["expires_at"] < now():
            return None
        cx.exec("UPDATE login_codes SET used_at = %s WHERE code_hash = %s", (now(), row["code_hash"]))
    return row["owner_email"]


# --- HTTP -------------------------------------------------------------------------------------------------

class Hub:
    def __init__(self, store: Store, auth: str = "token", proxy_header: str = "X-MS-CLIENT-PRINCIPAL-NAME",
                 secure_cookies: bool = False, admins: list[str] | None = None, auditors: list[str] | None = None):
        self.store = store
        self.auth = auth
        self.proxy_header = proxy_header
        self.secure_cookies = secure_cookies
        self.admins = {norm_email(a) for a in admins or [] if a}
        self.auditors = {norm_email(a) for a in auditors or [] if a}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()
        self.nonce = secrets.token_urlsafe(16)

    def new_session(self, viewer: Viewer) -> str:
        sid = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[sid] = {"viewer": viewer, "expires": time.time() + SESSION_HOURS * 3600}
        return sid

    def session(self, sid: str | None) -> Viewer | None:
        if not sid:
            return None
        with self.lock:
            s = self.sessions.get(sid)
            if s and s["expires"] > time.time():
                return s["viewer"]
            self.sessions.pop(sid, None)
        return None

    def proxy_viewer(self, email: str | None) -> Viewer | None:
        email = norm_email(email)
        if not email:
            return None
        role = "admin" if email in self.admins else "auditor" if email in self.auditors else "user"
        return Viewer(email, role, email)


def make_handler(hub: Hub):
    def page() -> bytes:
        text = resources.files("agentdrift_fleet").joinpath("web/index.html").read_text(encoding="utf-8")
        logo = ""
        try:
            logo = base64.b64encode(resources.files("agentdrift").joinpath("web/logo-128.png").read_bytes()).decode("ascii")
        except (FileNotFoundError, OSError):
            pass
        return text.replace("__NONCE__", hub.nonce).replace("__LOGO__", f"data:image/png;base64,{logo}").encode("utf-8")

    csp = (f"default-src 'none'; script-src 'nonce-{hub.nonce}'; style-src 'nonce-{hub.nonce}'; connect-src 'self'; img-src data:; "
           "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    cookie_flags = "HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if hub.secure_cookies else "")

    class Handler(BaseHTTPRequestHandler):
        server_version = "agentdrift-hub"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            if len(args) > 1 and str(args[1])[:1] in "45":
                sys.stderr.write(f"hub: {self.command} {self.path.split('?')[0]} -> {args[1]}\n")  # never log query strings (codes)

        def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", csp)
            if hub.secure_cookies:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: Any, extra: dict[str, str] | None = None) -> None:
            self._send(status, json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"), "application/json; charset=utf-8", extra)

        def _err(self, status: int, message: str) -> None:
            self._json(status, {"error": message})

        def _viewer(self) -> Viewer | None:
            if hub.auth == "proxy":
                return hub.proxy_viewer(self.headers.get(hub.proxy_header))
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            return hub.session(cookie["adh_session"].value if "adh_session" in cookie else None)

        def _same_origin(self) -> bool:
            origin = self.headers.get("Origin")
            return bool(origin) and urlparse(origin).netloc == self.headers.get("Host", "")

        def _body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                raise IngestError(413 if length > MAX_BODY else 400, "bad request size")
            raw = self.rfile.read(length)
            if self.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
                if len(raw) > MAX_BODY * 4:
                    raise IngestError(413, "report too large")
            return raw

        def _bearer(self, roles: tuple[str, ...]) -> dict[str, Any] | None:
            auth = self.headers.get("Authorization", "")
            return find_token(hub.store, auth.removeprefix("Bearer ").strip(), roles) if auth.startswith("Bearer ") else None

        # ---- GET
        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            qs = {k: v[-1] for k, v in parse_qs(url.query).items()}
            if url.path in {"/", "/index.html"}:
                return self._send(200, page(), "text/html; charset=utf-8")
            if url.path == "/healthz":
                return self._json(200, {"ok": True})
            if url.path == "/auth/claim":  # desktop app: exchange the one-time code for a session
                email = redeem_login_code(hub.store, qs.get("code", ""))
                if not email:
                    return self._send(303, b"", "text/plain", {"Location": "/#/signin-expired"})
                sid = hub.new_session(Viewer(email, "user", email))
                return self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie": f"adh_session={sid}; Max-Age={SESSION_HOURS * 3600}; {cookie_flags}"})
            if not url.path.startswith("/api/v1/"):
                return self._err(404, "not found")
            viewer = self._viewer()
            if url.path == "/api/v1/me":
                return self._json(200, {**(viewer.as_dict() if viewer else {"who": None}), "auth": hub.auth})
            if not viewer:
                return self._err(401, "sign in first")
            scope = scope_of(hub.store, viewer)
            try:
                parts = url.path.removeprefix("/api/v1/").split("/")
                if parts == ["summary"]:
                    return self._json(200, summary(hub.store, max(1, min(90, int(qs.get("days") or 30))), scope))
                if parts == ["events"]:
                    return self._json(200, list_events(hub.store, qs, scope))
                if len(parts) == 2 and parts[0] == "events":
                    detail = event_detail(hub.store, int(parts[1]), scope)
                    return self._json(200, detail) if detail else self._err(404, "no such change")
                if parts == ["machines"]:
                    return self._json(200, machines(hub.store, scope))
                if len(parts) == 2 and parts[0] == "machines":
                    detail = machine_detail(hub.store, parts[1], scope)
                    return self._json(200, detail) if detail else self._err(404, "no such machine")
                if parts == ["denials"]:
                    return self._json(200, list_simple(hub.store, "denials", qs, scope))
                if parts == ["decisions"]:
                    return self._json(200, list_simple(hub.store, "decisions", qs, scope))
                if parts == ["verify"]:
                    return self._json(200, hub.store.verify()) if viewer.sees_all else self._err(403, "auditors and admins only")
                if parts[0] == "admin":
                    if viewer.role != "admin":
                        return self._err(403, "admins only")
                    if parts == ["admin", "people"]:
                        return self._json(200, people(hub.store))
                    if parts == ["admin", "log"]:
                        return self._json(200, admin_log(hub.store))
            except ValueError:
                return self._err(400, "bad parameter")
            return self._err(404, "not found")

        # ---- POST
        def do_POST(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            try:
                if url.path == "/api/v1/ingest":
                    token = self._bearer(("worker",))
                    if not token:
                        return self._err(401, "unknown or revoked worker token")
                    raw = self._body()
                    try:
                        report = json.loads(raw)
                    except json.JSONDecodeError:
                        return self._err(400, "invalid JSON")
                    return self._json(200, ingest(hub.store, token, report, len(raw)))
                if url.path == "/auth/device":  # called by `agentdrift-fleet open` with the machine's worker token
                    token = self._bearer(("worker",))
                    if not token:
                        return self._err(401, "unknown or revoked worker token")
                    try:
                        code = issue_login_code(hub.store, token)
                    except PermissionError as exc:
                        return self._err(403, str(exc))
                    return self._json(200, {"claim": f"/auth/claim?code={code}", "expires_in": CODE_SECONDS})
                if url.path == "/auth/login":
                    if hub.auth != "token":
                        return self._err(400, "sign-in is handled by the proxy")
                    if not self._same_origin():
                        return self._err(403, "cross-origin request refused")
                    body = json.loads(self._body() or b"{}")
                    row = find_token(hub.store, str(body.get("token", "")), PEOPLE)
                    if not row:
                        time.sleep(0.5)  # slow down guessing
                        return self._err(401, "that token is not valid for signing in")
                    viewer = Viewer(row["name"], row["role"], norm_email(row.get("owner_email")))
                    sid = hub.new_session(viewer)
                    return self._json(200, viewer.as_dict(), {"Set-Cookie": f"adh_session={sid}; Max-Age={SESSION_HOURS * 3600}; {cookie_flags}"})
                if url.path == "/auth/logout":
                    if not self._same_origin():
                        return self._err(403, "cross-origin request refused")
                    cookie = SimpleCookie(self.headers.get("Cookie", ""))
                    if "adh_session" in cookie:
                        with hub.lock:
                            hub.sessions.pop(cookie["adh_session"].value, None)
                    return self._json(200, {"ok": True}, {"Set-Cookie": f"adh_session=; Max-Age=0; {cookie_flags}"})
                if url.path.startswith("/api/v1/admin/"):
                    viewer = self._viewer()
                    if not viewer:
                        return self._err(401, "sign in first")
                    if viewer.role != "admin":
                        return self._err(403, "admins only")
                    if not self._same_origin() or self.headers.get("X-Agentdrift") != "1":
                        return self._err(403, "cross-origin request refused")
                    body = json.loads(self._body() or b"{}")
                    parts = url.path.removeprefix("/api/v1/admin/").split("/")
                    if parts == ["tokens"]:
                        return self._json(200, admin_create_token(hub.store, viewer, body))
                    if len(parts) == 3 and parts[0] == "tokens" and parts[2] == "revoke":
                        return self._json(200, admin_revoke(hub.store, viewer, parts[1]))
                    if len(parts) == 3 and parts[0] == "machines" and parts[2] == "owner":
                        return self._json(200, admin_set_owner(hub.store, viewer, parts[1], body))
            except IngestError as exc:
                return self._err(exc.status, str(exc))
            except LookupError as exc:
                return self._err(404, str(exc))
            except (ValueError, OSError) as exc:
                return self._err(400, str(exc))
            return self._err(404, "not found")

    return Handler


def serve(store: Store, host: str = "127.0.0.1", port: int = 8780, **kwargs: Any) -> int:
    hub = Hub(store, **kwargs)
    httpd = ThreadingHTTPServer((host, port), make_handler(hub))
    print(f"agentdrift hub on http://{host}:{httpd.server_address[1]}/  ({store.dialect}, auth={hub.auth})")
    if host not in {"127.0.0.1", "localhost", "::1"} and not hub.secure_cookies:
        print("  warning: listening beyond localhost without --secure-cookies; put the hub behind TLS.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
