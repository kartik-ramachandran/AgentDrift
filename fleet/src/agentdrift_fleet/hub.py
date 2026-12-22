"""The fleet hub: receives worker reports and serves the audit UI.

Auth:
  - workers send `Authorization: Bearer <worker token>`; a worker token is bound to the first
    machine that uses it, so one leaked token cannot speak for other machines;
  - people sign in to the UI with a viewer token (session cookie: HttpOnly, SameSite=Strict, Secure
    when --secure-cookies), or the hub trusts an identity header set by a reverse proxy such as
    Azure App Service / Container Apps authentication (--auth proxy). Only use proxy mode behind a
    proxy that strips that header from client requests.
The UI is read-only: the hub audits, it does not approve.

Run it behind TLS (a reverse proxy or a platform ingress). It binds to 127.0.0.1 unless told otherwise.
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
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any
from urllib.parse import parse_qs, urlparse

from .ingest import IngestError, ingest, now
from .store import Store

MAX_BODY = 50 * 1024 * 1024
SESSION_HOURS = 12
SEV = ["info", "low", "medium", "high", "critical"]


# --- tokens -----------------------------------------------------------------------------------------

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_token(store: Store, name: str, role: str) -> str:
    if role not in {"worker", "viewer"}:
        raise ValueError("role must be worker or viewer")
    token = ("adw_" if role == "worker" else "adv_") + secrets.token_urlsafe(32)
    with store.tx(write=True) as cx:
        cx.exec("INSERT INTO tokens (id, name, role, token_hash, created_at) VALUES (%s, %s, %s, %s, %s)",
                (secrets.token_hex(6), name, role, hash_token(token), now()))
    return token


def find_token(store: Store, token: str, role: str) -> dict[str, Any] | None:
    if not token:
        return None
    with store.tx() as cx:
        row = cx.one("SELECT * FROM tokens WHERE token_hash = %s AND role = %s AND revoked_at IS NULL", (hash_token(token), role))
    return row


# --- read API -----------------------------------------------------------------------------------------

def _since(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def summary(store: Store, days: int) -> dict[str, Any]:
    since = _since(days)
    with store.tx() as cx:
        machines = cx.q("SELECT id, hostname, identity, last_seen FROM machines")
        events = cx.q("SELECT substr(at, 1, 10) AS day, severity, change, ecosystem, machine_id FROM events WHERE at >= %s AND change <> 'first_seen'", (since,))
        denials = cx.q("SELECT substr(at, 1, 10) AS day, source, reason, by_person, machine_id FROM denials WHERE at >= %s", (since,))
        risky = cx.q("SELECT machine_id, risk, ecosystem FROM current_state")
        decisions = cx.scalar("SELECT COUNT(*) FROM decisions WHERE at >= %s", (since,))
        unapproved = cx.scalar("SELECT COUNT(*) FROM current_state WHERE approved = 'no'")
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
    buckets = {(today - timedelta(days=i)).isoformat(): {} for i in range(days - 1, -1, -1)}
    for r in rows:
        if r["day"] in buckets:
            buckets[r["day"]][r["severity"]] = buckets[r["day"]].get(r["severity"], 0) + 1
    return [{"day": d, **counts} for d, counts in buckets.items()]


def list_events(store: Store, qs: dict[str, str]) -> dict[str, Any]:
    where, params = ["1 = 1"], []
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
            "SELECT e.id, e.at, e.window_from, e.machine_id, m.hostname, m.identity, e.scope, e.surface_id, e.kind, e.ecosystem, e.label, "
            "e.source, e.repo, e.change, e.severity, e.summary FROM events e LEFT JOIN machines m ON m.id = e.machine_id "
            f"WHERE {' AND '.join(where)} ORDER BY e.id DESC LIMIT {limit + 1}", params)
    return {"items": rows[:limit], "more": len(rows) > limit, "next": rows[limit - 1]["id"] if len(rows) > limit else None}


def event_detail(store: Store, event_id: int) -> dict[str, Any] | None:
    with store.tx() as cx:
        e = cx.one("SELECT e.*, m.hostname, m.identity, m.os FROM events e LEFT JOIN machines m ON m.id = e.machine_id WHERE e.id = %s", (event_id,))
        if not e:
            return None
        versions = {r["fingerprint"]: r for r in cx.q("SELECT * FROM versions WHERE fingerprint IN (%s, %s)", (e["from_fp"] or "", e["to_fp"] or ""))}
        start = _shift(e["window_from"] or e["at"], hours=-2)
        end = _shift(e["at"], hours=2)
        denials = cx.q("SELECT * FROM denials WHERE machine_id = %s AND at >= %s AND at <= %s ORDER BY at", (e["machine_id"], start, end))
        decisions = [d for d in cx.q("SELECT * FROM decisions WHERE machine_id = %s ORDER BY at DESC LIMIT 200", (e["machine_id"],))
                     if e["surface_id"] in (d["changes"] or "")]
        history = cx.q("SELECT id, at, change, severity, summary FROM events WHERE machine_id = %s AND scope = %s AND surface_id = %s ORDER BY id DESC LIMIT 50",
                       (e["machine_id"], e["scope"], e["surface_id"]))
        elsewhere = cx.q("SELECT c.machine_id, m.hostname, c.fingerprint FROM current_state c LEFT JOIN machines m ON m.id = c.machine_id "
                         "WHERE c.fingerprint = %s AND c.machine_id <> %s LIMIT 50", (e["to_fp"] or "", e["machine_id"]))
    old = json.loads(versions[e["from_fp"]]["fields"]) if e["from_fp"] in versions else None
    new = json.loads(versions[e["to_fp"]]["fields"]) if e["to_fp"] in versions else None
    findings = json.loads(e["findings"] or "[]")
    e = {k: v for k, v in e.items() if k != "findings"}
    return {"event": e, "findings": findings, "before": old, "after": new, "denials_nearby": denials, "decisions": decisions,
            "history": history, "same_config_elsewhere": elsewhere}


def _shift(iso: str, hours: int) -> str:
    try:
        return (datetime.fromisoformat(iso) + timedelta(hours=hours)).isoformat()
    except ValueError:
        return iso


def machines(store: Store) -> list[dict[str, Any]]:
    since = _since(7)
    with store.tx() as cx:
        rows = cx.q("SELECT * FROM machines ORDER BY last_seen DESC")
        state = cx.q("SELECT machine_id, risk, approved, ecosystem FROM current_state")
        changes = cx.q("SELECT machine_id, severity FROM events WHERE at >= %s AND change <> 'first_seen'", (since,))
        denials = cx.q("SELECT machine_id FROM denials WHERE at >= %s", (since,))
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


def machine_detail(store: Store, mid: str) -> dict[str, Any] | None:
    with store.tx() as cx:
        m = cx.one("SELECT * FROM machines WHERE id = %s", (mid,))
        if not m:
            return None
        surfaces = cx.q("SELECT surface_id, scope, kind, label, source, ecosystem, repo, approved, risk, fingerprint, updated_at "
                        "FROM current_state WHERE machine_id = %s ORDER BY scope, label", (mid,))
        reports = cx.q("SELECT received_at, collected_at, scopes, surfaces, events, bytes FROM ingests WHERE machine_id = %s ORDER BY id DESC LIMIT 20", (mid,))
    return {"machine": m, "surfaces": surfaces, "reports": reports}


def list_simple(store: Store, table: str, qs: dict[str, str]) -> list[dict[str, Any]]:
    where, params = ["1 = 1"], []
    if qs.get("machine_id"):
        where.append("t.machine_id = %s"); params.append(qs["machine_id"])
    if qs.get("since"):
        where.append("t.at >= %s"); params.append(qs["since"])
    limit = max(1, min(2000, int(qs.get("limit") or 500)))
    with store.tx() as cx:
        return cx.q(f"SELECT t.*, m.hostname FROM {table} t LEFT JOIN machines m ON m.id = t.machine_id "
                    f"WHERE {' AND '.join(where)} ORDER BY t.at DESC LIMIT {limit}", params)


# --- HTTP ---------------------------------------------------------------------------------------------

class Hub:
    def __init__(self, store: Store, auth: str = "token", proxy_header: str = "X-MS-CLIENT-PRINCIPAL-NAME", secure_cookies: bool = False):
        self.store = store
        self.auth = auth
        self.proxy_header = proxy_header
        self.secure_cookies = secure_cookies
        self.sessions: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()
        self.nonce = secrets.token_urlsafe(16)

    def new_session(self, who: str) -> str:
        sid = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[sid] = {"who": who, "expires": time.time() + SESSION_HOURS * 3600}
        return sid

    def session(self, sid: str | None) -> dict[str, Any] | None:
        if not sid:
            return None
        with self.lock:
            s = self.sessions.get(sid)
            if s and s["expires"] > time.time():
                return s
            self.sessions.pop(sid, None)
        return None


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

    class Handler(BaseHTTPRequestHandler):
        server_version = "agentdrift-hub"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            if len(args) > 1 and str(args[1])[:1] in "45":
                sys.stderr.write(f"hub: {self.command} {self.path.split('?')[0]} -> {args[1]}\n")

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

        def _viewer(self) -> str | None:
            if hub.auth == "proxy":
                return self.headers.get(hub.proxy_header) or None
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            s = hub.session(cookie["adh_session"].value if "adh_session" in cookie else None)
            return s["who"] if s else None

        def _same_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return False
            return urlparse(origin).netloc == self.headers.get("Host", "")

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

        # ---- routes
        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            qs = {k: v[-1] for k, v in parse_qs(url.query).items()}
            if url.path in {"/", "/index.html"}:
                return self._send(200, page(), "text/html; charset=utf-8")
            if url.path == "/healthz":
                return self._json(200, {"ok": True})
            if not url.path.startswith("/api/v1/"):
                return self._err(404, "not found")
            who = self._viewer()
            if url.path == "/api/v1/me":
                return self._json(200, {"who": who, "auth": hub.auth})
            if not who:
                return self._err(401, "sign in first")
            try:
                parts = url.path.removeprefix("/api/v1/").split("/")
                if parts == ["summary"]:
                    return self._json(200, summary(hub.store, max(1, min(90, int(qs.get("days") or 30)))))
                if parts == ["events"]:
                    return self._json(200, list_events(hub.store, qs))
                if len(parts) == 2 and parts[0] == "events":
                    detail = event_detail(hub.store, int(parts[1]))
                    return self._json(200, detail) if detail else self._err(404, "no such event")
                if parts == ["machines"]:
                    return self._json(200, machines(hub.store))
                if len(parts) == 2 and parts[0] == "machines":
                    detail = machine_detail(hub.store, parts[1])
                    return self._json(200, detail) if detail else self._err(404, "no such machine")
                if parts == ["denials"]:
                    return self._json(200, list_simple(hub.store, "denials", qs))
                if parts == ["decisions"]:
                    return self._json(200, list_simple(hub.store, "decisions", qs))
                if parts == ["verify"]:
                    return self._json(200, hub.store.verify())
            except ValueError:
                return self._err(400, "bad parameter")
            return self._err(404, "not found")

        def do_POST(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            try:
                if url.path == "/api/v1/ingest":
                    auth = self.headers.get("Authorization", "")
                    token = find_token(hub.store, auth.removeprefix("Bearer ").strip(), "worker") if auth.startswith("Bearer ") else None
                    if not token:
                        return self._err(401, "unknown or revoked worker token")
                    raw = self._body()
                    try:
                        report = json.loads(raw)
                    except json.JSONDecodeError:
                        return self._err(400, "invalid JSON")
                    return self._json(200, ingest(hub.store, token, report, len(raw)))
                if url.path == "/auth/login":
                    if hub.auth != "token":
                        return self._err(400, "sign-in is handled by the proxy")
                    if not self._same_origin():
                        return self._err(403, "cross-origin request refused")
                    body = json.loads(self._body() or b"{}")
                    row = find_token(hub.store, str(body.get("token", "")), "viewer")
                    if not row:
                        time.sleep(0.5)  # slow down guessing
                        return self._err(401, "that viewer token is not valid")
                    sid = hub.new_session(row["name"])
                    flags = "HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if hub.secure_cookies else "")
                    return self._json(200, {"who": row["name"]}, {"Set-Cookie": f"adh_session={sid}; Max-Age={SESSION_HOURS * 3600}; {flags}"})
                if url.path == "/auth/logout":
                    if not self._same_origin():
                        return self._err(403, "cross-origin request refused")
                    cookie = SimpleCookie(self.headers.get("Cookie", ""))
                    if "adh_session" in cookie:
                        with hub.lock:
                            hub.sessions.pop(cookie["adh_session"].value, None)
                    return self._json(200, {"ok": True}, {"Set-Cookie": "adh_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"})
            except IngestError as exc:
                return self._err(exc.status, str(exc))
            except (ValueError, OSError) as exc:
                return self._err(400, f"bad request: {exc}")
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
