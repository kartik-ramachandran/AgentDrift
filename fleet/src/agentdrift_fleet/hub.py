"""The fleet hub: receives worker reports and serves the agentdrift app in hub mode.

It is the same web app as the local `agentdrift serve` dashboard (src/agentdrift/web/index.html);
the hub serves it with mode "hub", and what it shows depends on the signed-in person's role.

Organisations and groups
  One hub holds many organisations, kept apart: each has its own people, machine tokens, machines and
  admin log, and every change, decision and denial is scoped through the machine it came from. Anyone
  can create an organisation from the sign-in screen (turn that off with --no-signup); its creator is
  its first owner. An email belongs to one organisation. Every person is in one group:
  owner    - everything an admin can do, plus the owner list and the organisation itself.
  admin    - the whole fleet, People & access for admins and users (accounts, machine tokens,
             machine owners) and the local app's settings. Every action goes to the admin log.
  user     - sees only the machines they own (machines.owner_email = their email); in the local
             app, reviews and decides on their own machine.
  worker   - (a token, not a person) a machine's reporter; may only POST reports.
  auditor  - read-only fleet view; only personal tokens from earlier versions still have it.
Scoping is applied in the queries, so a user asking for someone else's machine or change gets 404.

Sign-in
  token   - people sign in with a username and password; their group (user, auditor, admin) is their
            role. Admins create accounts on People & access (or `hub account create`); each new or
            reset account gets a one-time password that must be changed at the first sign-in.
            Passwords are stored as scrypt hashes; five wrong attempts lock an account for 15 minutes.
            A session cookie follows (HttpOnly, SameSite=Strict, Secure with --secure-cookies).
            Personal tokens from earlier versions still sign in.
  proxy   - an authenticating reverse proxy (e.g. Azure App Service / Container Apps auth) sets an
            identity header; --admins / --auditors map emails to roles, everyone else is a user.
            Only use behind a proxy that strips that header from client requests.
"""

from __future__ import annotations

import base64
import dataclasses
import gzip
import hashlib
import hmac
import json
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .ingest import IngestError, ingest, now
from .store import Cx, Store

MAX_BODY = 50 * 1024 * 1024
SESSION_HOURS = 12
SEV = ["info", "low", "medium", "high", "critical"]
ROLES = ("worker", "user", "auditor", "admin")
PEOPLE = ("user", "auditor", "admin")  # roles of personal tokens (earlier versions)
PREFIX = {"worker": "adw_", "user": "adu_", "auditor": "ada_", "admin": "adm_"}
GROUPS = ("owner", "admin", "user")
MANAGERS = ("owner", "admin")
MIN_PASSWORD = 12
MAX_FAILED, LOCK_MINUTES = 5, 15
SIGNUPS_PER_HOUR = 5
EMAIL = re.compile(r"^[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")
WRONG = "Wrong email or password."


# --- accounts: username + password; the group is the role ----------------------------------------------

def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${_b64(salt)}${_b64(digest)}"


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))  # unknown usernames cost the same time as wrong passwords


def password_problem(password: str, username: str = "") -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters."
    local = username.split("@")[0].lower() if username else ""
    if len(local) >= 3 and local in password.lower():
        return "Don't put your email name in your password."
    if len(set(password)) < 5:
        return "Use a less repetitive password."
    return None


def temp_password() -> str:
    return secrets.token_urlsafe(12)


def norm_username(username: Any) -> str:
    """Every account's username is its email address (lower-cased)."""
    value = str(username or "").strip().lower()
    if len(value) > 254 or not EMAIL.match(value):
        raise ValueError("Enter a work email address, e.g. jane@company.com")
    return value


def only_org(cx: Cx) -> str | None:
    """The organisation, when the hub has exactly one (CLI and tests may then leave it out)."""
    rows = cx.q("SELECT id FROM orgs LIMIT 2")
    return rows[0]["id"] if len(rows) == 1 else None


def create_account(store: Store, username: str, name: str, group: str, email: str | None = None, cx: Cx | None = None,
                   org_id: str | None = None) -> str:
    """A new account with a one-time password (returned once; it must be changed at first sign-in).
    The username is the person's email; `email` is ignored and kept for callers that pass it."""
    username = norm_username(username)
    email = username
    if group not in GROUPS:
        raise ValueError(f"group must be one of {', '.join(GROUPS)}")
    password = temp_password()
    sql = "INSERT INTO accounts (username, name, email, grp, pass_hash, must_change, created_at, org_id) VALUES (%s, %s, %s, %s, %s, 1, %s, %s)"

    def run(c: Cx) -> None:
        if c.one("SELECT username FROM accounts WHERE username = %s", (username,)):
            raise ValueError(f"{username} already has an account")
        c.exec(sql, (username, (name or "").strip() or username, norm_email(email), group, hash_password(password), now(), org_id or only_org(c)))

    if cx is not None:
        run(cx)
    else:
        with store.tx(write=True) as c:
            run(c)
    return password


def authenticate(store: Store, username: Any, password: str) -> tuple["Viewer | None", str]:
    try:
        username = norm_username(username)
    except ValueError:
        check_password(password, _DUMMY_HASH)
        return None, WRONG
    at = now()
    with store.tx(write=True) as cx:
        row = cx.one("SELECT a.*, o.name AS org_name FROM accounts a LEFT JOIN orgs o ON o.id = a.org_id WHERE a.username = %s", (username,))
        if not row or row["disabled_at"]:
            check_password(password, _DUMMY_HASH)
            return None, WRONG
        if row["locked_until"] and row["locked_until"] > at:
            return None, f"Too many wrong attempts. This account is locked for up to {LOCK_MINUTES} minutes."
        if not check_password(password, row["pass_hash"]):
            failed = int(row["failed"] or 0) + 1
            if failed >= MAX_FAILED:
                until = (datetime.now(timezone.utc) + timedelta(minutes=LOCK_MINUTES)).replace(microsecond=0).isoformat()
                cx.exec("UPDATE accounts SET failed = 0, locked_until = %s WHERE username = %s", (until, username))
            else:
                cx.exec("UPDATE accounts SET failed = %s WHERE username = %s", (failed, username))
            return None, WRONG
        cx.exec("UPDATE accounts SET failed = 0, locked_until = NULL, last_login = %s WHERE username = %s", (at, username))
    return Viewer(row["name"], row["grp"], norm_email(row["email"]), username, bool(row["must_change"]), row["org_id"], row["org_name"]), ""


def change_password(store: Store, viewer: "Viewer", new: str, current: str | None) -> None:
    if not viewer.username:
        raise ValueError("this sign-in has no password to change")
    problem = password_problem(new, viewer.username)
    if problem:
        raise ValueError(problem)
    with store.tx(write=True) as cx:
        row = cx.one("SELECT pass_hash, must_change FROM accounts WHERE username = %s AND disabled_at IS NULL", (viewer.username,))
        if not row:
            raise LookupError("no such account")
        if not row["must_change"] and not check_password(current or "", row["pass_hash"]):
            raise PermissionError("Your current password is not right.")
        if check_password(new, row["pass_hash"]):
            raise ValueError("Choose a password you have not used here.")
        cx.exec("UPDATE accounts SET pass_hash = %s, must_change = 0, password_changed_at = %s WHERE username = %s",
                (hash_password(new), now(), viewer.username))


# --- tokens & people ----------------------------------------------------------------------------------

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def norm_email(email: str | None) -> str | None:
    value = (email or "").strip().lower()
    return value or None


def create_token(store: Store, name: str, role: str, email: str | None = None, cx: Cx | None = None, org_id: str | None = None) -> str:
    if role == "viewer":
        role = "auditor"
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    email = norm_email(email)
    if role == "user" and not email:
        raise ValueError("a user token needs --email: it decides which machines that person sees")
    token = PREFIX[role] + secrets.token_urlsafe(32)
    sql = "INSERT INTO tokens (id, name, role, token_hash, created_at, owner_email, org_id) VALUES (%s, %s, %s, %s, %s, %s, %s)"

    def run(c: Cx) -> None:
        c.exec(sql, (secrets.token_hex(6), name, role, hash_token(token), now(), email, org_id or only_org(c)))

    if cx is not None:
        run(cx)
    else:
        with store.tx(write=True) as c:
            run(c)
    return token


def find_token(store: Store, token: str, roles: tuple[str, ...]) -> dict[str, Any] | None:
    if not token:
        return None
    with store.tx() as cx:
        row = cx.one("SELECT * FROM tokens WHERE token_hash = %s AND revoked_at IS NULL", (hash_token(token),))
    return row if row and row["role"] in roles else None


def log_admin(cx: Cx, actor: str, action: str, target: str, detail: dict[str, Any] | None = None, org_id: str | None = None) -> None:
    cx.exec("INSERT INTO admin_log (at, actor, action, target, detail, org_id) VALUES (%s, %s, %s, %s, %s, %s)",
            (now(), actor, action, target, json.dumps(detail or {}, ensure_ascii=False), org_id or only_org(cx)))


@dataclass
class Viewer:
    name: str
    role: str
    email: str | None = None
    username: str | None = None
    must_change: bool = False
    org_id: str | None = None
    org_name: str | None = None

    @property
    def sees_all(self) -> bool:
        return self.role in ("auditor", "admin", "owner")

    @property
    def manages(self) -> bool:
        return self.role in MANAGERS

    def as_dict(self) -> dict[str, Any]:
        return {"who": self.name, "role": self.role, "group": self.role, "email": self.email, "username": self.username, "must_change": self.must_change,
                "org": {"id": self.org_id, "name": self.org_name} if self.org_id else None}


def _org_clause(org_id: str | None, column: str = "org_id") -> tuple[str, list[Any]]:
    return (f"{column} = %s", [org_id]) if org_id else (f"{column} IS NULL", [])


def scope_of(store: Store, viewer: Viewer) -> list[str]:
    """Machine ids the viewer may see: their organisation's machines (a user: only the ones they own)."""
    org_sql, org_p = _org_clause(viewer.org_id)
    with store.tx() as cx:
        if viewer.sees_all:
            return [r["id"] for r in cx.q(f"SELECT id FROM machines WHERE {org_sql}", org_p)]
        if not viewer.email:
            return []
        return [r["id"] for r in cx.q(f"SELECT id FROM machines WHERE {org_sql} AND owner_email = %s", [*org_p, viewer.email])]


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

def people(store: Store, org_id: str | None = None) -> dict[str, Any]:
    """People & access for one organisation."""
    o_sql, o_p = _org_clause(org_id, "t.org_id")
    m_sql, m_p = _org_clause(org_id)
    with store.tx() as cx:
        tokens = cx.q("SELECT t.id, t.name, t.role, t.owner_email, t.created_at, t.revoked_at, t.machine_id, m.hostname, m.last_seen "
                      f"FROM tokens t LEFT JOIN machines m ON m.id = t.machine_id WHERE {o_sql} ORDER BY t.created_at DESC", o_p)
        owners = cx.q(f"SELECT id, hostname, identity, owner_email, last_seen FROM machines WHERE {m_sql} ORDER BY hostname", m_p)
        accounts = cx.q("SELECT username, name, email, grp AS group_name, must_change, locked_until, created_at, disabled_at, last_login "
                        f"FROM accounts WHERE {m_sql} ORDER BY grp DESC, username", m_p)
    for a in accounts:
        a["group"] = a.pop("group_name")
        a["must_change"] = bool(a["must_change"])
    return {"org": org_info(store, org_id), "accounts": accounts, "tokens": tokens, "machines": owners}


def _account(cx: Cx, actor: "Viewer", username: str) -> dict[str, Any]:
    """An account in the actor's organisation (anyone else's is "no such account")."""
    o_sql, o_p = _org_clause(actor.org_id)
    row = cx.one(f"SELECT username, grp, disabled_at FROM accounts WHERE username = %s AND {o_sql}", [username, *o_p])
    if not row:
        raise LookupError("no such account")
    return row


def _owners_left(cx: Cx, actor: "Viewer", except_username: str) -> int:
    o_sql, o_p = _org_clause(actor.org_id)
    return int(cx.scalar(f"SELECT COUNT(*) FROM accounts WHERE grp = 'owner' AND disabled_at IS NULL AND username <> %s AND {o_sql}",
                         [except_username, *o_p]) or 0)


def _may_manage(actor: "Viewer", *groups: str) -> None:
    """Admins manage admins and users; only owners touch the owner list."""
    if not actor.manages:
        raise PermissionError("Only owners and admins can do that.")
    if "owner" in groups and actor.role != "owner":
        raise PermissionError("Only owners can add, change or remove owners.")


def admin_create_account(store: Store, actor: "Viewer", body: dict[str, Any]) -> dict[str, Any]:
    group = str(body.get("group", ""))
    username = norm_username(body.get("email") or body.get("username"))
    name = str(body.get("name", "")).strip() or username
    if group not in GROUPS:
        raise ValueError("choose a group")
    _may_manage(actor, group)
    with store.tx(write=True) as cx:
        password = create_account(store, username, name, group, cx=cx, org_id=actor.org_id)
        log_admin(cx, actor.name, "account.create", username, {"group": group}, org_id=actor.org_id)
    return {"username": username, "name": name, "group": group, "email": username, "password": password}


def admin_reset_password(store: Store, actor: "Viewer", username: str) -> dict[str, Any]:
    password = temp_password()
    with store.tx(write=True) as cx:
        row = _account(cx, actor, username)
        _may_manage(actor, row["grp"])
        cx.exec("UPDATE accounts SET pass_hash = %s, must_change = 1, failed = 0, locked_until = NULL WHERE username = %s",
                (hash_password(password), username))
        log_admin(cx, actor.name, "account.reset", username, {}, org_id=actor.org_id)
    return {"username": username, "password": password}


def admin_set_group(store: Store, actor: "Viewer", username: str, body: dict[str, Any]) -> dict[str, Any]:
    group = str(body.get("group", ""))
    if group not in GROUPS:
        raise ValueError("choose a group")
    with store.tx(write=True) as cx:
        row = _account(cx, actor, username)
        _may_manage(actor, row["grp"], group)
        if row["grp"] == "owner" and group != "owner" and not _owners_left(cx, actor, username):
            raise ValueError("The organisation needs at least one owner.")
        cx.exec("UPDATE accounts SET grp = %s WHERE username = %s", (group, username))
        log_admin(cx, actor.name, "account.group", username, {"from": row["grp"], "to": group}, org_id=actor.org_id)
    return {"ok": True}


def admin_set_disabled(store: Store, actor: "Viewer", username: str, body: dict[str, Any]) -> dict[str, Any]:
    disabled = bool(body.get("disabled", True))
    with store.tx(write=True) as cx:
        row = _account(cx, actor, username)
        _may_manage(actor, row["grp"])
        if disabled and username == actor.username:
            raise ValueError("You can't disable your own account.")
        if disabled and row["grp"] == "owner" and not _owners_left(cx, actor, username):
            raise ValueError("The organisation needs at least one owner.")
        cx.exec("UPDATE accounts SET disabled_at = %s WHERE username = %s", (now() if disabled else None, username))
        log_admin(cx, actor.name, "account.disable" if disabled else "account.enable", username, {}, org_id=actor.org_id)
    return {"ok": True}


def admin_log(store: Store, org_id: str | None = None) -> list[dict[str, Any]]:
    with store.tx() as cx:
        first = cx.one("SELECT id FROM orgs ORDER BY created_at, id LIMIT 1")
        # rows written before organisations existed belong to the first one
        if org_id and first and first["id"] == org_id:
            return cx.q("SELECT * FROM admin_log WHERE org_id = %s OR org_id IS NULL ORDER BY id DESC LIMIT 500", (org_id,))
        o_sql, o_p = _org_clause(org_id)
        return cx.q(f"SELECT * FROM admin_log WHERE {o_sql} ORDER BY id DESC LIMIT 500", o_p)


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
        token = create_token(store, name, role, email, cx=cx, org_id=actor.org_id)
        log_admin(cx, actor.name, "token.create", name, {"role": role, "email": email}, org_id=actor.org_id)
    return {"token": token, "role": role, "name": name, "email": email}


def admin_revoke(store: Store, actor: Viewer, token_id: str) -> dict[str, Any]:
    o_sql, o_p = _org_clause(actor.org_id)
    with store.tx(write=True) as cx:
        row = cx.one(f"SELECT id, name, role, revoked_at FROM tokens WHERE id = %s AND {o_sql}", [token_id, *o_p])
        if not row:
            raise LookupError("no such token")
        if row["revoked_at"]:
            raise ValueError("already revoked")
        cx.exec("UPDATE tokens SET revoked_at = %s WHERE id = %s", (now(), token_id))
        log_admin(cx, actor.name, "token.revoke", row["name"], {"id": token_id, "role": row["role"]}, org_id=actor.org_id)
    return {"ok": True}


def admin_set_owner(store: Store, actor: Viewer, machine_id: str, body: dict[str, Any]) -> dict[str, Any]:
    email = norm_email(body.get("email"))
    o_sql, o_p = _org_clause(actor.org_id)
    with store.tx(write=True) as cx:
        row = cx.one(f"SELECT id, hostname, owner_email FROM machines WHERE id = %s AND {o_sql}", [machine_id, *o_p])
        if not row:
            raise LookupError("no such machine")
        cx.exec("UPDATE machines SET owner_email = %s WHERE id = %s", (email, machine_id))
        log_admin(cx, actor.name, "machine.owner", row["hostname"] or machine_id, {"from": row["owner_email"], "to": email}, org_id=actor.org_id)
    return {"ok": True}


def org_info(store: Store, org_id: str | None = None) -> dict[str, Any]:
    """One organisation ({id, name}); without an id, whether the hub has any yet."""
    with store.tx() as cx:
        if org_id:
            row = cx.one("SELECT id, name, created_at FROM orgs WHERE id = %s", (org_id,))
            return {"exists": bool(row), "id": row["id"] if row else None, "name": row["name"] if row else None}
        count = int(cx.scalar("SELECT COUNT(*) FROM orgs") or 0)
        only = cx.one("SELECT name FROM orgs LIMIT 1") if count == 1 else None
    return {"exists": count > 0, "name": only["name"] if only else None}


def create_org(store: Store, name: str, owner: dict[str, Any], password: str | None = None) -> str | None:
    """A new organisation and its first owner. With `password`, the owner chose it (sign-up);
    without, a one-time password is returned (CLI) that must be changed at the first sign-in.
    The hub's first organisation takes over anything recorded before organisations existed."""
    name = (name or "").strip()
    if not name:
        raise ValueError("Give the organisation a name.")
    if len(name) > 120:
        raise ValueError("Use a shorter name.")
    username = norm_username(owner.get("email") or owner.get("username"))
    if password is not None:
        problem = password_problem(password, username)
        if problem:
            raise ValueError(problem)
    org_id = "o-" + secrets.token_hex(6)
    with store.tx(write=True) as cx:
        first = not cx.one("SELECT id FROM orgs LIMIT 1")
        if cx.one("SELECT username FROM accounts WHERE username = %s", (username,)):
            raise ValueError(f"{username} already has an account. Sign in instead, or use another email.")
        cx.exec("INSERT INTO orgs (id, name, created_at, created_by) VALUES (%s, %s, %s, %s)", (org_id, name, now(), username))
        if first:
            for table in ("accounts", "tokens", "machines"):
                cx.exec(f"UPDATE {table} SET org_id = %s WHERE org_id IS NULL", (org_id,))
        temp = create_account(store, username, str(owner.get("name") or ""), "owner", cx=cx, org_id=org_id)
        if password is not None:
            cx.exec("UPDATE accounts SET pass_hash = %s, must_change = 0, password_changed_at = %s WHERE username = %s",
                    (hash_password(password), now(), username))
        log_admin(cx, username, "org.create", name, {"owner": username}, org_id=org_id)
    return None if password is not None else temp


def admin_rename_org(store: Store, actor: "Viewer", body: dict[str, Any]) -> dict[str, Any]:
    if actor.role != "owner":
        raise PermissionError("Only owners can rename the organisation.")
    name = str(body.get("name") or "").strip()
    if not name:
        raise ValueError("Give the organisation a name.")
    with store.tx(write=True) as cx:
        old = cx.one("SELECT name FROM orgs WHERE id = %s", (actor.org_id,))
        if not old:
            raise LookupError("no organisation")
        cx.exec("UPDATE orgs SET name = %s WHERE id = %s", (name, actor.org_id))
        log_admin(cx, actor.name, "org.rename", name, {"from": old["name"]}, org_id=actor.org_id)
    return {"name": name}


# --- HTTP -------------------------------------------------------------------------------------------------

class Hub:
    def __init__(self, store: Store, auth: str = "token", proxy_header: str = "X-MS-CLIENT-PRINCIPAL-NAME",
                 secure_cookies: bool = False, admins: list[str] | None = None, auditors: list[str] | None = None, signup: bool = True,
                 trust_proxy: bool = False, downloads: Path | str | None = None, public_url: str | None = None):
        self.store = store
        self.downloads = Path(downloads) if downloads else None   # holds the agentdrift wheel the installer fetches
        self.public_url = public_url.rstrip("/") if public_url else None
        self.trust_proxy = trust_proxy  # behind an ingress (Azure Container Apps, a reverse proxy): the client is in X-Forwarded-For
        self.auth = auth
        self.proxy_header = proxy_header
        self.secure_cookies = secure_cookies
        self.admins = {norm_email(a) for a in admins or [] if a}
        self.auditors = {norm_email(a) for a in auditors or [] if a}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()
        self.nonce = secrets.token_urlsafe(16)
        self.signup = signup            # anyone may create an organisation from the sign-in screen
        self.signups: dict[str, list[float]] = {}  # per client address: recent sign-ups (a light brake on abuse)

    def signup_allowed(self, client: str) -> bool:
        cutoff = time.time() - 3600
        with self.lock:
            recent = [t for t in self.signups.get(client, []) if t > cutoff]
            if len(recent) >= SIGNUPS_PER_HOUR:
                self.signups[client] = recent
                return False
            self.signups[client] = recent + [time.time()]
        return True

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

    def drop_sessions(self, username: str) -> None:
        with self.lock:
            for sid in [k for k, v in self.sessions.items() if v["viewer"].username == username]:
                self.sessions.pop(sid, None)

    def replace_viewer(self, sid: str, viewer: Viewer) -> None:
        with self.lock:
            if sid in self.sessions:
                self.sessions[sid]["viewer"] = viewer

    def proxy_viewer(self, email: str | None) -> Viewer | None:
        """Single sign-on through a proxy: one organisation (the person's, or the hub's only one)."""
        email = norm_email(email)
        if not email:
            return None
        with self.store.tx() as cx:
            acct = cx.one("SELECT org_id FROM accounts WHERE username = %s", (email,))
            org_id = acct["org_id"] if acct else only_org(cx)
            org = cx.one("SELECT name FROM orgs WHERE id = %s", (org_id,)) if org_id else None
        role = "admin" if email in self.admins else "auditor" if email in self.auditors else "user"
        return Viewer(email, role, email, None, False, org_id, org["name"] if org else None)


def make_handler(hub: Hub):
    def page() -> bytes:
        # One app for the local hub and the admin hub: the core package's page, served in hub mode.
        web = resources.files("agentdrift").joinpath("web")
        text = web.joinpath("index.html").read_text(encoding="utf-8")
        logo = ""
        try:
            logo = base64.b64encode(web.joinpath("logo-128.png").read_bytes()).decode("ascii")
        except (FileNotFoundError, OSError):
            pass
        return (text.replace("__NONCE__", hub.nonce).replace("__LOGO__", f"data:image/png;base64,{logo}")
                .replace("__TOKEN__", "").replace("__MODE__", "hub").encode("utf-8"))

    csp = (f"default-src 'none'; script-src 'nonce-{hub.nonce}'; style-src 'nonce-{hub.nonce}'; connect-src 'self'; img-src data:; "
           "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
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

        def _client(self) -> str:
            """The visitor's address. Behind a trusted ingress every connection comes from the proxy, so take the
            address it appended to X-Forwarded-For (the last entry: anything before it was sent by the client)."""
            if hub.trust_proxy:
                last = (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
                if last:
                    return last
            return self.client_address[0]

        def _base_url(self) -> str:
            """This hub's address as people reach it: --public-url, else what this request came in on."""
            if hub.public_url:
                return hub.public_url
            proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[-1].strip() if hub.trust_proxy else ""
            scheme = proto if proto in ("http", "https") else "https" if hub.secure_cookies else "http"
            return f"{scheme}://{self.headers.get('Host', '')}"

        def _download(self, name: str) -> None:
            from .download import SETUP_NAME, find_wheel, installer

            wheel = find_wheel(hub.downloads)
            if not wheel:
                return self._err(404, "The desktop agent isn't available on this hub. Ask its operator.")
            if name == SETUP_NAME:
                try:
                    script = installer(self._base_url(), wheel.name)
                except ValueError:
                    return self._err(400, "This hub's address can't be used for a download. Its operator can set --public-url.")
                return self._send(200, script.encode("utf-8"), "text/plain; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{SETUP_NAME}"'})
            if name == wheel.name:
                return self._send(200, wheel.read_bytes(), "application/octet-stream", {"Content-Disposition": f'attachment; filename="{wheel.name}"'})
            return self._err(404, "not found")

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
            if url.path.startswith("/fonts/"):
                from agentdrift.server import font_bytes

                font = font_bytes(url.path)
                return self._send(200, font, "font/woff2") if font else self._err(404, "not found")
            if url.path.startswith("/download/"):   # public: the desktop agent, for anyone about to sign in
                return self._download(url.path.removeprefix("/download/"))
            if not url.path.startswith("/api/v1/"):
                return self._err(404, "not found")
            viewer = self._viewer()
            if url.path == "/api/v1/me":
                return self._json(200, {**(viewer.as_dict() if viewer else {"who": None}), "auth": hub.auth})
            if url.path == "/api/v1/org":  # public: whether the sign-in screen offers "Create an organisation"
                from .download import SETUP_NAME, find_wheel

                return self._json(200, {**org_info(hub.store), "name": None, "signup": hub.signup and hub.auth == "token",
                                        "download": f"/download/{SETUP_NAME}" if find_wheel(hub.downloads) else None})
            if not viewer:
                return self._err(401, "sign in first")
            if viewer.must_change:
                return self._json(403, {"error": "Choose a new password first.", "change_password": True})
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
                    if not viewer.sees_all:
                        return self._err(403, "owners and admins only")
                    # The chain spans the hub; the count shown is this organisation's.
                    e_sql, e_p = _in(scope, "machine_id")
                    with hub.store.tx() as cx:
                        mine = int(cx.scalar(f"SELECT COUNT(*) FROM events WHERE {e_sql}", e_p) or 0)
                    return self._json(200, {**hub.store.verify(), "events": mine})
                if parts[0] == "admin":
                    if not viewer.manages:
                        return self._err(403, "owners and admins only")
                    if parts == ["admin", "people"]:
                        return self._json(200, people(hub.store, viewer.org_id))
                    if parts == ["admin", "log"]:
                        return self._json(200, admin_log(hub.store, viewer.org_id))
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
                if url.path == "/auth/login":
                    if hub.auth != "token":
                        return self._err(400, "sign-in is handled by the proxy")
                    if not self._same_origin():
                        return self._err(403, "cross-origin request refused")
                    body = json.loads(self._body() or b"{}")
                    if "username" in body or "email" in body:
                        viewer, problem = authenticate(hub.store, body.get("email") or body.get("username"), str(body.get("password") or ""))
                        if not viewer:
                            time.sleep(0.3)  # slow down guessing
                            return self._err(401, problem)
                    else:
                        row = find_token(hub.store, str(body.get("token", "")), PEOPLE)
                        if not row:
                            time.sleep(0.5)  # slow down guessing
                            return self._err(401, "that token is not valid for signing in")
                        org = org_info(hub.store, row.get("org_id")) if row.get("org_id") else {}
                        viewer = Viewer(row["name"], row["role"], norm_email(row.get("owner_email")), None, False, row.get("org_id"), org.get("name"))
                    sid = hub.new_session(viewer)
                    return self._json(200, viewer.as_dict(), {"Set-Cookie": f"adh_session={sid}; Max-Age={SESSION_HOURS * 3600}; {cookie_flags}"})
                if url.path in ("/auth/signup", "/auth/setup"):
                    # Create an organisation: anyone, from the sign-in screen (unless --no-signup).
                    if hub.auth != "token":
                        return self._err(400, "sign-in is handled by the proxy")
                    if not self._same_origin():
                        return self._err(403, "cross-origin request refused")
                    if not hub.signup:
                        return self._err(403, "Creating organisations is switched off on this hub. Ask its operator.")
                    body = json.loads(self._body() or b"{}")
                    if body.get("password") != body.get("confirm"):
                        return self._err(400, "The two passwords are not the same.")
                    if not hub.signup_allowed(self._client()):
                        return self._err(429, "Too many organisations created from here. Try again later.")
                    email = body.get("email") or body.get("username")
                    create_org(hub.store, str(body.get("org") or ""), {"email": email, "name": body.get("name")}, password=str(body.get("password") or ""))
                    viewer, _ = authenticate(hub.store, email, str(body.get("password") or ""))
                    sid = hub.new_session(viewer)
                    return self._json(200, viewer.as_dict(), {"Set-Cookie": f"adh_session={sid}; Max-Age={SESSION_HOURS * 3600}; {cookie_flags}"})
                if url.path == "/auth/password":
                    if hub.auth != "token":
                        return self._err(400, "passwords are handled by the proxy")
                    if not self._same_origin():
                        return self._err(403, "cross-origin request refused")
                    cookie = SimpleCookie(self.headers.get("Cookie", ""))
                    sid = cookie["adh_session"].value if "adh_session" in cookie else None
                    viewer = hub.session(sid)
                    if not viewer:
                        return self._err(401, "sign in first")
                    body = json.loads(self._body() or b"{}")
                    try:
                        change_password(hub.store, viewer, str(body.get("new") or ""), body.get("current"))
                    except PermissionError as exc:
                        return self._err(403, str(exc))
                    updated = dataclasses.replace(viewer, must_change=False)  # same person, same organisation
                    hub.drop_sessions(viewer.username or "")
                    sid = hub.new_session(updated)
                    return self._json(200, updated.as_dict(), {"Set-Cookie": f"adh_session={sid}; Max-Age={SESSION_HOURS * 3600}; {cookie_flags}"})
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
                    if viewer.must_change:
                        return self._json(403, {"error": "Choose a new password first.", "change_password": True})
                    if not viewer.manages:
                        return self._err(403, "owners and admins only")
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
                    if parts == ["org"]:
                        return self._json(200, admin_rename_org(hub.store, viewer, body))
                    if parts == ["accounts"]:
                        return self._json(200, admin_create_account(hub.store, viewer, body))
                    if len(parts) == 3 and parts[0] == "accounts":
                        user = unquote(parts[1]).lower()  # an email, percent-encoded in the path
                        if parts[2] == "reset":
                            result = admin_reset_password(hub.store, viewer, user)
                        elif parts[2] == "group":
                            result = admin_set_group(hub.store, viewer, user, body)
                        elif parts[2] == "disable":
                            result = admin_set_disabled(hub.store, viewer, user, body)
                        else:
                            return self._err(404, "not found")
                        hub.drop_sessions(user)  # a changed account signs in again
                        return self._json(200, result)
            except IngestError as exc:
                return self._err(exc.status, str(exc))
            except LookupError as exc:
                return self._err(404, str(exc))
            except PermissionError as exc:
                return self._err(403, str(exc))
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
    if hub.auth == "token":
        print("  anyone can create an organisation from the sign-in screen" if hub.signup else "  creating organisations is off (--no-signup): use `hub org create`")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
