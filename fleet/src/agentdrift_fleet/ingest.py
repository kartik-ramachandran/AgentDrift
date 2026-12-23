"""Turn a worker report into audit events.

For every (machine, scope, surface) the hub keeps the last reported fingerprint. A report that
shows a different fingerprint becomes a "modified" event, graded with the same rules as
`agentdrift check`; a new surface is "added" (or "first_seen" on a machine's first report for that
scope); a surface that is no longer reported is "removed". Each event records the window in which
the change happened: after the previous report, at or before this one.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from agentdrift.diff import _compare_fields, compare
from agentdrift.model import Severity, Surface, canonical_json, fingerprint
from agentdrift.server import ecosystem

from .store import Cx, Store

SCHEMA = 1
MAX_SURFACES = 20_000
MAX_DENIALS = 5_000


class IngestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def risk_of(surface: Surface) -> str:
    """How much power the surface grants on its own (its broadest grant), regardless of drift."""
    empty = Surface(id=surface.id, kind=surface.kind, source=surface.source, fields={}, label=surface.label)
    inner = _compare_fields(empty, surface)
    return str(max((f.severity for f in inner), default=Severity.INFO))


def ingest(store: Store, token: dict[str, Any], report: dict[str, Any], size: int) -> dict[str, Any]:
    _validate(report)
    machine = report["machine"]
    mid = str(machine["id"])
    if token.get("machine_id") and token["machine_id"] != mid:
        raise IngestError(403, "this token is enrolled for a different machine")
    received = now()
    collected = str(report.get("collected_at") or received)
    missing: list[str] = []
    events = 0
    surfaces_seen = 0

    with store.tx(write=True) as cx:
        # A machine reports to one organisation: a token from another one cannot take it over.
        known = cx.one("SELECT org_id FROM machines WHERE id = %s", (mid,))
        if known and (known["org_id"] or None) != (token.get("org_id") or None):
            raise IngestError(403, "this machine reports to another organisation")
        if not token.get("machine_id"):
            cx.exec("UPDATE tokens SET machine_id = %s WHERE id = %s", (mid, token["id"]))
        # The owner comes from the token an admin issued, never from the report: a machine cannot claim
        # to belong to someone else. An admin can reassign it later; reports do not overwrite that.
        owner = (token.get("owner_email") or "").strip().lower() or None
        cx.exec(
            "INSERT INTO machines (id, hostname, os, identity, version, first_seen, last_seen, last_collected, owner_email, org_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO UPDATE SET hostname = excluded.hostname, "
            "os = excluded.os, identity = excluded.identity, version = excluded.version, last_seen = excluded.last_seen, "
            "last_collected = excluded.last_collected, owner_email = COALESCE(machines.owner_email, excluded.owner_email)",
            (mid, machine.get("hostname"), machine.get("os"), machine.get("identity"), machine.get("version"), received, received, collected, owner,
             token.get("org_id")),
        )
        for scope in report.get("scopes") or []:
            n_events, n_surfaces, scope_missing = _ingest_scope(store, cx, mid, scope, collected, received)
            events += n_events
            surfaces_seen += n_surfaces
            missing.extend(scope_missing)
        for item in report.get("decisions") or []:
            _insert_decision(cx, mid, item, received)
        for denial in (report.get("denials") or [])[:MAX_DENIALS]:
            _insert_denial(cx, mid, denial, received)
        cx.exec(
            "INSERT INTO ingests (machine_id, received_at, collected_at, scopes, surfaces, events, bytes) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (mid, received, collected, len(report.get("scopes") or []), surfaces_seen, events, size),
        )
    return {"ok": True, "events": events, "missing": sorted(set(missing)), "received_at": received}


def _validate(report: Any) -> None:
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        raise IngestError(400, f"expected a report with schema {SCHEMA}")
    machine = report.get("machine")
    if not isinstance(machine, dict) or not machine.get("id"):
        raise IngestError(400, "report has no machine id")
    total = sum(len((s or {}).get("surfaces") or {}) for s in report.get("scopes") or [])
    if total > MAX_SURFACES:
        raise IngestError(413, f"report has {total} surfaces (max {MAX_SURFACES})")


def _ingest_scope(store: Store, cx: Cx, mid: str, scope: dict[str, Any], collected: str, received: str) -> tuple[int, int, list[str]]:
    key = str(scope.get("scope") or "")
    if not key:
        raise IngestError(400, "scope without a name")
    repo = (scope.get("repo") or {}).get("name") or ""
    prev = {r["surface_id"]: r for r in cx.q(
        "SELECT surface_id, fingerprint, source, kind, label, updated_at FROM current_state WHERE machine_id = %s AND scope = %s", (mid, key))}
    first_report = not prev and cx.scalar("SELECT 1 FROM events WHERE machine_id = %s AND scope = %s LIMIT 1", (mid, key)) is None
    missing: list[str] = []
    events = 0
    reported = scope.get("surfaces") or {}
    for sid, item in reported.items():
        fp = str(item.get("fingerprint"))
        fields = item.get("fields")
        if fields is not None:
            if fingerprint(fields) != fp:
                raise IngestError(400, f"fingerprint does not match the content of {sid}")
            cx.exec("INSERT INTO versions (fingerprint, kind, label, fields, first_seen) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (fingerprint) DO NOTHING",
                    (fp, item.get("kind"), item.get("label"), canonical_json(fields), received))
        elif cx.scalar("SELECT 1 FROM versions WHERE fingerprint = %s", (fp,)) is None:
            missing.append(fp)
            prev.pop(sid, None)  # not comparable this time; the worker sends the content next run
            continue
        old = prev.pop(sid, None)
        new_surface = _load(cx, sid, fp, item)
        if old is None or old["fingerprint"] != fp:
            change = "modified" if old else ("first_seen" if first_report else "added")
            old_surface = _load(cx, sid, old["fingerprint"], old) if old else None
            events += _record(store, cx, mid, key, repo, sid, change, old_surface, new_surface,
                              old["fingerprint"] if old else None, fp, collected, old["updated_at"] if old else None, received)
        cx.exec(
            "INSERT INTO current_state (machine_id, scope, surface_id, fingerprint, kind, label, source, ecosystem, repo, approved, risk, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (machine_id, scope, surface_id) DO UPDATE SET "
            "fingerprint = excluded.fingerprint, kind = excluded.kind, label = excluded.label, source = excluded.source, "
            "ecosystem = excluded.ecosystem, repo = excluded.repo, approved = excluded.approved, risk = excluded.risk, updated_at = excluded.updated_at",
            (mid, key, sid, fp, new_surface.kind, new_surface.label, new_surface.source, ecosystem(new_surface.kind), repo,
             _approved(item.get("approved")), risk_of(new_surface), collected),
        )
    for sid, old in prev.items():  # no longer reported
        old_surface = _load(cx, sid, old["fingerprint"], old)
        events += _record(store, cx, mid, key, repo, sid, "removed", old_surface, None, old["fingerprint"], None, collected, old["updated_at"], received)
        cx.exec("DELETE FROM current_state WHERE machine_id = %s AND scope = %s AND surface_id = %s", (mid, key, sid))
    return events, len(reported), missing


def _approved(value: Any) -> str | None:
    return None if value is None else ("yes" if value else "no")


def _load(cx: Cx, sid: str, fp: str, meta: dict[str, Any]) -> Surface:
    row = cx.one("SELECT kind, label, fields FROM versions WHERE fingerprint = %s", (fp,))
    fields = json.loads(row["fields"]) if row else {}
    return Surface(id=sid, kind=str(meta.get("kind") or (row or {}).get("kind") or "unknown"), source=str(meta.get("source") or ""),
                   fields=fields, label=str(meta.get("label") or (row or {}).get("label") or sid))


def _record(store: Store, cx: Cx, mid: str, scope: str, repo: str, sid: str, change: str,
            old: Surface | None, new: Surface | None, from_fp: str | None, to_fp: str | None,
            at: str, window_from: str | None, received: str) -> int:
    shown = new or old
    assert shown is not None
    if change == "first_seen":
        findings = []
        severity = Severity.parse(risk_of(new)) if new else Severity.INFO
        summary = f"first report from this machine: {shown.label}" + (f" (broadest grant: {severity})" if severity >= Severity.HIGH else "")
    else:
        findings = compare({sid: old} if old else {}, {sid: new} if new else {})
        severity = max((f.severity for f in findings), default=Severity.INFO)
        top = sorted(findings, key=lambda f: -int(f.severity))[:3]
        summary = "; ".join(f.message for f in top) or f"{shown.label} {change}"
    store.append_event(cx, {
        "at": at, "window_from": window_from, "received_at": received, "machine_id": mid, "scope": scope,
        "surface_id": sid, "kind": shown.kind, "ecosystem": ecosystem(shown.kind), "label": shown.label,
        "source": shown.source, "repo": repo, "change": change, "from_fp": from_fp, "to_fp": to_fp,
        "severity": str(severity), "severity_rank": int(severity), "summary": summary[:2000],
        "findings": json.dumps([f.to_dict() for f in findings], ensure_ascii=False, default=str),
    })
    return 1


def _insert_decision(cx: Cx, mid: str, item: dict[str, Any], received: str) -> None:
    entry = item.get("entry") if isinstance(item, dict) else None
    if not isinstance(entry, dict):
        return
    digest = hashlib.sha256(canonical_json(entry).encode("utf-8")).hexdigest()
    cx.exec(
        "INSERT INTO decisions (hash, machine_id, scope, repo, at, decision, by_name, note, changes, signed, received_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (hash) DO NOTHING",
        (digest, mid, item.get("scope"), item.get("repo"), entry.get("at"), entry.get("decision", "approve"), entry.get("by"),
         entry.get("note"), json.dumps(entry.get("changes") or []), 1 if entry.get("signature") else 0, received),
    )


def _insert_denial(cx: Cx, mid: str, d: dict[str, Any], received: str) -> None:
    if not isinstance(d, dict) or not d.get("id"):
        return
    cx.exec(
        "INSERT INTO denials (key, machine_id, source, at, tool, preview, reason, reason_code, project, session, by_person, received_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (key) DO NOTHING",
        (f"{mid}:{d['id']}", mid, d.get("source"), d.get("at"), d.get("tool"), str(d.get("preview") or "")[:400], d.get("reason"),
         d.get("reason_code"), d.get("project"), d.get("session"), 1 if d.get("by_person") else 0, received),
    )
