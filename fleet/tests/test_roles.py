"""Roles: users see their own machines, auditors everything, admins everything plus People & access."""

import http.client
import json
import sqlite3
import threading
from http.server import ThreadingHTTPServer

import pytest

from agentdrift_fleet.hub import Hub, create_token, find_token, make_handler
from agentdrift_fleet.ingest import ingest
from agentdrift_fleet.store import Store
from test_fleet import AGENT, make_repo, report_for, store  # noqa: F401  (store fixture: SQLite and, if configured, PostgreSQL)


def enroll(store, email, machine_id, repo):
    token = create_token(store, machine_id, "worker", email)
    row = find_token(store, token, ("worker",))
    ingest(store, row, report_for(repo, machine_id), 100)
    row = find_token(store, token, ("worker",))
    (repo / ".claude" / "agents" / "reviewer.md").write_text(AGENT.replace("Read, Grep", "Read, Grep, Bash"), encoding="utf-8")
    ingest(store, row, report_for(repo, machine_id), 100)
    return token


@pytest.fixture()
def fleet(store, tmp_path):
    alice_tok = enroll(store, "Alice@Example.com", "m-alice", make_repo(tmp_path / "a"))
    bob_tok = enroll(store, "bob@example.com", "m-bob", make_repo(tmp_path / "b"))
    hub = Hub(store)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{httpd.server_address[1]}"

    def call(method, path, body=None, cookie=None, headers=None):
        conn = http.client.HTTPConnection(host, timeout=30)
        hdrs = {"Host": host, **({"Cookie": cookie} if cookie else {}), **(headers or {})}
        if body is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=hdrs)
        r = conn.getresponse()
        raw = r.read()
        data = json.loads(raw) if r.getheader("Content-Type", "").startswith("application/json") else raw
        return r.status, dict(r.getheaders()), data

    def login(token):
        status, headers, body = call("POST", "/auth/login", {"token": token}, headers={"Origin": f"http://{host}"})
        assert status == 200, body
        return headers["Set-Cookie"].split(";")[0]

    yield {"store": store, "call": call, "login": login, "host": host, "alice": alice_tok, "bob": bob_tok}
    httpd.shutdown()
    httpd.server_close()


def test_user_sees_only_their_own_machines(fleet):
    call, store = fleet["call"], fleet["store"]
    alice = fleet["login"](create_token(store, "Alice", "user", "alice@example.com"))
    events = call("GET", "/api/v1/events", cookie=alice)[2]["items"]
    assert {e["machine_id"] for e in events} == {"m-alice"}
    assert [m["id"] for m in call("GET", "/api/v1/machines", cookie=alice)[2]] == ["m-alice"]
    assert call("GET", "/api/v1/summary", cookie=alice)[2]["machines"] == 1
    with store.tx() as cx:
        bobs_event = cx.scalar("SELECT id FROM events WHERE machine_id = 'm-bob' ORDER BY id DESC LIMIT 1")
    assert call("GET", f"/api/v1/events/{bobs_event}", cookie=alice)[0] == 404  # not 403: no hint it exists
    assert call("GET", "/api/v1/machines/m-bob", cookie=alice)[0] == 404
    assert call("GET", "/api/v1/denials?machine_id=m-bob", cookie=alice)[2] == []
    assert call("GET", "/api/v1/verify", cookie=alice)[0] == 403
    assert call("GET", "/api/v1/admin/people", cookie=alice)[0] == 403


def test_auditor_reads_everything_but_cannot_administer(fleet):
    call, store = fleet["call"], fleet["store"]
    auditor = fleet["login"](create_token(store, "Ann Auditor", "auditor", "ann@example.com"))
    assert {m["id"] for m in call("GET", "/api/v1/machines", cookie=auditor)[2]} == {"m-alice", "m-bob"}
    assert call("GET", "/api/v1/verify", cookie=auditor)[2]["ok"] is True
    assert call("POST", "/api/v1/admin/tokens", {"role": "admin", "name": "me"}, cookie=auditor,
                headers={"Origin": f"http://{fleet['host']}", "X-Agentdrift": "1"})[0] == 403


def test_admin_manages_access_and_every_action_is_logged(fleet):
    call, store, host = fleet["call"], fleet["store"], fleet["host"]
    admin = fleet["login"](create_token(store, "Ada Admin", "admin", "ada@example.com"))
    ok = {"Origin": f"http://{host}", "X-Agentdrift": "1"}
    assert call("POST", "/api/v1/admin/tokens", {"role": "auditor", "name": "x"}, cookie=admin, headers={"Origin": f"http://{host}"})[0] == 403  # no header
    assert call("POST", "/api/v1/admin/tokens", {"role": "auditor", "name": "x"}, cookie=admin, headers={"Origin": "https://evil.example", "X-Agentdrift": "1"})[0] == 403
    assert call("POST", "/api/v1/admin/tokens", {"role": "user", "name": "No Email"}, cookie=admin, headers=ok)[0] == 400

    status, _, made = call("POST", "/api/v1/admin/tokens", {"role": "user", "name": "Carol", "email": "carol@example.com"}, cookie=admin, headers=ok)
    assert status == 200 and made["token"].startswith("adu_")
    carol = fleet["login"](made["token"])
    assert call("GET", "/api/v1/machines", cookie=carol)[2] == []  # owns nothing yet

    assert call("POST", "/api/v1/admin/machines/m-bob/owner", {"email": "Carol@example.com"}, cookie=admin, headers=ok)[0] == 200
    assert [m["id"] for m in call("GET", "/api/v1/machines", cookie=carol)[2]] == ["m-bob"]

    people = call("GET", "/api/v1/admin/people", cookie=admin)[2]
    carol_id = next(t["id"] for t in people["tokens"] if t["name"] == "Carol")
    assert all("token_hash" not in t for t in people["tokens"])
    assert call("POST", f"/api/v1/admin/tokens/{carol_id}/revoke", {}, cookie=admin, headers=ok)[0] == 200
    assert call("POST", "/auth/login", {"token": made["token"]}, headers={"Origin": f"http://{host}"})[0] == 401

    log = call("GET", "/api/v1/admin/log", cookie=admin)[2]
    assert [r["action"] for r in log] == ["token.revoke", "machine.owner", "token.create"]
    assert all(r["actor"] == "Ada Admin" for r in log)
    with pytest.raises(Exception):
        with store.tx(write=True) as cx:
            cx.exec("DELETE FROM admin_log")


def test_desktop_sign_in_with_the_machines_worker_token(fleet):
    call, store = fleet["call"], fleet["store"]
    status, _, body = call("POST", "/auth/device", {}, headers={"Authorization": f"Bearer {fleet['alice']}"})
    assert status == 200 and body["expires_in"] == 60
    status, headers, _ = call("GET", body["claim"])
    assert status == 303 and headers["Location"] == "/"
    cookie = headers["Set-Cookie"].split(";")[0]
    me = call("GET", "/api/v1/me", cookie=cookie)[2]
    assert me["role"] == "user" and me["email"] == "alice@example.com"
    assert [m["id"] for m in call("GET", "/api/v1/machines", cookie=cookie)[2]] == ["m-alice"]
    # single use
    status, headers, _ = call("GET", body["claim"])
    assert status == 303 and "signin-expired" in headers["Location"] and "Set-Cookie" not in headers
    # a worker token without an owner cannot sign anyone in
    orphan = create_token(store, "kiosk", "worker")
    assert call("POST", "/auth/device", {}, headers={"Authorization": f"Bearer {orphan}"})[0] == 403
    # people tokens cannot ask for device codes
    user = create_token(store, "Alice", "user", "alice@example.com")
    assert call("POST", "/auth/device", {}, headers={"Authorization": f"Bearer {user}"})[0] == 401


def test_expired_code_is_refused(fleet):
    from agentdrift_fleet.hub import hash_token

    store, call = fleet["store"], fleet["call"]
    with store.tx(write=True) as cx:
        cx.exec("INSERT INTO login_codes (code_hash, owner_email, machine_id, expires_at) VALUES (%s, %s, %s, %s)",
                (hash_token("old-code"), "alice@example.com", "m-alice", "2000-01-01T00:00:00+00:00"))
    status, headers, _ = call("GET", "/auth/claim?code=old-code")
    assert status == 303 and "signin-expired" in headers["Location"]


def test_proxy_mode_maps_emails_to_roles(store):
    hub = Hub(store, auth="proxy", admins=["Ada@example.com"], auditors=["ann@example.com"])
    assert hub.proxy_viewer("ada@example.com").role == "admin"
    assert hub.proxy_viewer("ANN@example.com").role == "auditor"
    assert hub.proxy_viewer("dev@example.com").role == "user"
    assert hub.proxy_viewer(None) is None


def test_upgrade_from_first_release_schema(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as db:  # the 0.1 tokens/machines tables, without owner columns
        db.execute("CREATE TABLE tokens (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, revoked_at TEXT, machine_id TEXT)")
        db.execute("CREATE TABLE machines (id TEXT PRIMARY KEY, hostname TEXT, os TEXT, identity TEXT, version TEXT, first_seen TEXT, last_seen TEXT, last_collected TEXT)")
        db.execute("INSERT INTO tokens VALUES ('t1', 'old viewer', 'viewer', 'h', '2026-01-01', NULL, NULL)")
    s = Store(f"sqlite:///{path}")
    s.init()
    with s.tx() as cx:
        row = cx.one("SELECT role, owner_email FROM tokens WHERE id = 't1'")
        cx.scalar("SELECT owner_email FROM machines LIMIT 1")
    assert row == {"role": "auditor", "owner_email": None}


def test_desktop_open_gets_a_sign_in_link(fleet, tmp_path):
    from agentdrift_fleet.desktop import device_url
    from agentdrift_fleet.worker import WorkerConfig

    cfg = WorkerConfig(hub=f"http://{fleet['host']}", home=tmp_path / "w", include_user=False)
    cfg.save(fleet["alice"])
    url = device_url(cfg)
    assert url.startswith(f"http://{fleet['host']}/auth/claim?code=")
    status, headers, _ = fleet["call"]("GET", url.split(fleet["host"], 1)[1])
    assert status == 303 and "adh_session=" in headers["Set-Cookie"]


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows shortcuts")
def test_desktop_install_creates_a_shortcut(tmp_path):
    from agentdrift_fleet.desktop import install_shortcuts
    from agentdrift_fleet.worker import WorkerConfig

    home = tmp_path / "w"
    WorkerConfig(hub="http://127.0.0.1:1", home=home).save("adw_x")
    link = tmp_path / "Start Menu" / "agentdrift.lnk"
    assert install_shortcuts(home, paths=[link]) == [link] and link.stat().st_size > 0
