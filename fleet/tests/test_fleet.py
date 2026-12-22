import gzip
import http.client
import json
import os
import shutil
import textwrap
import threading
import uuid
from pathlib import Path

import pytest

from agentdrift_fleet import worker as W
from agentdrift_fleet.hub import Hub, create_token, make_handler
from agentdrift_fleet.ingest import IngestError, ingest
from agentdrift_fleet.store import Store

PG = os.environ.get("AGENTDRIFT_TEST_PG")  # e.g. postgresql://postgres@127.0.0.1:55432/postgres
AGENT = textwrap.dedent("""\
    ---
    name: reviewer
    description: Reviews code.
    tools: Read, Grep
    ---
    Review the diff. Never edit files.
    """)


@pytest.fixture(params=["sqlite"] + (["postgres"] if PG else []))
def store(request, tmp_path):
    if request.param == "sqlite":
        s = Store(f"sqlite:///{tmp_path / 'hub.db'}")
    else:
        schema = f"t_{uuid.uuid4().hex[:10]}"
        import psycopg2

        admin = psycopg2.connect(PG)
        admin.autocommit = True
        admin.cursor().execute(f"CREATE SCHEMA {schema}")
        sep = "&" if "?" in PG else "?"
        s = Store(f"{PG}{sep}options=-csearch_path%3D{schema}")
        request.addfinalizer(lambda: (admin.cursor().execute(f"DROP SCHEMA {schema} CASCADE"), admin.close()))
    s.init()
    return s


def make_repo(root: Path, name: str = "app") -> Path:
    repo = root / name
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text('[remote "origin"]\n\turl = https://user:secret@github.com/acme/app.git\n', encoding="utf-8")
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / ".claude" / "agents").mkdir(parents=True)
    (repo / ".claude" / "agents" / "reviewer.md").write_text(AGENT, encoding="utf-8")
    return repo


def report_for(repo: Path, machine_id: str = "m-1", sent: set[str] | None = None) -> dict:
    from agentdrift.scan import ScanOptions, collect

    surfaces = collect(repo, ScanOptions()).surfaces
    return {
        "schema": 1, "machine": {"id": machine_id, "hostname": "dev-01", "os": "Windows 11", "identity": "Dev <dev@example.com>", "version": "test"},
        "collected_at": "2026-12-23T10:00:00+00:00",
        "scopes": [{"scope": f"repo:{repo}", "root": str(repo), "repo": {"name": repo.name}, "surfaces": {
            sid: {"kind": s.kind, "label": s.label, "source": s.source, "fingerprint": s.fingerprint(), "approved": None,
                  **({} if sent and s.fingerprint() in sent else {"fields": s.fields})}
            for sid, s in surfaces.items()}}],
        "decisions": [], "denials": [],
    }


def worker_token(store: Store) -> dict:
    token = create_token(store, "dev-01", "worker")
    from agentdrift_fleet.hub import find_token

    return find_token(store, token, ("worker",))


# --- storage -----------------------------------------------------------------------------------------

def test_audit_tables_are_append_only(store, tmp_path):
    repo = make_repo(tmp_path)
    ingest(store, worker_token(store), report_for(repo), 100)
    for sql in ("UPDATE events SET summary = 'nothing to see'", "DELETE FROM events", "DELETE FROM ingests"):
        with pytest.raises(Exception):
            with store.tx(write=True) as cx:
                cx.exec(sql)
    assert store.verify()["ok"]


def test_hash_chain_detects_edits(store, tmp_path):
    repo = make_repo(tmp_path)
    ingest(store, worker_token(store), report_for(repo), 100)
    (repo / ".claude" / "agents" / "reviewer.md").write_text(AGENT.replace("Read, Grep", "Read, Grep, Bash"), encoding="utf-8")
    ingest(store, worker_token(store) | {"machine_id": "m-1"}, report_for(repo), 100)
    assert store.verify() == {"ok": True, "events": 2, "head": store.verify()["head"]}
    with store.tx(write=True) as cx:  # an attacker with database-owner access switches the guard off
        if store.dialect == "sqlite":
            cx.exec("DROP TRIGGER events_no_update")
        else:
            cx.exec("ALTER TABLE events DISABLE TRIGGER events_append_only")
        cx.exec("UPDATE events SET severity = 'info', summary = 'harmless' WHERE id = 2")
    result = store.verify()
    assert result["ok"] is False and result["broken_at"] == 2


# --- ingest --------------------------------------------------------------------------------------------

def test_first_report_then_change_then_removal(store, tmp_path):
    repo = make_repo(tmp_path)
    tok = worker_token(store)
    r1 = ingest(store, tok, report_for(repo), 100)
    assert r1["events"] == 1 and r1["missing"] == []
    with store.tx() as cx:
        first = cx.one("SELECT change, severity FROM events ORDER BY id DESC")
    assert first["change"] == "first_seen"

    (repo / ".claude" / "agents" / "reviewer.md").write_text(AGENT.replace("tools: Read, Grep\n", ""), encoding="utf-8")
    tok = tok | {"machine_id": "m-1"}
    ingest(store, tok, report_for(repo), 100)
    with store.tx() as cx:
        ev = cx.one("SELECT * FROM events ORDER BY id DESC")
    assert ev["change"] == "modified" and ev["severity"] == "critical" and "ALL tools" in ev["summary"]
    assert ev["window_from"] == "2026-12-23T10:00:00+00:00"

    (repo / ".claude" / "agents" / "reviewer.md").unlink()
    ingest(store, tok, report_for(repo), 100)
    with store.tx() as cx:
        ev = cx.one("SELECT change, severity FROM events ORDER BY id DESC")
        current = cx.q("SELECT * FROM current_state")
    assert ev["change"] == "removed" and current == []


def test_unchanged_reports_create_no_events_and_unknown_versions_are_requested(store, tmp_path):
    repo = make_repo(tmp_path)
    tok = worker_token(store)
    ingest(store, tok, report_for(repo), 100)
    tok = tok | {"machine_id": "m-1"}
    sent = {s["fingerprint"] for s in report_for(repo)["scopes"][0]["surfaces"].values()}
    assert ingest(store, tok, report_for(repo, sent=sent), 100)["events"] == 0  # fingerprints only

    (repo / ".claude" / "agents" / "reviewer.md").write_text(AGENT.replace("Never", "Always"), encoding="utf-8")
    new = report_for(repo, sent=set(report_for(repo)["scopes"][0]["surfaces"][next(iter(report_for(repo)["scopes"][0]["surfaces"]))]["fingerprint"]
                                    for _ in [0]))
    result = ingest(store, tok, new, 100)
    assert result["missing"] and result["events"] == 0  # hub never saw that content: asks for it


def test_token_is_bound_to_one_machine_and_content_is_verified(store, tmp_path):
    repo = make_repo(tmp_path)
    tok = worker_token(store)
    ingest(store, tok, report_for(repo, "m-1"), 100)
    with store.tx() as cx:
        bound = cx.one("SELECT machine_id FROM tokens WHERE id = %s", (tok["id"],))
    assert bound["machine_id"] == "m-1"
    with pytest.raises(IngestError) as exc:
        ingest(store, tok | {"machine_id": "m-1"}, report_for(repo, "m-2"), 100)
    assert exc.value.status == 403
    bad = report_for(repo)
    item = next(iter(bad["scopes"][0]["surfaces"].values()))
    item["fields"]["prompt"] = "tampered in transit"
    with pytest.raises(IngestError) as exc:
        ingest(store, tok | {"machine_id": "m-1"}, bad, 100)
    assert exc.value.status == 400


# --- worker <-> hub over HTTP -----------------------------------------------------------------------------

@pytest.fixture()
def hub(store):
    h = Hub(store)
    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(h))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield store, f"http://127.0.0.1:{httpd.server_address[1]}", httpd
    httpd.shutdown()
    httpd.server_close()


def test_worker_reports_end_to_end(hub, tmp_path):
    store, url, _ = hub
    root = tmp_path / "code"
    repo = make_repo(root, "app")
    make_repo(root, "other")
    cfg = W.WorkerConfig(hub=url, roots=[root], include_user=False, home=tmp_path / "worker")
    cfg.save(create_token(store, "dev-01", "worker"))

    logs = []
    assert W.run_once(cfg, logs.append) == 0
    assert "2 scope(s)" in logs[-1]
    state = W.WorkerState.load(cfg.home)
    assert len(state.sent) == 1  # both repos hold the same agent file: content is stored once, by fingerprint

    report, _ = W.build_report(cfg, state)
    assert all("fields" not in s for sc in report["scopes"] for s in sc["surfaces"].values())  # nothing new to send
    assert report["scopes"][0]["repo"]["remote"] == "https://github.com/acme/app.git"  # credentials stripped

    (repo / ".claude" / "agents" / "reviewer.md").write_text(AGENT.replace("Read, Grep", "Read, Grep, Bash"), encoding="utf-8")
    assert W.run_once(cfg, logs.append) == 0
    assert "1 change event" in logs[-1]
    with store.tx() as cx:
        ev = cx.one("SELECT * FROM events WHERE change = 'modified'")
    assert ev["severity"] == "critical" and ev["repo"] == "app"


def test_worker_queues_when_hub_is_down_and_delivers_later(hub, tmp_path):
    store, url, httpd = hub
    repo = make_repo(tmp_path / "code")
    token = create_token(store, "dev-01", "worker")
    down = W.WorkerConfig(hub="http://127.0.0.1:9", roots=[repo], include_user=False, home=tmp_path / "w", timeout=2)
    down.save(token)
    assert W.run_once(down) == 1
    assert len(list((down.home / "outbox").glob("*.json.gz"))) == 1

    up = W.WorkerConfig(hub=url, roots=[repo], include_user=False, home=down.home)
    up.save()
    assert W.run_once(up) == 0
    assert list((up.home / "outbox").glob("*.json.gz")) == []
    with store.tx() as cx:
        assert cx.scalar("SELECT COUNT(*) FROM ingests") == 2


def test_rejected_token_is_not_queued(hub, tmp_path):
    store, url, _ = hub
    repo = make_repo(tmp_path / "code")
    cfg = W.WorkerConfig(hub=url, roots=[repo], include_user=False, home=tmp_path / "w")
    cfg.save("adw_not-a-real-token")
    assert W.run_once(cfg) == 2
    assert not (cfg.home / "outbox").exists()


# --- viewer auth ----------------------------------------------------------------------------------------

def _req(url, method, path, body=None, headers=None):
    host = url.split("//")[1]
    conn = http.client.HTTPConnection(host, timeout=30)
    conn.request(method, path, body=json.dumps(body) if body is not None else None, headers={"Host": host, **(headers or {})})
    resp = conn.getresponse()
    data = resp.read()
    return resp.status, dict(resp.getheaders()), json.loads(data or b"{}") if resp.getheader("Content-Type", "").startswith("application/json") else data


def test_ui_requires_viewer_sign_in(hub):
    store, url, _ = hub
    host = url.split("//")[1]
    status, headers, page = _req(url, "GET", "/")
    page = page.decode("utf-8")
    from importlib import resources

    shared = resources.files("agentdrift").joinpath("web/index.html").read_text(encoding="utf-8")
    assert status == 200 and '<meta name="agentdrift-mode" content="hub">' in page  # the same app as `agentdrift serve`, in hub mode
    assert "const HubApp" in shared and "__TOKEN__" not in page and "__MODE__" not in page
    assert _req(url, "GET", "/api/v1/events")[0] == 401
    viewer = create_token(store, "auditor", "viewer")
    worker = create_token(store, "dev-01", "worker")
    origin = {"Origin": f"http://{host}", "Content-Type": "application/json"}
    assert _req(url, "POST", "/auth/login", {"token": worker}, origin)[0] == 401  # worker tokens cannot sign in
    assert _req(url, "POST", "/auth/login", {"token": viewer}, {"Origin": "https://evil.example", "Content-Type": "application/json"})[0] == 403
    status, headers, body = _req(url, "POST", "/auth/login", {"token": viewer}, origin)
    assert status == 200 and body["who"] == "auditor"
    cookie = headers["Set-Cookie"].split(";")[0]
    assert "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]
    assert _req(url, "GET", "/api/v1/events", headers={"Cookie": cookie})[0] == 200
    assert _req(url, "GET", "/api/v1/verify", headers={"Cookie": cookie})[2]["ok"] is True
    # viewer tokens cannot submit reports
    gz = gzip.compress(json.dumps({"schema": 1}).encode())
    assert _req(url, "POST", "/api/v1/ingest", None, {"Authorization": f"Bearer {viewer}"})[0] == 401


def test_git_info_strips_credentials(tmp_path):
    repo = make_repo(tmp_path)
    assert W.git_info(repo) == {"name": "app", "remote": "https://github.com/acme/app.git", "branch": "main"}


def test_discover_repos(tmp_path):
    make_repo(tmp_path / "code", "a")
    make_repo(tmp_path / "code" / "team", "b")
    (tmp_path / "code" / "node_modules" / "x" / ".git").mkdir(parents=True)
    found = sorted(p.name for p in W.discover_repos(tmp_path / "code"))
    assert found == ["a", "b"]
