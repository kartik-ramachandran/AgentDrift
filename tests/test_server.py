import http.client
import json
import re
import threading
import textwrap
from pathlib import Path

import pytest

from agentdrift.server import create_server
from agentdrift.service import Workspace

SUBAGENT = textwrap.dedent(
    """\
    ---
    name: reviewer
    description: Reviews code.
    tools: Read, Grep
    ---
    Review the diff. <script>alert(1)</script>
    """
)


@pytest.fixture()
def dashboard(tmp_path):
    (tmp_path / ".claude" / "agents").mkdir(parents=True)
    (tmp_path / ".claude" / "agents" / "reviewer.md").write_text(SUBAGENT, encoding="utf-8")
    (tmp_path / "CLAUDE.md").write_text("Be careful.\n", encoding="utf-8")
    ws = Workspace.open(tmp_path, None, False, False)
    httpd, url, token = create_server(ws, port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]

    def call(method, path, body=None, headers=None, host=None, origin="default"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        hdrs = {"Host": host or f"127.0.0.1:{port}", **(headers or {})}
        if origin == "default" and method == "POST":
            hdrs["Origin"] = f"http://127.0.0.1:{port}"
        elif origin not in (None, "default"):
            hdrs["Origin"] = origin
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        conn.close()
        return resp.status, dict(resp.getheaders()), raw

    # One app with sign-in: these tests act as the person at this machine.
    assert call("POST", "/api/signin", {"kind": "local"}, headers={"X-Agentdrift-Token": token})[0] == 200
    yield call, token, tmp_path
    httpd.shutdown()
    httpd.server_close()


def state(call, token):
    status, _, raw = call("GET", "/api/state", headers={"X-Agentdrift-Token": token})
    assert status == 200
    return json.loads(raw)


def good_request(st, ids=None, **over):
    surfaces = {s["id"]: s for s in st["surfaces"]}
    ids = ids or [sid for sid, s in surfaces.items() if s["approvable"]]
    body = {
        "surfaces": ids,
        "expected": {sid: surfaces[sid]["fingerprint"] for sid in ids},
        "by": "Mallory (typed into the request, must be ignored)",
        "note": "initial review",
        "reviewed": True,
        "confirmation": "",
    }
    body.update(over)
    return body


def test_page_is_served_with_token_and_strict_csp(dashboard):
    call, token, _ = dashboard
    status, headers, page = call("GET", "/")
    assert status == 200
    assert token in page and "__TOKEN__" not in page and "__NONCE__" not in page
    assert '<meta name="agentdrift-mode" content="local">' in page
    csp = headers["Content-Security-Policy"]
    nonce = re.search(r"script-src 'nonce-([^']+)'", csp).group(1)
    assert f'<script nonce="{nonce}">' in page
    assert "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp


def test_bundled_fonts_are_served_by_exact_name_only(tmp_path):
    httpd, _, _ = create_server(Workspace.open(tmp_path, None, False, False), port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]

    def get(path):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), body

    try:
        status, headers, body = get("/fonts/bricolage.woff2")
        assert status == 200 and headers["Content-Type"] == "font/woff2" and body[:4] == b"wOF2"
        for bad in ("/fonts/missing.woff2", "/fonts/../server.py", "/fonts/%2e%2e/server.py", "/fonts/bricolage-LICENSE.txt"):
            assert get(bad)[0] == 404, bad
        status, headers, _ = get("/")
        assert status == 200 and "font-src 'self'" in headers["Content-Security-Policy"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_api_requires_token_and_local_host(dashboard):
    call, token, _ = dashboard
    assert call("GET", "/api/state")[0] == 403
    assert call("GET", "/api/state", headers={"X-Agentdrift-Token": "wrong"})[0] == 403
    assert call("GET", "/api/state", headers={"X-Agentdrift-Token": token}, host="evil.example:80")[0] == 403  # DNS rebinding


def test_state_lists_pending_surfaces_and_keeps_content_as_data(dashboard):
    call, token, _ = dashboard
    st = state(call, token)
    pending = {s["id"]: s for s in st["surfaces"] if s["approvable"]}
    assert set(pending) == {"subagent:.claude/agents/reviewer.md", "memory:CLAUDE.md"}
    assert pending["subagent:.claude/agents/reviewer.md"]["status"] == "new"
    assert "<script>alert(1)</script>" in pending["subagent:.claude/agents/reviewer.md"]["fields"]["prompt"]


def test_cross_origin_post_is_refused(dashboard):
    call, token, _ = dashboard
    st = state(call, token)
    status, _, _ = call("POST", "/api/approve", good_request(st), headers={"X-Agentdrift-Token": token}, origin="https://evil.example")
    assert status == 403
    status, _, _ = call("POST", "/api/approve", good_request(st), headers={"X-Agentdrift-Token": token}, origin=None)
    assert status == 403


@pytest.mark.parametrize(
    "override, message",
    [
        ({"note": "ok"}, "note"),
        ({"reviewed": False}, "reviewed"),
        ({"surfaces": []}, "select"),
    ],
)
def test_approval_rules_are_enforced_by_the_server(dashboard, override, message):
    call, token, root = dashboard
    st = state(call, token)
    body = good_request(st, **override)
    status, _, raw = call("POST", "/api/approve", body, headers={"X-Agentdrift-Token": token})
    assert status == 422 and message in json.loads(raw)["error"]
    assert not (root / ".agentdrift" / "baseline.json").exists()


def test_critical_changes_need_typed_confirmation(dashboard):
    call, token, root = dashboard
    st = state(call, token)
    ids = ["subagent:.claude/agents/reviewer.md", "memory:CLAUDE.md"]
    assert call("POST", "/api/approve", good_request(st, ids), headers={"X-Agentdrift-Token": token})[0] == 200

    agent = root / ".claude" / "agents" / "reviewer.md"
    agent.write_text(SUBAGENT.replace("tools: Read, Grep\n", ""), encoding="utf-8")  # inherits ALL tools
    st = state(call, token)
    sid = "subagent:.claude/agents/reviewer.md"
    assert next(s for s in st["surfaces"] if s["id"] == sid)["worst"] == "critical"
    status, _, raw = call("POST", "/api/approve", good_request(st, [sid]), headers={"X-Agentdrift-Token": token})
    assert status == 422 and "APPROVE" in json.loads(raw)["error"]
    status, _, raw = call("POST", "/api/approve", good_request(st, [sid], confirmation="APPROVE"), headers={"X-Agentdrift-Token": token})
    assert status == 200 and json.loads(raw)["approved"] == [{"id": sid, "action": "updated"}]

    log = (root / ".agentdrift" / "approvals.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(log) == 2 and json.loads(log[-1])["note"] == "initial review"


def test_changes_after_review_are_refused(dashboard):
    call, token, root = dashboard
    st = state(call, token)
    sid = "subagent:.claude/agents/reviewer.md"
    body = good_request(st, [sid])
    (root / ".claude" / "agents" / "reviewer.md").write_text(SUBAGENT.replace("Read, Grep", "Read, Grep, Bash"), encoding="utf-8")
    status, _, raw = call("POST", "/api/approve", body, headers={"X-Agentdrift-Token": token})
    assert status == 409 and json.loads(raw)["stale"] == [sid]
    assert not (root / ".agentdrift" / "baseline.json").exists()


def test_approve_only_the_reviewed_surfaces_even_with_glob_like_ids(dashboard):
    call, token, root = dashboard
    for name in ("[ab]", "a"):
        path = root / "app" / name / "CLAUDE.md"
        path.parent.mkdir(parents=True)
        path.write_text(f"rules {name}\n", encoding="utf-8")
    st = state(call, token)
    sid = "memory:app/[ab]/CLAUDE.md"
    assert call("POST", "/api/approve", good_request(st, [sid]), headers={"X-Agentdrift-Token": token})[0] == 200
    baseline = json.loads((root / ".agentdrift" / "baseline.json").read_text(encoding="utf-8"))
    assert list(baseline["surfaces"]) == [sid]  # "memory:app/a/CLAUDE.md" matches the glob but was not reviewed


def test_sign_in_decides_the_view(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("Be careful.\n", encoding="utf-8")
    ws = Workspace.open(tmp_path, None, False, False)
    httpd, url, token = create_server(ws, port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{httpd.server_address[1]}"

    def call(method, path, body=None):
        conn = http.client.HTTPConnection(host, timeout=30)
        headers = {"Host": host, "X-Agentdrift-Token": token}
        if body is not None:
            headers.update({"Content-Type": "application/json", "Origin": f"http://{host}"})
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = conn.getresponse()
        return r.status, json.loads(r.read() or b"{}")

    try:
        status, session = call("GET", "/api/session")
        assert status == 200 and session["signed_in"] is False and session["local"]["name"] == "Tester"
        status, body = call("GET", "/api/state")
        assert status == 401 and body["signin"] is True          # nothing until someone signs in
        assert call("GET", "/hubapi/v1/summary")[0] == 401         # no fleet view without an admin sign-in
        assert call("POST", "/api/signin", {"kind": "password", "username": "x", "password": "y"})[0] == 400  # no hub connected
        assert call("POST", "/api/signin", {"kind": "setup", "hub_url": "http://hub.example.com", "username": "a", "password": "b"})[0] == 400  # not HTTPS
        assert call("GET", "/api/settings")[0] == 403              # settings: owners and admins only
        assert call("POST", "/api/signin", {"kind": "local"}) == (200, {"view": "local", "who": "Tester <tester@example.com>"})
        assert call("GET", "/api/state")[0] == 200
        assert call("POST", "/api/signout", {})[0] == 200
        assert call("GET", "/api/state")[0] == 401
    finally:
        httpd.shutdown()
        httpd.server_close()
