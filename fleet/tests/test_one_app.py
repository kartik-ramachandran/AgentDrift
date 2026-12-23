"""One app: `agentdrift serve` signs a person in as this machine's user, or as a hub admin/auditor."""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from agentdrift.server import create_server
from agentdrift.service import Workspace
from agentdrift_fleet.hub import Hub, create_token, make_handler
from test_fleet import make_repo, store  # noqa: F401
from test_roles import enroll


@pytest.fixture()
def apps(store, tmp_path):
    enroll(store, "dev@example.com", "m-dev", make_repo(tmp_path / "code"))
    hub = Hub(store)
    hubd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
    threading.Thread(target=hubd.serve_forever, daemon=True).start()
    hub_url = f"http://127.0.0.1:{hubd.server_address[1]}"

    project = tmp_path / "project"
    project.mkdir()
    (project / "CLAUDE.md").write_text("Be careful.\n", encoding="utf-8")
    local, _, token = create_server(Workspace.open(project, None, False, False), port=0, hub_url=hub_url)
    threading.Thread(target=local.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{local.server_address[1]}"

    def call(method, path, body=None):
        conn = http.client.HTTPConnection(host, timeout=30)
        headers = {"Host": host, "X-Agentdrift-Token": token}
        if body is not None:
            headers.update({"Content-Type": "application/json", "Origin": f"http://{host}"})
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = conn.getresponse()
        return r.status, json.loads(r.read() or b"{}")

    yield {"store": store, "call": call, "hub_url": hub_url, "hub": hub}
    for server in (local, hubd):
        server.shutdown()
        server.server_close()


def test_admin_sign_in_shows_the_fleet_through_the_same_app(apps):
    call, store = apps["call"], apps["store"]
    assert call("GET", "/api/session")[1]["hub_url"] == apps["hub_url"]
    admin = create_token(store, "Ada Admin", "admin", "ada@example.com")
    status, body = call("POST", "/api/signin", {"kind": "hub", "token": admin})
    assert status == 200 and body == {"view": "hub", "who": "Ada Admin", "role": "admin"}

    session = call("GET", "/api/session")[1]
    assert session["view"] == "hub" and session["role"] == "admin"
    assert call("GET", "/api/state")[0] == 401                       # the local view needs a local sign-in
    assert call("GET", "/hubapi/v1/me")[1]["role"] == "admin"
    assert [m["id"] for m in call("GET", "/hubapi/v1/machines")[1]] == ["m-dev"]
    status, made = call("POST", "/hubapi/v1/admin/tokens", {"role": "auditor", "name": "Ann", "email": "ann@example.com"})
    assert status == 200 and made["token"].startswith("ada_")      # admin actions go through too
    assert call("GET", "/hubapi/v1/../../healthz")[0] == 404        # only the hub's API, nothing else
    assert call("POST", "/api/signout", {})[0] == 200
    assert call("GET", "/hubapi/v1/machines")[0] == 401


def test_user_token_opens_this_machines_view(apps):
    call, store = apps["call"], apps["store"]
    user = create_token(store, "Dev", "user", "dev@example.com")
    status, body = call("POST", "/api/signin", {"kind": "hub", "token": user})
    assert status == 200 and body["view"] == "local"
    assert call("GET", "/api/state")[0] == 200
    assert call("GET", "/hubapi/v1/machines")[0] == 401


def test_bad_token_and_ended_hub_session(apps):
    call, store = apps["call"], apps["store"]
    assert call("POST", "/api/signin", {"kind": "hub", "token": "adm_nope"})[0] == 401
    auditor = create_token(store, "Ann", "auditor", "ann@example.com")
    assert call("POST", "/api/signin", {"kind": "hub", "token": auditor})[1]["view"] == "hub"
    assert call("GET", "/hubapi/v1/verify")[1]["ok"] is True
    apps["hub"].sessions.clear()  # the hub forgets the session (e.g. it restarted)
    status, body = call("GET", "/hubapi/v1/verify")
    assert status == 401 and body["signin"] is True              # the app goes back to sign-in
    assert call("GET", "/api/session")[1]["signed_in"] is False
