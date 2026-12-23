"""People download the desktop agent from their organisation's hub, then sign in."""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from agentdrift.server import load_settings, save_settings
from agentdrift_fleet.download import installer
from agentdrift_fleet.hub import Hub, create_account, create_org, make_handler
from test_fleet import store  # noqa: F401
from test_one_app import GOOD, start_app, start_hub

WHEEL = "agentdrift-0.1.0-py3-none-any.whl"


def serve(hub):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{httpd.server_address[1]}"

    def get(path, headers=None):
        conn = http.client.HTTPConnection(host, timeout=30)
        conn.request("GET", path, headers={"Host": host, **(headers or {})})
        r = conn.getresponse()
        return r.status, dict(r.getheaders()), r.read()

    return httpd, host, get


@pytest.fixture()
def downloads(tmp_path):
    folder = tmp_path / "downloads"
    folder.mkdir()
    (folder / WHEEL).write_bytes(b"PK wheel bytes")
    (folder / "secret.txt").write_text("not for download", encoding="utf-8")
    (folder / "other-1.0-py3-none-any.whl").write_bytes(b"not ours")
    return folder


def test_no_download_unless_the_hub_has_the_package(store):
    httpd, _, get = serve(Hub(store))
    try:
        assert json.loads(get("/api/v1/org")[2])["download"] is None
        assert get("/download/agentdrift-setup.ps1")[0] == 404
    finally:
        httpd.shutdown(); httpd.server_close()


def test_the_installer_carries_this_hubs_address(store, downloads):
    httpd, host, get = serve(Hub(store, downloads=downloads))
    try:
        assert json.loads(get("/api/v1/org")[2])["download"] == "/download/agentdrift-setup.ps1"
        status, headers, body = get("/download/agentdrift-setup.ps1")
        script = body.decode()
        assert status == 200 and 'filename="agentdrift-setup.ps1"' in headers["Content-Disposition"]
        assert f"$Hub = 'http://{host}'" in script and f"$Package = 'http://{host}/download/{WHEEL}'" in script
        assert '"--hub", $Hub, "--install"' in script and "--user --quiet" in script   # per user, no admin rights
        assert get(f"/download/{WHEEL}")[2] == b"PK wheel bytes"
        for name in ("secret.txt", "other-1.0-py3-none-any.whl", "..%2Fsecret.txt", "../secret.txt"):
            assert get(f"/download/{name}")[0] == 404                # only the agentdrift package and the installer
        # a forged Host header can't put anything into the script
        assert get("/download/agentdrift-setup.ps1", {"Host": "x';Remove-Item C:\\;'"})[0] == 400
    finally:
        httpd.shutdown(); httpd.server_close()


def test_behind_an_ingress_the_installer_uses_the_public_address(store, downloads):
    httpd, _, get = serve(Hub(store, downloads=downloads, trust_proxy=True, secure_cookies=True))
    try:
        script = get("/download/agentdrift-setup.ps1", {"Host": "hub.example.azurecontainerapps.io", "X-Forwarded-Proto": "https"})[2].decode()
        assert "$Hub = 'https://hub.example.azurecontainerapps.io'" in script
    finally:
        httpd.shutdown(); httpd.server_close()
    httpd, _, get = serve(Hub(store, downloads=downloads, public_url="https://agentdrift.acme.example/"))
    try:
        assert "$Hub = 'https://agentdrift.acme.example'" in get("/download/agentdrift-setup.ps1")[2].decode()
    finally:
        httpd.shutdown(); httpd.server_close()


def test_installer_refuses_odd_values():
    with pytest.raises(ValueError):
        installer("https://ok.example'; calc; '", WHEEL)
    with pytest.raises(ValueError):
        installer("https://ok.example", "evil.whl")


def test_the_first_person_to_sign_in_ties_the_machine_to_their_organisation(store, tmp_path):
    """Installed from the hub: the app knows the address but no organisation, until someone signs in."""
    create_org(store, "Acme", {"email": "olive@acme.example", "name": "Olive"})
    with store.tx() as cx:
        acme = cx.one("SELECT id, name FROM orgs")
    create_org(store, "Globex", {"email": "sam@globex.example", "name": "Sam"})
    with store.tx() as cx:
        globex = cx.one("SELECT id, name FROM orgs WHERE name = 'Globex'")
    una = create_account(store, "una@acme.example", "Una", "user", org_id=acme["id"])
    sam_temp = create_account(store, "gary@globex.example", "Gary", "admin", org_id=globex["id"])
    hub, hubd, hub_url = start_hub(store)
    save_settings({"hub_url": hub_url}, tmp_path / "project-settings.json")      # what `agentdrift desktop --hub` writes
    local, call, settings = start_app(tmp_path)
    try:
        assert call("GET", "/api/session")[1]["standalone"] is False             # it signs in through the hub already
        status, body = call("POST", "/api/signin", {"kind": "password", "username": "una@acme.example", "password": una})
        assert status == 200 and body["change_password"]
        assert call("POST", "/api/signin", {"kind": "new_password", "new": GOOD, "confirm": GOOD})[0] == 200
        assert load_settings(settings) == {"hub_url": hub_url, "org_id": acme["id"], "org_name": "Acme"}
        # an admin of another organisation can sign in there, but this machine's settings stay Acme's
        call("POST", "/api/signout", {})
        call("POST", "/api/signin", {"kind": "password", "username": "gary@globex.example", "password": sam_temp})
        call("POST", "/api/signin", {"kind": "new_password", "new": GOOD, "confirm": GOOD})
        assert call("POST", "/api/settings", {"hub_url": "https://elsewhere.example"})[0] == 403
        assert load_settings(settings)["org_id"] == acme["id"]
    finally:
        for server in (local, hubd):
            server.shutdown(); server.server_close()


def desktop_app(tmp_path, settings):
    """The app as the desktop agent runs it."""
    from agentdrift.server import create_server
    from agentdrift.service import Workspace

    project = tmp_path / "machine"
    project.mkdir()
    local, _, token = create_server(Workspace.open(project, None, False, False), port=0, settings_path=settings, desktop=True)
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

    return local, call


def test_the_desktop_agents_app_only_signs_in_or_joins(store, tmp_path):
    create_org(store, "Acme", {"email": "olive@acme.example", "name": "Olive"})
    with store.tx() as cx:
        acme = cx.one("SELECT id, name FROM orgs")
    una = create_account(store, "una@acme.example", "Una", "user", org_id=acme["id"])
    hub, hubd, hub_url = start_hub(store)                      # sign-up is open on this hub
    settings = tmp_path / "desktop-settings.json"
    local, call = desktop_app(tmp_path, settings)
    try:
        s = call("GET", "/api/session")[1]
        assert s["desktop"] is True and s["standalone"] is True and s["signup"] is False
        body = {"org": "Mine", "name": "Me", "email": "me@mine.example", "password": GOOD, "confirm": GOOD, "hub_url": hub_url}
        assert call("POST", "/api/signin", {"kind": "signup", **body})[0] == 403          # no "Create an organisation" here
        # a member of the user group joins this (not yet connected) computer to their organisation
        status, r = call("POST", "/api/signin", {"kind": "setup", "hub_url": hub_url, "username": "una@acme.example", "password": una})
        assert status == 200 and r["change_password"]
        assert call("POST", "/api/signin", {"kind": "new_password", "new": GOOD, "confirm": GOOD})[1]["view"] == "local"
        assert load_settings(settings) == {"hub_url": hub_url, "org_id": acme["id"], "org_name": "Acme"}
        s = call("GET", "/api/session")[1]
        assert s["signup"] is False and s["standalone"] is False                          # connected: sign in, nothing else
    finally:
        for server in (local, hubd):
            server.shutdown(); server.server_close()
