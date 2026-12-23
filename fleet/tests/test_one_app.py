"""One app: everyone signs in with a username and password held on the hub; the group decides the view.

The owner and admin groups get the fleet through the local app (and its settings); the user group gets
this machine's review. The hub address is a setting only owners and admins change.
"""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from agentdrift.server import create_server, load_settings, save_settings
from agentdrift.service import Workspace
from agentdrift_fleet.hub import Hub, create_account, create_org, make_handler
from test_fleet import make_repo, store  # noqa: F401
from test_roles import enroll

GOOD = "correct horse battery staple"


def start_hub(store):
    hub = Hub(store)
    hubd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
    threading.Thread(target=hubd.serve_forever, daemon=True).start()
    return hub, hubd, f"http://127.0.0.1:{hubd.server_address[1]}"


def start_app(tmp_path, hub_url=None, name="project", org=None):
    project = tmp_path / name
    project.mkdir()
    (project / "CLAUDE.md").write_text("Be careful.\n", encoding="utf-8")
    settings = tmp_path / f"{name}-settings.json"
    if org:  # as if an owner or admin of `org` had connected this machine
        save_settings({"hub_url": hub_url, "org_id": org["id"], "org_name": org["name"]}, settings)
    local, _, token = create_server(Workspace.open(project, None, False, False), port=0, hub_url=hub_url, settings_path=settings)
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

    return local, call, settings


def sign_in_first_time(call, username, temp, new=GOOD):
    """Sign in with a one-time password, then choose one's own."""
    status, body = call("POST", "/api/signin", {"kind": "password", "username": username, "password": temp})
    assert status == 200 and body["change_password"] is True
    assert call("GET", "/api/state")[0] == 401                       # nothing until the password is chosen
    return call("POST", "/api/signin", {"kind": "new_password", "new": new, "confirm": new})


@pytest.fixture()
def apps(store, tmp_path):
    enroll(store, "dev@example.com", "m-dev", make_repo(tmp_path / "code"))
    temp = create_org(store, "Acme", {"email": "olive@example.com", "name": "Olive Owner"})
    with store.tx() as cx:
        org = cx.one("SELECT id, name FROM orgs")
    hub, hubd, hub_url = start_hub(store)
    local, call, settings = start_app(tmp_path, hub_url, org=org)
    yield {"store": store, "call": call, "hub_url": hub_url, "hub": hub, "owner_temp": temp, "settings": settings, "tmp": tmp_path}
    for server in (local, hubd):
        server.shutdown()
        server.server_close()


def test_sign_in_screen_shows_the_org_and_never_asks_for_a_hub(apps):
    call = apps["call"]
    s = call("GET", "/api/session")[1]
    assert s["signed_in"] is False and s["standalone"] is False and s["org"] == "Acme"
    assert s["hub"] == apps["hub_url"].removeprefix("http://")       # shown, read-only
    assert call("POST", "/api/signin", {"kind": "local"})[0] == 403   # connected: everyone signs in
    assert call("POST", "/api/signin", {"kind": "password", "username": "olive@example.com", "password": "nope"}) == (401, {"error": "Wrong email or password."})


def test_owner_gets_the_fleet_people_and_settings(apps):
    call = apps["call"]
    status, body = call("POST", "/api/signin", {"kind": "password", "username": "olive@example.com", "password": apps["owner_temp"]})
    assert body["change_password"] is True
    assert call("POST", "/api/signin", {"kind": "new_password", "new": GOOD, "confirm": "different"})[0] == 400
    status, body = call("POST", "/api/signin", {"kind": "new_password", "new": "short", "confirm": "short"})
    assert status == 400 and "12 characters" in body["error"]
    status, body = call("POST", "/api/signin", {"kind": "new_password", "new": GOOD, "confirm": GOOD})
    assert status == 200 and body == {"view": "hub", "who": "Olive Owner", "role": "owner"}
    assert call("GET", "/hubapi/v1/me")[1]["role"] == "owner"
    assert [m["id"] for m in call("GET", "/hubapi/v1/machines")[1]] == ["m-dev"]
    assert call("GET", "/api/state")[0] == 401                       # the fleet view, not this machine's
    # owners add admins, other owners and users
    for username, group in (("adam", "admin"), ("otto", "owner"), ("una", "user")):
        status, made = call("POST", "/hubapi/v1/admin/accounts", {"email": f"{username}@example.com", "name": username.title(), "group": group})
        assert status == 200 and made["group"] == group and len(made["password"]) >= 12
    people = call("GET", "/hubapi/v1/admin/people")[1]
    assert people["org"]["name"] == "Acme" and {a["username"]: a["group"] for a in people["accounts"]} == {"olive@example.com": "owner", "otto@example.com": "owner", "adam@example.com": "admin", "una@example.com": "user"}
    assert all("pass_hash" not in a for a in people["accounts"])
    assert call("POST", "/hubapi/v1/admin/org", {"name": "Acme Ltd"})[1] == {"name": "Acme Ltd"}
    status, st = call("GET", "/api/settings")
    assert status == 200 and st["hub_url"] == apps["hub_url"]
    assert call("POST", "/api/signout", {})[0] == 200
    assert call("GET", "/hubapi/v1/machines")[0] == 401


def test_admins_manage_admins_and_users_but_not_owners(apps):
    store, call = apps["store"], apps["call"]
    temp = create_account(store, "adam@example.com", "Adam Admin", "admin")
    assert sign_in_first_time(call, "adam@example.com", temp)[1]["role"] == "admin"
    assert call("POST", "/hubapi/v1/admin/accounts", {"email": "ada2@example.com", "group": "admin"})[0] == 200  # admins add admins
    assert call("POST", "/hubapi/v1/admin/accounts", {"email": "una@example.com", "group": "user"})[0] == 200
    assert call("POST", "/hubapi/v1/admin/accounts/una%40example.com/group", {"group": "admin"})[0] == 200
    assert call("POST", "/hubapi/v1/admin/accounts/una%40example.com/group", {"group": "user"})[0] == 200
    status, body = call("POST", "/hubapi/v1/admin/accounts", {"email": "own2@example.com", "group": "owner"})
    assert status == 403 and "owners" in body["error"].lower()        # the owner list is the owners'
    assert call("POST", "/hubapi/v1/admin/accounts/olive%40example.com/reset", {})[0] == 403
    assert call("POST", "/hubapi/v1/admin/accounts/olive%40example.com/disable", {"disabled": True})[0] == 403
    assert call("POST", "/hubapi/v1/admin/accounts/una%40example.com/group", {"group": "owner"})[0] == 403
    assert call("POST", "/hubapi/v1/admin/org", {"name": "Mine"})[0] == 403
    assert call("POST", "/hubapi/v1/admin/accounts/adam%40example.com/disable", {"disabled": True})[0] == 400  # not yourself
    assert call("GET", "/api/settings")[0] == 200                     # admins change the app's settings


def test_the_last_owner_stays(apps):
    call = apps["call"]
    sign_in_first_time(call, "olive@example.com", apps["owner_temp"])
    status, body = call("POST", "/hubapi/v1/admin/accounts/olive%40example.com/group", {"group": "admin"})
    assert status == 400 and "at least one owner" in body["error"]
    assert call("POST", "/hubapi/v1/admin/accounts", {"email": "otto@example.com", "group": "owner"})[0] == 200
    assert call("POST", "/hubapi/v1/admin/accounts/olive%40example.com/group", {"group": "admin"})[0] == 200  # now there is another


def test_user_group_reviews_this_machine_and_cannot_touch_settings(apps):
    store, call = apps["store"], apps["call"]
    temp = create_account(store, "dev@example.com", "Dev User", "user")
    status, body = sign_in_first_time(call, "dev@example.com", temp)
    assert status == 200 and body["view"] == "local"
    assert call("GET", "/api/state")[0] == 200
    s = call("GET", "/api/session")[1]
    assert s["username"] == "dev@example.com" and s["role"] == "user"
    assert call("GET", "/hubapi/v1/machines")[0] == 401               # no fleet view
    assert call("GET", "/api/settings")[0] == 403
    assert call("POST", "/api/settings", {"hub_url": "https://evil.example.com"})[0] == 403
    assert call("POST", "/api/signin", {"kind": "setup", "hub_url": "https://evil.example.com", "username": "x", "password": "y"})[0] == 403
    assert load_settings(apps["settings"])["hub_url"] == apps["hub_url"]


def test_lockout_after_repeated_wrong_passwords(apps):
    store, call = apps["store"], apps["call"]
    create_account(store, "una@example.com", "Una", "user")
    for _ in range(5):
        assert call("POST", "/api/signin", {"kind": "password", "username": "una@example.com", "password": "wrong"})[0] == 401
    status, body = call("POST", "/api/signin", {"kind": "password", "username": "una@example.com", "password": "wrong"})
    assert status == 401 and "locked" in body["error"]


def test_admin_changes_the_hub_and_everyone_signs_in_again(apps):
    call = apps["call"]
    sign_in_first_time(call, "olive@example.com", apps["owner_temp"])
    assert call("POST", "/api/settings", {"hub_url": "http://hub.example.com"})[0] == 400            # passwords need HTTPS
    assert call("POST", "/api/settings", {"hub_url": "http://127.0.0.1:9"})[0] == 502                # nothing answers
    status, body = call("POST", "/api/settings", {"hub_url": apps["hub_url"]})
    assert status == 200 and body["signed_out"] is False
    assert load_settings(apps["settings"])["hub_url"] == apps["hub_url"]
    _, hubd2, url2 = start_hub(apps["store"])
    try:
        status, body = call("POST", "/api/settings", {"hub_url": url2})
        assert status == 200 and body["signed_out"] is True
        s = call("GET", "/api/session")[1]
        assert s["signed_in"] is False and s["hub"] == url2.removeprefix("http://")
    finally:
        hubd2.shutdown()
        hubd2.server_close()


def test_first_run_admin_connects_the_app(store, tmp_path):
    temp = create_org(store, "Acme", {"email": "olive@example.com", "name": "Olive"})
    create_account(store, "una@example.com", "Una", "user")
    hub, hubd, hub_url = start_hub(store)
    local, call, settings = start_app(tmp_path)  # not connected to any hub
    try:
        s = call("GET", "/api/session")[1]
        assert s["standalone"] is True and s["hub"] is None
        assert call("POST", "/api/signin", {"kind": "local"})[0] == 200  # works on this machine alone
        call("POST", "/api/signout", {})
        assert call("POST", "/api/signin", {"kind": "setup", "hub_url": hub_url, "username": "una@example.com", "password": "x"})[0] == 401
        status, body = call("POST", "/api/signin", {"kind": "setup", "hub_url": hub_url, "username": "olive@example.com", "password": temp})
        assert status == 200 and body["change_password"] is True and not settings.exists()
        status, body = call("POST", "/api/signin", {"kind": "new_password", "new": GOOD, "confirm": GOOD})
        assert status == 200 and body["view"] == "hub"
        assert load_settings(settings)["hub_url"] == hub_url
        assert call("GET", "/api/session")[1]["standalone"] is False
        call("POST", "/api/signout", {})
        assert call("POST", "/api/signin", {"kind": "local"})[0] == 403  # from now on, everyone signs in
    finally:
        for server in (local, hubd):
            server.shutdown()
            server.server_close()


def test_ended_hub_session_goes_back_to_sign_in(apps):
    call = apps["call"]
    sign_in_first_time(call, "olive@example.com", apps["owner_temp"])
    assert call("GET", "/hubapi/v1/verify")[1]["ok"] is True
    apps["hub"].sessions.clear()  # the hub forgets the session (e.g. it restarted)
    status, body = call("GET", "/hubapi/v1/verify")
    assert status == 401 and body["signin"] is True
    assert call("GET", "/api/session")[1]["signed_in"] is False


def test_the_app_creates_the_organisation_on_a_new_hub(store, tmp_path):
    hub, hubd, hub_url = start_hub(store)        # a brand-new hub: no organisation yet
    local, call, settings = start_app(tmp_path)
    try:
        status, body = call("POST", "/api/signin", {"kind": "setup", "hub_url": hub_url, "username": "a@b.co", "password": "x"})
        assert status == 409 and body["no_org"] is True            # the screen switches to "Create an organisation"
        org = {"kind": "signup", "hub_url": hub_url, "org": "Acme", "name": "Olive Owner", "email": "Olive@Example.com", "password": GOOD, "confirm": GOOD}
        assert call("POST", "/api/signin", {**org, "confirm": "nope"})[0] == 400
        assert not settings.exists()
        status, body = call("POST", "/api/signin", org)
        assert status == 200 and body == {"view": "hub", "who": "Olive Owner", "role": "owner"}
        saved = load_settings(settings)
        assert saved["hub_url"] == hub_url and saved["org_name"] == "Acme" and saved["org_id"]
        people = call("GET", "/hubapi/v1/admin/people")[1]           # straight on to adding people
        assert people["org"]["name"] == "Acme" and [a["username"] for a in people["accounts"]] == ["olive@example.com"]
        assert call("POST", "/hubapi/v1/admin/accounts", {"email": "adam@example.com", "name": "Adam", "group": "admin"})[0] == 200
        assert call("GET", "/api/settings")[1]["org"] == "Acme"
    finally:
        for server in (local, hubd):
            server.shutdown()
            server.server_close()


def test_sign_in_screen_offers_create_and_it_cannot_take_over_the_machine(apps):
    call = apps["call"]
    s = call("GET", "/api/session")[1]
    assert s["signup"] is True                                      # "Create an organisation" next to "Sign in"
    org = {"kind": "signup", "org": "Globex", "name": "Sam", "email": "sam@globex.example", "password": GOOD, "confirm": GOOD,
           "hub_url": "https://evil.example.com"}                  # ignored: a connected app uses its own hub
    status, body = call("POST", "/api/signin", org)
    assert status == 200 and body["role"] == "owner"
    assert [m["id"] for m in call("GET", "/hubapi/v1/machines")[1]] == []   # a new organisation sees nothing of Acme's
    assert call("GET", "/api/settings")[0] == 403                   # and can't change this machine's hub
    assert load_settings(apps["settings"])["org_name"] == "Acme"
