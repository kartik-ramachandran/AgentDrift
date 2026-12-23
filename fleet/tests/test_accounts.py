"""The organisation and its people, on the hub itself: setup code, passwords, groups."""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from agentdrift_fleet import cli
from agentdrift_fleet.hub import Hub, check_password, create_account, create_org, hash_password, make_handler, org_info
from test_fleet import store  # noqa: F401

GOOD = "correct horse battery staple"


@pytest.fixture()
def hubsrv(store):
    hub = Hub(store)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{httpd.server_address[1]}"

    def call(method, path, body=None, cookie=None):
        conn = http.client.HTTPConnection(host, timeout=30)
        hdrs = {"Host": host, "Origin": f"http://{host}", "X-Agentdrift": "1", **({"Cookie": cookie} if cookie else {})}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=hdrs)
        r = conn.getresponse()
        data = json.loads(r.read() or b"{}")
        cookie_out = (r.getheader("Set-Cookie") or "").split(";")[0] or None
        return r.status, data, cookie_out

    yield {"hub": hub, "call": call, "store": store}
    httpd.shutdown()
    httpd.server_close()


def test_usernames_are_email_addresses(store):
    from agentdrift_fleet.hub import norm_username
    assert norm_username(" Jane.Doe@Company.COM ") == "jane.doe@company.com"
    for bad in ("jane", "jane@", "@company.com", "jane@company", "jane doe@company.com"):
        with pytest.raises(ValueError):
            norm_username(bad)
    create_account(store, "Jane@Company.com", "Jane", "user")
    with store.tx() as cx:
        row = cx.one("SELECT username, email FROM accounts")
    assert row == {"username": "jane@company.com", "email": "jane@company.com"}


def test_passwords_are_salted_scrypt_hashes():
    a, b = hash_password(GOOD), hash_password(GOOD)
    assert a != b and a.startswith("scrypt$") and GOOD not in a
    assert check_password(GOOD, a) and not check_password("wrong", a) and not check_password(GOOD, "garbage")


def test_creating_the_organisation_needs_the_setup_code(hubsrv):
    call, hub = hubsrv["call"], hubsrv["hub"]
    assert call("GET", "/api/v1/org")[1] == {"exists": False, "name": None}
    assert hub.setup_code and len(hub.setup_code) == 14
    body = {"org": "Acme", "name": "Olive", "email": "olive@example.com", "password": GOOD, "confirm": GOOD}
    assert call("POST", "/auth/setup", {**body, "code": "0000-0000-0000"})[0] == 403
    assert call("POST", "/auth/setup", {**body, "code": hub.setup_code, "password": "short", "confirm": "short"})[0] == 400
    status, me, cookie = call("POST", "/auth/setup", {**body, "code": hub.setup_code.lower()})
    assert status == 200 and me["role"] == "owner" and me["must_change"] is False and cookie
    assert call("GET", "/api/v1/org")[1] == {"exists": True, "name": "Acme"}
    assert call("POST", "/auth/setup", {**body, "code": "anything"})[0] == 409    # only once
    assert call("GET", "/api/v1/admin/people", cookie=cookie)[0] == 200
    log = call("GET", "/api/v1/admin/log", cookie=cookie)[1]
    assert log[0]["action"] == "org.create"


def test_a_one_time_password_only_opens_the_password_change(hubsrv):
    call, store = hubsrv["call"], hubsrv["store"]
    create_org(store, "Acme", {"email": "olive@example.com"})
    temp = create_account(store, "una@example.com", "Una", "user")
    status, me, cookie = call("POST", "/auth/login", {"email": "UNA@Example.com", "password": temp})   # emails ignore case
    assert status == 200 and me["must_change"] is True
    status, body, _ = call("GET", "/api/v1/summary", cookie=cookie)
    assert status == 403 and body["change_password"] is True
    assert call("POST", "/auth/password", {"new": "una-una-una-una"}, cookie=cookie)[0] == 400  # contains the email name
    status, me, cookie2 = call("POST", "/auth/password", {"new": GOOD}, cookie=cookie)
    assert status == 200 and me["must_change"] is False
    assert call("GET", "/api/v1/summary", cookie=cookie)[0] == 401            # the old session is gone
    assert call("GET", "/api/v1/summary", cookie=cookie2)[0] == 200
    # changing it again needs the current password
    assert call("POST", "/auth/password", {"new": "another long passphrase"}, cookie=cookie2)[0] == 403
    assert call("POST", "/auth/password", {"new": "another long passphrase", "current": GOOD}, cookie=cookie2)[0] == 200
    assert call("POST", "/auth/login", {"email": "una@example.com", "password": GOOD})[0] == 401
    assert call("POST", "/auth/login", {"email": "una@example.com", "password": "another long passphrase"})[0] == 200


def test_reset_and_disable_end_the_persons_sessions(hubsrv):
    call, store = hubsrv["call"], hubsrv["store"]
    create_org(store, "Acme", {"email": "olive@example.com"})
    with store.tx(write=True) as cx:
        cx.exec("UPDATE accounts SET pass_hash = %s, must_change = 0 WHERE username = 'olive@example.com'", (hash_password(GOOD),))
    owner = call("POST", "/auth/login", {"email": "olive@example.com", "password": GOOD})[2]
    temp = call("POST", "/api/v1/admin/accounts", {"email": "una@example.com", "group": "user"}, cookie=owner)[1]["password"]
    una = call("POST", "/auth/login", {"email": "una@example.com", "password": temp})[2]
    una = call("POST", "/auth/password", {"new": GOOD}, cookie=una)[2]
    assert call("GET", "/api/v1/summary", cookie=una)[0] == 200
    assert call("POST", "/api/v1/admin/accounts/una%40example.com/disable", {"disabled": True}, cookie=owner)[0] == 200
    assert call("GET", "/api/v1/summary", cookie=una)[0] == 401
    assert call("POST", "/auth/login", {"email": "una@example.com", "password": GOOD})[0] == 401
    assert call("POST", "/api/v1/admin/accounts/una%40example.com/disable", {"disabled": False}, cookie=owner)[0] == 200
    new_temp = call("POST", "/api/v1/admin/accounts/una%40example.com/reset", {}, cookie=owner)[1]["password"]
    assert call("POST", "/auth/login", {"email": "una@example.com", "password": GOOD})[0] == 401
    assert call("POST", "/auth/login", {"email": "una@example.com", "password": new_temp})[1]["must_change"] is True
    actions = [r["action"] for r in call("GET", "/api/v1/admin/log", cookie=owner)[1]]
    assert {"account.create", "account.disable", "account.enable", "account.reset"} <= set(actions)


def test_cli_creates_the_org_and_accounts(store, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_db", lambda args: store)
    assert cli.main(["hub", "org", "create", "--name", "Acme", "--owner", "olive@example.com"]) == 0
    temp = capsys.readouterr().out.strip().splitlines()[-1]
    assert org_info(store) == {"exists": True, "name": "Acme"}
    assert cli.main(["hub", "account", "create", "--email", "adam@example.com", "--group", "admin"]) == 0
    assert cli.main(["hub", "account", "create", "--email", "not-an-email", "--group", "user"]) != 0
    assert cli.main(["hub", "account", "list"]) == 0
    out = capsys.readouterr().out
    assert "adam@example.com" in out and "olive@example.com" in out and "must change password" in out
    with store.tx() as cx:
        row = cx.one("SELECT pass_hash, must_change, grp FROM accounts WHERE username = 'olive@example.com'")
    assert check_password(temp, row["pass_hash"]) and row["must_change"] and row["grp"] == "owner"
