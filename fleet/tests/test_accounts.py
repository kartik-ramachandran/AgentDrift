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


def signup(call, org, email, password=GOOD):
    status, me, cookie = call("POST", "/auth/signup", {"org": org, "name": org + " Owner", "email": email, "password": password, "confirm": password})
    assert status == 200, me
    return me, cookie


def test_anyone_can_create_an_organisation(hubsrv):
    call = hubsrv["call"]
    assert call("GET", "/api/v1/org")[1] == {"exists": False, "name": None, "signup": True, "download": None}
    body = {"org": "Acme", "name": "Olive", "email": "olive@example.com", "password": GOOD, "confirm": GOOD}
    assert call("POST", "/auth/signup", {**body, "password": "short", "confirm": "short"})[0] == 400
    assert call("POST", "/auth/signup", {**body, "confirm": "different"})[0] == 400
    status, me, cookie = call("POST", "/auth/signup", body)
    assert status == 200 and me["role"] == "owner" and me["must_change"] is False and me["org"]["name"] == "Acme" and cookie
    assert call("GET", "/api/v1/org")[1]["exists"] is True and call("GET", "/api/v1/org")[1]["name"] is None  # no names leak
    status, err, _ = call("POST", "/auth/signup", {**body, "org": "Acme 2"})
    assert status == 400 and "already has an account" in err["error"]       # one organisation per email
    assert call("GET", "/api/v1/admin/people", cookie=cookie)[1]["org"]["name"] == "Acme"
    assert call("GET", "/api/v1/admin/log", cookie=cookie)[1][0]["action"] == "org.create"
    me2, _ = signup(call, "Globex", "sam@globex.example")                   # a second organisation on the same hub
    assert me2["org"]["id"] != me["org"]["id"]


def test_sign_up_can_be_switched_off_and_is_rate_limited(store):
    hub = Hub(store, signup=False)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{httpd.server_address[1]}"
    try:
        conn = http.client.HTTPConnection(host, timeout=30)
        conn.request("POST", "/auth/signup", body=json.dumps({"org": "X", "email": "x@x.co", "password": GOOD, "confirm": GOOD}),
                     headers={"Host": host, "Origin": f"http://{host}", "Content-Type": "application/json"})
        assert conn.getresponse().status == 403
    finally:
        httpd.shutdown(); httpd.server_close()
    hub = Hub(store)
    assert all(hub.signup_allowed("10.0.0.1") for _ in range(5)) and not hub.signup_allowed("10.0.0.1") and hub.signup_allowed("10.0.0.2")


@pytest.mark.parametrize("trust", [False, True])
def test_behind_an_ingress_the_limit_is_per_visitor(store, trust):
    """Azure Container Apps (or any reverse proxy): every connection comes from the ingress, which appends
    the visitor's address to X-Forwarded-For. With --trust-proxy that last entry is the visitor; a value
    the visitor typed in front of it changes nothing."""
    hub = Hub(store, trust_proxy=trust)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{httpd.server_address[1]}"

    def sign_up(n, forwarded):
        conn = http.client.HTTPConnection(host, timeout=30)
        body = {"org": f"Org {n}", "name": "Owner", "email": f"owner{n}@org{n}.example", "password": GOOD, "confirm": GOOD}
        conn.request("POST", "/auth/signup", body=json.dumps(body),
                     headers={"Host": host, "Origin": f"http://{host}", "Content-Type": "application/json", "X-Forwarded-For": forwarded})
        return conn.getresponse().status

    try:
        # one visitor, rotating a fake address in front of the one the ingress added: still one visitor
        first = [sign_up(i, f"198.51.100.{i}, 203.0.113.7") for i in range(6)]
        assert first == [200] * 5 + [429]
        # a different visitor behind the same ingress
        assert sign_up(6, "203.0.113.8") == (200 if trust else 429)
    finally:
        httpd.shutdown(); httpd.server_close()


def test_organisations_never_see_or_touch_each_other(hubsrv, tmp_path):
    from test_fleet import make_repo, report_for
    from agentdrift_fleet.hub import find_token
    from agentdrift_fleet.ingest import IngestError, ingest
    call, store = hubsrv["call"], hubsrv["store"]
    acme, acme_c = signup(call, "Acme", "olive@acme.example")
    globex, globex_c = signup(call, "Globex", "sam@globex.example")
    # each issues a machine token and gets a machine reporting
    for cookie, mid, owner in ((acme_c, "m-acme", "dev@acme.example"), (globex_c, "m-globex", "dev@globex.example")):
        tok = call("POST", "/api/v1/admin/tokens", {"role": "worker", "name": mid, "email": owner}, cookie=cookie)[1]["token"]
        ingest(store, find_token(store, tok, ("worker",)), report_for(make_repo(tmp_path / mid), mid), 100)
    acme_people = call("POST", "/api/v1/admin/accounts", {"email": "una@acme.example", "group": "user"}, cookie=acme_c)
    assert acme_people[0] == 200
    # each sees only its own machines, changes and people
    assert [m["id"] for m in call("GET", "/api/v1/machines", cookie=acme_c)[1]] == ["m-acme"]
    assert [m["id"] for m in call("GET", "/api/v1/machines", cookie=globex_c)[1]] == ["m-globex"]
    assert {e["machine_id"] for e in call("GET", "/api/v1/events?first_seen=1", cookie=globex_c)[1]["items"]} == {"m-globex"}
    acme_event = call("GET", "/api/v1/events?first_seen=1", cookie=acme_c)[1]["items"][0]["id"]
    assert call("GET", f"/api/v1/events/{acme_event}", cookie=globex_c)[0] == 404
    assert call("GET", "/api/v1/machines/m-acme", cookie=globex_c)[0] == 404
    assert call("GET", "/api/v1/summary", cookie=globex_c)[1]["machines"] == 1
    gp = call("GET", "/api/v1/admin/people", cookie=globex_c)[1]
    assert [a["username"] for a in gp["accounts"]] == ["sam@globex.example"] and [m["id"] for m in gp["machines"]] == ["m-globex"]
    assert all(t["name"] == "m-globex" for t in gp["tokens"])
    assert all(r["org_id"] == globex["org"]["id"] for r in call("GET", "/api/v1/admin/log", cookie=globex_c)[1])
    # and can't act on the other's people, tokens or machines
    acme_token = call("GET", "/api/v1/admin/people", cookie=acme_c)[1]["tokens"][0]["id"]
    assert call("POST", "/api/v1/admin/accounts/una%40acme.example/reset", {}, cookie=globex_c)[0] == 404
    assert call("POST", "/api/v1/admin/accounts/olive%40acme.example/disable", {"disabled": True}, cookie=globex_c)[0] == 404
    assert call("POST", f"/api/v1/admin/tokens/{acme_token}/revoke", {}, cookie=globex_c)[0] == 404
    assert call("POST", "/api/v1/admin/machines/m-acme/owner", {"email": "x@globex.example"}, cookie=globex_c)[0] == 404
    # a Globex token can't take over Acme's machine
    tok = call("POST", "/api/v1/admin/tokens", {"role": "worker", "name": "thief", "email": "x@globex.example"}, cookie=globex_c)[1]["token"]
    with pytest.raises(IngestError):
        ingest(store, find_token(store, tok, ("worker",)), report_for(make_repo(tmp_path / "again"), "m-acme"), 100)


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
