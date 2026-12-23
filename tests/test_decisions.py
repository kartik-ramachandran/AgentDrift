"""Rejections, decision history, machine identity, signed approvals, runtime denial logs."""

import json
import shutil
import subprocess
import textwrap
import threading
from pathlib import Path

import pytest

from agentdrift import agentlogs, signing
from agentdrift.cli import main
from agentdrift.server import create_server
from agentdrift.service import Workspace
from conftest import as_user

AGENT = textwrap.dedent(
    """\
    ---
    name: reviewer
    description: Reviews code.
    tools: Read, Grep
    ---
    Review the diff.
    """
)
SID = "subagent:.claude/agents/reviewer.md"


def project(tmp_path: Path) -> Path:
    (tmp_path / ".claude" / "agents").mkdir(parents=True)
    (tmp_path / ".claude" / "agents" / "reviewer.md").write_text(AGENT, encoding="utf-8")
    return tmp_path


def loosen(root: Path, extra: str = "Bash") -> None:
    (root / ".claude" / "agents" / "reviewer.md").write_text(AGENT.replace("Read, Grep", f"Read, Grep, {extra}"), encoding="utf-8")


def log(root: Path) -> list[dict]:
    return [json.loads(line) for line in (root / ".agentdrift" / "approvals.jsonl").read_text(encoding="utf-8").splitlines()]


# --- rejections ------------------------------------------------------------------------------------

def test_reject_records_decision_and_keeps_check_failing(tmp_path, capsys, monkeypatch):
    root = project(tmp_path)
    args = ["--root", str(root)]
    assert main(["approve", *args, "--note", "initial"]) == 0
    loosen(root)
    as_user(monkeypatch, "Rita")
    assert main(["reject", *args, "--only", "subagent:*", "--note", "Bash is not needed for reviews"]) == 0
    assert main(["check", *args]) == 1  # a rejection is not an approval

    entry = log(root)[-1]
    assert entry["decision"] == "reject" and entry["by"] == "Rita <rita@example.com>"
    assert entry["changes"][0]["action"] == "rejected"

    ev = Workspace.open(root, None, False, False).evaluate()
    assert SID in ev.rejections and ev.rejections[SID]["note"] == "Bash is not needed for reviews"

    # Any further edit is a new change that needs its own review: the old rejection lapses.
    loosen(root, "Bash, Write")
    assert SID not in Workspace.open(root, None, False, False).evaluate().rejections

    capsys.readouterr()
    assert main(["history", *args, "--format", "json"]) == 0
    history = json.loads(capsys.readouterr().out)
    assert [h["decision"] for h in history] == ["reject", "approve"]


def test_approval_after_rejection_closes_it(tmp_path):
    root = project(tmp_path)
    ws = Workspace.open(root, None, False, False)
    ws.approve(note="initial")
    loosen(root)
    current = ws.evaluate().result.surfaces[SID].fingerprint()
    ws.reject("not like this", {SID: current})
    assert SID in ws.evaluate().rejections
    ws.approve(note="discussed, fine after all", expected={SID: current})
    assert ws.evaluate().rejections == {}


def test_reject_refuses_what_was_not_reviewed(tmp_path):
    from agentdrift.service import StaleReview

    root = project(tmp_path)
    ws = Workspace.open(root, None, False, False)
    ws.approve(note="initial")
    loosen(root)
    seen = ws.evaluate().result.surfaces[SID].fingerprint()
    loosen(root, "Bash, Write")
    with pytest.raises(StaleReview):
        ws.reject("no", {SID: seen})


# --- identity: never typed ----------------------------------------------------------------------

@pytest.fixture()
def server(tmp_path):
    root = project(tmp_path)
    ws = Workspace.open(root, None, False, False)
    httpd, _, token = create_server(ws, port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]

    def post(path, body):
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        conn.request("POST", path, body=json.dumps(body), headers={
            "Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json", "X-Agentdrift-Token": token})
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())

    def state():
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        conn.request("GET", "/api/state", headers={"Host": f"127.0.0.1:{port}", "X-Agentdrift-Token": token})
        return json.loads(conn.getresponse().read())

    assert post("/api/signin", {"kind": "local"})[0] == 200
    yield root, post, state
    httpd.shutdown()
    httpd.server_close()


def test_dashboard_records_the_machine_identity_not_a_typed_name(server, monkeypatch):
    root, post, state = server
    as_user(monkeypatch, "Kim")
    st = state()
    assert st["identity"] == "Kim <kim@example.com>"
    fp = next(s for s in st["surfaces"] if s["id"] == SID)["fingerprint"]
    status, body = post("/api/approve", {"surfaces": [SID], "expected": {SID: fp}, "note": "looks right",
                                         "reviewed": True, "by": "Someone Else <ceo@example.com>"})
    assert status == 200 and body["by"] == "Kim <kim@example.com>"
    assert log(root)[-1]["by"] == "Kim <kim@example.com>"
    assert "ceo@example.com" not in (root / ".agentdrift" / "approvals.jsonl").read_text(encoding="utf-8")


def test_dashboard_reject_and_history_state(server, monkeypatch):
    root, post, state = server
    fp = next(s for s in state()["surfaces"] if s["id"] == SID)["fingerprint"]
    assert post("/api/approve", {"surfaces": [SID], "expected": {SID: fp}, "note": "initial", "reviewed": True})[0] == 200
    loosen(root)
    fp = next(s for s in state()["surfaces"] if s["id"] == SID)["fingerprint"]
    assert post("/api/reject", {"surfaces": [SID], "expected": {SID: fp}, "note": "no"})[0] == 422  # note too short
    status, body = post("/api/reject", {"surfaces": [SID], "expected": {SID: fp}, "note": "Bash is not needed"})
    assert status == 200 and body["rejected"] == [SID]
    status, body = post("/api/reject", {"surfaces": [SID], "expected": {SID: fp}, "note": "Bash is not needed"})
    assert status == 422 and "already rejected" in body["error"]  # no duplicate rejections
    st = state()
    surface = next(s for s in st["surfaces"] if s["id"] == SID)
    assert surface["status"] == "rejected" and surface["rejection"]["note"] == "Bash is not needed"
    assert [h["decision"] for h in surface["history"]] == ["reject", "approve"]
    assert [e["decision"] for e in st["log"]] == ["reject", "approve"]


# --- signed approvals -----------------------------------------------------------------------------

needs_ssh = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")


def keypair(directory: Path, name: str) -> Path:
    key = directory / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key


@needs_ssh
def test_signed_approvals_verify_and_forgeries_fail_check(tmp_path, monkeypatch, capsys):
    root = project(tmp_path / "repo")
    keys = tmp_path / "keys"
    keys.mkdir()
    alice_key = keypair(keys, "alice")
    as_user(monkeypatch, "Alice")
    monkeypatch.setattr(signing, "find_key", lambda configured=None: alice_key)
    args = ["--root", str(root)]

    assert main(["signers", "add", *args]) == 0
    assert main(["approve", *args, "--note", "initial"]) == 0
    assert log(root)[-1]["signature"].startswith("-----BEGIN SSH SIGNATURE-----")
    assert main(["check", *args]) == 0  # signed by an allowed signer

    # Someone edits the agent and forges an approval by hand-editing the baseline and the log.
    loosen(root)
    ws = Workspace.open(root, None, False, False)
    current = ws.evaluate().result.surfaces
    baseline = json.loads(ws.baseline_path.read_text(encoding="utf-8"))
    baseline["surfaces"][SID]["fields"] = current[SID].fields
    baseline["surfaces"][SID]["fingerprint"] = current[SID].fingerprint()
    ws.baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    forged = dict(log(root)[-1])
    forged["changes"] = [{"surface": SID, "action": "updated", "to": current[SID].fingerprint()}]
    with ws.log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(forged) + "\n")  # old signature, new content: must not verify

    capsys.readouterr()
    assert main(["check", *args, "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert any(f["change"] == "unsigned_approval" for f in report["findings"])

    # A key that is not in allowed_signers cannot approve either.
    mallory_key = keypair(keys, "mallory")
    as_user(monkeypatch, "Mallory")
    monkeypatch.setattr(signing, "find_key", lambda configured=None: mallory_key)
    assert main(["approve", *args, "--note", "trust me"]) == 0
    assert main(["check", *args]) == 1

    # The real approver re-approves: verified again.
    as_user(monkeypatch, "Alice")
    monkeypatch.setattr(signing, "find_key", lambda configured=None: alice_key)
    assert main(["approve", *args, "--note", "reviewed, Bash is fine"]) == 0
    assert main(["check", *args]) == 0


# --- runtime denial logs --------------------------------------------------------------------------

def test_claude_code_and_copilot_denials_are_read_and_redacted(tmp_path, monkeypatch):
    claude = tmp_path / "claude"
    proj = claude / "projects" / "c--work-app"
    proj.mkdir(parents=True)
    lines = [
        {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_1", "name": "Bash",
             "input": {"command": "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456' https://api.example.com"}}]}},
        {"type": "user", "timestamp": "2026-12-20T10:00:00Z", "cwd": "C:\\work\\app", "sessionId": "s1",
         "toolDenialKind": "user-rejected",
         "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "is_error": True,
                                                   "content": "The user doesn't want to proceed with this tool use."}]}},
    ]
    (proj / "s1.jsonl").write_text("\n".join(json.dumps(l) for l in lines) + "\n", encoding="utf-8")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude))

    storage = tmp_path / "Code" / "User" / "workspaceStorage" / "abc"
    (storage / "chatSessions").mkdir(parents=True)
    (storage / "workspace.json").write_text(json.dumps({"folder": "file:///c%3A/work/app"}), encoding="utf-8")
    session = [
        {"kind": 0, "v": {"requests": [{"timestamp": 1766224800000}]}},
        {"kind": 2, "v": [{"kind": "toolInvocationSerialized", "toolId": "run_in_terminal", "toolCallId": "call_1",
                           "isConfirmed": {"type": 0},
                           "toolSpecificData": {"kind": "terminal", "commandLine": {"original": "rm -rf build --token=ghp_abcdefghijklmnopqrstuvwxyz0123"}}},
                          {"kind": "toolInvocationSerialized", "toolId": "read_file", "toolCallId": "call_2", "isConfirmed": {"type": 4}}]},
    ]
    (storage / "chatSessions" / "x.jsonl").write_text("\n".join(json.dumps(l, separators=(",", ":")) for l in session) + "\n", encoding="utf-8")
    monkeypatch.setattr("agentdrift.scan.vscode_user_dirs", lambda: [tmp_path / "Code" / "User"])
    agentlogs._CACHE.clear()

    denials = agentlogs.collect_denials()
    by_source = {d["source"]: d for d in denials}
    assert set(by_source) == {"Claude Code", "GitHub Copilot"}  # the approved Copilot call is not a denial

    cc = by_source["Claude Code"]
    assert cc["tool"] == "Bash" and cc["reason"] == "You rejected it" and cc["project"] == "C:\\work\\app"
    assert "abcdefghijklmnopqrstuvwxyz" not in cc["preview"] and "•••" in cc["preview"]

    gh = by_source["GitHub Copilot"]
    assert gh["tool"] == "run_in_terminal" and gh["at"].startswith("2025-12-20")
    assert "ghp_" not in gh["preview"] and gh["preview"].startswith("rm -rf build")
    assert Path(gh["project"]) == Path("c:/work/app")

    # A project dashboard only shows that project's denials.
    assert agentlogs.collect_denials(tmp_path / "elsewhere") == []


@pytest.mark.parametrize(
    "raw, hidden",
    [("export API_KEY=sk-ant-abc123def456ghi789jkl", "sk-ant-abc123"), ("git clone https://user:hunter2@github.com/x", "hunter2"),
     ("psql --password=s3cret!", "s3cret"), ("echo AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP")],
)
def test_redaction(raw, hidden):
    assert hidden not in agentlogs.redact(raw)
