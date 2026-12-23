"""The desktop agent: what it counts, when it interrupts someone, and that it never decides anything."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from agentdrift import desktop
from agentdrift.config import Config
from agentdrift.model import Severity
from agentdrift.server import build_state
from agentdrift.service import Workspace


def project(root: Path, allow: list[str]) -> Workspace:
    (root / ".claude" / "agents").mkdir(parents=True, exist_ok=True)
    (root / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": allow}}), encoding="utf-8")
    (root / ".claude" / "agents" / "reviewer.md").write_text("---\nname: reviewer\ndescription: Reviews.\ntools: Read\n---\nReview.\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text("Be careful.\n", encoding="utf-8")
    return Workspace.open(root, None, False, False)


def test_counts_what_waits_and_announces_each_change_once(tmp_path):
    ws = project(tmp_path, ["Bash(*)"])
    items = desktop.waiting(build_state(ws))
    assert items[0].severity == Severity.CRITICAL and items[0].ecosystem == "Claude Code"
    assert [w.severity for w in items] == sorted((w.severity for w in items), reverse=True)

    watch = desktop.Watch(Severity.HIGH)
    first = watch.update(items)
    assert first and all(w.severity >= Severity.HIGH for w in first)
    assert watch.update(items) == []                         # nothing new: no second notification

    project(tmp_path, ["Bash(*)", "WebFetch"])               # the same file changes again
    again = watch.update(desktop.waiting(build_state(ws)))
    assert [w.id for w in again] == ["settings:.claude/settings.json"]


def test_notify_on_decides_who_gets_interrupted(tmp_path):
    items = desktop.waiting(build_state(project(tmp_path, ["Bash(*)"])))
    assert desktop.Watch(None).update(items) == []           # notify_on: off -> the icon still counts, no notifications
    everything = desktop.Watch(Severity.INFO).update(items)
    assert len(everything) == len(items) > len(desktop.Watch(Severity.CRITICAL).update(items))


def test_notify_on_config(tmp_path):
    cfg = tmp_path / "config.yaml"
    assert Config.load(cfg).notify_on == Severity.HIGH        # the default
    for value, expected in [("off", None), ("medium", Severity.MEDIUM), ("critical", Severity.CRITICAL)]:
        cfg.write_text(f"notify_on: {value}\n", encoding="utf-8")
        assert Config.load(cfg).notify_on == expected
    cfg.write_text("notify_on: sometimes\n", encoding="utf-8")
    with pytest.raises(ValueError, match="notify_on"):
        Config.load(cfg)


def test_the_message_names_the_worst_changes():
    w = lambda i, sev: desktop.Waiting(f"s{i}", f"thing {i}", "Claude Code", "changed", sev, "fp")  # noqa: E731
    new = [w(1, Severity.CRITICAL), w(2, Severity.HIGH), w(3, Severity.HIGH), w(4, Severity.HIGH)]
    title, body = desktop.message(new, 6)
    assert title == "4 new agent changes need review"
    assert body.split("\n") == ["Critical: thing 1 (Claude Code)", "High: thing 2 (Claude Code)", "High: thing 3 (Claude Code)", "and 1 more", "6 waiting in all"]
    assert desktop.message(new[:1], 1)[0] == "1 new agent change needs review"
    assert desktop.review_url("http://127.0.0.1:8765/", new[:1]) == "http://127.0.0.1:8765/#/review/s1"
    assert desktop.review_url("http://127.0.0.1:8765/", new) == "http://127.0.0.1:8765/#/review"


def test_repository_text_cannot_break_out_of_the_notification():
    """Labels come from repositories: they are escaped in the toast and never reach PowerShell as code."""
    evil = "x</text></binding><script>'; Remove-Item C:\\ -Recurse; '\" & more"
    xml = desktop.toast_xml("1 new agent change needs review", f"High: {evil}", "http://127.0.0.1:8765/#/review/a%27b")
    root = ET.fromstring(xml)                                # still well-formed
    assert [t.text for t in root.iter("text")] == ["1 new agent change needs review", f"High: {evil}"]
    assert root.get("launch") == "http://127.0.0.1:8765/#/review/a%27b"
    assert root.find("actions/action").get("content") == "Review now"   # the only action opens the review
    script = desktop.toast_script(xml)
    assert "Remove-Item" not in script and evil not in script


def test_scan_notifies_through_the_agent(tmp_path):
    shown = []
    agent = desktop.DesktopAgent(project(tmp_path, ["Bash(*)"]), notify=lambda t, b, u: shown.append((t, b, u)) or True)
    agent.url = "http://127.0.0.1:8765/"
    assert agent.scan() and len(shown) == 1 and shown[0][2].startswith("http://127.0.0.1:8765/#/review")
    agent.scan()
    assert len(shown) == 1                                   # same state: quiet
    agent.paused = True
    project(tmp_path, ["Bash(*)", "WebFetch"])
    agent.scan()
    assert len(shown) == 1                                   # paused: counted, not announced


def test_the_agent_never_decides(tmp_path):
    ws = project(tmp_path, ["Bash(*)"])
    before = ws.baseline_path.exists(), ws.log_path.exists()
    agent = desktop.DesktopAgent(ws, notify=lambda *a: True)
    agent.url = "http://127.0.0.1:8765/"
    agent.scan(); agent.scan()
    assert (ws.baseline_path.exists(), ws.log_path.exists()) == before == (False, False)


def test_once_prints_what_it_would_say(tmp_path):
    lines = []
    desktop.run_once(project(tmp_path, ["Bash(*)"]), out=lines.append)
    assert lines[0].startswith("agentdrift: 3 changes need review") and "would notify (notify_on: high)" in lines[1]


def test_start_at_sign_in_runs_the_same_options_without_a_console(tmp_path):
    cmd = desktop.startup_command(tmp_path / "my projects" / "app", ["--user", "--port", "8800"])
    assert "-m agentdrift desktop --root" in cmd and '"' in cmd and cmd.endswith("--user --port 8800")


def test_icon_badge(tmp_path):
    pytest.importorskip("PIL")
    items = desktop.waiting(build_state(project(tmp_path, ["Bash(*)"])))
    plain, badged = desktop.icon_image([]), desktop.icon_image(items)
    assert plain.size == badged.size == (64, 64) and plain.tobytes() != badged.tobytes()
    assert desktop.tooltip(items).startswith("agentdrift: 3 changes need review (worst: critical)")
    assert desktop.tooltip([]) == "agentdrift: nothing waiting for review"
