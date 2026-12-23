import pytest

from agentdrift import signing


def as_user(monkeypatch, name: str, email: str | None = None) -> None:
    """Make the machine identity `name` (identity is never taken from a flag or form field)."""
    who = {"name": name, "email": email or f"{name.lower()}@example.com", "account": f"TEST\\{name}", "host": "test-host"}
    monkeypatch.setattr(signing, "identity", lambda: dict(who))


@pytest.fixture(autouse=True)
def isolated_identity(monkeypatch):
    """Tests never sign with the developer's real SSH key or read their git identity."""
    as_user(monkeypatch, "Tester")
    monkeypatch.setattr(signing, "find_key", lambda configured=None: None)


@pytest.fixture(autouse=True)
def isolated_app_settings(monkeypatch, tmp_path):
    """Tests never read or write the developer's ~/.agentdrift/app-settings.json or worker enrollment."""
    from agentdrift import server

    monkeypatch.setattr(server, "SETTINGS_PATH", tmp_path / "app-settings.json")
    monkeypatch.setenv("AGENTDRIFT_WORKER_HOME", str(tmp_path / "no-worker"))
