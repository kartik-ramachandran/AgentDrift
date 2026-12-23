import pytest


@pytest.fixture(autouse=True)
def isolated_app_settings(monkeypatch, tmp_path):
    """Tests never read or write the developer's ~/.agentdrift/app-settings.json or worker enrollment."""
    from agentdrift import server

    monkeypatch.setattr(server, "SETTINGS_PATH", tmp_path / "app-settings.json")
    monkeypatch.setenv("AGENTDRIFT_WORKER_HOME", str(tmp_path / "no-worker"))
