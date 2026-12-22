"""The desktop hub: the same audit app, opened as its own window and signed in as this machine's owner.

`agentdrift-fleet open` asks the hub for a single-use sign-in code, proving who the person is with
this machine's enrolled worker token (stored owner-only), and opens `<hub>/auth/claim?code=...` in
an Edge or Chrome app window: no tabs or address bar, its own taskbar entry. The code works once and
expires after 60 seconds. The session it starts is a *user* session, scoped to the machines that
person owns.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import webbrowser
from importlib import resources
from pathlib import Path

from .worker import WorkerConfig

APP_NAME = "agentdrift"


def device_url(cfg: WorkerConfig, timeout: float = 20) -> str:
    token = cfg.token_file.read_text(encoding="utf-8").strip() if cfg.token_file.is_file() else ""
    if not token:
        raise ValueError("this machine is not enrolled: run `agentdrift-fleet worker enroll` first")
    req = urllib.request.Request(cfg.hub.rstrip("/") + "/auth/device", data=b"{}", method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            claim = json.loads(resp.read())["claim"]
    except urllib.error.HTTPError as exc:
        detail = json.loads(exc.read() or b"{}").get("error", exc.reason)
        raise ValueError(f"the hub refused desktop sign-in: {detail}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise ValueError(f"could not reach the hub at {cfg.hub}: {exc}") from exc
    return cfg.hub.rstrip("/") + claim


def find_app_browser() -> str | None:
    """Edge or Chrome, which can open a URL as a standalone app window (--app)."""
    candidates = [shutil.which("msedge"), shutil.which("chrome"), shutil.which("google-chrome"), shutil.which("chromium")]
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
            if base:
                candidates += [str(Path(base) / "Microsoft/Edge/Application/msedge.exe"), str(Path(base) / "Google/Chrome/Application/chrome.exe")]
    elif sys.platform == "darwin":
        candidates += ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    return next((c for c in candidates if c and Path(c).is_file()), None)


def open_app(home: Path, app_window: bool = True, log=print) -> int:
    cfg = WorkerConfig.load(home)
    url = device_url(cfg)
    browser = find_app_browser() if app_window else None
    if browser:
        subprocess.Popen([browser, f"--app={url}", "--window-size=1440,920"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        webbrowser.open(url)
    log(f"opened {cfg.hub} as this machine's owner")
    return 0


def _icon(home: Path) -> Path | None:
    """Windows .ico made from the agentdrift logo (needs Pillow; without it the shortcut uses Python's icon)."""
    target = home / "agentdrift.ico"
    if target.is_file():
        return target
    try:
        from PIL import Image

        png = resources.files("agentdrift").joinpath("web/agentdrift-logo.png")
        with resources.as_file(png) as path:
            Image.open(path).save(target, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
        return target
    except Exception:
        return None


def shortcut_paths(desktop: bool) -> list[Path]:
    appdata = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    paths = [appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / f"{APP_NAME}.lnk"]
    if desktop:
        try:
            folder = subprocess.run(["powershell", "-NoProfile", "-Command", "[Environment]::GetFolderPath('Desktop')"],
                                    capture_output=True, text=True, timeout=20).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            folder = ""
        paths.append(Path(folder or Path.home() / "Desktop") / f"{APP_NAME}.lnk")
    return paths


def install_shortcuts(home: Path, desktop: bool = True, paths: list[Path] | None = None) -> list[Path]:
    if os.name != "nt":
        raise ValueError("shortcut install is Windows-only; elsewhere, add a launcher that runs `agentdrift-fleet open`")
    WorkerConfig.load(home)  # must be enrolled: the shortcut signs in with this machine's token
    python = Path(sys.executable)
    pythonw = python.with_name("pythonw.exe")
    exe = pythonw if pythonw.is_file() else python
    icon = _icon(home)
    created = []
    for path in paths or shortcut_paths(desktop):
        path.parent.mkdir(parents=True, exist_ok=True)
        script = (
            "$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:AD_LNK); "
            "$s.TargetPath = $env:AD_EXE; $s.Arguments = $env:AD_ARGS; $s.WorkingDirectory = $env:AD_HOME; "
            "$s.Description = 'agentdrift: audit of your AI agents'; "
            "if ($env:AD_ICON) { $s.IconLocation = $env:AD_ICON }; $s.Save()"
        )
        env = {**os.environ, "AD_LNK": str(path), "AD_EXE": str(exe), "AD_ARGS": f'-m agentdrift_fleet open --home "{home}"',
               "AD_HOME": str(home), "AD_ICON": str(icon) if icon else ""}
        proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], env=env, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0 or not path.is_file():
            raise ValueError(f"could not create {path}: {proc.stderr.strip()[:200]}")
        created.append(path)
    return created
