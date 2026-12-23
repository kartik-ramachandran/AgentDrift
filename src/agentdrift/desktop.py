"""The desktop agent: a tray icon that keeps watch for agent drift, so people don't have to remember to look.

It scans on a timer, shows how many changes are waiting on its icon, and raises a notification when a
new change at or above `notify_on` (config, default high) needs review. Clicking the icon or the
notification opens the review in the browser. It never approves or rejects anything: every decision
stays a deliberate click in the app.

The agent also hosts the dashboard (the same app as `agentdrift serve`) on 127.0.0.1, so the link in a
notification always works. If something is already serving the dashboard on that port, it uses that.

    agentdrift desktop                  # run it here (needs: pip install "agentdrift[desktop]")
    agentdrift desktop --install        # start it at every Windows sign-in, start it now, open the sign-in
    agentdrift desktop --hub URL        # first setup only: the organisation's hub this app signs in to
    agentdrift desktop --uninstall      # stop starting it at sign-in
    agentdrift desktop --once           # one scan: print what it would notify about, then exit

The hub serves a one-line Windows installer that does all of that (see fleet/README.md), so people
can download the agent from their organisation's hub and sign in.
"""

from __future__ import annotations

import base64
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from xml.sax.saxutils import escape, quoteattr

from .model import Severity
from .service import Workspace

APP_ID = "agentdrift.desktop"                # Windows AppUserModelID: the name and icon notifications show
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "agentdrift"
LOGO = Path(__file__).with_name("web") / "agentdrift-logo.png"
WAITING = {"new", "changed", "removed", "unsigned"}  # rejected ones were already decided; unverified can't be
DEFAULT_INTERVAL = 300
MAX_LINES = 3


@dataclass(frozen=True)
class Waiting:
    id: str
    label: str
    ecosystem: str
    status: str
    severity: Severity
    fingerprint: str | None

    @property
    def key(self) -> tuple[str, str, str | None]:
        """A change is new to the agent when the surface, its status or its content is new."""
        return (self.id, self.status, self.fingerprint)


def waiting(state: dict[str, Any]) -> list[Waiting]:
    """Everything in a dashboard state that still needs a person's decision, worst first."""
    out = []
    for s in state.get("surfaces", []):
        if s.get("status") not in WAITING or not s.get("approvable"):
            continue
        sev = Severity.parse(s["worst"]) if s.get("worst") else Severity.INFO
        out.append(Waiting(s["id"], s.get("label") or s["id"], s.get("ecosystem") or "", s["status"], sev, s.get("fingerprint")))
    return sorted(out, key=lambda w: (-int(w.severity), w.ecosystem, w.label))


class Watch:
    """Remembers what it has already told the person about, so each change is announced once."""

    def __init__(self, threshold: Severity | None):
        self.threshold = threshold      # None: never notify (the icon still counts)
        self.seen: set[tuple[str, str, str | None]] = set()

    def update(self, items: list[Waiting]) -> list[Waiting]:
        fresh = [w for w in items if w.key not in self.seen]
        self.seen = {w.key for w in items}   # forget what was decided, so it is announced again if it comes back
        if self.threshold is None:
            return []
        return [w for w in fresh if w.severity >= self.threshold]


def plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def message(new: list[Waiting], total: int) -> tuple[str, str]:
    """The notification: a headline, then the worst few changes by name."""
    title = plural(len(new), "new agent change needs review", "new agent changes need review")
    lines = [f"{str(w.severity).capitalize()}: {w.label}" + (f" ({w.ecosystem})" if w.ecosystem else "") for w in new[:MAX_LINES]]
    if len(new) > MAX_LINES:
        lines.append(f"and {len(new) - MAX_LINES} more")
    if total > len(new):
        lines.append(f"{total} waiting in all")
    return title, "\n".join(lines)


def tooltip(items: list[Waiting]) -> str:
    if not items:
        return "agentdrift: nothing waiting for review"
    worst = items[0].severity
    return f"agentdrift: {plural(len(items), 'change needs', 'changes need')} review (worst: {worst})"


def review_url(base: str, new: list[Waiting]) -> str:
    return base + ("#/review/" + urllib.parse.quote(new[0].id, safe="") if len(new) == 1 else "#/review")


# --- Windows notifications -------------------------------------------------------------------------

def toast_xml(title: str, body: str, url: str) -> str:
    """A toast whose click (and its one button) opens `url`. Every value is escaped: labels come from repositories."""
    texts = "".join(f"<text>{escape(t)}</text>" for t in [title, *body.split("\n")[:3]] if t)
    return (f"<toast activationType=\"protocol\" launch={quoteattr(url)}>"
            f"<visual><binding template=\"ToastGeneric\">{texts}</binding></visual>"
            f"<actions><action content=\"Review now\" activationType=\"protocol\" arguments={quoteattr(url)}/></actions></toast>")


def toast_script(xml: str) -> str:
    """Windows PowerShell 5.1 (it has the WinRT projection) shows the toast. The XML travels base64-encoded,
    so nothing from a repository is ever parsed as PowerShell."""
    payload = base64.b64encode(xml.encode("utf-8")).decode("ascii")
    return (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;"
        "$x = New-Object Windows.Data.Xml.Dom.XmlDocument;"
        f"$x.LoadXml([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload}')));"
        f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{APP_ID}').Show("
        "(New-Object Windows.UI.Notifications.ToastNotification $x))"
    )


def register_app_id() -> None:
    """Give notifications the agentdrift name and logo (per user, no admin rights)."""
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{APP_ID}") as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "agentdrift")
        if LOGO.is_file():
            winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, str(LOGO))


def windows_toast(title: str, body: str, url: str) -> bool:
    try:
        register_app_id()
        script = toast_script(toast_xml(title, body, url))
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        done = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                              capture_output=True, timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return done.returncode == 0
    except Exception:  # noqa: BLE001 - a failed toast falls back to the tray balloon
        return False


# --- start at sign-in (Windows) ---------------------------------------------------------------------

MACHINE_ROOT = Path.home() / ".agentdrift" / "machine"   # the default: this computer's own agent config (--user)


def startup_argv(root: Path, args: list[str]) -> list[str]:
    """Run without a console window (pythonw), from the same Python and with the same options."""
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    runner = pythonw if pythonw.is_file() else exe
    return [str(runner), "-m", "agentdrift", "desktop", "--root", str(root), *args]


def startup_command(root: Path, args: list[str]) -> str:
    return subprocess.list2cmdline(startup_argv(root, args))


def start_detached(argv: list[str]) -> None:
    """Start the agent on its own, so it keeps running after the installer's window closes."""
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    subprocess.Popen(argv, creationflags=flags, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=sys.platform != "win32")


def connect_hub(url: str, settings_path: Path | None = None) -> str:
    """First setup only: the hub this app signs in to. Once set, only its owners and admins change it (in Settings)."""
    from .server import hub_url_problem, load_settings, save_settings

    url = url.strip().rstrip("/")
    problem = hub_url_problem(url)
    if problem:
        raise ValueError(problem)
    stored = load_settings(settings_path)
    if stored.get("hub_url") and stored["hub_url"] != url:
        raise ValueError(f"this app already signs in through {stored['hub_url']}; an owner or admin can change that in Settings")
    if not stored.get("hub_url"):
        save_settings({**stored, "hub_url": url}, settings_path)
        return "connected"
    return "unchanged"


def startup_enabled() -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.QueryValueEx(key, RUN_VALUE)
        return True
    except OSError:
        return False


def set_startup(on: bool, command: str | None = None) -> None:
    if sys.platform != "win32":
        raise RuntimeError("starting at sign-in is set up for Windows only; on macOS or Linux add `agentdrift desktop` to your login items")
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        if on:
            winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ, command or "")
        else:
            try:
                winreg.DeleteValue(key, RUN_VALUE)
            except FileNotFoundError:
                pass


# --- the icon -----------------------------------------------------------------------------------------

BADGE = {Severity.CRITICAL: (220, 60, 61), Severity.HIGH: (241, 138, 89), Severity.MEDIUM: (251, 179, 21)}


def icon_image(items: list[Waiting]):
    """The logo, with a badge counting what's waiting, coloured by the worst of it."""
    from PIL import Image, ImageDraw, ImageFont

    size = 64
    base = Image.open(LOGO).convert("RGBA").resize((size, size)) if LOGO.is_file() else Image.new("RGBA", (size, size), (79, 70, 229, 255))
    if not items:
        return base
    draw = ImageDraw.Draw(base)
    colour = BADGE.get(items[0].severity, (79, 70, 229))
    r = 17
    draw.ellipse((size - 2 * r - 1, size - 2 * r - 1, size - 1, size - 1), fill=colour + (255,), outline=(255, 255, 255, 255), width=3)
    text = str(len(items)) if len(items) < 10 else "9+"
    try:
        font = ImageFont.truetype("segoeuib.ttf" if sys.platform == "win32" else "DejaVuSans-Bold.ttf", 20)
    except OSError:
        font = ImageFont.load_default()
    cx = cy = size - r - 1
    draw.text((cx, cy), text, fill=(255, 255, 255, 255), font=font, anchor="mm")
    return base


# --- the agent ------------------------------------------------------------------------------------------

LOCK_PATH = Path.home() / ".agentdrift" / "desktop.lock"


def single_instance(path: Path | None = None):
    """One agent per person: an exclusive lock on a file, released by the OS when the agent exits.
    Returns the open lock file (keep it), or None when another agent already holds it."""
    path = path or LOCK_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a+")  # noqa: SIM115 - held for the life of the agent
    try:
        if sys.platform == "win32":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def find_dashboard(port: int) -> str | None:
    """An agentdrift dashboard already listening on this port (someone ran `agentdrift serve`)."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
            page = resp.read(4096).decode("utf-8", "replace")
        return f"http://127.0.0.1:{port}/" if 'name="agentdrift-mode"' in page else None
    except OSError:
        return None


class DesktopAgent:
    def __init__(self, ws: Workspace, port: int = 8765, interval: int = DEFAULT_INTERVAL, agent_logs: bool = False,
                 startup_args: list[str] | None = None, notify: Callable[[str, str, str], bool] | None = None):
        self.ws, self.port, self.interval, self.agent_logs = ws, port, max(30, interval), agent_logs
        self.startup_args = startup_args or []
        self.watch = Watch(ws.config.notify_on)
        self.items: list[Waiting] = []
        self.paused = False
        self.url = ""
        self.httpd = None
        self.icon = None
        self.wake = threading.Event()
        self.stopping = threading.Event()
        self.error: str | None = None
        self._notify = notify
        self.open_on_start = False   # the first start after installing: open the app so the person signs in

    # the dashboard the links open
    def start_dashboard(self) -> str:
        from .server import create_server

        try:
            self.httpd, url, _ = create_server(self.ws, self.port, self.agent_logs, desktop=True)
        except OSError:
            existing = find_dashboard(self.port)
            if existing:
                return existing
            self.httpd, url, _ = create_server(self.ws, 0, self.agent_logs, desktop=True)   # the port is taken by something else
        threading.Thread(target=self.httpd.serve_forever, name="agentdrift-dashboard", daemon=True).start()
        return url

    def scan(self) -> list[Waiting]:
        from .server import build_state

        try:
            items = waiting(build_state(self.ws))
            self.error = None
        except Exception as exc:  # noqa: BLE001 - keep watching; show the problem on the icon
            self.error = str(exc)
            return []
        new = self.watch.update(items)
        self.items = items
        if new and not self.paused:
            self.announce(new, len(items))
        self.refresh_icon()
        return new

    def announce(self, new: list[Waiting], total: int) -> None:
        title, body = message(new, total)
        url = review_url(self.url, new)
        if self._notify:
            self._notify(title, body, url)
            return
        if sys.platform == "win32" and windows_toast(title, body, url):
            return
        if self.icon is not None:
            self.icon.notify(body, title)

    def refresh_icon(self) -> None:
        if self.icon is None:
            return
        self.icon.icon = icon_image(self.items)
        self.icon.title = (f"agentdrift: scan failed ({self.error[:80]})" if self.error else tooltip(self.items))[:127]
        self.icon.update_menu()

    def decisions_stamp(self) -> tuple[float, float]:
        """Changes when someone approves or rejects (in the app, the CLI or a git pull)."""
        stamp = lambda p: p.stat().st_mtime if p.exists() else 0.0  # noqa: E731
        return stamp(self.ws.baseline_path), stamp(self.ws.log_path)

    def loop(self) -> None:
        while not self.stopping.is_set():
            self.scan()
            stamp, due = self.decisions_stamp(), time.monotonic() + self.interval
            # wait for the next scan, or sooner: "Scan now", or a decision that changes the count
            while not self.stopping.is_set() and time.monotonic() < due:
                if self.wake.wait(5) or self.decisions_stamp() != stamp:
                    break
            self.wake.clear()

    # menu actions
    def open_review(self, *_: Any) -> None:
        webbrowser.open(self.url + ("#/review" if self.items else "#/overview"))

    def scan_now(self, *_: Any) -> None:
        self.wake.set()

    def toggle_pause(self, *_: Any) -> None:
        self.paused = not self.paused

    def toggle_startup(self, *_: Any) -> None:
        set_startup(not startup_enabled(), startup_command(self.ws.root, self.startup_args))

    def quit(self, *_: Any) -> None:
        self.stopping.set()
        self.wake.set()
        if self.icon is not None:
            self.icon.stop()

    def run(self) -> int:
        try:
            import pystray
        except ImportError:
            print('agentdrift desktop needs the tray libraries: pip install "agentdrift[desktop]"', file=sys.stderr)
            return 2
        lock = single_instance()
        if lock is None:   # already running (the installer ran twice, or it started at sign-in): just show the app
            existing = find_dashboard(self.port)
            if self.open_on_start and existing:
                webbrowser.open(existing)
            print("agentdrift desktop is already running.", file=sys.stderr)
            return 0
        self._lock = lock
        self.url = self.start_dashboard()
        item = pystray.MenuItem
        menu = pystray.Menu(
            item(lambda _: f"Open review ({len(self.items)} waiting)" if self.items else "Open agentdrift", self.open_review, default=True),
            item("Scan now", self.scan_now),
            pystray.Menu.SEPARATOR,
            item("Pause notifications", self.toggle_pause, checked=lambda _: self.paused),
            item("Start when I sign in", self.toggle_startup, checked=lambda _: startup_enabled(), visible=sys.platform == "win32"),
            pystray.Menu.SEPARATOR,
            item("Quit agentdrift", self.quit),
        )
        self.icon = pystray.Icon("agentdrift", icon_image([]), "agentdrift: starting…", menu)

        def setup(icon: Any) -> None:
            icon.visible = True
            threading.Thread(target=self.loop, name="agentdrift-watch", daemon=True).start()
            if self.open_on_start:
                webbrowser.open(self.url)

        try:
            self.icon.run(setup=setup)
        finally:
            self.stopping.set()
            if self.httpd is not None:
                self.httpd.shutdown()
                self.httpd.server_close()
        return 0


def run_once(ws: Workspace, out: Callable[[str], None] = print) -> int:
    """One scan, no icon: what is waiting and what the agent would notify about."""
    from .server import build_state

    items = waiting(build_state(ws))
    new = Watch(ws.config.notify_on).update(items)
    out(tooltip(items))
    threshold = ws.config.notify_on
    if threshold is None:
        out("notifications are off (notify_on: off)")
    elif new:
        title, body = message(new, len(items))
        out(f"would notify (notify_on: {threshold}): {title}")
        for line in body.split("\n"):
            out(f"  {line}")
    else:
        out(f"nothing at or above {threshold} to notify about")
    return 0

