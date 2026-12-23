"""The desktop agent, downloaded from the organisation's hub.

The hub serves a short Windows installer with its own address baked in, plus the agentdrift package
itself (a wheel, from the folder given by --downloads). Someone runs the installer and signs in: it
installs agentdrift for them (no admin rights), points the app at this hub, starts the tray agent at
every sign-in and opens the app. The address is the hub's own, so nobody types or changes it.
"""

from __future__ import annotations

import re
from pathlib import Path

SETUP_NAME = "agentdrift-setup.ps1"
WHEEL = re.compile(r"^agentdrift-\d[\w.+]*-py3-none-any\.whl$")   # the core package only, never anything else in the folder
SAFE_URL = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~\-/]*)?$")


def find_wheel(folder: Path | None) -> Path | None:
    """The newest agentdrift wheel in the downloads folder."""
    if not folder or not folder.is_dir():
        return None
    wheels = sorted((p for p in folder.iterdir() if p.is_file() and WHEEL.match(p.name)), key=lambda p: p.stat().st_mtime)
    return wheels[-1] if wheels else None


def installer(hub_url: str, wheel_name: str) -> str:
    """The PowerShell installer. Both values are checked against strict patterns before they go in."""
    hub_url = hub_url.rstrip("/")
    if not SAFE_URL.match(hub_url) or not WHEEL.match(wheel_name):
        raise ValueError("unexpected hub address or package name")
    return f"""# agentdrift desktop agent, from {hub_url}
# Installs agentdrift for you (no admin rights needed), connects it to your organisation's hub, starts the
# tray agent now and whenever you sign in to Windows, and opens agentdrift so you can sign in.
# Run it with:  powershell -ExecutionPolicy Bypass -File .\\{SETUP_NAME}   (add -Code C:\\Code to also watch a code folder)
param([string]$Code = "")
$ErrorActionPreference = "Stop"
$Hub = '{hub_url}'
$Package = '{hub_url}/download/{wheel_name}'

function Find-Python {{
    foreach ($cmd in @(@("py", "-3"), @("python"))) {{
        $exe = Get-Command $cmd[0] -ErrorAction SilentlyContinue
        if (-not $exe) {{ continue }}
        $args_ = @($cmd | Select-Object -Skip 1)
        try {{ $ok = & $exe.Source @args_ -c "import sys; print(sys.version_info >= (3, 10))" 2>$null }} catch {{ $ok = "" }}
        if ($ok -eq "True") {{ return ,(@($exe.Source) + $args_) }}
    }}
    return $null
}}

$py = Find-Python
if (-not $py) {{
    Write-Host "agentdrift needs Python 3.10 or later. Install it (for example: winget install Python.Python.3.13), then run this again." -ForegroundColor Yellow
    exit 1
}}
$run = $py[0]; $pre = @($py | Select-Object -Skip 1)

Write-Host "Installing agentdrift..."
& $run @pre -m pip install --user --quiet --disable-pip-version-check --upgrade "agentdrift[desktop] @ $Package"
if ($LASTEXITCODE -ne 0) {{ Write-Host "Installing agentdrift failed (see above)." -ForegroundColor Red; exit 1 }}

$agent = @("-m", "agentdrift", "desktop", "--hub", $Hub, "--install")
if ($Code) {{ $agent += @("--root", $Code, "--user") }}
& $run @pre @agent
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
Write-Host "Done. agentdrift lives by the clock; sign in with your work email and password." -ForegroundColor Green
"""
