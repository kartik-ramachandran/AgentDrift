"""Who approved, provably: identity from the machine, decisions signed with the approver's SSH key.

A name typed into a form proves nothing, and anyone with write access can edit a log file. So:

  - the approver's identity comes from the environment (git user.name / user.email and the OS
    account), never from a form field or a --by flag;
  - every decision is signed with `ssh-keygen -Y sign` (the mechanism git uses for SSH-signed
    commits), over the canonical JSON of the log entry;
  - `.agentdrift/allowed_signers` (ssh-keygen's allowed-signers format, committed and protected by
    CODEOWNERS) lists who may approve. When it exists, `check` treats any approved surface whose
    approval is unsigned, forged, edited or signed by someone not listed as NOT approved.
"""

from __future__ import annotations

import getpass
import os
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .model import canonical_json

NAMESPACE = "agentdrift"
SIGNERS_FILE = "allowed_signers"
KEY_CANDIDATES = ("id_ed25519", "id_ecdsa", "id_ed25519_sk", "id_ecdsa_sk", "id_rsa")


class SigningError(Exception):
    pass


def identity() -> dict[str, str]:
    """The approver, as the machine knows them. Not editable from the dashboard."""
    def git(key: str) -> str:
        try:
            return subprocess.run(["git", "config", "--get", key], capture_output=True, text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return ""

    account = getpass.getuser()
    if os.environ.get("USERDOMAIN"):
        account = f"{os.environ['USERDOMAIN']}\\{account}"
    name = git("user.name") or account
    return {"name": name, "email": git("user.email"), "account": account, "host": socket.gethostname()}


def display_name(who: dict[str, str]) -> str:
    return f"{who['name']} <{who['email']}>" if who.get("email") else who.get("name", "unknown")


def ssh_keygen() -> str | None:
    return shutil.which("ssh-keygen")


def find_key(configured: str | None = None) -> Path | None:
    """The private key to sign with: config, then git's user.signingkey, then ~/.ssh defaults."""
    candidates: list[Path] = []
    if configured:
        candidates.append(Path(os.path.expanduser(configured)))
    try:
        git_key = subprocess.run(["git", "config", "--get", "user.signingkey"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        git_key = ""
    if git_key and not git_key.startswith(("ssh-", "key::")):
        candidates.append(Path(os.path.expanduser(git_key)))
    candidates += [Path.home() / ".ssh" / name for name in KEY_CANDIDATES]
    for path in candidates:
        private = path.with_suffix("") if path.suffix == ".pub" else path
        if private.is_file() and private.with_name(private.name + ".pub").is_file():
            return private
    return None


def public_key(private: Path) -> str:
    return private.with_name(private.name + ".pub").read_text(encoding="utf-8").strip()


def key_fingerprint(private: Path) -> str:
    try:
        out = subprocess.run([ssh_keygen() or "ssh-keygen", "-l", "-f", str(private.with_name(private.name + ".pub"))],
                             capture_output=True, text=True, timeout=10).stdout.split()
        return out[1] if len(out) > 1 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def payload(entry: dict[str, Any]) -> bytes:
    """What is signed: the whole log entry except its signature, canonically serialised."""
    return canonical_json({k: v for k, v in entry.items() if k != "signature"}).encode("utf-8")


def sign(entry: dict[str, Any], key: Path) -> str:
    tool = ssh_keygen()
    if not tool:
        raise SigningError("ssh-keygen is not installed")
    with tempfile.TemporaryDirectory() as tmp:
        message = Path(tmp) / "decision"
        message.write_bytes(payload(entry))
        proc = subprocess.run(
            [tool, "-Y", "sign", "-f", str(key), "-n", NAMESPACE, str(message)],
            capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
        )
        sig = message.with_name("decision.sig")
        if proc.returncode != 0 or not sig.is_file():
            hint = " (is the key passphrase-protected? load it with ssh-add)" if "passphrase" in proc.stderr.lower() else ""
            raise SigningError(f"ssh-keygen could not sign{hint}: {proc.stderr.strip()[:200]}")
        return sig.read_text(encoding="utf-8")


def verify(entry: dict[str, Any], signers_file: Path) -> str | None:
    """The allowed-signers principal that signed this entry, or None if unsigned / invalid / unknown."""
    signature = entry.get("signature")
    tool = ssh_keygen()
    if not signature or not tool or not signers_file.is_file():
        return None
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "decision.sig"
        sig.write_text(signature, encoding="utf-8")
        try:
            found = subprocess.run(
                [tool, "-Y", "find-principals", "-s", str(sig), "-f", str(signers_file)],
                capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        for principal in found.stdout.split():
            check = subprocess.run(
                [tool, "-Y", "verify", "-f", str(signers_file), "-I", principal, "-n", NAMESPACE, "-s", str(sig)],
                input=payload(entry), capture_output=True, timeout=30,
            )
            if check.returncode == 0:
                return principal
    return None


def signer_line(principal: str, key: Path) -> str:
    return f'{principal} namespaces="{NAMESPACE}" {public_key(key)}'
