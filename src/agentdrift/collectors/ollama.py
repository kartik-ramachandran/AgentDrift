"""Ollama: installed models (read from the manifest store, no server needed), server exposure, Modelfiles.

A model tag such as `llama3.2:3b` is a name, not a version. `ollama pull` can replace the weights,
chat template or system prompt behind the same name, and a `-cloud` tag sends prompts to a remote
host. Each manifest lists its layers by content digest, so those changes are visible offline.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from ..model import Surface, canonical_json, secret_hash
from ..util import flatten, read_text, rel, text_value

MEDIA = "application/vnd.ollama.image."
MAX_TEXT_BLOB = 256_000
LOOPBACK = {"", "127.0.0.1", "localhost", "::1", "[::1]"}


def models_dir() -> Path:
    env = ollama_env().get("OLLAMA_MODELS")
    return Path(env) if env else Path.home() / ".ollama" / "models"


def ollama_env() -> dict[str, str]:
    """OLLAMA_* from this process, and on Windows also the user/system environment in the registry
    (Ollama runs as a tray app and reads those, not the shell that launched agentdrift)."""
    found: dict[str, str] = {}
    if sys.platform == "win32":
        try:
            import winreg

            for hive, key in (
                (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                (winreg.HKEY_CURRENT_USER, "Environment"),
            ):
                try:
                    with winreg.OpenKey(hive, key) as handle:
                        index = 0
                        while True:
                            try:
                                name, value, _ = winreg.EnumValue(handle, index)
                            except OSError:
                                break
                            if name.upper().startswith("OLLAMA_"):
                                found[name.upper()] = str(value)
                            index += 1
                except OSError:
                    continue
        except ImportError:
            pass
    found.update({k.upper(): v for k, v in os.environ.items() if k.upper().startswith("OLLAMA_")})
    return found


def model_name(manifest: Path, manifests_root: Path) -> str:
    parts = manifest.relative_to(manifests_root).parts  # registry/namespace/model/tag
    if len(parts) >= 4 and parts[0] == "registry.ollama.ai" and parts[1] == "library":
        return f"{parts[2]}:{parts[3]}"
    return "/".join(parts[:-1]) + f":{parts[-1]}"


def model_surfaces(directory: Path, root: Path) -> list[Surface]:
    manifests_root = directory / "manifests"
    if not manifests_root.is_dir():
        return []
    surfaces = []
    for manifest in sorted(p for p in manifests_root.rglob("*") if p.is_file()):
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict) or "config" not in data:
            continue
        name = model_name(manifest, manifests_root)
        surfaces.append(
            Surface(
                id=f"ollama-model:{name}",
                kind="ollama.model",
                source=rel(manifest, root),
                fields=_model_fields(data, directory),
                label=f"Ollama model '{name}'",
            )
        )
    return surfaces


def _blob(directory: Path, digest: str) -> Path:
    return directory / "blobs" / digest.replace(":", "-")


def _blob_text(directory: Path, layer: dict[str, Any]) -> str | None:
    if int(layer.get("size") or 0) > MAX_TEXT_BLOB:
        return None
    try:
        return _blob(directory, layer["digest"]).read_text(encoding="utf-8", errors="replace")
    except (OSError, KeyError):
        return None


def _model_fields(data: dict[str, Any], directory: Path) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    by_type: dict[str, list[dict[str, Any]]] = {}
    for layer in data.get("layers") or []:
        kind = str(layer.get("mediaType", "")).removeprefix(MEDIA)
        by_type.setdefault(kind, []).append(layer)

    def digests(kind: str) -> list[str]:
        return [str(layer.get("digest")) for layer in by_type.get(kind, [])]

    if by_type.get("model"):
        fields["weights"] = digests("model")
    if by_type.get("adapter"):
        fields["adapters"] = digests("adapter")
    if by_type.get("projector"):
        fields["projector"] = digests("projector")
    for kind, field in (("template", "template"), ("system", "prompt")):
        for layer in by_type.get(kind, [])[:1]:
            text = _blob_text(directory, layer)
            fields[field] = text_value(text) if text is not None else str(layer.get("digest"))
    for layer in by_type.get("params", [])[:1]:
        text = _blob_text(directory, layer)
        try:
            flatten(json.loads(text or "{}"), "params", fields)
        except json.JSONDecodeError:
            fields["params"] = str(layer.get("digest"))
    if by_type.get("messages"):
        fields["messages"] = digests("messages")
    if by_type.get("license"):
        fields["license"] = digests("license")

    config_digest = (data.get("config") or {}).get("digest")
    config: dict[str, Any] = {}
    if config_digest:
        try:
            config = json.loads(_blob(directory, config_digest).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            config = {}
    if config.get("remote_host"):
        fields["remote.host"] = str(config["remote_host"])
        fields["remote.model"] = str(config.get("remote_model", ""))
    if config.get("capabilities"):
        fields["capabilities"] = [str(c) for c in config["capabilities"]]
    for key in ("model_family", "model_type", "file_type"):
        if config.get(key):
            fields[f"model.{key.removeprefix('model_')}"] = str(config[key])
    return {k: v for k, v in fields.items() if v not in (None, "")}


def server_surface(root: Path) -> Surface:
    env = ollama_env()
    host = env.get("OLLAMA_HOST", "")
    fields: dict[str, Any] = {
        "exposure.host": host or "127.0.0.1:11434 (default)",
        "exposure.origins": [o.strip() for o in env.get("OLLAMA_ORIGINS", "").split(",") if o.strip()],
        "models_dir": str(models_dir()),
    }
    for key, value in env.items():
        if key not in {"OLLAMA_HOST", "OLLAMA_ORIGINS", "OLLAMA_MODELS"}:
            secret = any(s in key for s in ("KEY", "TOKEN", "SECRET", "PASSWORD"))
            fields[f"env.{key}"] = secret_hash(value) if secret else value
    return Surface("ollama-server:local", "ollama.server", "OLLAMA_* environment", fields, "Ollama server")


def is_exposed(host: str) -> bool:
    """True when OLLAMA_HOST makes the unauthenticated API reachable from other machines."""
    value = str(host).split(" ", 1)[0].strip()
    value = re.sub(r"^[a-z]+://", "", value)
    if value.startswith("["):
        hostname = value[: value.find("]") + 1]
    else:
        hostname = value.rsplit(":", 1)[0] if value.count(":") == 1 else value
    return hostname.lower() not in LOOPBACK


# --- Modelfile ---------------------------------------------------------------------------------

_INSTRUCTION_RE = re.compile(r"^\s*(FROM|SYSTEM|TEMPLATE|PARAMETER|ADAPTER|LICENSE|MESSAGE|REQUIRES)\b\s*(.*)$", re.I)


def parse_modelfile(text: str) -> list[tuple[str, str]]:
    """Instructions as (NAME, value) pairs, handling triple-quoted multi-line values."""
    result: list[tuple[str, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        match = _INSTRUCTION_RE.match(lines[i])
        i += 1
        if not match or lines[i - 1].lstrip().startswith("#"):
            continue
        name, value = match.group(1).upper(), match.group(2)
        if value.startswith('"""'):
            body = value[3:]
            if '"""' in body:
                value = body[: body.index('"""')]
            else:
                parts = [body]
                while i < len(lines) and '"""' not in lines[i]:
                    parts.append(lines[i])
                    i += 1
                if i < len(lines):
                    parts.append(lines[i][: lines[i].index('"""')])
                    i += 1
                value = "\n".join(parts)
        elif len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        result.append((name, value.strip()))
    return result


def modelfile_surface(path: Path, root: Path) -> Surface | None:
    instructions = parse_modelfile(read_text(path))
    if not any(name == "FROM" for name, _ in instructions):
        return None
    fields: dict[str, Any] = {}
    params: dict[str, list[str]] = {}
    messages, adapters = [], []
    for name, value in instructions:
        if name == "FROM":
            fields["from"] = value
        elif name == "SYSTEM":
            fields["prompt"] = text_value(value)
        elif name == "TEMPLATE":
            fields["template"] = text_value(value)
        elif name == "PARAMETER":
            key, _, val = value.partition(" ")
            params.setdefault(key.strip(), []).append(val.strip())
        elif name == "ADAPTER":
            adapters.append(value)
        elif name == "MESSAGE":
            messages.append(value)
        elif name == "LICENSE":
            fields["license"] = secret_hash(value)
        elif name == "REQUIRES":
            fields["requires"] = value
    for key, values in params.items():
        fields[f"params.{key}"] = values if len(values) > 1 else values[0]
    if adapters:
        fields["adapters"] = adapters
    if messages:
        fields["messages"] = canonical_json(messages)
    source = rel(path, root)
    return Surface(f"ollama-modelfile:{source}", "ollama.modelfile", source, fields, f"Ollama Modelfile '{source}'")
