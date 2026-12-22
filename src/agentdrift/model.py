"""Core data types: surfaces (things an agent is made of), findings, severities."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | "Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError as exc:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from exc

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name.lower()


# Field values are kept deliberately simple so they diff cleanly and serialise to JSON:
#   - list[str]  -> treated as an unordered set (tools, permission rules, hosts ...)
#   - str/int/bool/None -> scalar; long strings in TEXT_FIELDS get a unified diff
FieldValue = Any


@dataclass
class Surface:
    """One approvable unit: a subagent, a settings file, an MCP server, a managed agent ..."""

    id: str
    kind: str
    source: str
    fields: dict[str, FieldValue] = field(default_factory=dict)
    label: str = ""

    def __post_init__(self) -> None:
        normalised: dict[str, FieldValue] = {}
        for key, value in self.fields.items():
            if isinstance(value, (list, tuple, set, frozenset)):
                value = sorted({str(v) for v in value})
            normalised[key] = value
        self.fields = dict(sorted(normalised.items()))
        if not self.label:
            self.label = self.id

    def fingerprint(self) -> str:
        return fingerprint(self.fields)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "source": self.source, "label": self.label, "fields": self.fields}

    @classmethod
    def from_dict(cls, surface_id: str, data: dict[str, Any]) -> "Surface":
        return cls(
            id=surface_id,
            kind=data["kind"],
            source=data.get("source", ""),
            fields=dict(data.get("fields", {})),
            label=data.get("label", ""),
        )


@dataclass
class Finding:
    severity: Severity
    surface_id: str
    kind: str
    source: str
    change: str  # surface_added | surface_removed | item_added | item_removed | field_added | field_removed | changed | unverified
    message: str
    field: str = ""
    item: str | None = None
    before: Any = None
    after: Any = None
    diff: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = str(self.severity)
        return {k: v for k, v in data.items() if v is not None and v != ""}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def fingerprint(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def secret_hash(value: Any) -> str:
    """Hash a possibly-secret value so the baseline never stores it in clear text.

    Pure references such as ``${GITHUB_TOKEN}`` or ``$HOME`` are kept literally: they are
    not secrets, and showing them makes the diff readable.
    """
    text = "" if value is None else str(value)
    stripped = text.strip()
    if stripped.startswith("${") and stripped.endswith("}") and " " not in stripped:
        return stripped
    if stripped.startswith("$") and stripped[1:].replace("_", "").isalnum():
        return stripped
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
