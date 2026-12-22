"""Compare current surfaces against the approved baseline and grade each change by risk.

Rule of thumb: a change that *broadens* what an agent can do (new tool, new allow rule, removed
deny rule, looser permission mode/policy, new hook or server) is HIGH or CRITICAL; a change that
narrows it is LOW/INFO; a change to what the agent is *told* (prompts) is MEDIUM.
"""

from __future__ import annotations

import difflib
import fnmatch
import re
from dataclasses import dataclass
from typing import Any

from .collectors.managed_agents import POLICY_ORDER
from .model import Finding, Severity, Surface

S = Severity

BROAD_TOOLS = {
    "Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "WebFetch",
    # GitHub Copilot tool and tool-set names
    "runCommands", "runInTerminal", "editFiles", "execute", "edit", "terminal", "runTasks", "shell", "write",
}
BROAD_SPECS = {"", "*", ":*", "*:*", "**", "/**", "//**", "~/**", "./**"}
DANGEROUS_COMMANDS = {
    "sudo", "su", "rm", "curl", "wget", "sh", "bash", "zsh", "cmd", "pwsh", "powershell", "python", "python3",
    "node", "npx", "bunx", "deno", "ruby", "perl", "eval", "exec", "chmod", "chown", "ssh", "scp", "rsync", "dd",
    "docker", "kubectl", "terraform", "az", "aws", "gcloud", "git push", "env", "xargs", "Invoke-Expression", "iex",
    "docker run", "docker exec", "kubectl exec", "kubectl apply", "kubectl delete", "terraform apply",
    "terraform destroy", "git reset", "git clean", "npm publish", "pip install", "npm install", "Remove-Item",
}
DANGEROUS_LOWER = {c.lower() for c in DANGEROUS_COMMANDS}
PERMISSIVE_MODES = {"bypassPermissions": S.CRITICAL, "dontAsk": S.HIGH, "acceptEdits": S.HIGH, "auto": S.HIGH}
TEXT_FIELD_RE = re.compile(r"(^|\.)(prompt|description|description_for_model|instructions|template)$")
BROAD_URL_PATTERNS = {"*", "**", "**/*", "*://*", "http://*", "https://*", "http://**", "https://**"}
_REGEX_RE = re.compile(r"^/(.*)/([a-z]*)$", re.S)


def is_broad_command_pattern(pattern: str) -> bool:
    """VS Code `chat.tools.terminal.autoApprove` key: a command prefix ("rm") or a /regex/.

    Broad = it auto-approves arbitrary code: a match-anything regex, or an interpreter /
    destructive command with nothing but flags pinned down.
    """
    p = pattern.strip()
    if p in {"", "*"}:
        return True
    regex = _REGEX_RE.match(p)
    if regex:
        body = regex.group(1).lstrip("^").strip()
        if not body or body.startswith((".", "\\S", "\\w", "\\s", "[")):
            return True
        if body.endswith("$") and not body.endswith("\\$") and not _has_wildcard(body[:-1]):
            return False  # anchored at both ends with no wildcard: exactly one command line
        group = re.match(r"\((?:\?:)?([^)]*)\)", body)
        candidates = group.group(1).split("|") if group else [re.split(r"[\s\\($|]", body, maxsplit=1)[0]]
        return any(c.strip().lower() in DANGEROUS_LOWER for c in candidates)
    words = p.split()
    if " ".join(words).lower() in DANGEROUS_LOWER:
        return True
    return words[0].lower() in DANGEROUS_LOWER and all(w.startswith("-") for w in words[1:])


def _has_wildcard(regex_body: str) -> bool:
    """Any unescaped metacharacter that lets the pattern match more than one literal string."""
    i = 0
    while i < len(regex_body):
        ch = regex_body[i]
        if ch == "\\":
            if i + 1 < len(regex_body) and regex_body[i + 1] in "SsWwDdbB":
                return True
            i += 2
            continue
        if ch in ".*+?[{|":
            return True
        i += 1
    return False


_RULE_RE = re.compile(r"^([\w-]+)(?:\((.*)\))?$", re.S)


def is_broad_rule(rule: str) -> bool:
    """True for permission/tool rules that grant (nearly) unrestricted power."""
    s = rule.strip()
    if s in {"*", "mcp__*"}:
        return True
    match = _RULE_RE.match(s)
    if not match:
        return False
    tool, spec = match.group(1), match.group(2)
    if spec is None:
        return tool in BROAD_TOOLS
    spec = spec.strip()
    if spec in BROAD_SPECS:
        return True
    if tool in {"Bash", "PowerShell"}:
        if "*" not in spec:
            return False  # an exact command only ever allows that one command
        prefix = spec.split("*", 1)[0].strip().rstrip(":").strip()
        if not prefix:
            return True
        words = prefix.split()
        if " ".join(words) in DANGEROUS_COMMANDS:
            return True
        # `curl:*`, `rm -rf:*`, `python -c *`: a powerful command with nothing but flags pinned down.
        return words[0] in DANGEROUS_COMMANDS and all(w.startswith("-") for w in words[1:])
    return False


@dataclass
class Override:
    severity: Severity
    surface: str = "*"
    kind: str = "*"
    field: str = "*"
    change: str = "*"

    def matches(self, finding: Finding) -> bool:
        return (
            fnmatch.fnmatchcase(finding.surface_id, self.surface)
            and fnmatch.fnmatchcase(finding.kind, self.kind)
            and fnmatch.fnmatchcase(finding.field or "", self.field)
            and fnmatch.fnmatchcase(finding.change, self.change)
        )


def grade(kind: str, field: str, change: str, item: str | None, before: Any, after: Any) -> Severity:
    """Severity of one change. `change` is item_added | item_removed | changed | field_added | field_removed."""
    added = change in {"item_added", "field_added"}
    removed = change in {"item_removed", "field_removed"}

    # --- GitHub Copilot auto-approval (VS Code settings, Copilot CLI) ---------------------------
    if field == "autoapprove.all":
        return S.CRITICAL if after is True else S.LOW  # every tool call runs without asking
    if field.startswith("autoapprove.") and field.endswith("_denied"):
        return S.HIGH if removed else S.INFO
    if field == "autoapprove.terminal":
        if added:
            return S.CRITICAL if is_broad_command_pattern(item or "") else S.HIGH
        return S.INFO
    if field in {"autoapprove.urls", "autoapprove.edits"}:
        if added:
            return S.CRITICAL if (item or "").strip() in BROAD_URL_PATTERNS else S.HIGH
        return S.INFO
    if field.startswith("autoapprove.eligible."):
        return S.HIGH if after is True and before is False else S.LOW
    if field.startswith("permissions.allow."):
        return S.HIGH if added else S.INFO
    if field.startswith("permissions.deny."):
        return S.HIGH if removed else S.INFO
    if field == "trusted_folders":
        return S.MEDIUM if added else S.INFO
    if field.startswith("settings.chat.mcp."):
        return S.HIGH if after is True or (change == "item_added") else S.MEDIUM
    if field.startswith("locations."):
        return S.MEDIUM if added else S.INFO  # new folder of instructions / prompts / agents gets loaded
    if field.startswith("settings."):
        # Plain preferences (layout, fonts, suggestions) are noise; agent/tool behaviour is not.
        relevant = any(word in field.lower() for word in ("agent", "tool", "instruction", "prompt", "skill", "terminal", "approve"))
        return S.MEDIUM if relevant else S.LOW
    if kind == "copilot.setup_steps" and field.startswith("permissions."):
        return S.HIGH if str(after) in {"write", "write-all"} else S.LOW

    # --- Ollama -----------------------------------------------------------------------------------
    if kind in {"ollama.model", "ollama.modelfile"}:
        if field in {"weights", "adapters", "projector", "from"} or field.startswith("remote."):
            return S.LOW if removed else S.HIGH  # different model behind the same name / prompts leave the machine
        if field == "capabilities":
            return S.MEDIUM if added else S.LOW
        if field in {"template", "prompt", "messages"}:
            return S.MEDIUM
        if field == "license":
            return S.INFO
        return S.LOW
    if field == "exposure.host":
        from .collectors.ollama import is_exposed

        return S.CRITICAL if after is not None and is_exposed(str(after)) else S.LOW
    if field == "exposure.origins":
        return (S.HIGH if (item or "").strip() == "*" else S.MEDIUM) if added else S.INFO

    # --- Microsoft 365 Copilot declarative agents -------------------------------------------
    if kind == "m365.declarative_agent":
        if field.startswith("capability."):
            return S.HIGH if added else S.LOW if removed else S.MEDIUM  # wider sites, SharePoint scope, connectors
        if field.startswith("action."):
            if field.endswith((".description", ".description_for_model")):
                return S.HIGH  # read by the model when it decides what to call
            if field.endswith((".auth", ".spec_url", ".spec_file", ".file", ".type")):
                return S.LOW if removed else S.HIGH
            return S.MEDIUM
        if field == "conversation_starters":
            return S.INFO

    # --- tool grants -------------------------------------------------------------------------
    if field in {"tools", "allowed_tools"}:
        if kind == "mcp.live_tools":
            return S.HIGH if added else S.LOW
        if change == "item_added":
            if isinstance(before, list) and "*" in before:
                return S.INFO  # narrowing from "all tools" to an explicit list
            return S.CRITICAL if is_broad_rule(item or "") else S.HIGH
        return S.LOW
    if field in {"disallowed_tools", "permissions.deny", "mcp.disabledMcpjsonServers", "mcp.deniedMcpServers"}:
        return S.HIGH if removed else S.INFO
    if field == "permissions.allow" or field in {"mcp.enabledMcpjsonServers", "mcp.allowedMcpServers"}:
        if added:
            return S.CRITICAL if is_broad_rule(item or "") else S.HIGH
        return S.INFO
    if field == "permissions.ask":
        return S.MEDIUM if removed else S.INFO
    if field == "permissions.additionalDirectories":
        return S.MEDIUM if added else S.INFO
    if field in {"permissions.defaultMode", "permission_mode"}:
        return PERMISSIVE_MODES.get(str(after), S.LOW) if after is not None else S.LOW
    if field == "permissions.disableBypassPermissionsMode":
        return S.HIGH if before and not after else S.LOW
    if field == "mcp.enableAllProjectMcpServers":
        return S.HIGH if after is True else S.LOW

    # --- managed agents permission policies ---------------------------------------------------
    if field.startswith("policy."):
        if change != "changed":
            return S.INFO  # appears/disappears together with the tool, which is graded already
        old, new = POLICY_ORDER.get(str(before)), POLICY_ORDER.get(str(after))
        if old is None or new is None:
            return S.MEDIUM
        return S.HIGH if new > old else S.LOW

    # --- code that runs -----------------------------------------------------------------------
    if field == "hooks":
        return S.HIGH if added else S.MEDIUM  # removing a guard hook loosens control
    if field in {"disableAllHooks", "allowManagedHooksOnly", "allowManagedPermissionRulesOnly"}:
        return S.HIGH if (field == "disableAllHooks") == bool(after) else S.LOW
    if field.startswith("exec."):
        return S.LOW if removed else S.HIGH

    # --- MCP servers --------------------------------------------------------------------------
    leaf = field.rsplit(".", 1)[-1]
    if kind == "mcp.server" or field.startswith("mcp_servers."):
        if leaf in {"command", "args", "url", "transport", "cwd"}:
            return S.LOW if removed else S.HIGH
        if ".env." in f".{field}" or ".headers." in f".{field}":
            return S.LOW if removed else S.MEDIUM
    if kind == "mcp.live_tools":
        if field == "prompt" or field.endswith(".description") or field.endswith(".title"):
            return S.HIGH  # tool descriptions are instructions to the model (tool poisoning)
        if field == "server.version":
            return S.INFO
        return S.MEDIUM

    # --- managed agents environments / deployments --------------------------------------------
    if field.endswith("networking.type"):
        if str(after) == "unrestricted":
            return S.CRITICAL
        return S.LOW if str(before) == "unrestricted" else S.MEDIUM
    if field.endswith("allowed_hosts"):
        return S.HIGH if added else S.LOW
    if leaf.startswith("allow_"):
        return S.MEDIUM if after is True else S.LOW
    if leaf in {"vault_ids", "vaults"}:
        return S.HIGH if added else S.LOW
    if field.startswith("custom."):
        return S.MEDIUM
    if field.startswith("sandbox."):
        if leaf == "enabled":
            return S.HIGH if after is False or (removed and before is True) else S.LOW
        return S.MEDIUM

    # --- instructions & everything else -------------------------------------------------------
    if field == "env" or field.startswith("env."):
        return S.LOW if removed else S.MEDIUM
    if field == "skills":
        return S.MEDIUM if added else S.LOW
    if field == "prompt":
        return S.MEDIUM
    if field == "description":
        return S.LOW
    if field == "model" or field.startswith("model.") or field.startswith("toolset."):
        return S.LOW
    if field == "other.color":
        return S.INFO
    if field.startswith("files."):
        return S.MEDIUM
    if field.startswith("other."):
        return S.LOW
    if change in {"item_removed", "field_removed"}:
        return S.LOW
    return S.MEDIUM


def compare(
    baseline: dict[str, Surface],
    current: dict[str, Surface],
    unverified: dict[str, str] | None = None,
    overrides: list[Override] | None = None,
) -> list[Finding]:
    unverified = unverified or {}
    findings: list[Finding] = []
    for sid in sorted(set(baseline) | set(current) | set(unverified)):
        old, new = baseline.get(sid), current.get(sid)
        if new is None and sid in unverified:
            findings.append(
                Finding(
                    severity=S.MEDIUM if old else S.INFO,
                    surface_id=sid,
                    kind=old.kind if old else "mcp.live_tools",
                    source=old.source if old else "",
                    change="unverified",
                    message=f"{old.label if old else sid}: could not verify - {unverified[sid]}",
                )
            )
        elif old is None and new is not None:
            findings.append(_surface_added(new))
        elif new is None and old is not None:
            findings.append(
                Finding(S.LOW, sid, old.kind, old.source, "surface_removed", f"{old.label} was removed")
            )
        elif old is not None and new is not None and old.fields != new.fields:
            findings.extend(_compare_fields(old, new))
    if overrides:
        for finding in findings:
            for override in overrides:
                if override.matches(finding):
                    finding.severity = override.severity
                    break
    findings.sort(key=lambda f: (-int(f.severity), f.surface_id, f.field, f.item or ""))
    return findings


def _surface_added(new: Surface) -> Finding:
    empty = Surface(id=new.id, kind=new.kind, source=new.source, fields={}, label=new.label)
    inner = _compare_fields(empty, new)
    base = S.MEDIUM if new.kind in {"claude_code.memory", "mcp.live_tools", "copilot.instructions", "ollama.model"} else S.HIGH
    severity = max([base, *(f.severity for f in inner if f.severity >= S.CRITICAL)])
    highlights = [f for f in sorted(inner, key=lambda f: -int(f.severity)) if f.severity >= S.HIGH][:4]
    message = f"new {new.label} is not in the approved baseline"
    if highlights:
        message += " - includes: " + "; ".join(_short(f) for f in highlights)
    return Finding(severity, new.id, new.kind, new.source, "surface_added", message, after=new.fields)


def _short(finding: Finding) -> str:
    if finding.item is not None:
        return f"{_noun(finding.field)} `{_clip(finding.item, 60)}`"
    return f"{finding.field} = `{_clip(finding.after, 60)}`"


def _compare_fields(old: Surface, new: Surface) -> list[Finding]:
    findings: list[Finding] = []
    for name in sorted(set(old.fields) | set(new.fields)):
        before, after = old.fields.get(name), new.fields.get(name)
        if before == after:
            continue
        if isinstance(before, list) or isinstance(after, list):
            before_list = before if isinstance(before, list) else ([] if before is None else [str(before)])
            after_list = after if isinstance(after, list) else ([] if after is None else [str(after)])
            for item in sorted(set(after_list) - set(before_list)):
                findings.append(_finding(new, name, "item_added", item, before_list, after_list))
            if "*" in after_list:
                continue  # "inherits all tools" still includes everything that was listed before
            for item in sorted(set(before_list) - set(after_list)):
                findings.append(_finding(new, name, "item_removed", item, before_list, after_list))
            continue
        change = "field_added" if before is None else "field_removed" if after is None else "changed"
        if name.startswith("policy.") and change != "changed":
            continue  # reported as part of the tool being added or removed
        findings.append(_finding(new, name, change, None, before, after))
    return findings


def _finding(surface: Surface, field: str, change: str, item: str | None, before: Any, after: Any) -> Finding:
    severity = grade(surface.kind, field, change, item, before, after)
    diff = None
    if TEXT_FIELD_RE.search(field) and (isinstance(before, str) or isinstance(after, str)):
        diff = _text_diff(before or "", after or "")
    return Finding(
        severity=severity,
        surface_id=surface.id,
        kind=surface.kind,
        source=surface.source,
        change=change,
        field=field,
        item=item,
        before=None if item is not None else before,
        after=None if item is not None else after,
        diff=diff,
        message=_message(surface, field, change, item, before, after, diff),
    )


NOUNS = {
    "tools": "tool",
    "allowed_tools": "allowed tool",
    "disallowed_tools": "disallowed tool",
    "permissions.allow": "allow rule",
    "permissions.deny": "deny rule",
    "permissions.ask": "ask rule",
    "permissions.additionalDirectories": "extra directory",
    "hooks": "hook",
    "skills": "skill",
    "exec.inline_bash": "inline shell command",
    "mcp.enabledMcpjsonServers": "enabled MCP server",
    "mcp.disabledMcpjsonServers": "disabled MCP server",
    "autoapprove.terminal": "auto-approved command",
    "autoapprove.terminal_denied": "never-approve command",
    "autoapprove.urls": "auto-approved URL",
    "autoapprove.urls_denied": "never-approve URL",
    "autoapprove.edits": "auto-approved edit path",
    "autoapprove.edits_denied": "never-approve edit path",
    "trusted_folders": "trusted folder",
    "exposure.origins": "allowed browser origin",
    "capabilities": "capability",
    "conversation_starters": "conversation starter",
    "apply_to": "applyTo pattern",
    "handoffs": "handoff",
    "exec.steps": "setup step",
    "weights": "weights layer",
    "adapters": "adapter",
}


def _noun(field: str) -> str:
    return NOUNS.get(field, field.rsplit(".", 1)[-1].replace("_", " ") + " entry" if "." in field else field)


def _message(surface: Surface, field: str, change: str, item: str | None, before: Any, after: Any, diff: str | None) -> str:
    label = surface.label
    if field in {"tools"} and item == "*":
        if change == "item_added":
            return f"{label} now inherits ALL tools (its explicit tool list was removed)"
        return f"{label} no longer inherits all tools"
    if change == "item_added":
        policy = surface.fields.get(f"policy.{item}") if field == "tools" else None
        suffix = f" (permission policy: {policy})" if policy else ""
        return f"{label} gained {_noun(field)} `{_clip(item)}`{suffix}"
    if change == "item_removed":
        return f"{label} lost {_noun(field)} `{_clip(item)}`"
    if diff is not None:
        added = sum(1 for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++"))
        removed = sum(1 for line in diff.splitlines() if line.startswith("-") and not line.startswith("---"))
        verb = {"field_added": "added", "field_removed": "removed"}.get(change, "changed")
        return f"{label}: {field} {verb} (+{added}/-{removed} lines)"
    if change == "field_added":
        return f"{label}: {field} set to `{_clip(after)}`"
    if change == "field_removed":
        return f"{label}: {field} removed (was `{_clip(before)}`)"
    return f"{label}: {field} changed `{_clip(before)}` -> `{_clip(after)}`"


def _clip(value: Any, limit: int = 100) -> str:
    text = str(value).replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _text_diff(before: str, after: str) -> str:
    lines = difflib.unified_diff(
        before.splitlines(), after.splitlines(), fromfile="approved", tofile="current", lineterm="", n=2
    )
    return "\n".join(lines)
