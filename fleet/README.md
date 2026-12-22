# agentdrift fleet — organisation-wide agent audit

`agentdrift` on its own guards one repository or one workstation. **agentdrift fleet** watches every machine in an organisation and answers the auditor's question: *what changed in our AI agents' configuration, where, when, and what happened around it?*

```
 developer machines / CI runners                      central
 ┌──────────────────────────────┐   HTTPS + token   ┌──────────────────────────────┐
 │ agentdrift-fleet worker      │ ────────────────▶ │ agentdrift-fleet hub         │
 │  every 15 min (sched. task)  │   gzip JSON,      │  PostgreSQL, append-only     │
 │  · machine config            │   only new        │  · change events (graded)    │
 │    (Claude Code, Copilot,    │   content         │  · hash-chained audit trail  │
 │     Ollama, MCP, M365 …)     │                   │  · decisions, denials        │
 │  · every repo under --root   │ ◀──── missing ─── │  · read-only audit UI        │
 │  · agent denials (opt-in)    │   fingerprints    │    (viewer sign-in)          │
 └──────────────────────────────┘                   └──────────────────────────────┘
```

One app serves everyone, and **what you see depends on your role**. Developers open it from the Start menu as a desktop app and see their own machines. Auditors and admins see the whole fleet.

The hub **audits; it does not approve**. Approvals stay where they are today: in each repository's `.agentdrift/` baseline, reviewed through git and CODEOWNERS. The hub shows those approvals and rejections next to everything else.

## What the hub records

| Record | Source | Notes |
|---|---|---|
| **Change events** | every surface the worker reports | `added`, `modified`, `removed` or `first_seen` (a machine's first report). Each is graded with the same rules as `agentdrift check` and carries the window in which it happened: after the previous report, at or before this one. |
| **Versions** | full content of each configuration state | Stored once per fingerprint (content-addressed). Values from `env` and `headers` are already hashed by the collectors. The hub checks that the content matches its fingerprint. |
| **Current state** | the latest report per machine | Includes each surface's broadest grant and whether it still matches its repo's approved baseline. |
| **Decisions** | each repo's `.agentdrift/approvals.jsonl` | Approvals and rejections, who made them and whether they were signed. |
| **Agent denials** | Claude Code and Copilot session logs (`--agent-logs`) | Tool, redacted preview of up to 160 characters, reason, time and project. Never conversation text. |
| **Reports** | every ingest | When each machine reported, and how much. |

## Roles

| Role | For | Sees | Can do |
|---|---|---|---|
| **user** | each developer | only the machines they **own** | read |
| **auditor** | security or compliance | the whole fleet, including the Integrity page | read |
| **admin** | the platform team | the whole fleet, plus **People & access** and the **Admin log** | issue and revoke tokens, set machine owners |
| worker | the reporter on each machine | — | send reports |

- **How ownership works:** a machine belongs to the email on the worker token an admin issued for it. Admins can reassign a machine on the People & access page. A report can't change its own machine's owner.
- **Scoping is enforced in the database queries,** not just in the UI. A user who asks for another person's machine or change gets 404.
- **Every admin action is recorded:** creating a token, revoking one, or changing an owner. The admin log is append-only.

## Desktop app (for developers)

```powershell
agentdrift-fleet desktop install     # Start menu + desktop shortcut "agentdrift" (Windows, current user)
agentdrift-fleet open                # what the shortcut runs
```

- **Sign-in is automatic.** The shortcut asks the hub for a sign-in code, proving who the person is with the machine's enrolled worker token, and opens the hub in an Edge or Chrome app window (its own window and taskbar icon, no tabs). Nobody handles a personal token.
- **The code is limited.** It works once and expires after 60 seconds, and the session it starts is a **user** session limited to the machines that person owns.
- **Owner required.** A machine needs an owner (a worker token issued with `--email`, or set by an admin) before desktop sign-in works.

## Audit trail integrity

- **Append-only.** Change events, decisions, denials and reports reject `UPDATE`, `DELETE` and, on PostgreSQL, `TRUNCATE`, using database triggers.
- **Hash-chained.** Every change event stores the SHA-256 of its content and of the previous event's hash. `agentdrift-fleet hub verify`, or the UI's **Integrity** page, recomputes the chain and reports the first broken link. That catches an edited row, a removed row, and events cut from the end.
- **Anchor the head.** Someone with database-owner rights could disable the triggers and rebuild the whole chain. Record the head hash shown on the Integrity page somewhere they can't change, such as a ticket, a signed tag or a write-once log, and compare it later.

## Quick start (local trial)

```powershell
pip install -e . -e ./fleet               # from the repository root
$env:AGENTDRIFT_HUB_DB = "sqlite:///$HOME/agentdrift-hub.db"   # or postgresql://user@host/agentdrift
agentdrift-fleet hub token create --name "Ada Admin" --role admin --email ada@example.com   # sign-in token for the UI
agentdrift-fleet hub token create --name $env:COMPUTERNAME --role worker --email dev@example.com   # dev@ owns this machine
agentdrift-fleet hub serve                                       # http://127.0.0.1:8780

# on each machine (prompts for the worker token, stores it owner-only)
agentdrift-fleet worker enroll --hub http://127.0.0.1:8780 --root C:\Code --agent-logs
agentdrift-fleet worker run --once
agentdrift-fleet worker schedule --apply                         # Windows Task Scheduler, every 15 min
agentdrift-fleet desktop install                                 # Start-menu app for the machine's owner
```

`agentdrift-fleet worker preview` prints exactly what the next report would send, without sending it.

## Production

- **Database:** PostgreSQL. The hub uses `psycopg` 3 (`pip install "agentdrift-fleet[postgres]"`) or `psycopg2` if that's what is installed. Give the hub's database role `INSERT` and `SELECT` on the audit tables. It never needs `UPDATE` or `DELETE` there; `current_state`, `machines`, `tokens` and `chain_head` do need updates.
- **Run it:** use [deploy/Dockerfile](deploy/Dockerfile) or [deploy/docker-compose.yml](deploy/docker-compose.yml). Terminate TLS in front of it with a reverse proxy or platform ingress (for example Azure Container Apps), and start it with `--secure-cookies`.
- **Sign-in:**
  - **Developers:** the desktop app, using a one-time code proven by their machine's worker token.
  - **Personal tokens** (default `--auth token`): `user`, `auditor` and `admin` tokens give a session cookie that is HttpOnly, SameSite=Strict and lasts 12 hours. Admins create tokens on the People & access page, or with `hub token create`.
  - **Single sign-on:** `--auth proxy --admins a@x.com,b@x.com --auditors c@x.com` behind something that authenticates people and sets an identity header, for example Azure App Service / Container Apps authentication with `X-MS-CLIENT-PRINCIPAL-NAME`. Listed emails get admin or auditor; everyone else is a user who sees their own machines. Only do this where the proxy strips that header from incoming requests.
- **Workers:**
  - **One token per machine.** A worker token is bound to the first machine that uses it, so a leaked token can't report on behalf of other machines.
  - **Revoking:** `agentdrift-fleet hub token revoke --name <id>`.
  - **Rollout:** [deploy/install-worker.ps1](deploy/install-worker.ps1) enrolls a machine and schedules the worker.
- **Bandwidth:** after the first report, a worker sends only fingerprints plus the content of versions the hub hasn't seen. Unchanged machines send a few kilobytes. If the hub is unreachable, reports wait in `~/.agentdrift-worker/outbox` and are delivered oldest first, so the timeline has no gaps.

## Audit UI

- **Overview:** machines reporting, high-risk changes, configuration that grants broad power right now, agent denials, repo surfaces that drifted from their baseline, and changes per day by severity.
- **Timeline:** every change across the fleet. Filter by period, severity, change type, ecosystem, machine or text.
- **Change detail**, the "where did it go wrong" view:
  - the exact window the change happened in, the findings and the diff;
  - the configuration before and after;
  - tool calls denied on that machine within two hours;
  - decisions about the surface, the surface's history, and other machines running the same configuration.
- **Machines:** each machine's current agent configuration, its changes and its denials.
- **Agent denials, Decisions, Integrity.**

## Tests

```powershell
cd fleet
python -m pytest                                   # SQLite
$env:AGENTDRIFT_TEST_PG = "postgresql://postgres@127.0.0.1:5432/postgres"
python -m pytest                                   # SQLite and PostgreSQL (each test in its own schema)
```

## License

AGPL-3.0-or-later, like agentdrift. See [../LICENSE](../LICENSE).
