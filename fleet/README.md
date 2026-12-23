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

**Organisations, one app, one sign-in.** The hub holds organisations and their people, each kept apart from the others. Everyone uses the same app, `agentdrift serve`, and signs in with their **work email and a password**; their **group** decides what they get:

- **User:** this machine's view. Review changes, then approve or reject them next to the files.
- **Admin:** the fleet view, fetched from this hub through the local app, plus People & access (admins and users), machine tokens, the admin log and the app's **Settings**.
- **Owner:** everything an admin can do, plus the **owner list** and the organisation itself.

The hub address is one of those settings: owners and admins set it in the app, and people in the user group never type or change it. The hub also serves the same app at its own address; there, a user sees only the machines they own.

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

## The organisation and its groups

One hub holds many organisations. Anyone can create one from the sign-in screen (**Create an organisation**, next to **Sign in**); whoever creates it becomes its first **owner**. Each organisation has its own people, machine tokens, machines and admin log, and every change, decision and denial belongs to the organisation of the machine it came from: nobody sees or acts on another organisation's data (enforced in the queries, not just the UI). An email address belongs to one organisation.

| Group | For | Sees | Can do |
|---|---|---|---|
| **owner** | whoever runs agentdrift for the organisation | the whole fleet | everything an admin can, plus add, change or remove **owners**, and rename the organisation |
| **admin** | the platform or security team | the whole fleet, **People & access**, the **Admin log**, **Settings** | add and manage admins and users, reset passwords, disable accounts, machine tokens and owners, the app's hub address |
| **user** | each developer | in the app: their own machine; on the hub: only the machines they **own** | review and decide on their own machine |
| worker (a token) | the reporter on each machine | — | send reports |

- **Creating an organisation:** on any sign-in screen (the hub's, or the app's), choose **Create an organisation**, then enter its name and your own account. You are its owner and land on People & access to add admins and users. From the command line: `agentdrift-fleet hub org create --name Acme --owner olive@acme.com` (prints a one-time password); `hub org list` lists them. Running the hub with `--no-signup` turns sign-up off, so only the command line creates organisations. Sign-ups are limited to 5 an hour per address.
- **A machine belongs to one organisation:** the one whose machine token it reported with first; a token from another organisation is refused. The app on a machine remembers the organisation that connected it, and only that organisation's owners and admins can change its settings. Someone who creates their own organisation from that machine's sign-in screen gets their own (empty) organisation, not the machine.
- **Adding people:** owners and admins add people on People & access (or `hub account create --email jane@acme.com --group user --name "Jane Doe"`). Each new account, and each password reset, gets a **one-time password** shown once; the person chooses their own at the first sign-in.
- **Usernames are work emails.** Each person signs in with their email address; it is also what links a user to the machines they own.
- **Passwords:** at least 12 characters, not containing the email name, stored as salted scrypt hashes. Five wrong attempts lock the account for 15 minutes. Resetting or disabling an account ends its sessions. There is always at least one owner, and nobody can disable themselves.
- **How ownership works:** a machine belongs to the email on the worker token an admin issued for it. A user-group member signed in with that email sees it on the hub. Admins can reassign a machine on People & access. A report can't change its own machine's owner.
- **Scoping is enforced in the database queries,** not just in the UI. A user who asks for another person's machine or change gets 404.
- **Every action is recorded** in the append-only admin log: the organisation's creation and renaming, accounts created, reset, regrouped, disabled or enabled, tokens created or revoked, owners changed.
- **Personal tokens from earlier versions** (`user`, `auditor`, `admin`) still sign in until revoked; People & access lists them separately.

## Audit trail integrity

- **Append-only.** Change events, decisions, denials and reports reject `UPDATE`, `DELETE` and, on PostgreSQL, `TRUNCATE`, using database triggers.
- **Hash-chained.** Every change event stores the SHA-256 of its content and of the previous event's hash. `agentdrift-fleet hub verify`, or the UI's **Integrity** page, recomputes the chain and reports the first broken link. That catches an edited row, a removed row, and events cut from the end.
- **Anchor the head.** Someone with database-owner rights could disable the triggers and rebuild the whole chain. Record the head hash shown on the Integrity page somewhere they can't change, such as a ticket, a signed tag or a write-once log, and compare it later.

## Quick start (local trial)

```powershell
pip install -e . -e ./fleet               # from the repository root
$env:AGENTDRIFT_HUB_DB = "sqlite:///$HOME/agentdrift-hub.db"   # or postgresql://user@host/agentdrift
agentdrift-fleet hub serve                                       # http://127.0.0.1:8780
# open http://127.0.0.1:8780 and choose Create an organisation (you are its owner),
# then on People & access add admins and users, and a machine token for each machine

# on each machine (prompts for the worker token, stores it owner-only)
agentdrift-fleet worker enroll --hub http://127.0.0.1:8780 --root C:\Code --agent-logs
agentdrift-fleet worker run --once
agentdrift-fleet worker schedule --apply                         # Windows Task Scheduler, every 15 min

# then open the app on that machine (agentdrift serve) once as an owner or admin and connect it
# to the hub; from then on everyone there signs in with their username and password
```

`agentdrift-fleet worker preview` prints exactly what the next report would send, without sending it.

## Production

- **Database:** PostgreSQL. The hub uses `psycopg` 3 (`pip install "agentdrift-fleet[postgres]"`) or `psycopg2` if that's what is installed. Give the hub's database role `INSERT` and `SELECT` on the audit tables. It never needs `UPDATE` or `DELETE` there; `current_state`, `machines`, `tokens` and `chain_head` do need updates.
- **Run it:** use [deploy/Dockerfile](deploy/Dockerfile) or [deploy/docker-compose.yml](deploy/docker-compose.yml). Terminate TLS in front of it with a reverse proxy or platform ingress (for example Azure Container Apps), and start it with `--secure-cookies`.
- **Azure Container Apps:** run the image with external ingress, target port 8780, and the hub database in `AGENTDRIFT_HUB_DB` (a secret). The image already offers the desktop agent download. Also set `AGENTDRIFT_HUB_TRUST_PROXY=1` (or pass `--trust-proxy`): every request then arrives from the ingress, so the hub reads the visitor's address from the entry the ingress adds to `X-Forwarded-For`, which keeps the sign-up limit per visitor. Only turn this on where every request passes through that proxy. The hub's address is then `https://<app>.<environment>.<region>.azurecontainerapps.io` (or your custom domain). Owners and admins enter it once in the app's **Settings** or when they connect a machine, and users never see or change it.
- **Sign-in:**
  - **Username and password** (default `--auth token`): accounts in the owner, admin and user groups, as above. A session cookie follows: HttpOnly, SameSite=Strict, 12 hours, Secure with `--secure-cookies`. The local app only sends passwords to a hub over HTTPS (plain HTTP is accepted for a hub on the same machine).
  - **Single sign-on:** `--auth proxy --admins a@x.com,b@x.com --auditors c@x.com` behind something that authenticates people and sets an identity header, for example Azure App Service / Container Apps authentication with `X-MS-CLIENT-PRINCIPAL-NAME`. Listed emails get admin or auditor; everyone else is a user who sees their own machines. Only do this where the proxy strips that header from incoming requests.
- **Workers:**
  - **One token per machine.** A worker token is bound to the first machine that uses it, so a leaked token can't report on behalf of other machines.
  - **Revoking:** `agentdrift-fleet hub token revoke --name <id>`.
  - **Rollout:** [deploy/install-worker.ps1](deploy/install-worker.ps1) enrolls a machine and schedules the worker.
- **The desktop agent download:** start the hub with `--downloads DIR` (env `AGENTDRIFT_HUB_DOWNLOADS`), a folder holding the agentdrift wheel (`pip wheel --no-deps -w DIR .` from the repository root; the [Dockerfile](deploy/Dockerfile) already does this). The landing page then offers **Download for Windows**. The installer it serves, `/download/agentdrift-setup.ps1`, has the hub's address built in: the one it was asked on, `https` behind `--secure-cookies` or a trusted ingress, or `--public-url` (env `AGENTDRIFT_HUB_PUBLIC_URL`) when that differs. Only the agentdrift wheel and the installer are served from that folder. See [the desktop agent](../README.md#desktop-agent).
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
