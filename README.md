# msx

**An endpoint & identity operations agent for Microsoft 365** — "the Intune admin's
agent." Cross-product scenarios (Intune × Entra × Defender × Windows Update for
Business) on public Microsoft Graph and Defender for Endpoint APIs with
customer-consented delegated auth, every call grounded in a documented Microsoft Learn
page.

msx works only on the Microsoft tenant its deployment is connected to: every screen and
every MCP tool takes its users, devices, CVEs and quality updates from that tenant. The
CLI has no tenant commands.

This repo holds the diagnosis chassis, the read-only wedge, the write-bearing
scenarios' verbs and plan lifecycle, the portal that operates them, the worker, and the
MCP server.

## Where it runs

Hosted, msx runs behind a sign-in reverse proxy (for example oauth2-proxy) with
`MSX_AUTH_PROVIDER=proxy`. A person signs in at the proxy, then signs in to Microsoft;
from then on msx acts on the tenant as that person, with the role the tenant's Entra
app roles give them. msx acts on a tenant only when the deployment is behind that
sign-in proxy, has a valid Entra app registration, and the acting person holds a
current Microsoft sign-in in that tenant. A deployment without a Microsoft
connection (a laptop, or a server without the proxy or the app registration) has no
tenant: its tenant screens say so, and its tenant routes and MCP tools refuse and name
what's missing. Deployment, roles and the app registration:
[`docs/hosting.md`](docs/hosting.md).

## The web portal (the product surface)

```bash
uv sync
uv run msx serve        # → http://127.0.0.1:8700
```

A FastAPI backend over the agent plus the served operator UI. Its sidebar has three
groups (`frontend/src/shell/AppShell.tsx`):

- **Needs you** — plans awaiting approval, plans whose verification failed, and
  standing grants about to expire.
- **Scenarios**
  - **Diagnose access** — pick a user from the tenant and get the causal "why
    blocked" answer with the full receipt chain (cause and ruled-out findings, each
    linking its Learn source). When the diagnosis names a device, **Rescue →** builds
    a compliance-rescue plan.
  - **Vulnerability remediation** — pick a CVE Defender found on the tenant's devices,
    the quality update to expedite, the days before a forced restart, and the
    judgment (rules or Jev), then **Assess & plan**. The plan opens as its own record.
    The CVE list is a background job the page follows, saying how long it has run;
    once read, it says when and what the read cost, and **Read again** reads it anew.
  - **Fix packs** — choose a managed device and the curated fix pack for what you
    observed, or let Jev map the symptom to one. The dry run shows every Graph payload
    before approval.
  - **Notifications** — choose where msx sends notifications (a Teams Workflows
    webhook or a webhook), and see what it sent, where, and what
    answered.
  - **Provisioning** — Windows Autopilot deployments newest first, and why one failed.
  - **Leaver assurance** — re-reads an offboarded user's account, sessions, sign-ins,
    groups, app assignments, licenses and managed devices against the offboard time.
  - **Fleet brief** — a posture brief (drift, exposure, software, access failures), or
    the net change against a saved snapshot. Both run as background jobs the page
    follows to the end.
  - **Expiry watchdog** — the Apple enrollment certificates and tokens by expiry, each
    with its receipt and a renewal runbook; renewal stays a human action.
  - **Patch exposure** — exposure to a CVE or a Defender recommendation, with run
    history, the delta from the prior run, and the device cohorts behind it. Its CVE
    targets are the same CVE list job as Vulnerability remediation's.
- **Records** — **Plans** (every plan; each opens its record with approval,
  execution, verification, gates, receipts and history), **Schedules**, **Standing
  grants**, **Gates** (scenario policies, replay, and drafting a policy from text),
  **Outbox**, **Catalog** (every typed scenario, live or planned, from `/api/catalog`)
  and **Microsoft connections**.

The web tier is a thin adapter: its endpoints call the same playbooks, plan artifact
and execution coordinator the MCP tools do, and the artifact's guarded lifecycle can't be bypassed over
HTTP (execute-before-approve returns `409`).
Architecture + API surface: [`docs/portal-architecture.md`](docs/portal-architecture.md).
Plans, approvals, grants and receipts persist in Postgres when `DATABASE_URL` is set,
and otherwise under the XDG state root (`~/.local/state/msx-agent/` when `XDG_STATE_HOME` is unset) on
a laptop.

### Served React front end

The React 19 + TypeScript application in `frontend/` is the sole portal UI.
`make ui-build` writes its production bundle into
`src/msx_agent/portal/web_dist/`; the Python wheel includes that bundle and
`uv run msx serve` serves it directly. `MSX_UI=react` remains accepted for
compatibility, while every other `MSX_UI` value fails closed.

For local front-end development, start the API and Vite dev server in separate
terminals; Vite proxies same-origin `/api` requests to `127.0.0.1:8700`:

```bash
uv run msx serve
cd frontend
npm install
npm run dev             # → http://127.0.0.1:5173
```

Build the served UI with `make ui-build`. `make check` runs the dependency license
audit, TypeScript, ESLint, Vitest, the UI build, Ruff (lint and format), a wheel build,
pytest, and a smoke test of the portal served from the installed wheel.
The manual disposition for automated development-dependency license findings is
recorded in [`frontend/DEPENDENCY_LICENSE_REVIEW.md`](frontend/DEPENDENCY_LICENSE_REVIEW.md).

## Scenarios

Every scenario runs in the portal against the deployment's connected tenant. Where
there is no tenant, msx refuses and names what's missing. The MCP tools
([`docs/mcp-surface.md`](docs/mcp-surface.md)) have no Microsoft sign-in until the
MCP's Entra on-behalf-of seam lands, so today every tool that reads or changes the
tenant refuses; agents can read plans, runs, standing grants and schedules, and ask for
a plan's approval link.

The `msx` command runs the service rather than the scenarios: `msx serve` (the
portal), `msx worker`, `msx mcp`, `msx paths`, and `msx gates show|validate`.
Setup (once): [`uv`](https://docs.astral.sh/uv/) is the only prerequisite, then `uv sync`.

### The wedge: "Why is this user blocked?"

Read-only access diagnosis across four silos — sign-in log (with
`appliedConditionalAccessPolicies`) × Intune device compliance × Identity
Protection risk × licensing — intersected into a **causal answer with receipts**:

Pick a user from the tenant on the **Diagnose** page. The verdict names the Conditional Access policy that blocked the user and the
device or condition behind it, lists explicit **RULED OUT** findings (for example
identity risk and licensing), and puts a receipt under every claim — the exact API
call, the evidence excerpt, and the Microsoft Learn page documenting that
surface.

### The flagship: vulnerability remediation verb chain

The four founding verbs — `identify_impacted_devices`, `create_entra_group`,
`create_expedited_deployment`, `set_deployment_audience` — composed into the
expedite playbook, wrapped in the plan-artifact lifecycle:

On the **Vulnerability remediation** page, pick one of the CVEs Defender found on the
tenant's devices. msx offers the expeditable release that carries the fixing KB
Defender names (or, when it can't confirm one, every expeditable security release for
you to pick), and Intune's range of days before a forced restart, which you choose.
When no Windows quality update fixes the CVE (Defender names no fixing KB), msx offers
no release, refuses an expedite, and names the software to update instead.

The plan evaluates the scenario policy (below) against the CVE's severity, exploit
evidence and exposed devices, and decides **expedite**, **wait** or **block**. An
expedite renders the exact Graph write payloads as a dry run (POSTs nothing); approval
is recorded against a named person, and a vulnerability-remediation plan always needs
one (no standing grant covers it); execution runs each verb; post-verification re-reads
the tenant; every verb is idempotent (a re-run is a **no-op**) and ships its
compensating action for the undo plan. A wait or block decision proposes no writes, and
its plan stays proposed with nothing to approve.

### Judgment backends

Runtime judgment is deterministic `rules` (the default) or TypeSafe Jev, chosen per
plan (`judgment` on `POST /api/plans`, the **Judgment** selector in the portal). Jev
needs `TYPESAFE_API_KEY`; its model is `MSX_TYPESAFE_MODEL`, default `jev-1.13.0`
(`judgment/typesafe.py`). Text transports (Ollama and Anthropic) live in
`judgment/backends.py` for compile-time policy drafting on the **Gates** page only; no
playbook or operating-loop selector can call them. Tests never touch the network.

Vulnerability remediation decides through its scenario policy (`gates/`): the
packaged default, or a customer policy that replaces it. Hard gates are code and are
evaluated first; the packaged default's hard gates expedite every Critical or High CVE
and any exploit activity. Otherwise one System One request asks Jev the policy's
judgment gates (the packaged default asks one Choice: does broad tenant exposure
justify expediting), and code composes the answers and maps confidence to a disposition
with the policy's `act` and `confirm` thresholds. When nothing decides — rules chosen
under a policy that asks judgment questions, or Jev raising `JudgmentError` under the
packaged default — the outcome is wait, and the rationale says why. A customer policy
with judgment gates refuses to plan without a working Jev instead (409); a policy of
hard gates only needs no Jev. The plan records `judgment_source`
(`jev:<model>`), `confidence`, `signals`, `confidence_threshold`, `policy_hash` and the
gate results. A plan whose confidence has no recorded threshold, or falls below it,
needs approve-each (`plan/policy.py`). No model-generated text or Graph write payload
crosses the judgment seam. [`docs/SCENARIOS.md`](docs/SCENARIOS.md) describes the gates.
A live run of the earlier, pre-gates Jev decision (one Choice and three Nouls; ten calls
on a Critical and a Medium CVE, with latency) is recorded under 2026-09-22 in
[`docs/CHANGELOG.md`](docs/CHANGELOG.md).

Remediation dispatch uses the same `typesafe` selection: its Choice options are
generated from the curated fix-pack catalog plus `none_of_these`. A real pack is
accepted only at or above `MSX_DISPATCH_MIN_CONFIDENCE` (default `0.8`, uncalibrated
until there is outcome data; the portal shows the value with its basis);
`none_of_these` and lower confidence refuse with the top two probabilities. Without
Jev, or when it raises `JudgmentError`, dispatch refuses with the reason and the
operator names the pack (`pack_id`): msx never picks a pack from the symptom's words.

### Trust ladder (graduated autonomy)

Four rungs, per verb, most-restrictive-wins per plan (`plan/policy.py`):
`approve_each` (default — a named human approves), `approve_class` (a human
grants a bounded standing approval for a plan *class*), `notify_window` (notify,
wait through a cancellation window, then proceed), and `autonomous` (auto-approve
while still notifying). Policy decides *who* approves — it can never bypass the
lifecycle (dry-run before approval, approval before execution). The rung is
chosen on the plan's record at approval: the portal offers the first three and never
creates an autonomous grant, and the grantor chooses a standing grant's expiry.
Vulnerability-remediation and compliance-rescue plans are approve-each only, and a
disruptive step (a restart) takes its own named approval whatever covers the plan.

## Architecture (two layers)

```
 trigger (CVE / access ticket)
        │
 ┌──────▼──────────────────────────────┐
 │ JUDGMENT LAYER                      │  chassis: cross-silo Graph reads →
 │ chassis/diagnosis.py  (wedge)       │  intersection reasoning → receipts.
 │ playbooks/vra_expedite.py (decide)  │  Emits a TYPED PLAN. Runtime judgment
 │        === LLM JUDGMENT SEAM ===    │  is typed Jev or deterministic rules;
 └──────┬──────────────────────────────┘  text models compile policy drafts only.
        │  typed plan (verb + params + evidence + expected effect)
 ┌──────▼──────────────────────────────┐
 │ VERB LIBRARY (deterministic code)   │  verbs/ — idempotent, dry-run by
 │ identify_impacted_devices           │  default, compensating actions where a
 │ create_entra_group                  │  write can be undone. Runtime judgment
 │ create_expedited_deployment         │  never freeforms a Graph write; only
 │ set_deployment_audience             │  deterministic verbs touch writes
 │ + device actions, fix-pack verbs    │  (vra.py, intune_actions.py, remediation.py).
 └──────┬──────────────────────────────┘
        │
 ┌──────▼──────────────────────────────┐
 │ PLAN ARTIFACT (the audit record)    │  plan/artifact.py — proposed → dry_run
 │ proposed→dry_run→approved→executed  │  → approved → executed → verified;
 │ →verified, + undo plan              │  guarded transitions, named approvers.
 └─────────────────────────────────────┘
```

**The agent proposes, the verb executes, the record remembers.**

### The six enterprise properties (where each is enforced)

| # | Property | Where |
|---|----------|-------|
| 1 | Repeatability (idempotent verbs) | lookup-before-write in every verb; `probe_idempotency`; `tests/test_verbs.py` |
| 2 | Predictability (dry-run everything) | `mode="dry_run"` default; Graph has no dry-run so the verb layer implements it; tests assert zero POSTs |
| 3 | Security (delegated auth only) | every call runs as a signed-in person's own Microsoft account (a standing grant's runs as its grantor's) under a documented delegated scope (`docs/m365-permissions.md`) |
| 4 | Auditability (plan artifact = audit record) | `plan/artifact.py`: guarded lifecycle, actors, timestamps, receipts |
| 5 | Reversibility (compensating actions) | every write that can be undone ships one; `PlanArtifact.undo_plan`. Device actions (sync, Defender signature update, restart) have none |
| 6 | Graduated autonomy | `plan/policy.py`: four-rung trust ladder per verb (approve-each / bounded approve-class / notify-window / autonomous), most-restrictive-wins; `tests/test_policy.py` |

## Learn grounding

**No invented API shapes.** Every Graph and Defender call msx makes is grounded in a
documented Microsoft Learn page: `src/msx_agent/sources.py` registers each URL the
receipts cite, and [`docs/m365-permissions.md`](docs/m365-permissions.md) records each
call's path, permissions and roles. Write payloads in `verbs/` mirror the
documented request examples and cite the same pages. The Intune software-update
surfaces (`windowsQualityUpdateProfile` + assignments) are **Graph /beta** —
version-pinned here; re-verify them on Learn before changing a call.

Known gap, deliberately documented rather than papered over: deployment status
needs the Intune report export job, which msx doesn't read yet. Until it does, msx
offers no deployment tracking or patch rollback; both are listed as planned. Root-cause
analysis of a failed update (`msx_diagnose_device`, `POST /api/rca/update-failure`)
takes the failing report row from its caller.

## Development

```bash
git clone https://github.com/vsletten/msx.git && cd msx && uv sync
uv run pytest -q          # test suite
uv run ruff check .       # lint
MSX_STATE=... MSX_PORTAL_DATA=... uv run msx ...
uv run msx paths          # show the effective state paths
```

Without `DATABASE_URL`, plans, approvals and receipts persist under
`$XDG_STATE_HOME/msx-agent/` (fallback `~/.local/state/msx-agent/`), so the CLI,
portal and MCP share one store across processes. Explicit absolute `MSX_STATE` and
`MSX_PORTAL_DATA` paths win; relative ones are ignored (`state_paths.py`). With
`DATABASE_URL` set, Postgres holds them. `msx worker` requires `DATABASE_URL`.

### Configuration

The variables msx reads (`src/msx_agent/`); the code location holds each default and
its reason.

| Variable | What it sets | Where |
|---|---|---|
| `DATABASE_URL` | Postgres for every record; unset, files under the state root | `persistence/__init__.py` |
| `MSX_STATE`, `MSX_PORTAL_DATA`, `XDG_STATE_HOME` | Where file records live (absolute paths only) | `state_paths.py` |
| `PORT` | The port `msx serve` listens on (default 8700) | `cli.py` |
| `MSX_ENTRA_TENANT_ID`, `MSX_ENTRA_CLIENT_ID`, `MSX_ENTRA_CLIENT_SECRET`, `MSX_TOKEN_ENC_KEY` | The Entra app registration, and the 32-byte base64 key that encrypts stored Microsoft tokens; all four or none | `m365/settings.py` |
| `MSX_TENANT_TIMEZONE` | The tenant's IANA time zone. No default: until it is set, a standing grant with a change window or daily cap is refused | `store.py` |
| `MSX_PORTAL_URL` | The portal origin approval links use when msx isn't called through the portal itself, and the hosted `/mcp`'s resource URL in its sign-in metadata; required when hosted, `http://127.0.0.1:8700` on a laptop | `plan/lifecycle.py`, `mcp/server.py` |
| `MSX_APPROVAL_URL_TTL_MINUTES` | How long an approval link stays good (default 60, 1–1440) | `plan/lifecycle.py` |
| `TYPESAFE_API_KEY`, `MSX_TYPESAFE_MODEL`, `MSX_TYPESAFE_TIMEOUT` | Jev: key, model (default `jev-1.13.0`), request timeout (default 10 s, TypeSafe's own SDK default) | `judgment/typesafe.py` |
| `MSX_DISPATCH_MIN_CONFIDENCE` | The confidence Jev's fix-pack choice must reach (default 0.8, uncalibrated) | `playbooks/remediation_dispatch.py` |
| `OLLAMA_API_KEY`, `OLLAMA_HOST`, `MSX_OLLAMA_MODEL`, `MSX_OLLAMA_THINK`, `ANTHROPIC_API_KEY`, `MSX_ANTHROPIC_MODEL`, `MSX_COMPILE_TIMEOUT_S` | The policy compilers on the Gates page. Anthropic has no default model: it needs `MSX_ANTHROPIC_MODEL` as well as a key | `judgment/backends.py` |
| `MSX_MCP_MODE` | `read` (default) or `guarded` MCP tools | `mcp/server.py` |
| `MSX_MCP_TENANT_ID` | The tenant id `msx mcp` binds its stdio session to (default `local`) | `cli.py` |
| `MSX_UI` | Only `react` (the default); any other value fails at start | `portal/app.py` |
| `MSX_AUTH_PROVIDER` | `proxy`: msx runs behind a sign-in reverse proxy and takes each person from its identity headers. Unset: a laptop, where the OS user is the admin. Any other value: hosted, but never live | `portal/auth.py` |
| `MSX_PROXY_EMAIL_HEADER`, `MSX_PROXY_NAME_HEADER` | The proxy's identity headers (default `X-Forwarded-Email` and `X-Forwarded-Preferred-Username`); the proxy must strip client-supplied copies | `portal/auth.py` |
| `MSX_PROXY_SIGN_OUT_URL` | Where the proxy signs a person out (oauth2-proxy: `/oauth2/sign_out`); unset, the portal offers no Sign out | `portal/auth.py` |

## Roadmap

- LLM judgment into the *wedge* seam (`chassis/diagnosis.py::_reason`) — the
  expedite seam is filled; the diagnosis seam still runs deterministic rules.
- Tenant track: re-verify the /beta surfaces in the connected tenant; read
  deployment status from the Intune report export job; the MCP's Entra
  on-behalf-of seam.
- Additional operations playbooks on the same chassis (staying focused on
  endpoint & identity operations rather than SOC alert triage); stale-device
  hygiene as an onboarding supervised write.
- Per-tenant trust-policy files and expanded monitoring workflows.

## Contributing & Security

- See [`CONTRIBUTING.md`](CONTRIBUTING.md) for local setup, design principles, and checks (`make check`).
- See [`SECURITY.md`](SECURITY.md) for how to report security vulnerabilities privately.

## License

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
