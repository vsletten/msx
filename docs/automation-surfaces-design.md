# Automation surfaces — scheduled runs & the MCP task library (2026-08-03)

Two new ways for work to *arrive* at the agent, designed together because they
share one consent spine. Today every plan is minted by a human in the portal or
CLI. This design adds:

1. **Scheduled runs** — a scenario fires on a cadence (nightly sweep, weekly
   hygiene) under a standing, recorded, expiring grant.
2. **The MCP task library** — the agent's scenarios exposed as typed MCP tools,
   so external workflow systems (n8n, Logic Apps, Copilot Studio, ServiceNow
   flows, alert-mitigation pipelines) can drive diagnose → plan → approve →
   execute → verify as pluggable tasks.

Design rule, stated once: **neither surface adds a new way to write. Both are
plan-minters.** Every firing — cron tick, webhook, MCP tool call — lands in the
same guarded plan lifecycle (`proposed → dry_run → approved → executed →
verified`), enforced in the domain layer. Execute-before-approve fails
identically from the portal, the CLI, a schedule, or an MCP client. The judgment
seam and verb contract are untouched.

This is a design doc (§9 recon discipline): no scenario code lands in this
change. Companion doc: `docs/write-scenarios-recon.md` (the write-bearing
scenarios these surfaces will carry).

**Now (2026-10-15):** both surfaces shipped; the notes marked *Now* say where
the code differs from this design. msx's CLI has no tenant commands
(`src/msx_agent/cli.py`): plans, approvals and schedules live in the portal and
the guarded MCP tools, so the CLI commands named here don't exist. The one
scheduled scenario is `remediation-dispatch` (`src/msx_agent/schedule/runner.py`);
the stale-device sweep isn't built.

---

## Part A — the trust ladder grows two properties and one rung

Research across the ops-automation literature (PagerDuty runbook automation,
Defender AIR's Semi/Full device-group model, blast-radius gating guidance)
converges on the same consent grammar we already have — dry-run manifest,
per-action toggles, audit trail — plus three things we lack:

1. **Class grants expire.** `ClassApproval` gains `expires_at` (default 90
   days) and `granted_scope` (see below). An expired grant behaves exactly like
   no grant: the plan parks in `proposed` and notifies. Renewal is a recorded
   human act, so autonomy never outlives the trust that authorized it.
2. **Class grants carry scope and caps.** A grant is *verb class × target
   scope × caps*, not "the agent may do X forever, everywhere":
   - `scope`: a device/group/filter predicate (e.g. "shared-device scope tag",
     "the pilot ring"), evaluated at plan time;
   - `caps`: max targets per run and per day, and an optional **change
     window** (cron-style, e.g. weeknights 20:00–06:00 tenant-local).
   A plan exceeding any bound degrades to approve-each for that firing — it
   parks, it never partially proceeds.
3. **A new rung between approve-class and notify-only: `notify_window`.**
   The plan is minted, the digest/per-event notification goes out with a
   one-click cancel link, and execution proceeds automatically after N minutes
   (default 15) unless cancelled. This is the PMPC consent shape applied to
   operators — prior notice → a bounded deferral window → a visible deadline →
   a recorded moment of consent-exhaustion — and it is the rung scheduled
   hygiene work should live on. Field data from the auto-remediation world
   says roughly a quarter of automated fixes sit naturally in this band.

Ladder, after: `approve_each → approve_class → notify_window → autonomous`
(per verb per customer, most-restrictive-verb-wins unchanged; `autonomous`
replaces the loosely-defined `notify-only` label in the catalog vocabulary —
it still notifies, per the design-language cadence rules).

*Now:* neither a grant's expiry nor a notify-window grant's cancel window (1 to
1,440 minutes) has a default: the grantor chooses both (`ClassApproval`,
`NotifyWindow` in `src/msx_agent/plan/policy.py`). The scope msx evaluates is a
device's Intune role scope tag; caps are targets per run and per day; the
change window is a daily `HH:MM-HH:MM` (overnight allowed), not a cron
expression, read on the tenant's clock (`MSX_TENANT_TIMEZONE`). The portal
requires scope and caps on a remediation-dispatch grant and never creates an
`autonomous` one. A notify-window run executes only if one of its notifications
reached someone, and parks when no channel can send.

## Part B — scheduled runs

### The model

A **schedule** is a small, boring record, stored per tenant beside the approval
store:

```
Schedule:
  id, scenario_id, params        # e.g. stale-device-sweep, threshold=90d
  cadence                        # cron expression, tenant-local tz
  binding: class_key | null      # the standing grant it runs under
  notify: per_event | digest     # design-language §3 vocabulary
  enabled, created_by, created_at, last_run, next_run
```

### The firing path (nothing new, deliberately)

```
cron tick → judgment layer plans the scenario (same decide() path)
         → plan artifact minted, provenance = schedule:<id>
         → dry-run rendered (always — the manifest is the notification body)
         → policy check against the binding's grant:
              in scope ∧ under caps ∧ inside change window ∧ grant unexpired?
                YES + rung approve_class  → auto-approve (provenance: grant)
                                            → execute → verify → notify
                YES + rung notify_window  → notify with cancel link
                                            → wait N → execute → verify → notify
                NO (any bound exceeded)   → park in proposed, notify
                                            "this firing needs your approval"
```

Consequences of reusing the lifecycle wholesale: every scheduled run is a plan
artifact in the Audit tab with its approver recorded as the *grant* (which
itself records the human who granted it — approval provenance is a chain, never
"the scheduler"); verify failures surface exactly like interactive ones; a
paused schedule is just `enabled=false` with the history intact.

### Scheduler mechanics

In-process APScheduler-style loop inside `msx serve` (stdlib-friendly: a
threading timer over the schedule store is enough at our scale — no new heavy
dependency). Ticks are idempotent: a tick that finds `next_run` already claimed
(row check-and-set) does nothing, so a restarted server never double-fires.
Missed ticks (server down) fire once on startup if within a grace period,
else skip and note it in the run history — never a stampede of make-up runs.

### Surfaces (operating-loop bar)

Portal **Schedules** tab: list (cadence, binding, last/next run, last outcome),
create/pause/cancel-pending, and each row links its run history — which is just
a filtered Audit view. CLI: `msx schedule {add,list,pause,rm}`. The tab ships
with the first scheduled scenario, not before.

*Now:* a schedule's cadence is a five-field cron read in the IANA zone its
creator names (`Schedule.timezone`), and `notify` defaults to `digest`
(`src/msx_agent/schedule/model.py`). A schedule names its fix pack: one that
would leave the choice to Jev is refused at creation. Hosted, `msx worker` runs
schedules (a separate process, `docs/hosting.md`) and sleeps until the next
due item, at most 10 minutes (`IDLE_CEILING` in `src/msx_agent/hosting.py`); on
a laptop without Postgres, `msx serve` checks twice per cron minute
(`TIMER_INTERVAL_SECONDS`). A missed occurrence has no grace period: once the
next one is due, the latest runs and the ones it supersedes are recorded as
skipped on the schedule (`ScheduleStore.claim_due`). A dispatched run whose
device hasn't reported is read again one IME check-in later (`IME_CHECKIN`,
8 h), until the tenant's compliance check-in threshold makes it "not reported".
The Schedules page lists each schedule's runs with links to their plans; there
is no Audit tab and no `msx schedule` command.

## Part C — the MCP task library

### Positioning

The MCP server is the **third thin adapter** (portal, CLI, MCP) over the same
domain functions — the same rule `portal-architecture.md` already states for
HTTP. It exposes *task-level* scenario tools, never raw Graph. Raw-API tools
would hand the caller a way around the plan lifecycle; task-level tools make
the lifecycle the product. (Precedents: GitHub's MCP server curates toolsets
with a read-only mode that overrides everything; Microsoft's Sentinel MCP
server is scenario-collection-shaped, not API-shaped.)

### What clients can actually consume (research verdict, mid-2026)

Tools with structured output + OAuth bearer is the only universally supported
surface. n8n, Logic Apps, and Copilot Studio consume **tools only** — no
elicitation, no resources. Claude-family clients add elicitation (including
URL-mode, 2025-11-25 spec) and, eventually, native long-running tasks
(SEP-1686; SDK support still landing). Therefore:

> **Lowest-common-denominator contract: every guarded transition must be
> reachable via plain tool calls plus an out-of-band approval URL.**
> Elicitation and MCP tasks are latency optimizations, never correctness
> requirements.

### The tool surface (~13 tools, pydantic-schema'd, honestly annotated)

| Tool | Contract | Annotations |
|---|---|---|
| `msx_diagnose_access` | run access diagnosis for a UPN; findings + receipts | read-only |
| `msx_diagnose_device` | device RCA (the Monitor troubleshoot path) | read-only |
| `msx_assess_exposure` | CVE/recommendation → affected devices report | read-only |
| `msx_get_context` | compact user/device dossier for the caller's LLM | read-only |
| `msx_plan` | scenario + params → plan minted, dry-run rendered; returns plan_id, per-verb trust requirement, blast-radius summary, full payload preview | writes only the artifact |
| `msx_get_plan` | full artifact: status, diffs, approvals, results (also the poll target) | read-only |
| `msx_request_approval` | plan_id → `{approval_url, expires_at}`; the URL is the portal's approval page. On elicitation-capable clients, raises URL-mode elicitation instead of just returning the link | read-only |
| `msx_approve_plan` | as designed: direct approval **iff** the caller's own OBO identity satisfies the rung (or an unexpired grant covers the class). As shipped: it never approves, since a tenant plan is approved in the app by a person signed in to Microsoft; it returns an approved plan's approver and otherwise errors pointing at `msx_request_approval` | read-only |
| `msx_execute_plan` | executes an **approved** plan; returns run_id immediately | destructive, idempotent |
| `msx_get_run_status` | run_id → per-verb progress / terminal result | read-only |
| `msx_verify_plan` | run the plan's verification checks; verified/failed + evidence | read-only |
| `msx_standing_approvals` | list grants (class × scope × caps × expiry). **Granting is never a tool call** — always the URL ceremony | read-only |
| `msx_schedules` | list/create/pause schedules; create requires naming an existing grant binding | management |

Error style: lifecycle violations return tool-execution errors that state the
legal next step ("plan msx-1234 is proposed; approval required — call
`msx_request_approval`"), so calling agents self-correct instead of retrying.

A **read-only server mode** (execute/approve/schedule tools *unlisted*, not
merely blocked) is the default deployment posture — the GitHub-server pattern,
and our trust ladder expressed at the transport layer.

*Now:* all 13 tools ship (`src/msx_agent/mcp/server.py`). Read mode, the
default (`MSX_MCP_MODE`, `msx mcp --mode`), lists the five read-only diagnose,
assess, context and get-plan tools; guarded mode adds the other eight. Where
they differ from the table: `msx_verify_plan` is annotated as a gate, not
read-only; `msx_request_approval` returns the link and its expiry
(`MSX_APPROVAL_URL_TTL_MINUTES`, default 60, in
`src/msx_agent/plan/lifecycle.py`) and raises no elicitation;
`msx_approve_plan` approves no plan — one built in a Microsoft tenant is
approved by a signed-in person in the app, and one built without a tenant is
refused; `msx_execute_plan` refuses every plan — one built without a tenant must
be rebuilt signed in to Microsoft, and a tenant plan runs in the app, since the MCP
has no Microsoft sign-in yet (`PlanExecutionCoordinator.execute`,
`src/msx_agent/plan/execution.py`); `msx_schedules` lists, and refuses create and
pause (schedules are made in the app). A standing grant approves only scheduled
runs.

### Approval flows, degraded gracefully

1. **Standing grant** — covered plans execute directly; works for every
   client including cron. This is how "automated alert mitigation" is safe:
   the mitigation class was approved by a named human, with scope, caps, and
   an expiry.
2. **Elicitation** (Claude-family) — approval card in-band; URL-mode for the
   full diff page.
3. **Approval URL** (universal) — workflow posts the link to Teams/the ticket;
   a human approves in the portal (authenticated, recorded); workflow polls
   `msx_get_plan` until `approved`. The only path Copilot Studio/n8n/Logic
   Apps can drive today, so it is the *primary* design, not the fallback.

Approvals bind to the Entra identity that acted in the portal — never to the
tool call that requested them.

### Auth (live-tenant milestone)

MCP server = OAuth 2.1 resource server (RFC 9728 protected-resource metadata),
Entra as the AS with pre-authorized clients (Entra has no DCR). Inbound token
audienced to the msx-agent app registration; the server performs **On-Behalf-Of
exchange** for Graph — every write runs as the consenting human, which is the
product's §4.3 security property carried through unchanged. Deferred work
(schedules, notify-window waits, long executions) cannot replay a bearer: it
runs from the durable delegated session recorded when the standing grant was
made — i.e. the OBO/standing split maps 1:1 onto approve_each vs approve_class.
Entra token validation has landed (`mcp/entra.py`); the OBO exchange is next.

### Long-running work

Dual-stack: `run_id` + `msx_get_run_status` polling as the floor (every
workflow engine has an until-loop); SEP-1686 task augmentation later as a thin
facade over the same run store. No tool call ever blocks past ~60s.

*Now:* `msx_execute_plan` refuses every plan today (above). The portal's
execute runs the plan within its request; the edge ends an HTTP/1.1 request
60 s after it arrives (`EDGE_REQUEST_TIMEOUT_S` in `src/msx_agent/hosting.py`),
and the plan's work outlives it.

### The wiring story (the reference flow for this layer)

Defender alert webhook → workflow calls `msx_diagnose_device` →
`msx_plan(scenario="user-containment", …)` → grant covers `revoke_sessions`
but not `disable_signin` → `msx_request_approval` posts the URL + blast-radius
summary to the on-call channel → human clicks approve → poll flips to
`approved` → `msx_execute_plan` → poll run → `msx_verify_plan` → verdict and
receipts written back to the ticket. One scenario, three consent rungs, zero
lifecycle bypasses.

## Build order

1. **B first** (scheduled runs): grant expiry/scope/caps + `notify_window`
   rung + schedule store + Schedules tab, carried by the first scheduled
   scenario (stale-device sweep — see companion recon).
2. **C second** (MCP): FastMCP streamable-HTTP mounted in the existing app,
   read-only toolset first (diagnose/context/get-plan), then the guarded
   write tools, then schedules-over-MCP.
3. SEP-1686 tasks + elicitation enhancements only after a workflow-platform
   integration (n8n or Logic Apps) runs green against the tools-only surface.

## Durable execution contract (implemented 2026-08-07)

All write-capable adapters now submit to one domain coordinator. A plan ID maps
to one canonical durable run; portal, scheduler, and MCP callers (and, until
its plan commands were removed, the CLI) receive that same receipt rather than
owning adapter-local execution state. The run records queued, running,
executed, verified, failed, or uncertain progress with monotonic revisions and
a transition history.

Recovery resumes only queued work or running work that has no external-write
intent. The forwarding Graph client records intent immediately before each
mutation. Intent without a durable result is an uncertain write: recovery fails
closed for operator reconciliation and never repeats the call merely to clear a
lease.

Standing-grant reservation and dispatch authorization share one tenant-wide
lock and ledger. Immediately before each write the coordinator re-reads exact
grant identity/version, expiry, scope, change window, per-run cap, and daily cap.
Civil-day accounting uses `MSX_TENANT_TIMEZONE` (IANA name, no default: until it is
set, grants with a change window or daily cap are refused), not a
schedule's cadence timezone. Existing schedule reservations are counted during
ledger migration so an upgrade cannot reset consumed daily capacity. A refusal
persists a legal next step and sends zero tenant mutations.

The MCP server remains read-only by default. Among the eight tools guarded
mode adds are execute, run status, and verify, thin tools over the same
coordinator; it does not expose a raw Graph bypass.

## Sources

- MCP spec changelogs: 2025-06-18 (structured output, elicitation, OAuth 2.1
  hardening) and 2025-11-25 (URL-mode elicitation SEP-1036, tasks SEP-1686,
  tool-naming SEP-986) — modelcontextprotocol.io/specification.
- MCP authorization: modelcontextprotocol.io/specification/draft/basic/authorization;
  Microsoft OBO-for-MCP: techcommunity.microsoft.com "Using On-Behalf-Of flow
  for Entra-based MCP servers"; pre-authorized clients: techcommunity
  "Building MCP servers with Entra ID and pre-authorized clients".
- Client capability matrix: n8n MCP Client Tool docs; Logic Apps
  "Set up Standard workflows as MCP servers"; Copilot Studio MCP guidance
  (tools-only); langchain-mcp-adapters; OpenAI `require_approval` MCP guide.
- Task-library precedents: github/github-mcp-server (toolsets, read-only mode);
  Sentinel MCP server (learn.microsoft.com/azure/sentinel/datalake); PagerDuty
  MCP server (ack/resolve as bounded writes).
- Consent/gating literature: Anthropic "Writing effective tools for agents";
  PagerDuty runbook automation; blast-radius gating and notification-window
  field data (Prophet Security, aurorasre.ai).
