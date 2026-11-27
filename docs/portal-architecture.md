# Portal architecture (2026-07-11)

The ask: "we're going to need an actual web portal for this. that will be the
product." This note records the decision and the first slice.

## Decision

The portal is a **FastAPI backend over the existing agent, plus a served
operator UI** — not a rewrite. The whole point of the two-layer design (§3) is
that the chassis, verbs, playbooks, and plan lifecycle are already typed pydantic
behind a **client-agnostic** interface (`GraphPort` in `graph/port.py`,
implemented by `LiveGraphClient` in `graph/live.py` — one get/post surface). So
the web tier is a thin HTTP adapter: it constructs the acting tenant's client,
calls the same `diagnose_blocked_user` / `build_plan` / `run_dry_run` functions
and the same execution coordinator (`plan/execution.py`) for approve / execute /
verify that the MCP server calls (`mcp/server.py`, `plan/lifecycle.py`),
and serializes the pydantic result. Almost no new domain logic — which is
exactly what makes it trustworthy: the portal and the MCP server exercise
identical code. (The CLI had tenant commands when this was written; it has none
now: `msx serve`, `worker`, `mcp`, `paths` and `gates show|validate`,
`cli.py`.)

Stack: FastAPI (house default; matches the email-poc `api/` precedent) +
Uvicorn. The UI is the packaged React/Vite/TypeScript single-page application in
`src/msx_agent/portal/web_dist/`, built from `frontend/` and served by FastAPI.
The original no-build SPA was a deliberate Chesterton-fence prototype: it
de-risked day one before a front-end toolchain and typed client existed. Once
React reached capability parity and gained deterministic wheel packaging, keeping
both surfaces created version-skew and double-maintenance risk, so the legacy
surface was removed in the Option A cutover on 2026-10-01. The operator UI is the
surface a non-terminal user clicks through; an agent uses the MCP server; the CLI
runs those processes and inspects policy.

The portal won't start without a complete build in `web_dist/` (`index.html`
binding hashed JS and CSS under `assets/`, both WOFF2 fonts under `fonts/`); it
names `make ui-build` (`_validated_react_index` in `portal/app.py`). `MSX_UI`
is optional: any value but `react` stops it at startup (`_validate_ui_mode`).

## Surface

The JSON API is under `/api`. The React application is served at `/` (no-store),
with `/assets/*` and `/fonts/*` (no-cache); Microsoft sign-in is under
`/auth/m365/`; the MCP server's streamable HTTP endpoint is `/mcp`, mounted last
so it never shadows a portal route. The v1 slice used `/api/vra/plans…`; those
paths remain aliases of `/api/plans…`. Routes are `@app.…` in `portal/app.py`.

| Method + path | Wraps | Notes |
|---|---|---|
| `GET /auth/m365/start`, `GET /auth/m365/callback` | `m365` runtime | Microsoft sign-in for this deployment's tenant; `404` when it isn't configured |
| `GET /api/health` | — | status and version only, fixed at startup; needs no sign-in |
| `GET /api/me` | the signed-in person | role, mode, `live_blockers`, the Microsoft account acted as |
| `GET /api/m365/connections` | `m365` runtime | the tenant id and its Microsoft connections |
| `GET /api/status` | store + Microsoft connection | the tenant acted on, or `live_blockers` naming why there is none; worker's last tick; `MSX_TENANT_TIMEZONE`; plan and schedule counts; `judgment_backends` (key presence only, never values) and `judgment_models` |
| `GET /api/scenarios/users?q=` | `chassis.subjects.search_users` | the first 12 users whose name, UPN or email starts with `q`, and whether more match, for the access diagnosis picker; one Graph page, never the whole directory; an empty `q` reads nothing |
| `POST /api/scenarios/cves/jobs` | `chassis.subjects.read_exposed_cves` | `202` and a job that reads every CVE Defender found on the tenant's devices, worst and widest first, for the Vulnerability remediation and Patch exposure pickers; its result carries `read`, the requests, pages, rows and seconds of the read; a viewer may start it |
| `GET /api/scenarios/cves/jobs/{id}` | `jobs.load_job` | a CVE list job |
| `GET /api/scenarios/cves/latest` | `last_runs` + `jobs.shared_job` | the tenant's last CVE list job, whoever started it (running, done or failed), or `null` |
| `GET /api/catalog` | `catalog.CATALOG` | the scenario catalog |
| `POST /api/diagnose`, `GET /api/diagnose/latest` | `chassis.diagnosis.diagnose_blocked_user` | read-only; the wedge |
| `GET /api/provisioning/events`, `POST /api/provisioning/diagnose`, `GET /api/provisioning/diagnose/latest` | `chassis.provisioning` | read-only; a diagnosis is kept as the page's last run (`run_at`, `run_by`) |
| `GET /api/leaver-assurance/users`, `GET /api/leaver-assurance/{upn}`, `POST /api/leaver-assurance/runs`, `GET /api/leaver-assurance/runs/latest` | `chassis.leaver` | read-only; a run records its notifications (`notify: per_event\|digest`) and is kept as the page's last run |
| `GET /api/watchdog/defaults`, `GET /api/expiry/brief`, `POST /api/watchdog/runs`, `GET /api/watchdog/runs/latest` | `watchdog.expiry` | read-only; a run records its notifications and is kept as the page's last run |
| `GET /api/fleet/baseline` | fleet snapshot store | the saved baseline a change brief reconciles against |
| `POST /api/fleet/runs?mode=posture\|changes` | `fleet` | `202` and a job; `changes` refuses (`409`) with no saved baseline; the job records its notifications; the brief takes the sign-in days the nightly read kept and reads the rest from Microsoft, one day per request; a posture brief carries `signin_search`, the pages, rows, failures and seconds of each sign-in range, and `kept_at` for a range the nightly read kept |
| `POST /api/fleet/snapshot` | `fleet.snapshot` | `202` and a job that saves the current posture as the baseline |
| `GET /api/fleet/jobs/{id}` | `jobs.load_job` | a fleet brief or snapshot job |
| `GET /api/fleet/latest` | `last_runs` + `jobs.shared_job` | the last posture or change brief job, whoever started it (running, done or failed), or `null` |
| `GET /api/fleet/signin-history` | `fleet.signin_history` | whether the sign-in log is read nightly on this tenant, as whom (or why it's paused), how many days are kept, days Microsoft didn't answer, and the next read; `409` without a Microsoft sign-in |
| `PUT /api/fleet/signin-history {keep}` | `fleet.signin_history` | `keep: true` reads the sign-in log nightly as the person asking (operator or above), `false` stops and lets go of the kept days; answers the status above |
| `GET /api/fleet/inventory` | `fleet.inventory` | whether the tenant's inventory is synced, as whom (or why it's paused), and for each dataset (devices, vulnerabilities, software) its rows, when msx asked Microsoft for it (`produced: requested`: neither service says when it produced what msx reads), when msx read it, the read's seconds, requests and changes, a failed read's error, and the next read; `409` without a Microsoft sign-in |
| `PUT /api/fleet/inventory {keep}` | `fleet.inventory` | `keep: true` syncs the inventory every 6 hours as the person asking (operator or above), `false` stops and lets go of everything kept; answers the status above |
| `GET /api/inventory/{devices\|vulnerabilities\|software}`, `GET /api/inventory/changes` | `fleet.inventory_out` | operator or above (INV-12): a page of what the sync kept, never asking Microsoft; filters are a column and a value, matched ignoring case (`filterable` lists them); `limit` (100, at most 1,000) and `cursor` from `next`; changes newest first, by `dataset`, `change`, `since` and, with a dataset, its columns; each answer carries the datasets' `produced_at`, `read_at`, last failure and the pause; `409` with nothing kept, or for a cursor a later pass outdated |
| `GET /api/inventory/{dataset}.csv`, `GET /api/inventory/changes.csv?dataset=` | `fleet.inventory_out` | operator or above (INV-16): every row the filters select, streamed a page at a time; RFC 4180 in UTF-8 with a BOM, the times on every row, a formula-leading cell given an apostrophe |
| `GET /api/patch-exposure/options`, `POST /api/patch-exposure/run` (alias `/runs`), `GET /api/patch-exposure/history` (alias `/runs`), `GET /api/patch-exposure/history/{id}` (alias `/runs/{id}`) | `chassis.patch_exposure` | read-only; the options are Defender's recommendations (the CVE targets are the CVE list job); a run records its notifications |
| `POST /api/rca/update-failure` | `monitor.rca.diagnose_update_failure` | read-only RCA on a quality-update report row |
| `GET /api/vuln-remediation/options?cve_id=` | `chassis.cve_fix` | the releases that fix the CVE, the target, why, and Intune's forced-restart range |
| `POST /api/plans` (alias `/api/vra/plans`) | `playbooks.vra_expedite.build_plan` + `run_dry_run` | `cve_id`, optional `release` (default: the fixing release), `days_until_forced_reboot` (an expedite refuses to plan without it), `judgment: rules\|typesafe`; proposed→dry_run; payloads rendered, nothing POSTed |
| `POST /api/compliance-rescue/plans` | `playbooks.compliance_rescue` | diagnoses the UPN, then plans and dry-runs the rescue |
| `GET /api/remediation-dispatch/options` | managed devices + `FIX_PACKS` | devices, fix packs, active grants, `dispatch_min_confidence` and its basis |
| `GET /api/role-scope-tags` | Graph beta `roleScopeTags` | a standing grant's scope; `403` names `DeviceManagementRBAC.Read.All` |
| `POST /api/remediation-dispatch/plans` | `playbooks.remediation_dispatch.build_plan` + `run_dry_run` | accepts a free-text symptom, the operator's `pack_id` (used as named; `rules` requires it; one the server doesn't curate is `422` naming the ones it does) and `judgment: rules\|typesafe`; Jev sees only the symptom, structured device facts, and catalog-derived criteria; refusal is `409` with candidates + threshold |
| `GET /api/plans` (alias), `GET /api/plans/{id}` (alias) | plan store | summaries (optionally `?schedule_id=`); the full artifact |
| `POST /api/plans/{id}/approve` (alias) | `PlanArtifact.approve` / trust policy | `{autonomy, granted_scope, expires_at, notify_window_minutes, approval_link_expires_at}` — the ladder; the approver is the signed-in person; `autonomous` is refused; a standing grant needs a live Microsoft connection and the grantor's expiry; a notify window needs a channel that can send; an expired approval link is `409` |
| `POST /api/plans/{id}/steps/{i}/approve` | `PlanArtifact.approve_step` | a disruptive step's own approval |
| `POST /api/plans/{id}/reject` (alias) | `PlanArtifact.reject` | `{reason}` |
| `POST /api/plans/{id}/execute` (alias) | `plan.execution` coordinator | guarded: approved-only |
| `POST /api/plans/{id}/verify` (alias) | `plan.execution` coordinator | re-reads tenant; →verified |
| `GET /api/grants` | approval store | every standing grant, each marked active or not |
| `GET /api/schedules`, `POST /api/schedules`, `POST /api/schedules/{id}/pause`, `DELETE /api/schedules/{id}`, `GET /api/schedules/{id}/runs`, `POST /api/schedules/{id}/runs/{run_id}/cancel` | `schedule` | remediation-dispatch is the only scheduled scenario; `run_now` runs off the request |
| `GET /api/gates`, `GET /api/gates/{scenario}` | `gates` | scenarios with a policy; the effective policy, its gate lines and `thresholds_basis` |
| `POST /api/gates/{scenario}/replay` | `gates` replay | `202` and a job; refuses (`409`) without `TYPESAFE_API_KEY` |
| `POST /api/gates/{scenario}/compile` | `gates` compiler | `{prose, backend: ollama\|anthropic}`; `202` and a job; refuses (`409`) without that backend's key or `TYPESAFE_API_KEY` |
| `GET /api/gates/jobs/{id}` | `jobs.load_job` | a compile or replay job |
| `POST /api/gates/sign`, `POST /api/gates/discard` | `gates` | sign or discard a compiled draft |
| `GET /api/notifications/config`, `PUT /api/notifications/config`, `GET /api/notifications/outbox` | `monitor.notify` | where notifications go (webhook hosts only, never URLs) and what each send met |

A `202` answers with the job (`job_id`, `kind`, `status: running`); read it from
its jobs route until `status` is `done` (its `result`) or `failed` (`error`,
`error_status`). Compile, replay, fleet briefs, snapshots and the tenant's CVE list
are jobs because the sign-in proxy ends an HTTP/1.1 request after 60 s
(`hosting.EDGE_REQUEST_TIMEOUT_S`) and they can take longer (`msx_agent/jobs.py`). The
CVE list reads Defender's machinesVulnerabilities whole, a row per machine, software
and CVE, 10,000 rows a request: a few hundred devices with a few hundred CVEs each is
100,000 rows and more. Inside a request it also spent the time of the lists read after
it. The browser keeps the tab's last CVE list job (session storage), so a reload follows
the read under way, or shows the finished one with when it was read, instead of reading
every row again; **Read again** starts a new one.
No proxy waits on a job, so each call it makes gets 100 s, the request timeout of
Microsoft's Graph SDK (`jobs.JOB_CALL_S`); plan execution isn't a job and keeps 60 s.
A job is visible only to the person who started it (`404` to anyone else); one
whose heartbeat is older than the lease (`hosting.LEASE_SECONDS`, 60 s, the worker's
job lease) reads back as failed. Removed: `GET /api/fleet/brief` and
`GET /api/fleet/changes` (now the fleet jobs), `POST /api/reset` and
`POST /api/plans/{id}/deployment/poll`.

Roles (`portal/auth.py` `required_role`): a viewer may `GET`, and start the CVE list
read (`POST /api/scenarios/cves/jobs`), which changes nothing; other writes need an
operator; approve, reject, execute, verify, a step's approval, cancelling a
scheduled run, removing a schedule and signing a policy need an approver;
changing notification settings needs an admin.

Every route that reads or writes the tenant answers `409` when there is no tenant
(no Microsoft connection, a lapsed sign-in, or a deployment that can't reach one),
naming what's missing.

## State

The tenant itself is the state msx reads and changes.
Plan artifacts, approvals, grants, schedules and execution receipts persist in
Postgres when `DATABASE_URL` is set (hosted), and otherwise under
`MSX_PORTAL_DATA` (default `$XDG_STATE_HOME/msx-agent/portal`, fallback
`~/.local/state/msx-agent/portal`; a relative value is ignored,
`state_paths.py`). Because state persists, the plan lifecycle is continuous
across HTTP requests, MCP calls and worker ticks — approve/execute/verify all see
the same plan and the same tenant.

The lifecycle guards live in the artifact, not the web tier: execute refuses a
non-approved plan, approve refuses without a dry-run, etc. The API surfaces those
as `409 Conflict` — the web tier can't weaken the safety contract.

## Boundaries (unchanged from the design record)

- Reads and writes go to the connected tenant only, as the signed-in person, and
  a standing grant's runs as its grantor (delegated auth,
  `docs/hosting.md`). The aadDeviceId→object-id lookup is built
  (`verbs/vra.py` `resolve_device_object_ids`); /beta surfaces stay
  version-pinned and are re-verified on Learn and in the tenant before a change
  relies on them (CLAUDE.md iron rule 4).
- Judgment defaults to `rules` in the portal (no network on page load). The
  recommended live path is request JSON `judgment: "typesafe"`, which calls
  `MSX_TYPESAFE_MODEL` or the pinned default `jev-1.13.0`
  (`judgment/typesafe.py`); the full plan response adds `confidence`,
  `confidence_threshold` and `signals` alongside `judgment_source` and the
  code-templated rationale. The selector disables TypeSafe when
  `/api/status`'s `judgment_backends.typesafe` is false. Text models are
  compile-time policy-compiler transports only (`POST /api/gates/{scenario}/compile`)
  and are absent from the portal's operating loop.
- Positioning holds: this is the **operations** portal, never a security console.

## Next (handoff)

Portal sign-in and Entra app roles have shipped (`docs/hosting.md`).
Next: multi-tenant box topology (§5) — one portal instance per tenant box.
