# Changelog

All notable product changes are recorded here. Dates use `YYYY-MM-DD`; entries are newest first.

Now (2026-10-15): later changes are in the repository's root `CHANGELOG.md`. The CLI
commands named below that read a tenant (`msx vra plan`, `msx leaver-check`,
`msx gates replay`, `why-failed`) were removed: the CLI runs `serve`, `worker`, `mcp`,
`paths` and `gates show|validate` (`src/msx_agent/cli.py`). The patch rollback guard
was removed too; the catalog lists
`patch-rollback` as planned (`src/msx_agent/catalog.py`).

## [2026-10-01]

### Changed

- Completed the Option A portal migration: the packaged React application is now
  the only FastAPI-served operator UI and the default for `uv run msx serve`.
  The legacy no-build SPA, its runtime mode, and source-string checks were removed.
- The release gate now builds the React bundle once, proves the wheel contains the
  complete hashed asset and font set with no legacy payload, and runs the Python
  portal suite against the same single served surface.
- Runtime judgment now accepts only deterministic rules or typed TypeSafe Jev.
  Ollama and Anthropic text transports remain available solely to the compile-time
  policy compiler; CLI and portal selectors, health flags, and playbooks no longer
  expose or call them.
- Patch-rollback is explicitly rules-only: its typed rollout verdict maps directly
  to a fixed action and code-templated rationale, with no no-op text-model pass.

## [2026-09-22]

### Added

- Customer-owned `ScenarioPolicy` gates for vulnerability remediation: deterministic hard
  predicates remain separate from bounded TypeSafe Jev judgment questions, while code owns
  answer validation, composition, confidence disposition, and retained policy hashes. With
  no customer policy, the packaged active default preserves prior behavior; active customer
  documents live under `<parent of MSX_STATE>/gates/` and invalid present documents fail
  closed.
- `msx gates show|validate|replay`, including replay and candidate-policy diff,
  plus a strict example at `docs/examples/gates/vuln-remediation-strict.json`.
- A lazy-loaded portal Gates panel and API expose policy origin, version, status, provenance,
  readable hard/judgment gates, hash, and structured replay results. Every shared plan card
  now retains and displays gate composition, disposition, confidence, fired gates, and a
  path to the active policy—even for wait/block plans with no writes.
- TypeSafe Jev (`jev-1.13.0`, version-pinned) is the recommended runtime judgment
  backend for vulnerability-remediation plans. One System One request returns an
  `action` Choice plus `exploit_active`, `severity_warrants_expedite`, and
  `exposure_broad` Nouls. The retained rationale is generated entirely by code;
  artifacts now carry additive `confidence` and `signals` fields, while old
  artifacts continue to load with `null` / `{}` defaults.
- The portal and CLI expose `typesafe`; `/api/health` reports only whether
  `TYPESAFE_API_KEY` is present, and the served plan card renders judgment source,
  confidence, and each signal probability. Confidence below the trust policy's
  default 0.75 floor forces `approve_each` and records that policy basis.
- Remediation dispatch now builds a Jev Choice directly from every curated fix
  pack plus `none_of_these`. A real pack must clear
  `MSX_DISPATCH_MIN_CONFIDENCE` (default 0.8); refusal names the top two
  probabilities and threshold. The portal accepts free-text symptoms, sends the
  selected `rules|typesafe` judgment backend, and renders the chosen pack,
  confidence, full distribution, runner-up, or a persistent refusal state.

### Live verification

All calls used `uv run msx vra plan <CVE> --judgment typesafe` with a TypeSafe
key exported to the child process, for one Critical CVE with a verified public
exploit on three devices and one Medium CVE with no public exploit. Latency is end-to-end CLI wall time (including
Python/CLI startup), not a server-only claim. Because `action` has exactly two
options, the non-selected probability shown below is `1 - selected p`.

| CVE | Run | Action | p(expedite) | p(wait) | Confidence | Exploit active | Severity warrants expedite | Broad exposure | Wall (s) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| Critical, public exploit | 1 | expedite | 1.00 | 0.00 | 1.00 | 0.99 | 0.98 | 0.37 | 0.716 |
| Critical, public exploit | 2 | expedite | 1.00 | 0.00 | 1.00 | 0.99 | 0.98 | 0.38 | 0.604 |
| Critical, public exploit | 3 | expedite | 1.00 | 0.00 | 1.00 | 0.99 | 0.98 | 0.37 | 0.776 |
| Critical, public exploit | 4 | expedite | 1.00 | 0.00 | 1.00 | 0.99 | 0.98 | 0.36 | 0.646 |
| Critical, public exploit | 5 | expedite | 1.00 | 0.00 | 1.00 | 0.99 | 0.98 | 0.37 | 0.555 |
| Medium, no public exploit | 1 | wait | 0.01 | 0.99 | 0.98 | 0.03 | 0.03 | 0.20 | 0.584 |
| Medium, no public exploit | 2 | wait | 0.01 | 0.99 | 0.98 | 0.03 | 0.03 | 0.19 | 0.573 |
| Medium, no public exploit | 3 | wait | 0.01 | 0.99 | 0.98 | 0.03 | 0.03 | 0.21 | 0.615 |
| Medium, no public exploit | 4 | wait | 0.01 | 0.99 | 0.98 | 0.03 | 0.03 | 0.20 | 0.600 |
| Medium, no public exploit | 5 | wait | 0.01 | 0.99 | 0.99 | 0.03 | 0.03 | 0.19 | 0.574 |

Representative retained artifact fields:

```json
{
  "judgment_source": "jev:jev-1.13.0",
  "confidence": 1.0,
  "signals": {
    "exploit_active": 0.99,
    "severity_warrants_expedite": 0.98,
    "exposure_broad": 0.37
  },
  "rationale": "expedite (p=1.00, confidence 1.00). Signals: exploit activity 0.99; severity warrants expedite 0.98; broad tenant exposure 0.37. Evidence: CVE-YYYY-NNNNN, severity Critical, CVSSv3 9.8, 3 tenant devices exposed."
}
```

### Remediation dispatch live verification

Six direct live TypeSafe calls used the catalog-derived Choice, the default 0.8
threshold, and the same structured Windows device facts that the portal endpoint
supplies. Latency is end-to-end Python call time. The two unrelated/ambiguous
phrases refused; all four clear symptoms selected the intended pack.

| Phrase | Outcome | p(disk) | p(GRS) | p(none) | Confidence | Latency (s) |
|---|---|---:|---:|---:|---:|---:|
| System drive has 600 MB free; temp files filled storage | `disk-cleanup` | 0.98 | 0.00 | 0.02 | 0.97 | 0.344 |
| Feature update blocked below 1 GB; reclaim Windows temp | `disk-cleanup` | 0.99 | 0.00 | 0.01 | 0.98 | 0.230 |
| Company Portal Win32 install stuck 24h in GRS cooldown | `win32-grs-reset` | 0.00 | 0.97 | 0.03 | 0.96 | 0.168 |
| IME failed Win32 install in retry cooldown; disk healthy | `win32-grs-reset` | 0.00 | 0.96 | 0.04 | 0.93 | 0.128 |
| VPN certificate expired; storage healthy; no install pending | **REFUSED** | 0.00 | 0.00 | 1.00 | 1.00 | 0.146 |
| Disk critically low and Win32 install stuck; no primary issue | **REFUSED** | 0.00 | 0.00 | 1.00 | 0.99 | 0.207 |

Live served Chromium DOM for a dispatch:

```text
WIN32-GRS-RESET
Selected curated fix pack win32-grs-reset at confidence 0.96; runner-up none_of_these=0.03.
judgment: jev:jev-1.13.0
confidence: 0.96
choice probabilities: none of these 0.03 · disk cleanup 0.00 · Win32 GRS reset 0.97
runner-up: none of these 0.03
```

Live served Chromium DOM for a refusal:

```text
Dispatch refused — no fix pack proposed.
symptom does not map to a curated fix pack; top candidates: none_of_these=1.00, disk-cleanup=0.00; confidence 1.00; threshold 0.80
Clarify the observed symptom or choose rules fallback explicitly.
```

The refusal page was also inspected at 1440×1200: controls, candidate
probabilities, threshold, and catalog were legible with no overlap or clipping.

## [2026-08-07]

### Added

- Portal, CLI, scheduler, and guarded MCP execution now share one durable plan
  execution coordinator and canonical run receipt. One plan has one claim and
  one worker across adapters; queued work recovers after restart, while an
  unconfirmed external write is marked uncertain and never replayed blindly.
- Standing-grant authorization and daily capacity are re-read atomically at the
  mutation boundary using `MSX_TENANT_TIMEZONE` (default `UTC`). Exact grant
  identity/version, expiry, target scope, change window, per-run cap, and daily
  cap must still hold before a write; legacy schedule reservations continue to
  consume the shared ledger during migration.

### Changed

- Scheduler authorization refusals park with a legal next step instead of being
  reported as execution failures. Guarded MCP deployments add execute, run
  status, and verify tools; read-only mode continues to omit all write tools.

## [2026-08-04]

### Added

- Patch rollback guard (`patch-rollback`) composes deployment tracking evidence into an
  approval-gated, dry-run-first update-ring pause, disruptive rollback with managed-device
  sync activation, or gentler reboot-deadline plan. The canonical plan lifecycle, Audit
  ledger, served portal, and React preview all expose assess → approve → execute → verify.
- Learn-cited v1.0 Windows Update for Business configuration GET/PATCH and assignment
  reads, Graph PATCH/syncDevice execution, and persistent recovered state. Rollback
  fails closed when ring assignment scope cannot prove cohort coverage,
  partial sync retries retain their audit checkpoint, and deadline softening cannot shorten
  an already gentler policy. Reboot-pressure plans retain an explicit operator attestation.

## [2026-08-03]

### Added

- Compliance rescue closes the product's mature access-diagnosis loop: a proven
  managed-device compliance cause now produces a dry-run-first, approve-each plan,
  executes documented Intune sync/reboot/signature actions, and re-reads compliance
  plus sign-in evidence until the user's access is green or verification fails honestly.
  Both served portal surfaces expose Diagnose → Rescue → Approve → Execute → Verify,
  with Learn-cited receipts and persistent audit artifacts.
- §9 recon for the next write-bearing scenario wave (`docs/write-scenarios-recon.md`):
  five chosen scenarios (compliance rescue, remediation dispatch, Graph-native user
  containment, stale-device offboarding sweep, patch rollback guard) with verified
  Graph surfaces, delegated scopes, consent models, and demand evidence; MDE response
  actions recorded as a separate non-Graph integration epic.
- Design for the two automation surfaces (`docs/automation-surfaces-design.md`):
  scheduled runs (standing grants gain scope/caps/expiry; new `notify_window` trust
  rung; scheduler as a plan-minter into the unchanged lifecycle) and the MCP task
  library (task-level tools as the third thin adapter, tools-only lowest common
  denominator, out-of-band approval URL as the universal consent path, Entra OBO
  design for the live milestone).

### Changed

- Standing class approvals are now bounded grants with a 90-day default expiry,
  typed target caps, tenant-local change windows, and backward-compatible loading
  for legacy unbounded records. The trust ladder now orders `notify_window`
  between `approve_class` and the renamed `autonomous` rung, with deterministic
  proceed/wait/park decisions for the scheduler.

## [2026-07-22]

### Added

- Patch exposure surface completion across both portal surfaces (served SPA + React preview):
  option/type selector for CVE vs recommendation, per-event/digest runs, run-button
  feedback, explicit empty and error states, persisted selection/history state, and full
  cohort report view with failed + uncovered drill-downs and evidence receipts.
- Patch exposure runs now record into Monitor outbox with scenario attribution and maintain
  alerting compatibility through both `/api/patch-exposure/run` and
  `/api/patch-exposure/runs` endpoints.
- Scenario catalog now marks Patch intelligence as `live` under the name “Patch exposure
  brief,” with grounding updated to its dedicated recon.
- Served static contract checks now include `patch-intelligence` tab/view coverage and patch-exposure
  endpoint usage, plus React component/API view tests for the parity slice.
- Leaver assurance now verifies seven offboarding surfaces through Graph GETs only:
  account disablement, session revocation, post-offboard sign-ins, group memberships,
  app assignments, licenses, and managed devices. Each removed or residual verdict
  carries the API evidence and Microsoft Learn receipt.
- CLI (`msx leaver-check`), typed API endpoints, and Leaver views in both the served
  no-build SPA and React preview. Assurance runs offer per-event or digest cadence and
  record their lines in the Monitor outbox.

### Changed

- Regenerated `docs/SCENARIOS.md` from typed catalog source and updated portal docs/CI gates
  to include Node/React parity checks: `npm ci`, `typecheck`, `lint`, `test`, and `build`.
- Outbox entries now carry the scenario that recorded them; the Monitor outbox
  shows a per-entry source chip and, once more than one source has recorded,
  a source filter with counts (pre-label entries render as "unlabeled").
- A failed plan now explains itself: when Verify finds the tenant no longer
  matches (for example an outside admin removed an expedite-ring member), the
  plan shows a failure banner naming the failing checks, the execution record,
  the check list, and the undo plan. Both frontends at parity.
- Remediate gains the Reject path: a governed plan can now be declined at
  proposed / dry-run / approved with a recorded reason (`POST
  /api/vra/plans/{id}/reject`), closing the lifecycle dead end where the only
  way past an unwanted plan was to approve it. Rejected is
  terminal: approve/execute are refused (409), the reason lands in the plan's
  transition history, and the audit ledger shows the REJECTED pill. Both
  frontends at parity.
- Promoted `leaver-assurance` from `planned` to `live`; catalog grounding now points
  to the leaver-assurance recon.

## [2026-07-20]

### Added

- Operating loops for the three newest scenarios, to the operating-loop bar (iron
  rule 6): the Provision picker is now the fleet's live Autopilot deployment table
  with per-device "Why?"; the fleet brief gains a save-snapshot → reconcile cycle
  against your own baseline; the watchdog gains a run-date scrubber that recomputes
  the runway. Fleet and watchdog runs record their digest or per-event notifications
  in the Monitor outbox — a run has consequences, not just a rendering.

- Portal flows for the three newly-live scenarios, in both the served SPA and the React
  preview: Provision (Autopilot why-failed with a device picker), Fleet (posture brief and
  net-change brief with per-event/digest cadence), and Watchdog (Apple renewal runway with
  runbooks). Catalog cards now open their flow directly, and a test enforces that no live
  scenario can ship without one.
- React preview gains the Catalog view, restoring parity with the served SPA.

### Changed

- Promoted provisioning diagnosis, the Apple expiry watchdog, and the fleet posture
  brief from `planned` to `live` in the scenario catalog: each shipped with tests and
  Learn-cited receipts, so their catalog grounding now points at their cited
  surfaces instead of the pre-ship checklist.

## [2026-07-15]

### Added

- Read-only fleet posture and change briefs joining Intune compliance and discovered
  apps, Defender exposure, and Conditional Access failures, with Learn receipts and
  rendered per-event or digest notification modes.

## [2026-07-14]

### Added

- Scenario catalog in typed, API, and human-readable forms so operators can see exactly what is live, planned, grounded, and governed.
- Deployment tracking, rendered notification outbox, and agent-assisted root-cause analysis so an approved remediation can be followed through to device-level outcomes.
- Read-only `why-failed` Windows Autopilot provisioning diagnosis with typed deployment-event evidence, causal findings, and Microsoft Learn receipts.
- Read-only Apple expiry watchdog: a receipt-backed renewal runway for Apple MDM push certificates, VPP tokens, and DEP/ADE tokens, with per-event or digest notices and human renewal runbooks.
- Preview React 19 + strict TypeScript operations portal in `frontend/`, with Diagnose, Remediate, Monitor, and Audit parity against the served SPA while preserving guarded lifecycle, receipt, deployment-tracking, notification, theme, and explicit error-state behavior.

### Changed

- Portal health now reports judgment-backend availability and the UI explains unreachable backends so silent rules fallback is visible to the operator.

## [2026-07-13]

### Added

- Product design language based on transferable operator concepts—graduated consent, digest notifications, object-local configuration, and plain names—without copying vendor trade dress.

## [2026-07-12]

### Added

- FastAPI operations portal and served operator UI over the existing chassis so browser and CLI workflows share the same guarded plan lifecycle.
- Portal CI smoke coverage so the API health endpoint and static entry point are exercised on every push.

## [2026-07-11]

### Added

- Typed LLM judgment seam with deterministic rules fallback so a model can recommend action without inventing evidence or writes.
- Trust-ladder policy for approve-each, approve-class, and notify-only operations so every autonomous action retains human-grant provenance.
- Leaver-assurance reconnaissance with verified Microsoft Graph surfaces and explicit licensing and Exchange Online limits.

## [2026-07-10]

### Added

- Day-one operations-agent chassis: receipt-backed access diagnosis, deterministic remediation verbs, and the proposed-to-verified plan lifecycle so every claim and write is reviewable and reversible.
