# Monitoring, reporting & agent-assisted RCA (designed 2026-07-12)

The ask: enterprise needs solid monitoring and reporting. Beyond `verify`, track
the update deployment **to completion** — progress dashboard, notification options
(Teams, webhook/alert) — and open the third area: **agent-assisted root cause
analysis and mitigation**.

## Why this pillar exists

- **Many problems are self-solvable** in well under an hour if the operator is
  pointed to the right evidence and the documented fix, instead of waiting on a
  support queue.
- **The telemetry exists but is siloed by product** — and many failure
  scenarios have cross-product dependencies: Entra is under everything, and a
  device's Intune and Defender channels share its connectivity. No single
  product's dashboard can see a failure whose cause lives in a neighboring silo.

That is the same thesis msx-agent was founded on (licensing/product boundaries
block cross-product scenarios) applied to telemetry. The agent's edge is the
same edge: it reads across the silos on the customer's own consented APIs and
does the intersection reasoning no single product console does. And it passes
the pillar law: troubleshooting has **daily operational cadence**.

Positioning note: this is customer **self-help** for operations — "resolve it
now instead of waiting in the queue" — never a support-org replacement pitch
and never a security console.

## Three capabilities

### 1. Deployment tracking to completion

`verify` proves the deployment *exists and is aimed correctly*; tracking proves
it *lands*. Documented surface: the Intune report export API —

- `POST /deviceManagement/reports/exportJobs` (documented on both /beta and
  v1.0) with `reportName` ∈ `QualityUpdateDeviceStatusByPolicy` ("Windows
  Expedited Update Report"), `QualityUpdateDeviceErrorsByPolicy` ("Windows
  Expedited update failures"), `QualityUpdatePolicyStatusSummary`; envelope:
  create job → poll `exportJobs('{id}')` until `status: completed` → download.
  Sources: https://learn.microsoft.com/intune/device-management/reports/export-graph-apis
  and https://learn.microsoft.com/intune/device-management/reports/ref-graph-available-reports
- Row semantics (Service/Client State & Substate, **Hex Error Code**, last
  check-in): https://learn.microsoft.com/windows/deployment/windows-autopatch/monitor/windows-autopatch-windows-quality-update-status-report
- The expedite monitoring workflow itself:
  https://learn.microsoft.com/intune/device-updates/windows/configure-expedite-policy#manage-expedite-policies

When built, each poll creates the export job for the executed plan's ring group,
polls it to `completed`, downloads the report, and maps its rows onto per-device
states (offering → downloading → installing → installed, or failed with its hex
error code) for the dashboard, notifications, and RCA.

Now (2026-10-15): not built. The catalog lists Deployment tracking as `planned`
(`src/msx_agent/catalog.py`), and the Notifications page shows that status. msx
creates no export job and has no poll route or rollout dashboard. Patch exposure
counts a targeted device as "report unavailable" rather than guess its install
state (`chassis/patch_exposure.py`). RCA takes a report row the caller supplies
(`DeviceRow` in `monitor/rollout.py`).

### 2. Notifications (Teams / webhook)

Delivered to the channels an admin configures (none until one is chosen), with
every attempt recorded in the outbox: where it went, what answered, and whether
it was delivered, failed, or not sent and why. None needs a tenant permission:

- Teams: `POST` an Adaptive Card message to the channel's Workflows webhook URL
  ("Send webhook alerts to a channel"); 28 KB at most, Teams' limit (longer text is
  cut; the outbox keeps all of it); when throttled, retried after 1 s, Teams'
  throttle window, then doubling (`TEAMS_MESSAGE_BYTES`, `FIRST_RETRY_S` in
  `monitor/notify.py`) — https://learn.microsoft.com/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook
- No email: Graph `sendMail` would need `Mail.Send`, which msx isn't granted.
- Webhook: generic JSON POST (our own contract; feeds SIEM/ITSM later). The
  event carries its outbox `dedup_key`, so a receiver can drop a second copy.

A Teams or webhook host must resolve only to public addresses: msx refuses a
loopback, private, link-local or otherwise non-global answer ("refused: not a
public address") and connects to the address it checked.

One sender at a time claims an entry. A request delivers within what is left of
its deadline, after any lock it holds is released; the worker's pass gets the
bound for work no caller gave a deadline, 60 s, the proxy's request limit
(`deadline.default_deadline`, `hosting.EDGE_REQUEST_TIMEOUT_S`). An answer the
channel may take later (a throttle or an outage) stays pending, and the worker
retries it on its poll cadence (10 s, doubling to 10 minutes: `hosting.POLL_SECONDS`,
`hosting.IDLE_CEILING`)
for as long as it stays retryable, before it runs schedules. An unchanged event is
sent once per tenant day (the day in `MSX_TENANT_TIMEZONE`; UTC's until it is
set). A notify-window grant is refused while no channel is set up, and a
notify-window run executes only if one of its own notifications was delivered;
otherwise it parks for approval with what each send
met. The Notifications page shows each channel's latest outcome; only an admin
changes where notifications go.

Events, when deployment tracking is built: deployment reaches 50%, a device
fails, deployment completes, each once per deployment. Now (2026-10-15) the
events are the notification lines of fleet brief, expiry watchdog, leaver
assurance and patch exposure runs, of scheduled runs, and of a plan that didn't
run for want of a Microsoft sign-in or an API grant (`portal/app.py`,
`schedule/runner.py`, `plan/execution.py`).

### 3. Agent-assisted RCA (the troubleshooting experience)

The diagnosis chassis, aimed at the failed deployment. The structural novelty
is an explicit **cross-product dependency map** the reasoner walks to run differential diagnosis. (Now: `monitor/rca.py` reasons
directly over the evidence it gathers below; the unused map was removed on
2026-10-15, #88.)

- Failure signal: report row `HexErrorCode 0x80072EE2` (WININET_E_TIMEOUT —
  the Windows Update Agent couldn't connect to Windows Update, Configuration
  Manager or WSUS; documented mitigation: the device must reach its update
  source through any proxy and firewall, with Learn's endpoint list for
  Microsoft's public update servers). It is the only code msx has a runbook for
  (`WU_ERROR_KB`); for any other code, or none, the cause says msx has no runbook
  and links Learn's Common Windows Update errors.
  Source: https://learn.microsoft.com/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors#0x80072ee2
- Differential over shared dependencies, using surfaces we already cite. Fresh
  means within the tenant's own compliance check-in threshold
  (`deviceComplianceCheckinThresholdDays`, `chassis/checkin.py`):
  - Intune `managedDevice.lastSyncDateTime` fresh → device online + the
    Intune management channel (and the Entra identity under it) is healthy.
  - MDE `machine.lastSeen`/`healthStatus` fresh/Active → Defender cloud
    connectivity healthy.
  - Both shared dependencies healthy + WU timing out ⇒ the failure is
    **selective egress** (proxy/firewall filtering of WU endpoints), not an
    offline device, not identity, not enrollment. That inference — exonerate
    the shared dependencies, isolate the leaf — is exactly what a siloed
    console can't do.
  - Either channel stale or missing ⇒ suspect an offline device or broader
    connectivity. With no threshold named, or no last-seen time, msx says it
    can't tell.
- Where it runs now: `POST /api/rca/update-failure` and the MCP tool
  `msx_diagnose_device`, each given the failing row. No portal screen calls it
  yet, since msx doesn't read the report rows (§1).
- Output: the same typed findings-with-receipts as the wedge, plus a
  **mitigation** block quoting the documented steps (allow the WU endpoint
  list) and the operational next step (retry via a fresh poll once network
  allows). Mitigation *verbs* (e.g., Intune firewall-rule remediation) are a
  follow-up — they need their own §9 pass on the settings-catalog surfaces.

The `=== LLM JUDGMENT SEAM ===` appears here too: `_reason` is deterministic
rules over the gathered evidence today; the LLM drops in later under the same
typed-output contract.

## Boundaries

- Deployment status comes only from the tenant's Intune report export; msx
  never shows a device state it hasn't read (it reads none yet, §1).
- Notifications go only to the channels an admin set up (Teams Workflows
  webhook, webhook), never through a Graph call; every send
  is recorded in the outbox (Postgres with `DATABASE_URL`, otherwise
  `notifications_outbox.jsonl` in the portal data directory).
- RCA is read-only; mitigations are documented recommendations, not writes.
