# Patch exposure brief — §9 recon (2026-07-22)

`patch-intelligence` is the remaining planned catalog scenario without a verified
surface map or build design. This pass scopes it as a read-only answer to one
operator question:

> **Where are we still exposed, how urgent is it, and is deployment actually
> closing the gap?**

The customer-facing name should be **Patch exposure brief**. Keep
`patch-intelligence` as the stable internal scenario ID if changing it would add
migration noise. "Intelligence" describes the reasoning layer; "patch exposure
brief" tells an endpoint administrator what they will get.

This is §9 recon only. No scenario code lands in this change.
All surfaces below were checked against public Microsoft Learn pages on
2026-07-22.

**Now (2026-10-15):** the brief is live: catalog `patch-intelligence`, the
portal's Patch exposure page and the MCP tool `msx_assess_exposure`
(`src/msx_agent/chassis/patch_exposure.py`). Where it differs from the sketch
below: there is no `msx patch-exposure` command and React is the only portal
UI; coverage is the tenant's expedite policies whose release is on or after the
one carrying Defender's fixing KB, read through their assignments (nested
groups, exclusions, All devices); machine details come from one Defender
machine list, not a GET per machine; a CVE's urgency reads exploit flags,
CVSS v3 and severity, not EPSS, and a recommendation brief is always
`PLANNED/MONITOR`; discovered apps aren't read; and msx doesn't read the
quality-update report export yet, so a targeted device's deployment state is
"report unavailable", never assumed stale.

## Positioning boundary: never a patch catalog

This scenario correlates tenant evidence. It does not supply patch content or
become another system of record for what software updates exist.

It will **never**:

- enumerate a vendor's available patch catalog, supported-products catalog, or
  package library;
- source, host, repackage, publish, approve, or distribute update binaries;
- scrape vendor advisories into a competing update metadata feed;
- claim that an Intune discovered-app version proves a patch is available;
- replace Patch My PC, Microsoft Update, Windows Update for Business, Intune,
  Configuration Manager, or another deployment tool;
- create or assign an update policy from this read-only scenario. If an operator
  elects to remediate a supported Windows vulnerability, that is a handoff to
  the existing governed `vuln-remediation` plan lifecycle, not a hidden write
  from the brief.

It **does** explain the delta between Defender's observed exposure and Intune's
observed deployment state: which affected devices are targeted, installed,
failing, stale, or uncovered; why the exposure is urgent; and whether the gap is
closing between runs. Receipts link every conclusion to the tenant read that
supports it.

## Docs-density verdict: STRONG demand signal, fragmented execution

Microsoft documents this operational loop from several directions:

- Defender Vulnerability Management continuously prioritizes recommendations by
  threat, breach likelihood, business value, EPSS, internet exposure, and asset
  criticality, then shows exposed-device and projected exposure-impact data:
  https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-security-recommendation
- Defender exposes organization-wide recommendation and vulnerability APIs,
  including recommended version, public-exploit state, exposure impact,
  exposed machines, CVSS, EPSS, and machine references:
  https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-recommendations
  and
  https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities
- Microsoft documents a Defender-to-Intune remediation workflow because
  security teams need to hand exposure to endpoint operations, but submitting a
  remediation request does **not** deploy anything; an Intune administrator must
  still approve or reject and start deployment:
  https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-remediation
- Intune documents separate profile, assignment, report-export, per-device
  update-state, error, and compliance surfaces. The Quality update status report
  is explicitly a per-device view and refreshes on a four-hour cadence:
  https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/monitor/windows-autopatch-windows-quality-update-status-report

That density is the signal: Microsoft has first-class exposure prioritization,
remediation handoff, deployment intent, deployment progress, and failure
reporting, but the operator still has to reconcile those surfaces. The product
wedge is the cross-product explanation and durable delta, not another list of
patches.

## Verified read surfaces and version posture

Microsoft Defender for Endpoint uses its own versionless `/api` surface. The
`v1.0` and `beta` labels below apply to Microsoft Graph/Intune. Every `/beta`
call is version-pinned in the proposed build; no implicit "latest" alias is
allowed.

| Question answered | Surface and evidence | Version posture | Microsoft Learn source |
|---|---|---|---|
| What recommendations affect this tenant, and what should move first? | `GET https://api.security.microsoft.com/api/recommendations` (or `/{id}`): `recommendationName`, `recommendedVersion`, `remediationType`, `status`, `publicExploit`, `activeAlert`, `exposureImpact`, `exposedMachinesCount`, `exposedCriticalDevices`, `tags` | Defender `/api`; no Graph v1/beta selector | https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-recommendations and https://learn.microsoft.com/en-us/defender-endpoint/api/get-recommendation-by-id |
| Which CVEs are present and urgent? | `GET https://api.security.microsoft.com/api/vulnerabilities` (or `/{cveId}`): severity, CVSS v3/vector, exposed machines, publication/update dates, public/verified exploit, EPSS, remediation status | Defender `/api`; no Graph v1/beta selector | https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities, https://learn.microsoft.com/en-us/defender-endpoint/api/get-vulnerability-by-id, and https://learn.microsoft.com/en-us/defender-endpoint/api/vulnerability |
| Which endpoints are exposed? | `GET /api/vulnerabilities/{cveId}/machineReferences`, followed by `GET /api/machines/{id}` for `aadDeviceId`, `lastSeen`, `healthStatus`, `riskScore`, `exposureLevel`, `deviceValue`, OS version/build, and tags | Defender `/api`; no Graph v1/beta selector | https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines-by-vulnerability and https://learn.microsoft.com/en-us/defender-endpoint/api/machine |
| What device inventory and compliance context does Intune have? | `GET /v1.0/deviceManagement/managedDevices`: `azureADDeviceId` join key, `osVersion`, `complianceState`, `lastSyncDateTime`, management state/agent | Graph **v1.0**; use this stable surface | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0 |
| What installed application versions does Intune observe? | `GET /v1.0/deviceManagement/detectedApps`: display name, publisher, version, platform, device count; relationship can enumerate managed devices for a detected app | Graph **v1.0**; context only, never treated as a patch-availability catalog | https://learn.microsoft.com/en-us/graph/api/intune-devices-detectedapp-list?view=graph-rest-1.0 |
| What expedited Windows update deployment was intended and assigned? | `GET /beta/deviceManagement/windowsQualityUpdateProfiles`; profile fields include selected quality-update release/deployable content, reboot deadline, and `assignments` relationship | Graph **beta**, explicitly pin `/beta`; re-verify before live-tenant use | https://learn.microsoft.com/en-us/graph/api/intune-softwareupdate-windowsqualityupdateprofile-list?view=graph-rest-beta and https://learn.microsoft.com/en-us/graph/api/resources/intune-softwareupdate-windowsqualityupdateprofile?view=graph-rest-beta |
| Is the deployment landing, stalled, or failing? | `POST /v1.0/deviceManagement/reports/exportJobs`, poll the returned export job to `completed`, then download the selected report. Use `QualityUpdateDeviceStatusByPolicy`, `QualityUpdateDeviceErrorsByPolicy`, and `QualityUpdatePolicyStatusSummary`. This POST creates a report job only; it does not mutate tenant configuration. | Export endpoint is documented on **v1.0 and beta**; prefer and pin **v1.0**. The report-name registry page currently shows `/beta`, so validate names in tests and re-verify in the tenant before relying on them. | https://learn.microsoft.com/en-us/intune/device-management/reports/export-graph-apis and https://learn.microsoft.com/en-us/intune/device-management/reports/ref-graph-available-reports |
| What does each quality-update state mean? | Per-device update status/build, readiness, last Intune check-in, client/service state and substate, installed time, and hex error code | Report semantics, not a separate mutable API | https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/monitor/windows-autopatch-windows-quality-update-status-report and https://learn.microsoft.com/en-us/intune/device-updates/windows/configure-expedite-policy |

### Interpretation limits

- MDE `aadDeviceId` and Intune `azureADDeviceId` are the documented join. A
  missing join is an explicit `unmatched` cohort, never silently dropped.
- The documented recommendation response does not expose a CVE ID or a verified
  recommendation-to-CVE join. V1 must not infer one from product names. Treat
  recommendation and CVE inputs as a typed union: a recommendation brief may
  use its aggregate exposure fields; a device-level CVE brief uses the verified
  CVE → machineReferences path.
- `lastSeen`, Intune `lastSyncDateTime`, and the quality-report refresh timestamp
  must be rendered. Stale evidence cannot support a confident "patched" claim.
- A compliance state is broad device posture, not proof that a specific CVE is
  remediated. Specific closure comes from the quality-update report and the
  subsequent disappearance/reduction of Defender exposure.
- Intune discovered apps describe observed inventory. They do not say that a
  newer third-party package exists or that this product can supply it.
- The Graph client's `write_calls` guard classifies every non-GET as a write.
  Report export is a POST that creates a report job, not a configuration change:
  the adapter may allowlist export-job POST as a non-configuration report
  operation, but it must keep tenant configuration writes separately observable.
- Defender exposure can move while a deployment runs because new vulnerabilities
  and devices appear. The brief reports both absolute counts and run-to-run cohort
  movement rather than promising a monotonic score.

## Build sketch

### Evidence sources

Every subject comes from the tenant. Read only documented surfaces, each cited in
`src/msx_agent/sources.py` and recorded in `docs/m365-permissions.md`:

- Defender vulnerability by CVE and its machine references (the CVEs offered are
  the ones on the tenant's devices);
- Defender machines for Entra joins, device value, exposure, risk, and freshness;
- Defender recommendations (`GET /api/recommendations`) for recommendation mode;
- Intune managed devices for join/compliance/check-in;
- Intune discovered apps only where an installed-version receipt is useful, never
  as an update catalog;
- the `/beta` quality-update profiles and their assignments for deployment intent;
- quality-update report rows from the report export job: the request
  (`reportName`, explicit selected columns, profile filter), freshness, Entra
  device ID, client state/substate, installed time, and error code. Until that
  job lands, the brief shows devices without deployment evidence rather than
  invented rows.

Tests must cover an exposed machine that no profile targets, so the core
`exposed AND NOT targeted` cohort is mechanically testable.

### Domain shape: gather → reason → receipts

Create `src/msx_agent/chassis/patch_exposure.py` with typed models such as
`PatchExposureEvidence`, `ExposureCohort`, `UrgencyVerdict`,
`PatchExposureRun`, and `PatchExposureDelta`.

**Gather**:

1. Accept a typed recommendation-or-CVE input. Recommendation mode reads only
   documented aggregate recommendation fields; CVE mode reads the CVE and
   affected machine references. Do not fabricate a cross-resource join.
2. On the CVE path, read affected machine references, then machine details.
3. Join MDE machines to Intune devices by Entra device ID, 20 lookups to a
   request ("Mapping exposed machines to Intune", below).
4. Read the pinned `/beta` update profile and assignments to establish intent.
5. Read pinned `/v1.0` report evidence through the report export job (create,
   poll, download), recorded as a report operation rather than a configuration
   write.
6. Carry every source call, selected field, and observation timestamp into typed
   evidence. Tests assert that no run makes a tenant configuration write.

**Reason** across two axes, kept separate in the model:

- **Urgency**: exploit verification/public exploit, EPSS/CVSS/severity,
  active-alert and internet-facing signals, critical-device count/device value,
  exposed count, evidence freshness.
- **Coverage/state**: exposed, targeted, offering/installing, installed, failed,
  not targeted, unmatched, and stale. A high-urgency CVE with uncovered or
  failing devices is `ACT NOW`; high urgency with complete/fresh coverage is
  `WATCH FOR DEFENDER CLOSURE`; low urgency with no public exploit is
  `PLANNED/MONITOR`, not manufactured alarm; so is a CVE Defender neither lists nor
  counts on any device (its devices were patched after the CVE list was read). Exposure
  Defender counts but lists no device for is still exposure. A device on which Defender names no
  fixing KB for the CVE is in a "no fixing KB" cohort, never uncovered: no
  quality update fixes it there, so the brief names the software to update.

**Receipts**:

- Every urgency factor cites the vulnerability or recommendation call.
- Every device cohort cites machine references, machine detail, Intune join,
  profile assignment, and report row as applicable.
- Every ruled-out explanation is shown: for example, "targeted but not yet
  installed" is different from "not targeted"; stale data is different from a
  failed deployment.
- Keep the `=== LLM JUDGMENT SEAM ===` marker. A future model may phrase the
  brief but cannot alter evidence, cohort membership, urgency gates, or receipts.

### Mapping exposed machines to Intune (designed 2026-10-28)

**For:** whoever runs a patch exposure brief on a CVE, from the portal or the MCP.
**Why:** the brief asked Intune about each exposed machine in a request of its own,
one after another: a CVE on N machines with Entra ids cost N Graph requests on top
of the eight the rest of the brief sends (measured on the fake tenant: 308 requests
for 300 machines). Graph answers slowly, and a portal run gets the request's
deadline for all of them. What the brief concludes doesn't change; how many
requests carry the lookups does.

**PX-1 Twenty lookups to a request.** For each distinct Entra device id among the
exposed machines Defender lists, msx asks Intune the question it always has,
`GET /v1.0/deviceManagement/managedDevices?$filter=azureADDeviceId eq '{id}'`, now
inside `POST /v1.0/$batch`, 20 to a batch: Learn's limit ("JSON batch requests are
currently limited to 20 individual requests",
[JSON batching](https://learn.microsoft.com/graph/json-batching)). N ids cost
⌈N/20⌉ requests instead of N; 300 cost 15. A machine Defender lists without an
Entra id isn't looked up, as before (unmatched). Batches go one after another.
Throttling doesn't change: Learn evaluates each request in a batch against the
limits on its own
([throttling and batching](https://learn.microsoft.com/graph/throttling#throttling-and-batching)),
and Intune's devices allow 2,000 requests per 20 seconds per app per tenant
([limits](https://learn.microsoft.com/graph/throttling-limits#intune-devices-service-limits)).

**PX-2 Each device cites its own request.** A managed device's receipt cites the GET
that returned it, the filtered URL above, as it did when that GET went alone. msx's
transcript records every GET it sends inside a batch, so no receipt cites a request
msx didn't make. The batch is how the requests travelled, not evidence: no receipt
cites it.

**PX-3 A batch is read answer by answer.** Learn: a batch answers 200 even when
requests inside it fail, and its answers "might appear in a different order than the
requests". msx matches each answer to its request by `id`. Requests answered 429, 503
or 504 go again in the next batch after the longest `Retry-After` among them, as
Learn's throttling guidance says ("retry all the failed requests in a new batch
after the longest retry-after value"), or after msx's backoff when none gives one,
within the caller's deadline: the rule a lone read already follows. Any other failed
answer fails the run as that GET alone would (404 as a missing route, others with
Microsoft's error code), and so does a batch that has no answer for one of its
requests. An answer that links a next page is read to its end.

**PX-4 Still a live read.** The answers are this run's own. A device is stale when
the `lastSyncDateTime` Intune gives now is older than `INTUNE_STALE_AFTER`, as
before. Patch exposure never reads the kept inventory
(`docs/inventory-sync-design.md`, INV-13): a copy up to 6 hours old would call a
device stale that has checked in since.

**PX-5 Not chosen.**

- *One filtered list* (`$filter=azureADDeviceId in (…)`, or a chain of `or`). The
  [List managedDevices](https://learn.microsoft.com/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0)
  page documents no query options, and Learn's
  [known issues](https://learn.microsoft.com/graph/known-issues#some-limitations-apply-to-query-parameters)
  say unsupported query parameters "might fail silently" and limit `in` to 15
  expressions by default. That's fewer devices per request than a batch carries,
  and a filter Intune silently ignored would page through the whole fleet. It
  wasn't tried on a tenant: a pass there would still need the batch as its
  fallback, and the batch needs fewer requests anyway.
- *Paging the whole list once.* For D managed devices at Intune's page size P that
  is ⌈D/P⌉ requests, one after another (each page names the next), against ⌈N/20⌉
  batches, so listing sends fewer only when N > 20·D/P, and it reads every device's
  record to use N of them. Learn doesn't document P for managedDevices, so the
  break-even isn't known, and the pilot tenant can't measure it: its 2 enrolled devices
  fit one page whatever P is. Revisit with a measurement on a tenant that has more
  managed devices than one page holds.

| Rule | Test |
|---|---|
| PX-1 | Fake tenant (`tests/test_live_reads.py`): for 1, 20, 21 and 300 exposed machines a run sends ⌈N/20⌉ `$batch` requests of at most 20 lookups, no `managedDevices` request alone, and the same other requests as before; two machines with one Entra id are looked up once; a machine without one isn't looked up. |
| PX-2 | Every managed-device receipt cites the filtered GET for its own device, and every call a receipt cites is on the transcript. |
| PX-3 | `LiveGraphClient.get_each` (`tests/test_live_graph.py`): answers in reverse order reach their own requests; a 429 asking 3 s and one asking 7 s go again together after 7 s, a 503 with no `Retry-After` after the backoff; a wait past the deadline fails, naming it; a 403 fails with its code and a 404 as a missing route; a batch missing an answer fails; a linked next page is read; a Defender URL, or two Graph versions, are refused. |
| PX-4 | 45 exposed machines: the cohorts, urgency and stale devices equal those of the same run with each lookup sent alone; devices whose last Intune sync is past `INTUNE_STALE_AFTER` are stale, in whichever batch they were asked about. |

### Devices msx can't match to Intune (designed 2026-10-29)

**For:** whoever reads a patch exposure brief or its per-event notifications.
**Why:** the `unmatched` cohort held three kinds of key: Defender's machine id (a
machine Defender's listing doesn't show this person), the computer name (a machine
not joined to Entra) and the Entra id (a device Intune doesn't hold). Computer names
aren't unique, so two machines outside Entra with one name counted as one device in
the `ACT NOW` rationale and summary. And the delta compared only Entra-matched
devices, so a device msx can't match arriving or leaving never reached a
notification.

**PX-6 One key per device.** Every exposed device Defender lists has one key in every
cohort and in the delta: its Entra device id when Defender gives one, else Defender's
machine id (from `machineReferences`, or the machine listing; the same id). Never its
computer name. A device with an Entra id that Intune doesn't hold stays keyed by that
id: it is already in `exposed` under it, and a second key would count it twice.

**PX-7 Named as Defender names them.** `device_names` maps every key to Defender's
computer name: from the machine listing, or from `machineReferences` for a machine
the listing doesn't show this person. Where the portal lists a cohort's devices, it
shows that name.

**PX-8 The delta sees every exposed device.** Newly exposed and no longer exposed
compare the devices Defender lists exposed in each run, matched to Intune or not, so
per-event notifications report a device msx can't match arriving and leaving. A
device whose key changes between runs (joined to Entra since, say) reads as one
device leaving and another arriving. Runs saved before this change keyed a machine
outside Entra by its computer name: the first run after it, on a CVE with such a
machine, reports its machine id newly exposed and its name no longer exposed, once.

**PX-9 The delta names its devices.** Each device in the delta, its panel on the brief
and its per-event lines reads as Defender's computer name, from this run's
`device_names` or, for a device Defender no longer lists, the run before's. When
another device had the same computer name in either run (one renamed since counts
under both names), its key follows the name in parentheses, in full: `kiosk-01.contoso.example (<machine id>)`. So two devices never
read alike, and the notifier, which sends a line once a day, doesn't take one
device's line for another's. A device neither run names reads as its key. The delta
keeps these labels (`device_labels`), so a saved run reads the same later; a run saved
before them shows keys.

| Rule | Test |
|---|---|
| PX-6 | Fake tenant (`tests/test_patch_exposure.py`): two machines outside Entra under one computer name are two unmatched devices, keyed by machine id, counted as 2 in the rationale and summary; machines Defender's listing doesn't show are keyed by the referenced machine id; devices Intune doesn't hold are unmatched under their Entra ids and counted once. `tests/test_live_reads.py`: a machine outside Entra is keyed by its machine id. |
| PX-7 | The same runs name every unmatched key with Defender's computer name, from the listing or from `machineReferences`. |
| PX-8 | A machine outside Entra appearing between two runs is newly exposed, and leaving in the next is no longer exposed, each in a per-event notification. |
| PX-9 | Fake tenant (`tests/test_patch_exposure.py`): a machine outside Entra arrives and leaves under its computer name, leaving named from the run before; devices matched to Entra arrive under their computer names; a reimaged kiosk (old machine leaving, new one arriving under one name) two machines arriving under one name, and one arriving under the name another machine had before it was renamed, each show their machine id. `PatchExposureView.test.tsx`: the delta panel shows a device's label, and its id when it has none. |

### Operating loop and persisted run contract

A run is not a static page render. It records an immutable snapshot under the
existing portal data directory:

- run ID and observed-at timestamp;
- recommendation/CVE ID and source version posture;
- urgency verdict plus its factors;
- exposed device IDs partitioned into targeted, in progress, installed, failed,
  uncovered, unmatched, and stale cohorts;
- source freshness and report job/profile IDs;
- notification cadence (`per_event` or `digest`);
- hashes/fingerprints needed to compare the next run without duplicating events.

The next run loads the previous snapshot and renders a delta: newly exposed,
newly covered, newly installed, newly failed, no longer exposed, and evidence
that became stale. Send notification lines through the Monitor notifier, which
records each in its outbox. `per_event` emits only new material transitions; `digest` emits
one run summary. The cadence control lives on the Patch exposure brief itself,
not in a global settings page.

### Portal and CLI flow

- CLI: `msx patch-exposure [recommendation-or-cve] --notify
  per_event|digest`, with a read-only transcript assertion and a concise cohort
  table plus receipts.
- API: list/select recommendations, run a brief, read run history/delta, and
  inspect one run. All scenario endpoints reject any write transcript.
- Served SPA **and** React frontend: catalog card opens the same Patch exposure
  brief flow. Show a recommendation selector, observed-at/freshness banner,
  urgency verdict, exposure-vs-deployment cohort rail, device drill-down with
  receipts, prior-run delta, cadence control, loading/click feedback, empty
  state, and error state.
- The page must link to the existing governed Remediate flow as an explicit
  handoff. It must not execute, approve, or assign remediation from the brief.
- A completed run writes its per-event/digest notification lines to Monitor with
  source/scenario label `patch-exposure` so the outbox remains attributable.

## Walkthrough

### Positive path — urgent gap

1. Open **Patch exposure brief** and select a critical CVE with a verified public
   exploit that the tenant's devices are exposed to.
2. Run the brief in `per_event` mode.
3. The verdict says why it is urgent (critical, verified public exploit, affected
   critical/high-value devices) and shows receipts.
4. The cohort rail shows the gap: MDE reports exposed devices; Intune shows some
   targeted/in progress, any that failed, and any exposed device not targeted.
   No device disappears at a failed join.
5. Open the failed and uncovered cohorts to show the exact report/profile/MDE
   evidence and the different next action for each.
6. Confirm attributed notification lines appear in Monitor.
7. Rerun once the deployment has moved and show the persisted delta:
   installed/covered counts move while the failed/uncovered exceptions remain
   visible.
8. Use the **Open governed remediation** handoff to prove the boundary; the
   brief itself performs no write.

### Negative control — no manufactured crisis

Select a medium-severity CVE with no public exploit and no uncovered high-value
devices. The brief must return `PLANNED/MONITOR`, cite the same quality of
receipts, emit no per-event alert when nothing materially changed, and keep the
Remediate handoff optional. This proves the reasoner is not just a red-banner
generator.

## Acceptance gates for the build task

- Every new call cites its Learn page in `src/msx_agent/sources.py` and
  `docs/m365-permissions.md`; `/beta` calls are literal and covered by tests.
- Unit tests cover urgency, every cohort, stale/unmatched handling, the negative
  control, run deltas, event deduplication, and zero write calls.
- Portal/API tests cover persistence, cadence, outbox attribution, and governed
  handoff without an implicit write.
- Both frontends pass parity checks and browser verification on a scratch port:
  positive path, negative control, rerun delta, reload persistence, empty/error
  state, outbox record, and clean console.
- Catalog status changes to `live`, grounding points to this recon,
  generated scenario docs match, and the changelog records the release.
