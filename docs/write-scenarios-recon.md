# Write-bearing scenarios — §9 recon (2026-08-03)

The catalog has eight scenarios and exactly one write (vuln-remediation). This
recon selects the next wave of **write-bearing** scenarios — actions with real
side effects in the tenant, executed under the plan lifecycle with the trust
ladder's consent — and records the demand evidence and verified Graph surfaces
for each, per the §9 methodology (demand threads × implementability articles ×
licensing-politics moat).

This is recon only: no scenario code lands in this change.
Companion design: `docs/automation-surfaces-design.md` (scheduled runs + MCP
task library — the surfaces these scenarios fire from). Surface claims below
were verified against Microsoft Learn on 2026-08-03 via the Learn MCP tools;
⚠️ marks the few left unverified, which must be doc-confirmed before any verb
is built on them.

**Now (2026-10-15):** W1 and W2 are live (`compliance-rescue`,
`remediation-dispatch`); W5 is in the catalog as planned; W3, W4, W6 and W7
aren't built. `docs/SCENARIOS.md` lists what ships, and the notes marked *Now*
below say where W1 and W2 differ from this recon.

## Two platform facts that shape everything

**1. The widest write surface is on-demand Remediations.**
`POST /deviceManagement/managedDevices/{id}/initiateOnDemandProactiveRemediation`
(beta; delegated `DeviceManagementManagedDevices.PrivilegedOperations.All`;
device online + Intune Management Extension; caller needs the Intune "Remote
tasks / Run remediation" RBAC grant) runs any published remediation script
package on one named device, now. Packages are CRUD-able `deviceHealthScripts`
(beta, `DeviceManagementScripts.ReadWrite.All`) with scheduled assignment
(`runSchedule`) as the fleet form, and per-device run states read back for
verification. The community has already written the fix corpus this unlocks —
the big remediation-script collections cluster into disk cleanup, Teams/Office
cache repair, BitLocker re-enable + key backup, cert expiry, pending-reboot,
security-drift, and the five-times-reinvented "clear the Win32 GRS cooldown
key and bounce IME to retry a failed install" trick. One endpoint turns that
corpus into an agent action vocabulary: every future fix is a vetted script
package, not a new API integration. Curated fix catalog + trigger engine +
audit trail is the ControlUp/NinjaOne/Automox shape — delivered Graph-native,
under delegated auth. Licensing gate to encode in the scenario: Remediations needs
Windows Enterprise/Education E3-class licensing.

**2. Defender for Endpoint response actions are NOT on Microsoft Graph.**
Isolate/unisolate, restrict execution, collect package, stop-and-quarantine,
offboard live on the standalone MDE API (`api.security.microsoft.com`) — a
separate OAuth resource and a second consent surface. Delegated permissions do
exist there (`Machine.Isolate` + the MDE "Active remediation actions" role),
so it is *possible*, but it is a distinct integration epic, never an extension
of the Graph token the agent holds. Graph-native containment substitutes the
agent already can reach: Intune `windowsDefenderScan`, `remoteLock`, Entra
`revokeSignInSessions`, risky-user `confirmCompromised`. Scenario W3 below is
designed Graph-first accordingly.

The competitive gap, stated once: Microsoft productized *detection* (Advanced
Analytics anomalies, Defender recommendations, Endpoint Analytics) and left
the detect→fix bridge manual — the anomalies doc literally instructs admins to
"review possible remediation actions… then roll out." Microsoft's Copilot
agents for Intune (change review, device offboarding, policy config, vuln
remediation) validate these scenario shapes while staying SCU-gated — the
licensing moat from the design record, intact.

## Cross-cutting doctrine (new, from this recon)

- **`syncDevice` is the activation step.** Assignment/policy writes are
  declarative and land on the device's own schedule (Remediations policy
  fetch: 8 h; configuration: next check-in). Every verb that writes an
  assignment ends by calling `syncDevice` (v1.0, harmless, idempotent) on
  affected devices — otherwise the agent reports success hours before
  anything changes. This is the fleet's "merged ≠ activated" lesson, encoded
  in the verb contract. *Now:* `set_app_assignment` syncs each device it
  targets and a compliance rescue ends with `sync_device`, but a
  vulnerability-remediation plan's `set_deployment_audience` sends no sync
  (`src/msx_agent/playbooks/vra_expedite.py`).
- **Bulk actions must use `executeAction`** (beta) where fan-out is needed:
  it returns per-device successful/failed/notFound/notSupported partitions in
  one response — the honest-report primitive. N single 204s cannot produce a
  truthful outcome summary.
- **Server-side dry-runs exist in exactly two places** — assignment-filter
  `validateFilter` and Cloud PC `validateBulkResize`. Verbs touching those
  surfaces use them in dry-run mode; everywhere else dry-run remains
  read-and-render, as today.

## Chosen scenarios (five now, two next-wave)

Every scenario reuses an existing read chassis for diagnosis and adds verbs;
the two-layer law holds (judgment emits typed plans; only verbs write; dry-run
default; compensating actions; approval provenance recorded).

### W1. Compliance rescue (`compliance-rescue`) — the wedge grows hands

> Access diagnosis already answers "why is this user blocked." This closes the loop:
> fix the cause it just proved, then re-check until the compliance flip is
> observed — diagnosis → remediation → verified unblock in one governed plan.

- **Trigger**: human ask ("a user can't get into Outlook"), or a device flipping
  non-compliant.
- **Diagnosis**: the existing access-diagnosis chassis, unchanged.
- **Verbs** (chosen per proven cause):
  - `sync_device` — `managedDevices/{id}/syncDevice` (v1.0);
  - `run_fix_pack` — on-demand remediation for AV-signature refresh,
    BitLocker/firewall re-enable, cert repair (beta);
  - `reboot_device` — `managedDevices/{id}/rebootNow` (v1.0) for
    pending-reboot causes. rebootNow takes no request body, so it can't carry
    the design-language notice/defer/deadline: the plan states what Intune
    documents instead (restart usually within 5 minutes, possibly without a
    warning; https://learn.microsoft.com/intune/device-management/actions/restart)
    and takes its own named approval;
  - `update_defender_signatures` — `windowsDefenderUpdateSignatures` (v1.0);
  - reuse `create_expedited_deployment` (existing VRA verb) when the cause is
    patch age.
- **Verification**: one re-read of compliance and of the user's sign-ins since
  the rescue ran, receipts on every hop. Until Intune has re-evaluated the
  device and the user has signed in again, the plan stays executed and is
  verified again later; it fails only on evidence the rescue didn't work.
- **Trust**: approve-each — one approval card for the whole plan ("3 actions
  on 1 device, here's each payload").
- **Why**: the #1 helpdesk-visible Intune pain (a blocked user is that user's
  P1; today a 30–60 minute chase across three portals), and the strongest
  product story available to us: the most mature read scenario becomes a
  closed loop.
- *Now:* a rescue starts from an access diagnosis of a user (the portal, or
  `msx_plan` with `params.upn`) and acts on the least disruptive proven cause:
  stale check-in, then stale signatures, then a pending reboot, then patch age,
  plain noncompliance last (`src/msx_agent/playbooks/compliance_rescue.py`).
  Its plan is `sync_device`; `update_defender_signatures` then a sync;
  `reboot_device` (its own approval) then a sync; or, for patch age,
  `create_entra_group`, `create_expedited_deployment` and
  `set_deployment_audience` for that one device, then a sync. It runs no fix
  pack, and no standing grant can approve it (the catalog fixes it at
  approve-each).

### W2. Remediation dispatch (`remediation-dispatch`) — the fix catalog with a brain

> Symptom in (human ask, analytics anomaly, failed-app report), vetted fix
> pack out, run state verified back. The standing-approval trust ramp lives
> here.

- **Trigger**: all three — ask ("Teams is broken on LT-4022"), schedule
  (nightly anomaly/failed-install sweep via the Schedules lane), alert.
- **Diagnosis**: device RCA chassis (Monitor troubleshoot) + install-status /
  analytics reads; judgment maps symptom → catalog fix class.
- **Verbs**: `publish_fix_pack` (one-time `deviceHealthScripts` create from
  the curated catalog; compensating action: delete), `run_fix_pack`
  (per-device on-demand remediation; one on-demand run at a time per device —
  the verb serializes), `sync_device` activation, with `deviceRunStates`
  reads as the verification leg. Marquee pack: the GRS-cooldown reset (saves
  a 24-hour user-visible wait per stuck install). Escalation verb:
  `set_app_assignment` — `mobileApps/{id}/assign` with `intent: uninstall` or
  `required` (v1.0, `DeviceManagementApps.ReadWrite.All`) — the cleanest
  reversible fleet-scale write in Graph (flip the intent back).
- **Trust**: approve-each for novel packs; **approve-class per fix pack**
  with scope + caps ("auto-run disk-cleanup when free space < 5 %,
  shared-device scope tag, ≤ 50 devices/day") — the first real tenant of the
  grant scope/caps/expiry machinery; `notify_window` is this scenario's
  natural scheduled rung.
- **Why**: monetizes the single most active community behavior (every serious
  Intune shop maintains a remediation-script folder); PagerDuty's field claim
  — 40–60 % of common incidents never need a human — is the ceiling story.
- *Now:* two packs ship (`FIX_PACKS` in `src/msx_agent/verbs/remediation.py`):
  `win32-grs-reset`, for the one Win32 app the operator names, and
  `disk-cleanup`, whose free-space trigger (default 5 GB) and temp-file age
  (default 7 days) the operator sets; Microsoft documents neither, so both
  defaults are the pack's own. The operator chooses the pack, or Jev maps the
  symptom at a confidence of at least `DEFAULT_DISPATCH_MIN_CONFIDENCE` (0.8,
  uncalibrated; `MSX_DISPATCH_MIN_CONFIDENCE` overrides it); msx never picks a
  pack from the symptom's words. A plan is `publish_fix_pack` then
  `run_fix_pack`, plus `set_app_assignment` (required intent only) when the
  operator escalates; it has no `sync_device` step. `run_fix_pack` returns when
  Intune accepts the run; verification reads `deviceRunStates` once the device
  reports and waits until then; past the tenant's compliance check-in threshold
  the run is "not reported", not failed
  (`src/msx_agent/playbooks/remediation_dispatch.py`). It starts from an ask
  (the portal or `msx_plan`) or a schedule; msx has no alert trigger for it. A
  standing grant for a pack is approve-class or notify-window, with the scope,
  caps and expiry its grantor sets.

### W3. User containment (`user-containment`) — the 2 a.m. playbook, Graph-native

> Compromise signal → one approval → sessions killed, risk confirmed so
> risk-based CA holds the line, device locked, credentials rotated. Release
> path included.

- **Trigger**: alert (risky-user / token-theft detection) or ask ("I think
  a user's account is phished").
- **Diagnosis**: leaver-assurance chassis reads repurposed (sign-in
  anomalies, risk detections, devices recently touched).
- **Verbs** (each individually toggleable on the approval card, each with its
  undo):
  - `revoke_sessions` — `users/{id}/revokeSignInSessions` (v1.0, delegated
    `User.RevokeSessions.All`; non-destructive — user re-authenticates;
    B2B guests not covered, the plan says so);
  - `confirm_compromised` — `identityProtection/riskyUsers/confirmCompromised`
    (v1.0, `IdentityRiskyUser.ReadWrite.All`; requires Entra ID P2 +
    Security Administrator; undo: `dismiss`) — raises risk to high so
    risk-based CA enforces while humans investigate;
  - `lock_device` — `managedDevices/{id}/remoteLock` (v1.0; undo: user
    passcode);
  - `rotate_bitlocker` — `rotateBitLockerKeys` (beta; notably needs only
    `DeviceManagementManagedDevices.ReadWrite.All` — the low-consent-bar
    rotation);
  - `rotate_laps` — `rotateLocalAdminPassword` (beta,
    `…PrivilegedOperations.All`) — the burned-credential hygiene leg;
  - `disable_signin` — `PATCH users/{id} {accountEnabled:false}` (v1.0;
    undo: re-enable; ⚠️ least-privileged scope string unverified — confirm
    `User.EnableDisableAccount.All` vs `User.ReadWrite.All` before build);
  - recovery tail: `issue_tap` — Temporary Access Pass create (v1.0,
    `UserAuthMethod-TAP.ReadWrite.All`-class, Authentication Administrator)
    to get the cleaned-up user back in without a password reset.
- **Phase 2 (separate epic, explicitly out of this scenario's scope)**: MDE
  network isolation via the standalone Defender API (delegated
  `Machine.Isolate` + "Active remediation actions" role; legacy-resource
  token audience gotcha; 100 calls/min). Ships only with its own consent
  surface and Learn-cited verbs.
- **Trust**: approve-each with a pre-staged playbook (shape approved once,
  each firing is one click); approve-class only for high-confidence
  detection classes — mirroring Defender AIR's Semi/Full device-group model
  while covering the identity + credential legs AIR doesn't chain.
- **Why**: the canonical sequence in every published M365 incident playbook,
  which today means hand-building a Sentinel Logic App; minutes of
  lateral-movement window are the value unit. Positioning care: this is
  *operations containment* run by the endpoint admin — the copy never says
  SOC.

### W4. Stale-device offboarding sweep (`stale-device-sweep`) — first scheduled write

> Weekly manifest of devices that left the estate, two-stage quarantine
> (disable, then delete after a grace period), batch-approved from a dry-run
> manifest — plus the durable form: a declarative cleanup rule the service
> enforces.

- **Trigger**: schedule (weekly) — the first tenant of the Schedules lane —
  or ask.
- **Diagnosis**: fleet-snapshot chassis: last check-in vs threshold, Intune ×
  Entra × Autopilot cross-reference, exclusion heuristics (loaner pools,
  litigation hold, recently imaged serials).
- **Verbs**: `retire_device` (`managedDevices/{id}/retire`, v1.0 —
  irreversible, manifest-gated), bulk fan-out via `executeAction` (beta) for
  the per-device outcome report; `quarantine_entra_device` /
  `delete_entra_device` (⚠️ `PATCH/DELETE /devices/{id}` scope unverified —
  confirm `Device.ReadWrite.All` semantics before build; disable first,
  delete only after the grace period, never in the same plan);
  `set_cleanup_rule` — `managedDeviceCleanupRules` create (beta,
  `DeviceManagementManagedDevices.ReadWrite.All`): per-platform
  inactivity-before-retirement, the set-once form that makes the weekly
  sweep a residue-catcher instead of the engine.
- **Trust**: approve-each batch on the manifest ("34 devices, per-device
  evidence"); standing grant may auto-*quarantine* under caps; **deletion is
  never autonomous** — the irreversible tail always shows a human a
  manifest.
- **Why**: cheapest to ship (the design record already holds stale-device
  hygiene as "the trust ladder's first supervised write"), and
  market-validated since: Microsoft shipped a Device Offboarding *Agent*
  (SCU-gated — the moat thesis again). Value: license reclaim, honest
  compliance percentages, smaller attack surface. Two-stage disable-then-
  delete plus the declarative rule is the differentiator over every
  community script.

### W5. Patch rollback guard (`patch-rollback`) — deployment tracking grows hands

> Monitor already tracks a rollout to completion and runs RCA on failed
> devices. When the verdict is "this update is hurting devices," the
> remediation is one v1.0 PATCH away: pause the ring, optionally roll the
> update back, tenant-wide.

- **Trigger**: alert from the existing Monitor/RCA loop (failure-rate
  threshold breached on a tracked deployment), or ask.
- **Diagnosis**: the existing deployment-tracking report + monitoring RCA
  (report row × Intune channel × Defender channel), unchanged.
- **Verbs**:
  - `pause_ring` — `PATCH deviceConfigurations/{id}` on
    `windowsUpdateForBusinessConfiguration` setting `qualityUpdatesPaused`
    (or feature equivalent) — **v1.0**, `DeviceManagementConfiguration.
    ReadWrite.All`; pause window 35 days; undo: unpause;
  - `rollback_update` — same PATCH, `qualityUpdatesWillBeRolledBack` /
    `featureUpdatesWillBeRolledBack` (feature rollback bounded by
    `featureUpdatesRollbackWindowInDays`, 2–60) — takes effect on next
    check-in, so the verb chains `sync_device` activation;
  - `soften_deadline` — deadline/grace knobs (`deadlineForQualityUpdates…`,
    `deadlineGracePeriodInDays`, `postponeRebootUntilAfterDeadline`) as the
    gentler alternative when the fix is "stop forcing reboots," not "pull
    the patch";
  - for WUfB-deployment-service rollouts (the existing VRA lane), configure
    `monitoring.monitoringRules {signal: rollback, action: pauseDeployment}`
    at deployment-create time — the service pauses itself; note the known
    issue that Intune-created deployment audiences are not writable via the
    `windowsUpdates` API.
- **Trust**: approve-each (a ring-wide pause is small blast radius and fully
  reversible; rollback is disruptive — always its own approval line);
  `notify_window` eligible for pause-only plans fired by the Monitor alert.
- **Why**: highest damage-averted per line of code in the estate — a bad
  patch is the loudest failure mode this persona lives with, and the whole
  loop (track → RCA → pause/rollback → verify) composes from two live read
  scenarios plus one v1.0 write. No beta dependency in the core path.

### Next wave (recon'd, not scheduled)

- **W6. Driver-update steward** — batch approve/decline/suspend via
  `windowsDriverUpdateProfiles/{id}/executeAction` (beta,
  `DeviceManagementConfiguration.ReadWrite.All`, returns
  `bulkDriverActionResult` partitions; `deploymentDate` schedules the
  approval; decline is re-approvable). Pause-on-anomaly ("the agent that
  pulls a regressing driver") is a story nobody tells.
- **W7. LAPS rotation warden** — rotate on retrieval/age/post-incident
  (`rotateLocalAdminPassword`, beta). The ideal first **autonomous-rung**
  scenario: worst case trivially recoverable (retrieve again); standing rule
  "rotate within 1 h of any password retrieval" operationalizes hardening
  guidance nobody follows. Ships as the automatic tail of W3. BitLocker
  rotation (`rotateBitLockerKeys`) rides along at its lower consent bar.

Considered and parked: Defender false-positive unblock (allow-indicators are
a supply-chain amplifier if diagnosis is ever wrong; also MDE-API-bound —
backlog, per-run only); frontline reset-to-ready (Autopilot Reset = the
`wipe` action with automatic-redeployment — sticky but niche; revisit with a
frontline design partner); Cloud PC restore/resize (v1.0, delegated
`CloudPC.ReadWrite.All`, `restore` is the rare true *undo* — waits for a
Windows 365 design partner).

## Surface verification table

Beta surfaces are version-pinned per iron rule 4; re-verify at the
live-tenant milestone. Delegated auth is supported on every row (Intune Graph
APIs universally accept delegated work accounts); the second gate is always
Intune/Entra RBAC on the signed-in human.

| Write | Endpoint | Version | Delegated scope | Reversibility |
|---|---|---|---|---|
| Sync device | `managedDevices/{id}/syncDevice` | v1.0 | `DeviceManagementManagedDevices.PrivilegedOperations.All` | harmless, idempotent |
| Reboot | `managedDevices/{id}/rebootNow` | v1.0 | same | disruptive, non-destructive |
| Remote lock | `managedDevices/{id}/remoteLock` | v1.0 | same | user passcode unlocks |
| Defender scan / signature update | `windowsDefenderScan` / `windowsDefenderUpdateSignatures` | v1.0 | same | benign |
| Retire device | `managedDevices/{id}/retire` | v1.0 | same | **irreversible** (re-enroll) |
| On-demand remediation | `initiateOnDemandProactiveRemediation` | beta | same | pack-dependent; packs declare their own undo |
| Bulk device action | `managedDevices/executeAction` | beta | same | per underlying action; per-device result partitions |
| Rotate LAPS | `rotateLocalAdminPassword` | **beta** | same | new credential issued |
| Rotate BitLocker | `rotateBitLockerKeys` | beta | `DeviceManagementManagedDevices.ReadWrite.All` | old key invalidated, new escrowed |
| Fix-pack CRUD + scheduled assign | `deviceManagement/deviceHealthScripts` (+`/assign`, `runSchedule`) | beta | `DeviceManagementScripts.ReadWrite.All` | delete pack / assignment |
| App assignment (incl. uninstall intent) | `mobileApps/{id}/assign` | v1.0 | `DeviceManagementApps.ReadWrite.All` | declarative — flip intent back |
| Ring pause / rollback / deadlines | `PATCH deviceConfigurations/{id}` (windowsUpdateForBusinessConfiguration) | **v1.0** | `DeviceManagementConfiguration.ReadWrite.All` | pause ≤35 d, unpause; rollback disruptive |
| Expedited update (existing VRA) | `windowsQualityUpdateProfiles` + assign | beta | `DeviceManagementConfiguration.ReadWrite.All` | existing compensating verbs |
| Driver approve/decline/suspend | `windowsDriverUpdateProfiles/{id}/executeAction` | beta | `DeviceManagementConfiguration.ReadWrite.All` | state flip, re-callable |
| Compliance/config policy assign | `deviceCompliancePolicies/{id}/assign` etc. | v1.0 | `DeviceManagementConfiguration.ReadWrite.All` | declarative revert |
| Assignment filter CRUD + validate | `assignmentFilters` (+`validateFilter` dry-run) | beta | `DeviceManagementConfiguration.ReadWrite.All` | declarative revert |
| Cleanup rule | `managedDeviceCleanupRules` | beta | `DeviceManagementManagedDevices.ReadWrite.All` | delete rule |
| Revoke sessions | `users/{id}/revokeSignInSessions` | v1.0 | `User.RevokeSessions.All` (least) | non-destructive; ~minutes to propagate; no B2B |
| Confirm compromised / dismiss | `identityProtection/riskyUsers/confirmCompromised` / `dismiss` | v1.0 | `IdentityRiskyUser.ReadWrite.All` (P2; Security Administrator) | dismiss reverses |
| Temporary Access Pass | `users/{id}/authentication/temporaryAccessPassMethods` | v1.0 | `UserAuthMethod-TAP.ReadWrite.All`-class (Auth Admin) | delete TAP; new TAP replaces old |
| Group member add/remove | `groups/{id}/members/$ref` | v1.0 | `GroupMember.ReadWrite.All` (+`Device.Read.All` for devices; role-assignable groups need PRA) | fully reversible |
| Disable sign-in | `PATCH users/{id}` accountEnabled | v1.0 | ⚠️ verify least scope before build | re-enable |
| Entra device disable/delete | `PATCH/DELETE devices/{id}` | v1.0 | ⚠️ verify before build | disable reversible; **delete irreversible** — never autonomous |
| Alert/incident update | `PATCH security/alerts_v2/{id}` / `security/incidents/{id}` | v1.0 | `SecurityAlert.ReadWrite.All` / `SecurityIncident.ReadWrite.All` | status flip |
| MDE isolate/unisolate | **standalone MDE API**, not Graph | — | `Machine.Isolate` (delegated, separate resource) | reversible — but a separate integration epic |

Delegated-auth note (the differentiator, say it in every spec): all Graph
rows run OBO — the action carries the admin's identity, Intune RBAC and scope
tags apply automatically, Multi-Admin-Approval still gates what it gates. An
app-only SOAR bot can claim none of that.

## Demand evidence (URLs)

- Remediation-script corpus: github.com/JayRHa/EndpointAnalyticsRemediationScripts;
  github.com/aaronparker/remediations; jannikreinhard.com community-repo post.
- GRS-cooldown fix, five independent writeups: call4cloud.nl, ccmexec.com,
  msnugget.com, powerstacks.com, deploymentresearch.com.
- Stale-device tooling: tbone.se 2024-02-09; github.com/azureautomation/
  remove-stale-intune-devices-automatically; Intune Device Offboarding Agent
  (learn.microsoft.com/intune/copilot/agents/).
- On-demand remediation: learn.microsoft.com/intune/device-management/actions/
  run-remediation; Graph `…-initiateondemandproactiveremediation` (beta);
  Remediations fundamentals (licensing, schedules, script limits):
  learn.microsoft.com/intune/intune-service/fundamentals/remediations.
- Ring pause/rollback: Graph `intune-deviceconfig-
  windowsupdateforbusinessconfiguration-update` (v1.0); WUfB deployment-
  service monitoringRules + deploymentAudiences known issue
  (learn.microsoft.com/graph/known-issues).
- Containment playbooks: Sentinel SOAR disable-compromised-user walkthroughs;
  token-theft IR playbooks; Defender AIR remediation-actions doc; MDE
  isolate/unisolate API docs (learn.microsoft.com/defender-endpoint/api/).
- Driver toil: petervanderwoude.nl driver-update-management; Learn
  manage-driver-updates; Graph `windowsdriverupdateprofile-executeaction`.
- Anomalies-say-remediate-manually: learn.microsoft.com/intune/
  advanced-analytics/anomalies.
