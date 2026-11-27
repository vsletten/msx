# Fake tenant data: every packet cites its Microsoft Learn source

Data discipline: **no invented
packets**. Every file below was lifted from a documented example or JSON representation
on Microsoft Learn, verified via the Microsoft Learn MCP tools on **2026-07-10**. Where
values were adapted to the test scenarios (names, GUIDs, dates, the story), the schema —
field names, types, enum values, envelope shape — is verbatim from the cited page, and the
adaptation is noted. Write-verb payloads in `src/msx_agent/verbs/` cite the same sources.

Scenario cast: the fictitious tenant `contoso.example`, users User One (blocked),
User Two, User Five, and the leavers User Three and User Four (below). All GUIDs are
either taken from the doc examples or synthetic.

## How tests read this data

`FakeTenantClient(DATA_DIR, state_path)` (`tests/fake_tenant/client.py`; `DATA_DIR` is
this directory) answers Graph and Defender URLs from these files. Writes change a
tenant-state overlay saved to `state_path`, never the files. `tests/conftest.py` gives
tests one through the `client` fixture (state in `tmp_path/graph/tenant_state.json`),
through the autouse `acts_on_fake_tenant` fixture, which stands it in for
`TenantStore.client` with state in the store's `fake_tenant_state.json` (unless the store
has a Microsoft runtime, as under the `live` harness, or the test is marked
`no_tenant`), and through `graph_client`, which runs a test in process and again as
`LiveGraphClient` over HTTP to `tests/fake_graph.py`. `FakeGraph` answers through a
`FakeTenantClient` and can page each collection (`page_size=1` there); the `live` harness
(`tests/live_harness.py`) puts the same pair behind a signed-in portal.

## Graph data (`graph/`)

### `users.json`
- **API**: `GET /v1.0/users` (`chassis/subjects.py` lists the tenant's users to choose
  from; `chassis/leaver.py` lists disabled accounts with `$filter=accountEnabled eq false`,
  a default query: https://learn.microsoft.com/graph/aad-advanced-queries) and
  `GET /v1.0/users/{id | userPrincipalName}` (`$select=id` resolves the object id the
  sign-in log is filtered by).
- **Schema source**: the `user` resource,
  https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0 (this file was
  added on 2026-10-15, after the 2026-07-10 Learn check above).
- **Adaptations**: the five cast users with a documented-field subset; the two leavers
  carry the same `accountEnabled`, `employeeLeaveDateTime` and
  `signInSessionsValidFromDateTime` as their `leaver_user_*.json` packets. The fake tenant
  answers the `accountEnabled eq false` filter, ignores `$select`, and maps a sign-in
  read's `userId` to its user's sign-in packet through this file.

### `signins_user1.json`
- **API**: `GET /beta/auditLogs/signIns` (delegated least-priv: `AuditLog.Read.All`;
  reading `appliedConditionalAccessPolicies` additionally requires a CA-privileged role /
  `Policy.Read.ConditionalAccess`).
- **Schema source (envelope + object, lifted from Example 1 response)**:
  https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0
- **`appliedConditionalAccessPolicy` shape** (`displayName`, `enforcedGrantControls`,
  `enforcedSessionControls`, `result` enum incl. `failure`/`notApplied`):
  https://learn.microsoft.com/graph/api/resources/appliedconditionalaccesspolicy?view=graph-rest-1.0
- **`status.errorCode` 53000 = DeviceNotCompliant** (code and failure-reason text):
  https://learn.microsoft.com/entra/identity-platform/reference-error-codes and the CA
  sign-in error table at
  https://learn.microsoft.com/entra/identity/conditional-access/troubleshoot-conditional-access
- **Grant-control wording** "Require device to be marked as compliant" (portal/grant
  control phrasing): https://learn.microsoft.com/troubleshoot/power-platform/power-apps/integrate-products/troubleshooting-conditional-access-authentication
- **Adaptations**: identities/dates/app changed to the User One scenario; failed sign-in given
  `conditionalAccessStatus: failure`, `errorCode: 53000`, `deviceDetail.isCompliant: false`,
  and the compliant-device policy `result: failure`. The doc example's second policy
  ("Medium signin risk block") is retained with `result: notApplied`.
- **Fake tenant reads**: msx filters the log by `createdDateTime ge …` and
  `userId eq '…'` (`chassis/diagnosis.py`). Without a `createdDateTime ge` range, or with a
  `userPrincipalName` filter, the fake tenant raises `httpx.ReadTimeout`, as a real
  tenant's log times out. It applies only the `userId eq` part, returning every record in
  the packet for that user whatever the range; this packet answers every user who is not a
  leaver and not rescued.

### `managed_devices.json`
- **API**: `GET /v1.0/deviceManagement/managedDevices` (Intune;
  `DeviceManagementManagedDevices.Read.All`).
- **Object schema source (lifted from the Get managedDevice example response)**:
  https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0
- **Adaptations**: wrapped as a standard OData collection (`value: [...]`); placeholder
  values replaced with scenario values; User One's device set `complianceState: "noncompliant"`
  (enum value documented on the managedDevice resource) with an expired
  `complianceGracePeriodExpirationDateTime`; field subset kept (doc notes its own example
  is truncated). `azureADDeviceId` values are the join key to `signIn.deviceDetail.deviceId`
  and to MDE `machine.aadDeviceId`. Synthetic `roleScopeTagIds: ["0"]` values use the
  documented managedDevice field and let bounded standing-grant tests exercise an
  explicit Intune scope-tag match instead of silently treating every device as in scope.
  `roleScopeTagIds` is documented on the **beta** managedDevice only
  (https://learn.microsoft.com/graph/api/resources/intune-devices-manageddevice?view=graph-rest-beta;
  the v1.0 page has no such property), so the fake tenant drops it from every v1.0 read.

### `devices.json`
- **API**: `GET /v1.0/devices?$filter=deviceId eq '{deviceId}'&$select=id` (Entra;
  `Device.Read.All`), how `create_entra_group` turns an Entra device ID into the directory
  object id a group member binds as (`/v1.0/directoryObjects/{id}`). `deviceId` supports
  `$filter` `eq` without advanced query parameters.
- **Source (collection response, Example 6 — `id` and `deviceId` are different GUIDs)**:
  https://learn.microsoft.com/graph/api/device-list?view=graph-rest-1.0; property filters:
  https://learn.microsoft.com/graph/api/resources/device?view=graph-rest-1.0 and
  https://learn.microsoft.com/graph/aad-advanced-queries#device-properties; binding a device
  into a security group: https://learn.microsoft.com/graph/api/group-post-members?view=graph-rest-1.0
- **Adaptations**: a documented-field subset for the three scenario devices. `deviceId` is
  each device's `managed_devices.json` `azureADDeviceId` (= MDE `aadDeviceId`); `id` values
  are synthetic GUIDs that differ from it, as a real tenant's do; `displayName`,
  `operatingSystemVersion` and `isCompliant` follow `managed_devices.json`. The fake tenant ignores
  `$select` and returns the whole object.
- **Fake tenant simplification**: a group created by binding `/directoryObjects/{id}` keeps each
  member's Entra device ID, as the seeded `Patch Ring - Priority` group does. So
  `GET /groups/{id}/members` answers `{"id": deviceId}` (expedite verification counts
  them, `playbooks/vra_expedite.py`), and `GET /groups/{id}/transitiveMembers` answers each
  as a `#microsoft.graph.device` whose `id` and `deviceId` are both that ID; patch exposure
  (`chassis/patch_exposure.py`) reads `deviceId` there and joins it to Defender's
  `aadDeviceId`.

## Compliance-rescue data (`intune/` + `graph/`)

Verified against the cited Microsoft Learn v1.0 contracts on **2026-08-04**.
Identifiers, identities, and timestamps are synthetic scenario values; the API paths,
bodyless action requests, response statuses, and response field shapes follow the cited docs.

### `managed_device_compliance_before.json` / `managed_device_compliance_after.json`
- **API**: `GET /v1.0/deviceManagement/managedDevices/{managedDeviceId}`
  (`DeviceManagementManagedDevices.Read.All`).
- **Schema source**: https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0
- **Adaptations**: the before packet is User One's documented-field managed-device shape with
  `complianceState: noncompliant` and a stale check-in; the after packet changes only the
  compliance/check-in evidence needed to prove the fake tenant rescue reached green. Both packets
  retain synthetic `roleScopeTagIds: ["0"]` so collection and entity reads agree when a
  standing remediation grant enforces its Intune scope tag.

### `sync_device.http`
- **API**: bodyless `POST /v1.0/deviceManagement/managedDevices/{managedDeviceId}/syncDevice`;
  success is `204 No Content` (`DeviceManagementManagedDevices.PrivilegedOperations.All`).
- **Source**: https://learn.microsoft.com/graph/api/intune-devices-manageddevice-syncdevice?view=graph-rest-1.0

### `role_scope_tags.json`
- **API**: `GET /beta/deviceManagement/roleScopeTags` (`DeviceManagementRBAC.Read.All`).
- **Source (envelope + object, lifted from the example response)**:
  https://learn.microsoft.com/graph/api/intune-rbac-rolescopetag-list?view=graph-rest-beta
- **Adaptations**: two synthetic tags; id `"0"` matches the synthetic `roleScopeTagIds` on
  the managed devices, and a second, non-built-in tag matches none of them. The portal's
  standing-grant scope-tag picker reads this list (`GET /api/role-scope-tags`,
  `portal/app.py`).

### `reboot_now.http`
- **API**: bodyless `POST /v1.0/deviceManagement/managedDevices/{managedDeviceId}/rebootNow`;
  success is `204 No Content` (`DeviceManagementManagedDevices.PrivilegedOperations.All`).
- **Source**: https://learn.microsoft.com/graph/api/intune-devices-manageddevice-rebootnow?view=graph-rest-1.0

### `windows_defender_update_signatures.http`
- **API**: bodyless `POST /v1.0/deviceManagement/managedDevices/{managedDeviceId}/windowsDefenderUpdateSignatures`;
  success is `204 No Content` (`DeviceManagementManagedDevices.PrivilegedOperations.All`).
- **Source**: https://learn.microsoft.com/graph/api/intune-devices-manageddevice-windowsdefenderupdatesignatures?view=graph-rest-1.0

### `signins_user1_after_compliance.json`
- **API**: `GET /beta/auditLogs/signIns?$filter=(createdDateTime ge {executed} and createdDateTime lt {now}) and userId eq '{id}'&$top=150&$orderby=createdDateTime desc&source=kds`
  (`playbooks/compliance_rescue.py`: only sign-ins after the rescue ran).
- **Schema source**: https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0
- **Adaptations**: User One's synthetic post-rescue sign-in uses the documented sign-in,
  `status`, `deviceDetail`, and Conditional Access policy shapes with success values,
  proving that the original user-visible access block cleared. The fake tenant answers
  User One with this packet once a `syncDevice` has rescued DEVICE-01.

### `risky_users.json`
- **API**: `GET /v1.0/identityProtection/riskyUsers` (`IdentityRiskyUser.Read.All`).
- **Schema source (lifted from the List riskyUsers example response)**:
  https://learn.microsoft.com/graph/api/riskyuser-list?view=graph-rest-1.0
- **Adaptations**: the doc example shows typed placeholders (`"riskLevel": "String"`);
  concrete enum values (`none`) and User One's identity filled in.

### `license_details_user1.json`
- **API**: `GET /v1.0/users/{id}/licenseDetails` (`LicenseAssignment.Read.All` least-priv).
- **Schema source (lifted from the List licenseDetails example response, including the
  ENTERPRISEPREMIUM sku and its servicePlans entries verbatim)**:
  https://learn.microsoft.com/graph/api/user-list-licensedetails?view=graph-rest-1.0
- **Intune sku/plan identifiers** (`INTUNE_A` string ID `061f9ace-7d42-4136-88ac-31dc755f143f`,
  service plan `INTUNE_A` GUID `c1ec4a95-1f05-45b3-a911-aa3fa01094f5` = "Microsoft Intune"):
  https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference
- **Adaptations**: ENTERPRISEPREMIUM servicePlans trimmed to three of the documented five;
  an INTUNE_A licenseDetails entry added using the documented sku/plan GUIDs — it is the
  load-bearing receipt for "licensing is not the cause". A Microsoft 365 E3 entry
  (`SPE_E3`, `05e9a617-0261-4cee-bb44-138d3ef5d965`) added with its one Windows plan,
  `WIN10_PRO_ENT_SUB` (`21b439ba-a0ca-424f-a6cc-52f954a5b111`, "Windows 10/11 Enterprise
  (Original)"), from the same reference: the licence Remediations requires of the user of
  DEVICE-01, whose primary user this is.

## Tenant settings that size msx's windows (`graph/` + `intune/`)

Verified against the cited Microsoft Learn pages on **2026-10-15**.

### `graph/subscribed_skus.json`
- **API**: `GET /v1.0/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans`
  (least privileged `LicenseAssignment.Read.All`; msx holds `Directory.Read.All`, listed as
  higher privileged). The method supports only `$select`.
- **Source (example response, both SKUs)**:
  https://learn.microsoft.com/graph/api/subscribedsku-list?view=graph-rest-1.0
- **Plan ids**: `AAD_PREMIUM` `41781fb2-bc02-4b7c-bd55-b576c07bb09d` (Microsoft Entra ID P1)
  and `AAD_PREMIUM_P2` `eec0eb4f-6444-4f95-aba0-50c24d67f998` (P2), from
  https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference
- **Why msx reads it**: sign-in logs are kept 7 days on Entra ID Free and 30 days on P1/P2
  (https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention),
  so the diagnosis and the fleet brief search what the tenant keeps.
- **Adaptations**: `accountName` is the tenant's domain and `consumedUnits` is scenario
  sized; the `Enabled` SKU's `servicePlans` add the two Entra ID plans to the documented
  `ADALLOM_S_O365` entry. The `Suspended` SKU is the documented example's second SKU.

## Fleet snapshot data (`fleet/`)

### `prior_snapshot.json`
- **Artifact**: internal `FleetSnapshot` (`fleet/snapshot.py`) for the earlier side of
  `test_snapshot_round_trips_and_diff_reports_only_net_change` (`tests/test_fleet.py`);
  this is not a Microsoft API response.
- **Underlying evidence schema**: the embedded prior app receipt uses only the
  Learn-verified `detectedApp` fields from
  https://learn.microsoft.com/graph/api/resources/intune-devices-detectedapp?view=graph-rest-1.0
  (the brief read Intune's detected apps then; it reads Defender's software inventory now).
- **Adaptations**: the prior app values are synthetic and deliberately absent from the
  current `mde/software_inventory.json`, proving that reconciliation reports it as resolved
  while the current exploited-CVE exposure appears as new.

## Defender for Endpoint data (`mde/`)

### `vulnerability_CVE-2026-0002.json`
- **API**: `GET https://api.security.microsoft.com/api/vulnerabilities/{cveId}`
  (delegated: `Vulnerability.Read`).
- **Source (response example copied verbatim)**:
  https://learn.microsoft.com/defender-endpoint/api/get-vulnerability-by-id
- **Adaptations**: `id` and `name` are the synthetic `CVE-2026-0002` (the repository names
  no real CVE); every other field is the documented example's. It drives the playbook's
  **wait** branch (severity Medium, no public exploit).

### `vulnerability_CVE-2026-0001.json`
- **API**: same as above.
- **Schema source**: https://learn.microsoft.com/defender-endpoint/api/get-vulnerability-by-id
  (field-for-field identical shape to the documented example) and the Vulnerability
  resource property/enum table at https://learn.microsoft.com/defender-endpoint/api/vulnerability
- **Adaptations**: **synthetic scenario values** (CVE id is deliberately not a real CVE;
  description says so). Severity `Critical` + `publicExploit`/`exploitVerified` true drive
  the playbook's **expedite** branch.

### `machine_references_CVE-2026-0002.json` / `machine_references_CVE-2026-0001.json`
- **API**: `GET /api/vulnerabilities/{cveId}/machineReferences` (`Vulnerability.Read`).
- **Source (response example)**:
  https://learn.microsoft.com/defender-endpoint/api/get-machines-by-vulnerability
- **Adaptations**: the CVE-2026-0002 file keeps the documented example's ids/names. Note:
  the Learn page's example literally prints `"osPlatform": "Windows10" "Windows11"` —
  invalid JSON (the doc means either value); files normalize to a single enum value.
  The CVE-2026-0001 file reuses the documented shape with scenario machines (same ids as
  `machines.json`).

### `machines_vulnerabilities.json`
- **API**: `GET /api/vulnerabilities/machinesVulnerabilities` (`Vulnerability.Read`): every
  CVE Defender found, one row per machine and software. msx reads it to list the tenant's
  own CVEs (`chassis/subjects.py` `read_exposed_cves`: the portal's CVE list job, which
  both CVE pickers follow, and the gates replay) and, with `$filter=cveId eq '…'`, for a CVE's fixing KB (`chassis/cve_fix.py`).
  The fake tenant answers it, filtered by `cveId`, from this file.
- **Source (response example)**:
  https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities-by-machines
- **Adaptations**: the documented shape with scenario rows: CVE-2026-0001 (`Critical`) on
  the three machines of `machine_references_CVE-2026-0001.json` and CVE-2026-0002
  (`Medium`) on the two of `machine_references_CVE-2026-0002.json`; machine ids are those
  of `machines.json`; product names and versions are synthetic. CVE-2026-0001's
  `fixingKbId` is `5062553`, the July security release in
  `intune/windows_update_catalog_items.json`, so its fix is confirmed; CVE-2026-0002 has
  none, so Defender reports no Windows quality update fixes it (Internet Explorer): msx
  plans no expedite for it, and its replay rows and exposure cohort say so.

### Vulnerability list (no file of its own)
- **API**: `GET /api/vulnerabilities?$filter=severity eq 'Critical'&$top=8000&$skip=0`
  (`Vulnerability.Read`), which the fleet brief reads (`fleet/posture.py`): `$filter` on
  `severity` and `$top` up to 8,000, from
  https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities
- **Fake tenant**: answers with the `vulnerability_*.json` packets above, filtered and
  paged as asked, so the list and the per-CVE reads can't disagree.

### `software_inventory.json`
- **API**: `GET /api/machines/SoftwareInventoryByMachine?pageSize=…` (delegated
  `Software.Read`): one row per device, vendor, software and version, with
  `endOfSupportStatus` (`None`, `EOS Version`, `Upcoming EOS Version`, `EOS Software`,
  `Upcoming EOS Software`) and `endOfSupportDate`.
- **Source (property table and response example)**:
  https://learn.microsoft.com/defender-endpoint/api/get-assessment-software-inventory
- **Adaptations**: the documented row shape for the three `machines.json` devices: Windows
  11 on each, a synthetic `contoso legacy_browser 92.0.4515.107` past end of support
  (`EOS Version`) on two, and a supported `contoso support_tool` on the third. The doc
  example's invalid `"osPlatform": "Windows10" "Windows11"` is normalized to one value.

### `machines.json`
- **API**: `GET /api/machines`: vulnerability remediation (`verbs/vra.py`), patch exposure
  and the fleet brief read the whole listing; root-cause analysis (`monitor/rca.py`)
  filters it by `$filter=aadDeviceId eq '…'`, as get-machines documents
  (https://learn.microsoft.com/defender-endpoint/api/get-machines), and the fake tenant
  applies that filter. It also answers `GET /api/machines/{id}`, which msx doesn't read.
- **Schema source (property names/enums, incl. `aadDeviceId` = "Microsoft Entra Device ID
  (when machine is Microsoft Entra joined)", `riskScore`, `exposureLevel`, `healthStatus`)**:
  https://learn.microsoft.com/defender-endpoint/api/machine
- **Adaptations**: scenario values; `aadDeviceId` values match `managed_devices.json`
  `azureADDeviceId` — the documented MDE→Entra device join key.
- `aadDeviceId` is the Entra *device ID*, not the directory *object id*: `create_entra_group`
  resolves each through `GET /v1.0/devices?$filter=deviceId eq '{aadDeviceId}'`
  (`graph/devices.json`) before `members@odata.bind`.

### `recommendations.json`
- **API**: `GET /api/recommendations` and `GET /api/recommendations/{id}`.
- **Schema source** (collection + recommendation representation):
  https://learn.microsoft.com/defender-endpoint/api/get-all-recommendations and
  https://learn.microsoft.com/defender-endpoint/api/get-recommendation-by-id
- **Adaptations**: the two entries keep the documented fields and envelope and are
  crafted to produce both a high-urgency and a lower-urgency recommendation path.
  `id`, product/vendor fields, recommendation category, `remediationType`, `status`,
  exploit, machine-count, and numeric exposure fields are preserved as scenario inputs.
  Neither packet contains a CVE key; recommendation mode remains aggregate-only and
  never infers a join from product names.

## Windows quality-update profile seed (`intune/windows_quality_update_profiles.json`)

### `windows_quality_update_profiles.json`
- **API family (seed + expedite coverage)**:
  `GET /beta/deviceManagement/windowsQualityUpdateProfiles`,
  `GET /beta/deviceManagement/windowsQualityUpdateProfiles/{id}`,
  `GET /beta/deviceManagement/windowsQualityUpdateProfiles/{id}/assignments`.
- **Schema source (read + assignment target)**:
  https://learn.microsoft.com/graph/api/intune-softwareupdate-windowsqualityupdateprofile-list?view=graph-rest-beta
  and
  https://learn.microsoft.com/graph/api/resources/intune-shared-groupassignmenttarget?view=graph-rest-beta
- **Adaptations**: one synthetic rollout profile seeded with:
  - a fixed ID, and `qualityUpdateRelease` `2026-07-14T00:00:00Z`, the release date of
    CVE-2026-0001's fixing KB in `windows_update_catalog_items.json`,
  - one seeded priority group with two AAD device IDs from the existing MDE file,
  - one matching `groupAssignmentTarget` assignment.
- **File semantics**: the `/v1.0` and `/beta` profile routes are answered from this
  seed plus the profiles a test creates; a `$filter` on the list answers 400, as Intune
  documents no query options for it. Patch exposure (`chassis/patch_exposure.py`
  `_load_coverage`) counts a profile whose `qualityUpdateRelease` is on or after the CVE's
  fixing release, whatever its name, and reads its assignments and each target group's
  `transitiveMembers` for the devices it reaches.

## Windows quality-update catalog (`intune/windows_update_catalog_items.json`)

### `windows_update_catalog_items.json`
- **API**: `GET /beta/deviceManagement/windowsUpdateCatalogItems`
  (`DeviceManagementConfiguration.Read.All`). msx reads it to find the release carrying a
  CVE's fixing KB and the expeditable security releases on or after it
  (`chassis/cve_fix.py`), and for the portal's list of expeditable releases
  (`chassis/subjects.py`): `qualityUpdateRelease` is "the release date to identify a
  quality update", so an expedite names an item's `releaseDateTime`.
- **Source**: https://learn.microsoft.com/graph/api/intune-softwareupdate-windowsupdatecatalogitem-list?view=graph-rest-beta
  and the `windowsQualityUpdateCatalogItem` resource
  (https://learn.microsoft.com/graph/api/resources/intune-softwareupdate-windowsqualityupdatecatalogitem?view=graph-rest-beta)
  for `kbArticleId`, `classification`, `qualityUpdateCadence` and `isExpeditable`.
- **Adaptations**: three synthetic catalog items in the documented shape: two expeditable
  monthly security releases and one non-expeditable non-security release; ids and KB numbers
  are synthetic. The July security release carries KB `5062553`, the `fixingKbId` of
  CVE-2026-0001 in `mde/machines_vulnerabilities.json`.

## Windows update-ring configuration data (`intune/`)

Verified against Microsoft Learn on **2026-08-04** via the Learn MCP contract lookup.

No msx code reads these now: the patch rollback guard they backed was removed, and the
catalog lists `patch-rollback` as planned (`src/msx_agent/catalog.py`). No test reads them
either. `FakeTenantClient` still seeds its device configurations from
`..._get.json` and answers the `deviceConfigurations` GET, PATCH and
`ring-quality-production` assignments routes from these files.

### `windows_update_for_business_configuration_get.json`
- **API**: `GET /v1.0/deviceManagement/deviceConfigurations/{id}`; delegated
  `DeviceManagementConfiguration.Read.All`.
- **Resource schema**: https://learn.microsoft.com/graph/api/resources/intune-deviceconfig-windowsupdateforbusinessconfiguration?view=graph-rest-1.0
- **Adaptations**: synthetic ring id/name and valid scenario values. Deadline/grace values
  remain inside the documented `0..30` and `0..7` bounds; feature rollback window is 30
  days inside the documented `2..60` bound.

### `windows_update_for_business_configuration_patch_request.json`
- **API**: `PATCH /v1.0/deviceManagement/deviceConfigurations/{id}`; delegated
  `DeviceManagementConfiguration.ReadWrite.All`.
- **Request/response source**: https://learn.microsoft.com/graph/api/intune-deviceconfig-windowsupdateforbusinessconfiguration-update?view=graph-rest-1.0
- **Adaptations**: the minimal quality-update pause payload keeps the documented OData type
  and boolean property.

### `windows_update_for_business_configuration_patch_response.json`
- **API/source**: same v1.0 PATCH contract as above. The documented success response is
  `200 OK` with the updated configuration object (not a fabricated 204 response).
- **Adaptations**: the GET baseline with only `qualityUpdatesPaused` changed to `true`,
  representing the paused state. (The fake tenant's PATCH merges the payload into its
  stored configuration and answers that, not this file.)

### `windows_update_for_business_configuration_assignments.json`
- **API**: `GET /v1.0/deviceManagement/deviceConfigurations/{id}/assignments`; delegated
  `DeviceManagementConfiguration.Read.All`.
- **Collection/assignment source**: https://learn.microsoft.com/graph/api/intune-deviceconfig-deviceconfigurationassignment-list?view=graph-rest-1.0
  and https://learn.microsoft.com/graph/api/resources/intune-deviceconfig-deviceconfigurationassignment?view=graph-rest-1.0
- **Target source**: https://learn.microsoft.com/graph/api/resources/intune-shared-alldevicesassignmenttarget?view=graph-rest-1.0
- **Adaptations**: synthetic assignment id; the documented collection envelope and
  `#microsoft.graph.allDevicesAssignmentTarget` representation are unchanged.

## Write-surface schemas (used by verbs, not stored as files)

### `POST /v1.0/groups` (create security group, members bound at creation)
- **Source (Example 2: "Create a group with owners and members" — request + 201 response)**:
  https://learn.microsoft.com/graph/api/group-post-groups?view=graph-rest-1.0
- Notes: `members@odata.bind` pattern is from the documented example (users); the verb
  binds devices by their directory object id as `/v1.0/directoryObjects/{id}`, the form
  https://learn.microsoft.com/graph/api/group-post-members?view=graph-rest-1.0 allows for a
  device in a security group (ids resolved through `graph/devices.json`).

### `POST /beta/deviceManagement/windowsQualityUpdateProfiles` — **beta, version-pinned**
- **Source (request + 201 response example, incl. `expeditedUpdateSettings`
  `qualityUpdateRelease`/`daysUntilForcedReboot`)**:
  https://learn.microsoft.com/graph/api/intune-softwareupdate-windowsqualityupdateprofile-create?view=graph-rest-beta
- **Operational constraints** (one update per expedite policy; B/OOB release naming;
  active Intune license required):
  https://learn.microsoft.com/intune/device-updates/windows/configure-expedite-policy
- Delegated scope: `DeviceManagementConfiguration.ReadWrite.All`.
- **Beta caveat**: Intune /beta APIs change more often; re-verify at the live-tenant
  milestone (design decision §9, captured 2026-07-09).

### `POST /beta/deviceManagement/windowsQualityUpdateProfiles/{id}/assign` — **beta**
- **Source (assign action request example, 204 response)**:
  https://learn.microsoft.com/graph/api/intune-softwareupdate-windowsqualityupdateprofile-assign?view=graph-rest-beta
- **`groupAssignmentTarget` JSON representation (`groupId`)**:
  https://learn.microsoft.com/graph/api/resources/intune-shared-groupassignmenttarget?view=graph-rest-beta
- **Assignments collection**: https://learn.microsoft.com/graph/api/intune-softwareupdate-windowsqualityupdateprofileassignment-create?view=graph-rest-beta

## Update report rows and notifications (no files)

msx doesn't read Intune's deployment report yet (`chassis/patch_exposure.py` reports a
targeted device's state as unavailable), so there is no report file. Root-cause analysis
(`monitor/rca.py`) takes the operator's failing row, a `DeviceRow`
(`monitor/rollout.py`), and tests build that row in code (`tests/test_monitor.py`). The
row's shape is documented (verified via the Learn MCP, 2026-07-12):

- **Report request/envelope**: `POST /deviceManagement/reports/exportJobs`
  (documented on beta and v1.0) with `reportName` +
  create-job → poll to `completed` → download:
  https://learn.microsoft.com/intune/device-management/reports/export-graph-apis
- **Report name** `QualityUpdateDeviceStatusByPolicy` ("Windows Expedited
  Update Report"):
  https://learn.microsoft.com/intune/device-management/reports/ref-graph-available-reports
- **Row semantics** (Client State/Substate, Hex Error Code, Entra device ID,
  last check-in):
  https://learn.microsoft.com/windows/deployment/windows-autopatch/monitor/windows-autopatch-windows-quality-update-status-report
- **The tests' failing row** carries `0x80072EE2` = WININET_E_TIMEOUT (Windows Update
  couldn't be reached; mitigation: verify the device can reach its update source through
  any proxy and firewall), the one error `monitor/rca.py` has a runbook for:
  https://learn.microsoft.com/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors#0x80072ee2
- **Notifications** don't go through Graph or the fake tenant: msx posts to a Teams
  Workflows webhook or an operator's webhook (`monitor/notify.py`), neither of which needs
  a tenant permission. In tests, `tests/conftest.py` answers every webhook `202` in
  process; every attempt is recorded in the outbox.

## Apple expiry-watchdog data (`apple/`)

Verified against Microsoft Learn on **2026-07-14**. Dates are fixed around an explicit
`as_of=2026-07-13`; identifiers and tenant names are synthetic scenario values.

### `apns_certificate.json`
- **API**: `GET /v1.0/deviceManagement/applePushNotificationCertificate`.
- **Schema source** (`id`, Apple/topic identifiers, modified/expiration timestamps, upload
  status, and serial number):
  https://learn.microsoft.com/graph/api/resources/intune-devices-applepushnotificationcertificate?view=graph-rest-1.0
- **Renewal semantics** (expiry stops Apple device management; renew rather than recreate;
  30-day grace period):
  https://learn.microsoft.com/en-us/intune/device-enrollment/apple/create-mdm-push-certificate
- **Adaptations**: values are scenario data. The fixed expiry is seven days after the test
  date so the APNs certificate is the first and most urgent acceptance case.

### `vpp_tokens.json`
- **API**: `GET /v1.0/deviceAppManagement/vppTokens`
  (https://learn.microsoft.com/graph/api/intune-onboarding-vpptoken-list?view=graph-rest-1.0;
  the path sits under `deviceAppManagement`, not `deviceManagement`).
- **Schema source** (including `state`, `lastSyncStatus`, account-type enums, and the
  standard collection envelope):
  https://learn.microsoft.com/graph/api/resources/intune-onboarding-vpptoken?view=graph-rest-1.0
- **Adaptations**: organizations, Apple IDs, counts, and dates are scenario data; one valid
  token expires in ten days and one remains healthy for a year.

### `dep_tokens.json` — **beta, version-pinned**
- **API**: `GET /beta/deviceManagement/depOnboardingSettings`.
- **Schema source** (`tokenExpirationDateTime`, token name/type, device count, sync time,
  and sync error code):
  https://learn.microsoft.com/graph/api/resources/intune-enrollment-deponboardingsetting?view=graph-rest-beta
- **Adaptations**: identifiers, Apple IDs, counts, and dates are scenario data; one DEP
  token expires in 45 days and one Apple School Manager token remains healthy for a year.
- **Beta caveat**: re-verify this version-pinned surface before live-tenant use.
## Windows Autopilot data (`autopilot/`)

### `autopilot_events.json` — **beta, version-pinned**
- **API**: `GET /beta/deviceManagement/autopilotEvents`.
- **Resource schema** (`deviceManagementAutopilotEvent` fields, deployment and
  enrollment state enums, ISO 8601 durations, and DateTimeOffset values):
  https://learn.microsoft.com/graph/api/resources/intune-troubleshooting-devicemanagementautopilotevent?view=graph-rest-beta
- **Failure-code semantics** (`0x800705b4` ESP timeout and related Autopilot
  failures): https://learn.microsoft.com/autopilot/troubleshooting-faq and
  https://learn.microsoft.com/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors
- **Paging caveat**: Intune 2411 returns 50 Autopilot events per page; larger
  result sets require `$skipToken` or the `AutopilotV1DeploymentStatus` export:
  https://learn.microsoft.com/autopilot/known-issues. The file client models
  one page and caps the returned `value` collection at 50 records.
- **Adaptations**: identifiers, names, dates, durations, and failure-detail text
  are synthetic scenario values. `deviceId` and serial/name values join to the
  existing User One/User Two/User Five managed-device cast. The three documented deployment
  states exercise device-phase failure, `successWithTimeout`, and `success`.

## Leaver-assurance data (`graph/`)

Verified against the cited Microsoft Learn v1.0 contracts on **2026-07-22**.
User Three is the residual case (one direct app assignment plus one managed
Windows device); User Four is the clean control. Names, tenant, identifiers,
and dates are synthetic scenario values. Field names, types, enums, and response
envelopes are limited to the documented resources below.

### `leaver_user_residual.json`
- **API**: `GET /v1.0/users/{id}?$select=id,displayName,userPrincipalName,accountEnabled,employeeLeaveDateTime,signInSessionsValidFromDateTime`.
- **Schema source** (`user` resource properties, including the employee leave and session-valid-from timestamps):
  https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0
- **Session semantics** (tokens issued before `signInSessionsValidFromDateTime` are invalidated by the revoke action):
  https://learn.microsoft.com/graph/api/user-revokesigninsessions?view=graph-rest-1.0
- **Adaptations**: synthetic User Three identity and timestamps; account disabled and sessions revoked after the leave time. Residual state comes from the separate app/device packets, not invented user fields.

### `leaver_user_clean.json`
- **API/schema sources**: same `GET /users/{id}` user resource and revoke-session semantics as `leaver_user_residual.json`.
- **Adaptations**: synthetic User Four identity and timestamps; account disabled and sessions revoked after the leave time.

### `leaver_member_of_residual.json`
- **API**: `GET /v1.0/users/{id}/memberOf`.
- **Schema source** (directory-object collection response):
  https://learn.microsoft.com/graph/api/user-list-memberof?view=graph-rest-1.0
- **Adaptations**: documented OData collection envelope with an empty `value`; User Three has no remaining direct memberships.

### `leaver_member_of_clean.json`
- **API/schema source**: same `memberOf` list contract as `leaver_member_of_residual.json`.
- **Adaptations**: documented empty collection for the clean control.

### `leaver_app_role_assignments_residual.json`
- **API**: `GET /v1.0/users/{id}/appRoleAssignments`.
- **Schema source** (collection envelope and `appRoleAssignment` response fields):
  https://learn.microsoft.com/graph/api/user-list-approleassignments?view=graph-rest-1.0
- **Adaptations**: synthetic principal/resource identifiers, display names, and creation date; documented field set and `principalType: User` retained. This stale assignment is one load-bearing residual.

### `leaver_app_role_assignments_clean.json`
- **API/schema source**: same app-role-assignment list contract as the residual packet.
- **Adaptations**: documented empty collection for the clean control.

### `leaver_license_details_residual.json`
- **API**: `GET /v1.0/users/{id}/licenseDetails`.
- **Schema source**:
  https://learn.microsoft.com/graph/api/user-list-licensedetails?view=graph-rest-1.0
- **Adaptations**: documented empty collection; no license remains on User Three.

### `leaver_license_details_clean.json`
- **API/schema source**: same license-details list contract as the residual packet.
- **Adaptations**: documented empty collection for User Four.

### `leaver_signins.json`
- **API**: `GET /beta/auditLogs/signIns?$filter=(createdDateTime ge {offboard time} and createdDateTime lt {now}) and userId eq '{id}'&$top=150&$orderby=createdDateTime desc&source=kds`
  (`chassis/leaver.py`; msx also compares each record's `createdDateTime` with the offboard
  time itself).
- **Schema source** (collection envelope, identity/application fields, timestamps, Conditional Access status, and sign-in `status` object):
  https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0
- **Adaptations**: synthetic identities, IPs, IDs, and pre-offboard successful sign-ins. Both successful records predate their users' documented leave times, proving the no-post-offboard-sign-in check without inventing a new field.

### `leaver_managed_devices.json`
- **API**: `GET /v1.0/deviceManagement/managedDevices?$filter=userPrincipalName eq '{upn}'`.
- **Schema source** (`managedDevice` response fields and collection shape):
  https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0
- **Adaptations**: synthetic User Three device identifiers, names, model, dates, and serial; documented field names/enums retained. The active user assignment is the second load-bearing residual. User Four has no matching device.

## Remediation-dispatch data (stub tenant overlay + curated pack catalog)

Verified against the cited Microsoft Learn beta contracts on **2026-08-06**.
The fake tenant keeps published `deviceHealthScript` resources and per-device
run-state rows in its tenant-state overlay (the `state_path` a test gives it; see "How
tests read this data"); these are generated from the same documented payload shapes
rather than committed as a second source of truth. The two fix packs (`win32-grs-reset`
and `disk-cleanup`) are msx's own versioned, content-hashed scripts in
`src/msx_agent/verbs/remediation.py`. They do not claim to be Microsoft-authored
production scripts.

- **Publish a pack**: `POST /beta/deviceManagement/deviceHealthScripts` using the
  documented `deviceHealthScript` representation (`displayName`, base64 detection
  and remediation scripts, run-as account, signature and 32-bit flags):
  https://learn.microsoft.com/graph/api/intune-devices-devicehealthscript-create?view=graph-rest-beta
  - `device_health_script_create.json` captures that request shape (a reference copy:
    nothing reads it).
- **Dispatch one named device**:
  `POST /beta/deviceManagement/managedDevices/{id}/initiateOnDemandProactiveRemediation`
  with `scriptPolicyId`:
  https://learn.microsoft.com/graph/api/intune-devices-manageddevice-initiateondemandproactiveremediation?view=graph-rest-beta
  - `initiate_on_demand_proactive_remediation.json` captures that action body (a
    reference copy: nothing reads it).
- **Verify outcome**:
  `GET /beta/deviceManagement/deviceHealthScripts/{id}/deviceRunStates?$expand=managedDevice`;
  the file uses the documented detection/remediation states and timestamps:
  https://learn.microsoft.com/graph/api/intune-devices-devicehealthscriptdevicestate-list?view=graph-rest-beta
  - `device_health_script_device_run_states.json` captures the collection envelope
    and a synthetic success state (a reference copy: the run states verification tests
    read are the ones `report_remediation()` writes in this shape).
- **App assignment companion files**: `mobile_app_assign.json` captures the documented
  v1.0 assign action request (a reference copy: nothing reads it), and
  `mobile_app_assignments_seed.json` is the assignments collection the fake tenant starts
  its reviewed Win32 app (`APP_ID` in `client.py`) with. The `set_app_assignment` verb
  reads `GET /v1.0/deviceAppManagement/mobileApps/{id}/assignments` and posts `/assign`:
  https://learn.microsoft.com/graph/api/intune-apps-mobileapp-assign?view=graph-rest-1.0
  and https://learn.microsoft.com/graph/api/intune-apps-mobileappassignment-list?view=graph-rest-1.0
- **Adaptations**: identifiers, device names, timestamps, script output, and the
  deterministic success outcome are synthetic. The fake tenant performs no PowerShell
  execution; it records the Graph write and advances the documented run-state shape.
  By default the device reports at once. `hold_remediation_reports()` makes it report
  nothing after a dispatch (an offline or slow device: Learn gives no completion time),
  and `report_remediation()` writes the result a device reports later. `GET
  /v1.0/deviceManagement` answers only `settings.deviceComplianceCheckinThresholdDays`
  (30, the admin center's default; `set_checkin_threshold_days()` changes it):
  https://learn.microsoft.com/graph/api/resources/intune-deviceconfig-devicemanagementsettings?view=graph-rest-1.0
- **Beta caveat**: all three Remediations surfaces are beta and must be re-verified
  before live-tenant use. Publishing requires `DeviceManagementScripts.ReadWrite.All`;
  dispatch requires the privileged managed-device action permission and Intune RBAC.
