# msx-agent: delegated permissions for the Entra app registration

**Verified 2026-10-08** against Microsoft Learn API reference pages only, using each page's
Permissions table, "Delegated (work or school account)" row. The Microsoft Learn MCP tools
weren't available in the session that wrote PR-7, so each page was read directly on
learn.microsoft.com instead. No Graph, Defender,
login or tenant endpoint was called. Iron rule 4 still applies: re-verify at tenant time.

**2026-10-15:** rows D9 and G31–G33, and W10's device binding, were checked the same way against
the calls in `src/msx_agent/`. Calls msx no longer makes (D2, G11–G14, W1, and the Teams and
mail sends once listed as M3 and M4) were removed; their IDs aren't reused.

The paste-ready list and the app registration steps are in
[`hosting.md`](hosting.md#app-registration); this file is the per-call evidence
behind them.

The flow is delegated: a signed-in admin, auth code + PKCE, confidential web app.

- **Tokens.** Each token is requested per resource with `.default`:
  - Microsoft Graph: `https://graph.microsoft.com/.default`
  - Defender for Endpoint: `https://api.securitycenter.microsoft.com/.default`
- **What's in this file.** The final list in §2 is what the admin grants consent for on the app
  registration. In delegated access, the effective permission is the app permission **and** the
  signed-in user's own Entra, Intune or Defender role. Both are listed per row where Learn states
  a role.

How to read the tables:

- **Least.** The first permission Learn lists for the operation. Intune pages list permissions as
  "from least to most privileged"; newer pages have "Least privileged" and "Higher privileged"
  columns.
- **Chosen.** What §2 actually grants to cover the row, where that differs from Least.
- **Paraphrases.** Role, license and note text is paraphrased from the cited page. Permission
  names, role names and paths are copied exactly.

---

## 1. Per-call table

### 1a. Microsoft Defender for Endpoint API (`https://api.security.microsoft.com`)

| # | Method + URL template | Learn page verified | Least (delegated) | Higher (delegated) | Defender role / notes |
|---|---|---|---|---|---|
| D1 | `GET /api/machines`; `GET /api/machines?$filter=aadDeviceId eq '{aadDeviceId}'` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines | `Machine.Read` | `Machine.ReadWrite` | **Role:** user needs at least the `View Data` role permission. **Scope:** results include only devices in device groups the user can access. **OData:** `$filter` supports `id` and `aadDeviceId`, among others. **Rate limit:** 100 calls/min, 1,500/hr.<br>msx reads the whole list rather than one GET per machine, 10,000 machines a request with `$top` and `$skip`, since the page documents no nextLink; a 404 past the first request ends it (`verbs/vra.py` `list_machines`, used by `chassis/patch_exposure.py` and `fleet/posture.py`); the update-failure diagnosis filters by `aadDeviceId` (`monitor/rca.py`). This is msx's only machine call. |
| D3 | `GET /api/recommendations` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-recommendations | `SecurityRecommendation.Read` | none | The page has no role note. The relevant RBAC permission is in §3. |
| D4 | `GET /api/recommendations/{id}` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-recommendation-by-id | `SecurityRecommendation.Read` | none | The page is marked prerelease. |
| D5 | `GET /api/vulnerabilities/{id}` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-vulnerability-by-id | `Vulnerability.Read` | none | Documented as `/api/vulnerabilities/{cveId}`. The page is marked prerelease. |
| D6 | `GET /api/vulnerabilities/{id}/machineReferences` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines-by-vulnerability | `Vulnerability.Read` | none | The page is marked prerelease. |
| D7 | `GET /api/vulnerabilities?$filter=severity eq 'Critical'&$top=8000&$skip={n}` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities | `Vulnerability.Read` | none | **OData:** `$filter` on `id`, `name`, `description`, `cvssV3`, `publishedOn`, `severity`, `updatedOn`; `$top` up to 8,000; `$skip`. The fleet brief's exploited critical CVEs. |
| D8 | `GET /api/machines/SoftwareInventoryByMachine?pageSize={n}` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-inventory | `Software.Read` | none | **Rate limit:** 30 calls/min, 1,000/hr. **Paging:** `@odata.nextLink`; `pageSize` default 50,000, max 200,000, "each record is 0.5KB". The fleet brief's end-of-support check.<br>msx sends `pageSize=16384`: half its 16 MiB response-body cap (`graph/live.py` `MAX_RESPONSE_BYTES`) at 0.5 KB a record (`fleet/posture.py` `_INVENTORY_PAGE`). The inventory sync reads it whole every 6 hours, `pageSize=10000` (`fleet/inventory.py` `PAGE_SIZE`). |
| D9 | `GET /api/vulnerabilities/machinesVulnerabilities`; `GET /api/vulnerabilities/machinesVulnerabilities?$filter=cveId eq '{cveId}'` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities-by-machines | `Vulnerability.Read` | none | One row per machine, software and CVE; "If the vulnerability has a fixing KB, it will appear in the response." The portal's CVE list and gate replay read it whole (`chassis/subjects.py` `read_exposed_cves`, `gates/replay.py`), each in a background job: a few hundred devices with a few hundred CVEs each is 100,000 rows and more, longer than a request may take. The CVE list job records its requests, pages, rows and seconds (`read`). `chassis/cve_fix.py` filters on `cveId` for the KB that fixes the CVE on each device.<br>**OData:** `$filter` on `id`, `cveId`, `machineId`, `fixingKbId`, `productName`, `productVersion`, `severity`, `productVendor`; `$skip`; the page lists "`$stop` with max value of 10,000" (apparently `$top`). msx sends `$top=10000` and `$skip`, and documents no nextLink (§6, 13). The page has no role note and no rate limit. |
| D10 | `GET /api/machines/SoftwareVulnerabilitiesByMachine?pageSize=10000` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities | `Vulnerability.Read` | none | **Rate limit:** 30 calls/min, 1,000/hr. **Paging:** `@odata.nextLink`; `pageSize` default 50,000, max 200,000, "each record is 1 KB". The inventory sync reads the vulnerabilities whole every pass (`fleet/inventory.py`, INV-3). Refreshed every 6 hours; the JSON answer carries no `generatedTime`. |
| D11 | `GET /api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime={t}&pageSize=10000` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities | `Vulnerability.Read` | none | **Rate limit:** 30 calls/min, 1,000/hr. `sinceTime` at most 14 days back; answers every change in the 6-hour period it falls in and each after. The inventory sync reads it every pass, since 6 hours before the last read was asked, and records the changes; they change no kept row, since on the pilot tenant they didn't report a fix (INV-3). Learn's example links the next page to another host, which msx refuses (its token goes to no other host): such a read fails naming the host. Not yet seen live. |

### 1b. Microsoft Graph: reads

Every Intune page carries the same note: the Graph API for Intune requires an active Intune
license for the tenant. Beta pages also say Intune /beta is supported but changes more often.
None of the Intune pages states an Entra or Intune role. Intune RBAC is covered in §1e.

| # | Method + URL template | Learn page verified | Least (delegated) | Higher (delegated) | Chosen / role / notes |
|---|---|---|---|---|---|
| G1 | `GET /beta/deviceManagement/autopilotEvents` | https://learn.microsoft.com/en-us/graph/api/intune-troubleshooting-devicemanagementautopilotevent-list?view=graph-rest-beta | `DeviceManagementManagedDevices.Read.All` | `DeviceManagementManagedDevices.ReadWrite.All` | |
| G2 | `GET /beta/deviceManagement/depOnboardingSettings` | https://learn.microsoft.com/en-us/graph/api/intune-enrollment-deponboardingsetting-list?view=graph-rest-beta | `DeviceManagementServiceConfig.Read.All` | `DeviceManagementServiceConfig.ReadWrite.All` | |
| G3 | `GET /beta/deviceManagement/deviceHealthScripts` | https://learn.microsoft.com/en-us/graph/api/intune-devices-devicehealthscript-list?view=graph-rest-beta | `DeviceManagementScripts.Read.All` | `DeviceManagementScripts.ReadWrite.All` | **Chosen:** `DeviceManagementScripts.ReadWrite.All`, needed for W2. |
| G4 | `GET /beta/deviceManagement/deviceHealthScripts/{id}/deviceRunStates` | https://learn.microsoft.com/en-us/graph/api/intune-devices-devicehealthscriptdevicestate-list?view=graph-rest-beta | `DeviceManagementScripts.Read.All` | `DeviceManagementScripts.ReadWrite.All` | **Chosen:** `DeviceManagementScripts.ReadWrite.All` (W2). |
| G5 | `GET /beta/deviceManagement/windowsQualityUpdateProfiles` | https://learn.microsoft.com/en-us/graph/api/intune-softwareupdate-windowsqualityupdateprofile-list?view=graph-rest-beta | `DeviceManagementConfiguration.Read.All` | `DeviceManagementConfiguration.ReadWrite.All` | **Chosen:** `DeviceManagementConfiguration.ReadWrite.All`, needed for W4 and W5. |
| G6 | `GET /beta/deviceManagement/windowsQualityUpdateProfiles/{id}` | https://learn.microsoft.com/en-us/graph/api/intune-softwareupdate-windowsqualityupdateprofile-get?view=graph-rest-beta | `DeviceManagementConfiguration.Read.All` | `DeviceManagementConfiguration.ReadWrite.All` | **Chosen:** `DeviceManagementConfiguration.ReadWrite.All` |
| G7 | `GET /beta/deviceManagement/windowsQualityUpdateProfiles/{id}/assignments` | https://learn.microsoft.com/en-us/graph/api/intune-softwareupdate-windowsqualityupdateprofileassignment-list?view=graph-rest-beta | `DeviceManagementConfiguration.Read.All` | `DeviceManagementConfiguration.ReadWrite.All` | **Chosen:** `DeviceManagementConfiguration.ReadWrite.All` |
| G8 | `GET /beta/auditLogs/signIns?$filter=(createdDateTime ge {t} and createdDateTime lt {t})[ and userId eq '{id}']&$top=150&$orderby=createdDateTime desc&source=kds` | https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-beta | `AuditLog.Read.All` | Not available | **The Entra admin center's request.** The sign-in logs blade sends exactly this (captured in Chrome DevTools on the pilot tenant, 2026-10-16) and listed 7 days in about 12 s; msx's earlier `GET /v1.0/auditLogs/signIns?$filter=createdDateTime ge …` got no answer for the same 7 days within 100 s, twice. Learn documents `$top` (default and maximum 1,000), `$filter` and descending order by `createdDateTime`; it doesn't document `source=kds`, and it says beta APIs "are subject to change" and their use in production applications "is not supported". Both pages say only interactive sign-ins are returned without a `signInEventTypes` filter. One builder sends it for every sign-in read (`chassis/diagnosis.py` `signin_list_url`), and, as the portal does, inside `POST /beta/$batch` with Graph's `client-request-id` correlation header and its `x-ms-client-request-id` and `x-ms-client-session-id` twins (`graph/live.py` `batched_pages`; [JSON batching](https://learn.microsoft.com/graph/json-batching)). msx doesn't copy the portal's `x-ms-command-name` value or browser `User-Agent`: they would label msx's traffic as the portal's. On v25 (URL matched, no batch) the 7-day read answered in 75.3 s while the portal took 16-30 s for the same range minutes later.<br>**Entra role**, one of: Global Reader, Reports Reader, Security Administrator, Security Operator, Security Reader.<br>**Conditional Access data:** `appliedConditionalAccessPolicies` is **omitted** from the response unless two things hold:<br>• the app has one of `Policy.Read.All`, `Policy.Read.ConditionalAccess` or `Policy.ReadWrite.ConditionalAccess`;<br>• the user holds one of Global Reader, Security Administrator, Security Reader or Conditional Access Administrator.<br>The why-blocked diagnosis (`chassis/diagnosis.py`) and `fleet/posture.py` read this property, so §2 adds **`Policy.Read.ConditionalAccess`**.<br>**The nightly read** (`fleet/signin_history.py`): once a person turns it on from the Fleet brief page, msx's worker sends this request for one UTC day at a time, once, 24 hours after the day ends, with that person's delegated token (as a schedule acts as its creator), so the same permissions and roles apply; a 401 or 403 pauses it. A fleet brief then reads only the days not kept (yesterday, today, and any not read yet), one day per request, as Learn advises for a throttled sign-in read ([throttling limits](https://learn.microsoft.com/graph/throttling-limits#identity-and-access-reports-best-practices): "iterate with shorter timespans"). |
| G9 | `GET /v1.0/deviceAppManagement/mobileApps/{id}/assignments` | https://learn.microsoft.com/en-us/graph/api/intune-apps-mobileappassignment-list?view=graph-rest-1.0 | `DeviceManagementConfiguration.Read.All` | `DeviceManagementConfiguration.ReadWrite.All`, `DeviceManagementApps.Read.All`, `DeviceManagementApps.ReadWrite.All` | **Chosen:** `DeviceManagementConfiguration.ReadWrite.All` |
| G10 | `GET /v1.0/deviceManagement/applePushNotificationCertificate` | https://learn.microsoft.com/en-us/graph/api/intune-devices-applepushnotificationcertificate-get?view=graph-rest-1.0 | `DeviceManagementServiceConfig.Read.All` | `DeviceManagementServiceConfig.ReadWrite.All` | |
| G15 | `GET /v1.0/deviceManagement/managedDevices` | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0 | `DeviceManagementManagedDevices.Read.All` | `DeviceManagementManagedDevices.ReadWrite.All` | `PrivilegedOperations.All` is not listed on read pages, so `Read.All` stays.<br>**Patch exposure** asks `?$filter=azureADDeviceId eq '{id}'` once per exposed machine's Entra device id, 20 such GETs to a `POST /v1.0/$batch` ([JSON batching](https://learn.microsoft.com/graph/json-batching): "limited to 20 individual requests"; each is throttled on its own, and those answered 429, 503 or 504 go again in a new batch after the longest `Retry-After`, [throttling and batching](https://learn.microsoft.com/graph/throttling#throttling-and-batching)). Each GET inside is authorized on its own (Learn's example batch answers one request 403 and another 200), so it needs this row's permission (`chassis/patch_exposure.py`, `graph/live.py` `get_each`; `docs/patch-intelligence-recon.md`, PX-1 to PX-5). |
| G16 | `GET /v1.0/deviceManagement/managedDevices/{id}` | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0 | `DeviceManagementManagedDevices.Read.All` | `DeviceManagementManagedDevices.ReadWrite.All` | |
| G17 | `GET /v1.0/deviceAppManagement/vppTokens` (PR-7 moved the watchdog here from the undocumented `/v1.0/deviceManagement/vppTokens`) | https://learn.microsoft.com/en-us/graph/api/intune-onboarding-vpptoken-list?view=graph-rest-1.0 | `DeviceManagementApps.Read.All` | `DeviceManagementApps.ReadWrite.All`, `DeviceManagementServiceConfig.Read.All`, `DeviceManagementServiceConfig.ReadWrite.All` | **Chosen:** `DeviceManagementServiceConfig.Read.All`. It is listed on this page and already needed for G2 and G10, so `DeviceManagementApps.*` isn't needed. |
| G18 | `GET /v1.0/groups?$filter=mailNickname eq '{mailNickname}'` (W10's lookup for a group it already made) | https://learn.microsoft.com/en-us/graph/api/group-list?view=graph-rest-1.0 | `Group-NestingSupport.ReadWrite.All` (as published; **apparent docs error**, since it's a write permission listed for a read) | `Group.ReadBasic.All`, `Directory.Read.All`, `Directory.ReadWrite.All`, `Group-PreferredDataLocation.ReadWrite.All`, `Group.ManageProtection.All`, `Group.Read.All`, `Group.ReadWrite.All`, `GroupMember.Read.All` | **Chosen:** `Group.ReadWrite.All` (needed for W10), which subsumes `Group.Read.All`. Use `Group.Read.All` if W10 is ever dropped. No role callout on the page. |
| G19 | `GET /v1.0/groups/{id}` | https://learn.microsoft.com/en-us/graph/api/group-get?view=graph-rest-1.0 | `Group-NestingSupport.ReadWrite.All` (same apparent docs error) | `Directory.Read.All`, `Directory.ReadWrite.All`, `Group-PreferredDataLocation.ReadWrite.All`, `Group-XTenantIdentitySync.Read.All`, `Group.ManageProtection.All`, `Group.Read.All`, `Group.ReadBasic.All`, `Group.ReadWrite.All`, `GroupMember.Read.All` | **Chosen:** as G18. |
| G20 | `GET /v1.0/groups/{id}/members` | https://learn.microsoft.com/en-us/graph/api/group-list-members?view=graph-rest-1.0 | `GroupMember.ReadBasic.All` | `Directory.Read.All`, `Group.Read.All`, `Group.ReadBasic.All`, `Group.ReadWrite.All`, `GroupMember.Read.All`, `GroupMember.ReadWrite.All` | **Chosen:** `Group.ReadWrite.All` / `Directory.Read.All`.<br>**Entra role**, one of: group owners, member users, guest users (limited), Directory Readers, Directory Writers, Groups Administrator, User Administrator, Exchange Administrator, SharePoint Administrator, Intune Administrator, Teams Administrator, Yammer Administrator. The last six include hidden members.<br>**Limited info:** members of a type the app can't read come back with only `@odata.type` and `id`. `Device.Read.All` / `Directory.Read.All` are granted, so device members return in full.<br>**Known issue:** v1.0 doesn't list service principals as members. |
| G21 | `GET /v1.0/identityProtection/riskyUsers` | https://learn.microsoft.com/en-us/graph/api/riskyuser-list?view=graph-rest-1.0 | `IdentityRiskyUser.Read.All` | Not available | **Entra role**, one of: Global Reader, Security Operator, Security Reader, Security Administrator.<br>**License:** Microsoft Entra ID P2, per https://learn.microsoft.com/en-us/graph/api/resources/riskyuser?view=graph-rest-1.0 |
| G22 | `GET /v1.0/users/{id}` | https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0 | `User.Read` (signed-in user **only**, per the page's note) | `User.ReadWrite`, `User.ReadBasic.All`, `User.Read.All`, `User.ReadWrite.All`, `Directory.Read.All`, `Directory.ReadWrite.All` | **Chosen:** `Directory.Read.All`, because `{id}` is another user.<br>**Specific scenario:** the leaver flow (`chassis/leaver.py`) uses `$select=…employeeLeaveDateTime…`. Reading that property needs the delegated permission **`User-LifeCycleInfo.Read.All`**, and the user needs Lifecycle Workflows Administrator (least) or Global Reader.<br>**`accountEnabled`:** the page gives `User.EnableDisableAccount.All` + `User.Read.All` as the least combination to *read and write* it. Read-only access with `User.Read.All` / `Directory.Read.All` alone isn't stated; see §6. |
| G23 | `GET /v1.0/users/{id}/appRoleAssignments` | https://learn.microsoft.com/en-us/graph/api/user-list-approleassignments?view=graph-rest-1.0 | `AppRoleAssignment.ReadWrite.All` (as published; **a write permission**) | `Directory.Read.All` | **Chosen:** `Directory.Read.All`, the only read-only option listed. It avoids granting app-role-assignment writes.<br>**Entra role**, one of: Guest Inviter (users only), Directory Readers, Directory Synchronization Accounts, Directory Writers, Hybrid Identity Administrator, Identity Governance Administrator, Privileged Role Administrator, User Administrator, Application Administrator, Cloud Application Administrator, Agent ID Administrator (agent users only). |
| G24 | `GET /v1.0/users/{id}/licenseDetails` | https://learn.microsoft.com/en-us/graph/api/user-list-licensedetails?view=graph-rest-1.0 | `LicenseAssignment.Read.All` | `AgentIdUser.ReadWrite.All`, `AgentIdUser.ReadWrite.IdentityParentedBy`, `Directory.Read.All`, `Directory.ReadWrite.All`, `User.Read`, `User.Read.All`, `User.ReadWrite.All` | **Chosen:** `Directory.Read.All` (subsumes this row).<br>**Entra role**, one of: Guest Inviter, Directory Readers, Directory Writers, License Administrator, User Administrator. |
| G25 | `GET /v1.0/users/{id}/memberOf` | https://learn.microsoft.com/en-us/graph/api/user-list-memberof?view=graph-rest-1.0 | Another user: `User.Read.All` (signed-in user: `User.Read`) | `Directory.Read.All`, `Directory.ReadWrite.All`, `GroupMember.Read.All` | **Chosen:** `Directory.Read.All`. No role callout. The same limited-info behavior as G20 applies. |
| G26 | `GET /v1.0/devices?$filter=deviceId eq '{deviceId}'&$select=id`: resolves each Entra device ID (Defender's `aadDeviceId`) to the directory object id W10 binds; anything but exactly one match stops the step (`verbs/vra.py` `resolve_device_object_ids`) | https://learn.microsoft.com/en-us/graph/api/device-list?view=graph-rest-1.0 | `Device.Read.All` | `Directory.Read.All`, `Directory.ReadWrite.All` | **Entra role**, one of: Users, Directory Readers, Directory Writers, Compliance Administrator, Device Managers, Application Administrator, Security Reader, Security Administrator, Privileged Role Administrator, Cloud Application Administrator, Customer LockBox Access Approver, Dynamics 365 Administrator, Power BI Administrator, Desktop Analytics Administrator, Microsoft Managed Desktop Administrator, Teams Communications Administrator, Teams Communications Support Engineer, Teams Communications Support Specialist, Teams Administrator, Compliance Data Administrator, Security Operator, Kaizala Administrator, Global Reader, Directory Reviewer, Windows 365 Administrator.<br>`GET /devices/{id}` has the same permissions and roles: https://learn.microsoft.com/en-us/graph/api/device-get?view=graph-rest-1.0 |
| G27 | `GET /beta/deviceManagement/roleScopeTags`: the tenant's role scope tags, offered when a person scopes a standing grant | https://learn.microsoft.com/en-us/graph/api/intune-rbac-rolescopetag-list?view=graph-rest-beta | `DeviceManagementRBAC.Read.All` | `DeviceManagementRBAC.ReadWrite.All` | Beta only. Without this permission the portal can't offer a scope tag, so no scoped standing grant can be made. |
| G28 | `GET /beta/deviceManagement/managedDevices/{id}?$select=roleScopeTagIds`: whether a scoped standing grant covers the device | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-get?view=graph-rest-beta | `DeviceManagementManagedDevices.Read.All` | `DeviceManagementManagedDevices.ReadWrite.All` | `roleScopeTagIds` is on the beta managedDevice only; the v1.0 resource (G16) doesn't document it. |
| G29 | `GET /v1.0/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans` | https://learn.microsoft.com/en-us/graph/api/subscribedsku-list?view=graph-rest-1.0 | `LicenseAssignment.Read.All` | `Directory.Read.All`, `Directory.ReadWrite.All`, `Organization.Read.All`, `Organization.ReadWrite.All` | **Chosen:** `Directory.Read.All`. Whether the tenant has Entra ID P1 or P2, which sets how long sign-in logs are kept (7 or 30 days). **Entra role**, one of: Global Reader, Directory Readers. Only `$select` is supported. |
| G30 | `GET /v1.0/deviceManagement?$select=settings` | https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.devicemanagement/get-mgdevicemanagement | `DeviceManagementApps.Read.All` (first of the page's list) | `DeviceManagementServiceConfig.Read.All` and others | **Chosen:** `DeviceManagementServiceConfig.Read.All`, already granted for G2 and G10. Reads `deviceComplianceCheckinThresholdDays`. |
| G31 | `GET /beta/deviceManagement/windowsUpdateCatalogItems` | https://learn.microsoft.com/en-us/graph/api/intune-softwareupdate-windowsupdatecatalogitem-list?view=graph-rest-beta | `DeviceManagementConfiguration.Read.All` | `DeviceManagementConfiguration.ReadWrite.All` | **Chosen:** `DeviceManagementConfiguration.ReadWrite.All` (W4, W5). Beta only. Intune's quality update catalog: the expeditable releases the portal offers (`chassis/subjects.py` `CATALOG_URL`) and the release that carries a CVE's fixing KB (`chassis/cve_fix.py`). |
| G32 | `GET /v1.0/groups/{id}/transitiveMembers` | https://learn.microsoft.com/en-us/graph/api/group-list-transitivemembers?view=graph-rest-1.0 | `GroupMember.ReadBasic.All` | `Directory.Read.All`, `Group.Read.All`, `Group.ReadBasic.All`, `Group.ReadWrite.All`, `GroupMember.Read.All`, `GroupMember.ReadWrite.All` | **Chosen:** `Group.ReadWrite.All` / `Directory.Read.All`. The devices an expedite policy's groups reach, nested groups included (`chassis/patch_exposure.py`).<br>**Limited info:** as G20; msx reads each device member's `deviceId`, and `Device.Read.All` / `Directory.Read.All` are granted.<br>msx sends no query options: on this API they need advanced query parameters. No role callout. |
| G33 | `GET /v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled&$top=999`; `GET /v1.0/users?$filter=accountEnabled eq false&$select=…employeeLeaveDateTime…&$top=999` | https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0 | `User.ReadBasic.All` | `User.Read.All`, `User.ReadWrite.All`, `Directory.Read.All`, `Directory.ReadWrite.All` | **Chosen:** `Directory.Read.All`. The portal's user list (`chassis/subjects.py` `USERS_URL`) and the leaver list of disabled accounts (`chassis/leaver.py` `DISABLED_USERS_URL`, G22's `$select`, so `User-LifeCycleInfo.Read.All` applies as in G22). `$top=999` is Learn's maximum page size for this list (default 100). Guests can't call this API. No role callout. The `accountEnabled` note in G22 applies. |

### 1c. Microsoft Graph: writes

| # | Method + URL template | Learn page verified | Least (delegated) | Higher (delegated) | Role / notes |
|---|---|---|---|---|---|
| W2 | `POST /beta/deviceManagement/deviceHealthScripts` | https://learn.microsoft.com/en-us/graph/api/intune-devices-devicehealthscript-create?view=graph-rest-beta | `DeviceManagementScripts.ReadWrite.All` | none | Since 2025-07-31, Graph uses `DeviceManagementScripts.*` rather than `DeviceManagementConfiguration.*` for `deviceHealthScripts`, per https://learn.microsoft.com/en-us/intune/developer/configure-graph-api-access. **Intune RBAC:** no permission found on Learn (§6). |
| W3 | `POST /beta/deviceManagement/managedDevices/{id}/initiateOnDemandProactiveRemediation` | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-initiateondemandproactiveremediation?view=graph-rest-beta | `DeviceManagementManagedDevices.PrivilegedOperations.All` | none | **Body:** `scriptPolicyId`.<br>**Intune RBAC:** Remote tasks / Run Remediation (Help Desk Operator, School Administrator). |
| W4 | `POST /beta/deviceManagement/windowsQualityUpdateProfiles` | https://learn.microsoft.com/en-us/graph/api/intune-softwareupdate-windowsqualityupdateprofile-create?view=graph-rest-beta | `DeviceManagementConfiguration.ReadWrite.All` | none | **Intune RBAC:** no permission found on Learn (§6). |
| W5 | `POST /beta/deviceManagement/windowsQualityUpdateProfiles/{id}/assign` | https://learn.microsoft.com/en-us/graph/api/intune-softwareupdate-windowsqualityupdateprofile-assign?view=graph-rest-beta | `DeviceManagementConfiguration.ReadWrite.All` | none | **Intune RBAC:** no permission found on Learn (§6). |
| W6 | `POST /v1.0/deviceAppManagement/mobileApps/{id}/assign` | https://learn.microsoft.com/en-us/graph/api/intune-apps-mobileapp-assign?view=graph-rest-1.0 | `DeviceManagementConfiguration.ReadWrite.All` | `DeviceManagementApps.ReadWrite.All` | Least is the configuration permission, so `DeviceManagementApps.*` isn't needed.<br>**Intune RBAC:** Mobile apps / Assign (Application Manager, Help Desk Operator, School Administrator). |
| W7 | `POST /v1.0/deviceManagement/managedDevices/{id}/rebootNow` | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-rebootnow?view=graph-rest-1.0 | `DeviceManagementManagedDevices.PrivilegedOperations.All` | none | **Intune RBAC:** Remote tasks / Reboot now (Endpoint Security Manager, Help Desk Operator, School Administrator). |
| W8 | `POST /v1.0/deviceManagement/managedDevices/{id}/syncDevice` | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-syncdevice?view=graph-rest-1.0 | `DeviceManagementManagedDevices.PrivilegedOperations.All` | none | **Intune RBAC:** Remote tasks / Sync devices (Endpoint Security Manager, Help Desk Operator, School Administrator). |
| W9 | `POST /v1.0/deviceManagement/managedDevices/{id}/windowsDefenderUpdateSignatures` | https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-windowsdefenderupdatesignatures?view=graph-rest-1.0 | `DeviceManagementManagedDevices.PrivilegedOperations.All` | none | **Intune RBAC:** Remote tasks / Windows defender (Endpoint Security Manager, Help Desk Operator). |
| W10 | `POST /v1.0/groups`, then `PATCH /v1.0/groups/{id}` for members past the first 20: a security group with `members@odata.bind` → `https://graph.microsoft.com/v1.0/directoryObjects/{id}`, each `{id}` a device's directory object id from G26 (`verbs/vra.py` `CreateEntraGroup`) | Create: https://learn.microsoft.com/en-us/graph/api/group-post-groups?view=graph-rest-1.0 · Device members: https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0 | **Create:** `Group.ReadWrite.All` (`Group.Create` is the *application* least, not delegated).<br>**Bind device members:** `GroupMember.ReadWrite.All` **and** `Device.Read.All`, from the device row of the Add-members table. | Create: `Directory.ReadWrite.All`, `Group-PreferredDataLocation.ReadWrite.All` | **Devices at creation:** the Create page never mentions devices; its examples bind only users. The device permission comes from the Add-members page.<br>**Limits:** up to 20 owner/member relationships at creation; more can be added through Add members or JSON batching. Devices can be members of **security** groups only. For a security group, Add members (or `PATCH /groups/{id}` with `members@odata.bind`) accepts `https://graph.microsoft.com/v1.0/directoryObjects/{id}` where `{id}` belongs to a device, as well as `https://graph.microsoft.com/v1.0/devices/{id}`, up to 20 per request. msx binds the first 20 devices in the create request and adds the rest with `PATCH /groups/{id}`, 20 per request (`verbs/vra.py` `BIND_PER_REQUEST`). It retries a PATCH that a group it just created answers with 400, Learn's replication delay, backing off from 1 s within the bound msx gives one call (60 s). Ring devices are deduplicated first, so the page's other 400s (an existing or unsupported member) don't arise. If an add fails after the group is made, the plan still records the group, the adds that went through, and the undo (delete the group); adding to a group that already existed is undone by removing only the members it added (`DELETE /groups/{id}/members/{id}/$ref`). On a re-run it reads the group's members (G20) and adds only the devices the group lacks.<br>**Entra role to add members**, one of: group owners, Directory Writers, Groups Administrator, Identity Governance Administrator, User Administrator, Intune Administrator (security groups only).<br>**Creator not auto-owner:** an admin who creates a security group is not added as its owner automatically.<br>**Role to create:** not stated on the Create page (§6).<br>**Replication delay:** a newly created group can return 400 "objects being referenced don't exist"; retry after a short delay. |

### 1d. Intune report exports

| # | Method + URL template | Learn page verified | Least (delegated) | Higher (delegated) | Notes |
|---|---|---|---|---|---|
| M1 | `POST /v1.0/deviceManagement/reports/exportJobs` | https://learn.microsoft.com/en-us/graph/api/intune-reporting-devicemanagementexportjob-create?view=graph-rest-1.0 | `DeviceManagementConfiguration.ReadWrite.All` | `DeviceManagementApps.ReadWrite.All`, `DeviceManagementManagedDevices.ReadWrite.All` | The inventory sync asks for `DevicesWithInventory` as CSV with 19 named columns (`fleet/inventory.py` `DEVICE_COLUMNS`), as the person who turned it on, every 6 hours. Sent as a read: it changes nothing in the tenant, so it's retried on 429/503/504 and isn't among a plan's writes (`graph/live.py` `post_read`). **Throttling:** 8 requests per user per minute, 100 per tenant (Learn's export page). Already covered by §2; nothing new to grant. |
| M2 | `GET /v1.0/deviceManagement/reports/exportJobs/{id}` (poll) | https://learn.microsoft.com/en-us/graph/api/intune-reporting-devicemanagementexportjob-get?view=graph-rest-1.0 | `DeviceManagementConfiguration.Read.All` | `DeviceManagementConfiguration.ReadWrite.All`, `DeviceManagementApps.Read.All`, `DeviceManagementApps.ReadWrite.All`, `DeviceManagementManagedDevices.Read.All`, `DeviceManagementManagedDevices.ReadWrite.All` | Polled every 10 s (the worker's `hosting.POLL_SECONDS`) until `completed` or `failed`; given up when the next pass is due. Already covered. |
| M3 | `GET {url}` from a completed M2: the zipped CSV on Azure blob storage | https://learn.microsoft.com/intune/device-management/reports/export-graph-apis | none: no Microsoft token is sent | none | The link's query is its credential (a shared access signature). msx fetches it over HTTPS only, from a host under `blob.core.windows.net`, never follows a redirect, logs only its path, and caps it at 16 MiB (`graph/live.py` `download`). |

### 1e. Intune RBAC (applies to every Intune row)

These pages state that the signed-in user's own role matters:

- **Per-user requirement.** https://learn.microsoft.com/en-us/intune/developer/configure-graph-api-access
  says Graph access to Intune needs both:
  - the app's permission scopes, and
  - user credentials holding the role permissions that back those scopes.

  It also says every Intune permission scope requires administrator access.
- **General rule.** https://learn.microsoft.com/en-us/graph/auth/auth-concepts says that in
  delegated access, the app's scopes combine with the user's own RBAC permissions.

Entra roles with Intune access, per
https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/overview:

- **Intune Administrator** (shown as "Intune Service Administrator" in Graph and PowerShell):
  read/write on all Intune data.
- **Global Reader, Security Reader, Security Operator:** read-only.
- **Security Administrator:** read-only, plus full admin of the Endpoint security node.

The same page lists the built-in Intune roles. The table below maps each write to a role, using
https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/ref-built-in-roles
and https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/create-custom-role.

| Writes | Intune RBAC permission | Built-in roles holding it |
|---|---|---|
| W7 | Remote tasks / Reboot now | Endpoint Security Manager, Help Desk Operator, School Administrator |
| W8 | Remote tasks / Sync devices | Endpoint Security Manager, Help Desk Operator, School Administrator |
| W9 | Remote tasks / Windows defender | Endpoint Security Manager, Help Desk Operator |
| W3 | Remote tasks / Run Remediation | Help Desk Operator, School Administrator |
| W6 | Mobile apps / Assign | Application Manager, Help Desk Operator, School Administrator |

Help Desk Operator holds every permission in this table, but the Intune permissions behind W2,
W4 and W5 weren't found (§6), so no built-in Intune role is known to cover all the writes. The
simplest Learn-backed choice for the operator admin is the Entra **Intune Administrator** role.
A narrower custom Intune role needs the permissions above plus read permissions.

---

## 2. Minimal delegated permission set, ready to paste

Add these in **App registrations → <app> → API permissions**, then **Grant admin consent**. Every
permission below is Delegated.

### Microsoft Graph (`https://graph.microsoft.com`, appId `00000003-0000-0000-c000-000000000000`)

```
openid
profile
offline_access
AuditLog.Read.All
Policy.Read.ConditionalAccess
IdentityRiskyUser.Read.All
Directory.Read.All
User-LifeCycleInfo.Read.All
Device.Read.All
Group.ReadWrite.All
GroupMember.ReadWrite.All
DeviceManagementManagedDevices.Read.All
DeviceManagementManagedDevices.PrivilegedOperations.All
DeviceManagementConfiguration.ReadWrite.All
DeviceManagementScripts.ReadWrite.All
DeviceManagementServiceConfig.Read.All
DeviceManagementRBAC.Read.All
```

That's 14 resource permissions plus 3 OIDC scopes. The Graph appId appears on Learn as
`resourceId` for `resourceDisplayName` "Microsoft Graph" in the signin-list example response.
The portal picks the API by name anyway.

Why each permission is there:

| Permission | Covers | Why this and not something narrower or broader |
|---|---|---|
| `AuditLog.Read.All` | G8 | The only option listed. |
| `Policy.Read.ConditionalAccess` | G8's `appliedConditionalAccessPolicies` | The narrowest of the three the page accepts. Without it, the why-blocked evidence silently disappears. |
| `IdentityRiskyUser.Read.All` | G21 | The only option listed. |
| `Directory.Read.All` | G22, G23, G24, G25, G33 (also G18–G20, G26, G32) | Read-only. It replaces `User.Read.All` + `LicenseAssignment.Read.All` + `AppRoleAssignment.ReadWrite.All`, and the last of those is a write. Each of those pages lists `Directory.Read.All` as a higher option. |
| `User-LifeCycleInfo.Read.All` | G22, G33 (`employeeLeaveDateTime` `$select`, leaver flow) | Required by name. Drop it only if the leaver `$select` drops `employeeLeaveDateTime`. |
| `Device.Read.All` | W10 (device row of Add members), G26, G32's device members | Kept explicitly: the Add-members table names it for device members, even though `Directory.Read.All` would cover G26. |
| `Group.ReadWrite.All` | W10 create; covers G18, G19, G20, G32 | The least delegated permission for `POST /groups`. It subsumes `Group.Read.All`. |
| `GroupMember.ReadWrite.All` | W10 device binding | Named in the Add-members device row. Learn doesn't say `Group.ReadWrite.All` is enough here (§6). |
| `DeviceManagementManagedDevices.Read.All` | G1, G15, G16, G28 | Read-only; `PrivilegedOperations.All` isn't accepted for reads. |
| `DeviceManagementManagedDevices.PrivilegedOperations.All` | W3, W7, W8, W9 | The only option listed for these actions. It doesn't add `ReadWrite.All`. |
| `DeviceManagementConfiguration.ReadWrite.All` | W4, W5, W6; covers G5–G7, G9, G31, and M1/M2 | Required for the writes. W6's least is this permission, so no `DeviceManagementApps.*` is needed. |
| `DeviceManagementScripts.ReadWrite.All` | W2; covers G3, G4 | Required for W2. |
| `DeviceManagementServiceConfig.Read.All` | G2, G10, G17, G30 | Read-only. It covers `vppTokens` at the Learn path, so no `DeviceManagementApps.*` is needed. |
| `DeviceManagementRBAC.Read.All` | G27 | The least option listed; read-only. |

Deliberately **not** included:

- **`User.Read`.** No listed call uses `/me`, and Learn doesn't say it's required for sign-in. It
  is added by default to new registrations; keeping it is harmless.
- **`Group.Read.All`, `User.Read.All`, `LicenseAssignment.Read.All`, `GroupMember.Read*`.** All
  subsumed by the permissions above.
- **`AppRoleAssignment.ReadWrite.All`.** A write.
- **`DeviceManagementApps.*`.** Not needed (G17, W6).
- **`ChannelMessage.Send`, `Mail.Send`.** msx makes no Graph Teams or mail call: it posts to
  Teams through a channel's Workflows webhook URL or to a webhook (`monitor/notify.py`).

**If you'd rather follow Learn's "least" column literally for G22–G25:** replace
`Directory.Read.All` with `User.Read.All` + `LicenseAssignment.Read.All` +
`AppRoleAssignment.ReadWrite.All`. That's three permissions, one of which writes. Not
recommended.

### Microsoft Defender for Endpoint (API name **WindowsDefenderATP**)

```
Machine.Read
SecurityRecommendation.Read
Software.Read
Vulnerability.Read
```

| Permission | Covers |
|---|---|
| `Machine.Read` | D1 |
| `SecurityRecommendation.Read` | D3, D4 |
| `Software.Read` | D8 |
| `Vulnerability.Read` | D5, D6, D7, D9, D10, D11 |

`Machine.ReadWrite` was needed only for `GET /api/machines/{id}` (once D2), whose page lists no
read-only delegated permission. msx no longer makes that call: every machine read goes through
D1, whose least is `Machine.Read`. A registration that already grants `Machine.ReadWrite` keeps
working, since it is D1's higher option. msx makes no Defender write.

### Signed-in user's roles (where Learn states one)

These come on top of app consent.

**Entra:**

- **G8 sign-in logs and G8 Conditional Access data:** Global Reader, or Security Reader, or
  Security Administrator. The sign-ins page lists all three under both requirements.
- **G21:** Global Reader, Security Reader, Security Operator or Security Administrator.
- **G22 `employeeLeaveDateTime`:** Lifecycle Workflows Administrator or Global Reader.
- **G23 and G24:** Directory Readers (or another listed role). Global Reader isn't on those
  pages' lists.
- **G20:** member users, Directory Readers or Intune Administrator.
- **W10 adding device members:** Groups Administrator, or Intune Administrator (security groups
  only).
- **W10 create:** no role stated on Learn.

**Intune:** Intune Administrator, or the RBAC permissions in §1e.

**Defender:** see §3.

**Smallest set of built-in roles that meets every Learn-stated requirement:**

- **Global Reader:** G8 and its Conditional Access data, G21, G22 `employeeLeaveDateTime`, G26.
- **Directory Readers:** G20, G23, G24.
- **Intune Administrator:** every Intune row, plus W10 adding device members (security groups),
  plus G20.

The role needed to *create* the group (W10) is unverified.

---

## 3. Defender for Endpoint API: resource, scope and roles

### Scope to request

Request **`https://api.securitycenter.microsoft.com/.default`**. API calls still go to
`https://api.security.microsoft.com/api/...` (or a regional host such as
`us.api.security.microsoft.com`). The token audience must be the legacy resource.

Learn states this in a Tip on three pages: some Defender for Endpoint APIs still require tokens
issued for the legacy resource `https://api.securitycenter.microsoft.com`, and a token with the
wrong audience gets `403 Forbidden` even against the `api.security.microsoft.com` host. The
pages use that resource as the scope; the user-context sample sets
`Scopes = { "https://api.securitycenter.microsoft.com/.default" }`.

- https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-nativeapp (the user-context page; uses auth code + PKCE through MSAL)
- https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp
- https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-partners

### Adding the permissions in the portal

Go to API permissions → Add a permission → **APIs my organization uses**, type
**WindowsDefenderATP** and select it. It doesn't appear in the initial list until you type its
name. Then choose **Delegated permissions** and Grant consent (nativeapp page). This needs
Defender for Endpoint set up in the tenant first: without it, the search finds nothing (seen in
the pilot tenant on 2026-10-13).

**App ID GUID: UNVERIFIED.** The commonly cited ID `fc780465-2017-40d4-a0c5-307022471b92` isn't
on any official Learn page checked, only in community Q&A posts. Select the API by name in the
portal and don't hard-code the GUID from this document.

### Delegated permission names (verified per call, §1a)

- `Machine.Read` / `Machine.ReadWrite`
- `SecurityRecommendation.Read`
- `Software.Read`
- `Vulnerability.Read`

### User roles required as well

The nativeapp page says on-behalf-of-user access needs both the app permission and the user's
permission, and that anything the user can do in the portal they can do through the API.

**Legacy Defender for Endpoint roles**
(https://learn.microsoft.com/en-us/defender-endpoint/user-roles):

- **View data → Security operations:** D1. The get-machines page states the `View Data`
  requirement and device-group scoping.
- **View data → Defender Vulnerability Management:** D3–D6 and D9. The API pages themselves
  carry no role note.

**Unified RBAC equivalents**
(https://learn.microsoft.com/en-us/defender-xdr/compare-rbac-roles and
https://learn.microsoft.com/en-us/defender-xdr/custom-permissions-details). New tenants since
Feb 16, 2025 get unified RBAC only.

- **Security operations \ Security data \ Security data basics (read)**
- **Security posture \ Posture management \ Vulnerability management (read)**

### Supporting references

- **API host:** https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-list gives
  base URI `https://api.security.microsoft.com` and lists the regional hosts.
- **US Government:** https://learn.microsoft.com/en-us/defender-endpoint/gov gives the API hosts
  `https://api-gcc.securitycenter.microsoft.us` (GCC) and
  `https://api-gov.securitycenter.microsoft.us` (GCC High and DoD). Learn gives no token scope
  for these hosts, so using `<host>/.default` would be an inference (§6).

---

## 4. Sign-in scopes

Request **`openid profile offline_access`**. `email` is optional and not needed.

| Scope | What it does | Source |
|---|---|---|
| `openid` | Required for OIDC sign-in. An `id_token` is returned only when `openid` is requested. | https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc ("OpenID Connect scopes"); https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc; https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow |
| `profile` | `oid`, `name` and `preferred_username` in the ID token require it. | https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference |
| `offline_access` | On v2.0 it must be **explicitly requested** to get a refresh token; `refresh_token` is returned only when it's requested. It is implicitly *consented* once any delegated permission is granted. | scopes-oidc; v2-oauth2-auth-code-flow |

**`User.Read`.** Learn doesn't say it's required for sign-in; `openid` is the sign-in scope. It is
added by default to new app registrations
(https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis).
None of the listed calls needs it. Remove it or keep it; it's low risk either way.

The OIDC scopes (`openid`, `profile`, `offline_access`, `email`) appear in the portal under
**Microsoft Graph → Delegated permissions** (same quickstart). That's why they're in the §2 Graph
list.

### Token requests

**1. Authorize.** Use `scope=openid profile offline_access https://graph.microsoft.com/.default`.
msx passes only `https://graph.microsoft.com/.default` (`m365/entra.py` `GRAPH_SCOPES`); MSAL for
Python adds `openid profile offline_access` to it.
`/.default` asks for every permission statically configured and consented for that resource, and
it can't be mixed with dynamic scopes for the same resource
(https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc, ".default scope"). With
admin consent granted up front, the user isn't prompted.

**2. Redeem the code** for the Graph token. Token redemption is one resource per request:

> "The scopes must all be from a single resource, along with OIDC scopes" — v2-oauth2-auth-code-flow

**3. Get the Defender token** by redeeming the **refresh token** with
`scope=https://api.securitycenter.microsoft.com/.default`. A refresh token works for any resource
the user already consented to (v2-oauth2-auth-code-flow, "Refresh the access token").

**4. On behalf of an MCP caller** (`m365/obo.py`). A caller of the hosted `/mcp` brings an Entra
access token issued to msx. msx exchanges it for a Graph or a Defender token, one resource per
request, with `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`:
`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `client_id`, `client_secret`,
`assertion` (the caller's token), `scope`, and `requested_token_use=on_behalf_of`
(https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow, "First case:
Access token request with a shared secret"). MSAL for Python sends it
(`acquire_token_on_behalf_of`).

- **Scope.** `scope=openid https://graph.microsoft.com/.default` (or the Defender resource's
  `/.default`). The same page says `.default` must not be combined with another delegated scope
  such as `profile` (AADSTS70011), and shows `openid` with `/.default` as valid. So the MSAL app
  for this request excludes `profile` and `offline_access` (`OBO_EXCLUDED_SCOPES`); MSAL won't
  drop `openid`. msx wants no refresh token: the caller's token is the session.
  `tests/test_m365_obo.py` drives the real MSAL app against a recorded wire to pin this request.
- **Consent.** None at request time. The assertion's `aud` must be the app making the request
  (msx's client ID, which `mcp/entra.py` checks first), and the exchange uses the delegated
  permissions a tenant admin already granted to msx's registration (the page's "Admin consent").
- **Caching.** MSAL never reads its token cache for this request, and `LiveGraphClient` asks for
  a token on every HTTP attempt. msx keeps each exchanged token in memory, keyed by a SHA-256 of
  the caller's token and the API, until two minutes before `expires_in` runs out.
- **Errors.** AADSTS65001 and AADSTS500011 mean the tenant hasn't granted the API
  (`ApiNotGranted`, the admin's fix). `invalid_grant`, `interaction_required`,
  `consent_required` and `login_required` mean the caller signs in again in their MCP client
  (`McpSignInLapsed`); for a Conditional Access step-up it carries Entra's `claims` challenge,
  which the page says the middle tier returns to the client in a 401 `WWW-Authenticate` header.
  Anything else, or no answer, is `TokenUnavailable` (retry). Codes:
  https://learn.microsoft.com/entra/identity-platform/reference-error-codes.

**Caveat: test this in a tenant.** Learn contradicts itself on combining `profile` with
`.default`:

- https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow warns
  that `.default` combined with `profile` can fail with AADSTS70011. It shows `openid` and
  `offline_access` combined with `.default`.
- The MSAL.js page says MSAL adds `openid profile offline_access` to every request.

### MCP token validation (the hosted `/mcp`)

The hosted MCP validates Entra access tokens issued for msx's own API (`mcp/entra.py`). It makes
two anonymous reads and needs no permission:

| Call | Why | Source |
|---|---|---|
| `GET https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration` | Its `jwks_uri`, and the issuer every v2.0 token must match exactly. A v2.0 token is checked against the v2.0 document. | https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens ("v1.0 and v2.0 tokens", "Validate the issuer") |
| `GET {jwks_uri}` | The signing keys, chosen by the token's `kid`. Cached per `kid` for 24 h and refreshed hourly; an unknown `kid` refreshes at once, at most every 5 minutes. | https://learn.microsoft.com/en-us/entra/identity-platform/signing-key-rollover ("Keys metadata caching algorithm") |

Claims checked: `aud` is msx's client ID ("In v2.0 tokens, this value is always the client ID of
the API"); `tid`, when present, is msx's tenant; `scp` is present ("Only included for user
tokens"). `oid` and `tid` come only with the `profile` scope
(https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference), so
msx doesn't depend on them: the issuer already pins the tenant.

The registration must set `api.requestedAccessTokenVersion` to `2` ("The values of `null` and `1`
result in v1.0 tokens, and the value of `2` results in v2.0 tokens", access-tokens).

---

## 5. App roles: definition and the `roles` claim in the ID token

Source: https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps

**Define the roles.** Go to App registrations → <app> → **App roles** → Create app role (or edit
`appRoles` in the manifest). Set:

- **Allowed member types:** **Users/Groups**.
- **Value:** the string that appears in the `roles` claim.

**Assign them.** Go to Enterprise applications → <app> → **Users and groups** → Add user/group →
Select a role → Assign.

**The `roles` claim.** For an app that signs users in, assigned app roles are emitted in the **ID
token's `roles` claim** ("Usage scenario of app roles" on the same page). For an API, they appear
in the access token. https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference
describes `roles` as an array of strings: the roles assigned to the signing-in user. No Graph
permission is needed for this; it comes from the app registration.

Caveats:

- Disabling a role doesn't remove it from tokens until the assignment is removed (same page).
- Group-based assignment requires **Microsoft Entra ID P1 or P2**.
- Nested group memberships aren't supported (assignments don't cascade). Source:
  https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal

---

## 6. Not verified on Learn: test in a tenant or treat as open

1. **WindowsDefenderATP app ID GUID** (`fc780465-2017-40d4-a0c5-307022471b92`). It's not on any
   official Learn page checked, only in community Q&A. Select the API by name in the portal.
2. **G18/G19 least privileged = `Group-NestingSupport.ReadWrite.All`.** Treated as a docs error.
   `Group.Read.All` / `Group.ReadWrite.All` are listed as higher and were chosen.
3. **Device binding at `POST /groups` creation.** Not documented on the Create page, which binds
   only users in its examples. The permissions are taken from the Add-members device row, per the
   decision recorded for this task.
4. **Whether `Group.ReadWrite.All` alone covers device-member writes.** The Add-members table names
   only `GroupMember.ReadWrite.All` + `Device.Read.All`, so both are kept.
5. **Entra role needed to create a security group** (W10). Not stated on the Create page.
6. **Intune RBAC mapping.** No Learn page maps Graph operations to Intune RBAC permissions.
   - W9 → "Windows defender" and W3 → "Run Remediation" follow from the permission descriptions.
   - W7 → "Reboot now" and W8 → "Sync devices" are inferred from their names.
   - The RBAC permission for W2 (create device health script), W4/W5 (quality update profiles)
     and M1 (export jobs) wasn't found.
   - No Learn page states outright that Intune evaluates delegated Graph calls against the user's
     RBAC scope groups or scope tags.
7. **License for `auditLogs/signIns`** (often said to be Entra ID P1). The sign-ins page doesn't
   state one.
8. **Reading `accountEnabled`** (the G22 and G33 `$select`) with only `User.Read.All` /
   `Directory.Read.All`. Learn gives `User.EnableDisableAccount.All` + `User.Read.All` as the
   least combination to *read and write* it. Read-only sufficiency without
   `User.EnableDisableAccount.All` isn't stated.
9. **`profile` combined with `.default`** in one request. Learn guidance conflicts (§4).
10. **Per-scope permission IDs.** Only `User.Read` (`e1fe6dd8-ba31-4d61-89e7-88639da4683d`) was
    verified. The IDs for `openid`, `profile`, `offline_access` and `email` weren't, but they
    aren't needed for portal configuration.
11. **US Government Defender scope.** Using `<api-gcc|api-gov host>/.default` is inferred; Learn
    gives only the API hosts.
12. **D3–D6 and D9 Defender role.** The recommendation and vulnerability API pages carry no role
    note. The "View data → Defender Vulnerability Management" requirement comes from the
    user-roles page, not the API pages.
13. **D1 and D9 paging.** Learn documents `$skip` and a 10,000 maximum (D9 says "`$stop`",
    apparently `$top`), but not whether a response carries `@odata.nextLink`. msx asks for
    10,000 rows a request and skips forward while a request comes back full
    (`graph/port.py` `skip_pages`); a nextLink, if one comes, is followed too.
