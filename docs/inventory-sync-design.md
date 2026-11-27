# Inventory sync (designed 2026-10-28)

**For:** operators and agents who ask msx about the fleet, and the systems they feed.
**Why:** every msx screen that needs the fleet asks Microsoft at that moment. About eight
features read `GET /v1.0/deviceManagement/managedDevices` live (the fleet brief, access
diagnosis, leaver assurance, patch exposure, the RCA monitor, the portal), and the CVE list
is a background job because Defender's machine × CVE rows run past 100,000 on a fleet of a
few hundred devices. The ask (2026-10-27), after the sign-in log: "continuous intune
inventory export / sync". On 2026-10-28 the scope was set: Intune devices, Defender
vulnerabilities and Defender software inventory; msx both keeps the inventory and offers it
out; changes are kept 30 days.

The shape is the sign-in history's (`fleet/signin_history.py`): a person turns it on, msx's
worker reads as them on a cadence, msx keeps what it read, and readers take the kept copy
and say how old it is.

## What Microsoft offers (Learn, checked 2026-10-27; Defender's JSON answers rechecked 2026-10-28)

| Dataset | How msx reads it | Fresh | Changes feed | Limits | Permission (already in §2 of m365-permissions.md) |
|---|---|---|---|---|---|
| Intune devices | `POST /v1.0/deviceManagement/reports/exportJobs` with `reportName: DevicesWithInventory` (the admin center's **All devices** export), poll `GET …/exportJobs/{id}` until `completed`, download the zip at `url` ([export API](https://learn.microsoft.com/intune/device-management/reports/export-graph-apis)) | Not documented | None: `managedDevice` has no delta query; Entra `device` does ([delta query](https://learn.microsoft.com/graph/delta-query-overview)) | 8 requests per user per minute, 100 per tenant per minute | `DeviceManagementConfiguration.ReadWrite.All` (M1, M2) |
| Defender vulnerabilities | `GET /api/machines/SoftwareVulnerabilitiesByMachine` (full) and `GET /api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime=` (changes) ([export](https://learn.microsoft.com/defender-endpoint/api/get-assessment-software-vulnerabilities)) | Refreshed every 6 hours; a call reads the latest snapshot and triggers none. The JSON answer doesn't say when it was generated (only the via-files form's `generatedTime` does) | `New`, `Fixed`, `Updated`, up to 14 days back; each read returns the whole 6-hour period `sinceTime` falls in and every one after | 30 calls per minute, 1,000 per hour; 1 KB a record; `pageSize` up to 200,000 (default 50,000), then `@odata.nextLink` | `Vulnerability.Read` |
| Defender software | `GET /api/machines/SoftwareInventoryByMachine` ([export](https://learn.microsoft.com/defender-endpoint/api/get-assessment-software-inventory)) | Not documented | None | 30 calls per minute, 1,000 per hour; 0.5 KB a record; paged as vulnerabilities | `Software.Read` (D8) |

Both Defender pages: the exports are "the current snapshot of the current state. It doesn't
contain historic data. To collect historic data, customers must save the data in their own
data storages." Their JSON form is for organizations under 100,000 devices; the
via-files form is for larger ones and is out of scope here (INV-14).

## Rules

**INV-1 Turning it on.** A person with msx's Operator role turns on **Inventory sync**
from the Fleet page. msx's worker then reads as that person (their Microsoft connection,
as a schedule acts as its creator and as the sign-in history reads). It pauses, and the
page says why, when their Microsoft sign-in ends, when Microsoft refuses their sign-in
(401), or when they lose the Operator role. Microsoft refusing one dataset (403, or an API
msx wasn't granted) fails that dataset's read, which the page names and msx tries again,
and the other datasets go on: Defender can refuse a person Intune lets read, and a tenant
can lose Defender and keep Intune. Stopping lets go of everything kept, and a pass
under way when it stops keeps nothing: each pass commits only if the sync is still as the
pass read it (not stopped, turned on again or written by another worker's pass), checked in
the same transaction as the commit (INV-9). Each step (turned on, a dataset read or
failed, paused, stopped) is a lifecycle event on the sync (`workflow.py`), carrying ids
and counts, never the person.

**INV-2 Intune devices.** msx asks for `DevicesWithInventory` as CSV (the export's
documented default; Learn shows no JSON layout for it) with an explicit `select`, as Learn
requires ("Don't build automation around default columns"). Learn's table pairs each name
to send with the header it comes back as: `DeviceId` (Device ID), `DeviceName` (Device
name), `ReferenceId` (Microsoft Entra Device ID), `DeviceType` (OS), `OSVersion` (OS
version), `LastContact` (Last check-in), `CreatedDate` (Enrollment date), `CompliantState`
(Compliance), `ManagementAgent` (Managed by), `OwnerType` (Ownership), `JoinType`,
`IsEncrypted` (Encrypted), `Manufacturer`, `Model`, `SerialNumber` (Serial number), `UPN`
(Primary user UPN), `ManagementState` (Device state), `SkuFamily`, `ManagementAgents`. The
export on the pilot tenant (2026-10-28) still named `ReferenceId` Azure AD Device ID, Microsoft
Entra ID's former name, so msx reads either and keeps Learn's. A header missing from the
export fails the read, naming the columns it had instead. msx doesn't ask for phone
numbers, IMEI, MEID, ICCID, EID, MAC or IP addresses: nothing in msx reads them, and an
export can't leak what msx never kept.

**INV-3 Defender vulnerabilities.** Each row is keyed on Learn's unique combination of
device, vendor, name, version and CVE, as a JSON list. Defender's own `id` leaves the
vendor out, so two vendors' products of one name and version would share it.

A pass reads the changes since 6 hours before msx asked for the previous read (full or
changes). Defender's JSON answers don't say when they were generated, and what it serves
can be the snapshot of up to 6 hours earlier (it refreshes every 6 hours), so starting at
the moment msx asked could miss the changes in between. A changes read returns every
change in the 6-hour period its `sinceTime` falls in and in each period after it (Learn),
so consecutive reads overlap: msx keeps a change once per row, status and
`EventTimestamp`, against the changes it already keeps as well as within one read, and
storage enforces that identity.

Every pass reads the vulnerabilities whole as well, after the changes, and the whole read
replaces the rows: the changes are recorded (INV-10) and change no row. Learn's
recommended pattern takes a full read weekly ("weekly is often sufficient") and applies
the changes between, which is how msx first read them. On the pilot tenant that kept a fixed
CVE: a device's software was upgraded (the software read of 04:30 UTC, 2026-10-29,
recorded the old version gone), Defender's live `machinesVulnerabilities` list stopped
naming the old version's CVE, and three changes reads over 18 hours brought no `Fixed`
for it, though Learn says an upgrade reports one. The kept rows still named it at 16:00
UTC, and would have until the weekly read. Learn calls a full export "the current
snapshot of the current state", the snapshot a live read serves too. A whole read costs
a request per 10,000 rows (`pageSize`) against Learn's limits of 30 a minute and 1,000
an hour; the pilot tenant's 155 rows take one. The pass reads the changes only when they're
within the changes export's 14 days, so a whole read after a longer gap records none. A
fix Defender's changes don't report leaves the rows with no change recorded: msx records
only Defender's own (INV-10).

A device that moved RBAC groups shows twice in a changes export, once `Fixed` and once
`New` (Learn). Both changes are kept as Defender gave them; the whole read lists the
device once, under its new group.

**INV-4 Defender software.** A pass reads the full software inventory. Its records have no
`id`; Learn's key is device, vendor, name and version, which msx joins as a JSON list.

**INV-5 Cadence.** One pass every 6 hours: Defender regenerates its export every 6 hours,
so a pass more often reads the same snapshot. Intune doesn't document how often its export
refreshes, so devices go in the same pass. Each pass records each dataset's requests, rows
and seconds, so the cadence can be revisited from measurements.

**INV-6 Paging.** Defender reads ask for 10,000 rows a page (`pageSize`; Learn's default is
50,000 and its maximum 200,000) and follow `@odata.nextLink`: at Learn's 1 KB a
vulnerability record, a page fits under msx's 16 MiB response cap (`graph/live.py`
`MAX_RESPONSE_BYTES`). Each call keeps the
background job's 100 s bound (`jobs.JOB_CALL_S`). No read holds a whole dataset in memory:
each page is staged in msx's database as it arrives, and the commit finds the changes and
moves the rows there (INV-9). A commit that finds fewer staged rows than its read staged
keeps nothing.

**INV-7 The export download.** The `url` an Intune export job returns is a storage link
whose query is its credential. msx fetches it over HTTPS only, from a host under
`blob.core.windows.net` (the host Learn's example shows), without msx's Microsoft token,
never follows a redirect, and never logs its query. The zip is capped as any Microsoft
answer is (`graph/live.py` `MAX_RESPONSE_BYTES`, 16 MiB), and the CSV inside is read row by
row.

**INV-8 Polling an export job.** msx polls the job every 10 s (the worker's
`hosting.POLL_SECONDS`) until it says `completed` or `failed`. A job still running when
the next pass is due is given up: the pass records that, and the previous devices stay.

**INV-9 A dataset is replaced whole or not at all.** A dataset's kept rows change only
when its read finished, and then in one transaction with that read's changes and its pass
record (and, for vulnerabilities, the time the next changes read starts from), so the rows,
their history and the checkpoint never disagree. That transaction first checks the sync is
still the one the pass started under (INV-1). A read that fails keeps the previous rows,
with their old time, and the page says which dataset failed and why.

**INV-10 Changes.** For devices and software, msx compares each full read with the rows it
kept: a row added, a row removed, or a row changed, naming the columns that changed. A
device's Last check-in moves every time it checks in, so a change to it alone isn't
recorded: a device that checked in hasn't changed. Its Enrollment date is compared to the
second: on the pilot tenant (2026-10-28) the export gave one device's to the whole second
(`.0000000`) on one read and to 100 ns on the next, and back on the third, the same second
each time. The kept row takes the latest value either way. For
vulnerabilities, the changes are Defender's (`New`, `Fixed`, `Updated`, with its
`EventTimestamp`). Changes are kept 30 days (decided 2026-10-28) and pruned each pass.

**INV-11 Every answer says how old it is.** Each kept dataset carries when Microsoft
produced it and when msx read it, and every screen, file and API answer built from it
shows both. Neither service says when it produced what msx reads: Intune's export has no
such time, and Defender's JSON exports don't either (only its via-files form carries
`generatedTime`). So for every dataset it's when msx asked (for devices, the export job's
`requestDateTime`), named as that.

**INV-12 Offered out of msx.** For people with msx's Operator role, the role that turns
the sync on: a viewer reads what a page shows, not the whole fleet in bulk, and is refused
(403), as is a caller who isn't signed in (401). The role rests on a roles claim Entra
confirmed within the hour, as a change's does: past that msx asks Entra again, so a person
whose role was removed is refused.
- The **Inventory** page (under Records, `#/inventory`) has a tab for each dataset and one
  for changes: the rows, filters (INV-15), Show more, and a CSV download of what the
  filters select (INV-16).
- `GET /api/inventory/{devices|vulnerabilities|software}` and `GET /api/inventory/changes`
  answer the same rows in JSON (INV-15); the same paths ending `.csv` answer them as a file
  (INV-16).
- Two read-only MCP tools, `msx_inventory` and `msx_inventory_changes`, answer the same for
  agents (INV-17).

Every answer is built from what msx kept; none calls Microsoft. A value is as Microsoft gave
it, under the name msx keeps it by: Intune's export header for devices (`Device name`,
`Primary user UPN`), Defender's JSON name for vulnerabilities and software (`deviceName`,
`cveId`). A dataset answer carries the dataset's `produced_at`, `produced` and `read_at`
(INV-11), its last failed read when that's newer than its rows (`error`, INV-9), and why
the sync is paused (`paused`, INV-1). With nothing kept for the dataset (the sync off, or
its first read not finished), the answer is a 409 that says which, and what to do: turn the
sync on from the Fleet page, or wait for the first read, due at the time it names. Never an
empty list, which an agent would read as "no devices". No push feed or webhook until
there's a system to send it to (INV-14).

**INV-15 Filters and pages.**
- A filter is a kept column and a value: `?cveId=CVE-2025-21298`,
  `?Primary%20user%20UPN=ann@contoso.com`. A row matches when that column's value, as its
  text, equals the value ignoring case (owned: people type a UPN or a CVE ID in any
  case). Every filter must match.
- A column the dataset doesn't keep, or one holding a list (`diskPaths`, `registryPaths`),
  is refused (400), and the refusal names the columns that can be filtered. Every answer
  names them too (`filterable`: the dataset's, or for changes, the named dataset's), so a
  page or an agent can offer them before asking. No kept column shares a name with a paging
  parameter.
- Rows come in the order of their key's text, as the store sorts text (the Device ID; for
  Defender, the JSON list of device, vendor, name, version and, for vulnerabilities, CVE),
  `limit` at a time: 100 unless asked, at most 1,000. The 1,000 is
  owned: about 1 MB at Learn's 1 KB a vulnerability record, which the page or a script
  parses whole; the CSV is for everything.
- A row's columns, and a change's `row` and `before`, come in the file's order (INV-16),
  whatever order the store keeps them in; a column the dataset doesn't name follows.
- An answer with more rows after it carries `next`, a cursor to send back as `cursor`. A
  dataset's cursor holds the `read_at` of the read its first page came from. Once a later
  pass has replaced the dataset, the cursor is refused (409, start again without it; the
  page offers to), so pages never mix two reads. A cursor continues only the question it
  answered: sent with other filters (values ignoring case, as they match), or another
  dataset, change or since, it's refused (400), so a page never picks up after a row that
  another question's rows came before.
- A page's rows, and the times, failure and pause it carries, are read from one snapshot of
  what msx keeps, so a page is wholly from before a pass or wholly from after it.
- Changes come newest first: by `at`, then by dataset, key and change (unique together,
  INV-3). `at` is Defender's
  `EventTimestamp` for vulnerabilities; for devices and software it's when msx kept the
  read that found the change (INV-10). Changes take these filters:
  - `dataset`;
  - `change`: `added`, `removed`, `changed`, `new`, `fixed` or `updated`;
  - `since`: an ISO 8601 time with its offset;
  - with `dataset`, that dataset's columns, matched against the row as the change left it
    (as it was, for a removed row or a `fixed`).
- A change answers its `dataset`, `key` (its row's key), `change`, `at` and `row`. A
  `changed` change also has `columns`, the columns that changed, and `before`, their values
  before. A kept change never changes, so a changes cursor is never refused because of a
  pass. A pass prunes changes past 30 days (INV-10), so a later page can end where the kept
  history now does.
- A vulnerability change can be kept a pass after changes with a later `at`. A pass reads
  Defender's changes from the 6-hour period that holds the time 6 hours before the
  previous read was asked for (INV-3), so from up to 12 hours before that read's
  `produced_at`. To follow the changes, ask `since` 12 hours before the `produced_at` the
  previous answer carried for the dataset, and drop changes already seen by `dataset`,
  `key`, `change` and `at`.
- A changes answer also carries, for each dataset it covers, what a dataset answer carries
  (INV-12): the times, the last failure and the pause. No change after a dataset's
  `read_at` means msx hasn't read it since, not that nothing changed.

**INV-16 Files.**
- A `.csv` path answers every row the same filters select, in the same order.
- It's RFC 4180 (CRLF line ends, a field quoted when it holds a comma, quote or line
  break), in UTF-8 with a byte-order mark. Microsoft: a UTF-8 CSV "can open normally in
  Excel if it was saved with BOM" ([Opening CSV UTF-8 files correctly in
  Excel](https://support.microsoft.com/en-us/office/opening-csv-utf-8-files-correctly-in-excel-8a935af5-3416-4edd-ba7e-3dfd2bc4a032)).
- The header is the JSON row's columns, in a fixed order: devices in INV-2's order,
  Defender's datasets alphabetically. Then come `produced_at`, `produced` and
  `read_at`, repeated on every row, so a row copied out of the file still says how old it
  is (INV-11). A list column is written as its JSON text.
- The changes file needs `dataset`, since each dataset has its own columns. Its header is
  `dataset`, `key`, `change`, `at`, `columns` and `before` (JSON text), then the dataset's
  columns, then its three times, so a row copied out of the file still says what it is.
- The file is named for what it holds and how old it is, so even a file with no rows says:
  `msx-vulnerabilities-20261028T1630Z.csv` (the `read_at`), or
  `msx-devices-changes-20261028T1700Z-read-20261028T1630Z.csv` (when it was asked for, then
  the dataset's `read_at`).
- A cell that would start with `=`, `+`, `-`, `@`, a tab or a carriage return (OWASP, CSV
  injection), or a line feed (owned: a line break, as the carriage return is), starts with
  an apostrophe instead, so a spreadsheet shows the cell rather than running it. JSON
  answers keep the value as Microsoft gave it.
- A file is written a page at a time, from the same 1,000-row queries as the JSON (INV-15),
  so it streams: neither msx nor the download holds a dataset in memory. msx may run with
  small memory limits, and Defender's vulnerabilities run past 100,000 rows.
- If a pass replaces the dataset while its file (rows or changes) is being written, the
  download ends unfinished, without the end of the response, rather than as a file that mixes two
  reads.
- msx doesn't bound a file's length: it's the dataset's. A Traefik-style proxy limits no
  response's writing, but its default 60 s read timeout cancels an HTTP/1.1 request 60 s
  after it arrives, response and all. HTTP/2 takes no such path: a browser request through
  such a proxy ran 135 s and got its answer (`hosting.EDGE_REQUEST_TIMEOUT_S`, measured
  2026-10-15). A browser downloads over HTTP/2, so a file has no time limit
  there. A script on HTTP/1.1 asks for HTTP/2 or pages the JSON. Each page of a file is
  read under its own bound, not the request's 60 s (`deadline.outlives_its_request`).

**INV-17 Agents.**
- `msx_inventory(dataset, filters, limit, cursor)` and
  `msx_inventory_changes(dataset, change, since, filters, limit, cursor)` take INV-15's
  parameters and answer its JSON.
- Both are annotated read-only.
- The caller needs msx's Operator role or higher, read from the bearer's `roles` claim:
  `MSX.Operator`, `MSX.Approver` or `MSX.Admin`, the app roles the portal reads. Entra puts
  a user's app roles in "access tokens when your app is the API being called", as well as in
  ID tokens ([Add app roles and get them from a
  token](https://learn.microsoft.com/entra/identity-platform/howto-add-app-roles-in-apps)),
  and msx's MCP and its sign-in are the same app registration. The role is as fresh as the
  bearer: Entra gives an access token "a random value ranging between 60-90 minutes" of
  lifetime by default, and a tenant's policy can change it ([Access tokens, token
  lifetime](https://learn.microsoft.com/entra/identity-platform/access-tokens#token-lifetime)).
  Without the role, the tool fails, saying the role is missing and who assigns it. Local
  stdio acts as the person running it, as the portal does on a laptop, on the tenant
  `MSX_MCP_TENANT_ID` names;
  bound to none, the tools say to set it rather than that the sync is off.
- An answer adds no row that would take its JSON past 15,000 characters, except its first
  (a match is never withheld), and carries `next` when more remain. Claude Code saves a
  text result over 50,000 characters to a file, and warns when one passes 10,000 tokens
  ([MCP output limits](https://code.claude.com/docs/en/mcp)). Measured with Anthropic's
  token counting on `claude-opus-5-5` (2026-10-28): a 19,265-character page of
  vulnerability rows is 10,132 tokens (1.90 characters a token), and a synthetic page whose
  values are all hex ids and GUIDs runs 1.58. 15,000 characters stays under both limits
  even then: about 9,500 tokens.
- Each tool's description tells an agent to filter rather than page through a dataset.
  For everything, it points to the CSV on the Inventory page.

**INV-13 Readers use it.** A dataset is fresh when the sync is on and its last read
was whole and finished no more than the cadence ago (6 hours, INV-5). Every pass reads
each dataset whole (INV-2 to INV-4); vulnerabilities whose last read was only Defender's
changes, as before every pass read them whole, aren't fresh, since those changes alone
can leave a fixed CVE (INV-3). A reader takes a fresh
dataset's kept rows only where they answer the same question as its live read, says so
and how old they are (both times, INV-11), and otherwise reads Microsoft live, as now.
Diagnosis of one device or user keeps reading Microsoft live: it answers about now.
A live Defender read is already up to 6 hours behind (it serves the latest 6-hourly
snapshot, INV-3); a fresh kept dataset can be up to 6 hours older than that. The times say
when msx asked and read, not when Defender built its snapshot, which its JSON doesn't say
(INV-11).

- **The CVE list** reads the kept vulnerabilities instead of Defender's
  `machinesVulnerabilities` list, its slowest read (a background job for 100,000 rows and
  more). A CVE is a `cveId`; its devices are the distinct `deviceId`s, Defender's 40-hex
  device id, the same form `machinesVulnerabilities` gives as `machineId` in Learn's
  examples ([by machine and
  software](https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities-by-machines));
  its severity is
  `vulnerabilitySeverityLevel`; its fixing KBs are the `recommendedSecurityUpdateId`s read
  as KB numbers, as `fixingKbId`s are now; a row with none names its software by
  `softwareVendor`, `softwareName` and `softwareVersion`. The job's read says it came from
  what msx kept, read at its `read_at`, rather than how many requests it made, and the CVE
  list page shows that where it shows the read's requests and the job's finish now.
- **The fleet brief** reads two of its four parts from what msx keeps:
  - Compliance from the kept devices: `Device name`, `Microsoft Entra Device ID` and
    `Compliance` stand for Graph's `deviceName`, `azureADDeviceId` and `complianceState`.
    Learn doesn't list the export's values, so the build maps only what the pilot tenant's
    export gave for devices Graph names: `Compliant` for `compliant` (2026-10-28). One
    device with a value it doesn't map sends the brief's devices part to Graph, as now:
    reading it as unknown, as the brief reads a `complianceState` the enum page doesn't
    list, would report a noncompliant device low. The brief judges compliance alone; a
    kept device's receipt quotes the export's own `Device name`, `Compliance`, `Encrypted`
    and `Last check-in`, and doesn't claim the last two are Graph's `isEncrypted` and
    `lastSyncDateTime`.
  - End of support from the kept software: the same API (`SoftwareInventoryByMachine`)
    and columns the brief reads now.
  - Exploited critical CVEs stay live. Defender's catalog says `publicExploit` and
    `exploitVerified`; a kept row has one `exploitabilityLevel` (`NoExploit`,
    `ExploitIsPublic`, `ExploitIsVerified`, `ExploitIsInKit`), which Learn doesn't relate
    to those flags. Naming the exposed devices as Intune does needs their Entra device ids,
    which kept vulnerability rows don't carry. Its names come from the brief's device list,
    the kept one when it's fresh: Defender's `aadDeviceId` matched to the export's
    `Microsoft Entra Device ID`, as it's matched to Graph's `azureADDeviceId` now.
  - Sign-ins are already kept (the sign-in history).

  Each finding built from kept rows cites the kept dataset and its times as its receipt,
  where it cites a Graph call now.
- **Patch exposure stays live**, a change from this rule's first form. It answers about one
  CVE now, while someone decides whether to expedite a fix, and it judges each exposed
  device by its last Intune check-in and Defender sighting against their report intervals
  (`INTUNE_STALE_AFTER`, `DEFENDER_STALE_AFTER`). A copy up to 6 hours old would call a
  device stale that has checked in since, and show it exposed after it was patched. Its
  cost grows with exposure (a Graph `managedDevices` lookup per exposed machine with an
  Entra id), sent 20 to a `$batch` (`docs/patch-intelligence-recon.md`, PX-1).

Microsoft's documentation promises none of these equivalences, so each was compared on
the pilot tenant before the build (2026-10-28 and 29), live against kept rows read the same
day. Learn's own examples show `recommendedSecurityUpdateId` null where
`recommendedSecurityUpdate` names an update (`"193220"`, `"ADV 200002"`), so the fixing
KBs were the likeliest to differ; they didn't.

- CVE list: of 22 CVEs in both, all 22 have the same severity, exposed devices, fixing
  KBs, and unfixed software (vendor, name and version, ignoring case). The kept rows had one
  more CVE, in one row Defender last saw 15 hours before that read. It had been fixed:
  its software had been upgraded, and Defender's changes never reported the fix, so every
  pass now reads the vulnerabilities whole (INV-3). A live read on 2026-10-29 at 16:20 UTC
  still named the same 22 CVEs, and the kept rows the same extra one.
- End of support: the same 2 versions, statuses, dates and devices.
- Compliance: both devices `Compliant` in the export, and in no live compliance finding.
  the pilot tenant has no noncompliant, grace-period, error or conflict device, so those
  spellings are unknown and read live (above). The maintainer accepted proof by tests for the rest
  (2026-10-28): the brief from kept rows gives the same findings as from Graph's, word for
  word, in the tests.

**INV-14 Out of scope.** Intune discovered apps (`AppInvRawData`, not chosen); Defender's
via-files exports (for over 100,000 devices); Entra devices; change notifications; an
application-permission (app-only) sync; pushing the inventory anywhere; sorting by any
order but the key, and matching part of a value (INV-15).

## How each rule is tested

| Rule | Test |
|---|---|
| INV-1 | API: turn on as an Operator, refused without the role; the worker pauses on 401, an ended sign-in and a lost role, and the card says which; a 403 on one dataset fails that read and the others are kept; a stop during a pass leaves nothing kept. |
| INV-2 | The export request's body: `DevicesWithInventory`, CSV, exactly the selected columns; Azure AD Device ID is read as Microsoft Entra Device ID; a missing header fails the read, naming it. |
| INV-3 | Fake Defender: first pass reads full; next pass reads changes since 6 hours before the previous read was asked for, then reads whole, and the rows are the whole read's; a fix the changes don't report leaves the rows at the next pass; a change repeated by overlapping reads, in one read or across two, is kept once; a pass after 14 days reads whole without the changes; a whole read after a gap records the gap's changes; two vendors' products sharing Defender's id are two rows; an RBAC move pair leaves one row. |
| INV-4 | Fake Defender: a pass reads `SoftwareInventoryByMachine` whole, keyed by device, vendor, name and version. |
| INV-5 | The worker's next pass is 6 h after the last; each dataset records requests, rows, seconds. |
| INV-6 | Defender requests carry `pageSize=10000` and follow `@odata.nextLink`, staging a page at a time; a page over the cap fails the read, not the worker; a commit missing staged rows keeps nothing. |
| INV-7 | The download carries no `Authorization` header; a non-HTTPS or non-blob host and a redirect are refused; the URL's query never reaches a log line; a zip over the cap fails the read. |
| INV-8 | Fake job: `notStarted`, `inProgress`, then `completed`; a `failed` job and one still running at the next pass keep the previous devices. |
| INV-9 | A read that fails midway leaves the kept rows and their time unchanged; a commit that fails leaves rows, changes and pass record all as they were. |
| INV-10 | Added, removed and changed devices and software; a check-in alone isn't a change, nor an Enrollment date given to another precision of the same second, while another second is (both backends); a change kept before step 3 answers its row once migrated; Defender's statuses kept as given; a change older than 30 days is pruned. |
| INV-11 | Every page, CSV and API answer carries both times. |
| INV-12 | API: an Operator reads each dataset and the changes; a viewer is refused (403) and a caller not signed in (401); with the sync off, or before its first read, a 409 names which and what to do; past the hour, an Operator still in the role reads and one whose role was removed is refused; an answer carries both times, the last failure and the pause; the fake tenant sees no request. Page (vitest): a tab per dataset and changes, filters, Show more, the download link carries the filters, the viewer's and sync-off messages, rows asked for before the filters changed are dropped, and Show more after a later read offers to start again. |
| INV-15 | Filters match ignoring case and must all match; an unknown or list column is refused, naming the columns, which every answer lists as `filterable`; rows come in key order, their columns in the file's order, 100 by default, 1,001 refused; `next` continues to the last row; a cursor from before a pass is refused; a pass committed while a page is read changes neither its rows nor its times (Postgres); a NUL or a lone surrogate in a filter or a cursor is refused (400); a cursor sent with another question's filters, change or dataset is refused (400), the same filters in another case are not; changes come newest first, filtered by dataset, change, since and row columns, each with its key, and `columns` and `before` on a `changed`; a changes answer carries each covered dataset's times and failure. On both backends. A filtered page over 100,000 vulnerability rows in a local Postgres is timed and the time recorded in the PR. |
| INV-16 | The header is the JSON's columns then the three times; BOM, CRLF and quoting; a formula-leading cell (a line feed too) gets an apostrophe in CSV and keeps its value in JSON; the changes file needs `dataset` and names it, and each change's key, on every row; the file names, the changes file's with the `read_at`; a dataset of 2,500 rows is read in three queries, never whole; a pass between pages ends a rows or changes download unfinished; a page read after the request's 60 s still reads. |
| INV-17 | Refused for a bearer without `MSX.Operator`, `MSX.Approver` or `MSX.Admin`; allowed for each, and for local stdio, which bound to no tenant is told to set `MSX_MCP_TENANT_ID`; both tools are annotated read-only, say to filter and point to the CSV, and make no Microsoft request; an answer stays under 15,000 characters unless its one row is longer, and `next` continues it. |
| INV-13 | With the vulnerabilities fresh, the CVE list makes no Defender request, gives the same CVEs, devices, severities, KBs and unfixed software (vendor, name, version) as the live read of the same rows, and its page shows the kept read and its `read_at`; with devices and software fresh, the brief makes no `managedDevices` or `SoftwareInventoryByMachine` request, its findings are the live ones word for word (so a change brief across the switch finds no change), and its compliance, exposure and end-of-support receipts cite the kept datasets and their times; its exploited-CVE part still reads live; an export compliance value the mapping doesn't know reads Graph's devices; a compliance finding names its devices in name order, whichever list they came from; stale, off, replaced mid-read, or a store that can't be read, each reads live, and so do vulnerabilities whose last read was only Defender's changes; the CVE list counts devices by Defender's id, not their names; patch exposure and diagnosis always read live. |

## Build order

1. This spec.
2. Storage (a migration for kept rows, changes and passes), INV-1, INV-5, INV-9, INV-11
   and Intune devices (INV-2, INV-7, INV-8), with the Fleet page's card.
3. Defender vulnerabilities (INV-3, INV-6) and software (INV-4); changes (INV-10).
4. Offered out (INV-12, INV-15, INV-16, INV-17).
5. Readers (INV-13).

Each step ships and is proven on the pilot tenant before the next.
