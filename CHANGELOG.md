# Changelog

## Unreleased

### Changed

- **Hosting:** msx runs behind any sign-in reverse proxy. With `MSX_AUTH_PROVIDER=proxy`
  it takes each person from the proxy's identity headers (`X-Forwarded-Email` and
  `X-Forwarded-Preferred-Username` by default; `MSX_PROXY_EMAIL_HEADER`,
  `MSX_PROXY_NAME_HEADER`), and `MSX_PROXY_SIGN_OUT_URL` names the proxy's sign-out.
  Release checks moved to `release-checks.toml`; migrations are applied by the
  operator (`docs/hosting.md`). The platform email notification channel is gone:
  notifications go to a Teams Workflows webhook or a webhook. Licensed Apache-2.0.
- **2026-10-29 — Patch exposure:** A brief's prior-run delta, and its per-event
  notifications, name devices as Defender does ("newly exposed: kiosk-01.contoso.example")
  instead of by Entra or Defender machine id. A device no longer exposed is named from
  the run before. When two devices in the two runs share a computer name, each also
  shows its id, so their lines never read alike. Runs saved before this show ids.
- **2026-10-28 — Patch exposure:** A brief on a CVE asks Intune about its exposed devices 20 to a
  request (Graph's `$batch`) instead of one request each: 300 exposed devices take 15
  requests instead of 300. Each device is still asked about live, its receipt still
  cites its own lookup, and what the brief concludes doesn't change.
- msx now works only on the Microsoft tenant its deployment is connected to; every
  screen and the MCP take their users, devices, CVEs and quality updates from that
  tenant, and the CLI has no tenant commands. A deployment without a Microsoft
  connection (a laptop, or a server without the sign-in proxy) has no tenant: its tenant screens say
  so, its tenant routes refuse, and a person signs in to Microsoft to connect one.
  Release checks prove that refusal and that unsigned callers are refused.

### Added

- msx keeps the fleet's Intune devices. From the Fleet brief page a person with msx's
  Operator role turns on **Inventory sync**: every 6 hours msx's worker asks Intune for
  its All devices export (`DevicesWithInventory`, 19 named columns and none of the
  phone, IMEI, MAC or IP ones), as that person, and keeps the devices, with each
  device added, removed or changed between reads for 30 days (a check-in alone isn't
  a change). A read replaces the kept devices only when it finishes; one that fails
  keeps the ones before and is tried again an hour later. The page says who the sync
  acts as, how many devices it keeps, when msx asked Intune and when it read the
  export, and why it's paused: that person's Microsoft sign-in ended, Microsoft
  refused them, or they lost the Operator role. The export's file is fetched without
  msx's token, over HTTPS from Azure blob storage only, and its link never reaches a
  log; a storage host refusing it fails the read rather than pausing the sync. Two
  workers reading at once (a rollout's old and new pod) keep one read, not both. Each
  step is a lifecycle event (`workflow.py`).
- The inventory sync keeps Defender's vulnerabilities and software too. Vulnerabilities
  are read whole each pass, and Defender's own changes (New, Fixed, Updated) since 6
  hours before the last read are recorded, each change kept once however often
  overlapping reads repeat it, so none are lost to a gap. Software is read whole each pass, with each title added, removed or changed
  recorded. Each read is paged 10,000 records at a time and staged in msx's database as
  it arrives, so no read holds a dataset in memory. A dataset Microsoft refuses (403)
  fails that read alone, which the page names and msx tries again an hour later; the
  sync pauses only when the person's sign-in itself is refused. Briefs that read the
  kept inventory follow (docs/inventory-sync-design.md).
- The kept inventory is offered out of msx, for msx's Operator role. A new
  **Inventory** page (under Records) shows each dataset and the changes between reads,
  with filters, Show more and a CSV download of what the filters select;
  `GET /api/inventory/{devices|vulnerabilities|software}` and `/api/inventory/changes`
  answer the same in JSON, a page at a time, and the same paths ending `.csv` as a
  file. Two read-only MCP tools, `msx_inventory` and `msx_inventory_changes`, answer
  agents, with the role read from the bearer's Entra roles. Nothing here asks
  Microsoft, every answer and every CSV row says when msx asked for the data and read
  it, a changes answer says how far each dataset's changes go, and with nothing kept the
  answer says why rather than listing nothing. CSV files are streamed a page at a time,
  open in Excel as UTF-8, and put an apostrophe before a cell a spreadsheet would run
  as a formula. The Fleet page's card links to the page.
- The CVE list and the Fleet brief read what the inventory sync keeps when it's fresh
  (read within the last 6 hours). The CVE list folds the kept vulnerabilities instead
  of asking Defender for every device's vulnerabilities, so it no longer waits on its
  slowest read; the brief takes its compliance and end-of-support parts from the kept
  devices and software instead of Graph and Defender. Each says it came from what msx
  kept, and when msx asked and read it. The brief's exploited-CVE part, a brief on one
  CVE and a device or user diagnosis still ask Microsoft live; so does any reader when
  the sync is off or stale, when a read replaces the data mid-way, or when Intune's
  export gives a compliance value msx hasn't seen it give for a device Graph names.
- The hosted MCP (`/mcp`) accepts Microsoft Entra access tokens, as the MCP
  authorization spec describes. A 401 points the client at protected-resource
  metadata naming the tenant's Entra authority and the `msx.read` scope, and msx
  validates each token's signature, issuer, audience, dates and scopes. The fixed
  `MSX_MCP_TOKENS_JSON` bearer is gone. The sign-in proxy passes `/mcp` and its
  metadata through without its own sign-in.

- Added the OpenClaw host port: a shared MCP bootstrap that resolves plugin state
  without unexpanded host placeholders, and documented allowlist policy.
- Relative `MSX_STATE`, `MSX_PORTAL_DATA`, and `XDG_STATE_HOME` overrides are now
  rejected in favor of the absolute XDG default across the CLI, portal, MCP
  server, and plugin bootstrap, so mutable state can never resolve relative to
  the current working directory.
- msx can act on the tenant as a caller of the hosted MCP: it exchanges their Entra
  token for msx for Graph and Defender tokens (the on-behalf-of flow), one API at a
  time, and keeps each exchanged token in memory until it nears expiry. A refused
  exchange says whether a tenant admin grants the API or the caller signs in again
  in their MCP client. The MCP tools use it once they act as the caller.

### Fixed

- **2026-10-29 — Patch exposure:** A brief keys each exposed device msx can't match to
  Intune by Defender's machine id when it has no Entra id, never by its computer name:
  two machines outside Entra with one name are two devices in the `ACT NOW` rationale
  and summary, not one. The run keeps Defender's computer name for each key. Its
  delta, and per-event notifications, now report a device msx can't match arriving
  ("newly exposed") and leaving ("no longer exposed"), not only devices matched to
  Entra. The first brief after this change on a CVE with a machine outside Entra
  reports that machine newly exposed and its computer name no longer exposed, once.
- **2026-10-29 — Patch exposure:** A brief on a CVE no longer fails when no exposed
  device can be matched to Intune: when Defender lists no device exposed (its devices
  were patched after the CVE list was read), or lists devices msx can't match (not
  Entra joined, or outside the signed-in person's Defender device groups). A CVE
  Defender neither lists nor counts on any device is `PLANNED/MONITOR`, with coverage
  complete: there is nothing to act on. One Defender counts exposed devices for but
  lists none of stays `ACT NOW` and says so. An `ACT NOW` brief names every reason a
  device is still exposed, including devices msx can't match to Intune and devices with
  stale evidence, instead of "0 failed devices and 0 uncovered devices"; its summary
  counts the unmatched devices, and coverage is never complete while there are any.
- **2026-10-29 — Wording:** msx counts what it says as people do: "1 request",
  "2 devices", "expires in 1 day", never "device(s)", "1 findings" or "forced reboot
  after 1 days". A certificate past its expiry now "expired 2 days ago" instead of
  "expires in -2 days", and one expiring today "expires today". Large counts have
  thousands separated.
- **2026-10-29 — Inventory sync:** The kept vulnerabilities no longer keep a CVE
  Defender has fixed. They were read whole weekly and as Defender's changes between,
  and on the pilot tenant those changes never reported a fix after a device's software was
  upgraded, so the Inventory page went on listing the old version's CVE. Every pass
  now reads them whole; the changes are still recorded. The CVE list reads them only
  once a pass has read them whole.
- The fleet brief no longer waits on Microsoft for the sign-in log's past days. From
  the Fleet brief page a person turns on **Sign-in history**: msx's worker then reads
  each UTC day of the sign-in log once, 24 hours after it ends (so late arrivals are
  in it), as that person, and keeps the day's Conditional Access failures for as many
  days as the tenant keeps its log. A brief takes the kept days and reads only
  yesterday, today and any day not kept yet from Microsoft, one day per request: on
  the pilot tenant one-day reads answered in 1.5 s to 93 s, while a brief's 2.9-day read
  ran out of its 100 s. Before, the brief read the 23 days before the last week in one
  request, which outlasted its 100 s bound run after run, so its access findings said
  those days went unsearched. The
  page says who the nightly read acts as, how many days are kept, and when it's
  paused: that person's Microsoft sign-in ended, Microsoft refused them, or they lost
  msx's Operator role.
- The Sign-in history card follows the read while msx catches up, rather than showing
  what it had when the page opened, looks again when the next read comes due, and
  says "Now" for a read under way instead of a past date. Before the first read it
  gives the time the worker starts by, up to 10 minutes after it was turned on, rather
  than the moment it was. For days Microsoft didn't answer, it gives the soonest retry,
  not the newest day's.
- A Microsoft read that is throttled, and whose retry then runs out of time, says both.
  On the pilot tenant a nightly sign-in read was answered 429 after 60 s, and its failure
  said only that Microsoft hadn't finished answering. msx's logs now carry each Graph
  answer's time, attempt and the wait Microsoft asked for; they were dropped before.
- Leaving a scenario page no longer loses what it ran. The fleet brief, the CVE list,
  leaver assurance, the expiry watchdog and the Autopilot diagnosis each keep their
  last run on the server, per tenant. When a page opens, it shows that run with when
  it ran and who ran it, or follows it while it's still running, whoever started it.
  Before, a fleet brief said "No fleet brief has been run" after one had, and the CVE
  list was remembered only by the browser tab that read it. A last run that can't be
  read is shown as that, never as no run; and a run whose record can't be kept is
  still answered.
- Opening the portal no longer reads every user in the directory and every managed
  device. The access diagnosis picker searches users as you type (the first 12
  whose name, UPN or email starts with what you typed, as the Entra admin center
  does), and the sidebar's grant counts come from the grants record. `GET
  /api/scenarios` is gone; `GET /api/scenarios/users?q=` replaces it.
- Sign-in reads now go inside `POST /beta/$batch` with Graph's correlation headers, as
  the Entra admin center sends them, closing the last request difference msx controls.
- msx asks for sign-ins the way the Entra admin center does: `GET /beta/auditLogs/signIns`
  with a closed time range, `$top=150`, `$orderby=createdDateTime desc` and `source=kds`,
  the request its sign-in logs blade sends. On the pilot tenant that blade listed 7 days in
  about 12 s while msx's v1.0 read of the same 7 days got no answer within 100 s. Every
  sign-in read uses it: the access diagnosis, the fleet brief, leaver assurance and
  compliance-rescue verification.
- A fleet posture brief no longer fails when Microsoft's sign-in log doesn't answer
  in time (one read outlasted its 100 s bound on the pilot tenant). The rest of the brief
  stands, and a "Conditional Access blocks not fully checked" finding names the days
  left unsearched.
- An expedite ring of more than 20 devices now forms. Entra binds at most 20 members
  when a group is created and 20 per later request, so msx creates the group with
  the first 20 and adds the rest 20 at a time, retrying the 400 a group just created
  answers until it replicates. A re-run reads the group's members and adds only the
  devices it lacks; before, every device went into the create request, and a re-run
  of a group missing devices did nothing.
- Defender's CVE list (machinesVulnerabilities) and machine list are read 10,000 rows
  at a time with `$top` and `$skip`, the paging their Learn pages document, so the CVE
  picker, the fixing-KB check, the expedite ring, patch exposure and the fleet brief no
  longer stop at whatever one answer holds.
- A plan step that changes the tenant and then fails keeps what it did on the plan
  record (its writes, receipts and undo) before the run is marked uncertain.
- The MCP's `msx_assess_exposure` no longer crashes (it passed arguments the
  assessment doesn't take).
- MCP tool descriptions say what the tools do: `msx_plan`, `msx_approve_plan`,
  `msx_execute_plan` and `msx_verify_plan` refuse tenant work until the MCP has a
  Microsoft sign-in, and `msx_approve_plan` never approves (it is read-only).
  Refusals no longer send anyone to CLI commands that don't exist.
- The update-failure diagnosis no longer cites an Intune report export msx never
  makes: the failing row's receipt names the request that brought it.

- msx no longer plans a Windows quality-update expedite for a CVE no quality update
  fixes. When none of Defender's machinesVulnerabilities rows for a CVE names a
  fixing KB (OpenSSL, say), Defender reports that no KB fixes it: vulnerability
  remediation offers no release and refuses an expedite plan (409, and an MCP
  refusal whose next step is the software), naming every product and version to
  update instead. Devices exposed only through such software stay out of an
  expedite's ring. The gates replay marks those CVEs as not actionable whatever the
  policy decides, and the patch exposure brief no longer counts their devices as
  uncovered: they are a "no fixing KB" cohort, and its urgency and notifications
  name the software to update. A fixing KB Intune's catalog doesn't carry still
  offers every security release for the operator's explicit pick.
- The fleet posture and change briefs, and fleet snapshots, run as background jobs
  the Fleet page follows to the end. On the pilot tenant a posture brief was still
  reading 30 days of Conditional Access failures from the sign-in log when its
  request's 60 s ran out, and it answered 504. `GET /api/fleet/brief` and
  `GET /api/fleet/changes` are gone: they ran the same reads inside a request, and
  nothing used them. Start a run with `POST /api/fleet/runs` and read it from
  `GET /api/fleet/jobs/{job_id}`.
- The tenant's CVE list is a background job the Vulnerability remediation and Patch
  exposure pages follow (`POST /api/scenarios/cves/jobs`, read from
  `GET /api/scenarios/cves/jobs/{job_id}`), saying how long it has run. Defender lists
  a row per machine, software and CVE, so a tenant of a few hundred devices with a few
  hundred CVEs each has 100,000 rows and more, 10,000 a request: inside a request the
  read could outlast the proxy's 60 s request limit (`GET /api/patch-exposure/options`
  answered 504) and spent the time the quality update list read after it needed. The
  job's result records the read's requests, pages, rows and seconds. `GET /api/scenarios`
  no longer lists CVEs, and `GET /api/patch-exposure/options` lists only Defender's
  recommendations. Users and quality updates each stand alone: one that gets no answer
  in time no longer fails the other.
- Each call a background job makes gets 100 s, the request timeout of Microsoft's
  Graph SDK, not the proxy's 60 s: no proxy waits on a job, and on the pilot tenant one
  sign-in read of a fleet brief took longer than 60 s. Plan execution keeps 60 s. A
  posture brief records the pages, rows, failures and seconds of each sign-in range
  it read (`signin_search`).
- Notifications are delivered: a Teams Workflows webhook or a webhook, and the
  outbox shows where each went and what answered. A retryable answer stays pending
  and the worker retries it on its poll cadence;
  one sender claims each entry; webhook hosts must resolve to public addresses;
  delivery waits until locks are released; httpx no longer logs webhook URLs. No
  channel is assumed, and a notify-window run executes only if its warning landed.
- The tenant's time zone (`MSX_TENANT_TIMEZONE`) has no UTC default: until it is
  set, grants with a change window or daily cap are refused, and `/api/status`
  says whether it is set.
- Run-now answers at once and the run finishes off the request; shutdown pauses
  it before its next write and waits for it. A missed schedule run still fires
  until the next one is due, and a superseded run is shown as skipped on its
  schedule. A resumed schedule starts at its next occurrence. Cadences are found
  as instants, so the repeated hour of a fall-back no longer yields a past run.
  Leap-day cadences find their next leap day.
- Database waits and notification sends take what is left of the request's
  deadline (the edge's 60 s), or, outside a request, the same 60 s per wait; a
  busy database answers 503 with `Retry-After: 60`. The pool holds a connection per
  request thread, and uvicorn keeps idle connections longer than Traefik. The
  worker backs off to 10 minutes on repeated failure.
- A remediation-dispatch plan with a `pack_id` the server doesn't curate is a 422
  naming the packs it does.
- The MCP is read-only unless guarded mode is chosen, and publishes no OAuth
  metadata pointing at a loopback URL or an invented issuer.

## 0.2.0 — 2026-09-29

### Added

- Added a checkout-free `msx mcp` launcher path for `uv tool` installations.
- Adopted the Agent Plugins v1 repository-root layout for `msx-operator`, with one
  shared skill tree and portable root manifests for Claude Code, Codex, Hermes,
  and OpenClaw.
- Moved mutable tenant and lifecycle state to the XDG state directory by default;
  `msx paths` prints the active shared portal/MCP locations.
- Changed the Hermes checkout installer to expose the repository's skill tree via
  `skills.external_dirs`, remove legacy copied skills, and verify an idempotent MCP
  registration. Documented the isolated Agent Plugins v1 route.

- Added one durable execution coordinator for portal, CLI, scheduler, and guarded
  MCP writes. Canonical run receipts now provide cross-adapter claims, monotonic
  transitions, restart recovery, and fail-closed uncertain-write handling.
- Added an atomic standing-grant ledger with dispatch-time identity, expiry,
  scope, change-window, per-run, and tenant-local daily-cap checks. Legacy
  schedule reservations remain counted during migration.
- Mounted a bearer-authenticated, streamable-HTTP MCP surface in `msx serve`.
- Added five structured, read-only task tools for access diagnosis, device RCA,
  exposure assessment, compact context, and plan polling.
- Added an explicit guarded MCP mode with plan, approval URL, OBO/grant approval,
  idempotent execute/run polling, verification, standing-grant listing, and
  grant-bound schedule management tools; read-only remains the default.
- Added a real SDK streamable-HTTP tools-only lifecycle smoke client.
- Added a static per-tenant token-verifier seam for the later Entra OBO resource
  server, with fail-closed defaults and DNS rebinding protection.
- Added governed remediation dispatch with two curated, content-hashed Intune fix
  packs, exact dry-run payloads, lifecycle approval/execution/verification, and receipts.
- Added restart-safe, timezone-aware schedules with standing-grant bindings,
  notify-window cancellation, conservative scope accounting, CLI twins, and run history.
- Added live Fix packs and Schedules surfaces to both portal implementations and
  registered `remediation-dispatch` in the generated scenario catalog.

### Changed

- Aligned Python package and plugin release metadata at version 0.2.0.
