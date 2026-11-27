# Hosting msx

msx runs as two processes: the web service (`msx serve`, the portal, its API and the
hosted MCP) and the worker (`msx worker`, run recovery, schedules and notification
sends). Hosted, both share a Postgres database and the web service sits behind a
sign-in reverse proxy. On a laptop, `msx serve` runs alone on file storage and the OS
user is its admin.

msx works only on the Microsoft tenant its deployment is connected to (HOST-21).

## Deploying

### The sign-in proxy

Put a reverse proxy that signs people in (for example
[oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/)) in front of `msx serve`
and set `MSX_AUTH_PROVIDER=proxy`. The proxy must:

- sign each person in and pass their identity in request headers: the email in
  `X-Forwarded-Email` and the display name in `X-Forwarded-Preferred-Username` by
  default (`MSX_PROXY_EMAIL_HEADER` and `MSX_PROXY_NAME_HEADER` name others);
- **strip any client-supplied copies of those headers** before setting its own. msx
  trusts them as given (HOST-2);
- pass `/mcp` and `/.well-known/oauth-protected-resource/mcp` through without its own
  sign-in. msx validates the Entra bearer token on those paths itself and ignores the
  identity headers there (HOST-6);
- treat `/auth/m365/callback` as an ordinary signed-in page: Entra returns to it with a
  top-level GET (`response_mode=query`), so both the proxy's session cookie and msx's
  sign-in flow cookie arrive with it (HOST-22).

If the proxy has a sign-out endpoint, set `MSX_PROXY_SIGN_OUT_URL` to it
(oauth2-proxy: `/oauth2/sign_out`) and the portal offers Sign out as a native POST
there, only when `MSX_AUTH_PROVIDER=proxy`. Unset, the portal offers no sign-out: only
the proxy can end its own session.

Any other non-empty `MSX_AUTH_PROVIDER` value still requires the identity headers but
never acts on the tenant, so a misspelled setting fails safe. With it unset, msx is a
laptop: the OS user is the admin and identity headers are ignored. Don't expose a
laptop's `msx serve` to other people.

The timing defaults in `hosting.py` are sized for a Traefik-style proxy and a container
orchestrator; adjust the proxy, not msx, if yours differ:

- a portal request finishes within 60 s of its arrival (`EDGE_REQUEST_TIMEOUT_S`;
  Traefik's default `readTimeout`, which ends a slow HTTP/1.1 request);
- msx keeps an idle connection 91 s, a second past Traefik's default 90 s
  `idleConnTimeout`, so the proxy always closes it first (`KEEP_ALIVE_S`);
- the web process drains requests for 25 s after SIGTERM, inside a 30 s grace
  (`SHUTDOWN_S`); the worker's drain ends 10 s before a 60 s grace
  (`POD_GRACE_SECONDS`).

### Environment

| Variable | Web | Worker | What it sets |
|---|---|---|---|
| `MSX_AUTH_PROVIDER` | `proxy` | `proxy` | Hosted behind the sign-in proxy (D7's first condition) |
| `MSX_PROXY_EMAIL_HEADER`, `MSX_PROXY_NAME_HEADER`, `MSX_PROXY_SIGN_OUT_URL` | optional | — | The proxy's identity headers and sign-out endpoint |
| `PORT` | yes | — | The port; with `MSX_AUTH_PROVIDER` set, `msx serve` binds `0.0.0.0` (HOST-1) |
| `DATABASE_URL` | yes | yes | Postgres; the worker refuses to run without it |
| `MSX_ENTRA_TENANT_ID`, `MSX_ENTRA_CLIENT_ID`, `MSX_ENTRA_CLIENT_SECRET`, `MSX_TOKEN_ENC_KEY` | yes | yes | The Entra app registration, and the 32-byte base64 key that seals stored Microsoft tokens; all four or none |
| `MSX_TENANT_TIMEZONE` | yes | yes | The tenant's IANA zone; standing grants with a change window or daily cap are refused until it is set |
| `MSX_PORTAL_URL` | yes | yes | The portal origin for approval links and the hosted MCP's resource URL |

README.md's configuration table lists the rest (judgment backends, MCP mode). Keep the
secrets in your platform's secret store; msx never logs or echoes them.

### Database and migrations

Postgres 16 is what CI tests. The schema is plain SQL in `migrations/`; apply the files
in filename order, before starting a release that needs them:

```bash
for f in migrations/*.sql; do psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"; done
```

msx never runs DDL itself: constructing a backend opens no connection and health reads
no database. A new document field needs a reader-first release: ship the code that
reads it before the code that depends on it. msx's named locks are Postgres
session advisory locks, so `DATABASE_URL` must reach the database directly or through a
session-mode pooler, never a transaction-mode one (HOST-10).

### Release checks

[`release-checks.toml`](../release-checks.toml) holds the checks a release should pass
against a fresh deployment (HOST-17):

- each `[[invariant]]` is a SQL query over promoted columns that must return no rows:
  every executed plan was approved by a person or a standing grant, approval precedes
  every first tenant write, a plan has one canonical execution run, and standing grants
  never exceed their daily cap;
- each `[[smoke]]` is a short HTTP flow: unsigned callers are refused (401), a signed-in
  person without a tenant gets a clear refusal (409), and every scenario page can read
  back its last run.

The tests run the same invariants against Postgres (`tests/test_hosting_workflows.py`)
and the smoke flows in process (`tests/test_release_check.py`). Smoke identities use `checks.invalid`, which can never be a real sign-in.

### App registration

Set up Defender for Endpoint in the tenant first. Its API (WindowsDefenderATP) exists in
a tenant only once Defender does: in a tenant without Defender, the permission search
below finds nothing.

[`scripts/tenant/Set-MsxPilotTenant.ps1`](../scripts/tenant/Set-MsxPilotTenant.ps1) does
steps 3 to 5 in one run, plus pilot and test accounts, their licences, a test-user group
and the "require a compliant device" Conditional Access policy. Give it the portal's
origin with `-PortalUrl https://<your-msx-host>`; it derives the redirect URI
`<PortalUrl>/auth/m365/callback` from it. It adds only what's
missing, so it can follow steps done by hand, and it never revokes a permission granted
earlier; run it with `-DryRun` first. It lists what it can't do (licence trials,
Defender's own setup and its Intune connection, VM onboarding and enrolment, the pilot
account's Defender roles, the Intune MDM user scope).

1. **Register** a single-tenant web app. Redirect URI (Web):
   `https://<your-msx-host>/auth/m365/callback`. No implicit grant. A laptop never signs
   in (D7), so no `localhost` URI is needed.
2. **Client secret:** create one and store it as `MSX_ENTRA_CLIENT_SECRET`; set
   `MSX_ENTRA_TENANT_ID` and `MSX_ENTRA_CLIENT_ID`, and generate `MSX_TOKEN_ENC_KEY`
   (`python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())"`).
   Set `MSX_TENANT_TIMEZONE` to the IANA zone the tenant's admins keep time in: a
   standing grant's change window and daily cap are read on that clock.
3. **App roles** (App registrations → App roles; allowed member types Users/Groups), then
   assign people under Enterprise applications → Users and groups:

   | Value | Display name | msx role |
   |---|---|---|
   | `MSX.Viewer` | MSX viewer | viewer: reads only |
   | `MSX.Operator` | MSX operator | operator: diagnoses, plans, schedules |
   | `MSX.Approver` | MSX approver | approver: approves (including standing grants), executes, verifies, rejects |
   | `MSX.Admin` | MSX admin | admin: an approver who also changes notification settings |

4. **Delegated permissions**, then **Grant admin consent**. Microsoft Graph:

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

   Microsoft Defender for Endpoint, once Defender is set up in the tenant (APIs my
   organization uses → type **WindowsDefenderATP**; it isn't in the default list, and its
   app id isn't on Learn):

   ```
   Machine.Read
   SecurityRecommendation.Read
   Software.Read
   Vulnerability.Read
   ```

   `Software.Read` is the permission the fleet brief's read of Defender's software
   inventory uses, for end of support.

   Notifications need no permission here: msx sends to a Teams Workflows webhook or a
   webhook, never Graph's `sendMail` or `chatMessage`, which would need `Mail.Send` or
   `ChannelMessage.Send` (`monitor/notify.py`).

5. **The signed-in admin's own roles** (delegated access is the app's permission *and* the
   person's): Global Reader, Directory Readers and Intune Administrator in Entra, and
   Defender "View data" for security operations and vulnerability management.

**Tokens.** Sign-in and code redemption request `https://graph.microsoft.com/.default`
(MSAL adds `openid profile offline_access`); redemption is one resource per request. The
refresh token then mints the Defender token for
`https://api.securitycenter.microsoft.com/.default`: calls still go to
`api.security.microsoft.com`, but Learn says a token for any other audience gets 403.

The per-call evidence (each call's Learn page, least and chosen permission, and role) is
in [`m365-permissions.md`](m365-permissions.md), with the items Learn doesn't settle.
Test these in the tenant: `profile` alongside `.default` (Learn conflicts; AADSTS70011),
reading `accountEnabled` without `User.EnableDisableAccount.All`, the Entra role that may
create a security group, and device members bound at group creation.

## Decisions

The code and tests cite these by ID.

- **D2 — authority comes only from the tenant.** A person's role comes only from the
  validated Entra `roles` claim (HOST-24): no role secrets, no email lists, and no stale
  authority after a lapsed refresh.
- **D6 — delegated sign-in.** Each person connects their own Microsoft account. A
  connection records both identities: the person signed in at the proxy, and the Entra
  `oid`/UPN that the writes run as. They need not match (HOST-23).
- **D7 — when msx acts on a tenant.** See HOST-21.

### Hosting contract

- **HOST-1 — process lifecycle.** `msx serve` reads `PORT` and binds `0.0.0.0` when it is
  present and `MSX_AUTH_PROVIDER` is set. On a laptop, `PORT` changes only the port; the
  bind address stays `127.0.0.1` unless explicitly requested otherwise, so a generic
  `PORT` never exposes the OS-user admin portal on the LAN. Laptop defaults remain
  `127.0.0.1:8700`. Service logs are JSON; Uvicorn access logging is off because the
  proxy owns request logging. Uvicorn allows 25 seconds for requests to drain after
  SIGTERM (`hosting.SHUTDOWN_S`). The lifespan then tells the laptop schedule timer and
  any run-now to pause before its next write and waits for them, again within
  `SHUTDOWN_S`. Keep-alive is 91 s, a second past the proxy's 90 s idle connection
  (`hosting.KEEP_ALIVE_S`).
- **HOST-2 — identity.** With `MSX_AUTH_PROVIDER` set, the actor comes from the proxy's
  identity headers (above), which the proxy strips from client requests before supplying
  its own values. An unsigned request is 401, except the exact static health path and
  the MCP bearer paths. Without `MSX_AUTH_PROVIDER`, the OS user is the local admin;
  arbitrary local HTTP identity headers are ignored.
- **HOST-3 — authority.** Roles are ordered viewer, operator, approver, admin. Authority
  comes only from the validated Entra `roles` claim (HOST-24). Email identifies the actor
  and never grants a role. A person without a Microsoft connection has no tenant, so
  tenant routes refuse them whatever they hold elsewhere (HOST-21). Operators diagnose,
  create and dry-run plans, create schedules, and pause/resume schedules. Approvers
  additionally approve/reject, grant, execute, verify, consent to disruptive steps, sign
  gates, and cancel scheduled runs. Schedule removal requires approver authority because
  it cancels pending runs. Notification configuration requires admin. Plan-route aliases
  have identical enforcement.
- **HOST-4 — health and status.** `/api/health` returns only status and version metadata
  captured at construction. It never reads mutable stores or connects to a database.
  Signed-in `/api/status` reports plan and schedule counts, backend availability, whether
  `MSX_TENANT_TIMEZONE` is set, and the tenant acted on, or `live_blockers` naming why
  there is none. `/api/me` returns the actor's email, name, role, and stable UUID.
- **HOST-5 — audit identity.** HTTP request-body `by`, `created_by` and `canceled_by`
  fields carry no authority and are ignored. Approval, rejection, step consent, grant,
  gate signing, schedule creation and cancellation use the server actor. Records retain
  that identity and its UUIDv5 derived from the normalized identity using the shared
  `msx:person:` namespace. Domain OBO labels retain the underlying person's UUID; policy
  and service actors do not receive person IDs. A consent operation holds the execution
  mutex across load, grant creation and plan save, and validates the lifecycle before a
  grant is persisted, so a failed or stale approval cannot create standing authority.
- **HOST-6 — browser changes.** API mutations require same-origin browser metadata
  (Origin, falling back to Sec-Fetch-Site) and `application/json`. Cross-origin changes
  are 403 and non-JSON changes are 415. The portal explicitly sends JSON even for empty
  mutations. The MCP is outside this API guard: `/mcp` and its sign-in metadata
  authenticate by Entra bearer token, and the portal never reads the proxy's identity
  headers on them (`MCP_BEARER_PATHS`).
- **HOST-7 — visible consent.** The shell displays identity, role and the tenant banner:
  the tenant acted on, or why there is none with a "Sign in to Microsoft" action. Sign
  out, where the proxy has an endpoint for it, is a native POST to
  `MSX_PROXY_SIGN_OUT_URL`; a proxy that answers it with a 401 page has still signed the
  person out, so it isn't treated as a failed fetch. Approver actions are hidden or
  disabled for operators; admin-only settings are disabled for other roles. There is no
  free-text approver or gate signer. Approval requests link to the originating HTTP
  host's `/#/plans/<id>/approval/<expiry>`, and the portal refuses an approval made
  through a link after its expiry (`MSX_APPROVAL_URL_TTL_MINUTES`, default 60, 1 to 1440,
  `plan/lifecycle.py`): a link found in a channel later must not approve a request nobody
  is waiting on. Non-HTTP callers set `MSX_PORTAL_URL`; a hosted portal with neither
  refuses to make the link, and only a laptop falls back to `msx serve`'s address.
- **HOST-8 — file storage.** Without `DATABASE_URL`, records live under the XDG state
  root (`~/.local/state/msx-agent` when `XDG_STATE_HOME` is unset). That storage belongs
  to one machine; anything with more than one process or replica uses Postgres.

### Durable persistence

- **HOST-9 — backend selection.** Repository ports preserve the file layout when
  `DATABASE_URL` is absent. When present, the unchanged URL goes to psycopg; TLS
  configuration comes with it. Postgres holds the full JSON document and promoted
  columns from `migrations/0001_init.sql`. The operator applies the plain SQL
  migrations; application construction and health run no DDL. Pools start with zero
  connections and retire idle connections after one second, so an idle deployment lets
  a serverless database suspend.
- **HOST-10 — committed writes and locks.** Named session advisory locks use
  `hashtext('msx:' || name)`, are reentrant across backend instances in one call, and
  retain dispatch-before-execution lock order. A connection's lock timeout is the
  per-call bound below; under a held mutex it narrows to the caller's time left
  (`persistence/pg.py`). Every repository write commits while the session lock remains
  held. An independent database session can therefore see `first_write_at` before a
  Graph call begins. SQL also enforces one run per plan and plan revision
  compare-and-set. Canonical execution holds dispatch across fresh-client construction
  and all its tenant writes. Advisory locks require a direct or session-mode database
  connection, never a transaction-mode pooler. A per-process, per-database/name mutex
  admits only outermost acquisitions before pool checkout, including separate backend
  instances. Every database wait (admission, pool checkout, advisory locks and row locks
  under them) takes what is left of its caller's deadline: a request's is the 60 s an
  HTTP/1.1 request gets at the proxy (`hosting.EDGE_REQUEST_TIMEOUT_S`), and work no
  request bounds (the worker, a plan that outlives its request) gets the same 60 s for
  each wait (`deadline.default_deadline`). A background job (gates compile and replay,
  fleet briefs and snapshots, the tenant's CVE list) gives each of its calls and waits
  100 s instead, the request timeout of Microsoft's Graph SDK, since no proxy waits on a
  job (`jobs.JOB_CALL_S`, `deadline.each_call_bounded`). Nested locks retain their held
  session and advisory-lock ordering. Lock/pool timeouts return a retryable HTTP 503
  with `Retry-After: 60`, including identity middleware: when the holder frees the lock
  isn't knowable, but a holding request ends within the proxy's 60 s and each call of a
  plan within the same per-call bound. Contention after a claim but before any write
  intent requeues the same canonical run for retry; after write intent it stays
  uncertain. Verification contention leaves the executed run available for retry.
  Ledger writes compare documents with a snapshot read under the same named lock and
  send only changed rows. The snapshot expires when that lock releases. Multirow writes
  and paired ledger reads use psycopg pipelines; batches flush and commit before locks
  release or Graph dispatch begins. No-op due ticks do not write.
- **HOST-11 — masking.** msx tolerates a masked copy of the database (personal data
  blanked: a row's JSON document is `{}`). Lists skip empty JSON documents and status
  reports their aggregate `masked_count`; the shell explains how many records are
  masked. Addressed masked plans, runs, grants, schedules and keyed docs return HTTP 410
  with an explicit instruction to create a new record. Promoted columns remain available
  for checks; invariants must not depend on JSON visibility. A masked Microsoft
  connection is no connection, so a masked copy never acts on a tenant.
- **HOST-12 — audit and history.** Signed-in requests upsert the person's UUID, current
  name/email and first/last-seen times. Standing grants retain every version. Outbox
  deduplication has a database uniqueness constraint. UUIDv5 is pseudonymous, not
  resistant to guessing known emails. OBO/service attribution has one shared helper;
  explicit audit IDs from older records survive reads. A masked notification
  configuration stays a 410 on read, can be replaced without first reading it, and never
  prevents reading the existing outbox.
- **HOST-27 — schedule race latency.** Annual cron cadence evaluation searches allowed
  dates, hours and minutes instead of every intervening minute, retaining the same
  day/weekday rule, local-time behavior and exclusive 366-day horizon. Execution and
  schedule ledgers share batched reads. While the matching named mutex is held, repeated
  reads use separate copies of its committed snapshot; release discards the snapshot,
  and another mutex never authorizes its reuse. Batched writes publish their snapshot
  only after all results confirm success; rollback leaves the previous snapshot usable.
  Partial or repeated-key upserts invalidate the snapshot so retained SQL rows remain
  visible on the next read.
- **HOST-28 — refuse exhausted immediate capacity before creation.** The run-now HTTP
  adapter holds dispatch through admission. For an active approve-class/autonomous
  binding, it reads today's remaining capacity before creating a schedule: Postgres uses
  one committed SQL snapshot of the latest grant and all capacity sources; files retain
  the execution mutex. Exhausted requests return HTTP 409, saying that nothing was
  scheduled or executed; the UI displays that conflict and allows retry. An accepted
  run-now runs off the request (`ScheduleTimer.run_soon` in `schedule/runner.py`), which
  answers at once; the Schedules page follows the run. Future-only creation, uncovered
  work and notify windows retain their lifecycle. The canonical authorizer still
  rechecks grant identity, scope, expiry, capacity and ownership at reservation and
  dispatch; admission supplies no authorization. Both paths share the same accounting
  for reservations and the tenant's local date.
- **HOST-29 — commit batched writes with one pipeline synchronization.** Ledger batches
  queue explicit `BEGIN`, changed rows and `COMMIT` in one pipeline on an idle
  autocommit connection (nested pipeline contexts inside psycopg's
  `Connection.transaction()` added synchronization boundaries). Pipeline exit
  acknowledges every result before a snapshot is published or Graph dispatch begins.
  Both Python and SQL failures roll back the entire batch and retain the previous
  snapshot ([psycopg pipeline documentation](https://www.psycopg.org/psycopg3/docs/advanced/pipeline.html)).
  Paired ledger collections use one SQL statement. When taking their mutex, the lock and
  prefetch are separate statements queued together; the read therefore sees the previous
  owner's commit after a lock wait. Prefetch failure releases the advisory lock.
  Read-only repository operations use committed SQL reads; file reads keep their mutex.
  Plan saves retain their SQL revision compare-and-set, so concurrent saves cannot
  overwrite each other. Lease renewal queues its transaction lock and conditional
  owner-token update together, commits before return, and invalidates any held execution
  snapshot. The worker takes dispatch **before** claiming a schedule, so it never claims
  between an HTTP creation and its inline tick. A competing-worker regression sends
  twenty requests and requires five verified responses, fifteen refusals, five
  schedules, five verified canonical runs and five reserved targets on both backends.

The Python suite runs against files and against a disposable Postgres 16, using the
exact migration files and an isolated schema per test tenant. Tests of legacy file
formats and corruption explicitly retain the file backend; stateful behavior tests use
repository APIs, including separate-connection contention, durable dispatch markers,
mid-dispatch grant replacement, masking, history and concurrent outbox writes.

### Recovery worker

With Postgres, `msx serve` runs neither startup recovery nor the schedule timer. The
separately supervised `msx worker` owns both. Laptop file storage keeps its timer (every
30 s, `schedule/runner.py` `TIMER_INTERVAL_SECONDS`), startup recovery and the same
60-second schedule lease (`hosting.LEASE_SECONDS`). The worker requires Postgres
(`DATABASE_URL`) and refuses file storage before recovering or claiming anything.

- **HOST-13 — worker ownership.** Postgres execution claims receive a 60-second lease
  (`plan/execution.py` `EXECUTION_LEASE_S`: the per-call bound). Dispatch, step
  checkpoints and reads through the execution client renew it; that read boundary covers
  every remediation poll without changing verbs. Recovery skips unexpired leases. Every
  recovery disposition takes dispatch ownership and rereads the ledger, including the
  post-write branch: a live owner inside a long Graph read cannot be terminalized merely
  because its lease expired. Expired pre-write runs resume; a durable first-write marker
  makes the run UNCERTAIN, requiring reconciliation instead of a second dispatch. A
  running row without a lease is expired. A queued plan rejected by a person, or masked,
  fails closed under dispatch ownership without blocking other runs and schedules.
- **HOST-14 — schedule ownership.** Postgres processing leases last 60 seconds
  (`hosting.LEASE_SECONDS`) and renew every 15 seconds, a quarter of the lease so three
  renewals can fail before it lapses (`schedule/runner.py` `HEARTBEAT_SECONDS`), while
  processing, including plan construction and execution. A processing token fences
  stale workers from renewing or changing a replacement owner's run. Deterministic run
  and plan IDs retain one canonical lifecycle under competing claims. Lock or pool
  contention returns a processing claim to its prior claimed/waiting state with the same
  deterministic run, plan and notify deadline. Automatic retry is limited to canonical
  queued/running runs without write intent. After effects, a verification outage leaves
  an explicit failed schedule and its canonical executed record for inspection;
  releasing it for automatic retry could let another remediation replace the latest
  per-device evidence first. Transient heartbeat errors are logged and retried;
  ownership loss stops renewal. Scheduled execution and its immediate verification share
  the dispatch mutex: the device's latest per-device result must not be replaced by a
  competing remediation before the first schedule verifies its own evidence.
- **HOST-15 — idle and shutdown.** Each worker tick recovers runs, sends pending
  notifications before the schedules (a warning goes out before the change it warns of),
  then processes schedules. It closes its pool before sleeping until the earliest cron,
  notify-window deadline, lease expiry, queued run, device-result re-read or
  notification retry, with no LISTEN connection and at most ten minutes
  (`hosting.IDLE_CEILING`). A failed tick waits 10 s, doubling to the same ten minutes
  (`worker.failure_delay`). SIGTERM stops new work. An active plan pauses only before its
  first write intent; once it has written, it finishes and checkpoints the remaining
  steps within the drain budget. An alarm, armed only on the first signal, enforces the
  50-second drain ceiling for a stuck external call, ten seconds before the worker's
  SIGKILL at 60 s (`hosting.POD_GRACE_SECONDS`); its committed intent remains
  recoverable under the same conservative UNCERTAIN rule.
- **HOST-16 — visibility and proof.** Schedules shows the last worker tick from
  `worker_heartbeat`; no tick is explicit on laptops and before worker startup. A failed
  status request shows "Worker: status unavailable" while retaining independently
  available schedules, run history and controls. `tests/test_worker.py` stops a worker
  before and after its first write and sends a real process SIGTERM mid-step, asserting
  resumption versus UNCERTAIN and one canonical run.

Grant authorization, dispatch markers and heartbeat renewal read the current clock,
including after plan preparation and before each later processing claim. The tick's
earlier due-time snapshot must never extend an expired grant or backdate a later run's
lease after lengthy earlier work. The worker's connection pool is recreated on the next
tick; database suspension therefore does not depend on a pool maintenance timer firing
while idle.

### Checks and lifecycle events

- **HOST-17 — release checks.** `release-checks.toml` checks approval provenance,
  approval before first dispatch, canonical execution uniqueness and daily grant caps
  using promoted SQL columns only. The smoke flows run no scenario, so they need no
  tenant: an unsigned caller is refused (401), a signed-in person without a tenant gets a
  409 for a plan and for a diagnosis, and every scenario page reads back its last run.
  The twenty-Execute and twenty run-now schedule races that exercise the invariants run
  in CI (`test_hosting_workflows.py`). Approval ignores a forged body name in favour of
  the signed-in person (HOST-5). Automatic approvals retain a service actor; their
  invariant proves the canonical run's exact grant ID/version, a human grant issuer and
  grant issuance before approval. Person approvals require their own promoted person
  UUID. An explicit run-now request scopes its tick to the schedule it creates; it never
  launches unrelated due schedules. Unscoped worker ticks retain their full
  recovery/due processing.
- **HOST-18 — lifecycle events.** Web requests, startup recovery, the laptop timer and
  worker ticks emit one-line JSON lifecycle events on stdout after durable transitions
  (`workflow.py`), for a log pipeline to follow a plan end to end. Events name
  `plan:<id>` and related run, grant and schedule IDs; they contain no actor names, UPNs,
  request bodies, error prose or tenant evidence. Service context enables events, so CLI
  output and the MCP protocol keep their stdout contracts. Deterministic run IDs connect
  plan events before execution exists. Failed verification and rejected plans retain
  their terminal events; uncertain writes are `run.uncertain`, other failures
  `run.failed`. One schedule transition emitter covers waiting, parked, failed, verified,
  skipped and canceled outcomes, including manual plan reconciliation. Repeated saves or
  terminal callbacks do not emit the same transition twice. Event status comes from the
  persisted outcome.

### Live Microsoft tenant

`LiveGraphClient` runs each person's Graph and Defender calls as them. Tests never call
a tenant: `FakeEntra` stands in for sign-in and `FakeGraph` for Graph and Defender.

- **HOST-21 — when msx acts on a tenant (D7).** msx acts on a tenant only when all of
  these hold. Otherwise there is no tenant: every screen that needs one says why, every
  tenant route answers 409, and `/api/status` and `/api/me` list what's missing in
  `live_blockers`:
  - behind the sign-in proxy: `MSX_AUTH_PROVIDER=proxy` (otherwise `no_edge`, "not
    behind a sign-in proxy");
  - valid Entra settings: `MSX_ENTRA_TENANT_ID`, `MSX_ENTRA_CLIENT_ID`,
    `MSX_ENTRA_CLIENT_SECRET` and `MSX_TOKEN_ENC_KEY` (32 bytes, base64), all or none;
  - the acting person's stored Microsoft connection, not signed out or lapsed, in that
    tenant.

  So a laptop has no tenant. A deployment that meets the first two is *live-capable*
  (`live_capable: true`). There, a person without a live connection (never signed in, or
  lapsed) has no tenant until they sign in to Microsoft, and the app prompts them to.
  Every plan route (approve, reject, step approval, execute, verify) requires the plan's
  tenant to be the caller's acting tenant (409), even when a standing grant decides whose
  account runs it. Every change, plan or not, first needs the caller's live connection:
  without one it is refused (409) before any role check (`portal/auth.py`
  `tenant_refusal_first`, AUTH-TENANT-FIRST), and then it needs an Entra app role (403).
  Other changes share records with the tenant's operation: schedules (the worker runs
  them as their grantor), standing grants, policy gates, notification settings, and the
  fleet, watchdog, leaver and patch-exposure runs, whose baselines and outbox entries
  carry no tenant. The schedule, standing-grant and gate controls are disabled with
  "Sign in to Microsoft with an MSX app role first" (`frontend/src/identity.ts`). Each
  tenant keeps its own latest diagnosis. Deployment status needs the Intune report
  export job, which hasn't landed: msx offers no deployment tracking or patch rollback
  until it does, and a patch exposure brief shows its devices without deployment
  evidence rather than invented rows.
- **HOST-22 — sign-in.** On a person's first page load the app redirects to Entra: auth
  code with PKCE (MSAL `ConfidentialClientApplication`), `prompt=none` first (hinting the
  person's email from the proxy, or their UPN once connected, so it never silently picks
  another account the browser holds) and an interactive prompt on
  `interaction_required`, `response_mode=query` to `https://<host>/auth/m365/callback`,
  so the proxy passes it as a top-level GET. The flow, including its state, rides in a
  `__Host-msx-m365-flow` cookie (Secure, HttpOnly, SameSite=Lax, ten minutes), sealed
  with AES-GCM to the person. The callback checks state before anything else and
  requires `tid` to equal `MSX_ENTRA_TENANT_ID`. A refused sign-in shows a page with the
  error code and pauses automatic retries for ten minutes; the banner and Microsoft
  connections page offer "Sign in to Microsoft". Roles older than an hour trigger a
  silent re-check on the next page load.
- **HOST-23 — the token cache.** MSAL's serialized cache is sealed with AES-GCM under
  `MSX_TOKEN_ENC_KEY`, bound to its connection and person, in `m365_connections`
  (`migrations/0002_m365_connections.sql`; on files, `m365_connections.json`). Postgres
  keeps the sealed cache in its own `bytea` column, never in the JSON document; a masked
  or blanked row is no connection, and one connection id belongs to one person. Signing
  in again as the same Entra account keeps the connection id; a different account gets a
  new one. The proxy's email and the UPN may differ (D6); every live approval records
  both (`approved_by` and `approved_as`): a person's plan approval, an independent step
  approval (`steps[i].approved_as`), and a standing grant's automatic approval, which
  snapshots the grantor's account as confirmed at that moment rather than relying on the
  grant's mutable connection reference. Execution records `executed_as`. The plan record
  shows all three.
- **HOST-24 — roles come only from the Entra `roles` claim.** The highest assigned app
  role wins; none means viewer. A change (any non-GET API call) rests on a roles claim at
  most an hour old: past that, the refresh token mints a new ID token without the
  browser, and if Entra won't issue one (account disabled, assignment removed, sign-in
  lapsed) the change is refused with "sign in again". If Entra doesn't answer, the
  change gets a retryable 503 instead, and a run that hits it before its first write
  goes back to the queue (interactive) or to the next tick (scheduled) rather than
  failing. A lapsed refresh marks the connection lapsed: that person has no tenant until
  they sign in again (HOST-21), the banner and the Microsoft connections page say so and
  offer sign-in, and the next page load prompts. A refresh refused because the tenant
  hasn't granted msx that API is not a lapse: Entra's `error_codes` carry AADSTS65001 (no
  admin consent) or AADSTS500011 (the API isn't in the tenant, such as Defender for
  Endpoint before it's set up), whatever the `error`. Signing in again can't fix either
  (it redeems only Graph, and msx relies on the admin's consent), so the connection stays
  live with its roles, nothing retries, and the call is refused (409) naming the fix: a
  tenant admin adds that API's delegated permissions to the app registration and grants
  admin consent (on AADSTS500011 for Defender, after setting up Defender for Endpoint).
- **HOST-25 — whose token.** Interactive work uses the acting person's connection.
  Standing grants record the grantor's connection (`m365_connection_id`), and
  grant-approved runs and their schedules use it whoever is signed in; an unbound
  schedule uses its creator's. A plan is stamped with its tenant on first save; execute,
  verify, approve, reject and step approval refuse a plan from another tenant or with no
  tenant. When a refresh fails, the run fails closed with
  `failure_kind = authorization_expired` and `legal_next_step = "the grantor signs in to
  Microsoft again (the app prompts on their next visit)"` (or the person's own wording
  for interactive work), writes an outbox notification, and is never retried as another
  person. When it fails because the tenant hasn't granted the API (HOST-24), the run
  fails closed as a refusal before writes (`failure_kind = refused`: every running
  version reads the ledger strictly, so a new kind would break an older worker or a
  rollback) with a `legal_next_step` naming the admin's fix and then a new plan, writes
  an outbox notification, and is neither requeued nor retried on the next tick. A
  scheduled run whose dry run meets it fails with a note starting `api_not_granted:`;
  one refused during execution is parked for review, like any refusal before writes. A
  failure after the first write is `uncertain`, as before. Every write first warms its
  token, so a lapsed sign-in or a missing grant is found before `dispatch_write`. A
  grant's authority is its grantor's: grant-approved and scheduled runs re-confirm that
  the grantor still holds `MSX.Approver` or `MSX.Admin`, and are refused (no write) when
  they don't. A run in flight when the process dies can't continue without its person,
  so recovery (web startup on files; `msx worker` on Postgres, once the lease lapses)
  fails it closed instead of resuming it. Every process that runs scheduled or recovered
  work installs the same live wiring as the web app (`install_m365`): `msx worker`
  installs it on each tick's store and closes it with the store, with the schedule
  heartbeat outermost and the grantor's connection bound inside it. In a process without
  the wiring, a grant recorded against the tenant is refused. The worker needs the web
  service's D7 environment (`MSX_AUTH_PROVIDER` and `MSX_ENTRA_*`, `MSX_TOKEN_ENC_KEY`);
  without it, scheduled tenant work fails closed. A busy database during the identity
  check is a retryable 503, and during a scheduled run's connection check the claim is
  released for the next tick.
- **HOST-26 — tenant URLs.** Request UPNs must use the Entra character set (422
  otherwise); OData literals double their quotes and percent-encode `%`, `&`, `#` and
  `+`, and every path segment is percent-encoded with `.` and `..` refused
  (`graph/odata.py`), so a value from a request or a response can't widen a `$filter` or
  step into another path.

### Graph and Defender decisions

- **Writes retry only 429.** Reads retry 429, 503 and 504. Learn documents a throttled
  request as failed ("the requests fail", https://learn.microsoft.com/graph/throttling),
  but 503 and 504 (like 500 and 502) don't promise a write wasn't applied. So a write
  retries 429 alone, as often as Learn asks, while the `Retry-After` wait (or the
  backoff) ends before the caller's deadline; with none declared, that is
  `EDGE_REQUEST_TIMEOUT_S` for the one call.
- **`Directory.Read.All`, not `AppRoleAssignment.ReadWrite.All`.** Learn's least
  permission for listing a user's app-role assignments is a write; `Directory.Read.All`
  is the listed read-only alternative and also covers the user, membership and licence
  reads.
- **`Policy.Read.ConditionalAccess` is required.** Without it, sign-in logs omit
  `appliedConditionalAccessPolicies`, the main evidence for "why is this user blocked".
- **`Machine.Read`, not `Machine.ReadWrite`.** `Machine.ReadWrite` is the only delegated
  permission Learn lists for `GET /api/machines/{id}`. No call in `src/` makes that
  request: machines are read through `GET /api/machines` (`verbs/vra.py`
  `list_machines`, and `$filter=aadDeviceId eq` in `monitor/rca.py`), whose least is
  `Machine.Read`, and msx makes no Defender write. A registration that already grants
  `Machine.ReadWrite` keeps working; revoke it to hold only what msx uses.
- **vppTokens path.** Learn documents `/v1.0/deviceAppManagement/vppTokens` (not
  `deviceManagement`); msx uses the documented path with its citation.
- **Settings are records.** The design-language checklist keeps options out of a
  settings silo, so connected people, the tenant and "last used" live under Records →
  Microsoft connections, and the top bar shows the account you're acting as.
- **"Last used"** moves when a token is handed out, at most every five minutes, so a
  cached access token doesn't cost a database write per Graph call.
- **Authority comes only from the tenant (D2).** In a live-capable deployment one person
  can be without a tenant (never signed in, or lapsed) while others operate it; that
  person gets no authority at all, and tenant routes refuse them so a new route fails
  closed. A grant binding decides whose account a run acts as, never who may trigger it:
  execute and verify check the caller's tenant too. Schedules run in the worker as their
  grantor, policy gates and notification settings govern the tenant's operation, and
  fleet baselines and outbox entries carry no tenant, so those take a live Entra app
  role. Labeling shared run records with their tenant is a follow-up.
- **Deployment status is a known gap.** Its source is the Intune report export job
  (`reports/exportJobs`, then poll and download). Until that lands, msx refuses rather
  than show install states it hasn't read.
- **Device object ids.** Defender's `aadDeviceId` is the Entra device id, but
  `members@odata.bind` needs the directory object id (`GET /v1.0/devices?$filter=deviceId
  eq`, G26 in `m365-permissions.md`). Group creation resolves each device id to exactly
  one directory object before it binds members (`verbs/vra.py`
  `resolve_device_object_ids`), and refuses otherwise.
