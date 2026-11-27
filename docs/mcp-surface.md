# MCP task surface

`msx serve` mounts a streamable-HTTP MCP server at `/mcp` beside the portal.
It is a thin adapter over the same typed domain functions the portal uses; it
never exposes raw Microsoft Graph operations.

## Local stdio transport

`msx mcp --mode guarded --transport stdio` launches the same FastMCP toolset as
a local child process (`stdio`, the default, is the only transport it takes).
Without `--mode` it takes `MSX_MCP_MODE`, and without that it is read-only (the
seven read tools), the same default as `msx serve`. The command honors
`MSX_STATE` and `MSX_PORTAL_DATA` (and `DATABASE_URL`, which selects Postgres),
so the stdio host and portal share one plan and approval store.

Stdio requests use `LocalOperatorVerifier`: the process is bound to the local
OS operator and needs no bearer token; its tenant claim is `MSX_MCP_TENANT_ID`,
default `local`. That verifier is rejected for the HTTP transport; `msx serve`
retains the bearer-token path described below. `scripts/mcp_stdio_smoke.py`
drives an installed `msx mcp --mode guarded`: it checks that the guarded tools
are listed and that `msx_diagnose_access` refuses with "This deployment isn't
connected to a Microsoft tenant." CI runs it against the built wheel.

## The tenant

Every tenant tool reads through the deployment's Microsoft connection
(`TenantStore.client()`), and no MCP process has one yet. A process without a
Microsoft tenant (a local stdio host, a laptop) answers "This deployment isn't
connected to a Microsoft tenant." The portal's `/mcp` has no Microsoft sign-in
either: only the portal API acts as the signed-in person, so on a deployment
connected to its tenant a tenant tool answers "Sign in to Microsoft to use msx:
this deployment works only on its Microsoft tenant." Both arrive as
tool-execution errors. Tools that read only msx's own store (`msx_get_plan`,
`msx_request_approval`, `msx_standing_approvals`, `msx_get_run_status`,
`msx_schedules` list, and the inventory tools, which on stdio read the tenant `MSX_MCP_TENANT_ID` names) still answer. The hosted MCP now validates Entra access
tokens (below); it reaches the tenant once the On-Behalf-Of exchange turns that
token into a Graph token as the same person. Until then it never approves,
executes or verifies a plan bound to a tenant: a person does that in the app,
signed in to Microsoft.

## Default posture

The server is **read-only by construction**. `tools/list` advertises exactly seven
tools, all with structured Pydantic output schemas and `readOnlyHint: true`:

| Tool | Contract |
|---|---|
| `msx_diagnose_access` | Diagnose an access block for a UPN (`upn`); return findings and receipts. |
| `msx_diagnose_device` | Run the Monitor device-RCA path for a failed deployment row (`row`: the quality-update report's `device_name`, `aad_device_id`, `client_state`, `client_substate`, `last_check_in`, and optional `hex_error_code`, `installed_time`). |
| `msx_assess_exposure` | Assess a CVE or recommendation (`target`, `kind`: `cve`, `recommendation`, or `auto`, the default); return affected-device exposure evidence. |
| `msx_get_context` | Return a compact user/device dossier for a UPN (`upn`) for the caller's LLM. |
| `msx_get_plan` | Return a full persisted plan artifact by id (`plan_id`) for lifecycle polling. |
| `msx_inventory` | A page of the inventory msx keeps (`dataset`: `devices`, `vulnerabilities` or `software`; `filters`: column → value, matched ignoring case; `limit`, `cursor`), with when msx asked Microsoft for it and read it, and the columns it can filter by (docs/inventory-sync-design.md INV-15, INV-17). Never asks Microsoft. Needs msx's Operator role or higher in the bearer's `roles` claim (local stdio acts as its operator). An answer stops adding rows before 15,000 characters, never withholding its first. |
| `msx_inventory_changes` | The changes msx kept between inventory reads (30 days), newest first, by `dataset`, `change`, `since` and, with a dataset, `filters`; each dataset's `read_at` says how far its changes go. Each change carries its row's `key`; a follower asks `since` 12 hours before the last `produced_at` it saw and drops changes already seen (INV-15). Same role and size bound as `msx_inventory`. |

Plan creation, approval, execution, verification, standing grants, and schedule
management are intentionally **unlisted**, not merely rejected at call time.
This remains true even though guarded mode is implemented: deployment posture,
not caller preference, selects the toolset.

Tools plus structured output are the lowest-common-denominator contract. Clients
that do not support MCP resources, prompts, elicitation, or long-running tasks
still receive every read result and can poll `msx_get_plan`.

## Explicit guarded mode

Set `MSX_MCP_MODE=guarded` on the server process (or `msx mcp --mode guarded`)
to add exactly eight tools. The mode is a deployment decision; there is no tool
that can enable it. Invalid mode values fail startup, and raw Graph tools never
appear in either mode.

| Tool | Contract | Annotation |
|---|---|---|
| `msx_plan` | Scenario + typed params → persisted dry-run artifact, class key, trust requirement (the rung of a standing grant that covers the plan, else what its trust policy requires; a disruptive step always needs its own approval), blast radius, full payload preview. It builds the plan from the tenant, so it refuses without a Microsoft connection (see The tenant). | artifact write, non-destructive |
| `msx_request_approval` | Plan id (a dry-run or approved plan) → portal approval URL + expiry. The link lasts `MSX_APPROVAL_URL_TTL_MINUTES` (default 60, 1–1440) so a link found in a channel later can't approve a request nobody is waiting on; the portal refuses an approval made through it once it has expired. Its origin is the request's own (the portal's `/mcp`), else `MSX_PORTAL_URL`, else a laptop's `http://127.0.0.1:8700`; a hosted process with neither refuses. Callers poll `msx_get_plan`. | read-only |
| `msx_approve_plan` | Never approves a dry-run plan today: a plan built without a tenant is refused (build it again signed in to Microsoft), and a tenant plan is approved in the app while signed in to Microsoft. For a plan already approved, executed or verified it returns who approved it. | read-only |
| `msx_execute_plan` | Hands the plan to the shared execution coordinator, which refuses every MCP request today: a plan without a tenant must be rebuilt signed in to Microsoft, and a tenant plan runs in the app, since the MCP has no Microsoft sign-in yet. | destructive, idempotent |
| `msx_get_run_status` | Run id → canonical status, transitions, and last completed step checkpoint. | read-only |
| `msx_verify_plan` | For a plan already verified, records the run receipt as verified. Verifying an executed plan reads the tenant, so it is refused here (verify in the app); any other status is refused. | lifecycle write, non-destructive, idempotent |
| `msx_standing_approvals` | Lists class/scope/caps/autonomy/expiry. There is deliberately no grant-creation tool. | read-only |
| `msx_schedules` | Lists schedules. Create and pause need an existing grant binding, and are refused today: a deployment connected to a tenant creates and changes schedules only in the app (they run as their grantor's Microsoft connection), and without a tenant the schedule's plan can't be built. Only `remediation-dispatch` is schedulable. | management |

Artifact, approval, execution, verification, and schedule mutations also require
the bearer to carry `msx.write`; reads require `msx.read`. Each comes from the
Entra token's `scp`, as the person's consent to that scope. Neither
scope stands in for a Microsoft sign-in: `msx_approve_plan` and
`msx_execute_plan` refuse a tenant plan whatever the bearer carries.

Supported `msx_plan` scenario ids in this slice are `remediation-dispatch`,
`vuln-remediation`, and `compliance-rescue` (which takes `params.upn`). Each
calls the same playbook and plan runner as the portal. `vuln-remediation` and
`compliance-rescue` plans are approve-each: no standing grant covers them. A
`vuln-remediation` plan for a CVE that no Windows quality update fixes (Defender
names no fixing KB) is refused, and the error names the software to update
instead. Patch rollback isn't offered until msx can read deployment status from
the tenant.

### Tools-only lifecycle

The compatibility floor uses no resources, prompts, elicitation, or MCP task
extensions. Until the MCP has a Microsoft sign-in, the tenant steps happen in
the app:

1. `msx_plan` (a plan with steps persists as `dry_run`; no tenant write). It
   refuses without a Microsoft connection, which every MCP process lacks today.
2. `msx_execute_plan` before approval → tool error naming `msx_request_approval`
3. `msx_request_approval` → post URL to the human channel; poll `msx_get_plan`
4. The human approves in the app, signed in to Microsoft; `msx_approve_plan`
   only reports an approval that already happened
5. `msx_execute_plan` refuses a tenant plan; the human runs it in the app
6. `msx_get_run_status` → poll a run by id
7. `msx_verify_plan` → the run receipt of a plan the app has verified

`scripts/mcp_guarded_smoke.py` is a real SDK streamable-HTTP client, not an
in-process transport stand-in. It checks that all eight guarded tools are listed,
then drives the whole lifecycle over the MCP (plan, approve, execute twice,
verify):

```bash
MSX_MCP_BEARER='<from secret store>' \
  uv run python scripts/mcp_guarded_smoke.py --url http://127.0.0.1:8700/mcp
```

It can't pass on main: `/mcp` has no Microsoft sign-in, so `msx_plan` refuses,
and the MCP never approves or executes a tenant plan. It prints only plan/run
receipts — never the bearer.

## Entra sign-in

The hosted `/mcp` is an OAuth resource server for Microsoft Entra, as the MCP
authorization spec describes. An MCP client signs its person in to Entra and sends
the access token Entra issued for msx's API (`mcp/entra.py`, `EntraTokenVerifier`).

- **Discovery.** A request without a valid token gets 401 with
  `WWW-Authenticate: Bearer … resource_metadata="<MSX_PORTAL_URL>/.well-known/oauth-protected-resource/mcp"`.
  That metadata names the resource (`<MSX_PORTAL_URL>/mcp`), the tenant's v2.0
  authority (`https://login.microsoftonline.com/<tenant>/v2.0`) and the scope to ask
  for, `api://<client id>/msx.read`. Without `MSX_PORTAL_URL` a hosted deployment
  publishes no metadata, and clients can't find where to sign in.
- **What's accepted** ([access tokens](https://learn.microsoft.com/entra/identity-platform/access-tokens),
  [claims](https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference)):
  - an RS256 signature by a key from the tenant's `jwks_uri`, chosen by `kid`;
  - `iss` exactly the tenant's v2.0 issuer, and `tid`, when present, the same tenant;
  - `aud` msx's client ID;
  - in date (`exp`, `nbf`);
  - a user token with `scp`. `msx.read` opens the server; guarded tools also need
    `msx.write`.

  Anything else, a Microsoft Graph token included, is refused.
- **Keys** are cached per `kid` for 24 hours and refreshed hourly. A token signed by
  an unknown key triggers a refresh, but no more than every 5 minutes. A failed
  refresh keeps the keys that worked
  ([signing-key rollover](https://learn.microsoft.com/entra/identity-platform/signing-key-rollover)).
- **The app registration** must issue v2.0 tokens
  (`api.requestedAccessTokenVersion = 2`; a v1.0 token's `sts.windows.net` issuer
  never matches). It must also expose `msx.read` and `msx.write`. Claude sends the
  MCP URL itself as the sign-in `resource`, so that URL must also be one of the
  registration's Application ID URIs
  ([identifier URI restrictions](https://learn.microsoft.com/entra/identity-platform/identifier-uri-restrictions)).
- **No Entra settings** (`MSX_ENTRA_*` unset): `/mcp` starts but refuses every
  token. Portal routes are unaffected.

The portal never reads the sign-in proxy's identity headers on `/mcp` or its
metadata, and an Entra token opens nothing else: every portal route still needs the
proxy's sign-in. The proxy must pass these two paths through without its own sign-in
(`docs/hosting.md`).

Host names follow where the server runs. On a laptop it answers only loopback
names and origins (DNS-rebinding protection). Hosted, it accepts any host name:
`/mcp` authenticates by bearer token only, and a cross-site page can't attach one, so
a request through a rebinding name gets 401 either way. Route only your own host name
to msx at the proxy.

Every accepted token resolves to a tenant claim before a tool runs. Each process
serves one Entra tenant and one `TenantStore`.

## Errors

Expected validation and lifecycle failures are MCP tool-execution errors that
end with a legal next step. Example: a missing plan tells the caller how to
create one, then to call `msx_get_plan`. Calling agents should follow that
instruction rather than blindly retrying. A tenant refusal (no tenant, or no
Microsoft sign-in) carries only msx's sentence.
