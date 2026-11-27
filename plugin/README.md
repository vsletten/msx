# M365 Operations Agent plugin

`msx-operator` packages this repository's MCP task surface and four operator playbooks for Claude Code, Codex, Hermes Agent, and OpenClaw. The repository root is the plugin root: one skill tree and one Python project serve every host.

## Prerequisites

- A host CLI: Claude Code, Codex, Hermes Agent or OpenClaw
- `git` and `uv`
- A local clone for the Python runtime

```bash
git clone https://github.com/vsletten/msx.git
cd msx
uv sync
```

No checkout-root environment variable is required. Agent Plugins hosts expand their own plugin-root and plugin-data placeholders before launching `uv run --project <plugin-root> msx mcp`.

## Checkout-free launcher

Version 0.2.0 also ships as a Python wheel. Install a built wheel or the Git
repository with `uv tool`:

```bash
uv tool install ./dist/msx_agent-0.2.0-py3-none-any.whl
# or straight from the repository:
uv tool install 'git+https://github.com/vsletten/msx.git'
command -v msx
```

The installed-binary MCP launcher is the same for Claude-compatible manifests,
Codex, Hermes Agent, and OpenClaw:

```json
{"command": "msx", "args": ["mcp"]}
```

Use that body in the host's MCP server configuration when its plugin cache does
not contain the Python project. The tracked `${PLUGIN_ROOT}` / `${CLAUDE_PLUGIN_ROOT}`
forms remain the plugin defaults because they run the cached repository package
directly. Hosts only discover package updates when the plugin or install version
string changes; bump all release manifests together.

## Install matrix

### Claude Code

The repository is both the marketplace and the plugin:

```bash
claude plugin marketplace add vsletten/msx --scope user
claude plugin install msx-operator@msx-agent --scope user
claude plugin validate --strict .
```

Start a fresh Claude Code session, then run `/m365-diagnose` or `/m365-vuln-remediation`. Depending on the host build, the names may appear as `/msx-operator:m365-diagnose` and `/msx-operator:m365-vuln-remediation`.

### Codex

Codex reads the root Agent Plugins v1 `plugin.json`, `mcp.json`, and `skills/` tree:

```bash
codex plugin marketplace add vsletten/msx
codex plugin add msx-operator@msx-agent
codex plugin marketplace upgrade msx-agent
codex
```

The retired legacy Codex manifest and MCP wrapper are deliberately absent. `codex mcp list --json` should show a concrete cached plugin path in the `--project` argument, never an unexpanded placeholder.

### Hermes Agent

Hermes has two supported routes with different trade-offs.

**Primary — checkout installer.** Keep a clone on disk and run:

```bash
./plugin/hermes/install.sh
hermes skills list
hermes mcp test msx
```

The installer idempotently appends `<checkout>/skills` to `skills.external_dirs`, so Hermes scans the four source skills in place instead of copying or rewriting them. It registers `uv run --project <checkout> msx mcp` and verifies skill discovery plus the MCP tools. A second run reports `already exact; no changes`. The checkout must remain at the configured path. The installer supports an isolated home through `HERMES_HOME`, fails before installation when either the repository or Hermes runtime lacks the optional `mcp` package, and never configures API-key credentials.

**Secondary — portable Agent Plugins v1 package.** Pin an immutable main commit:

```bash
# owner/repo shorthand uses HTTPS Git
hermes plugins install vsletten/msx --ref <40-character-main-sha> --enable
# SSH-only hosts can use the same pinned package
hermes plugins install git@github.com:vsletten/msx.git --ref <40-character-main-sha> --enable
hermes plugins doctor msx-operator --ci
# to uninstall
hermes plugins remove msx-operator
```

This route clones into Hermes' managed plugin cache. Its skills are intentionally loaded on demand with `skill_view` rather than injected into the `<available_skills>` prompt index. For this package the qualified call is `skill_view(name="agent-plugin-msx-operator-992ec88e:m365-diagnose")`. MCP tools use the isolated long-name form `mcp__agent_plugin_<slug>_<8hex>__msx__…`. That isolation is portable but less ergonomic than the primary route. SSH-only hosts use the explicit `git@github.com:vsletten/msx.git` form. If neither transport works, use the checkout installer rather than adding an API-key credential.

The root package itself can always be checked locally with:

```bash
hermes plugins doctor . --ci
```

### OpenClaw

OpenClaw 2026.9.4 detects this multi-host tree as a Claude-compatible bundle:
its documented precedence selects `.claude-plugin/plugin.json` before the root
Agent Plugins manifest. `.mcp.json` therefore uses a host-neutral bootstrap: `uv`
starts a no-project Python shim, which selects the repository root from
`CLAUDE_PLUGIN_ROOT`, `PLUGIN_ROOT`, or the MCP process working directory, then
replaces itself with the same `uv run --project <root> msx mcp` server used by
every host. The shim selects mutable state in this order:

1. explicit `MSX_STATE` / `MSX_PORTAL_DATA`;
2. the host's `CLAUDE_PLUGIN_DATA` or `PLUGIN_DATA` directory;
3. the same `$XDG_STATE_HOME/msx-agent` fallback used by `uv run msx serve`.

Relative plugin, `MSX_STATE`, `MSX_PORTAL_DATA`, and XDG paths are all rejected
in favor of `~/.local/state` (or an absolute `XDG_STATE_HOME`), so an unexpanded
placeholder or a relative override can never place mutable state in the checkout
or anywhere relative to the current working directory — this holds for the
bootstrap shim, `uv run msx serve`, and the CLI alike. There is no
OpenClaw-specific MCP implementation and no manual `openclaw mcp add` step.

Install an authorized local checkout and accept the declared skills + MCP
surface:

```bash
openclaw plugins install --link <checkout> --force --accept-capabilities
```

Pin the plugin and tool surface in `~/.openclaw/openclaw.json`. A restricted
profile such as `minimal` filters MCP before `tools.allow`, so the host must use a
profile that admits `bundle-mcp`; `coding` is the narrow built-in profile:

```json5
{
  plugins: { allow: ["msx-operator"] },
  tools: {
    profile: "coding",
    allow: ["msx__*"]
  }
}
```

Equivalent policy summary: `plugins.allow: ["msx-operator"]`,
`tools.profile: coding`, `tools.allow: ["msx__*"]`.

Verify the detected manifest, the four eligible skills, and the effective MCP
surface:

```bash
openclaw plugins inspect msx-operator --json
openclaw skills list --json
openclaw mcp list --json
openclaw agent exec --model ollama/glm-5.2:cloud \
  '$m365-diagnose Diagnose <upn> with the two MSX tools.'
```

`openclaw plugins inspect` reports `bundleFormat: "claude"` and the `msx` MCP
server. `openclaw mcp list --json` lists only operator-authored
`mcp.servers`, so it remains `{}` for this bundle-provided server. The actual
agent turn is the acceptance proof: tools surface as `msx__msx_get_context`,
`msx__msx_diagnose_access`, and the other `msx__msx_*` names.

Launch the approval portal from the same checkout. With default state no extra
environment is needed; for an alternate store, set `MSX_STATE` and
`MSX_PORTAL_DATA` identically in the Gateway service and portal process. Set
`MSX_PORTAL_URL` when the portal origin is not `http://127.0.0.1:8700`.

Known limit: Claude `hooks.json` is detected but not executed by OpenClaw. This
package does not rely on it: approval and execute-before-approve refusal remain
enforced inside the guarded MSX tools. A native `before_tool_call` hook is an
optional future hardening layer, not part of the v1 port.

## Mutable state and the portal

Mutable state never defaults into the checkout. With no overrides, every entry point uses:

- state file: `$XDG_STATE_HOME/msx-agent/tenant_state.json` (customer gate policies live in `gates/` beside it)
- plans, approvals, execution receipts, and schedules: `$XDG_STATE_HOME/msx-agent/portal/`
- fallback when `XDG_STATE_HOME` is unset: `~/.local/state/msx-agent/`

Explicit `MSX_STATE` and `MSX_PORTAL_DATA` values win. Agent Plugins hosts and
Claude Code bind the MCP child to the host's private plugin-data directory.
OpenClaw's Claude-bundle adapter supplies neither plugin-data variable, so the
shared bootstrap and `msx serve` both use the XDG/default paths above. A guarded
write session must launch the approval portal against the same resolved paths;
never point the portal at a second store.

Use the CLI to inspect the active values and emit shell exports:

```bash
uv run msx paths
uv run msx paths --shell
```

For a host that supplies a private plugin-data directory, obtain the expanded
`MSX_STATE` and `MSX_PORTAL_DATA` values from its MCP configuration or running
MCP process, export them in the portal shell, verify them with `uv run msx
paths`, and then start the portal. On OpenClaw, run `uv run msx paths` and `uv
run msx serve` with no overrides to use the shared fallback directly.

```bash
export MSX_STATE=/host/plugin-data/msx-operator/tenant_state.json
export MSX_PORTAL_DATA=/host/plugin-data/msx-operator/portal
uv run msx paths
uv run msx serve
```

`msx_request_approval` builds its surfaced URL from the portal request's own origin, or from `MSX_PORTAL_URL` for a local MCP process (default `msx serve`'s `http://127.0.0.1:8700`; a hosted portal has no default and refuses). The link carries its expiry (`MSX_APPROVAL_URL_TTL_MINUTES`, default 60 minutes), and the portal refuses an approval made through it once it has lapsed. If the portal binds a non-default host or port, export `MSX_PORTAL_URL` to the operator-visible origin before starting the MCP process and pass the matching `--host` and `--port` to `msx serve`.

## Trust model

The MCP starts **read-only**: five typed read tools. The guarded lifecycle is an operator's choice, made before the host starts (below). In guarded mode the plan lifecycle passes through typed tools; raw Graph operations are never exposed. A write scenario mints a durable dry-run plan with exact payload previews, built from the tenant, so it needs a Microsoft connection (see Tenant boundary). The agent must surface the approval URL and stop. A human approves, and runs the plan, in the portal signed in to Microsoft: the MCP has no Microsoft sign-in yet, so it never approves or executes a plan on a tenant.

Approval in chat is not accepted. The plugin provides no grant-creation workflow, and the local MCP process cannot turn chat text into approval.

For a guarded lifecycle session (the `m365-vuln-remediation` skill needs one), set the mode before starting the host:

```bash
export MSX_MCP_MODE=guarded
```

Unset it (or set `MSX_MCP_MODE=read`) to return to the read-only tools.

## Tenant boundary

msx works only on the Microsoft tenant its deployment is connected to: every tool takes its users, devices, CVEs and quality updates from that tenant. A person connects a deployment by signing in to Microsoft on it (see `docs/hosting.md`). A local install, such as a plugin host or a laptop, has no Microsoft connection, so its tools answer that there is no tenant and name what's missing; relay that to the operator. Installing this plugin provides no tenant credentials or authorization.

## Skills

- `m365-diagnose` — explain an access block from read-only evidence.
- `m365-vuln-remediation` — assess, plan, and request external approval; the plan is approved, run and verified in the portal.
- `m365-patch-intelligence` — compare CVE/recommendation exposure without writes.
- `m365-fleet-brief` — compose a cited operations brief from named read scopes.
