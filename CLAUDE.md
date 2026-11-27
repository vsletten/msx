# CLAUDE.md

Guidance for coding agents (and people) working in this repository.

## Quick context

Endpoint & identity operations agent for M365. It works only on the Microsoft
tenant its deployment is connected to. The core: a diagnosis chassis, the "why
is this user blocked" wedge, the four founding vulnerability-remediation verbs,
and the plan-artifact lifecycle, plus the portal, worker and MCP server that
operate them. Three design principles shape everything below:

- **Two layers.** A judgment layer reads the tenant across silos and emits a
  *typed plan* (verb + parameters + evidence + expected effect). A verb layer of
  deterministic code is the only thing that writes. The plan artifact between
  them is the audit record.
- **Six enterprise properties**, each enforced by code and tests, not promised:
  repeatability (idempotent verbs), predictability (dry-run everything),
  security (delegated auth only), auditability (the plan artifact is the audit
  record), reversibility (compensating actions), graduated autonomy (the trust
  ladder). README.md's table names where each is enforced.
- **Learn grounding.** Every Graph and Defender call, request shape and
  permission comes from a cited Microsoft Learn page.

Older docs cite the original design record by section: §3 is the two layers, §4
the six properties, and §9 Learn grounding.

## Iron rules

1. **Learn grounding**: every Graph and Defender call, request shape and
   permission is grounded in a cited Microsoft Learn page — no invented API
   shapes, ever. Record each call in `docs/m365-permissions.md` and its source
   in `src/msx_agent/sources.py`; verify schemas against Microsoft Learn (the
   Microsoft Learn MCP tools, when available) before changing any API shape.
2. **The judgment layer never freeforms a Graph write.** Judgment (Jev or
   deterministic rules) emits typed plans; text models run only at compile time
   (policy compiler) and never in the operating loop; only verbs (deterministic,
   idempotent, dry-run default) touch write surfaces. Keep the
   `=== LLM JUDGMENT SEAM ===` markers intact.
3. **Positioning**: "operations agent", never "security copilot" — do not
   introduce SOC/security-copilot framing in names, docs, or the product.
   Product-language doctrine: `docs/design-language.md` ("parallel, don't
   mimic") — its checklist applies to every new scenario/surface.
4. Intune software-update surfaces are **Graph /beta** — version-pinned;
   re-verify them on Learn and in the tenant before relying on a change.
5. **Every new feature ships with a customer-facing surface (maintainer ruling,
   2026-07-16): a feature is not "done" until it is reachable end-to-end in
   the app that `uv run msx serve` serves.** API-only or CLI-only does not
   count as shipped. Cautionary case: the scenario catalog landed backend-only
   and was invisible in the product for a day.
6. **The operating-loop bar (maintainer ruling, 2026-07-20): a scenario handed
   over as live is complete on the tenant.** An operating loop with observable
   consequences (state that persists, notifications that land in the outbox),
   click feedback, empty/error states, notify cadence per the design-language
   checklist — is in scope *before* it ships. A view that renders a static
   readout is a wireframe, not a scenario. Cautionary case: three scenarios once
   shipped as render-only panels and were called done twice.
7. **The connected tenant is the only tenant.** Every screen and the MCP take
   their users, devices, CVEs and quality updates from the Microsoft tenant the
   deployment is connected to (D7, `docs/hosting.md`); the CLI has no tenant
   commands. A deployment without a Microsoft connection (a laptop, or a server
   without the sign-in proxy or the app registration) has no tenant: its tenant
   screens say so and its tenant routes refuse.

## Layout

```
src/msx_agent/
├── sources.py      # Learn URL registry (receipts cite these)
├── catalog.py      # typed scenario registry (/api/catalog, docs/SCENARIOS.md is generated from it)
├── graph/          # GraphPort + LiveGraphClient: delegated Graph and Defender calls
├── m365/           # Microsoft sign-in, token vault, roles, and when msx acts on the tenant (D7)
├── chassis/        # receipts + the read chassis: access diagnosis (the wedge; _reason = open
│                   #   seam), CVE fix, patch exposure, provisioning, leaver assurance
├── fleet/          # fleet posture and change briefs, snapshots
├── watchdog/       # Apple enrollment expiry watchdog
├── monitor/        # notifications (Teams Workflows webhook, webhook) + update RCA
├── judgment/       # runtime judgment: Jev (TypeSafe) + rules; text backends are compile-time only
├── gates/          # customer scenario policies: hard gates, judgment gates, compile, replay
├── verbs/          # base contract, the four founding VRA verbs, device actions, fix-pack verbs
├── plan/           # artifact = the audit record (guarded lifecycle), trust-ladder policy,
│                   #   approval lifecycle, durable execution coordinator
├── playbooks/      # vra_expedite, compliance_rescue, remediation_dispatch: verbs composed
├── schedule/       # schedules that run under standing grants
├── persistence/    # file and Postgres backends
├── mcp/            # MCP server: read tools, guarded lifecycle tools
├── portal/         # FastAPI app + the served React build
├── jobs.py         # background jobs (gates compile/replay, fleet briefs and snapshots)
├── worker.py       # msx worker: run recovery, schedules, notification sends
└── cli.py          # msx serve / worker / mcp / paths / gates {show,validate}
tests/              # pytest; six properties are enforced here, not promised
```

## Commands

```bash
uv sync                 # env (uv is the package manager)
uv run pytest -q        # tests — keep green
uv run ruff check .     # lint — keep clean
make check              # the full gate: license audit, frontend, UI build, ruff, wheel, pytest, wheel smoke
uv run msx serve        # the portal on http://127.0.0.1:8700
uv run msx paths        # the effective state paths
```

## Conventions

- Python ≥3.12, pydantic v2 models everywhere data crosses a boundary.
- One branch and one pull request per change; run `make check` before asking
  for review.
- A change to the React app in `frontend/` rebuilds the committed bundle in
  `src/msx_agent/portal/web_dist/` (`make ui-build`).
