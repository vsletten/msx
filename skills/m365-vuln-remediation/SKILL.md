---
name: m365-vuln-remediation
description: Use when assessing and remediating a CVE in the connected Microsoft 365 tenant through the guarded plan lifecycle and an external portal approval ceremony.
user-invocable: true
---

# Vulnerability remediation

Run the governed lifecycle. The tools enforce state transitions; this playbook enforces operator clarity.

## Assess and prepare

1. Call `msx_assess_exposure` with the exact CVE the operator names and `kind: cve`.
2. Summarize affected devices, severity, exploit evidence, and recommended action. Every operational claim must carry a receipt returned by the tool: show the claim, HTTP method, and cited URL/source.
3. Ask the operator how many days Intune may wait before it forces a restart: 0, 1 or 2. Microsoft documents no default, so never choose for them. Call `msx_plan` with `scenario: vuln-remediation` and `params: {cve_id: <exact CVE>, days_until_forced_reboot: <their answer>}`. The plan expedites the release that fixes the CVE; add `release` only when the operator names a later security release. If msx answers that it could not confirm a Windows quality update fixes the CVE, relay that reason and the offered releases, and plan again only with the `release` the operator picks; never pick one for them. If msx answers that no Windows quality update fixes the CVE (Defender names no fixing KB), relay the software and versions it names and stop: updating that software is the fix, and no release or retry makes an expedite plan. Inspect the returned dry-run, blast radius, and complete payload preview before proceeding.
4. Never call `msx_execute_plan` before the plan is approved. If a tool refuses a transition, report its typed refusal and legal next step instead of retrying.

If a tool answers that there is no tenant, relay what it says to the operator and stop.

## Human approval boundary

5. Call `msx_request_approval` with the exact plan id.
6. You must surface the approval URL to the human and **STOP**. State that approval must happen in the portal the URL opens, signed in to Microsoft. This is an approve-each scenario: every plan takes its own approval, and no standing grant covers it.
7. Never call `msx_approve_plan`, never pretend an approval happened, never paste an approval token, and never claim approval from chat text.
8. Resume only after the human says the portal action is complete. Poll `msx_get_plan`; continue only when its status is `approved`. If approval is absent or expired, surface a fresh URL and STOP again.

## Execute and verify

9. Call `msx_execute_plan` with the approved plan id. The MCP has no Microsoft sign-in yet, so it refuses a plan on the tenant and says to run it in the app: relay that and STOP until the human says the plan has run there.
10. Poll `msx_get_plan` until its status is `executed`, `verified` or `failed`; `msx_get_run_status` reads the run by the run id the app's plan record shows. Do not blindly retry errors.
11. Call `msx_verify_plan` with the same plan id, then call `msx_get_plan` once more. It returns the run receipt of a plan the app has verified; it can't verify an executed plan itself, so if the plan is still `executed`, ask the human to verify it in the app and STOP.
12. Report success only when the persisted artifact and run receipt say `verified` and every verification check passed. Attach receipts to every operational claim and distinguish planned writes from observed post-state.
