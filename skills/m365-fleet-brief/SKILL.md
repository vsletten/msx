---
name: m365-fleet-brief
description: Use when composing a concise M365 fleet operations brief for the connected tenant from read-only MCP evidence.
user-invocable: true
---

# Fleet operations brief

Build a brief, not an analytics dashboard. State the observation boundary and do not imply full-tenant coverage from the scopes you read.

## Workflow

1. Ask for the brief scope: the users, CVEs or recommendations the operator names, and whether notifications should be `per_event` or `digest`.
2. For each named user, call `msx_get_context`. Use `msx_diagnose_access` only when the operator asks why that user is blocked.
3. For each named patch target, call `msx_assess_exposure` separately.
4. If a device deployment row is supplied, call `msx_diagnose_device` with that exact row; never invent one.
5. Render: urgent actions, identity/access blocks, patch exposure, ruled-out concerns, and watch items. End with the scope that was not observed.

If a tool answers that there is no tenant, relay what it says to the operator and stop.

## Evidence contract

Every operational claim must carry a returned receipt. Show its claim, HTTP method, and cited URL/source. If `msx_get_context` supplies context without a direct receipt for a conclusion, label that line as context rather than a finding. Never turn missing evidence into a clean bill of health.

This skill is read-only and sends no notification. `per_event` and `digest` describe rendering cadence only.
