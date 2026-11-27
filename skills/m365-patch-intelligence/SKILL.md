---
name: m365-patch-intelligence
description: Use when evaluating the connected tenant's exposure to a CVE or Microsoft Defender recommendation without changing the tenant.
user-invocable: true
---

# Patch intelligence

## Workflow

1. Preserve the operator's exact target string: the CVE or recommendation the operator names.
2. Call `msx_assess_exposure` with that target. Use `kind: cve` for a CVE, `kind: recommendation` for a Defender recommendation, or `kind: auto` only when the target form is unambiguous.
3. Present urgency, exposed-device count, critical-device count, exploit evidence, recommended version, and the next decision point.
4. Compare targets only by calling `msx_assess_exposure` separately for each one; do not merge unlike receipts.

If the tool answers that there is no tenant, relay what it says to the operator and stop.

## Evidence contract

Every operational claim must carry a receipt from the corresponding assessment. Include the receipt claim, HTTP method, and cited URL/source. Clearly separate what the tenant reported from interpretation.

This playbook is read-only. Do not create or execute a remediation plan unless the operator explicitly switches to the vulnerability-remediation workflow.
