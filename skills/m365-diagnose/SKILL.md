---
name: m365-diagnose
description: Use when diagnosing why a user in the connected Microsoft 365 tenant is blocked. Gather read-only evidence and attach a receipt to every claim.
user-invocable: true
---

# Diagnose Microsoft 365 access

Use the M365 Operations Agent as an evidence collector. Do not speculate past the evidence the tools return from the tenant.

## Workflow

1. Confirm the exact UPN of the user the operator names. Never guess or complete one.
2. Call `msx_get_context` with the UPN to load the compact tenant dossier.
3. Call `msx_diagnose_access` with the same UPN.
4. If the operator supplied a failed deployment row and asks for device RCA, call `msx_diagnose_device` with that exact row. Do not synthesize missing row fields.
5. Present the diagnosis in this order: verdict, blocking findings, ruled-out causes, next operational step.

If a tool answers that there is no tenant (no Microsoft tenant connected, or no Microsoft sign-in), relay what it says to the operator and stop.

## Evidence contract

Every operational claim must carry at least one receipt returned by the tool. Show the receipt's claim plus its HTTP method and cited URL/source. Label an inference as an inference and name the receipts it joins. If a claim has no receipt, omit it.

This skill is read-only. Never create a plan or call any guarded write tool while following it.
