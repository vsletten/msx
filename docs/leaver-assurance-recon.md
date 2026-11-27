# Leaver assurance — §9 recon (2026-07-11)

Pillar-2 bench scenario (design record §2): JML rescoped to *verification* —
**"did the leaver actually lose everything?"** Read-only, sidesteps the EXO
write gap, and MS's own answer (Entra Lifecycle Workflows) is Governance-SKU
gated — the licensing-boundary thesis again.

This is the §9 vetting pass, done via the Microsoft Learn MCP on 2026-07-11 so
later sessions can build the scenario without re-deriving surfaces. **No code
yet — recon only.**

**Now (2026-10-15):** leaver assurance is live (`src/msx_agent/chassis/leaver.py`).
It differs from this recon in three places. The offboard time is the user's
`employeeLeaveDateTime` (reading it needs `User-LifeCycleInfo.Read.All`), else
`signInSessionsValidFromDateTime`; with neither, sessions and sign-ins aren't
checked and the report is "incomplete". The sign-in check never reads
`signInActivity`: it reads the sign-in log for that user's object id since the
offboard time (`/auditLogs/signIns?$filter=createdDateTime ge … and userId eq …`)
and counts successful sign-ins after it. A report is clean, residual,
incomplete or not found.

## Docs-density verdict: STRONG demand signal

Microsoft maintains an entire numbered walkthrough series for exactly this
workflow — the §9 oracle at its clearest (people want it, Microsoft wrote steps):

- Overview: "Remove a former employee and secure data" (7 steps):
  https://learn.microsoft.com/microsoft-365/admin/add-users/remove-former-employee?view=o365-worldwide
- Step 1 (block sign-in, revoke sessions):
  https://learn.microsoft.com/microsoft-365/admin/add-users/remove-former-employee-step-1?view=o365-worldwide
- Step 6 (remove/delete licenses):
  https://learn.microsoft.com/microsoft-365/admin/add-users/remove-former-employee-step-6?view=o365-worldwide
- Entra PowerShell "Offboard users" (revoke tokens, disable account, remove
  device ownership — cmdlet-per-step):
  https://learn.microsoft.com/powershell/entra-powershell/offboard-user?view=entra-powershell

The differential vs. those articles: they describe *doing* the offboard; nobody
verifies it stuck. The agent's playbook is the **assurance read** — re-derive
each step's expected end-state from Graph and report pass/fail with receipts,
the same shape as the VRA playbook's verify stage, but as the whole product.

## Verified read surfaces (all Graph v1.0 unless noted)

| Assurance check | Surface | Evidence field(s) | Source |
|---|---|---|---|
| Account is disabled | `GET /users/{id}` | `accountEnabled` | https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0 |
| Sessions/tokens revoked after offboard time | `GET /users/{id}?$select=signInSessionsValidFromDateTime` | `signInSessionsValidFromDateTime` ≥ offboard time ("any refresh/session tokens issued before this time are invalid"; reset via the `revokeSignInSessions` action) | user resource properties (same page) + https://learn.microsoft.com/graph/api/user-revokesigninsessions?view=graph-rest-1.0 |
| No successful sign-ins after offboard | `GET /users/{id}?$select=signInActivity` | `signInActivity.lastSuccessfulSignInDateTime` (needs Entra P1/P2 + `AuditLog.Read.All`; interactive + non-interactive) | https://learn.microsoft.com/graph/api/resources/signinactivity?view=graph-rest-1.0 + https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts |
| Group memberships removed | `GET /users/{id}/memberOf` | remaining directoryObject list (expect empty / allowlist) | user resource Methods table (memberOf) |
| App access removed | `GET /users/{id}/appRoleAssignments` | remaining appRoleAssignment list | https://learn.microsoft.com/graph/api/user-list-approleassignments?view=graph-rest-1.0 |
| Licenses removed | `GET /users/{id}/licenseDetails` | empty collection (citation already in this repo) | https://learn.microsoft.com/graph/api/user-list-licensedetails?view=graph-rest-1.0 |
| Devices wiped/retired | `GET /deviceManagement/managedDevices?$filter=userPrincipalName…` | device list + states (managedDevice citation already in this repo; wipe is step 3 of the Learn series) | https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0 |

Known boundaries to state honestly in the playbook:
- **Mailbox/shared-mailbox conversion is EXO PowerShell only** (no Graph API) —
  the leaver's mailbox checks are out of scope for an all-Graph agent; say so
  in the report rather than faking a check (the 07-08 demand memo finding).
- `signInActivity` requires Entra **P1/P2**; on unlicensed tenants that check
  degrades to the sign-in log query (`/auditLogs/signIns?$filter=userPrincipalName…`,
  citation already in this repo).
- Timing caveat from the docs: `lastSignInDateTime` can lag up to ~6h/24h —
  the check must carry that tolerance, with the caveat cited.

## Build sketch (for the implementing session)

New playbook `leaver_assurance` on the existing chassis: gather (7 reads above)
→ per-check `VerificationCheck`-style findings with receipts → one assurance
report artifact (no plan lifecycle needed — read-only, nothing to approve;
reuse `Diagnosis`-style rendering). The subject is a leaver from the tenant: an
account the operator picks from its disabled accounts. Response shapes follow the
cited pages per §9 (user with accountEnabled + signInSessionsValidFromDateTime +
signInActivity, memberOf, appRoleAssignments, licenseDetails, managedDevices,
signIns). Two outcomes to render: a CLEAN leaver (all checks pass) and a LEAKY
leaver (e.g. a lingering group, an appRoleAssignment, or a sign-in after the
offboard date — the finding the operator came for).
