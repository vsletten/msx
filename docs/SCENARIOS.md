# Scenario catalog

What this operations agent can do, stated plainly. `live` scenarios are shipped;
`planned` scenarios are promises only after their grounding and tests land.

| Scenario | Kind | Status | Trust | Surfaces | Grounding |
|---|---|---|---|---|---|
| **Access diagnosis** (`access-diagnosis`)<br>Explains why a user is blocked and shows the evidence behind each cause. | read | live | read-only | Entra sign-in logs and Conditional Access, Intune managed devices, Entra risky users, Microsoft 365 license details | https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta; https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/riskyuser-list?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/user-list-licensedetails?view=graph-rest-1.0 |
| **Compliance rescue** (`compliance-rescue`)<br>Turns a proven access/compliance cause into a governed action and verifies recovery. | write | live | approve-each | Entra sign-in logs and Conditional Access, Intune managed devices and remote actions | https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta; https://learn.microsoft.com/graph/api/intune-devices-manageddevice-syncdevice?view=graph-rest-1.0 |
| **Vulnerability remediation** (`vuln-remediation`)<br>Builds and governs an expedited Windows quality-update remediation plan. | write | live | approve-each | Defender for Endpoint vulnerabilities and machines, Entra security groups, Intune Windows quality update profiles | https://learn.microsoft.com/defender-endpoint/api/get-vulnerability-by-id; https://learn.microsoft.com/defender-endpoint/api/get-machines-by-vulnerability; https://learn.microsoft.com/graph/api/group-post-groups?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/intune-softwareupdate-windowsqualityupdateprofile-create?view=graph-rest-beta |
| **Deployment tracking** (`deployment-tracking`)<br>Tracks update deployment progress and explains failed device states. | read | planned | read-only | Intune report export, Defender for Endpoint machine health, Intune managed devices | https://learn.microsoft.com/intune/device-management/reports/export-graph-apis; https://learn.microsoft.com/defender-endpoint/api/machine; https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0 |
| **Patch rollback guard** (`patch-rollback`)<br>Turns a slow or regressing update rollout into a governed pause, rollback, or gentler reboot-deadline plan. | write | planned | approve-each | Intune Windows update for Business configurations, Intune managed-device sync, Intune deployment status reports | https://learn.microsoft.com/graph/api/intune-deviceconfig-windowsupdateforbusinessconfiguration-update?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/intune-devices-manageddevice-syncdevice?view=graph-rest-1.0; https://learn.microsoft.com/intune/device-management/reports/export-graph-apis |
| **Provisioning diagnosis** (`provisioning-diagnosis`)<br>Explains why a Windows Autopilot provisioning attempt failed. | read | live | read-only | Intune Windows Autopilot deployment events | https://learn.microsoft.com/graph/api/resources/intune-troubleshooting-devicemanagementautopilotevent?view=graph-rest-beta; https://learn.microsoft.com/autopilot/troubleshooting-faq |
| **Expiry watchdog** (`expiry-watchdog`)<br>Warns when Apple enrollment certificates and tokens need renewal. | read | live | read-only | Intune Apple enrollment certificates and tokens | https://learn.microsoft.com/graph/api/resources/intune-devices-applepushnotificationcertificate?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/resources/intune-onboarding-vpptoken?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/resources/intune-enrollment-deponboardingsetting?view=graph-rest-beta |
| **Fleet posture brief** (`fleet-posture-brief`)<br>Summarizes fleet drift, exposure, software, and access changes. | read | live | read-only | Intune, Defender for Endpoint, Entra sign-in logs | https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0; https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities; https://learn.microsoft.com/defender-endpoint/api/get-assessment-software-inventory; https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta |
| **Leaver assurance** (`leaver-assurance`)<br>Verifies that an offboarded user's access was actually removed. | read | live | read-only | Entra users, memberships, applications, and sign-in logs, Intune | https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/user-list-memberof?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/user-list-approleassignments?view=graph-rest-1.0; https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta |
| **Remediation dispatch** (`remediation-dispatch`)<br>Runs the curated fix pack the operator names, or Jev maps from the symptom, through the governed plan lifecycle. Execution ends when Intune accepts the run; verification reads the run state the device reports. | write | live | approve-each | Intune deviceHealthScripts and on-demand Remediations, Intune managed-device run states, Scheduled runs under bounded standing grants | https://learn.microsoft.com/graph/api/intune-devices-devicehealthscript-create?view=graph-rest-beta; https://learn.microsoft.com/graph/api/intune-devices-manageddevice-initiateondemandproactiveremediation?view=graph-rest-beta; https://learn.microsoft.com/graph/api/intune-devices-devicehealthscriptdevicestate-list?view=graph-rest-beta |
| **Patch exposure brief** (`patch-intelligence`)<br>Explains patch exposure and urgency without replacing a patch catalog. | read | live | read-only | Defender for Endpoint vulnerability inventory, Intune | https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities; https://learn.microsoft.com/defender-endpoint/api/get-all-recommendations |

## Customer-owned scenario gates

Vulnerability remediation accepts a customer-owned `ScenarioPolicy`. It changes how the
operations agent decides, never its Graph write authority. **Hard gates** own numeric and
exact predicates and apply `block`, `force_wait`, `force_expedite`, or `require_approval` only
on a predicate match. **Judgment gates** are bounded Choice, Noul, or Score questions over
declared evidence paths; numeric thresholds do not belong in their instructions or criteria. At
runtime, version-pinned TypeSafe Jev answers the semantic questions, then deterministic code
validates the answers and maps confidence to a disposition with the policy's `act` and
`confirm` thresholds, which a reviewer sets when signing. Policies with a direct decision gate
let that Choice own outcome/confidence; the others must declare a composition threshold and use
their composition score for both. When no hard gate decides and no judgment decides, the
outcome is wait. Under the packaged default that includes Jev being unavailable; a customer
policy with judgment gates refuses to plan without Jev instead, and a policy of hard gates only
needs no Jev. Every plan records the policy hash and fired gates.

With no customer file, the packaged active default applies: hard gates expedite Critical or
High severity and any exploit activity, and Jev judges only whether broad tenant exposure
justifies expediting the rest. Its thresholds are packaged, not calibrated for the tenant. With
`DATABASE_URL` set, customer policies live in Postgres. Without it they live under
`<parent of MSX_STATE>/gates/`; for example, `MSX_STATE=/srv/msx/tenant_state.json` uses
`/srv/msx/gates/vuln-remediation.json`. A present malformed, mismatched, draft, or inactive
customer policy fails closed instead of falling back.

```bash
msx paths
msx gates show vuln-remediation
msx gates validate docs/examples/gates/vuln-remediation-strict.json
```

Replay runs in the portal: open the **Gates** page and replay a candidate policy on the
connected tenant. Replay re-decides the CVEs the tenant is exposed to under both the
candidate and the active policy, shows where their outcomes differ, and never activates the
candidate. The strict example asks the action Choice and four Nouls (exploit activity,
severity, exposure breadth and customer-facing systems), composes them with a weighted
threshold, and uses a hard `devices.count` predicate to force broad cohorts to wait.

The portal's **Gates** page shows origin, hash, version, status, provenance, every gate in
plain words, and replay. Every vulnerability-remediation plan record, wait and block included,
shows the policy hash, outcome, disposition, composition score, each hard and judgment gate's
result, the fired gates, and a path to Gates.
