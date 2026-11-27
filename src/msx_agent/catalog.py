"""Typed scenario catalog — the product's machine-readable trust anchor."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from msx_agent import sources

ScenarioKind = Literal["read", "write"]
ScenarioStatus = Literal["live", "planned"]
TrustLevel = Literal["read-only", "approve-each", "approve-class", "autonomous"]


class Scenario(BaseModel):
    """One operation the agent can perform or has explicitly planned."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    name: str = Field(min_length=1)
    kind: ScenarioKind
    status: ScenarioStatus
    summary: str = Field(min_length=1)
    surfaces: tuple[str, ...] = Field(min_length=1)
    grounding: str = Field(min_length=1)
    trust: TrustLevel
    trust_fixed: bool = False


_CATALOG_CHECKLIST = "docs/design-language.md — Checklist for every new scenario"

CATALOG: list[Scenario] = [
    Scenario(
        id="access-diagnosis",
        name="Access diagnosis",
        kind="read",
        status="live",
        summary="Explains why a user is blocked and shows the evidence behind each cause.",
        surfaces=(
            "Entra sign-in logs and Conditional Access",
            "Intune managed devices",
            "Entra risky users",
            "Microsoft 365 license details",
        ),
        grounding="; ".join(
            (
                sources.SIGNIN_LIST,
                sources.MANAGED_DEVICE_GET,
                sources.RISKY_USERS_LIST,
                sources.LICENSE_DETAILS_LIST,
            )
        ),
        trust="read-only",
    ),
    Scenario(
        id="compliance-rescue",
        name="Compliance rescue",
        kind="write",
        status="live",
        summary=(
            "Turns a proven access/compliance cause into a governed action and verifies recovery."
        ),
        surfaces=(
            "Entra sign-in logs and Conditional Access",
            "Intune managed devices and remote actions",
        ),
        grounding="; ".join((sources.SIGNIN_LIST, sources.MANAGED_DEVICE_SYNC)),
        trust="approve-each",
        trust_fixed=True,
    ),
    Scenario(
        id="vuln-remediation",
        name="Vulnerability remediation",
        kind="write",
        status="live",
        summary="Builds and governs an expedited Windows quality-update remediation plan.",
        surfaces=(
            "Defender for Endpoint vulnerabilities and machines",
            "Entra security groups",
            "Intune Windows quality update profiles",
        ),
        grounding="; ".join(
            (
                sources.MDE_VULN_BY_ID,
                sources.MDE_MACHINES_BY_VULN,
                sources.GROUP_POST,
                sources.WQUP_CREATE,
            )
        ),
        trust="approve-each",
        # Its plans force a restart, and a scoped grant can never cover them (no subject
        # device to read a scope tag from), so no standing grant may approve one.
        trust_fixed=True,
    ),
    Scenario(
        id="deployment-tracking",
        name="Deployment tracking",
        kind="read",
        status="planned",
        summary="Tracks update deployment progress and explains failed device states.",
        surfaces=(
            "Intune report export",
            "Defender for Endpoint machine health",
            "Intune managed devices",
        ),
        grounding="; ".join(
            (sources.INTUNE_REPORT_EXPORT, sources.MDE_MACHINE, sources.MANAGED_DEVICE_GET)
        ),
        trust="read-only",
    ),
    Scenario(
        id="patch-rollback",
        name="Patch rollback guard",
        kind="write",
        status="planned",
        summary=(
            "Turns a slow or regressing update rollout into a governed pause, rollback, "
            "or gentler reboot-deadline plan."
        ),
        surfaces=(
            "Intune Windows update for Business configurations",
            "Intune managed-device sync",
            "Intune deployment status reports",
        ),
        grounding="; ".join(
            (
                sources.WUFB_CONFIGURATION_UPDATE,
                sources.MANAGED_DEVICE_SYNC,
                sources.INTUNE_REPORT_EXPORT,
            )
        ),
        trust="approve-each",
    ),
    Scenario(
        id="provisioning-diagnosis",
        name="Provisioning diagnosis",
        kind="read",
        status="live",
        summary="Explains why a Windows Autopilot provisioning attempt failed.",
        surfaces=("Intune Windows Autopilot deployment events",),
        grounding="; ".join(
            (sources.AUTOPILOT_EVENT_RESOURCE, sources.AUTOPILOT_TROUBLESHOOTING_FAQ)
        ),
        trust="read-only",
    ),
    Scenario(
        id="expiry-watchdog",
        name="Expiry watchdog",
        kind="read",
        status="live",
        summary="Warns when Apple enrollment certificates and tokens need renewal.",
        surfaces=("Intune Apple enrollment certificates and tokens",),
        grounding="; ".join(
            (
                sources.APPLE_PUSH_NOTIFICATION_CERTIFICATE,
                sources.VPP_TOKEN,
                sources.DEP_ONBOARDING_SETTING,
            )
        ),
        trust="read-only",
    ),
    Scenario(
        id="fleet-posture-brief",
        name="Fleet posture brief",
        kind="read",
        status="live",
        summary="Summarizes fleet drift, exposure, software, and access changes.",
        surfaces=("Intune", "Defender for Endpoint", "Entra sign-in logs"),
        grounding="; ".join(
            (
                sources.MANAGED_DEVICE_GET,
                sources.MDE_VULNS,
                sources.MDE_SOFTWARE_INVENTORY,
                sources.SIGNIN_LIST,
            )
        ),
        trust="read-only",
    ),
    Scenario(
        id="leaver-assurance",
        name="Leaver assurance",
        kind="read",
        status="live",
        summary="Verifies that an offboarded user's access was actually removed.",
        surfaces=("Entra users, memberships, applications, and sign-in logs", "Intune"),
        grounding="; ".join(
            (
                sources.USER_RESOURCE,
                sources.USER_MEMBER_OF_LIST,
                sources.USER_APP_ROLE_ASSIGNMENTS_LIST,
                sources.SIGNIN_LIST,
            )
        ),
        trust="read-only",
    ),
    Scenario(
        id="remediation-dispatch",
        name="Remediation dispatch",
        kind="write",
        status="live",
        summary=(
            "Runs the curated fix pack the operator names, or Jev maps from the symptom, "
            "through the governed plan lifecycle. Execution ends when Intune accepts the "
            "run; verification reads the run state the device reports."
        ),
        surfaces=(
            "Intune deviceHealthScripts and on-demand Remediations",
            "Intune managed-device run states",
            "Scheduled runs under bounded standing grants",
        ),
        grounding="; ".join(
            (
                sources.DEVICE_HEALTH_SCRIPT_CREATE,
                sources.ON_DEMAND_PROACTIVE_REMEDIATION,
                sources.DEVICE_HEALTH_SCRIPT_RUN_STATES,
            )
        ),
        trust="approve-each",
    ),
    Scenario(
        id="patch-intelligence",
        name="Patch exposure brief",
        kind="read",
        status="live",
        summary="Explains patch exposure and urgency without replacing a patch catalog.",
        surfaces=("Defender for Endpoint vulnerability inventory", "Intune"),
        grounding="; ".join((sources.MDE_VULNS, sources.MDE_RECOMMENDATIONS)),
        trust="read-only",
    ),
]


def scenario_requires_approve_each(scenario_id: str) -> bool:
    """Return whether a scenario is permanently pinned to approve-each."""

    return any(
        scenario.id == scenario_id and scenario.trust == "approve-each" and scenario.trust_fixed
        for scenario in CATALOG
    )


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


_SCENARIO_GATES_DOC = """## Customer-owned scenario gates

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
"""


def render_scenarios_md(scenarios: Sequence[Scenario] | None = None) -> str:
    """Render the committed human-readable catalog from the typed registry."""

    scenarios = CATALOG if scenarios is None else scenarios
    lines = [
        "# Scenario catalog",
        "",
        "What this operations agent can do, stated plainly. `live` scenarios are shipped;",
        "`planned` scenarios are promises only after their grounding and tests land.",
        "",
        "| Scenario | Kind | Status | Trust | Surfaces | Grounding |",
        "|---|---|---|---|---|---|",
    ]
    for scenario in scenarios:
        lines.append(
            "| "
            + " | ".join(
                [
                    f"**{_cell(scenario.name)}** (`{scenario.id}`)<br>{_cell(scenario.summary)}",
                    scenario.kind,
                    scenario.status,
                    scenario.trust,
                    _cell(", ".join(scenario.surfaces)),
                    _cell(scenario.grounding),
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n\n" + _SCENARIO_GATES_DOC
