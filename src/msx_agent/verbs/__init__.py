from msx_agent.verbs.base import CompensatingAction, Mode, PlannedRequest, Verb, VerbResult
from msx_agent.verbs.intune_actions import (
    COMPLIANCE_RESCUE_VERBS,
    INTUNE_ACTION_VERBS,
    EndUserImpact,
    RebootDevice,
    SyncDevice,
    UpdateDefenderSignatures,
)
from msx_agent.verbs.remediation import REMEDIATION_VERBS
from msx_agent.verbs.vra import VERBS as VRA_VERBS
from msx_agent.verbs.vra import (
    CreateEntraGroup,
    CreateExpediteDeployment,
    IdentifyImpactedDevices,
    SetDeploymentAudience,
)

VERBS = {
    **VRA_VERBS,
    **INTUNE_ACTION_VERBS,
    **REMEDIATION_VERBS,
}

__all__ = [
    "VERBS",
    "VRA_VERBS",
    "COMPLIANCE_RESCUE_VERBS",
    "INTUNE_ACTION_VERBS",
    "CompensatingAction",
    "CreateEntraGroup",
    "CreateExpediteDeployment",
    "EndUserImpact",
    "IdentifyImpactedDevices",
    "Mode",
    "PlannedRequest",
    "RebootDevice",
    "SetDeploymentAudience",
    "SyncDevice",
    "UpdateDefenderSignatures",
    "Verb",
    "VerbResult",
]
