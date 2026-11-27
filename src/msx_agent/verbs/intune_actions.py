"""Shared deterministic Intune managed-device actions for governed scenarios."""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import BaseModel, Field

from msx_agent import sources
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort
from msx_agent.verbs.base import Mode, PlannedRequest, Verb, VerbResult


class EndUserImpact(BaseModel):
    """What the person at the device experiences, as Microsoft documents it.

    Never sent to Graph, and never a promise msx can't keep: rebootNow takes no
    request body, so msx controls no warning, deferral or deadline."""

    notice: str = Field(min_length=1)
    source: str = Field(min_length=1)


# rebootNow has no request body (sources.MANAGED_DEVICE_REBOOT). Intune's restart page
# says the restart "usually begins within 5 minutes", might show the signed-in user no
# warning, and waits for an offline device to reconnect (sources.INTUNE_RESTART_ACTION).
REBOOT_NOW_IMPACT = EndUserImpact(
    notice=(
        "Intune restarts the device, usually within 5 minutes of the request, and the "
        "signed-in user might not see a warning. msx can't offer a deferral or a "
        "deadline: Intune's restart action takes no options. An offline device restarts "
        "once it reconnects."
    ),
    source=sources.INTUNE_RESTART_ACTION,
)


def read_scope_tag_ids(client: GraphPort, device_id: str, *, purpose: str) -> set[str]:
    """The Intune role scope tags on one managed device.

    ``roleScopeTagIds`` is documented on the beta managedDevice only; the v1.0 resource
    doesn't have it (sources.MANAGED_DEVICE_GET_BETA vs sources.MANAGED_DEVICE_GET)."""
    url = (
        f"{sources.GRAPH}/beta/deviceManagement/managedDevices/{odata.segment(device_id)}"
        "?$select=roleScopeTagIds"
    )
    device = client.get(url, purpose=purpose)
    return {str(item) for item in device.get("roleScopeTagIds") or []}


class _ManagedDeviceAction(Verb):
    action: ClassVar[str]
    effect: ClassVar[str]
    source: ClassVar[str]

    def _impact(self) -> EndUserImpact | None:
        return None

    def run(
        self,
        client: GraphPort,
        *,
        mode: Mode = "dry_run",
        device_id: str,
        force_activation: bool = False,
        **params: Any,
    ) -> VerbResult:
        get_url = f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices/{odata.segment(device_id)}"
        device = client.get(get_url, purpose=f"prove whether {self.name} remains necessary")
        receipts = [
            Receipt(
                claim=f"Managed device {device_id} compliance state was read before {self.name}",
                call=ApiCall(method="GET", url=get_url),
                evidence={
                    "id": device.get("id"),
                    "deviceName": device.get("deviceName"),
                    "complianceState": device.get("complianceState"),
                    "lastSyncDateTime": device.get("lastSyncDateTime"),
                },
                source=sources.MANAGED_DEVICE_GET,
            )
        ]
        impact = self._impact()
        impact_output = impact.model_dump(mode="json") if impact else None
        already_compliant = device.get("complianceState") == "compliant"
        output: dict[str, Any] = {
            "device_id": device_id,
            "already_compliant": already_compliant,
            "forced_activation": force_activation,
        }
        if impact_output:
            output["end_user_impact"] = impact_output
        if already_compliant and not force_activation:
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=(
                    f"{device.get('deviceName', device_id)} is already compliant; no action sent"
                ),
                predicted_effect=(
                    "No change — current compliance already satisfies the target state"
                ),
                receipts=receipts,
                output=output,
            )

        action_url = f"{get_url}/{self.action}"
        request = PlannedRequest(method="POST", url=action_url, payload=None)
        if mode == "execute":
            client.post(action_url, None, purpose=self.effect)
            receipts.append(
                Receipt(
                    claim=f"Intune accepted {self.action} for managed device {device_id}",
                    call=ApiCall(method="POST", url=action_url),
                    evidence={"status": 204, "forced_activation": force_activation},
                    source=self.source,
                )
            )
        return VerbResult(
            verb=self.name,
            mode=mode,
            changed=mode == "execute",
            summary=(
                f"Would send {self.action} to {device.get('deviceName', device_id)}"
                if mode == "dry_run"
                else f"Sent {self.action} to {device.get('deviceName', device_id)}"
            ),
            predicted_effect=self.effect,
            planned_writes=[request],
            executed_writes=[request] if mode == "execute" else [],
            receipts=receipts,
            output=output,
        )


class SyncDevice(_ManagedDeviceAction):
    name = "sync_device"
    action = "syncDevice"
    effect = "Ask the managed device to check in and retrieve current Intune policy"
    source = sources.MANAGED_DEVICE_SYNC


class UpdateDefenderSignatures(_ManagedDeviceAction):
    name = "update_defender_signatures"
    action = "windowsDefenderUpdateSignatures"
    effect = "Ask the managed Windows device to update Microsoft Defender signatures"
    source = sources.MANAGED_DEVICE_DEFENDER_SIGNATURES


class RebootDevice(_ManagedDeviceAction):
    name = "reboot_device"
    action = "rebootNow"
    effect = "Reboot the managed device so pending compliance state can settle"
    source = sources.MANAGED_DEVICE_REBOOT

    def _impact(self) -> EndUserImpact:
        # What Intune does, whatever a plan's params say: a caller can't change it.
        return REBOOT_NOW_IMPACT


INTUNE_ACTION_VERBS: dict[str, Verb] = {
    verb.name: verb
    for verb in (
        SyncDevice(),
        RebootDevice(),
        UpdateDefenderSignatures(),
    )
}
COMPLIANCE_RESCUE_VERBS = INTUNE_ACTION_VERBS

__all__ = [
    "COMPLIANCE_RESCUE_VERBS",
    "INTUNE_ACTION_VERBS",
    "REBOOT_NOW_IMPACT",
    "EndUserImpact",
    "RebootDevice",
    "SyncDevice",
    "UpdateDefenderSignatures",
    "read_scope_tag_ids",
]
