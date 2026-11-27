"""Read-only Windows Autopilot provisioning-failure diagnosis.

The chassis follows the same gather -> reason -> receipts pattern as access
 diagnosis. Graph reads are validated into a typed event before deterministic
reasoning crosses the judgment seam.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from msx_agent import sources
from msx_agent.chassis.diagnosis import Diagnosis, Finding
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph.port import GraphPort

DeploymentState = Literal[
    "unknown",
    "success",
    "inProgress",
    "failure",
    "successWithTimeout",
    "notAttempted",
    "disabled",
    "successOnRetry",
]
EnrollmentState = Literal[
    "unknown",
    "enrolled",
    "pendingReset",
    "failed",
    "notContacted",
    "blocked",
]


class AutopilotEvent(BaseModel):
    """Learn-verified ``deviceManagementAutopilotEvent`` field subset."""

    id: str
    deviceId: str
    deviceSerialNumber: str
    managedDeviceName: str
    userPrincipalName: str
    windowsAutopilotDeploymentProfileDisplayName: str
    enrollmentState: EnrollmentState
    windows10EnrollmentCompletionPageConfigurationDisplayName: str
    deploymentState: DeploymentState
    deviceSetupStatus: DeploymentState
    accountSetupStatus: DeploymentState
    osVersion: str
    deploymentDuration: str
    deploymentTotalDuration: str
    deviceSetupDuration: str
    accountSetupDuration: str
    deploymentStartDateTime: datetime
    deploymentEndDateTime: datetime
    enrollmentStartDateTime: datetime
    deviceRegisteredDateTime: datetime
    eventDateTime: datetime
    enrollmentFailureDetails: str
    enrollmentType: str


class ProvisioningDiagnosis(Diagnosis):
    """Typed causal answer for one device's Autopilot deployment."""


class _Evidence(BaseModel):
    device_key: str
    event: AutopilotEvent | None
    event_call: ApiCall


_ERROR_CAUSES: dict[str, tuple[str, str, str]] = {
    "80070774": (
        "ODJ timeout: the device could not reach the on-premises domain controller "
        "during OOBE, or the Intune Connector domain did not match",
        sources.AUTOPILOT_TROUBLESHOOTING_FAQ,
        "Verify domain-controller reachability during OOBE and the Intune Connector "
        "domain configuration, then retry provisioning.",
    ),
    "800705b4": (
        "app-install timeout: the required app set exceeded the ESP timeout",
        sources.AUTOPILOT_TROUBLESHOOTING_FAQ,
        "Reduce the required app set or increase the ESP timeout, then retry provisioning.",
    ),
    "80180005": (
        "unsupported computer name or conflicting Autopilot profile assignments",
        sources.WINDOWS_ENROLLMENT_ERRORS,
        "Use a supported computer name and remove conflicting Autopilot profile "
        "assignments, then retry provisioning.",
    ),
    "80180022": (
        "Windows Home edition cannot complete this enrollment; Windows Pro or later is required",
        sources.WINDOWS_ENROLLMENT_ERRORS,
        "Install Windows Pro or later, then retry provisioning.",
    ),
}

_ERROR_CODE_TOKEN = re.compile(r"(?<![0-9A-Za-z])(?:0[xX])?[0-9A-Fa-f]+(?![0-9A-Za-z])")


def list_autopilot_events(client: GraphPort) -> list[AutopilotEvent]:
    """All Autopilot deployment events, newest first — the provisioning health table."""
    event_url = f"{sources.GRAPH}/beta/deviceManagement/autopilotEvents"
    response = client.get(event_url, purpose="Windows Autopilot deployment health")
    events = [AutopilotEvent.model_validate(item) for item in response["value"]]
    return sorted(events, key=lambda event: event.eventDateTime, reverse=True)


def diagnose_provisioning_failure(client: GraphPort, device_key: str) -> ProvisioningDiagnosis:
    return _reason(_gather(client, device_key))


def _gather(client: GraphPort, device_key: str) -> _Evidence:
    event_url = f"{sources.GRAPH}/beta/deviceManagement/autopilotEvents"
    response = client.get(event_url, purpose="Windows Autopilot deployment event diagnosis")
    events = [AutopilotEvent.model_validate(item) for item in response["value"]]
    wanted = device_key.casefold()
    matches = [
        event
        for event in events
        if wanted
        in {
            event.deviceId.casefold(),
            event.deviceSerialNumber.casefold(),
            event.managedDeviceName.casefold(),
        }
    ]
    event = max(matches, key=lambda item: item.eventDateTime) if matches else None
    return _Evidence(
        device_key=device_key,
        event=event,
        event_call=ApiCall(method="GET", url=event_url),
    )


def _event_receipt(event: AutopilotEvent, call: ApiCall, claim: str) -> Receipt:
    return Receipt(
        claim=claim,
        call=call,
        evidence={
            "deviceId": event.deviceId,
            "managedDeviceName": event.managedDeviceName,
            "enrollmentState": event.enrollmentState,
            "deploymentState": event.deploymentState,
            "deviceSetupStatus": event.deviceSetupStatus,
            "accountSetupStatus": event.accountSetupStatus,
            "enrollmentFailureDetails": event.enrollmentFailureDetails,
            "eventDateTime": event.eventDateTime.isoformat(),
        },
        source=sources.AUTOPILOT_EVENT_RESOURCE,
    )


def _failure_phase(event: AutopilotEvent) -> str:
    if event.deviceSetupStatus == "failure":
        return "ESP device setup phase"
    if event.accountSetupStatus == "failure":
        return "ESP account setup phase"
    return "Autopilot deployment phase"


def _normalize_error_code(code: str) -> str:
    normalized = code.casefold()
    if normalized.startswith("0x"):
        normalized = normalized[2:]
    return normalized.lstrip("0") or "0"


def _mapped_cause(details: str) -> tuple[str, str, str, str | None]:
    candidates = {
        _normalize_error_code(match.group()) for match in _ERROR_CODE_TOKEN.finditer(details)
    }
    for code, (cause, source, remediation) in _ERROR_CAUSES.items():
        if code in candidates:
            return cause, source, remediation, f"0x{code}"
    return (
        details or "Autopilot reported a failure without additional failure details",
        sources.AUTOPILOT_EVENT_RESOURCE,
        "Review the recorded Autopilot event and ESP profile, then retry provisioning.",
        None,
    )


def _reason(ev: _Evidence) -> ProvisioningDiagnosis:
    # === LLM JUDGMENT SEAM ===
    # A future judgment backend may replace these deterministic rules, but it
    # must consume the same typed evidence and return ProvisioningDiagnosis.
    question = f"Why did device {ev.device_key} fail Windows Autopilot?"
    event = ev.event
    if event is None:
        return ProvisioningDiagnosis(
            question=question,
            subject=ev.device_key,
            verdict=(
                f"No Autopilot deployment event found for {ev.device_key}: "
                "there is no Autopilot evidence in the tenant of a provisioning failure."
            ),
        )

    event_receipt = _event_receipt(
        event,
        ev.event_call,
        f"Autopilot deployment state for {event.managedDeviceName} is {event.deploymentState}",
    )

    if event.deploymentState == "success":
        return ProvisioningDiagnosis(
            question=question,
            subject=event.deviceId,
            verdict=(
                f"{event.managedDeviceName} completed Windows Autopilot successfully; "
                "no failed ESP phase is recorded."
            ),
            findings=[
                Finding(
                    kind="exonerated",
                    summary="Autopilot and both ESP phases completed successfully.",
                    receipts=[event_receipt],
                )
            ],
        )

    if event.deploymentState in {"successWithTimeout", "successOnRetry"}:
        return ProvisioningDiagnosis(
            question=question,
            subject=event.deviceId,
            verdict=(
                f"{event.managedDeviceName} did not end in failure: deployment state is "
                f"{event.deploymentState}. The deployment completed, but it was degraded."
            ),
            findings=[
                Finding(
                    kind="contributing",
                    summary=(
                        f"Deployment completed as {event.deploymentState} after "
                        f"{event.deploymentTotalDuration}."
                    ),
                    receipts=[event_receipt],
                )
            ],
            remediation="Review ESP duration and required applications before the next deployment.",
        )

    phase = _failure_phase(event)
    cause, cause_source, remediation, error_code = _mapped_cause(event.enrollmentFailureDetails)
    taxonomy_receipt = Receipt(
        claim=f"{error_code or 'Recorded failure detail'} maps to {cause}",
        call=ev.event_call,
        evidence={"enrollmentFailureDetails": event.enrollmentFailureDetails},
        source=cause_source,
    )
    findings = [
        Finding(
            kind="cause",
            summary=f"{phase} failed because of {cause}.",
            receipts=[event_receipt, taxonomy_receipt],
        ),
        Finding(
            kind="contributing",
            summary=(
                "The failure occurred under ESP profile "
                f"'{event.windows10EnrollmentCompletionPageConfigurationDisplayName}' "
                f"after {event.deviceSetupDuration} in device setup."
            ),
            receipts=[event_receipt],
        ),
    ]
    if event.accountSetupStatus == "notAttempted":
        findings.append(
            Finding(
                kind="exonerated",
                summary=(
                    "The ESP account setup phase was not attempted; it did not cause the failure."
                ),
                receipts=[event_receipt],
            )
        )

    return ProvisioningDiagnosis(
        question=question,
        subject=event.deviceId,
        verdict=f"{event.managedDeviceName} failed in the {phase}: {cause}.",
        findings=findings,
        remediation=remediation,
    )
