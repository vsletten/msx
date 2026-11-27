"""Agent-assisted root cause analysis — the troubleshooting experience.

The support-deflection thesis made runnable: customers wait weeks in support
queues for failures they could resolve in under an hour with the right
cross-silo read. This module is the diagnosis chassis aimed at a failed update
deployment, running differential diagnosis over what the update shares with the
device's other channels:

  gather:  the failing report row (hex error) × Intune managedDevice freshness
           × MDE machine health — three silos, one device — judged against the
           tenant's own check-in threshold.
  reason:  probe the failing capability's SHARED dependencies via its healthy
           siblings; what's shared-and-healthy is exonerated; the fault
           isolates to the leaf only the failing capability uses.
           === LLM JUDGMENT SEAM === (deterministic rules today; an LLM
           replaces _reason under the same typed-output contract.)

Read-only. Mitigations are documented recommendations with citations, not
writes (mitigation verbs need their own §9 pass).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from msx_agent import sources
from msx_agent.chassis.checkin import CheckinThreshold, checkin_threshold_days
from msx_agent.chassis.diagnosis import Diagnosis, Finding
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort
from msx_agent.monitor.rollout import DeviceRow

# The Windows Update errors msx has a runbook for, each as Learn's "Common Windows
# Update errors" page states it (sources.WU_COMMON_ERRORS, the code's own heading).
# 0x80072EE2 is the one the network-path differential below can test: Learn's
# mitigation is that the device must reach its update source.
WU_ERROR_KB: dict[str, dict[str, str]] = {
    "0x80072EE2": {
        "name": "WININET_E_TIMEOUT",
        "description": (
            "the Windows Update Agent couldn't scan for updates because it couldn't "
            "connect to Windows Update, Configuration Manager or WSUS"
        ),
        "mitigation": (
            "Check with the network team that the device can reach its update source "
            "(Windows Update, WSUS, Configuration Manager or Intune) through any proxy "
            "and firewall. For Microsoft's public update servers, Learn lists these "
            "endpoints: windowsupdate.microsoft.com, *.windowsupdate.microsoft.com, "
            "update.microsoft.com, *.update.microsoft.com, windowsupdate.com, "
            "*.windowsupdate.com, download.windowsupdate.com, *.download.windowsupdate.com, "
            "download.microsoft.com, wustat.windows.com, *.wustat.windows.com and "
            "ntservicepack.microsoft.com."
        ),
    },
}


Clock = Callable[[], datetime]


def _wall_clock() -> datetime:
    return datetime.now(UTC)


class _RcaEvidence(BaseModel):
    row: DeviceRow
    # How the failing row reached msx: msx doesn't read Intune's report export yet,
    # so the caller supplies the row and this names the request that carried it.
    row_call: ApiCall
    managed_device: dict[str, Any] | None
    managed_device_call: ApiCall
    machine: dict[str, Any] | None
    machine_call: ApiCall
    # How long this tenant lets a device go without checking in; a channel silent
    # longer than that isn't vouching for anything. None when the tenant names none.
    checkin: CheckinThreshold | None
    # The time freshness is judged against: now, so a device silent for months
    # is offline.
    now: datetime = Field(default_factory=lambda: datetime.now(UTC))


def diagnose_update_failure(
    client: GraphPort, row: DeviceRow, *, received: ApiCall, clock: Clock = _wall_clock
) -> Diagnosis:
    """Diagnose a failed report row; ``received`` is the request that brought the row."""
    return _reason(_gather(client, row, received=received, clock=clock))


def _normalise_hex(code: str | None) -> str | None:
    """'0x80072ee2' and '0X80072EE2' are one code: the KB keys are '0x' + upper hex."""
    if not code:
        return None
    text = code.strip()
    if text[:2].lower() == "0x":
        return "0x" + text[2:].upper()
    return text


def _gather(
    client: GraphPort, row: DeviceRow, *, received: ApiCall, clock: Clock = _wall_clock
) -> _RcaEvidence:
    device_url = (
        f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices"
        f"?$filter=azureADDeviceId eq '{odata.literal(row.aad_device_id)}'"
    )
    matches = client.get(device_url, purpose="Intune management-channel health")
    managed = matches["value"][0] if matches["value"] else None

    # The machine by its Entra device ID, in one call: GET /api/machines takes
    # $filter on aadDeviceId (sources.MDE_MACHINES_LIST).
    machine_url = (
        f"{sources.MDE_API}/api/machines"
        f"?$filter=aadDeviceId eq '{odata.literal(row.aad_device_id)}'"
    )
    machines = client.get(machine_url, purpose="Defender telemetry-channel health")["value"]
    try:
        checkin: CheckinThreshold | None = checkin_threshold_days(client)
    except ValueError:
        checkin = None  # the tenant names no threshold: freshness can't be judged

    return _RcaEvidence(
        row=row,
        row_call=received,
        managed_device=managed,
        managed_device_call=ApiCall(method="GET", url=device_url),
        machine=machines[0] if machines else None,
        machine_call=ApiCall(method="GET", url=machine_url),
        checkin=checkin,
        now=clock(),
    )


_FRACTION_RE = re.compile(r"\.(\d{6})\d+")


def _parse_stamp(stamp: str | None) -> datetime | None:
    """Lenient ISO parse: Graph/MDE stamps carry 7-digit fractions ('.4188162Z')
    which fromisoformat rejects — truncate to microseconds first."""
    if not stamp:
        return None
    text = _FRACTION_RE.sub(r".\1", stamp.replace("Z", "+00:00"))
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _fresh(ev: _RcaEvidence, stamp: str | None) -> bool | None:
    """Within the tenant's check-in threshold; None when either side is unknown."""
    if ev.checkin is None:
        return None
    stale = ev.checkin.stale(ev.now, _parse_stamp(stamp))
    return None if stale is None else not stale


def _reason(ev: _RcaEvidence) -> Diagnosis:
    # === LLM JUDGMENT SEAM ===
    # Deterministic differential diagnosis over the dependency map today; an
    # LLM judgment layer replaces this body and must return the same typed
    # Diagnosis, receipts drawn only from the gathered evidence.
    row = ev.row
    question = f"Why did the expedited update fail on {row.device_name}?"
    code = _normalise_hex(row.hex_error_code)
    kb = WU_ERROR_KB.get(code or "")

    failure_receipt = Receipt(
        claim=(
            f"The report row msx was given says {row.device_name} reports client state "
            f"'{row.client_state}' ({row.client_substate}) with hex error "
            f"{row.hex_error_code}"
        ),
        call=ev.row_call,
        evidence=row.model_dump(mode="json"),
        source=sources.QUALITY_UPDATE_REPORT_COLUMNS,
    )

    # Channel health: facts about the device whatever its error code. None means
    # msx can't tell (the tenant names no check-in threshold, or no timestamp).
    intune_fresh = (
        _fresh(ev, ev.managed_device.get("lastSyncDateTime"))
        if ev.managed_device is not None
        else False
    )
    defender_fresh = (
        _fresh(ev, ev.machine.get("lastSeen"))
        if ev.machine is not None and ev.machine.get("healthStatus") == "Active"
        else False
    )
    channel_findings: list[Finding] = []
    if intune_fresh and ev.checkin is not None:
        channel_findings.append(
            Finding(
                kind="exonerated",
                summary=(
                    "Device online + Intune management channel healthy (and the Entra "
                    "device identity under it) — recent Intune sync rules out an "
                    "offline device, enrollment, or identity failure."
                ),
                receipts=[
                    Receipt(
                        claim=(
                            f"Intune lastSyncDateTime {ev.managed_device['lastSyncDateTime']} "
                            f"is within this tenant's {ev.checkin.days}-day check-in threshold"
                        ),
                        call=ev.managed_device_call,
                        evidence={
                            "lastSyncDateTime": ev.managed_device["lastSyncDateTime"],
                            "complianceState": ev.managed_device.get("complianceState"),
                        },
                        source=sources.MANAGED_DEVICE_GET,
                    ),
                    ev.checkin.receipt,
                ],
            )
        )
    if defender_fresh and ev.checkin is not None:
        channel_findings.append(
            Finding(
                kind="exonerated",
                summary=(
                    "Defender telemetry channel healthy — the device is reaching "
                    "Defender cloud endpoints, so general network egress works."
                ),
                receipts=[
                    Receipt(
                        claim=(
                            f"MDE machine healthStatus={ev.machine['healthStatus']}, "
                            f"lastSeen {ev.machine['lastSeen']}, within this tenant's "
                            f"{ev.checkin.days}-day check-in threshold"
                        ),
                        call=ev.machine_call,
                        evidence={
                            "id": ev.machine.get("id"),
                            "healthStatus": ev.machine["healthStatus"],
                            "lastSeen": ev.machine["lastSeen"],
                        },
                        source=sources.MDE_MACHINE,
                    ),
                    ev.checkin.receipt,
                ],
            )
        )

    if kb is None:
        # Only codes msx has a runbook for get one; anything else is said plainly,
        # with where to look it up.
        if code:
            lookup = f"{sources.WU_COMMON_ERRORS}#{code.lower()}"
            summary = (
                f"msx has no runbook for {code}. Look it up in Learn's Common Windows "
                f"Update errors: {lookup}"
            )
            verdict = f"{row.device_name} failed with {code}; msx has no runbook for that code."
        else:
            summary = (
                "The report row carries no error code, so msx has no runbook to apply. "
                f"Learn's Common Windows Update errors: {sources.WU_COMMON_ERRORS}"
            )
            verdict = f"{row.device_name} failed without an error code; msx has no runbook."
        return Diagnosis(
            question=question,
            subject=row.device_name,
            verdict=verdict,
            findings=[
                Finding(kind="cause", summary=summary, receipts=[failure_receipt]),
                *channel_findings,
            ],
        )

    kb_receipt = Receipt(
        claim=f"{code} = {kb['name']}: {kb['description']}",
        call=ApiCall(method="GET", url=f"{sources.WU_COMMON_ERRORS}#{(code or '').lower()}"),
        evidence={"error": row.hex_error_code, "name": kb["name"]},
        source=sources.WU_COMMON_ERRORS,
    )
    findings: list[Finding] = list(channel_findings)

    if intune_fresh is True and defender_fresh is True:
        cause_summary = (
            f"Selective egress failure: {row.device_name} times out reaching the "
            "Windows Update endpoints while Intune and Defender channels stay "
            "healthy — the shared dependencies (device online, identity, general "
            "egress) are exonerated, isolating the fault to the WU-specific "
            "network path (proxy/firewall filtering of WU endpoints)."
        )
        verdict = (
            f"The expedited update failed on {row.device_name} because the device "
            f"cannot reach Windows Update ({code} {kb['name']}) while "
            "remaining healthy in Intune and Defender — the device is online and "
            "its identity works, so this is selective proxy/firewall filtering of "
            "the Windows Update endpoints, not an offline or broken device."
        )
    elif intune_fresh is False or defender_fresh is False:
        cause_summary = (
            f"{row.device_name} cannot reach Windows Update ({code}) "
            "and one or more management channels are also stale — suspect the "
            "device is offline or has a broader connectivity problem."
        )
        verdict = cause_summary
    else:
        cause_summary = (
            f"{row.device_name} cannot reach its update source ({code} {kb['name']}). "
            "msx can't tell whether its Intune and Defender channels are healthy: "
            + (
                "this tenant names no check-in threshold to judge them by."
                if ev.checkin is None
                else "a channel reported no time it was last seen."
            )
        )
        verdict = cause_summary

    findings.insert(
        0,
        Finding(
            kind="cause",
            summary=cause_summary,
            receipts=[failure_receipt, kb_receipt],
        ),
    )

    remediation = (
        f"Per the documented mitigation for {code}: {kb['mitigation']} "
        "Once network access is confirmed, re-poll the deployment — the device "
        "retries automatically. (Self-help note: this is the class of issue that "
        "waits weeks in a support queue and resolves in under an hour with the "
        f"right cross-silo read.) See {sources.WU_COMMON_ERRORS}"
    )
    return Diagnosis(
        question=question,
        subject=row.device_name,
        verdict=verdict,
        findings=findings,
        remediation=remediation,
    )
