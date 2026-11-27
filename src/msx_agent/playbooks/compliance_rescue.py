"""Compliance rescue playbook: causal diagnosis to governed action to green proof."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal, cast

from pydantic import BaseModel

from msx_agent import sources
from msx_agent.chassis.diagnosis import Diagnosis, signin_list_url
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort, batched_pages
from msx_agent.plan.artifact import PlanArtifact, PlanStatus, PlanStep, VerificationCheck
from msx_agent.plan.runner import execute, probe_idempotency, run_dry_run
from msx_agent.playbooks.vra_expedite import resolve_release
from msx_agent.verbs.intune_actions import REBOOT_NOW_IMPACT
from msx_agent.verbs.vra import FORCED_REBOOT_DAYS, forced_reboot_days

ComplianceCause = Literal[
    "pending_reboot",
    "stale_check_in",
    "av_signature_age",
    "patch_age",
    "device_noncompliant",
]


class ComplianceRescueDecision(BaseModel):
    cause: ComplianceCause
    rationale: str


# Least-disruptive action first. design-language.md §1: nothing that impinges on a
# person enforces without prior notice, a deferral budget and a deadline, and
# rebootNow offers none of them (verbs.intune_actions.REBOOT_NOW_IMPACT);
# write-scenarios-recon.md rates syncDevice "harmless, idempotent" and rebootNow
# "disruptive". So among proven causes: a sync, then a signature update (each
# followed by a sync), then a restart, then the expedite, which installs an update
# and forces its own restart. device_noncompliant is the unnarrowed cause the
# diagnosis always reports beside a narrower one, so it decides only when no
# narrower cause is proven.
_LEAST_DISRUPTIVE_FIRST: tuple[ComplianceCause, ...] = (
    "stale_check_in",
    "av_signature_age",
    "pending_reboot",
    "patch_age",
    "device_noncompliant",
)


def decide(diagnosis: Diagnosis) -> ComplianceRescueDecision:
    """Map only receipt-bearing diagnosis codes to deterministic action policy."""
    codes = {finding.code for finding in diagnosis.findings if finding.code}
    selected = next((cause for cause in _LEAST_DISRUPTIVE_FIRST if cause in codes), None)
    if selected is None:
        raise ValueError("diagnosis contains no proven compliance-rescue cause")
    cause = cast(ComplianceCause, selected)
    rationale = {
        "pending_reboot": "A pending reboot blocks compliance settlement; restart, then sync.",
        "stale_check_in": (
            "The Intune evaluation is stale; request a policy sync before escalation."
        ),
        "av_signature_age": "Defender signatures are stale; update signatures, then sync policy.",
        "patch_age": "The device is outside the approved patch-age bound; use the expedite chain.",
        "device_noncompliant": (
            "Noncompliance is proven but not narrowed; begin with the least-disruptive sync."
        ),
    }[cause]
    return ComplianceRescueDecision(cause=cause, rationale=rationale)


def build_plan(
    diagnosis: Diagnosis,
    *,
    quality_update_release: str | None = None,
    days_until_forced_reboot: int | None = None,
    client: GraphPort | None = None,
) -> PlanArtifact:
    """The rescue plan for the diagnosis's proven cause.

    A patch-age rescue expedites ``quality_update_release``, or by default the newest
    expeditable release in ``client``'s tenant catalog, forcing a required restart after
    ``days_until_forced_reboot``, the operator's choice within Intune's range."""
    if not diagnosis.subject_device_id:
        raise ValueError("compliance rescue requires a diagnosis with one managed device")
    if days_until_forced_reboot is not None:
        forced_reboot_days(days_until_forced_reboot)
    decision = decide(diagnosis)
    device_id = diagnosis.subject_device_id
    device_name = diagnosis.subject_device_name or device_id
    steps: list[PlanStep]

    sync = PlanStep(
        verb="sync_device",
        params={"device_id": device_id},
        expected_effect=f"{device_name} checks in and refreshes its Intune compliance state",
    )
    if decision.cause == "pending_reboot":
        steps = [
            PlanStep(
                verb="reboot_device",
                params={
                    "device_id": device_id,
                    "end_user_impact": REBOOT_NOW_IMPACT.model_dump(mode="json"),
                },
                expected_effect=(
                    f"Intune restarts {device_name}, usually within 5 minutes; the signed-in "
                    "user might not see a warning"
                ),
                approval_required=True,
            ),
            sync,
        ]
    elif decision.cause == "av_signature_age":
        steps = [
            PlanStep(
                verb="update_defender_signatures",
                params={"device_id": device_id},
                expected_effect=f"{device_name} requests current Defender signatures",
            ),
            sync,
        ]
    elif decision.cause == "patch_age":
        aad_device_id = diagnosis.subject_aad_device_id
        if not aad_device_id:
            raise ValueError("patch-age rescue requires the Entra device id from sign-in evidence")
        reboot_days = forced_reboot_days(days_until_forced_reboot)
        if client is not None:
            release = resolve_release(client, quality_update_release)
        elif quality_update_release is not None:
            release = quality_update_release
        else:
            raise ValueError(
                "patch-age rescue needs the tenant's expeditable quality updates to choose a "
                "release"
            )
        steps = [
            PlanStep(
                verb="create_entra_group",
                params={
                    "display_name": f"MSX compliance rescue {device_name}",
                    "mail_nickname": rescue_mail_nickname(device_id),
                    "description": f"Patch-age compliance rescue for {diagnosis.subject}.",
                    "member_device_ids": [aad_device_id],
                },
                expected_effect="A one-device Entra security group exists for the rescue",
            ),
            PlanStep(
                verb="create_expedited_deployment",
                params={
                    "display_name": f"MSX compliance rescue ({release})",
                    "quality_update_release": release,
                    "days_until_forced_reboot": reboot_days,
                    "description": f"Governed patch-age rescue for {diagnosis.subject}.",
                },
                expected_effect=f"Expedite profile for {release} exists",
            ),
            PlanStep(
                verb="set_deployment_audience",
                params={"profile_id": "$ref:profile_id", "group_ids": ["$ref:group_id"]},
                expected_effect="Expedite profile targets only the rescue device group",
            ),
            sync,
        ]
    else:
        steps = [sync]

    receipts = [receipt for finding in diagnosis.findings for receipt in finding.receipts]
    return PlanArtifact(
        scenario_id="compliance-rescue",
        subject_device_id=device_id,
        trigger=f"Access diagnosis: {diagnosis.subject}",
        decision="rescue",
        rationale=decision.rationale,
        receipts=receipts,
        steps=steps,
    )


# create_entra_group finds an existing group by mailNickname, so the nickname must name
# one device: the whole managed device id, never a prefix another device can share.
# A group's mailNickname is at most 64 characters of ASCII 0-127 without
# @ ( ) \ [ ] " ; : < > , or space (sources.GROUP_RESOURCE).
_MAIL_NICKNAME_MAX = 64
_MAIL_NICKNAME_FORBIDDEN = frozenset('@()\\[]";:<>, ')


def rescue_mail_nickname(device_id: str) -> str:
    """The rescue group's mailNickname for one managed device."""
    nickname = f"msx-rescue-{device_id}"
    if (
        len(nickname) > _MAIL_NICKNAME_MAX
        or not nickname.isascii()
        or _MAIL_NICKNAME_FORBIDDEN.intersection(nickname)
    ):
        raise ValueError(
            f"managed device id {device_id!r} can't name a rescue group: a group's "
            'mailNickname is at most 64 ASCII characters without @()\\[]";:<>, or spaces'
        )
    return nickname


# The block compliance rescue answers: Conditional Access error 53000, DeviceNotCompliant
# (sources.CA_ERROR_CODES), the only failure chassis.diagnosis reports as a
# device_noncompliant cause.
_DEVICE_NOT_COMPLIANT = 53000


def verify(client: GraphPort, plan: PlanArtifact) -> list[VerificationCheck]:
    """One re-read of compliance and of the sign-ins since the rescue ran.

    Each check passes, fails or waits. It waits while the evidence that decides it
    doesn't exist yet: Intune hasn't re-evaluated the device since the rescue, or the
    user hasn't signed in since. A waiting plan stays executed, to verify again; only
    evidence that the rescue didn't work fails it."""
    device_id = plan.subject_device_id
    if not device_id:
        raise RuntimeError("compliance rescue plan has no persisted managed device id")
    upn = plan.trigger.removeprefix("Access diagnosis: ")
    device_url = f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices/{odata.segment(device_id)}"
    # The log answers by object id far faster than by UPN (see chassis.diagnosis).
    user_url = f"{sources.GRAPH}/v1.0/users/{odata.segment(upn)}?$select=id"
    user_id = client.get(user_url, purpose="object id the sign-in log is filtered by")["id"]
    # The sign-in log keeps the failure that brought the user here, so only sign-ins
    # after the rescue ran can show it worked.
    since = _executed_at(plan)
    signin_url = signin_list_url(since, datetime.now(UTC), f"userId eq '{odata.literal(user_id)}'")

    device = client.get(device_url, purpose="compliance rescue verification")
    signins = {
        "value": [
            row
            for page in batched_pages(
                client, signin_url, "sign-in verification since the rescue ran"
            )
            for row in page["value"]
        ]
    }
    judged = [item for item in signins["value"] if _signed_in_at(item) >= since]

    device_name = device.get("deviceName") or device_id
    state = device.get("complianceState")
    # lastSyncDateTime: "the date and time that the device last completed a successful
    # sync with Intune" (sources.MANAGED_DEVICE_GET); compliance is evaluated at a sync.
    synced = _parse(device.get("lastSyncDateTime"))
    re_evaluated = synced is not None and synced >= since
    if state == "compliant":
        compliance_description = "Managed device compliance is green after rescue"
        compliance_passed, compliance_pending = True, False
    elif not re_evaluated:
        compliance_description = (
            f"Not verified yet: {device_name} hasn't checked in with Intune since the rescue "
            f"ran at {since.isoformat()} (last check-in "
            f"{synced.isoformat() if synced else 'not recorded'}); verify again after it does"
        )
        compliance_passed, compliance_pending = False, True
    else:
        compliance_description = (
            f"{device_name} checked in with Intune at {synced.isoformat()}, after the rescue, "
            f"and is still '{state}'"
        )
        compliance_passed, compliance_pending = False, False

    newest = max(judged, key=_signed_in_at, default=None)
    signin_passed, signin_pending = False, True
    if newest is None:
        signin_description = (
            f"Not verified yet: {upn} hasn't signed in since the rescue ran at "
            f"{since.isoformat()}; verify again after they sign in"
        )
    else:
        at = _signed_in_at(newest)
        code = newest["status"]["errorCode"]
        if code == 0:
            signin_description = f"{upn}'s newest sign-in since the rescue ran succeeded"
            signin_passed, signin_pending = True, False
        elif code == _DEVICE_NOT_COMPLIANT and synced is not None and re_evaluated and at >= synced:
            signin_description = (
                f"{upn} signed in at {at.isoformat()}, after the device's check-in at "
                f"{synced.isoformat()}, and was still blocked as noncompliant (error {code})"
            )
            signin_pending = False
        elif code == _DEVICE_NOT_COMPLIANT:
            signin_description = (
                f"Not verified yet: {upn}'s sign-in at {at.isoformat()} came before Intune "
                "re-evaluated the device; verify again after their next sign-in"
            )
        else:
            signin_description = (
                f"Not verified yet: {upn}'s newest sign-in since the rescue failed with error "
                f"{code}, not the device-compliance block this rescue addresses; diagnose it "
                "separately and verify again after their next sign-in"
            )

    checks = [
        VerificationCheck(
            description=compliance_description,
            passed=compliance_passed,
            pending=compliance_pending,
            receipts=[
                Receipt(
                    claim="Compliance re-read at verification",
                    call=ApiCall(method="GET", url=device_url),
                    evidence={
                        "id": device.get("id"),
                        "deviceName": device.get("deviceName"),
                        "complianceState": state,
                        "lastSyncDateTime": device.get("lastSyncDateTime"),
                    },
                    source=sources.MANAGED_DEVICE_GET,
                )
            ],
        ),
        VerificationCheck(
            description=signin_description,
            passed=signin_passed,
            pending=signin_pending,
            receipts=[
                Receipt(
                    claim=f"Sign-ins since the rescue ran at {since.isoformat()}",
                    call=ApiCall(method="GET", url=signin_url),
                    evidence=[
                        {
                            "createdDateTime": item["createdDateTime"],
                            "conditionalAccessStatus": item["conditionalAccessStatus"],
                            "status": item["status"],
                        }
                        for item in judged
                    ],
                    source=sources.SIGNIN_LIST,
                )
            ],
        ),
    ]
    plan.record_verification(checks)
    return checks


def _executed_at(plan: PlanArtifact) -> datetime:
    """When the plan's execution finished: the sign-ins after it judge the rescue."""
    executed = [t.at for t in plan.transitions if t.to_status is PlanStatus.EXECUTED]
    if not executed:
        raise RuntimeError("compliance rescue verification needs an executed plan")
    at = executed[-1]
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def _signed_in_at(item: dict[str, Any]) -> datetime:
    at = _parse(item["createdDateTime"])
    assert at is not None  # a sign-in always has a createdDateTime
    return at


def _parse(value: Any) -> datetime | None:
    if not value:
        return None
    at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


__all__ = [
    "FORCED_REBOOT_DAYS",
    "forced_reboot_days",
    "ComplianceRescueDecision",
    "build_plan",
    "decide",
    "execute",
    "probe_idempotency",
    "rescue_mail_nickname",
    "run_dry_run",
    "verify",
]
