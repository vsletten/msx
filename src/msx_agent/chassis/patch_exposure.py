"""Patch exposure brief: where is the tenant exposed, and is remediation closing it?"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from datetime import datetime as dt
from enum import StrEnum
from hashlib import sha256
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from msx_agent import sources
from msx_agent.chassis.cve_fix import CveFix, cve_fix, software, when
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.fleet.posture import NotificationMode
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort, get_each
from msx_agent.monitor.rollout import DeviceRow
from msx_agent.verbs.vra import list_machines  # one listing, not one GET per machine
from msx_agent.wording import plural

# Stale means three missed reports in a row, not one late one.
MISSED_REPORTS = 3
# Intune devices check in "about every 8 hours" (maintenance syncs):
# https://learn.microsoft.com/intune/device-configuration/troubleshoot-device-profiles
INTUNE_STALE_AFTER = timedelta(hours=8) * MISSED_REPORTS
# Defender's lastSeen is "the last received full device report. A device typically sends a
# full report every 24 hours": https://learn.microsoft.com/defender-endpoint/api/machine
DEFENDER_STALE_AFTER = timedelta(hours=24) * MISSED_REPORTS

PROFILES_URL = f"{sources.GRAPH}/beta/deviceManagement/windowsQualityUpdateProfiles"
# Assignment targets: a group, a group excluded, or Intune's All devices virtual group:
# https://learn.microsoft.com/graph/api/resources/intune-shared-groupassignmenttarget?view=graph-rest-beta
# https://learn.microsoft.com/graph/api/resources/intune-shared-exclusiongroupassignmenttarget?view=graph-rest-beta
# https://learn.microsoft.com/graph/api/resources/intune-shared-alldevicesassignmenttarget?view=graph-rest-beta
GROUP_TARGET = "#microsoft.graph.groupAssignmentTarget"
EXCLUDED_GROUP_TARGET = "#microsoft.graph.exclusionGroupAssignmentTarget"
ALL_DEVICES_TARGET = "#microsoft.graph.allDevicesAssignmentTarget"
TRANSITIVE_MEMBERS = (
    "https://learn.microsoft.com/graph/api/group-list-transitivemembers?view=graph-rest-1.0"
)


class ExposureTargetKind(StrEnum):
    CVE = "cve"
    RECOMMENDATION = "recommendation"
    AUTO = "auto"


class UrgencyLevel(StrEnum):
    ACT_NOW = "ACT NOW"
    WATCH_FOR_DEFENDER_CLOSURE = "WATCH FOR DEFENDER CLOSURE"
    PLANNED_MONITOR = "PLANNED/MONITOR"


class PatchExposureTarget(BaseModel):
    kind: ExposureTargetKind
    target_id: str


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    productName: str
    recommendationName: str
    recommendationCategory: str
    remediationType: str
    status: str
    publicExploit: bool = False
    activeAlert: bool = False
    exposureImpact: float
    exposedMachinesCount: int = 0
    exposedCriticalDevices: int = 0
    recommendedVersion: str | None = None
    tags: list[str] = Field(default_factory=list)


class Vulnerability(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    severity: str
    cvssV3: float | None = None
    publicExploit: bool = False
    exploitVerified: bool = False
    exploitInKit: bool = False
    exposedMachines: int = 0
    activeAlert: bool = False
    description: str | None = None
    exposedCriticalDevices: int = 0


class MachineReference(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    computerDnsName: str
    osPlatform: str | None = None
    rbacGroupName: str | None = None


class Machine(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    computerDnsName: str
    # Null for a machine that isn't joined to Entra (Defender machine resource).
    aadDeviceId: str | None = None
    riskScore: str | None = None
    exposureLevel: str | None = None
    healthStatus: str | None = None
    lastSeen: str | None = None


class ManagedDevice(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    deviceName: str
    azureADDeviceId: str
    complianceState: str
    lastSyncDateTime: str
    isEncrypted: bool = False


class ExpediteCoverage(BaseModel):
    """An expedite policy whose release fixes the CVE, and the devices it reaches."""

    profile_id: str
    profile_name: str | None = None
    release: str
    # Entra device ids (deviceId) in its included groups, nested groups counted.
    device_ids: list[str] = Field(default_factory=list)
    # Entra device ids in its excluded groups: never reached, whatever includes them.
    excluded_device_ids: list[str] = Field(default_factory=list)
    # Assigned to All devices: every Intune-enrolled device.
    all_devices: bool = False

    def reaches(self, aad_id: str, *, enrolled: bool) -> bool:
        if aad_id in self.excluded_device_ids:
            return False
        return aad_id in self.device_ids or (self.all_devices and enrolled)


class PatchExposureCohorts(BaseModel):
    # Each device has one key in every cohort (PX-6): its Entra device id when Defender
    # gives one, else Defender's machine id. Only unmatched and stale hold machine ids.
    exposed: list[str] = Field(default_factory=list)
    targeted: list[str] = Field(default_factory=list)
    offering: list[str] = Field(default_factory=list)
    installing: list[str] = Field(default_factory=list)
    installed: list[str] = Field(default_factory=list)
    failed: list[str] = Field(default_factory=list)
    unmatched: list[str] = Field(default_factory=list)
    uncovered: list[str] = Field(default_factory=list)
    stale: list[str] = Field(default_factory=list)
    # Targeted devices whose deployment state the tenant's report didn't give us
    # (live mode reads no report rows yet): unknown, not stale.
    report_unavailable: list[str] = Field(default_factory=list)
    # Exposed devices on which Defender names no fixing KB for the CVE: no Windows quality
    # update fixes it there, so an expedite neither covers them nor leaves them uncovered.
    # Updating the software Defender names does (CveFix.unfixed_products).
    no_fixing_kb: list[str] = Field(default_factory=list)

    @property
    def all_ids(self) -> set[str]:
        """Every exposed device Defender lists, matched to Intune or not."""
        return set(self.exposed) | set(self.unmatched)


class PatchExposureDelta(BaseModel):
    run_id: str
    prior_run_id: str | None
    observed_at: datetime
    newly_exposed: list[str] = Field(default_factory=list)
    newly_covered: list[str] = Field(default_factory=list)
    newly_installed: list[str] = Field(default_factory=list)
    newly_failed: list[str] = Field(default_factory=list)
    no_longer_exposed: list[str] = Field(default_factory=list)
    became_stale: list[str] = Field(default_factory=list)
    # Each device above → how msx shows it (PX-9). Empty on a run saved before labels
    # existed: its devices show as their keys.
    device_labels: dict[str, str] = Field(default_factory=dict)

    @property
    def changes(self) -> tuple[list[str], ...]:
        return (
            self.newly_exposed,
            self.newly_covered,
            self.newly_installed,
            self.newly_failed,
            self.no_longer_exposed,
            self.became_stale,
        )

    @property
    def no_change(self) -> bool:
        return not any(self.changes)

    def listed(self, keys: Iterable[str]) -> str:
        """The devices as msx shows them, comma separated."""
        return ", ".join(self.device_labels.get(key, key) for key in keys)


class UrgencyVerdict(BaseModel):
    level: UrgencyLevel
    factors: list[str] = Field(default_factory=list)
    rationale: str
    freshness_ok: bool
    coverage_complete: bool
    summary: str


class PatchExposureRun(BaseModel):
    model_config = ConfigDict(extra="ignore")

    run_id: str
    observed_at: datetime
    target_kind: ExposureTargetKind
    target_id: str
    source: str
    urgency: UrgencyVerdict
    cohorts: PatchExposureCohorts
    notifications: list[str]
    notification_mode: NotificationMode
    # Expedite policies whose release fixes the CVE: coverage comes from their assignments.
    expedites: list[ExpediteCoverage] = Field(default_factory=list)
    # The software Defender names no fixing KB for, on the no_fixing_kb devices.
    unfixed_software: str | None = None
    report_job_id: str | None = None
    report_name: str = "QualityUpdateDeviceStatusByPolicy"
    report_refresh: datetime | None = None
    report_rows: list[DeviceRow] = Field(default_factory=list)
    # Each cohort key (Entra device id, or Defender's machine id) → Defender's computer
    # name, so cohorts read as device names (PX-7).
    device_names: dict[str, str] = Field(default_factory=dict)
    receipts: list[Receipt] = Field(default_factory=list)
    state_fingerprint: str = ""
    delta: PatchExposureDelta | None = None

    def render(self) -> str:
        lines: list[str] = [
            f"PATCH EXPOSURE BRIEF ({self.target_kind.value.upper()}: {self.target_id})",
            f"Observed at: {self.observed_at.isoformat()}",
            f"Urgency: {self.urgency.level.value}",
            f"Rationale: {self.urgency.rationale}",
            "",
            "Cohorts",
            (
                f"  Exposed: {len(self.cohorts.exposed)}  "
                f"Targeted: {len(self.cohorts.targeted)}  Uncovered: {len(self.cohorts.uncovered)}"
                + (
                    f"  No fixing KB: {len(self.cohorts.no_fixing_kb)}"
                    if self.cohorts.no_fixing_kb
                    else ""
                )
            ),
            (
                f"  State: installed={len(self.cohorts.installed)} "
                f"installing={len(self.cohorts.installing)} "
                f"offering={len(self.cohorts.offering)} "
                f"failed={len(self.cohorts.failed)} "
                f"unmatched={len(self.cohorts.unmatched)} "
                f"stale={len(self.cohorts.stale)}"
                + (
                    f" report-unavailable={len(self.cohorts.report_unavailable)}"
                    if self.cohorts.report_unavailable
                    else ""
                )
            ),
            "",
            "Notifications",
            *(f"- {line}" for line in self.notifications),
        ]
        if delta := self.delta:
            lines.extend(
                [
                    "",
                    "Delta",
                    f"  Newly exposed: {delta.listed(delta.newly_exposed) or 'none'}",
                    f"  Newly covered: {delta.listed(delta.newly_covered) or 'none'}",
                    f"  Newly installed: {delta.listed(delta.newly_installed) or 'none'}",
                    f"  Newly failed: {delta.listed(delta.newly_failed) or 'none'}",
                    f"  No longer exposed: {delta.listed(delta.no_longer_exposed) or 'none'}",
                    f"  Became stale: {delta.listed(delta.became_stale) or 'none'}",
                ]
            )
        if self.receipts:
            lines.extend(["", "Receipts"])
            lines.extend(receipt.render() for receipt in self.receipts)
        return "\n".join(lines)


class _PatchEvidence(BaseModel):
    target: PatchExposureTarget
    recommendation: Recommendation | None = None
    vulnerability: Vulnerability | None = None
    machine_references: list[MachineReference]
    machines: list[Machine]
    managed_devices: list[ManagedDevice]
    expedites: list[ExpediteCoverage] = Field(default_factory=list)
    # Which quality update fixes the CVE, if any, and the software no KB fixes.
    fix: CveFix | None = None
    report_rows: list[DeviceRow] = Field(default_factory=list)
    report_job_id: str | None = None
    report_receipt: Receipt | None = None
    report_refresh: datetime | None = None
    # False when no deployment report was read: a device without a
    # row is then "report unavailable", not stale.
    report_available: bool = True
    observed_at: datetime
    receipts: list[Receipt] = Field(default_factory=list)


def list_recommendations(client: GraphPort) -> list[Recommendation]:
    """The security recommendations Defender has for the tenant: one row each, not one per
    device. The CVE targets are the tenant's CVE list (``subjects.read_exposed_cves``),
    which the portal reads in a background job; a run loads a target's full details."""
    payload = client.get(f"{sources.MDE_API}/api/recommendations", purpose="recommendation options")
    return [Recommendation.model_validate(item) for item in payload["value"]]


def run(
    client: GraphPort,
    target: str,
    *,
    kind: ExposureTargetKind = ExposureTargetKind.AUTO,
    notify: NotificationMode = NotificationMode.DIGEST,
    previous: PatchExposureRun | None = None,
) -> PatchExposureRun:
    if kind == ExposureTargetKind.AUTO:
        kind = (
            ExposureTargetKind.CVE
            if target.upper().startswith("CVE-")
            else ExposureTargetKind.RECOMMENDATION
        )

    if kind == ExposureTargetKind.RECOMMENDATION:
        evidence = _gather_recommendation(client, target)
    elif kind == ExposureTargetKind.CVE:
        evidence = _gather_cve(client, target)
    else:
        raise ValueError(f"unknown target kind: {kind.value}")

    if client.write_calls:
        raise RuntimeError("patch exposure gathering wrote to the tenant")

    reasoned = _reason(evidence)
    reasoned.target_id = target
    reasoned.target_kind = kind

    if previous is not None and (previous.target_id != target or previous.target_kind != kind):
        previous = None

    if previous is not None:
        reasoned.delta = _compute_delta(previous, reasoned)
        reasoned.notifications = (
            _per_event_notifications(reasoned, previous)
            if notify == NotificationMode.PER_EVENT
            else [reasoned.urgency.summary]
        )
    else:
        reasoned.notifications = (
            _initial_notifications(reasoned)
            if notify == NotificationMode.PER_EVENT
            else [reasoned.urgency.summary]
        )

    reasoned.notification_mode = notify
    reasoned.state_fingerprint = _state_fingerprint(reasoned)
    return reasoned


def _gather_recommendation(client: GraphPort, target: str) -> _PatchEvidence:
    rec_url = f"{sources.MDE_API}/api/recommendations/{odata.segment(target)}"
    recommendation = Recommendation.model_validate(
        client.get(rec_url, purpose="recommendation aggregate exposure")
    )

    return _PatchEvidence(
        target=PatchExposureTarget(kind=ExposureTargetKind.RECOMMENDATION, target_id=target),
        recommendation=recommendation,
        machine_references=[],
        machines=[],
        managed_devices=[],
        observed_at=_now(),
        receipts=[
            Receipt(
                claim=(
                    f"Recommendation {recommendation.id} is {recommendation.status} and "
                    f"reports {plural(recommendation.exposedMachinesCount, 'exposed machine')}"
                ),
                call=ApiCall(method="GET", url=rec_url),
                evidence={
                    "recommendationCategory": recommendation.recommendationCategory,
                    "remediationType": recommendation.remediationType,
                    "publicExploit": recommendation.publicExploit,
                    "activeAlert": recommendation.activeAlert,
                    "exposureImpact": recommendation.exposureImpact,
                    "exposedMachinesCount": recommendation.exposedMachinesCount,
                    "exposedCriticalDevices": recommendation.exposedCriticalDevices,
                },
                source=sources.MDE_RECOMMENDATION_BY_ID,
            )
        ],
    )


def _gather_cve(client: GraphPort, cve_id: str) -> _PatchEvidence:
    vuln_url = f"{sources.MDE_API}/api/vulnerabilities/{odata.segment(cve_id)}"
    vuln = Vulnerability.model_validate(client.get(vuln_url, purpose="vulnerability detail"))

    refs_url = f"{vuln_url}/machineReferences"
    refs_response = client.get(refs_url, purpose="vulnerability machine references")
    machine_references = [MachineReference.model_validate(item) for item in refs_response["value"]]

    machines: list[Machine] = []
    managed_devices: list[ManagedDevice] = []
    # Each managed device with the query that returned it, for its receipt.
    managed_calls: list[ApiCall] = []

    listed: dict[str, tuple[dict[str, Any], str]] = {}
    if machine_references:
        listed = list_machines(client, "exposed machines' Entra device ids")
    for ref in machine_references:
        if ref.id not in listed:
            continue  # Defender didn't list it to this user: unmatched
        machines.append(Machine.model_validate(listed[ref.id][0]))

    # Each Entra device id once (a machine without one isn't joined to Entra, so Intune
    # can't hold it), 20 lookups to a $batch (PX-1); each keeps its own URL for its receipt.
    managed_urls = [
        f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices"
        f"?$filter=azureADDeviceId eq '{odata.literal(aad_id)}'"
        for aad_id in dict.fromkeys(m.aadDeviceId for m in machines if m.aadDeviceId is not None)
    ]
    answers = get_each(client, managed_urls, purpose="map MDE machine to Intune")
    for managed_url, managed in zip(managed_urls, answers, strict=True):
        if managed["value"]:
            managed_devices.append(ManagedDevice.model_validate(managed["value"][0]))
            managed_calls.append(ApiCall(method="GET", url=managed_url))

    fix = cve_fix(client, cve_id)
    expedites, coverage_receipts = _load_coverage(client, fix)

    receipts: list[Receipt] = [
        Receipt(
            claim=(
                f"CVE {cve_id} is severity {vuln.severity} with "
                f"{plural(vuln.exposedMachines, 'exposed machine')}"
            ),
            call=ApiCall(method="GET", url=vuln_url),
            evidence={
                "id": vuln.id,
                "severity": vuln.severity,
                "cvssV3": vuln.cvssV3,
                "publicExploit": vuln.publicExploit,
                "exploitVerified": vuln.exploitVerified,
                "exposedMachines": vuln.exposedMachines,
                "exposedCriticalDevices": vuln.exposedCriticalDevices,
            },
            source=sources.MDE_VULN_BY_ID,
        ),
        Receipt(
            claim=(
                f"{plural(len(machine_references), 'device')} "
                f"{'is' if len(machine_references) == 1 else 'are'} exposed to {cve_id}"
            ),
            call=ApiCall(method="GET", url=refs_url),
            evidence={"ids": [ref.id for ref in machine_references]},
            source=sources.MDE_MACHINES_BY_VULN,
        ),
    ]

    # The mapping and its facts come from Defender's one machine listing.
    for machine in machines:
        if machine.aadDeviceId is None:
            continue
        receipts.append(
            Receipt(
                claim=(
                    f"Machine '{machine.computerDnsName}' maps to AAD device {machine.aadDeviceId}"
                ),
                call=ApiCall(method="GET", url=listed[machine.id][1]),
                evidence={
                    "id": machine.id,
                    "computerDnsName": machine.computerDnsName,
                    "aadDeviceId": machine.aadDeviceId,
                    "riskScore": machine.riskScore,
                    "exposureLevel": machine.exposureLevel,
                    "healthStatus": machine.healthStatus,
                },
                source=sources.MDE_MACHINES_LIST,
            )
        )

    for call, managed in zip(managed_calls, managed_devices, strict=True):
        receipts.append(
            Receipt(
                claim=(
                    f"Managed device {managed.deviceName} is "
                    f"{managed.complianceState} (last sync {managed.lastSyncDateTime})"
                ),
                call=call,
                evidence={
                    "deviceId": managed.id,
                    "deviceName": managed.deviceName,
                    "complianceState": managed.complianceState,
                    "azureADDeviceId": managed.azureADDeviceId,
                    "lastSyncDateTime": managed.lastSyncDateTime,
                },
                source=sources.MANAGED_DEVICE_GET,
            )
        )

    receipts.extend(fix.receipts)
    receipts.extend(coverage_receipts)

    return _PatchEvidence(
        target=PatchExposureTarget(kind=ExposureTargetKind.CVE, target_id=cve_id),
        vulnerability=vuln,
        machine_references=machine_references,
        machines=machines,
        managed_devices=managed_devices,
        expedites=expedites,
        fix=fix,
        # Deployment state comes from the Intune report export job
        # (deviceManagement/reports/exportJobs), which msx doesn't read yet: a
        # targeted device is "report unavailable", never assumed stale.
        report_available=False,
        observed_at=_now(),
        receipts=receipts,
    )


def _load_coverage(client: GraphPort, fix: CveFix) -> tuple[list[ExpediteCoverage], list[Receipt]]:
    """The tenant's expedite policies whose release is the fix's or later (an expedite
    installs its release or a newer one, so each fixes the CVE), with the devices each
    reaches. Any admin's policy counts, whatever its name. With no confirmed fix, msx
    can't show any policy fixes the CVE, so none counts; when no quality update fixes it
    at all, none can."""
    cve_id, fixed_from = fix.cve_id, fix.fixing_release
    profiles = client.get(PROFILES_URL, purpose="expedite policies in the tenant")["value"]
    expedites: list[ExpediteCoverage] = []
    receipts: list[Receipt] = []
    members_of: dict[str, set[str]] = {}
    for profile in profiles:
        release = (profile.get("expeditedUpdateSettings") or {}).get("qualityUpdateRelease")
        if not (release and fixed_from and _on_or_after(release, fixed_from)):
            continue
        assignments_url = f"{PROFILES_URL}/{odata.segment(profile['id'])}/assignments"
        assignments = client.get(assignments_url, purpose="expedite policy audience")["value"]
        included: set[str] = set()
        excluded: set[str] = set()
        all_devices = False
        for assignment in assignments:
            target = assignment.get("target") or {}
            kind, group_id = target.get("@odata.type"), target.get("groupId")
            if kind == ALL_DEVICES_TARGET:
                all_devices = True
            elif kind in (GROUP_TARGET, EXCLUDED_GROUP_TARGET) and group_id:
                if group_id not in members_of:
                    members_of[group_id], receipt = _device_members(client, group_id)
                    receipts.append(receipt)
                (excluded if kind == EXCLUDED_GROUP_TARGET else included).update(
                    members_of[group_id]
                )
        coverage = ExpediteCoverage(
            profile_id=profile["id"],
            profile_name=profile.get("displayName"),
            release=release,
            device_ids=sorted(included - excluded),
            excluded_device_ids=sorted(excluded),
            all_devices=all_devices,
        )
        expedites.append(coverage)
        reach = (
            "every enrolled device" if all_devices else plural(len(coverage.device_ids), "device")
        )
        if excluded:
            reach += f" less {len(excluded)} excluded"
        receipts.append(
            Receipt(
                claim=(
                    f"Expedite policy '{coverage.profile_name}' installs {release} or later "
                    f"on {reach}"
                ),
                call=ApiCall(method="GET", url=assignments_url),
                evidence=assignments,
                source=sources.GROUP_ASSIGNMENT_TARGET,
            )
        )
    if not expedites:
        receipts.append(
            Receipt(
                # Why the fix is or isn't known is the cve_fix receipt beside this one.
                claim=(
                    f"No expedite policy names a release on or after {fixed_from}"
                    if fixed_from
                    else f"No Windows quality update fixes {cve_id}, so no expedite policy "
                    "covers it"
                    if not fix.fixable_by_quality_update
                    else f"msx could not confirm a Windows quality update fixes {cve_id}, "
                    "so no expedite policy counts as covering it"
                ),
                call=ApiCall(method="GET", url=PROFILES_URL),
                evidence=[
                    {
                        "id": p.get("id"),
                        "displayName": p.get("displayName"),
                        "qualityUpdateRelease": (p.get("expeditedUpdateSettings") or {}).get(
                            "qualityUpdateRelease"
                        ),
                    }
                    for p in profiles
                ],
                source=sources.WQUP_LIST,
            )
        )
    return expedites, receipts


def _on_or_after(release: str, fixed_from: str) -> bool:
    try:
        return when(release) >= when(fixed_from)
    except ValueError:
        return False  # not a release date Intune's catalog uses: can't be shown to fix it


def _device_members(client: GraphPort, group_id: str) -> tuple[set[str], Receipt]:
    """The Entra device ids (deviceId) in a group, nested groups included.

    Intune targets a group's effective membership: "Any membership changes made to a
    nested group are automatically applied to the effective membership of the parent
    group" (https://learn.microsoft.com/intune/fundamentals/tenant-administration/add-groups).
    transitiveMembers is read without query options, which on this API need advanced
    query headers (TRANSITIVE_MEMBERS); a device member returns its ``deviceId`` by
    default (https://learn.microsoft.com/graph/api/resources/device?view=graph-rest-1.0).
    Users are skipped: the devices a member user signs in to aren't listed in the group."""
    url = f"{sources.GRAPH}/v1.0/groups/{odata.segment(group_id)}/transitiveMembers"
    members = client.get(url, purpose="expedite group's devices, nested groups included")
    device_ids = {
        member["deviceId"]
        for member in members["value"]
        if member.get("@odata.type") == "#microsoft.graph.device" and member.get("deviceId")
    }
    return device_ids, Receipt(
        claim=f"Group {group_id} holds {plural(len(device_ids), 'device')}, nested groups included",
        call=ApiCall(method="GET", url=url),
        evidence=sorted(device_ids),
        source=TRANSITIVE_MEMBERS,
    )


def _to_utc(value: str | None) -> dt | None:
    if not value:
        return None
    raw = value.replace("Z", "+00:00")
    try:
        parsed = dt.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _is_stale(at: dt, value: str | None, after: timedelta) -> bool:
    parsed = _to_utc(value)
    return parsed is None or (at - parsed > after)


def _reason(evidence: _PatchEvidence) -> PatchExposureRun:
    # === LLM JUDGMENT SEAM ===
    # Deterministic evidence assembly and classification. A future judgment
    # backend may vary language, but it must consume the same typed evidence.
    cohorts = PatchExposureCohorts()
    now = evidence.observed_at

    machine_lookup = {machine.id: machine for machine in evidence.machines}
    managed_by_aad = {managed.azureADDeviceId: managed for managed in evidence.managed_devices}
    rows_by_device = {row.aad_device_id: row for row in evidence.report_rows}
    # Machines on which Defender names no fixing KB: an expedite fixes nothing there.
    no_fixing_kb = set(evidence.fix.unfixed_machines) if evidence.fix else set()

    stale_ids: set[str] = set()
    names: dict[str, str] = {}

    for reference in evidence.machine_references:
        machine = machine_lookup.get(reference.id)
        if machine is None:
            # Defender didn't list it to this person: its machine id is its key (PX-6).
            cohorts.unmatched.append(reference.id)
            names[reference.id] = reference.computerDnsName
            continue

        aad_id = machine.aadDeviceId
        if aad_id is None:
            # Exposed but not joined to Entra, so outside Intune's reach. Its machine id is
            # its key: two machines can share a computer name (PX-6).
            cohorts.unmatched.append(machine.id)
            names[machine.id] = machine.computerDnsName
            continue
        cohorts.exposed.append(aad_id)
        names[aad_id] = machine.computerDnsName

        managed = managed_by_aad.get(aad_id)
        if managed is None:
            # Already exposed under its Entra id: a second key would count it twice.
            cohorts.unmatched.append(aad_id)
        else:
            if _is_stale(now, managed.lastSyncDateTime, INTUNE_STALE_AFTER):
                stale_ids.add(aad_id)

        if _is_stale(now, machine.lastSeen, DEFENDER_STALE_AFTER):
            stale_ids.add(aad_id)

        if machine.id in no_fixing_kb:
            # Updating its software fixes it, not an expedite: neither targeted nor uncovered.
            cohorts.no_fixing_kb.append(aad_id)
            continue

        targeted = any(
            expedite.reaches(aad_id, enrolled=managed is not None)
            for expedite in evidence.expedites
        )
        row = rows_by_device.get(aad_id)
        if row is None and evidence.expedites:
            if evidence.report_available:
                stale_ids.add(aad_id)
            elif targeted:
                cohorts.report_unavailable.append(aad_id)

        if row is not None:
            if row.client_state == "installed":
                cohorts.installed.append(aad_id)
            elif row.client_state == "installing":
                cohorts.installing.append(aad_id)
            elif row.client_state == "downloading":
                cohorts.offering.append(aad_id)
            elif row.client_state == "offering":
                cohorts.offering.append(aad_id)
            elif row.client_state == "failed":
                cohorts.failed.append(aad_id)
            else:
                stale_ids.add(aad_id)

        if targeted and aad_id not in cohorts.unmatched:
            cohorts.targeted.append(aad_id)
        elif aad_id not in cohorts.unmatched:
            cohorts.uncovered.append(aad_id)

    for aad_id in cohorts.unmatched:
        stale_ids.add(aad_id)

    cohorts.stale = _unique_sorted(stale_ids)
    cohorts.exposed = _unique_sorted(cohorts.exposed)
    cohorts.targeted = _unique_sorted(cohorts.targeted)
    cohorts.offering = _unique_sorted(cohorts.offering)
    cohorts.installing = _unique_sorted(cohorts.installing)
    cohorts.installed = _unique_sorted(cohorts.installed)
    cohorts.failed = _unique_sorted(cohorts.failed)
    cohorts.unmatched = _unique_sorted(cohorts.unmatched)
    cohorts.uncovered = _unique_sorted(cohorts.uncovered)
    cohorts.report_unavailable = _unique_sorted(cohorts.report_unavailable)
    cohorts.no_fixing_kb = _unique_sorted(cohorts.no_fixing_kb)
    # The software those devices need updated, named in the rationale and summary.
    unfixed = (
        evidence.fix.unfixed_note if evidence.fix is not None and cohorts.no_fixing_kb else None
    )
    unfixed_software = (
        software(evidence.fix.unfixed_products) if evidence.fix is not None and unfixed else None
    )

    exposed_set = set(cohorts.exposed)
    covered_set = (
        set(cohorts.installed)
        | set(cohorts.installing)
        | set(cohorts.offering)
        | set(cohorts.failed)
    )
    stale_set = set(cohorts.stale)
    freshness_ok = not stale_set
    # Exposure Defender counts but lists no device for (a person outside the device groups
    # those devices are in, say): msx can't name or cover it.
    unlisted = (
        evidence.vulnerability.exposedMachines
        if evidence.vulnerability is not None and not evidence.machine_references
        else 0
    )
    # Nothing exposed is nothing left to cover; a device msx can't match isn't covered.
    coverage_complete = exposed_set <= covered_set and not cohorts.unmatched and not unlisted
    # Every exposed device is targeted and fresh, and the only gap is a report we
    # couldn't read: Defender dropping the device from the CVE is the evidence left.
    awaiting_report = bool(
        cohorts.report_unavailable and exposed_set <= covered_set | set(cohorts.report_unavailable)
    )

    if evidence.vulnerability is not None:
        high_urgency = (
            evidence.vulnerability.publicExploit
            or evidence.vulnerability.exploitVerified
            or evidence.vulnerability.exploitInKit
            or (evidence.vulnerability.cvssV3 is not None and evidence.vulnerability.cvssV3 >= 7.0)
            or evidence.vulnerability.severity.upper() in {"CRITICAL", "HIGH"}
        )

        if not high_urgency or not (evidence.machine_references or unlisted):
            level = UrgencyLevel.PLANNED_MONITOR
        elif exposed_set - set(cohorts.targeted):
            level = UrgencyLevel.ACT_NOW
        elif cohorts.failed:
            level = UrgencyLevel.ACT_NOW
        elif not freshness_ok:
            level = UrgencyLevel.ACT_NOW
        elif (coverage_complete or awaiting_report) and not stale_set:
            level = UrgencyLevel.WATCH_FOR_DEFENDER_CLOSURE
        else:
            level = UrgencyLevel.ACT_NOW

        urgency = UrgencyVerdict(
            level=level,
            factors=[
                f"severity={evidence.vulnerability.severity}",
                f"cvssV3={evidence.vulnerability.cvssV3}",
                f"publicExploit={evidence.vulnerability.publicExploit}",
                f"exploitVerified={evidence.vulnerability.exploitVerified}",
                f"exploitInKit={evidence.vulnerability.exploitInKit}",
                f"exposed={len(exposed_set)}",
                f"failed={len(cohorts.failed)}",
                f"uncovered={len(cohorts.uncovered)}",
                f"freshnessOk={freshness_ok}",
                *(
                    [f"reportUnavailable={len(cohorts.report_unavailable)}"]
                    if cohorts.report_unavailable
                    else []
                ),
                *([f"noFixingKb={len(cohorts.no_fixing_kb)}"] if cohorts.no_fixing_kb else []),
            ],
            rationale=_reason_text(
                level,
                cohorts,
                evidence.vulnerability.exposedCriticalDevices,
                unfixed,
                unlisted,
            ),
            freshness_ok=freshness_ok,
            coverage_complete=coverage_complete,
            summary=_summary_text(
                level, evidence.target.target_id, cohorts, unfixed_software, unlisted
            ),
        )
    else:
        recommendation = evidence.recommendation
        urgency = UrgencyVerdict(
            level=UrgencyLevel.PLANNED_MONITOR,
            factors=[
                f"publicExploit={recommendation.publicExploit if recommendation else False}",
                f"activeAlert={recommendation.activeAlert if recommendation else False}",
                (
                    "exposedMachinesCount="
                    f"{recommendation.exposedMachinesCount if recommendation else 0}"
                ),
            ],
            rationale=("Recommendation mode is aggregate-only evidence by design."),
            freshness_ok=True,
            coverage_complete=False,
            summary=(
                f"Recommendation {evidence.target.target_id}: "
                f"{recommendation.exposedMachinesCount if recommendation else 0} aggregate exposure"
            ),
        )

    source = sources.MDE_RECOMMENDATION_BY_ID
    if evidence.vulnerability is not None:
        source = sources.MDE_VULN_BY_ID

    receipts = list(evidence.receipts)

    return PatchExposureRun(
        run_id=f"patch-exposure-{_now_token()}",
        observed_at=now,
        target_kind=evidence.target.kind,
        target_id=evidence.target.target_id,
        source=source,
        urgency=urgency,
        cohorts=cohorts,
        notifications=[],
        notification_mode=NotificationMode.DIGEST,
        expedites=evidence.expedites,
        unfixed_software=unfixed_software,
        report_job_id=evidence.report_job_id,
        report_name="QualityUpdateDeviceStatusByPolicy",
        report_refresh=evidence.report_refresh,
        report_rows=evidence.report_rows,
        device_names=names,
        receipts=receipts,
        state_fingerprint="",
    )


def _reason_text(
    level: UrgencyLevel,
    cohorts: PatchExposureCohorts,
    exposed_critical: int,
    unfixed: str | None = None,
    unlisted: int = 0,
) -> str:
    """Why the verdict; ``unfixed`` names the software no quality update fixes, if any, and
    ``unlisted`` the exposed devices Defender counts but lists none of."""
    if not (cohorts.exposed or cohorts.unmatched or unlisted):
        return "Defender lists no exposed device: there is nothing to act on."
    if level is UrgencyLevel.ACT_NOW and unlisted:
        return (
            f"Immediate action is needed: Defender counts {plural(unlisted, 'exposed device')} "
            "but lists none of them to msx."
        )
    if level is UrgencyLevel.ACT_NOW:
        # Each exposed device once, under the first reason that holds for it.
        failed = set(cohorts.failed)
        uncovered = set(cohorts.uncovered) - failed
        unmatched = set(cohorts.unmatched) - failed - uncovered
        stale = set(cohorts.stale) - failed - uncovered - unmatched
        reasons = [
            plural(len(devices), word, words)
            for devices, word, words in (
                (failed, "failed device", None),
                (uncovered, "uncovered device", None),
                (
                    unmatched,
                    "device msx can't match to Intune",
                    "devices msx can't match to Intune",
                ),
                (stale, "device with stale evidence", "devices with stale evidence"),
            )
            if devices
        ]
        if not reasons:
            return (
                f"Immediate action is needed: {unfixed}"
                if unfixed
                else "Immediate action is needed: the exposed devices aren't all covered."
            )
        listed = ", ".join(reasons[:-1]) + " and " + reasons[-1] if len(reasons) > 1 else reasons[0]
        count = len(failed | uncovered | unmatched | stale)
        return (
            f"Immediate action is needed: {listed} {'remains' if count == 1 else 'remain'} "
            "exposed." + (f" {unfixed}" if unfixed else "")
        )
    if level is UrgencyLevel.WATCH_FOR_DEFENDER_CLOSURE and cohorts.report_unavailable:
        return (
            f"Every exposed device is targeted and checking in, but the deployment report "
            f"is unavailable for {plural(len(cohorts.report_unavailable), 'device')}: watch for "
            "Defender to stop reporting them exposed."
        )
    if level is UrgencyLevel.WATCH_FOR_DEFENDER_CLOSURE:
        return (
            "Coverage appears to be in progress and freshness is within policy, "
            "so this remains observable but not actively escalating."
        )
    return (
        "This is a lower-urgency finding: no confirmed public exploit signal and "
        f"critical-device exposure estimate is {exposed_critical}."
        + (f" {unfixed}" if unfixed else "")
    )


def _summary_text(
    level: UrgencyLevel,
    target_id: str,
    cohorts: PatchExposureCohorts,
    unfixed_software: str | None = None,
    unlisted: int = 0,
) -> str:
    unmatched = f", unmatched={len(cohorts.unmatched)}" if cohorts.unmatched else ""
    if unlisted:
        unmatched += f", unlisted={unlisted}"
    unavailable = (
        f", report unavailable={len(cohorts.report_unavailable)}"
        if cohorts.report_unavailable
        else ""
    )
    no_kb = (
        f", no fixing KB={len(cohorts.no_fixing_kb)} "
        f"(update {unfixed_software}; an expedite can't fix it)"
        if cohorts.no_fixing_kb and unfixed_software
        else ""
    )
    return (
        f"{level.value}: {target_id} exposed={len(cohorts.exposed)}, "
        f"covered={len(cohorts.installed) + len(cohorts.installing) + len(cohorts.offering)}, "
        f"failed={len(cohorts.failed)}, uncovered={len(cohorts.uncovered)}, "
        f"stale={len(cohorts.stale)}{unmatched}{unavailable}{no_kb}."
    )


def _compute_delta(previous: PatchExposureRun, current: PatchExposureRun) -> PatchExposureDelta:
    # Devices msx can't match to Intune arrive and leave too (PX-8).
    previous_exposed = previous.cohorts.all_ids
    current_exposed = current.cohorts.all_ids
    previous_covered = set(previous.cohorts.targeted)
    current_covered = set(current.cohorts.targeted)

    delta = PatchExposureDelta(
        run_id=current.run_id,
        prior_run_id=previous.run_id,
        observed_at=current.observed_at,
        newly_exposed=sorted(current_exposed - previous_exposed),
        newly_covered=sorted(current_covered - previous_covered),
        newly_installed=sorted(set(current.cohorts.installed) - set(previous.cohorts.installed)),
        newly_failed=sorted(set(current.cohorts.failed) - set(previous.cohorts.failed)),
        no_longer_exposed=sorted(previous_exposed - current_exposed),
        became_stale=sorted(set(current.cohorts.stale) - set(previous.cohorts.stale)),
    )
    # A device no longer exposed is named only in the run before (PX-9).
    delta.device_labels = _device_labels(
        {key for keys in delta.changes for key in keys},
        previous.device_names,
        current.device_names,
    )
    return delta


def _device_labels(
    keys: Iterable[str], before: dict[str, str], now: dict[str, str]
) -> dict[str, str]:
    """Each key as msx shows it (PX-9): Defender's computer name now, or before if it has
    none now, followed by the key when another device had that name in either run
    (computer names aren't unique, PX-6). A key neither run names shows as itself."""
    named = defaultdict(set)
    for names in (before, now):
        for key, name in names.items():
            named[name].add(key)
    labels: dict[str, str] = {}
    for key in keys:
        name = now.get(key) or before.get(key)
        if not name:
            labels[key] = key
        elif named[name] - {key}:
            labels[key] = f"{name} ({key})"
        else:
            labels[key] = name
    return labels


def _initial_notifications(run: PatchExposureRun) -> list[str]:
    if run.urgency.level is UrgencyLevel.PLANNED_MONITOR:
        return []
    lines = [
        f"{run.target_id}: {plural(len(run.cohorts.all_ids), 'exposed device')}",
        f"{run.target_id}: {len(run.cohorts.targeted)} targeted, "
        f"{len(run.cohorts.uncovered)} uncovered",
        f"{run.target_id}: {plural(len(run.cohorts.failed), 'failed report-state device')}",
        f"{run.target_id}: {plural(len(run.cohorts.stale), 'stale device')}",
    ]
    if run.cohorts.no_fixing_kb and run.unfixed_software:
        lines.append(
            f"{run.target_id}: {plural(len(run.cohorts.no_fixing_kb), 'device')} "
            f"{'needs' if len(run.cohorts.no_fixing_kb) == 1 else 'need'} "
            f"{run.unfixed_software} updated; an expedite can't fix it"
        )
    return lines


def _per_event_notifications(current: PatchExposureRun, previous: PatchExposureRun) -> list[str]:
    if current.delta is None:
        return _initial_notifications(current)

    delta = current.delta
    events: list[str] = []
    if delta.newly_exposed:
        events.append(f"newly exposed: {delta.listed(delta.newly_exposed)}")
    if delta.newly_covered:
        events.append(f"newly covered: {delta.listed(delta.newly_covered)}")
    if delta.newly_installed:
        events.append(f"newly installed: {delta.listed(delta.newly_installed)}")
    if delta.newly_failed:
        events.append(f"newly failed: {delta.listed(delta.newly_failed)}")
    if delta.no_longer_exposed:
        events.append(f"no longer exposed: {delta.listed(delta.no_longer_exposed)}")
    if delta.became_stale:
        events.append(f"evidence became stale: {delta.listed(delta.became_stale)}")
    return events


def _state_fingerprint(run: PatchExposureRun) -> str:
    # An empty report_unavailable cohort leaves the fingerprint as it was before
    # the cohort existed, so saved runs still compare equal.
    # So does an empty no_fixing_kb cohort.
    cohorts = run.cohorts.model_dump(
        exclude={
            name
            for name in ("report_unavailable", "no_fixing_kb")
            if not getattr(run.cohorts, name)
        }
    )
    material = {
        "target": f"{run.target_kind}:{run.target_id}",
        "cohorts": cohorts,
        "urgency": run.urgency.level.value,
    }
    return sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def _unique_sorted(values: Iterable[str]) -> list[str]:
    return sorted(set(values))


def _now() -> dt:
    return dt.now(UTC)


def _now_token() -> str:
    return _now().strftime("%Y%m%dT%H%M%S%f")
