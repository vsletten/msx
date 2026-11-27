"""Read-only fleet posture composition over Learn-cited Microsoft API packets."""

from __future__ import annotations

import logging
import math
import time
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from msx_agent import sources
from msx_agent.chassis.diagnosis import (
    SigninRetention,
    signin_list_url,
    signin_retention,
)
from msx_agent.chassis.receipts import ApiCall, KeptSource, Receipt
from msx_agent.chassis.subjects import product_label
from msx_agent.graph import odata
from msx_agent.graph.live import MAX_RESPONSE_BYTES, GraphDeadlineExceeded, GraphRequestError
from msx_agent.graph.port import GraphPort, batched_pages, pages, skip_pages
from msx_agent.verbs.vra import MACHINES_PAGE, MACHINES_URL, list_machines
from msx_agent.wording import plural

if TYPE_CHECKING:
    # The sync reaches the portal's roles, and the portal this module: a reader is passed in.
    from msx_agent.fleet.inventory_read import KeptInventory

LOGGER = logging.getLogger(__name__)
Area = Literal["compliance", "exposure", "apps", "access"]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class NotificationMode(StrEnum):
    PER_EVENT = "per_event"
    DIGEST = "digest"


class PostureFinding(BaseModel):
    area: Area
    severity: Severity
    headline: str
    detail: str
    receipts: list[Receipt] = Field(min_length=1)

    @property
    def fingerprint(self) -> str:
        """Stable identity used for point-in-time reconciliation."""
        return f"{self.area}:{self.severity.value}:{self.headline}:{self.detail}"


class SigninSearch(BaseModel):
    """One time range of the sign-in log the brief read: what it cost, found or not."""

    url: str
    pages: int
    rows: int
    failures: int
    seconds: float
    # Why Microsoft's answer for this range never came, when it didn't.
    unanswered: str | None = None
    # When msx's nightly read kept this range; None: this brief read it.
    kept_at: datetime | None = None


class PostureBrief(BaseModel):
    headline: str
    findings: list[PostureFinding]
    notify: NotificationMode
    notifications: list[str]
    # Every sign-in range read, with its size and time: the record when nothing is
    # blocked, and what sizes the next read.
    signin_search: list[SigninSearch] = Field(default_factory=list)

    def render(self) -> str:
        lines = ["FLEET POSTURE BRIEF", self.headline, ""]
        for finding in self.findings:
            lines.extend(
                [
                    f"[{finding.severity.value.upper()}] {finding.area}: {finding.headline}",
                    finding.detail,
                ]
            )
            lines.extend(receipt.render() for receipt in finding.receipts)
            lines.append("")
        lines.extend(render_notification_footer(self.notify, self.notifications))
        return "\n".join(lines)


class ManagedDevice(BaseModel):
    id: str
    deviceName: str
    complianceState: str
    isEncrypted: bool
    lastSyncDateTime: str
    azureADDeviceId: str

    def evidence(self) -> dict[str, Any]:
        return {
            "deviceName": self.deviceName,
            "complianceState": self.complianceState,
            "isEncrypted": self.isEncrypted,
            "lastSyncDateTime": self.lastSyncDateTime,
        }


# INV-13: Learn lists the export's Compliance column but not its values
# (sources.INTUNE_REPORT_NAMES), so each is mapped from what the pilot tenant's export gave for
# devices Graph names: "Compliant" for its two devices, which Graph reported compliant
# (2026-10-28). Another value sends the brief's devices part to Graph instead of reading
# as unknown, which would report a noncompliant device low.
KEPT_COMPLIANCE = {"Compliant": "compliant"}
# A kept device's receipt quotes the export's own columns: its Encrypted and Last check-in
# aren't claimed to be Graph's isEncrypted and lastSyncDateTime.
KEPT_DEVICE_EVIDENCE = ("Device name", "Compliance", "Encrypted", "Last check-in")


class KeptDevice(BaseModel):
    """A device as the inventory sync kept it (Intune's All devices export): its name,
    Entra device id and Graph complianceState, and its receipt's columns."""

    deviceName: str
    azureADDeviceId: str
    complianceState: str
    row: dict[str, Any]

    def evidence(self) -> dict[str, Any]:
        return {column: self.row.get(column) for column in KEPT_DEVICE_EVIDENCE}


class Vulnerability(BaseModel):
    id: str
    severity: str
    exposedMachines: int
    publicExploit: bool
    exploitVerified: bool


class MachineReference(BaseModel):
    id: str
    computerDnsName: str


class Machine(BaseModel):
    """Learn: riskScore, exposureLevel and aadDeviceId are nullable (not every
    machine is Entra-joined or scored)."""

    id: str
    computerDnsName: str
    riskScore: str | None = None
    exposureLevel: str | None = None
    aadDeviceId: str | None = None


class ExploitedCve(BaseModel):
    """A critical CVE with a verified exploit, and the machines Defender found it on."""

    vulnerability: Vulnerability
    vulnerability_call: ApiCall
    machines: list[MachineReference]
    machines_call: ApiCall


class EndOfSupportSoftware(BaseModel):
    """One product version Defender's software inventory marks at or near end of support."""

    vendor: str
    name: str
    version: str
    status: str
    date: str | None
    devices: list[str]


class AppliedConditionalAccessPolicy(BaseModel):
    displayName: str
    result: str


class SignInStatus(BaseModel):
    errorCode: int
    failureReason: str | None = None


class SignIn(BaseModel):
    id: str
    createdDateTime: str
    userPrincipalName: str
    conditionalAccessStatus: str
    status: SignInStatus
    appliedConditionalAccessPolicies: list[AppliedConditionalAccessPolicy] = Field(
        default_factory=list
    )


class SigninRead(BaseModel):
    """One time range of the sign-in log and the Conditional Access failures in it."""

    call: ApiCall
    signins: list[SignIn]
    start: datetime
    end: datetime
    pages: int = 0
    rows: int = 0
    seconds: float = 0.0
    unanswered: str | None = None
    # When msx's nightly read kept this range (fleet.signin_history); None: read now.
    kept_at: datetime | None = None

    @property
    def days(self) -> int:
        """The range in days, a part day counted whole."""
        return math.ceil((self.end - self.start) / timedelta(days=1))


class KeptDay(BaseModel):
    """One UTC day of the sign-in log as msx's nightly read kept it
    (fleet.signin_history): the request, what it cost, and the day's Conditional Access
    failures, all a brief looks for."""

    day: date
    url: str
    read_at: datetime
    read_by: str
    pages: int
    rows: int
    seconds: float
    signins: list[SignIn]


class _FleetEvidence(BaseModel):
    managed_devices: list[ManagedDevice | KeptDevice]
    managed_devices_call: ApiCall
    # The kept devices the brief took instead of Graph's, and the kept software instead
    # of Defender's (INV-13); None: read now.
    devices_kept: KeptSource | None = None
    exploited: list[ExploitedCve]
    # Read only when the fleet has an exploited critical CVE, to name its machines
    # as Intune does.
    machines: list[Machine] = Field(default_factory=list)
    machines_call: ApiCall | None = None
    software: list[EndOfSupportSoftware]
    software_call: ApiCall
    # Defender's refusal of the software inventory, so the brief says it didn't
    # look rather than that nothing was there.
    software_refused: str | None = None
    software_kept: KeptSource | None = None
    signin_reads: list[SigninRead]
    retention: SigninRetention


_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

# Intune's complianceState values and what each means for the person on the device
# (https://learn.microsoft.com/graph/api/resources/intune-devices-compliancestate):
# noncompliant is "blocked from corporate resources"; inGracePeriod is "non-compliant
# but still has access"; conflict and error mean Intune couldn't settle the answer;
# unknown is unknown; configManager is "Managed by Config Manager", whose compliance
# Intune doesn't evaluate, so it is neither good nor bad news here.
_COMPLIANCE_FINDINGS: dict[str, tuple[Severity, str, str]] = {
    "noncompliant": (
        Severity.HIGH,
        "noncompliant",
        "Intune reports these devices noncompliant, blocked from corporate resources",
    ),
    "inGracePeriod": (
        Severity.MEDIUM,
        "in compliance grace period",
        "Intune reports these devices noncompliant but still in their grace period, "
        "so they keep access until it ends",
    ),
    "conflict": (
        Severity.MEDIUM,
        "with a compliance conflict",
        "Intune reports a conflict between compliance rules on these devices",
    ),
    "error": (
        Severity.MEDIUM,
        "with a compliance error",
        "Intune reports an error evaluating compliance on these devices",
    ),
    "unknown": (
        Severity.LOW,
        "with unknown compliance",
        "Intune doesn't know whether these devices are compliant",
    ),
}
_NOT_INTUNE_EVALUATED = frozenset({"compliant", "configManager"})

# GET /api/vulnerabilities takes $filter on severity and $top up to 8,000
# (https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities). Whether a
# public exploit is verified isn't filterable, so the critical list is folded page by
# page and only what's exploited and on a machine is kept.
_VULNERABILITY_PAGE = 8_000
# Defender's end-of-support values (get-assessment-software-inventory): "EOS Version"
# and "EOS Software" are past it, the "Upcoming" ones are approaching it.
_PAST_END_OF_SUPPORT = frozenset({"EOS Version", "EOS Software"})
_UPCOMING_END_OF_SUPPORT = frozenset({"Upcoming EOS Version", "Upcoming EOS Software"})
# "Each record is 0.5KB of data. You should take this size into account when choosing
# the correct pageSize" (same page; default 50,000, which is 25 MB). Half the body
# bound at that size leaves room for records with long disk and registry paths.
_INVENTORY_PAGE = MAX_RESPONSE_BYTES // (2 * 512)


def render_notifications(findings: list[PostureFinding], mode: NotificationMode) -> list[str]:
    """Render the selected cadence without sending or persisting anything."""
    if mode is NotificationMode.PER_EVENT:
        return [
            f"{finding.severity.value.upper()} {finding.area}: {finding.headline}"
            for finding in findings
        ]
    if not findings:
        return ["Fleet posture digest: no findings."]
    counts = ", ".join(
        f"{area}={sum(finding.area == area for finding in findings)}"
        for area in ("compliance", "exposure", "apps", "access")
    )
    return [f"Fleet posture digest: {plural(len(findings), 'finding')} ({counts})."]


def render_notification_footer(mode: NotificationMode, notifications: list[str]) -> list[str]:
    """Render the common no-send notification footer for every brief type."""
    return [
        f"NOTIFY: {mode.value} (rendered, not sent)",
        *(f"  - {notification}" for notification in notifications),
    ]


def build_posture_brief(
    client: GraphPort,
    notify: NotificationMode | str = NotificationMode.DIGEST,
    *,
    now: datetime | None = None,
    kept: Mapping[date, KeptDay] | None = None,
    inventory: KeptInventory | None = None,
) -> PostureBrief:
    """Build a deterministic, receipt-backed point-in-time fleet brief.

    ``kept`` is the sign-in log's days msx's nightly read kept (fleet.signin_history):
    the brief takes those and reads only the rest of the log. ``inventory`` is what the
    inventory sync keeps: a fresh devices or software dataset stands for Graph's devices or
    Defender's software inventory (INV-13)."""
    mode = NotificationMode(notify)
    evidence = _gather(client, now or datetime.now(UTC), kept or {}, inventory)
    findings = _reason(evidence)
    headline = _headline(findings)
    return PostureBrief(
        headline=headline,
        findings=findings,
        notify=mode,
        notifications=render_notifications(findings, mode),
        signin_search=[
            SigninSearch(
                url=read.call.url,
                pages=read.pages,
                rows=read.rows,
                failures=len(read.signins),
                seconds=read.seconds,
                unanswered=read.unanswered,
                kept_at=read.kept_at,
            )
            for read in evidence.signin_reads
        ],
    )


def _midnight(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=UTC)


def signin_plan(
    now: datetime, window: timedelta, kept: Mapping[date, KeptDay]
) -> list[KeptDay | tuple[datetime, datetime]]:
    """The sign-in log from ``now - window`` to ``now``, newest first: each whole UTC day
    msx kept, and a time range to read for each other day.

    Today is always read, and yesterday until the nightly read keeps it, a day after it
    ends (signin_history.SETTLED_AFTER). A day not kept is read alone, as the nightly read
    reads it, and as Learn advises for a throttled sign-in read (sources.GRAPH_THROTTLING:
    "iterate with shorter timespans"). On the pilot tenant (2026-10-27) the nightly read's
    one-day reads took 1.5 s to 93 s, half under 25 s; 26 of 29 answered the first time
    and the rest an hour later. Longer reads ran out of the 100 s bound: 2.9 days from a
    brief that day, 7 days on 2026-10-16, and the 23 days before the last week
    "always" (as reported on 2026-10-27)."""
    start = now - window
    plan: list[KeptDay | tuple[datetime, datetime]] = []
    day = now.astimezone(UTC).date()
    while _midnight(day) + timedelta(days=1) > start:
        end = min(_midnight(day) + timedelta(days=1), now)
        kept_day = kept.get(day) if _midnight(day) + timedelta(days=1) <= now else None
        plan.append(kept_day if kept_day is not None else (max(_midnight(day), start), end))
        day -= timedelta(days=1)
    return plan


def read_signins(
    client: GraphPort, start: datetime, end: datetime, seen: set[str] | None = None
) -> SigninRead:
    """The sign-in log from ``start`` up to ``end``, asked for as the Entra admin center
    asks (diagnosis.signin_list_url): by time range only, so msx keeps the Conditional
    Access failures itself, page by page. A read Microsoft doesn't finish answering in
    time comes back ``unanswered``, with what it read so far."""
    seen = set() if seen is None else seen
    call = ApiCall(method="GET", url=signin_list_url(start, end))
    read = SigninRead(call=call, signins=[], start=start, end=end)
    started = time.monotonic()
    try:
        for page in batched_pages(client, call.url, "Conditional Access blocks across the fleet"):
            read.pages += 1
            read.rows += len(page["value"])
            for item in page["value"]:
                if item.get("id") in seen:  # the ranges share their boundary second
                    continue
                seen.add(item.get("id"))
                if item.get("conditionalAccessStatus") == "failure":
                    read.signins.append(SignIn.model_validate(item))
    except GraphDeadlineExceeded as error:
        # The sign-in log can outlast a call's bound: one 7-day read took 49.7 s and,
        # on a later run, over 100 s on the pilot tenant (2026-10-16). The rest of the
        # brief stands; the access findings say which days went unsearched.
        read.unanswered = str(error)
    read.seconds = round(time.monotonic() - started, 1)
    return read


def _created(signin: SignIn) -> datetime:
    # To the second: Graph writes fractions of a second with up to seven digits.
    return datetime.fromisoformat(signin.createdDateTime[:19]).replace(tzinfo=UTC)


def _kept_read(day: KeptDay, start: datetime, end: datetime, seen: set[str]) -> SigninRead:
    """A kept day as one of the brief's reads, trimmed to the brief's window."""
    signins = [
        signin
        for signin in day.signins
        if start <= _created(signin) < end and signin.id not in seen
    ]
    seen.update(signin.id for signin in signins)
    return SigninRead(
        call=ApiCall(method="GET", url=day.url),
        signins=signins,
        start=max(_midnight(day.day), start),
        end=min(_midnight(day.day) + timedelta(days=1), end),
        pages=day.pages,
        rows=day.rows,
        seconds=day.seconds,
        kept_at=day.read_at,
    )


def _kept_devices(rows: Iterator[dict[str, Any]]) -> list[ManagedDevice | KeptDevice] | None:
    """The kept devices as the brief takes them, or None if one's Compliance isn't mapped."""
    devices: list[ManagedDevice | KeptDevice] = []
    for row in rows:
        state = KEPT_COMPLIANCE.get(str(row.get("Compliance")))
        if state is None:
            LOGGER.info(
                "fleet: a kept device's Compliance %r isn't mapped; reading Intune's devices",
                str(row.get("Compliance"))[:40],
            )
            return None
        devices.append(
            KeptDevice(
                deviceName=str(row.get("Device name") or ""),
                azureADDeviceId=str(row.get("Microsoft Entra Device ID") or ""),
                complianceState=state,
                row={column: row.get(column) for column in KEPT_DEVICE_EVIDENCE},
            )
        )
    return devices


def _gather(
    client: GraphPort,
    now: datetime,
    kept: Mapping[date, KeptDay],
    inventory: KeptInventory | None = None,
) -> _FleetEvidence:
    managed_url = f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices"
    managed_call = ApiCall(method="GET", url=managed_url)
    devices = inventory.devices(_kept_devices) if inventory else None
    devices_kept: KeptSource | None = None
    if devices is not None:
        managed_devices, devices_kept, managed_call = devices.value, devices.source, devices.call
    else:
        managed_devices = [
            ManagedDevice.model_validate(item)
            for item in client.get(managed_url, purpose="fleet compliance inventory")["value"]
        ]

    exploited = _exploited_critical_cves(client)
    machines: list[Machine] = []
    machines_call: ApiCall | None = None
    if exploited:
        # One listing names every machine as Intune does (aadDeviceId); $filter takes
        # one id per call (get-machines), so a call per machine would cost more.
        listing = list_machines(client, "Entra device IDs of exposed machines")
        machines = [Machine.model_validate(item) for item, _ in listing.values()]
        # The join's receipt cites the listing's first request.
        first = f"{MACHINES_URL}?$top={MACHINES_PAGE}&$skip=0"
        machines_call = ApiCall(method="GET", url=first)

    software_call = ApiCall(
        method="GET",
        url=(
            f"{sources.MDE_API}/api/machines/SoftwareInventoryByMachine?pageSize={_INVENTORY_PAGE}"
        ),
    )
    software: list[EndOfSupportSoftware] = []
    refused: str | None = None
    software_kept: KeptSource | None = None
    held = inventory.software(_end_of_support) if inventory else None
    if held is not None:
        software, software_kept, software_call = held.value, held.source, held.call
    else:
        try:
            software = _end_of_support(
                row
                for page in pages(client, software_call.url, "software at or near end of support")
                for row in page["value"]
            )
        except GraphRequestError as error:
            if error.status != 403:
                raise
            refused = str(error)

    retention = signin_retention(client)
    seen: set[str] = set()
    # Every day the tenant keeps, newest first: the days msx kept, and the rest read now.
    signin_reads = [
        _kept_read(item, now - retention.window, now, seen)
        if isinstance(item, KeptDay)
        else read_signins(client, *item, seen)
        for item in signin_plan(now, retention.window, kept)
    ]
    return _FleetEvidence(
        managed_devices=managed_devices,
        managed_devices_call=managed_call,
        devices_kept=devices_kept,
        exploited=exploited,
        machines=machines,
        machines_call=machines_call,
        software=software,
        software_call=software_call,
        software_refused=refused,
        software_kept=software_kept,
        signin_reads=signin_reads,
        retention=retention,
    )


def _exploited_critical_cves(client: GraphPort) -> list[ExploitedCve]:
    """Every critical CVE on a machine in the fleet with a verified public exploit."""
    base = f"{sources.MDE_API}/api/vulnerabilities?$filter=severity eq 'Critical'"
    found: dict[str, tuple[Vulnerability, ApiCall]] = {}
    for url, page in skip_pages(
        client, base, _VULNERABILITY_PAGE, "critical vulnerabilities with verified exploits"
    ):
        for item in page["value"]:
            vulnerability = Vulnerability.model_validate(item)
            if (
                vulnerability.exposedMachines > 0
                and vulnerability.publicExploit
                and vulnerability.exploitVerified
            ):
                found.setdefault(vulnerability.id, (vulnerability, ApiCall(method="GET", url=url)))
    exploited = []
    for vulnerability, call in found.values():
        references_call = ApiCall(
            method="GET",
            url=(
                f"{sources.MDE_API}/api/vulnerabilities/"
                f"{odata.segment(vulnerability.id)}/machineReferences"
            ),
        )
        references = [
            MachineReference.model_validate(item)
            for page in pages(client, references_call.url, "machines exposed to exploited CVE")
            for item in page["value"]
        ]
        exploited.append(
            ExploitedCve(
                vulnerability=vulnerability,
                vulnerability_call=call,
                machines=references,
                machines_call=references_call,
            )
        )
    return sorted(exploited, key=lambda cve: (-len(cve.machines), cve.vulnerability.id))


def _end_of_support(rows: Iterable[dict[str, Any]]) -> list[EndOfSupportSoftware]:
    """Product versions at or near end of support, with the devices they're on, from
    Defender's software inventory rows: read now, or as the inventory sync kept them."""
    devices: dict[tuple[str, str, str, str, str | None], set[str]] = {}
    for row in rows:
        status = row.get("endOfSupportStatus")
        if status not in _PAST_END_OF_SUPPORT | _UPCOMING_END_OF_SUPPORT:
            continue
        key = (
            str(row.get("softwareVendor") or ""),
            str(row.get("softwareName") or ""),
            str(row.get("softwareVersion") or ""),
            str(status),
            row.get("endOfSupportDate"),
        )
        devices.setdefault(key, set()).add(str(row.get("deviceName") or row.get("deviceId")))
    return [
        EndOfSupportSoftware(
            vendor=vendor,
            name=name,
            version=version,
            status=status,
            date=date,
            devices=sorted(names),
        )
        for (vendor, name, version, status, date), names in sorted(devices.items())
    ]


def _reason(evidence: _FleetEvidence) -> list[PostureFinding]:
    # === LLM JUDGMENT SEAM ===
    # A future judgment backend may author prose from this typed evidence. It
    # must return the same typed findings and may not create or alter receipts.
    findings: list[PostureFinding] = []
    findings.extend(_compliance_findings(evidence))
    findings.extend(_exposure_findings(evidence))
    findings.extend(_app_findings(evidence))
    findings.extend(_access_findings(evidence))
    return sorted(findings, key=lambda finding: _SEVERITY_RANK[finding.severity])


def _compliance_findings(evidence: _FleetEvidence) -> list[PostureFinding]:
    by_state: dict[str, list[ManagedDevice | KeptDevice]] = {}
    for device in evidence.managed_devices:
        if device.complianceState in _NOT_INTUNE_EVALUATED:
            continue
        # A value the enum page doesn't list is as good as unknown.
        state = (
            device.complianceState if device.complianceState in _COMPLIANCE_FINDINGS else "unknown"
        )
        by_state.setdefault(state, []).append(device)
    findings = []
    for state, (severity, label, meaning) in _COMPLIANCE_FINDINGS.items():
        # In name order: Graph's order and the kept devices' (the key's) differ, and a
        # change brief compares the detail word for word (INV-13).
        devices = sorted(by_state.get(state, ()), key=lambda device: device.deviceName)
        if not devices:
            continue
        names = ", ".join(device.deviceName for device in devices)
        findings.append(
            PostureFinding(
                area="compliance",
                severity=severity,
                headline=f"{plural(len(devices), 'device')} {label}",
                detail=f"{meaning}: {names}.",
                receipts=[
                    Receipt(
                        claim="Intune devices msx kept (the All devices export)"
                        if evidence.devices_kept
                        else "Intune managed-device compliance inventory",
                        call=evidence.managed_devices_call,
                        evidence=[device.evidence() for device in devices],
                        source=sources.INTUNE_REPORT_NAMES
                        if evidence.devices_kept
                        else sources.MANAGED_DEVICE_GET,
                        kept=evidence.devices_kept,
                    ),
                    Receipt(
                        claim=f"complianceState '{state}': {meaning.split(', ', 1)[0]}",
                        call=evidence.managed_devices_call,
                        evidence={"complianceState": state},
                        source=sources.COMPLIANCE_STATE,
                        kept=evidence.devices_kept,
                    ),
                ],
            )
        )
    return findings


def _exposure_findings(evidence: _FleetEvidence) -> list[PostureFinding]:
    managed_by_aad = {device.azureADDeviceId: device for device in evidence.managed_devices}
    machines_by_id = {machine.id: machine for machine in evidence.machines}
    findings = []
    for cve in evidence.exploited:
        joined = [
            (reference, machines_by_id[reference.id])
            for reference in cve.machines
            if reference.id in machines_by_id
            and machines_by_id[reference.id].aadDeviceId in managed_by_aad
        ]
        intune_name = {
            reference.id: managed_by_aad[str(machine.aadDeviceId)].deviceName
            for reference, machine in joined
        }
        names = [intune_name.get(ref.id, ref.computerDnsName) for ref in cve.machines]
        vulnerability = cve.vulnerability
        receipts = [
            Receipt(
                claim=f"{vulnerability.id} is critical with verified public exploitation",
                call=cve.vulnerability_call,
                evidence=vulnerability.model_dump(),
                source=sources.MDE_VULNERABILITIES_LIST,
            ),
            Receipt(
                claim=f"{plural(len(cve.machines), 'machine')} affected by {vulnerability.id}",
                call=cve.machines_call,
                evidence=[
                    {"id": ref.id, "computerDnsName": ref.computerDnsName} for ref in cve.machines
                ],
                source=sources.MDE_MACHINES_BY_VULN,
            ),
        ]
        if joined and evidence.machines_call is not None:
            # A join of two reads: each side cites the call that returned it.
            receipts.append(
                Receipt(
                    claim="MDE machines joined to Intune by Microsoft Entra device ID",
                    call=evidence.machines_call,
                    evidence=[
                        {"id": machine.id, "aadDeviceId": machine.aadDeviceId}
                        for _, machine in joined
                    ],
                    source=sources.MDE_MACHINES_LIST,
                )
            )
            kept = evidence.devices_kept
            receipts.append(
                Receipt(
                    claim="Intune devices msx kept with those Microsoft Entra device IDs"
                    if kept
                    else "Intune managed devices with those Microsoft Entra device IDs",
                    call=evidence.managed_devices_call,
                    evidence=[
                        {
                            "Microsoft Entra Device ID": machine.aadDeviceId,
                            "Device name": intune_name[reference.id],
                        }
                        if kept
                        else {
                            "azureADDeviceId": machine.aadDeviceId,
                            "deviceName": intune_name[reference.id],
                        }
                        for reference, machine in joined
                    ],
                    source=sources.INTUNE_REPORT_NAMES if kept else sources.MANAGED_DEVICE_GET,
                    kept=kept,
                )
            )
        findings.append(
            PostureFinding(
                area="exposure",
                severity=Severity.CRITICAL,
                headline=(
                    f"Critical CVE {vulnerability.id} exploited, on "
                    f"{plural(len(cve.machines), 'device')}"
                ),
                detail=(
                    f"{vulnerability.id} has a verified public exploit; affected devices: "
                    f"{', '.join(names) or 'none listed by Defender'}."
                ),
                receipts=receipts,
            )
        )
    return findings


def _app_findings(evidence: _FleetEvidence) -> list[PostureFinding]:
    if evidence.software_refused is not None:
        return [
            PostureFinding(
                area="apps",
                severity=Severity.LOW,
                headline="Software end of support not checked",
                detail=(
                    "Defender refused msx's request for the software inventory, so this "
                    "brief says nothing about software past end of support. The app "
                    "registration needs the Defender permission Software.Read."
                ),
                receipts=[
                    Receipt(
                        claim="Defender's software inventory answered 403",
                        call=evidence.software_call,
                        evidence={"error": evidence.software_refused},
                        source=sources.MDE_SOFTWARE_INVENTORY,
                    )
                ],
            )
        ]
    findings = []
    for statuses, severity, label in (
        (_PAST_END_OF_SUPPORT, Severity.MEDIUM, "past end of support"),
        (_UPCOMING_END_OF_SUPPORT, Severity.LOW, "nearing end of support"),
    ):
        software = [item for item in evidence.software if item.status in statuses]
        if not software:
            continue
        findings.append(
            PostureFinding(
                area="apps",
                severity=severity,
                headline=f"{plural(len(software), 'app version')} {label}",
                detail="Defender's software inventory: "
                + "; ".join(
                    f"{product_label(item.vendor, item.name)} {item.version}, {item.status}"
                    + (f" ({item.date[:10]})" if item.date else "")
                    + f", on {plural(len(item.devices), 'device')}"
                    for item in software
                )
                + ".",
                receipts=[
                    Receipt(
                        claim=f"Defender software inventory entries {label}",
                        call=evidence.software_call,
                        evidence=[item.model_dump() for item in software],
                        source=sources.MDE_SOFTWARE_INVENTORY,
                        kept=evidence.software_kept,
                    )
                ],
            )
        )
    return findings


def _blocks(signins: list[SignIn]) -> list[SignIn]:
    return [
        signin
        for signin in signins
        if signin.conditionalAccessStatus == "failure"
        and any(policy.result == "failure" for policy in signin.appliedConditionalAccessPolicies)
    ]


def _failed_policies(signin: SignIn) -> list[AppliedConditionalAccessPolicy]:
    return [
        policy for policy in signin.appliedConditionalAccessPolicies if policy.result == "failure"
    ]


def _missed_days(evidence: _FleetEvidence) -> int:
    """The days of the window Microsoft didn't answer for, a part day counted whole."""
    missed = sum(
        (read.end - read.start for read in evidence.signin_reads if read.unanswered is not None),
        timedelta(),
    )
    return min(evidence.retention.window.days, math.ceil(missed / timedelta(days=1)))


def _unsearched_finding(evidence: _FleetEvidence) -> list[PostureFinding]:
    unanswered = [read for read in evidence.signin_reads if read.unanswered is not None]
    if not unanswered:
        return []
    missed = _missed_days(evidence)
    days = evidence.retention.window.days
    # LOW, as "Software end of support not checked": a gap in what msx looked at, not
    # something found in the fleet.
    return [
        PostureFinding(
            area="access",
            severity=Severity.LOW,
            headline="Conditional Access blocks not fully checked",
            detail=(
                f"Microsoft didn't answer msx's read of {missed} of the last "
                f"{plural(days, 'day')} of "
                "sign-ins in time, so this brief says nothing about Conditional Access "
                f"blocks on {'that day' if missed == 1 else 'those days'}. Run the brief again "
                f"to search {'it' if missed == 1 else 'them'}."
            ),
            receipts=[
                Receipt(
                    claim=f"The sign-in log for {plural(read.days, 'day')} didn't answer in time",
                    call=read.call,
                    evidence={"error": read.unanswered},
                    source=sources.SIGNIN_LIST,
                )
                for read in unanswered
            ],
        )
    ]


def _failures_claim(read: SigninRead) -> str:
    claim = "Conditional Access failures in the sign-in log"
    if read.kept_at is None:
        return claim
    return f"{claim}, as msx's nightly read kept it at {read.kept_at:%Y-%m-%d %H:%M} UTC"


def _access_findings(evidence: _FleetEvidence) -> list[PostureFinding]:
    unsearched = _unsearched_finding(evidence)
    reads = [(read, _blocks(read.signins)) for read in evidence.signin_reads]
    blocked = [signin for _, signins in reads for signin in signins]
    blocked_users = sorted({signin.userPrincipalName for signin in blocked})
    if not blocked_users:
        return unsearched
    failed_policies = sorted(
        {policy.displayName for signin in blocked for policy in _failed_policies(signin)}
    )
    days = evidence.retention.window.days
    edition = evidence.retention.edition
    missed = _missed_days(evidence)
    searched = (
        f"Searched {days - missed} of the last {plural(days, 'day')} of sign-ins ({edition} keeps "
        f"{days}); Microsoft didn't answer for the other {missed}."
        if missed
        else f"Searched the last {plural(days, 'day')} of sign-ins, all that {edition} keeps."
    )
    # The detail names the window in days, not dates, so the same blocks read the
    # same on the next run (snapshot fingerprints compare the detail).
    return [
        PostureFinding(
            area="access",
            severity=Severity.HIGH,
            headline=f"{plural(len(blocked_users), 'user')} blocked by Conditional Access",
            detail=(
                f"Blocked users: {', '.join(blocked_users)}. Failed policies: "
                f"{', '.join(failed_policies)}. {searched}"
            ),
            receipts=[
                *(
                    receipt
                    for read, signins in reads
                    if signins
                    for receipt in (
                        Receipt(
                            claim=_failures_claim(read),
                            call=read.call,
                            evidence=[
                                {
                                    "createdDateTime": signin.createdDateTime,
                                    "userPrincipalName": signin.userPrincipalName,
                                    "conditionalAccessStatus": signin.conditionalAccessStatus,
                                    "status": signin.status.model_dump(),
                                    "failedPolicies": [
                                        policy.model_dump() for policy in _failed_policies(signin)
                                    ],
                                }
                                for signin in signins
                            ],
                            source=sources.SIGNIN_LIST,
                        ),
                        Receipt(
                            claim="Failed Conditional Access policy evaluations",
                            call=read.call,
                            evidence=[
                                policy.model_dump()
                                for signin in signins
                                for policy in _failed_policies(signin)
                            ],
                            source=sources.APPLIED_CA_POLICY,
                        ),
                    )
                ),
                Receipt(
                    claim=f"This tenant keeps sign-in logs {plural(days, 'day')} ({edition})",
                    call=evidence.retention.call,
                    evidence=evidence.retention.evidence
                    or "no Microsoft Entra ID P1 or P2 service plan",
                    source=sources.SIGNIN_RETENTION,
                ),
            ],
        ),
        *unsearched,
    ]


def _headline(findings: list[PostureFinding]) -> str:
    if not findings:
        return "No fleet posture findings."
    return ", ".join(finding.headline for finding in findings) + "."
