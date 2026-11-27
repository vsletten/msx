"""Inventory sync: msx keeps the fleet's inventory, so readers stop asking Microsoft live.

docs/inventory-sync-design.md, whose rules (INV-1 to INV-14) this follows. The ask
(2026-10-27): a continuous Intune inventory export and sync; scoped 2026-10-28 to Intune
devices, Defender vulnerabilities and Defender software inventory, kept in msx and
offered out, with changes kept 30 days.

A person with msx's Operator role turns it on from the Fleet page (INV-1). msx's worker
then reads as that person (their Microsoft connection, as ``signin_history`` reads) every
``CADENCE`` (INV-5), and keeps what it read: each dataset's rows, replaced whole when a read
finishes (INV-9), and the changes between reads (INV-10): Intune's devices, from the admin
center's All devices export (INV-2, INV-7, INV-8), and Defender's vulnerabilities and
software, a page at a time (INV-3, INV-4, INV-6).
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import threading
import time
import uuid
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import islice
from typing import TYPE_CHECKING, Any, Literal, NamedTuple
from urllib.parse import quote
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from msx_agent import sources
from msx_agent.deadline import each_call_bounded
from msx_agent.graph import odata
from msx_agent.graph.live import GraphRequestError, outlives_its_request
from msx_agent.graph.port import GraphPort, download, pages, post_read
from msx_agent.hosting import IDLE_CEILING, POLL_SECONDS, backoff
from msx_agent.jobs import JOB_CALL_S, JOB_CALL_WHY
from msx_agent.m365.context import acting_connection
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired
from msx_agent.persistence import Backend
from msx_agent.persistence.protocols import Document, MaskedDocument
from msx_agent.portal.auth import Role
from msx_agent.wording import plural
from msx_agent.workflow import record, workflow_events

if TYPE_CHECKING:
    from msx_agent.store import TenantStore

LOGGER = logging.getLogger(__name__)

DEVICES = "devices"
VULNERABILITIES = "vulnerabilities"
SOFTWARE = "software"
DATASETS: tuple[str, ...] = (DEVICES, VULNERABILITIES, SOFTWARE)

# Defender regenerates its exports every 6 hours (sources.MDE_VULN_EXPORT: "We refresh
# the Full Software Vulnerabilities Assessment ... every six hours").
DEFENDER_REFRESH = timedelta(hours=6)
# INV-5: a pass more often reads the same snapshot; Intune doesn't document how often
# its export refreshes, so devices go in the same pass. Each pass records what it cost.
CADENCE = DEFENDER_REFRESH
# Owned, as signin_history.RETRY_AFTER: a read that failed is tried again an hour later,
# not at once (the same slow answer again) and not a whole cadence later.
RETRY_AFTER = timedelta(hours=1)
# INV-10 (decided 2026-10-28).
CHANGES_KEPT = timedelta(days=30)
# As signin_history.POOL_SIZE: the loop's own pool, one call at a time, and a spare.
POOL_SIZE = 2
# A read still staging a cadence after it began has had its next pass come due. Pruning
# its run can't lose rows: its commit finds fewer than it staged and keeps nothing.
STAGING_KEPT = CADENCE

EXPORT_JOBS = f"{sources.GRAPH}/v1.0/deviceManagement/reports/exportJobs"
# INV-2: each column msx asks for, with the header the export names it by
# (sources.INTUNE_REPORT_NAMES, DevicesWithInventory: "Requestable Columns" and
# "Columns received"). Nothing else: no phone numbers, IMEI, MEID, ICCID, EID, MAC or
# IP addresses, which nothing in msx reads.
DEVICE_COLUMNS = {
    "DeviceId": "Device ID",
    "DeviceName": "Device name",
    "ReferenceId": "Microsoft Entra Device ID",
    "DeviceType": "OS",
    "OSVersion": "OS version",
    "LastContact": "Last check-in",
    "CreatedDate": "Enrollment date",
    "CompliantState": "Compliance",
    "ManagementAgent": "Managed by",
    "OwnerType": "Ownership",
    "JoinType": "JoinType",
    "IsEncrypted": "Encrypted",
    "Manufacturer": "Manufacturer",
    "Model": "Model",
    "SerialNumber": "Serial number",
    "UPN": "Primary user UPN",
    "ManagementState": "Device state",
    "SkuFamily": "SkuFamily",
    "ManagementAgents": "ManagementAgents",
}
DEVICE_KEY = "Device ID"
# A header the export may still use for a column Learn has since renamed, read as that
# column and kept under Learn's name. On the pilot tenant, 2026-10-28, the export said "Azure
# AD Device ID" where Learn's table says "Microsoft Entra Device ID" (Microsoft renamed
# Azure AD to Microsoft Entra ID in 2023), so either may come.
FORMER_HEADERS = {"Microsoft Entra Device ID": "Azure AD Device ID"}
# Owned: a header row names columns, so a name runs to a few dozen characters and msx
# asked for 19 of them. These bound what a failure repeats if a file's first row isn't
# a header after all.
UNEXPECTED_HEADERS = 10
UNEXPECTED_HEADER_CHARS = 60
# INV-10: it moves every time a device checks in; a device that checked in hasn't changed.
CHECK_IN = "Last check-in"
# INV-10: compared to the second. On the pilot tenant, 2026-10-28, the export gave one device's
# Enrollment date to the whole second (.0000000) on one read and to 100 ns on the next, and
# back on the third: the same second each time, so a device it changed for hadn't changed.
ENROLLED = "Enrollment date"

# INV-6: 10,000 records a page; at Learn's 1 KB a vulnerability record (0.5 KB for
# software), a page stays under graph.live.MAX_RESPONSE_BYTES (16 MiB). Learn's default
# is 50,000 and its maximum 200,000 (sources.MDE_VULN_EXPORT, MDE_SOFTWARE_INVENTORY).
PAGE_SIZE = 10_000
VULNERABILITIES_URL = f"{sources.MDE_API}/api/machines/SoftwareVulnerabilitiesByMachine"
VULNERABILITY_CHANGES_URL = f"{sources.MDE_API}/api/machines/SoftwareVulnerabilityChangesByMachine"
SOFTWARE_URL = f"{sources.MDE_API}/api/machines/SoftwareInventoryByMachine"
# INV-3: a changes read's sinceTime reaches back at most 14 days (sources.MDE_VULN_EXPORT).
CHANGES_REACH = timedelta(days=14)


class _Record(BaseModel):
    """A Defender export record as Learn's table documents it, typed as the table types
    it. Learn: "use only the documented columns", so any other column is dropped. A
    number where a string belongs is read as one (an id Defender sends unquoted)."""

    model_config = ConfigDict(extra="ignore", coerce_numbers_to_str=True)


class VulnerabilityRecord(_Record):
    """The full vulnerabilities export's documented properties, as its JSON names them
    (sources.MDE_VULN_EXPORT, 1.5 Properties)."""

    id: str | None = None
    cveId: str | None = None
    cvssScore: float | None = None
    deviceId: str = Field(min_length=1)
    deviceName: str | None = None
    diskPaths: list[str] | None = None
    exploitabilityLevel: str | None = None
    firstSeenTimestamp: str | None = None
    lastSeenTimestamp: str | None = None
    osPlatform: str | None = None
    rbacGroupName: str | None = None
    recommendationReference: str | None = None
    recommendedSecurityUpdate: str | None = None
    recommendedSecurityUpdateId: str | None = None
    registryPaths: list[str] | None = None
    securityUpdateAvailable: bool | None = None
    softwareName: str | None = None
    softwareVendor: str | None = None
    softwareVersion: str | None = None
    vulnerabilitySeverityLevel: str | None = None


class VulnerabilityChange(VulnerabilityRecord):
    """A changes export record: the full export's properties, and what a change adds
    (3.5 Properties)."""

    eventTimestamp: str
    isOnboarded: bool | None = None
    status: str


class SoftwareRecord(_Record):
    """The software export's documented properties (sources.MDE_SOFTWARE_INVENTORY,
    1.5). Its records have no id."""

    deviceId: str = Field(min_length=1)
    deviceName: str | None = None
    diskPaths: list[str] | None = None
    endOfSupportDate: str | None = None
    endOfSupportStatus: str | None = None
    numberOfWeaknesses: int | None = None
    osPlatform: str | None = None
    rbacGroupName: str | None = None
    registryPaths: list[str] | None = None
    softwareFirstSeenTimestamp: str | None = None
    softwareName: str | None = None
    softwareVendor: str | None = None
    softwareVersion: str | None = None


VULNERABILITY_COLUMNS = tuple(VulnerabilityRecord.model_fields)
SOFTWARE_COLUMNS = tuple(SoftwareRecord.model_fields)
# Defender's statuses (3.5 Properties, Status), as msx's changes name them.
STATUSES = {"New": "new", "Fixed": "fixed", "Updated": "updated"}
# "an entry for every unique combination of DeviceId, SoftwareVendor, SoftwareName,
# SoftwareVersion" for software, "and CVEID" for vulnerabilities.
SOFTWARE_KEY = ("deviceId", "softwareVendor", "softwareName", "softwareVersion")
VULNERABILITY_KEY = (*SOFTWARE_KEY, "cveId")


class InventoryReadFailed(RuntimeError):
    """A dataset's read didn't finish; the rows it kept before stay (INV-9)."""


class Stopped(Exception):
    """The worker is stopping: the pass ends without keeping anything."""


class Kept(BaseModel):
    """A dataset's last read that finished (INV-11)."""

    # When Microsoft produced the data, as far as it says. Neither Intune's export nor
    # Defender's JSON exports say, so it's when msx asked ("requested").
    produced_at: datetime
    produced: Literal["requested"]
    read_at: datetime
    rows: int
    requests: int
    seconds: float
    changes: int
    # When msx asked for the last whole read. Every read is whole now (INV-3); the
    # vulnerabilities kept before were read whole weekly and as Defender's changes between.
    baseline_at: datetime | None = None


class Failed(BaseModel):
    """A dataset's latest read that didn't finish, and what it cost (INV-5)."""

    error: str
    at: datetime
    retry_at: datetime
    requests: int = 0
    seconds: float = 0.0


class Dataset(BaseModel):
    kept: Kept | None = None
    failed: Failed | None = None


class Sync(BaseModel):
    """Who the sync acts as on one tenant, and each dataset's last pass."""

    tenant: str
    person_id: str
    name: str
    since: datetime
    # This sync, from turning it on until it's stopped or turned on again.
    generation: str
    # Replaced by every write. A write names the fence it read and lands only while it's
    # still the stored one: a pass under a sync someone stopped, turned on again or
    # another pass wrote keeps nothing (INV-1).
    fence: str
    # Why it can't act as this person any more; a person turns it on again as themselves.
    paused: str | None = None
    datasets: dict[str, Dataset] = {}


def sync(backend: Backend, tenant: str) -> Sync | None:
    try:
        doc = backend.inventory.sync(tenant)
    except MaskedDocument:
        return None  # a masked copy of the database: nothing kept
    return Sync.model_validate(doc) if doc else None


def _syncs(backend: Backend) -> list[Sync]:
    return [Sync.model_validate(doc) for doc in backend.inventory.syncs()]


def _event(name: str, current: Sync, *, failed: bool = False, **attrs: str | int | float) -> None:
    """One step of the sync, as a workflow event: ids and counts, never the person."""
    record(
        name,
        f"inventory:{current.generation}",
        related=[f"tenant:{current.tenant}"],
        failed=failed,
        attrs=attrs,
    )


def keep(backend: Backend, tenant: str, person_id: str, name: str, now: datetime) -> Sync:
    """Sync ``tenant``'s inventory as this person from now on.

    What an earlier sync kept stays: those rows were read all the same. The repository
    carries its datasets over in the write itself, so a pass or a stop in between
    can't leave the new sync claiming rows that aren't there."""
    started = Sync(
        tenant=tenant,
        person_id=person_id,
        name=name,
        since=now,
        generation=uuid.uuid4().hex,
        fence=uuid.uuid4().hex,
    )
    current = Sync.model_validate(backend.inventory.start(tenant, started.model_dump(mode="json")))
    _event("inventory.started", current)
    return current


def stop(backend: Backend, tenant: str) -> None:
    """Stop syncing ``tenant``, and let go of everything kept (INV-1). A pass under way
    then finds its sync gone, and its commit keeps nothing."""
    current = sync(backend, tenant)
    backend.inventory.drop(tenant)
    if current is not None:
        _event("inventory.stopped", current)


def due_at(state: Dataset | None, since: datetime) -> datetime:
    """When a dataset is next read: ``CADENCE`` after its last read finished, at once if
    never read, and never before a failed read's ``retry_at``."""
    if state is None:
        return since
    at = state.kept.read_at + CADENCE if state.kept else since
    if state.failed and (state.kept is None or state.failed.at > state.kept.read_at):
        at = state.failed.retry_at
    return at


def next_due(backend: Backend, syncs: list[Sync] | None = None) -> datetime | None:
    """When the next read of any synced tenant is due; None: nothing to read."""
    times = [
        due_at(current.datasets.get(dataset), current.since)
        for current in (_syncs(backend) if syncs is None else syncs)
        if current.paused is None
        for dataset in DATASETS
    ]
    return min(times, default=None)


def _written(current: Sync, **changes: Any) -> Sync:
    """``current`` with these changes, as its next write stores it (a new fence)."""
    return current.model_copy(update={**changes, "fence": uuid.uuid4().hex})


def _update(backend: Backend, current: Sync, **changes: Any) -> Sync | None:
    """Write the sync with these changes if it's still as ``current`` read it: the sync
    as written, or None when someone else wrote it first."""
    updated = _written(current, **changes)
    if backend.inventory.update(current.tenant, current.fence, updated.model_dump(mode="json")):
        return updated
    return None


def _pause(backend: Backend, current: Sync, why: str) -> None:
    if _update(backend, current, paused=why) is not None:
        _event("inventory.paused", current, failed=True)


def _refused(error: Exception) -> bool:
    """Microsoft refused the person, not the moment: every read would be refused alike.
    A 401 or 403 means their role doesn't read Intune's reports (docs/m365-permissions.md
    M1, M2)."""
    if isinstance(error, (AuthorizationExpired, ApiNotGranted)):
        return True
    return isinstance(error, GraphRequestError) and error.status in (401, 403)


def _signed_out(error: Exception) -> bool:
    """The person's Microsoft sign-in no longer works for anything: the sync pauses. A
    refusal of one dataset (403, or an API msx wasn't granted) fails that dataset's read
    instead (INV-1): Defender can refuse a person Intune lets read, and a tenant can
    lose Defender while it keeps Intune."""
    if isinstance(error, AuthorizationExpired):
        return True
    return isinstance(error, GraphRequestError) and error.status == 401


def parse_devices(data: bytes) -> dict[str, dict[str, str]]:
    """The devices in an All devices export's zip (one CSV), keyed by Intune's device ID,
    with only the columns msx asked for. A header missing fails the read, naming it."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        files = [name for name in archive.namelist() if not name.endswith("/")]
        if len(files) != 1:
            raise InventoryReadFailed(
                f"Intune's export of devices held {plural(len(files), 'file')}, "
                "where msx expects one"
            )
        with archive.open(files[0]) as raw:
            reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8-sig", newline=""))
            received = reader.fieldnames or []
            # Each column msx keeps, and the header the export gives it.
            source = {
                header: header if header in received else FORMER_HEADERS.get(header)
                for header in DEVICE_COLUMNS.values()
            }
            missing = [header for header, given in source.items() if given not in received]
            if missing:
                # The columns it had that msx didn't expect, by name only: a header Learn
                # names one way and the export another shows up here (as "Azure AD Device
                # ID" did on the pilot tenant, 2026-10-28). Taken lazily, so a malformed header
                # row costs no more than the reader's own.
                expected = set(DEVICE_COLUMNS.values()) | set(FORMER_HEADERS.values())
                others = list(
                    islice(
                        (
                            header[:UNEXPECTED_HEADER_CHARS]
                            for header in received
                            if header not in expected
                        ),
                        UNEXPECTED_HEADERS,
                    )
                )
                raise InventoryReadFailed(
                    "Intune's export of devices has no column "
                    + ", ".join(missing)
                    + "; the columns it had that msx didn't ask for: "
                    + (", ".join(others) or "none")
                )
            devices: dict[str, dict[str, str]] = {}
            for row in reader:
                # Postgres can't keep a NUL in jsonb text, and no column means one.
                device = {
                    header: (row[given] or "").replace("\x00", "")
                    for header, given in source.items()
                }
                key = device[DEVICE_KEY]
                if not key:
                    raise InventoryReadFailed(
                        "Intune's export of devices has a row without a Device ID"
                    )
                if key in devices:
                    raise InventoryReadFailed(
                        "Intune's export of devices lists a Device ID more than once"
                    )
                devices[key] = device
    return devices


@dataclass(frozen=True)
class _Reading:
    """What a dataset's read works with: it stages what it reads under ``run``."""

    backend: Backend
    client: GraphPort
    tenant: str
    run: str
    # The dataset's last read that finished, if any.
    kept: Kept | None
    clock: Callable[[], datetime]
    wait: Callable[[float], bool]


class Read(NamedTuple):
    """A dataset's read that finished, whole (INV-3): when msx asked, how much it staged,
    and how to keep it. Its rows replace the kept ones, and the changes between them are
    recorded (``ignore``: the columns not compared; None, none; ``to_the_second``: the
    times compared without their fraction of a second). Defender's changes it staged are
    recorded too."""

    produced_at: datetime
    staged: int
    ignore: tuple[str, ...] | None = None
    to_the_second: tuple[str, ...] = ()


def _read_devices(reading: _Reading) -> Read:
    """Ask Intune for the All devices export, wait for it, and read it (INV-2, INV-7,
    INV-8)."""
    client, clock, wait = reading.client, reading.clock, reading.wait
    job = post_read(
        client,
        EXPORT_JOBS,
        {"reportName": "DevicesWithInventory", "format": "csv", "select": list(DEVICE_COLUMNS)},
    )
    give_up = clock() + CADENCE
    # A look every POLL_SECONDS (10 s) is 6 a minute: with the request that asked, under
    # the export API's 8 requests a user a minute (sources.INTUNE_REPORT_EXPORT).
    while job.get("status") not in ("completed", "failed"):
        if clock() >= give_up:
            raise InventoryReadFailed(
                "Intune's export of devices was still running when the next pass came due"
            )
        if wait(POLL_SECONDS):
            raise Stopped
        job = client.get(f"{EXPORT_JOBS}/{odata.segment(str(job['id']))}")
    if job["status"] == "failed":
        raise InventoryReadFailed("Intune's export of devices failed")
    if not isinstance(job.get("url"), str):
        raise InventoryReadFailed("Intune's export of devices completed without a file")
    try:
        data = download(client, job["url"])
    except GraphRequestError as error:
        # The storage host refusing the link (an expired signature, say) is about the
        # file, not the person: a failed read, never a pause.
        raise InventoryReadFailed(f"The export's file didn't download: {error}") from error
    devices = parse_devices(data)
    # parse_devices refused a Device ID listed twice, so none repeats here.
    reading.backend.inventory.stage(reading.run, reading.tenant, DEVICES, devices)
    return Read(
        datetime.fromisoformat(str(job["requestDateTime"])),
        len(devices),
        ignore=(CHECK_IN,),
        to_the_second=(ENROLLED,),
    )


def _clean(value: Any) -> Any:
    """``value`` without NULs: Postgres can't keep one in jsonb text."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {key: _clean(item) for key, item in value.items()}
    return value


def _records(page: dict[str, Any], dataset: str) -> list[Any]:
    """A page's records. A page without its list fails the read: taken as empty, a full
    read would replace every kept row with nothing."""
    value = page.get("value")
    if not isinstance(value, list):
        raise InventoryReadFailed(f"Defender's export of {dataset} sent a page without its records")
    return value


def _documented(item: Any, model: type[_Record], dataset: str) -> dict[str, Any]:
    """A Defender record as Learn documents it. One that isn't fails the read, naming its
    fields and never their values (the failure is logged and shown)."""
    try:
        record = model.model_validate(item)
    except ValidationError as error:
        fields = sorted(
            {
                ".".join(str(part) for part in detail["loc"]) or "record"
                for detail in error.errors(include_input=False)
            }
        )
        raise InventoryReadFailed(
            f"Defender's export of {dataset} has a record msx can't read: " + ", ".join(fields)
        ) from None
    return _clean(record.model_dump())


def _vulnerability_key(row: dict[str, Any]) -> str:
    # Learn's unique combination, not Defender's id: the id names device, software,
    # version and CVE but not the vendor (sources.MDE_VULN_EXPORT, 3.1.0), so two vendors'
    # products of one name and version would share it. As JSON, as software's key.
    return json.dumps([row[column] for column in VULNERABILITY_KEY])


def _software_key(row: dict[str, Any]) -> str:
    # As JSON, so no name or version can run into the next.
    return json.dumps([row[column] for column in SOFTWARE_KEY])


def _stage_rows(
    reading: _Reading,
    dataset: str,
    url: str,
    model: type[_Record],
    key_of: Callable[[dict[str, Any]], str],
) -> int:
    """Stage every record of a Defender export, a page at a time (INV-6); how many."""
    # Which record, by name only: its key names a device and its software.
    twice = f"Defender's export of {dataset} lists a record more than once"
    staged = 0
    for page in pages(reading.client, url, f"inventory: {dataset}"):
        rows: dict[str, Document] = {}
        for item in _records(page, dataset):
            row = _documented(item, model, dataset)
            key = key_of(row)
            if key in rows:
                raise InventoryReadFailed(twice)
            rows[key] = row
        if reading.backend.inventory.stage(reading.run, reading.tenant, dataset, rows):
            raise InventoryReadFailed(twice)
        staged += len(rows)
        if reading.wait(0):
            raise Stopped
    return staged


def _defender_time(value: Any) -> datetime:
    """A Defender time such as "2020-11-03 10:13:34.8476880". It names no zone; msx takes
    UTC. It only orders a row's changes and dates them for the 30 days kept, so a zone's
    few hours couldn't change what's kept."""
    try:
        at = datetime.fromisoformat(str(value))
    except ValueError as error:
        raise InventoryReadFailed(
            "Defender's changes of vulnerabilities have a time msx can't read: "
            + str(value)[:UNEXPECTED_HEADER_CHARS]
        ) from error
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def _stage_changes(reading: _Reading, since: datetime) -> int:
    """Stage Defender's vulnerability changes since ``since``, a page at a time; how many
    weren't staged already (overlapping periods repeat them, INV-3)."""
    url = (
        f"{VULNERABILITY_CHANGES_URL}?sinceTime="
        + quote(since.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), safe="")
        + f"&pageSize={PAGE_SIZE}"
    )
    staged = 0
    for page in pages(reading.client, url, f"inventory: {VULNERABILITIES} changes"):
        changes: list[Document] = []
        for item in _records(page, VULNERABILITIES):
            doc = _documented(item, VulnerabilityChange, VULNERABILITIES)
            change = STATUSES.get(str(doc["status"]))
            if change is None:
                raise InventoryReadFailed(
                    "Defender's changes of vulnerabilities have a status msx doesn't know: "
                    + str(doc["status"])[:UNEXPECTED_HEADER_CHARS]
                )
            changes.append(
                {
                    "key": _vulnerability_key(doc),
                    "change": change,
                    "at": _defender_time(doc["eventTimestamp"]).isoformat(),
                    "doc": doc,
                }
            )
        staged += reading.backend.inventory.stage_changes(
            reading.run, reading.tenant, VULNERABILITIES, changes
        )
        if reading.wait(0):
            raise Stopped
    return staged


def _changes_since(kept: Kept | None, now: datetime) -> datetime | None:
    """Where the next changes read starts (INV-3): 6 hours before msx asked for the last
    read, since what Defender serves may be the snapshot of up to 6 hours before. None
    with no read yet, or when that's past the changes export's 14 days."""
    if kept is None:
        return None
    since = kept.produced_at - DEFENDER_REFRESH
    return since if since >= now - CHANGES_REACH else None


def _read_vulnerabilities(reading: _Reading) -> Read:
    """Defender's vulnerabilities (INV-3): its changes since the last read, recorded, and
    the whole export, which the rows become. Defender's changes alone can leave a fixed
    CVE, so they change no row; a whole read after a gap (the worker down, reads failing)
    still records what changed in it."""
    asked = reading.clock()
    since = _changes_since(reading.kept, asked)
    staged = _stage_changes(reading, since) if since is not None else 0
    url = f"{VULNERABILITIES_URL}?pageSize={PAGE_SIZE}"
    # After the changes: Defender works out a changes period once the snapshot it ends at
    # is done, so the snapshot read now is at least as new as any change just read.
    staged += _stage_rows(reading, VULNERABILITIES, url, VulnerabilityRecord, _vulnerability_key)
    # INV-10: the vulnerabilities' changes are Defender's own, not msx's comparison.
    return Read(asked, staged, ignore=None)


def _read_software(reading: _Reading) -> Read:
    """Defender's software inventory, whole (INV-4)."""
    asked = reading.clock()
    url = f"{SOFTWARE_URL}?pageSize={PAGE_SIZE}"
    staged = _stage_rows(reading, SOFTWARE, url, SoftwareRecord, _software_key)
    return Read(asked, staged, ignore=())


_READERS: dict[str, Callable[[_Reading], Read]] = {
    DEVICES: _read_devices,
    VULNERABILITIES: _read_vulnerabilities,
    SOFTWARE: _read_software,
}


def _unstage(backend: Backend, run: str) -> None:
    """Drop a read's staging; if that fails too, ``prune_staging`` drops it later."""
    try:
        backend.inventory.unstage(run)
    except Exception:
        LOGGER.exception("inventory: dropping a read's staging failed")


def _read(
    backend: Backend,
    client: GraphPort,
    current: Sync,
    dataset: str,
    clock: Callable[[], datetime],
    wait: Callable[[float], bool],
) -> Sync:
    """Read one dataset and keep it, or record why not; the sync as it now stands.

    Raises ``Stopped`` when someone else wrote the sync first (a stop, a person turning
    it on again, another worker's pass): this pass then keeps nothing."""
    state = current.datasets.get(dataset) or Dataset()
    began = time.monotonic()
    requests_before = getattr(client, "request_attempts", 0)
    run = uuid.uuid4().hex

    def cost() -> tuple[int, float]:
        """The read's requests and seconds so far (INV-5)."""
        requests = getattr(client, "request_attempts", 0) - requests_before
        return requests, round(time.monotonic() - began, 1)

    try:
        read = _READERS[dataset](
            _Reading(backend, client, current.tenant, run, state.kept, clock, wait)
        )
        now = clock()
        requests, seconds = cost()
        written: list[Sync] = []

        def keeping(rows: int, changes: int) -> Document:
            """The sync as this read leaves it, once the commit has counted."""
            kept = Kept(
                produced_at=read.produced_at,
                produced="requested",
                read_at=now,
                rows=rows,
                requests=requests,
                seconds=seconds,
                changes=changes,
                baseline_at=read.produced_at,
            )
            written.append(
                _written(current, datasets={**current.datasets, dataset: Dataset(kept=kept)})
            )
            return written[-1].model_dump(mode="json")

        counted = backend.inventory.replace(
            current.tenant,
            current.fence,
            dataset,
            run,
            staged=read.staged,
            at=now,
            # The first read is the baseline: nothing before it to have changed from.
            ignore=read.ignore if state.kept else None,
            to_the_second=read.to_the_second,
            doc=keeping,
            prune_before=now - CHANGES_KEPT,
        )
        if counted is None:
            raise Stopped
    except Stopped:
        _unstage(backend, run)
        raise
    except Exception as error:
        _unstage(backend, run)
        if _signed_out(error):
            raise  # about the person, not the dataset: the pass pauses
        # A read or a commit that failed: the rows kept before stay (INV-9), and the
        # page says why.
        LOGGER.exception("inventory: reading %s's %s failed", current.tenant, dataset)
        now = clock()
        requests, seconds = cost()
        failed = Failed(
            # Postgres can't keep a NUL in jsonb text, wherever the message got one.
            error=str(error).replace("\x00", ""),
            at=now,
            retry_at=now + RETRY_AFTER,
            requests=requests,
            seconds=seconds,
        )
        recorded = _update(
            backend,
            current,
            datasets={**current.datasets, dataset: state.model_copy(update={"failed": failed})},
        )
        if recorded is None:
            raise Stopped from error
        _event("inventory.read", current, failed=True, dataset=dataset)
        return recorded
    rows, changes = counted
    LOGGER.info(
        "inventory: kept %d %s of %s in %.1f s (%d changes)",
        rows,
        dataset,
        current.tenant,
        seconds,
        changes,
        extra={"inventory_dataset": dataset, "inventory_rows": rows},
    )
    _event("inventory.read", current, dataset=dataset, rows=rows, changes=changes)
    return written[-1]


def sync_all(
    store: TenantStore,
    *,
    wait: Callable[[float], bool],
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> int:
    """Read every due dataset of every synced tenant; return how many were kept.

    ``wait(seconds)`` sleeps between looks at an export job and answers True when the
    worker is stopping (``threading.Event.wait``)."""
    if store.m365 is None:
        return 0  # no tenant here (e.g. a laptop): nothing to read
    kept = 0
    store.backend.inventory.prune_staging(clock() - STAGING_KEPT)
    for current in _syncs(store.backend):
        # INV-10: 30 days, whether or not a pass succeeds (a paused sync's too).
        store.backend.inventory.prune(current.tenant, clock() - CHANGES_KEPT)
        if current.paused is None:
            kept += _sync_tenant(store, current, clock, wait)
    return kept


def _sync_tenant(
    store: TenantStore,
    current: Sync,
    clock: Callable[[], datetime],
    wait: Callable[[float], bool],
) -> int:
    runtime = store.m365
    assert runtime is not None
    backend = store.backend
    due = [d for d in DATASETS if due_at(current.datasets.get(d), current.since) <= clock()]
    if not due:
        return 0
    connection = runtime.connections.get(UUID(current.person_id))
    if connection is None or not runtime.live(connection) or connection.tenant_id != current.tenant:
        _pause(
            backend,
            current,
            f"{current.name} is no longer signed in to Microsoft on msx, so the inventory "
            "sync can't act as them.",
        )
        return 0
    token = acting_connection.set(connection)
    kept = 0
    try:
        # As a background job's calls are: each its own bound, no request's deadline.
        with outlives_its_request(), each_call_bounded(JOB_CALL_S, JOB_CALL_WHY):
            # Turning it on takes msx's Operator role (portal.auth); losing it stops it,
            # as the roles Entra confirms now say.
            verified = runtime.verified(connection)
            if verified is None or runtime.role(verified) < Role.operator:
                _pause(
                    backend,
                    current,
                    f"{current.name} no longer has msx's Operator role, which the inventory "
                    "sync needs.",
                )
                return 0
            client = store.client()
            for dataset in due:
                updated = _read(backend, client, current, dataset, clock, wait)
                if updated.datasets[dataset].failed is None:
                    kept += 1
                current = updated
    except Stopped:
        pass
    except Exception as error:
        if not _refused(error):
            raise
        _pause(backend, current, f"Microsoft refused the inventory sync as {current.name}: {error}")
    finally:
        acting_connection.reset(token)
    return kept


def latest_failure(state: Dataset | None) -> str | None:
    """Why the dataset's latest read failed, when that's newer than its rows (INV-9)."""
    failed = state.failed if state else None
    if failed is None or (state.kept is not None and failed.at <= state.kept.read_at):
        return None
    return failed.error


def status(backend: Backend, tenant: str, now: datetime) -> dict[str, Any]:
    """What the Fleet page shows of the inventory sync on ``tenant`` (INV-11)."""
    current = sync(backend, tenant)
    datasets: dict[str, Any] = {}
    for dataset in DATASETS:
        state = current.datasets.get(dataset) if current else None
        kept, failed = (state.kept, state.failed) if state else (None, None)
        due = due_at(state, current.since) if current else None
        if current and kept is None and failed is None:
            # Never read: due at once, but with nothing synced the loop (run) slept its
            # idle ceiling, so the first read starts within that of turning it on.
            due = current.since + timedelta(seconds=IDLE_CEILING)
        datasets[dataset] = {
            "rows": kept.rows if kept else None,
            "produced_at": kept.produced_at.isoformat() if kept else None,
            "produced": kept.produced if kept else None,
            "read_at": kept.read_at.isoformat() if kept else None,
            "seconds": kept.seconds if kept else None,
            "requests": kept.requests if kept else None,
            "changes": kept.changes if kept else None,
            "error": latest_failure(state),
            "next_at": None
            if current is None or current.paused
            else due.isoformat()
            if due
            else None,
        }
    return {
        "keeping": current is not None,
        "syncer": None
        if current is None
        else {"name": current.name, "since": current.since.isoformat(), "paused": current.paused},
        "cadence_hours": CADENCE.total_seconds() / 3600,
        "changes_kept_days": CHANGES_KEPT.days,
        "datasets": datasets,
    }


def own_store() -> TenantStore:
    """A store on the loop's own database pool (``POOL_SIZE``), or the file backend
    without a database."""
    from msx_agent.store import TenantStore

    url = os.environ.get("DATABASE_URL")
    if not url:
        return TenantStore()
    from msx_agent.persistence.pg import PgBackend

    return TenantStore(backend=PgBackend(url, max_size=POOL_SIZE))


def run(
    store_factory: Callable[[], TenantStore],
    stop_event: threading.Event,
    *,
    once: bool = False,
) -> None:
    """The worker's inventory loop: read what's due, then sleep until the next read is,
    at most ``IDLE_CEILING``; after a pass that raised, the worker recipe's backoff.

    Its own thread and database pool (``worker.run``, ``own_store``), as the sign-in
    history's, so a long export never holds up the main loop."""
    from msx_agent.m365.runtime import install_m365

    delay = POLL_SECONDS
    while not stop_event.is_set():
        store = store_factory()
        try:
            install_m365(store)
            with workflow_events():
                sync_all(store, wait=stop_event.wait)
            now = datetime.now(UTC)
            due = next_due(store.backend)
            delay = IDLE_CEILING if due is None else (due - now).total_seconds()
            delay = min(IDLE_CEILING, max(POLL_SECONDS, delay))
        except Exception:
            if once:
                raise
            delay = backoff(delay)
            LOGGER.exception("inventory pass failed; retrying in %.0f s", delay)
        finally:
            if store.m365 is not None:
                store.m365.close()
            store.backend.close()
        if once:
            return
        stop_event.wait(delay)


__all__ = [
    "CADENCE",
    "CHANGES_KEPT",
    "DATASETS",
    "DEVICE_COLUMNS",
    "DEVICES",
    "EXPORT_JOBS",
    "FORMER_HEADERS",
    "PAGE_SIZE",
    "RETRY_AFTER",
    "SOFTWARE",
    "VULNERABILITIES",
    "VULNERABILITY_KEY",
    "SoftwareRecord",
    "VulnerabilityChange",
    "VulnerabilityRecord",
    "Dataset",
    "Failed",
    "Kept",
    "Read",
    "Sync",
    "due_at",
    "keep",
    "next_due",
    "own_store",
    "parse_devices",
    "run",
    "status",
    "stop",
    "sync",
    "sync_all",
]
