"""Who and what the scenarios can be run on: the acting tenant's own subjects.

Users come from Entra, CVEs from Defender's findings on the tenant's devices and
releases from Intune's quality update catalog. Nothing here is a hard-coded subject.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

import httpx
from pydantic import BaseModel, Field

from msx_agent import sources
from msx_agent.chassis.receipts import KeptSource
from msx_agent.graph import odata
from msx_agent.graph.live import GraphDeadlineExceeded
from msx_agent.graph.port import GraphPort, pages, skip_pages
from msx_agent.wording import plural

if TYPE_CHECKING:
    # The sync reaches the portal, which reaches this module: a reader is passed in.
    from msx_agent.fleet.inventory_read import KeptInventory

# Defender's severities, worst first (machinesVulnerabilities `severity`).
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
USERS_URL = f"{sources.GRAPH}/v1.0/users"
USER_FIELDS = "id,displayName,userPrincipalName,accountEnabled"
# Learn's List users (sources.USER_LIST) supports `startsWith` by default, with no
# ConsistencyLevel header, on displayName, userPrincipalName and mail
# (sources.USER_FILTERS). A search is the first page of matches, asked for one past what
# the Diagnose picker shows to know that more match. Owned: a dozen cards are a scan, not
# a list; past them the picker says so and the person types more of the name.
USER_SEARCH_SHOWN = 12
_USER_SEARCH_FIELDS = ("displayName", "userPrincipalName", "mail")
# https://learn.microsoft.com/graph/api/intune-softwareupdate-windowsupdatecatalogitem-list?view=graph-rest-beta
CATALOG_URL = f"{sources.GRAPH}/beta/deviceManagement/windowsUpdateCatalogItems"
# https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities-by-machines
MACHINE_VULNERABILITIES_URL = f"{sources.MDE_API}/api/vulnerabilities/machinesVulnerabilities"
# The page documents `$skip` and "`$stop` with max value of 10,000" (`$top`) but no
# nextLink, so the list is read 10,000 rows at a time (graph.port.skip_pages).
MACHINE_VULNERABILITIES_PAGE = 10_000


class TenantUser(BaseModel):
    upn: str
    name: str
    hint: str


class QualityRelease(BaseModel):
    """An expeditable Windows quality update, as an expedite policy names it."""

    release: str
    name: str
    kb: str | None = None


def product_label(vendor: str | None, product: str | None) -> str:
    """Defender's vendor and product as one name: the vendor leads only when it adds
    something ("microsoft edge_chromium-based", but "openssl", not "openssl openssl")."""
    lead = vendor if vendor and vendor != product else None
    return " ".join(part for part in (lead, product) if part) or "software Defender doesn't name"


class UnfixedProduct(BaseModel):
    """Software Defender reports a CVE in with no fixing KB, so no KB (no Windows quality
    update) fixes it there: "If the vulnerability has a fixing KB, it will appear in the
    response" (https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities-by-machines).
    Updating the software fixes it."""

    vendor: str | None = None
    product: str | None = None
    # Distinct productVersion values, oldest first.
    versions: list[str] = Field(default_factory=list)
    # The Defender machines (machineId) with a row for this software.
    machine_ids: list[str] = Field(default_factory=list)


class ExposedCve(BaseModel):
    id: str
    severity: str
    exposed_machines: int
    hint: str
    # The KBs Defender names as the CVE's fix on any device; none means no Windows
    # quality update fixes it (UnfixedProduct).
    fixing_kbs: list[str] = Field(default_factory=list)
    unfixed_products: list[UnfixedProduct] = Field(default_factory=list)


class CveListRead(BaseModel):
    """What reading Defender's whole machinesVulnerabilities list cost, so the next bound
    on it comes from a measurement. ``requests`` counts the HTTP request attempts made for
    it (``LiveGraphClient.request_attempts``), throttled retries and linked pages
    included. An attempt counts once it starts, even if its connection then fails before
    anything is sent. A client that doesn't count attempts reports its requests of
    ``MACHINE_VULNERABILITIES_PAGE`` rows instead. ``pages`` counts the pages Defender
    answered with (an empty last one included), ``rows`` every row, and ``seconds`` the
    time the read took.

    With ``kept``, the list came from the vulnerabilities msx's inventory sync kept
    (INV-13): ``url`` is the export the sync reads, ``requests`` is 0 (none was made now),
    and ``pages`` and ``rows`` count what was read from the store."""

    url: str
    requests: int
    pages: int
    rows: int
    seconds: float
    kept: KeptSource | None = None


class ExposedCves(BaseModel):
    cves: list[ExposedCve]
    read: CveListRead


def kb_number(value: Any) -> str | None:
    """A KB id as its digits ("KB5062553" and "5062553" are one article), or None: for a
    machinesVulnerabilities ``fixingKbId``, None means the row names no fixing KB."""
    if value is None:
        return None
    digits = str(value).strip().upper().removeprefix("KB")
    return digits if digits.isdigit() else None


def _version_key(version: str) -> list[tuple[int, int | str]]:
    """Numeric parts compare as numbers, so 3.10 sorts after 3.9."""
    parts = re.split(r"[.\-_+]", version)
    return [(0, int(part)) if part.isdigit() else (1, part) for part in parts]


def unfixed_products(rows: Iterable[dict[str, Any]]) -> list[UnfixedProduct]:
    """The software in ``rows`` (machinesVulnerabilities) whose row names no fixing KB, one
    entry per vendor and product, with every version and machine Defender reports."""
    found: dict[tuple[str, str], tuple[set[str], set[str]]] = {}
    for row in rows:
        if kb_number(row.get("fixingKbId")) is not None:
            continue
        key = (str(row.get("productVendor") or ""), str(row.get("productName") or ""))
        versions, machines = found.setdefault(key, (set(), set()))
        if row.get("productVersion"):
            versions.add(str(row["productVersion"]))
        if row.get("machineId"):
            machines.add(str(row["machineId"]))
    return [
        UnfixedProduct(
            vendor=vendor or None,
            product=product or None,
            versions=sorted(versions, key=_version_key),
            machine_ids=sorted(machines),
        )
        for (vendor, product), (versions, machines) in sorted(found.items())
    ]


class UserSearch(BaseModel):
    """One page of users matching what someone typed, and whether more match."""

    users: list[TenantUser]
    more: bool


def search_users(client: GraphPort, text: str) -> UserSearch:
    """Users whose display name, UPN or email starts with ``text``, by display name.

    The tenant's whole user list never loads: a tenant of tens of thousands of users
    is dozens of 999-user pages, which every page load used to read before anyone
    chose a user. Only the first page of matches is read."""
    term = odata.literal(text)
    match = " or ".join(f"startswith({field},'{term}')" for field in _USER_SEARCH_FIELDS)
    url = f"{USERS_URL}?$filter={match}&$select={USER_FIELDS}&$top={USER_SEARCH_SHOWN + 1}"
    found = pages(client, url, purpose="find a user to diagnose")
    try:
        first = next(found, {"value": []})["value"]
    finally:
        found.close()  # one page: the rest of the matches are never asked for
    rows = _tenant_users(first)
    return UserSearch(users=rows[:USER_SEARCH_SHOWN], more=len(rows) > USER_SEARCH_SHOWN)


def _tenant_users(users: list[dict[str, Any]]) -> list[TenantUser]:
    rows = [
        TenantUser(
            upn=user["userPrincipalName"],
            name=user.get("displayName") or user["userPrincipalName"],
            hint="" if user.get("accountEnabled", True) else "account disabled",
        )
        for user in users
        if user.get("userPrincipalName")
    ]
    return sorted(rows, key=lambda row: (row.name.casefold(), row.upn.casefold()))


def exposed_cves(client: GraphPort) -> list[ExposedCve]:
    """Every CVE Defender found on this tenant's devices: worst and widest first."""
    return read_exposed_cves(client).cves


class _CveFold:
    """machinesVulnerabilities rows folded into CVEs, a row at a time: each CVE's machines,
    severity and fixing KBs, and the rows that name no KB, to name their software."""

    def __init__(self) -> None:
        self.machines: dict[str, set[str]] = {}
        self.severity: dict[str, str] = {}
        self.kbs: dict[str, set[str]] = {}
        # Only the rows that name no fixing KB are kept, to name the software they're in.
        self.unfixed: dict[str, list[dict[str, Any]]] = {}
        self.rows = 0

    def add(self, finding: dict[str, Any]) -> None:
        self.rows += 1
        cve_id = finding.get("cveId")
        if not cve_id:
            return
        self.machines.setdefault(cve_id, set()).add(str(finding.get("machineId") or ""))
        self.severity.setdefault(cve_id, finding.get("severity") or "Unknown")
        kb = kb_number(finding.get("fixingKbId"))
        if kb is None:
            self.unfixed.setdefault(cve_id, []).append(finding)
        else:
            self.kbs.setdefault(cve_id, set()).add(kb)

    def cves(self) -> list[ExposedCve]:
        """Worst and widest first."""
        ranked = sorted(
            self.machines,
            key=lambda cve: (
                _SEVERITY_RANK.get(self.severity[cve].casefold(), len(_SEVERITY_RANK)),
                -len(self.machines[cve]),
                cve,
            ),
        )
        return [
            ExposedCve(
                id=cve_id,
                severity=self.severity[cve_id],
                exposed_machines=len(self.machines[cve_id]),
                hint=f"{len(self.machines[cve_id])} device"
                f"{'s' if len(self.machines[cve_id]) != 1 else ''} exposed",
                fixing_kbs=sorted(self.kbs.get(cve_id, ())),
                unfixed_products=unfixed_products(self.unfixed.get(cve_id, ())),
            )
            for cve_id in ranked
        ]


def read_exposed_cves(client: GraphPort) -> ExposedCves:
    """Every CVE Defender found on this tenant's devices, worst and widest first, with
    what the read cost.

    The listing has a row per machine, software and CVE, so it's folded page by page.
    A tenant of a few hundred devices with a few hundred CVEs each has 100,000 rows and
    more, so the portal reads it in a background job (msx_agent.jobs), never inside a
    request."""
    fold = _CveFold()
    started = time.monotonic()
    # LiveGraphClient counts HTTP exchanges, including retries, linked pages and
    # attempts that fail after being sent. Other GraphPort implementations do not
    # have that transport fact, so retain the logical-request fallback for them.
    request_attempts_before = getattr(client, "request_attempts", None)
    request_urls: set[str] = set()

    def request_count() -> int:
        current = getattr(client, "request_attempts", None)
        if isinstance(request_attempts_before, int) and isinstance(current, int):
            return current - request_attempts_before
        return len(request_urls)

    pages = 0
    try:
        for request, page in skip_pages(
            client,
            MACHINE_VULNERABILITIES_URL,
            MACHINE_VULNERABILITIES_PAGE,
            "CVEs found on the tenant's devices",
        ):
            request_urls.add(request)
            pages += 1
            for finding in page["value"]:
                fold.add(finding)
    except (GraphDeadlineExceeded, httpx.TransportError) as exc:
        # A read that got no final answer is a measurement too: include the failed
        # sent attempt, not only pages that yielded a response.
        attempts = request_count()
        progress = (
            f"the CVE list had read {plural(fold.rows, 'row')} in "
            f"{plural(attempts, 'request')}, {time.monotonic() - started:.1f} s"
        )
        if isinstance(exc, GraphDeadlineExceeded):
            exc.args = (f"{exc.args[0]} ({progress})",)
        else:
            exc.msx_read_progress = progress  # type: ignore[attr-defined]
        raise
    read = CveListRead(
        url=MACHINE_VULNERABILITIES_URL,
        requests=request_count(),
        pages=pages,
        rows=fold.rows,
        seconds=round(time.monotonic() - started, 1),
    )
    return ExposedCves(cves=fold.cves(), read=read)


def as_machine_vulnerability(row: dict[str, Any]) -> dict[str, Any]:
    """A vulnerability row the inventory sync kept (Defender's export,
    SoftwareVulnerabilitiesByMachine) as machinesVulnerabilities names its fields (INV-13):
    the device id is the same 40-hex Defender id, the severity its severity level, and the
    recommended update id stands for the fixing KB."""
    return {
        "cveId": row.get("cveId"),
        "machineId": row.get("deviceId"),
        "severity": row.get("vulnerabilitySeverityLevel"),
        "fixingKbId": row.get("recommendedSecurityUpdateId"),
        "productVendor": row.get("softwareVendor"),
        "productName": row.get("softwareName"),
        "productVersion": row.get("softwareVersion"),
    }


def kept_exposed_cves(kept: KeptInventory) -> ExposedCves | None:
    """The CVE list from the vulnerabilities msx kept, when they're fresh (INV-13): the
    same fold as Defender's list over the kept rows, with no request made; None when they
    aren't fresh or can't be read, and the list is read live."""
    started = time.monotonic()

    def fold(rows: Iterator[dict[str, Any]]) -> _CveFold:
        cves = _CveFold()
        for row in rows:
            cves.add(as_machine_vulnerability(row))
        return cves

    held = kept.vulnerabilities(fold)
    if held is None:
        return None
    read = CveListRead(
        url=held.call.url,
        requests=0,
        pages=held.pages,
        rows=held.value.rows,
        seconds=round(time.monotonic() - started, 1),
        kept=held.source,
    )
    return ExposedCves(cves=held.value.cves(), read=read)
