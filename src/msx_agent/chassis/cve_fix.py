"""Which Windows quality updates fix a CVE: Defender's fixing KB, found in Intune's catalog.

Defender names the KB that fixes the CVE on each exposed machine: "If the vulnerability
has a fixing KB, it will appear in the response" (MACHINE_VULNERABILITIES_DOCS, whose
example has a Windows row with fixingKbId "3185911" and an Edge row with none). So when no
row names one, Defender reports that no KB fixes the CVE: it is in other software (OpenSSL,
say), updating that software fixes it, and no Windows quality update or expedite does.

Intune's quality update catalog lists the KBs each release carries. The release carrying
every fixing KB fixes the CVE, and so does each later security release: devices that
"already have the same update, or a newer applicable update, don't receive the expedited
update", and Windows Update "might install a newer update than the one specified". Only
security releases are offered: a non-security (D) expedite applies to Windows 11 devices,
and Windows 10 devices assigned to it "are not expedited". Both from
https://learn.microsoft.com/intune/device-updates/windows/configure-expedite-policy
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.chassis.subjects import (
    CATALOG_URL,
    MACHINE_VULNERABILITIES_PAGE,
    MACHINE_VULNERABILITIES_URL,
    QualityRelease,
    UnfixedProduct,
    kb_number,
    product_label,
    unfixed_products,
)
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort, skip_pages
from msx_agent.wording import plural

# "If the vulnerability has a fixing KB, it will appear in the response"; $filter on cveId:
MACHINE_VULNERABILITIES_DOCS = (
    "https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities-by-machines"
)
# kbArticleId, classification (security / nonSecurity), isExpeditable, and the KB of each
# productRevisions entry (knowledgeBaseArticle.articleId):
CATALOG_ITEM_DOCS = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-softwareupdate-windowsqualityupdatecatalogitem?view=graph-rest-beta"
)
QUALITY_ITEM = "#microsoft.graph.windowsQualityUpdateCatalogItem"


class CatalogRelease(BaseModel):
    """One quality update in Intune's catalog, with every KB it carries."""

    release: str
    name: str
    kb: str | None = None
    kbs: list[str] = Field(default_factory=list)
    security: bool
    expeditable: bool


class CveFix(BaseModel):
    """The releases an expedite for a CVE can name, and why."""

    cve_id: str
    fixing_kbs: list[str]
    # The catalog release carrying every fixing KB; None when Defender names none, or
    # names one the catalog doesn't carry.
    fixing_release: str | None
    # Expeditable security releases on or after the fix, newest first. Empty when no
    # quality update fixes the CVE (fixable_by_quality_update).
    releases: list[QualityRelease]
    # The release an expedite names unless the operator picks another: the fixing release
    # when it is offered, else the newest offered. None when msx can't confirm a fix:
    # then nothing is preselected, and only the operator's explicit pick is planned.
    target: str | None
    basis: str
    # The software Defender reports the CVE in with no fixing KB: no quality update fixes
    # it there. All of it when fixable_by_quality_update is False.
    unfixed_products: list[UnfixedProduct] = Field(default_factory=list)
    # The Defender machines whose every row for the CVE names no fixing KB: an expedite
    # fixes nothing on them.
    unfixed_machines: list[str] = Field(default_factory=list)
    # The sentence that names that software and says to update it; None when there's none.
    unfixed_note: str | None = None
    receipts: list[Receipt] = Field(default_factory=list)

    @property
    def fixable_by_quality_update(self) -> bool:
        """Whether Defender names a fixing KB for the CVE on any device. When it names none,
        no Windows quality update fixes it, so no expedite (and no release) is offered."""
        return bool(self.fixing_kbs)

    @property
    def confirmed(self) -> bool:
        """Whether Defender and Intune's catalog together show which release fixes the CVE."""
        return self.fixing_release is not None


def _devices(count: int) -> str:
    return f"{count} device{'' if count == 1 else 's'}"


def software(products: list[UnfixedProduct]) -> str:
    """Every distinct product, with its versions: "openssl 3.5.7.0, 3.6.3.0". The vendor
    leads the product's name when it adds something ("microsoft edge_chromium-based")."""
    named = []
    for item in products:
        name = product_label(item.vendor, item.product)
        named.append(f"{name} {', '.join(item.versions)}" if item.versions else name)
    return "; ".join(named)


def _machines(products: list[UnfixedProduct]) -> int:
    return len({machine for item in products for machine in item.machine_ids})


def no_quality_update_fixes(cve_id: str, products: list[UnfixedProduct]) -> str:
    """Why no Windows quality update fixes ``cve_id``, from the rows that name no fixing KB."""
    if not products:
        return (
            f"Defender lists no device exposed to {cve_id}, so no Windows quality update is "
            "shown to fix it on this tenant."
        )
    return (
        f"Defender names no fixing KB for {cve_id}: it reports the CVE in "
        f"{software(products)} on {_devices(_machines(products))}, which a Windows quality "
        "update doesn't fix. Update that software; an expedite can't."
    )


class NoQualityUpdateFixes(ValueError):
    """A refusal to plan an expedite for a CVE no Windows quality update fixes."""

    def __init__(self, fix: CveFix) -> None:
        self.fix = fix
        super().__init__(
            f"msx won't plan an expedite for {fix.cve_id}: no Windows quality update fixes "
            f"it. {fix.basis}"
        )

    @property
    def next_step(self) -> str:
        """What fixes the CVE instead: the software Defender names."""
        if not self.fix.unfixed_products:
            return f"check that Defender reports {self.fix.cve_id} on this tenant's devices"
        return f"update {software(self.fix.unfixed_products)} on the exposed devices"


def when(release: str) -> datetime:
    """A catalog ``releaseDateTime`` (or an expedite's ``qualityUpdateRelease``) as a time."""
    return datetime.fromisoformat(release.replace("Z", "+00:00"))


def quality_catalog(client: GraphPort) -> list[CatalogRelease]:
    """Every quality update in Intune's catalog, newest first."""
    items = client.get(CATALOG_URL, purpose="quality updates and the KBs they carry")["value"]
    catalog: list[CatalogRelease] = []
    for item in items:
        if item.get("@odata.type") != QUALITY_ITEM or not item.get("releaseDateTime"):
            continue
        kbs = [kb_number(item.get("kbArticleId"))] + [
            kb_number((revision.get("knowledgeBaseArticle") or {}).get("articleId"))
            for revision in item.get("productRevisions") or []
        ]
        catalog.append(
            CatalogRelease(
                release=item["releaseDateTime"],
                name=item.get("displayName") or item["releaseDateTime"],
                kb=item.get("kbArticleId"),
                kbs=sorted({kb for kb in kbs if kb}),
                security=item.get("classification") == "security",
                expeditable=item.get("isExpeditable") is True,
            )
        )
    catalog.sort(key=lambda entry: when(entry.release), reverse=True)
    return catalog


def offered(catalog: list[CatalogRelease], since: str | None = None) -> list[QualityRelease]:
    """Expeditable security releases on or after ``since``, newest first, one per date.

    Every catalog item released on a date shares an expedite naming that date, so
    the name lists each."""
    by_date: dict[str, list[CatalogRelease]] = {}
    for entry in catalog:
        if not (entry.expeditable and entry.security):
            continue
        if since is not None and when(entry.release) < when(since):
            continue
        by_date.setdefault(entry.release, []).append(entry)
    return [
        QualityRelease(
            release=release,
            name="; ".join(dict.fromkeys(entry.name for entry in entries)),
            kb=entries[0].kb,
        )
        for release, entries in by_date.items()
    ]


def cve_fix(client: GraphPort, cve_id: str) -> CveFix:
    """The releases that fix ``cve_id`` on this tenant's devices, from Defender and Intune."""
    url = f"{MACHINE_VULNERABILITIES_URL}?$filter=cveId eq '{odata.literal(cve_id)}'"
    rows: list[dict[str, Any]] = []
    requests: list[str] = []
    for request, page in skip_pages(
        client,
        url,
        MACHINE_VULNERABILITIES_PAGE,
        "the KB that fixes the CVE on each exposed device",
    ):
        if request not in requests:
            requests.append(request)
        rows.extend(page["value"])
    fixing_kbs = sorted({kb for row in rows if (kb := kb_number(row.get("fixingKbId")))})
    unfixed = unfixed_products(rows)
    fixed_on = {str(row.get("machineId")) for row in rows if kb_number(row.get("fixingKbId"))}
    unfixed_machines = sorted(
        {machine for item in unfixed for machine in item.machine_ids} - fixed_on
    )
    evidence = [
        {
            k: row.get(k)
            for k in ("machineId", "productVendor", "productName", "productVersion", "fixingKbId")
        }
        for row in rows
    ]
    if not fixing_kbs:
        # No row names a fixing KB: Defender reports no KB fixes the CVE, so no release
        # does, and Intune's catalog has nothing to add.
        basis = no_quality_update_fixes(cve_id, unfixed)
        return CveFix(
            cve_id=cve_id,
            fixing_kbs=[],
            fixing_release=None,
            releases=[],
            target=None,
            basis=basis,
            unfixed_products=unfixed,
            unfixed_machines=unfixed_machines,
            unfixed_note=basis if unfixed else None,
            receipts=[
                Receipt(
                    claim=basis,
                    call=ApiCall(method="GET", url=url),
                    evidence=evidence,
                    source=MACHINE_VULNERABILITIES_DOCS,
                )
            ],
        )
    # Some rows name a KB and others don't: an expedite fixes only the first.
    unfixed_note = (
        f"An expedite doesn't fix it in {software(unfixed)} on "
        f"{_devices(_machines(unfixed))}, where Defender names no fixing KB: update that "
        "software."
        if unfixed
        else None
    )
    read_in = (
        f" (read in {plural(len(requests), 'request')} of "
        f"{plural(MACHINE_VULNERABILITIES_PAGE, 'row')})"
        if len(requests) > 1
        else ""
    )
    defender = Receipt(
        claim=f"Defender names fixing KB {', '.join(fixing_kbs)} for {cve_id}{read_in}"
        + (f". {unfixed_note}" if unfixed_note else ""),
        call=ApiCall(method="GET", url=requests[0]),
        evidence=evidence,
        source=MACHINE_VULNERABILITIES_DOCS,
    )
    catalog = quality_catalog(client)

    # The earliest release carrying each fixing KB; the CVE is fixed once all are.
    first_carrying = {
        kb: min((c for c in catalog if kb in c.kbs), key=lambda c: when(c.release))
        for kb in fixing_kbs
        if any(kb in c.kbs for c in catalog)
    }
    missing = [kb for kb in fixing_kbs if kb not in first_carrying]
    fixing = max(first_carrying.values(), key=lambda c: when(c.release)) if not missing else None
    releases = offered(catalog, fixing.release if fixing else None)
    if fixing is not None:
        target = (
            fixing.release
            if any(r.release == fixing.release for r in releases)
            else (releases[0].release if releases else None)
        )
        basis = (
            f"Defender names fixing KB {', '.join(fixing_kbs)} for {cve_id}; Intune's catalog "
            f"carries it in {fixing.name} ({fixing.release}). That release or a later "
            "security release fixes it."
        )
    else:
        target = None  # no release is shown to fix the CVE, so none is chosen for it
        basis = (
            f"Defender names fixing KB {', '.join(missing)} for {cve_id}, which Intune's "
            "quality update catalog doesn't carry, so every expeditable security release "
            "is offered, newest first, and msx chooses none."
        )
    if unfixed_note:
        basis = f"{basis} {unfixed_note}"
    matched = Receipt(
        claim=basis,
        call=ApiCall(method="GET", url=CATALOG_URL),
        evidence=[
            {"release": c.release, "name": c.name, "kbs": c.kbs, "security": c.security}
            for c in catalog
            if c.expeditable
        ],
        source=CATALOG_ITEM_DOCS,
    )
    return CveFix(
        cve_id=cve_id,
        fixing_kbs=fixing_kbs,
        fixing_release=fixing.release if fixing else None,
        releases=releases,
        target=target,
        basis=basis,
        unfixed_products=unfixed,
        unfixed_machines=unfixed_machines,
        unfixed_note=unfixed_note,
        receipts=[defender, matched],
    )
