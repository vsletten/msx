"""INV-13: msx's readers take the inventory the sync kept (fleet.inventory_read). The CVE
list and two of the fleet brief's four parts read fresh kept rows; a dataset that isn't
fresh, and every other reader, reads Microsoft live, as before.

docs/inventory-sync-design.md; each test names its rule. The live reads come from the fake
tenant's fixtures (machinesVulnerabilities, managedDevices) and Defender's software
inventory. The sync keeps the same rows in the exports' form, written here from Learn's
column tables, so each test compares the kept answer with the live answer of the same rows.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import fake_defender
import pytest
from fake_defender import FakeDefender
from fake_exports import FakeExports
from live_harness import Live, make_live
from portal_jobs import finished_job, fleet_result

from msx_agent.chassis.receipts import ApiCall, KeptSource, Receipt
from msx_agent.fleet import inventory, posture
from msx_agent.fleet.inventory_read import KeptInventory

FIXTURES = Path(__file__).parent / "fake_tenant" / "data"
HEADERS = list(inventory.DEVICE_COLUMNS.values())
MACHINES_VULNERABILITIES = "/api/vulnerabilities/machinesVulnerabilities"
MANAGED_DEVICES = "/v1.0/deviceManagement/managedDevices"
CVE_JOBS = "/api/scenarios/cves/jobs"


def _fixture(name: str) -> list[dict[str, Any]]:
    return json.loads((FIXTURES / name).read_text())["value"]


def _export_vulnerability(row: dict[str, Any]) -> dict[str, Any]:
    """A machinesVulnerabilities row as Defender's export gives the same finding."""
    return fake_defender.vulnerability(
        row["machineId"],
        row["productName"],
        row["productVersion"],
        row["cveId"],
        id=row["id"],
        softwareVendor=row["productVendor"],
        vulnerabilitySeverityLevel=row["severity"],
        recommendedSecurityUpdateId=row["fixingKbId"],
    )


def _export_device(device: dict[str, Any]) -> dict[str, str]:
    """A managedDevices device as Intune's All devices export gives it."""
    row = dict.fromkeys(HEADERS, "")
    row |= {
        "Device ID": device["id"],
        "Device name": device["deviceName"],
        "Microsoft Entra Device ID": device["azureADDeviceId"],
        "Compliance": {"compliant": "Compliant", "noncompliant": "Noncompliant"}[
            device["complianceState"]
        ],
        "Encrypted": str(device["isEncrypted"]),
        "Last check-in": device["lastSyncDateTime"].replace("T", " ").replace("Z", ".0000000"),
    }
    return row


class Clock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def wait(self, seconds: float) -> bool:
        return False


class Kept:
    """A deployment on the fake tenant whose inventory ADMIN syncs (not yet read)."""

    def __init__(self, tmp_path: Path) -> None:
        self.exports = FakeExports(
            rows=[_export_device(d) for d in _fixture("graph/managed_devices.json")]
        )
        self.defender = FakeDefender(
            vulnerabilities=[
                _export_vulnerability(row) for row in _fixture("mde/machines_vulnerabilities.json")
            ],
            software=_fixture("mde/software_inventory.json"),
        )
        self.live: Live = make_live(tmp_path, exports=self.exports, defender=self.defender)
        connection = self.live.connect()
        self.tenant = connection.tenant_id
        self.portal = self.live.signed_in()
        self.now = datetime.now(UTC)
        self.defender.now = self.now
        inventory.keep(
            self.live.store.backend,
            self.tenant,
            str(connection.person_id),
            "Admin",
            self.now - timedelta(days=1),
        )

    def read(self, at: datetime | None = None) -> None:
        clock = Clock(at or self.now)
        inventory.sync_all(self.live.store, wait=clock.wait, clock=clock)

    def asked(self, path: str) -> int:
        """Requests the fake tenant has had for ``path``."""
        return sum(request.url.path.endswith(path) for request in self.live.graph.requests)

    def software_asked(self) -> int:
        return sum(
            request.url.path.endswith("/SoftwareInventoryByMachine")
            for request in self.defender.requests
        )

    def cve_list(self) -> dict[str, Any]:
        job = finished_job(self.portal, self.portal.post(CVE_JOBS, json={}), CVE_JOBS)
        assert job["status"] == "done", job
        return job["result"]

    def brief(self) -> dict[str, Any]:
        return fleet_result(self.portal, self.portal.post("/api/fleet/runs", json={}))


@pytest.fixture
def kept(live_env, tmp_path) -> Kept:
    return Kept(tmp_path)


def _fingerprints(brief: dict[str, Any], area: str) -> list[str]:
    return sorted(
        f"{f['severity']}:{f['headline']}:{f['detail']}"
        for f in brief["findings"]
        if f["area"] == area
    )


# -- The CVE list ----------------------------------------------------------------------


def test_inv13_with_the_vulnerabilities_fresh_the_cve_list_is_the_live_one_without_a_request(
    kept,
) -> None:
    live_list = kept.cve_list()  # the sync hasn't read yet: Defender's list
    asked = kept.asked(MACHINES_VULNERABILITIES)
    assert asked == 1
    kept.read()

    kept_list = kept.cve_list()

    assert kept.asked(MACHINES_VULNERABILITIES) == asked
    assert kept_list["cves"] == live_list["cves"]  # CVEs, devices, severities, KBs, software
    assert any(cve["fixing_kbs"] for cve in kept_list["cves"])
    read = kept_list["read"]
    assert read["requests"] == 0
    assert read["rows"] == len(kept.defender.vulnerabilities)
    assert read["kept"]["dataset"] == inventory.VULNERABILITIES
    assert read["kept"]["read_at"] == kept.now.isoformat().replace("+00:00", "Z")
    assert live_list["read"]["kept"] is None


def test_inv13_the_cve_list_counts_defenders_device_ids_not_names(kept) -> None:
    """A re-imaged device keeps its name and gets a new Defender id: two devices, as
    machinesVulnerabilities counts them by machineId."""
    live_list = kept.cve_list()
    for record in kept.defender.vulnerabilities:
        record["deviceName"] = "laptop-0001.contoso.example"
    kept.read()

    assert kept.cve_list()["cves"] == live_list["cves"]


def test_inv13_with_the_vulnerabilities_stale_the_cve_list_reads_defender(kept) -> None:
    kept.read(kept.now - inventory.CADENCE - timedelta(minutes=1))

    listed = kept.cve_list()

    assert kept.asked(MACHINES_VULNERABILITIES) == 1
    assert listed["read"]["kept"] is None
    assert listed["read"]["requests"] >= 1


def test_inv13_vulnerabilities_last_read_as_changes_only_send_the_cve_list_to_defender(
    kept, monkeypatch
) -> None:
    """As kept before every pass read them whole: a fresh changes read on an older whole
    read can still name a CVE Defender fixed (INV-3)."""
    kept.read()
    whole = KeptInventory._kept

    def changes_only(self, dataset):
        last = whole(self, dataset)
        return last.model_copy(update={"baseline_at": last.produced_at - inventory.CADENCE})

    monkeypatch.setattr(KeptInventory, "_kept", changes_only)

    listed = kept.cve_list()

    assert kept.asked(MACHINES_VULNERABILITIES) == 1
    assert listed["read"]["kept"] is None


def test_inv13_with_the_sync_off_the_cve_list_reads_defender(kept) -> None:
    kept.read()
    inventory.stop(kept.live.store.backend, kept.tenant)

    listed = kept.cve_list()

    assert kept.asked(MACHINES_VULNERABILITIES) == 1
    assert listed["read"]["kept"] is None


def test_inv13_a_pass_that_replaces_the_vulnerabilities_mid_read_sends_the_reader_live(
    kept, monkeypatch
) -> None:
    kept.read()
    reader = KeptInventory(kept.live.store.backend, kept.tenant, lambda: kept.now)
    monkeypatch.setattr(KeptInventory, "page", 1)
    later = kept.now + timedelta(minutes=1)

    def fold(rows):
        next(rows)
        kept.read(later + inventory.CADENCE)  # a full read lands between pages
        return list(rows)

    assert reader.vulnerabilities(fold) is None


def _unreadable(*args: Any, **kwargs: Any) -> None:
    raise OSError("the store can't be read")


def _from_another_version(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], list[Any]]:
    return {"datasets": "a form this version can't read"}, []


@pytest.mark.parametrize("page", [_unreadable, _from_another_version])
def test_inv13_a_store_that_cant_be_read_sends_the_cve_list_to_defender(
    kept, monkeypatch, page
) -> None:
    kept.read()
    monkeypatch.setattr(kept.live.store.backend.inventory, "page", page)

    listed = kept.cve_list()

    assert kept.asked(MACHINES_VULNERABILITIES) == 1
    assert listed["read"]["kept"] is None


def test_inv13_freshness_is_judged_when_the_reader_reads_not_when_it_was_asked_for(
    kept,
) -> None:
    kept.read()
    clock = Clock(kept.now)
    reader = KeptInventory(kept.live.store.backend, kept.tenant, clock)
    assert reader.vulnerabilities(list) is not None

    clock.now = kept.now + inventory.CADENCE + timedelta(seconds=1)

    assert reader.vulnerabilities(list) is None


def test_inv13_the_cve_lists_read_counts_the_pages_it_read(kept, monkeypatch) -> None:
    kept.read()
    monkeypatch.setattr(KeptInventory, "page", len(kept.defender.vulnerabilities))

    # A full page, then the empty one that ends the read.
    assert kept.cve_list()["read"]["pages"] == 2


# -- The fleet brief -------------------------------------------------------------------


def test_inv13_with_devices_and_software_fresh_the_brief_reads_neither_and_matches(
    kept, monkeypatch
) -> None:
    # Under a mapping that knows the fixture's noncompliant device (the pilot tenant has
    # none to map it from), every part of the brief is comparable.
    monkeypatch.setitem(posture.KEPT_COMPLIANCE, "Noncompliant", "noncompliant")
    live_brief = kept.brief()
    kept.read()
    managed, software = kept.asked(MANAGED_DEVICES), kept.software_asked()

    kept_brief = kept.brief()

    assert kept.asked(MANAGED_DEVICES) == managed
    assert kept.software_asked() == software
    for area in ("compliance", "exposure", "apps"):
        assert _fingerprints(kept_brief, area) == _fingerprints(live_brief, area), area
    assert _fingerprints(kept_brief, "compliance")
    assert _fingerprints(kept_brief, "apps")
    receipts = {
        f["area"]: [r for r in f["receipts"] if r.get("kept")] for f in kept_brief["findings"]
    }
    (compliance, meaning) = receipts["compliance"]
    assert compliance["kept"]["dataset"] == inventory.DEVICES
    assert compliance["call"]["url"] == inventory.EXPORT_JOBS
    assert set(compliance["evidence"][0]) == set(posture.KEPT_DEVICE_EVIDENCE)
    assert meaning["evidence"] == {"complianceState": "noncompliant"}
    (apps,) = receipts["apps"]
    assert apps["kept"]["dataset"] == inventory.SOFTWARE
    assert apps["kept"]["read_at"] == kept.now.isoformat().replace("+00:00", "Z")
    (intune,) = receipts["exposure"]  # the exposed machines' names, as Intune keeps them
    assert intune["kept"]["dataset"] == inventory.DEVICES
    assert set(intune["evidence"][0]) == {"Microsoft Entra Device ID", "Device name"}


def test_inv13_a_change_brief_after_the_switch_to_kept_rows_finds_no_change(
    kept, monkeypatch
) -> None:
    monkeypatch.setitem(posture.KEPT_COMPLIANCE, "Noncompliant", "noncompliant")
    saved = fleet_result(kept.portal, kept.portal.post("/api/fleet/snapshot", json={}))  # live
    assert saved["findings"]
    kept.read()
    managed = kept.asked(MANAGED_DEVICES)

    changes = fleet_result(
        kept.portal, kept.portal.post("/api/fleet/runs", params={"mode": "changes"}, json={})
    )

    assert kept.asked(MANAGED_DEVICES) == managed  # this one read the kept devices
    assert changes["new_findings"] == [] and changes["resolved_findings"] == []


def test_inv13_the_brief_still_reads_exploited_critical_cves_live(kept) -> None:
    kept.read()
    before = kept.asked("/api/vulnerabilities")

    brief = kept.brief()

    assert kept.asked("/api/vulnerabilities") > before
    for finding in brief["findings"]:
        if finding["area"] == "exposure":
            assert not finding["receipts"][0].get("kept")


def test_inv13_a_compliance_value_the_mapping_doesnt_know_reads_intunes_devices_live(
    kept,
) -> None:
    live_brief = kept.brief()
    kept.read()
    managed = kept.asked(MANAGED_DEVICES)

    brief = kept.brief()

    assert kept.asked(MANAGED_DEVICES) == managed + 1  # "Noncompliant" isn't mapped
    assert _fingerprints(brief, "compliance") == _fingerprints(live_brief, "compliance")
    compliance = [f for f in brief["findings"] if f["area"] == "compliance"]
    assert compliance and not any(r.get("kept") for f in compliance for r in f["receipts"])
    apps = [f for f in brief["findings"] if f["area"] == "apps"]
    assert all(r.get("kept") for f in apps for r in f["receipts"])  # software still kept


def test_inv13_with_devices_and_software_stale_the_brief_reads_them_live(kept) -> None:
    kept.read(kept.now - inventory.CADENCE - timedelta(minutes=1))
    managed, software = kept.asked(MANAGED_DEVICES), kept.software_asked()

    brief = kept.brief()

    assert kept.asked(MANAGED_DEVICES) == managed + 1
    assert kept.software_asked() == software + 1
    assert not any(r.get("kept") for f in brief["findings"] for r in f["receipts"])


def test_inv13_a_kept_receipt_says_which_dataset_and_both_times() -> None:
    at = datetime(2026, 10, 28, 22, 30, tzinfo=UTC)
    receipt = Receipt(
        claim="Defender software inventory entries past end of support",
        call=ApiCall(method="GET", url=inventory.SOFTWARE_URL),
        evidence=[],
        source="https://learn.microsoft.com/",
        kept=KeptSource(
            dataset=inventory.SOFTWARE,
            produced_at=at,
            produced="requested",
            read_at=at + timedelta(seconds=40),
        ),
    )

    assert (
        "kept by msx: software, asked 2026-10-28T22:30:00+00:00, read 2026-10-28T22:30:40+00:00"
        in receipt.render()
    )


# -- Readers that stay live ------------------------------------------------------------


def test_inv13_diagnosis_reads_intune_live_with_the_inventory_fresh(kept) -> None:
    kept.read()
    managed = kept.asked(MANAGED_DEVICES)

    diagnosed = kept.portal.post("/api/diagnose", json={"upn": "user1@contoso.example"})

    assert diagnosed.status_code == 200, diagnosed.text
    assert kept.asked(MANAGED_DEVICES) > managed


def test_inv13_patch_exposure_reads_defender_live_with_the_inventory_fresh(kept) -> None:
    kept.read()
    references = kept.asked("/machineReferences")

    run = kept.portal.post(
        "/api/patch-exposure/run",
        json={"target": "CVE-2026-0001", "kind": "cve", "notify": "digest"},
    )

    assert run.status_code == 200, run.text
    assert kept.asked("/machineReferences") > references
