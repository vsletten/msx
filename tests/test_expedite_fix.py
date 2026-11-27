"""An expedite targets the release that fixes its CVE, with the operator's restart deadline.

LiveGraphClient over the fake-Graph harness, with Defender's per-machine fixing KBs and
Intune's quality update catalog answered in their documented shapes:
https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities-by-machines and
https://learn.microsoft.com/graph/api/resources/intune-softwareupdate-windowsqualityupdatecatalogitem?view=graph-rest-beta
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fake_graph import FakeGraph, token_provider
from fake_tenant.client import DATA_DIR, FakeTenantClient
from fastapi.testclient import TestClient

from msx_agent.chassis.cve_fix import NoQualityUpdateFixes, cve_fix
from msx_agent.graph.live import LiveGraphClient
from msx_agent.playbooks import vra_expedite
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore
from msx_agent.verbs.remediation import FIX_PACKS
from msx_agent.verbs.vra import MACHINES_URL, VERBS

CVE = "CVE-2026-0001"  # Critical in the fake tenant: the rules decide to expedite
# The fake tenant's machines exposed to CVE: two on Windows 11, one on Windows 10.
EXPOSED = {
    "235a2e6278c63fcf85bab9c370396972c58843de": "windows_11",
    "afb3f807d1a185ac66668f493af028385bfca184": "windows_11",
    "e058770379bc199a9c179ce52a23e16fd44fd2ee": "windows_10",
}
D_RELEASE = "2026-07-22T00:00:00Z"
JULY = "2026-07-14T00:00:00Z"
JUNE = "2026-06-09T00:00:00Z"
MAY = "2026-05-13T00:00:00Z"


def _item(
    release: str,
    name: str,
    kb: str,
    *,
    classification: str = "security",
    revisions: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "@odata.type": "#microsoft.graph.windowsQualityUpdateCatalogItem",
        "id": f"catalog-{kb}",
        "displayName": name,
        "releaseDateTime": release,
        "kbArticleId": kb,
        "classification": classification,
        "qualityUpdateCadence": "monthly",
        "isExpeditable": True,
        "productRevisions": [
            {"knowledgeBaseArticle": {"articleId": article, "articleUrl": "https://x.invalid"}}
            for article in revisions
        ],
    }


# Newest first, as a real catalog lists them: a D release newer than every B release.
CATALOG = [
    _item(D_RELEASE, "2026.07 D NonSecurityUpdate", "5062660", classification="nonSecurity"),
    _item(JULY, "2026.07 B SecurityUpdate", "5062553", revisions=("KB5062553", "KB5062554")),
    # Windows 11 and Windows 10 take different KBs from one release.
    _item(JUNE, "2026.06 B SecurityUpdate", "5060842", revisions=("KB5060842", "KB5060843")),
    _item(MAY, "2026.05 B SecurityUpdate", "5058411"),
]


def _row(machine: str, vendor: str, product: str, version: str, kb: str | None) -> dict[str, Any]:
    """One machinesVulnerabilities row, shaped as Defender answers it."""
    return {
        "id": f"{machine}-_-{CVE}-_-{vendor}-_-{product}-_-{version}-_-{kb or ''}",
        "cveId": CVE,
        "machineId": machine,
        "fixingKbId": kb,
        "productName": product,
        "productVendor": vendor,
        "productVersion": version,
        "severity": "Critical",
    }


def _windows_rows(fixing: dict[str, str | None]) -> list[dict[str, Any]]:
    """A Windows row per exposed machine, Defender naming ``fixing[os]`` as its fixing KB."""
    return [
        _row(machine, "microsoft", product, "10.0.26100.4061", fixing.get(product))
        for machine, product in EXPOSED.items()
    ]


def _transport(fake: FakeGraph, fixing: dict[str, str | None]) -> httpx.MockTransport:
    """The fake tenant, with Defender naming ``fixing[os]`` as each machine's fixing KB."""
    return _rows_transport(fake, _windows_rows(fixing))


def _rows_transport(fake: FakeGraph, rows: list[dict[str, Any]]) -> httpx.MockTransport:
    """The fake tenant, with Defender answering ``rows`` for the CVE."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/api/vulnerabilities/machinesVulnerabilities"):
            assert request.url.params["$filter"] == f"cveId eq '{CVE}'"
            return httpx.Response(200, json={"value": rows})
        if request.url.path.endswith("/beta/deviceManagement/windowsUpdateCatalogItems"):
            return httpx.Response(200, json={"value": CATALOG})
        return fake.handle(request)

    return httpx.MockTransport(handle)


# As the pilot tenant's Defender reports its CVEs (2026-10-16): OpenSSL, and no fixing KB.
WIN11_A, WIN11_B, WIN10 = EXPOSED
OPENSSL = [
    _row(WIN11_A, "openssl", "openssl", "3.6.3.0", None),
    _row(WIN11_B, "openssl", "openssl", "3.6.3.0", None),
    _row(WIN10, "openssl", "openssl", "3.5.7.0", None),
]
OPENSSL_BASIS = (
    f"Defender names no fixing KB for {CVE}: it reports the CVE in openssl 3.5.7.0, "
    "3.6.3.0 on 3 devices, which a Windows quality update doesn't fix. Update that "
    "software; an expedite can't."
)


@pytest.fixture
def fake(tmp_path) -> FakeGraph:
    return FakeGraph(FakeTenantClient(DATA_DIR, tmp_path / "tenant_state.json"))


def _live(transport: httpx.BaseTransport) -> LiveGraphClient:
    return LiveGraphClient(token_provider, transport=transport, sleep=lambda _: None)


def _plan(transport: httpx.BaseTransport, release: str | None = None, days: int | None = 1):
    return vra_expedite.build_plan(_live(transport), CVE, release, days)


FIXED_IN_JUNE = {"windows_11": "5060842", "windows_10": "5060843"}
# Windows 11's fixing KB is one Intune's catalog doesn't carry: no release is confirmed.
NOT_IN_CATALOG = {"windows_11": "5099999", "windows_10": "5060843"}


# -- the release: the one that fixes the CVE, or a later security release -----------------


def _choice(plan) -> dict[str, Any]:
    """The plan's record of who chose its release, and whether it is the confirmed fix."""
    (record,) = [r.evidence for r in plan.receipts if "chosen_by" in (r.evidence or {})]
    return record


def test_an_expedite_targets_the_release_carrying_defenders_fixing_kbs(fake) -> None:
    # Windows 10's fixing KB is found among the June release's product revisions.
    plan = _plan(_transport(fake, FIXED_IN_JUNE))

    expedite = plan.steps[1].params
    assert expedite["quality_update_release"] == JUNE
    assert expedite["release_name"] == "2026.06 B SecurityUpdate"
    assert any("fixing KB 5060842, 5060843" in receipt.claim for receipt in plan.receipts)
    choice = _choice(plan)
    assert (choice["chosen_by"], choice["fix_confirmed"], choice["release"]) == ("msx", True, JUNE)


# -- no fixing KB: Defender reports no Windows quality update fixes the CVE ----------------
# "If the vulnerability has a fixing KB, it will appear in the response"
# (https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities-by-machines).


def test_without_a_fixing_kb_no_quality_update_fixes_the_cve(fake) -> None:
    fix = cve_fix(_live(_rows_transport(fake, OPENSSL)), CVE)

    assert fix.fixable_by_quality_update is False
    assert (fix.releases, fix.target, fix.fixing_release) == ([], None, None)
    assert fix.basis == OPENSSL_BASIS
    assert [(p.vendor, p.product, p.versions, p.machine_ids) for p in fix.unfixed_products] == [
        ("openssl", "openssl", ["3.5.7.0", "3.6.3.0"], sorted(EXPOSED))
    ]
    assert fix.unfixed_machines == sorted(EXPOSED)
    assert any(receipt.claim == OPENSSL_BASIS for receipt in fix.receipts)


def test_without_a_fixing_kb_every_distinct_product_and_version_is_named(fake) -> None:
    rows = [
        *OPENSSL,
        _row(WIN10, "microsoft", "edge_chromium-based", "81.0.416.77", None),
    ]

    fix = cve_fix(_live(_rows_transport(fake, rows)), CVE)

    assert "in microsoft edge_chromium-based 81.0.416.77; openssl 3.5.7.0, 3.6.3.0 on 3 " in (
        fix.basis
    )


def test_an_expedite_for_a_cve_no_quality_update_fixes_is_refused(fake) -> None:
    # Critical in the fake tenant, so the policy decides to expedite: msx still won't.
    for release in (None, JULY):  # not msx's choice, and not the operator's either
        with pytest.raises(NoQualityUpdateFixes) as error:
            _plan(_rows_transport(fake, OPENSSL), release)
        assert isinstance(error.value, ValueError)
        assert OPENSSL_BASIS in str(error.value)
        assert error.value.fix.unfixed_products[0].product == "openssl"


def test_the_refusal_comes_before_the_restart_deadline_is_asked_for(fake) -> None:
    with pytest.raises(NoQualityUpdateFixes):
        _plan(_rows_transport(fake, OPENSSL), days=None)


def test_the_portal_refuses_an_expedite_for_a_cve_no_quality_update_fixes(tmp_path, fake) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    transport = _rows_transport(fake, OPENSSL)
    store.client = lambda **_: _live(transport)  # type: ignore[method-assign]
    portal = TestClient(create_app(store))

    for body in (
        {"cve_id": CVE, "days_until_forced_reboot": 1},
        {"cve_id": CVE, "release": JULY, "days_until_forced_reboot": 1},
    ):
        refused = portal.post("/api/plans", json=body)
        assert refused.status_code == 409, refused.text
        assert OPENSSL_BASIS in refused.json()["detail"]
    assert portal.get("/api/plans").json() == []


def test_expedite_options_for_a_cve_no_quality_update_fixes_offer_no_release(
    tmp_path, fake
) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    transport = _rows_transport(fake, OPENSSL)
    store.client = lambda **_: _live(transport)  # type: ignore[method-assign]

    body = (
        TestClient(create_app(store))
        .get("/api/vuln-remediation/options", params={"cve_id": CVE})
        .json()
    )

    assert body["fixable_by_quality_update"] is False
    assert body["releases"] == []
    assert body["target"] is None
    assert body["confirmed"] is False
    assert body["basis"] == OPENSSL_BASIS
    assert body["unfixed_products"] == [
        {
            "vendor": "openssl",
            "product": "openssl",
            "versions": ["3.5.7.0", "3.6.3.0"],
            "machine_ids": sorted(EXPOSED),
        }
    ]


def test_an_expedite_fixes_only_the_rows_defender_names_a_kb_for_and_says_so(fake) -> None:
    # Windows 11 takes June's KB; the Windows 10 machine is exposed only through OpenSSL.
    rows = [
        _row(WIN11_A, "microsoft", "windows_11", "10.0.26100.4061", "5060842"),
        _row(WIN11_B, "microsoft", "windows_11", "10.0.26100.4061", "5060842"),
        _row(WIN11_B, "openssl", "openssl", "3.6.3.0", None),
        _row(WIN10, "openssl", "openssl", "3.5.7.0", None),
    ]
    transport = _rows_transport(fake, rows)

    fix = cve_fix(_live(transport), CVE)
    plan = _plan(transport)

    assert fix.fixable_by_quality_update is True
    assert fix.target == JUNE
    assert fix.unfixed_machines == [WIN10]  # WIN11_B has a row with a fixing KB
    assert (
        "An expedite doesn't fix it in openssl 3.5.7.0, 3.6.3.0 on 2 devices, where "
        "Defender names no fixing KB: update that software." in fix.basis
    )
    assert plan.steps[1].params["quality_update_release"] == JUNE
    # Only devices the expedite fixes join its ring: never one it would restart for nothing.
    members = plan.steps[0].params["member_device_ids"]
    assert len(members) == 2
    assert "openssl 3.5.7.0, 3.6.3.0" in plan.steps[1].expected_effect
    choice = _choice(plan)
    assert choice["unfixed_machines"] == [WIN10]
    assert [p["product"] for p in choice["unfixed_products"]] == ["openssl"]


# -- a fixing KB Intune's catalog doesn't carry: the operator picks explicitly ----------------


def test_a_fixing_kb_the_catalog_doesnt_carry_has_no_default_release(fake) -> None:
    with pytest.raises(ValueError, match="msx could not confirm a Windows quality update") as error:
        _plan(_transport(fake, NOT_IN_CATALOG))
    assert "KB 5099999" in str(error.value) and "doesn't carry" in str(error.value)
    assert f"offered: {JULY}, {JUNE}, {MAY}" in str(error.value)


def test_without_a_confirmed_fix_the_plan_records_the_operators_explicit_release(fake) -> None:
    plan = _plan(_transport(fake, NOT_IN_CATALOG), MAY)

    assert plan.steps[1].params["quality_update_release"] == MAY
    assert "the operator's choice, with no confirmed fix" in plan.steps[1].expected_effect
    assert _choice(plan) == {
        "release": MAY,
        "chosen_by": "operator",
        "fix_confirmed": False,
        "fixing_release": None,
        "fixing_kbs": ["5060843", "5099999"],
    }


def test_an_expedite_takes_a_later_security_release_the_operator_picks(fake) -> None:
    plan = _plan(_transport(fake, FIXED_IN_JUNE), JULY)

    assert plan.steps[1].params["quality_update_release"] == JULY


def test_a_release_older_than_the_fix_is_refused(fake) -> None:
    with pytest.raises(ValueError, match=r"'2026-05-13T00:00:00Z' is not an expeditable") as error:
        _plan(_transport(fake, FIXED_IN_JUNE), MAY)
    assert f"offered: {JULY}, {JUNE}" in str(error.value)
    assert "2026.06 B SecurityUpdate" in str(error.value)  # why: the release with the fix


def test_a_non_security_release_is_refused_even_when_expeditable(fake) -> None:
    with pytest.raises(ValueError, match="is not an expeditable"):
        _plan(_transport(fake, NOT_IN_CATALOG), D_RELEASE)


def test_expedite_options_list_only_the_releases_that_fix_the_cve_newest_first(
    tmp_path, fake
) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    transport = _transport(fake, FIXED_IN_JUNE)
    store.client = lambda **_: _live(transport)  # type: ignore[method-assign]
    portal = TestClient(create_app(store))

    options = portal.get("/api/vuln-remediation/options", params={"cve_id": CVE})

    assert options.status_code == 200, options.text
    body = options.json()
    assert [release["release"] for release in body["releases"]] == [JULY, JUNE]
    assert body["target"] == JUNE
    assert body["fixing_release"] == JUNE
    assert body["fixing_kbs"] == ["5060842", "5060843"]
    assert "2026.06 B SecurityUpdate" in body["basis"]
    assert body["confirmed"] is True
    assert body["fixable_by_quality_update"] is True
    assert body["unfixed_products"] == []
    assert body["forced_reboot_days"] == [0, 1, 2]


def test_expedite_options_without_a_confirmed_fix_offer_every_security_release_and_no_target(
    tmp_path, fake
) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    transport = _transport(fake, NOT_IN_CATALOG)
    store.client = lambda **_: _live(transport)  # type: ignore[method-assign]

    body = (
        TestClient(create_app(store))
        .get("/api/vuln-remediation/options", params={"cve_id": CVE})
        .json()
    )

    assert [release["release"] for release in body["releases"]] == [JULY, JUNE, MAY]
    assert body["target"] is None
    assert body["confirmed"] is False
    assert body["fixable_by_quality_update"] is True
    assert body["fixing_release"] is None
    assert "KB 5099999" in body["basis"] and "doesn't carry" in body["basis"]


# -- the restart deadline: the operator's, within Intune's 0-2 days ------------------------


def test_an_expedite_needs_the_operators_reboot_days(tmp_path, fake) -> None:
    with pytest.raises(ValueError, match="days_until_forced_reboot"):
        _plan(_transport(fake, FIXED_IN_JUNE), days=None)

    store = PortalStore(data_dir=tmp_path / "portal")
    transport = _transport(fake, FIXED_IN_JUNE)
    store.client = lambda **_: _live(transport)  # type: ignore[method-assign]
    refused = TestClient(create_app(store)).post("/api/plans", json={"cve_id": CVE})
    assert refused.status_code == 409
    assert "days_until_forced_reboot" in refused.json()["detail"]


@pytest.mark.parametrize("days", [True, "1", 1.0])
def test_the_portal_takes_reboot_days_only_as_a_whole_number(tmp_path, fake, days) -> None:
    # The same rule as a rescue's expedite: "1" or True is not a choice of days.
    store = PortalStore(data_dir=tmp_path / "portal")
    store.client = lambda **_: _live(_transport(fake, FIXED_IN_JUNE))  # type: ignore[method-assign]
    refused = TestClient(create_app(store)).post(
        "/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": days}
    )
    assert refused.status_code == 422, refused.text


@pytest.mark.parametrize("days", [3, -1, True, "2"])
def test_reboot_days_outside_intunes_range_are_refused(fake, days) -> None:
    with pytest.raises(ValueError, match="from 0 to 2"):
        _plan(_transport(fake, FIXED_IN_JUNE), days=days)
    with pytest.raises(ValueError, match="from 0 to 2"):
        VERBS["create_expedited_deployment"].run(
            _live(_transport(fake, {})),
            display_name="expedite",
            quality_update_release=JULY,
            days_until_forced_reboot=days,
        )


def test_the_verb_refuses_an_expedite_without_reboot_days(fake) -> None:
    with pytest.raises(ValueError, match="days_until_forced_reboot"):
        VERBS["create_expedited_deployment"].run(
            _live(_transport(fake, {})), display_name="expedite", quality_update_release=JULY
        )


def test_the_chosen_reboot_days_reach_the_expedite_payload(fake) -> None:
    transport = _transport(fake, FIXED_IN_JUNE)
    plan = _plan(transport, days=0)
    vra_expedite.run_dry_run(_live(transport), plan)

    payload = plan.steps[1].dry_run.planned_writes[0].payload
    assert payload["expeditedUpdateSettings"]["daysUntilForcedReboot"] == 0


# -- scope tags: Intune assigns the creating admin's ----------------------------------------


def test_a_new_expedite_and_script_name_no_scope_tag(fake) -> None:
    result = VERBS["create_expedited_deployment"].run(
        _live(_transport(fake, {})),
        display_name="expedite",
        quality_update_release=JULY,
        days_until_forced_reboot=1,
    )

    assert "roleScopeTagIds" not in result.planned_writes[0].payload
    assert all("roleScopeTagIds" not in pack.graph_payload() for pack in FIX_PACKS.values())


# -- exposed machines: one Defender list call, not one GET each -----------------------------


def test_the_impact_verb_reads_exposed_machines_in_one_list_call(fake) -> None:
    client = _live(_transport(fake, {}))
    result = VERBS["identify_impacted_devices"].run(client, cve_id=CVE)

    machine_reads = [call.url for call in client.transcript if "/api/machines" in call.url]
    assert machine_reads == [f"{MACHINES_URL}?$top=10000&$skip=0"]  # get-machines: $top, $skip
    assert sorted(device["mde_machine_id"] for device in result.output["devices"]) == sorted(
        EXPOSED
    )
    assert all(device["aad_device_id"] for device in result.output["devices"])
