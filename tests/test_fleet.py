"""Fleet posture brief: typed joins, receipts, reconciliation, and CLI."""

from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx
from fake_graph import token_provider, unbatch
from fake_tenant.client import DATA_DIR

from msx_agent import sources
from msx_agent.fleet.posture import NotificationMode, Severity, build_posture_brief
from msx_agent.fleet.snapshot import FleetSnapshot, diff_briefs, snapshot
from msx_agent.graph import live
from msx_agent.graph.live import LiveGraphClient

_PRIOR_SNAPSHOT = DATA_DIR / "fleet" / "prior_snapshot.json"
# Deliberately independent from production ordering: this is the test oracle,
# not another consumer of the implementation under test.
_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def test_point_in_time_brief_is_severity_ordered_and_plain(client) -> None:
    brief = build_posture_brief(client)

    assert "1 device noncompliant" in brief.headline
    assert "Critical CVE CVE-2026-0001 exploited, on 3 devices" in brief.headline
    assert "1 app version past end of support" in brief.headline
    assert [finding.area for finding in brief.findings] == [
        "exposure",
        "compliance",
        "access",
        "apps",
    ]
    assert [_SEVERITY_RANK[finding.severity] for finding in brief.findings] == sorted(
        _SEVERITY_RANK[finding.severity] for finding in brief.findings
    )
    assert "analytics" not in brief.render().casefold()
    assert "dashboard" not in brief.render().casefold()


def test_every_finding_has_learn_receipts(client) -> None:
    brief = build_posture_brief(client)

    assert brief.findings
    for finding in brief.findings:
        assert finding.receipts
        assert all(
            receipt.source.startswith("https://learn.microsoft.com") for receipt in finding.receipts
        )
        assert all(receipt.call.method == "GET" for receipt in finding.receipts)


def test_fleet_brief_is_read_only(client) -> None:
    build_posture_brief(client)

    assert client.write_calls == []
    assert client.transcript
    assert all(call.method == "GET" for call in client.transcript)
    urls = {call.url for call in client.transcript}
    assert any("/api/vulnerabilities?$filter=severity eq 'Critical'" in url for url in urls)
    assert any("CVE-2026-0001/machineReferences" in url for url in urls)
    assert not any("CVE-2026-0002" in url for url in urls)  # not critical


def test_both_notification_modes_are_rendered_not_sent(client) -> None:
    per_event = build_posture_brief(client, notify=NotificationMode.PER_EVENT)
    digest = build_posture_brief(client, notify=NotificationMode.DIGEST)

    assert len(per_event.notifications) == len(per_event.findings)
    assert len(digest.notifications) == 1
    assert "rendered, not sent" in per_event.render()
    assert "rendered, not sent" in digest.render()
    assert client.write_calls == []


def test_snapshot_round_trips_and_diff_reports_only_net_change(client) -> None:
    previous = FleetSnapshot.model_validate_json(_PRIOR_SNAPSHOT.read_text())
    current = snapshot(client)
    round_tripped = FleetSnapshot.model_validate_json(current.model_dump_json())

    change = diff_briefs(previous, round_tripped)

    assert any(finding.area == "exposure" for finding in change.new_findings)
    assert [finding.headline for finding in change.resolved_findings] == [
        "1 retired remote access app found"
    ]
    assert "new" in change.headline
    assert "resolved" in change.headline
    assert not {finding.fingerprint for finding in change.new_findings} & {
        finding.fingerprint for finding in change.resolved_findings
    }


def test_diff_detects_same_count_with_changed_evidence(client) -> None:
    current = snapshot(client)
    previous = current.model_copy(deep=True)
    previous.findings[0].detail = "A different set of three devices was exposed."

    change = diff_briefs(previous, current)

    assert len(change.new_findings) == 1
    assert len(change.resolved_findings) == 1
    assert change.notifications == ["Fleet change digest: 1 new, 1 resolved."]


def test_diff_digest_reports_no_change(client) -> None:
    current = snapshot(client)

    change = diff_briefs(current, current)

    assert change.new_findings == []
    assert change.resolved_findings == []
    assert change.notifications == ["Fleet change digest: 0 new, 0 resolved."]


# -- live mode: the tenant's own CVEs ----------------------------------------
#
# A LiveGraphClient over an httpx.MockTransport that answers exactly the URLs a
# tenant was given, in the documented response shapes (synthetic values only).

_GRAPH = f"{sources.GRAPH}/v1.0"
_MDE = f"{sources.MDE_API}/api"
_MANAGED_DEVICES = f"{_GRAPH}/deviceManagement/managedDevices"
_SIGNINS = f"{sources.GRAPH}/beta/auditLogs/signIns"
_SKUS = f"{_GRAPH}/subscribedSkus"
_VULNERABILITIES = f"{_MDE}/vulnerabilities"
_MACHINES = f"{_MDE}/machines"
# get-machines documents $top (max 10,000) and $skip, and no nextLink.
_MACHINES_LISTING = f"{_MACHINES}?$top=10000&$skip=0"
_INVENTORY = f"{_MDE}/machines/SoftwareInventoryByMachine"
_FIXTURE_CVES = ("CVE-2026-0001", "CVE-2026-0002")
_P2 = {
    "skuPartNumber": "ENTERPRISEPREMIUM",
    "capabilityStatus": "Enabled",
    "servicePlans": [
        {
            "servicePlanId": "eec0eb4f-6444-4f95-aba0-50c24d67f998",
            "servicePlanName": "AAD_PREMIUM_P2",
        }
    ],
}
Route = dict[str, Any] | Callable[[httpx.Request], dict[str, Any]]


def _collection(*items: dict[str, Any]) -> dict[str, Any]:
    return {"@odata.context": "https://example.invalid/$metadata#Collection", "value": list(items)}


def _critical_list(*vulnerabilities: dict[str, Any]) -> Route:
    """GET /api/vulnerabilities as Learn documents it: $filter on severity, then
    $top/$skip paging (get-all-vulnerabilities)."""

    def answer(request: httpx.Request) -> dict[str, Any]:
        assert request.url.params["$filter"] == "severity eq 'Critical'"
        skip = int(request.url.params.get("$skip", "0"))
        top = int(request.url.params.get("$top", str(len(vulnerabilities))))
        critical = [v for v in vulnerabilities if v["severity"] == "Critical"]
        return _collection(*critical[skip : skip + top])

    return answer


def _empty_tenant() -> dict[str, Route]:
    return {
        _MANAGED_DEVICES: _collection(),
        _VULNERABILITIES: _critical_list(),
        _INVENTORY: _collection(),
        _SKUS: _collection(),
        _SIGNINS: _collection(),
    }


def _live(routes: dict[str, Route]) -> LiveGraphClient:
    def handle(request: httpx.Request) -> httpx.Response:
        url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
        if url not in routes:
            return httpx.Response(
                404, json={"error": {"code": "ResourceNotFound", "message": "not in tenant"}}
            )
        route = routes[url]
        return httpx.Response(200, json=route(request) if callable(route) else route)

    return LiveGraphClient(token_provider, transport=httpx.MockTransport(unbatch(handle)))


def _managed_device(name: str, aad_id: str, compliance: str = "compliant") -> dict[str, Any]:
    return {
        "id": f"md-{name.casefold()}",
        "deviceName": name,
        "complianceState": compliance,
        "isEncrypted": True,
        "lastSyncDateTime": "2026-10-14T08:00:00Z",
        "azureADDeviceId": aad_id,
        "operatingSystem": "Windows",
    }


def _vulnerability(
    cve_id: str, severity: str, exposed: int, *, public: bool = False, verified: bool = False
) -> dict[str, Any]:
    """One get-all-vulnerabilities row."""
    return {
        "id": cve_id,
        "name": cve_id,
        "description": "Synthetic test vulnerability.",
        "severity": severity,
        "cvssV3": 7.5,
        "exposedMachines": exposed,
        "publishedOn": "2026-09-01T00:00:00Z",
        "updatedOn": "2026-09-02T00:00:00Z",
        "publicExploit": public,
        "exploitVerified": verified,
        "exploitInKit": False,
        "exploitTypes": [],
        "exploitUris": [],
    }


def _machine(
    machine_id: str, name: str, exposure: str | None, aad_id: str | None
) -> dict[str, Any]:
    """Machine resource: riskScore, exposureLevel and aadDeviceId are nullable on Learn."""
    return {
        "id": machine_id,
        "computerDnsName": name,
        "osPlatform": "Windows11",
        "healthStatus": "Active",
        "riskScore": "Medium" if exposure else None,
        "exposureLevel": exposure,
        "aadDeviceId": aad_id,
        "machineTags": [],
    }


def _urls(client: LiveGraphClient) -> list[str]:
    return [call.url for call in client.transcript]


def test_live_brief_without_an_exploited_critical_cve_reports_no_exposure() -> None:
    tenant = _empty_tenant()
    tenant[_MANAGED_DEVICES] = _collection(
        _managed_device("FLEET-LT-01", "6f1c2d3e-0000-4000-8000-000000000001"),
        _managed_device("FLEET-LT-02", "6f1c2d3e-0000-4000-8000-000000000002", "noncompliant"),
    )
    tenant[_VULNERABILITIES] = _critical_list(
        # Exploit public but not verified; verified but on no machine; verified, not critical.
        _vulnerability("CVE-2025-1001", "Critical", 1, public=True),
        _vulnerability("CVE-2025-1002", "Critical", 0, public=True, verified=True),
        _vulnerability("CVE-2025-1003", "High", 1, public=True, verified=True),
    )
    client = _live(tenant)

    brief = build_posture_brief(client)

    assert [finding.area for finding in brief.findings] == ["compliance"]
    urls = _urls(client)
    assert [url for url in urls if "/api/vulnerabilities" in url] == [
        f"{_VULNERABILITIES}?$filter=severity eq 'Critical'&$top=8000&$skip=0"
    ]
    assert not any("machineReferences" in url for url in urls)
    assert _MACHINES not in urls  # no exploited CVE, no machines to name
    assert not any(cve in url for url in urls for cve in _FIXTURE_CVES)
    assert client.write_calls == []


def test_live_brief_reports_every_exploited_critical_cve_from_one_filtered_list() -> None:
    tenant = _empty_tenant()
    cve_ids = [f"CVE-2025-{2000 + n}" for n in range(12)]
    tenant[_VULNERABILITIES] = _critical_list(
        *(_vulnerability(cve, "Critical", 1, public=True, verified=True) for cve in cve_ids)
    )
    for cve in cve_ids:
        tenant[f"{_VULNERABILITIES}/{cve}/machineReferences"] = _collection(
            {"id": "f" * 40, "computerDnsName": "srv-01.fleet.example"}
        )
    tenant[_MACHINES] = _collection(_machine("f" * 40, "srv-01.fleet.example", "Low", None))
    client = _live(tenant)

    brief = build_posture_brief(client)

    exposure = [finding for finding in brief.findings if finding.area == "exposure"]
    assert sorted(f.headline.split()[2] for f in exposure) == cve_ids
    urls = _urls(client)
    assert len([url for url in urls if url.startswith(f"{_VULNERABILITIES}?")]) == 1
    assert not any("machinesVulnerabilities" in url for url in urls)
    # One listing, not one read per machine.
    assert [url for url in urls if url.startswith(f"{_MACHINES}?")] == [_MACHINES_LISTING]


def test_live_brief_pages_the_critical_list_until_a_short_page(monkeypatch) -> None:
    from msx_agent.fleet import posture

    monkeypatch.setattr(posture, "_VULNERABILITY_PAGE", 2)
    tenant = _empty_tenant()
    cve_ids = [f"CVE-2025-{4000 + n}" for n in range(5)]
    tenant[_VULNERABILITIES] = _critical_list(
        *(_vulnerability(cve, "Critical", 1, public=True, verified=True) for cve in cve_ids)
    )
    for cve in cve_ids:
        tenant[f"{_VULNERABILITIES}/{cve}/machineReferences"] = _collection()
    tenant[_MACHINES] = _collection()
    client = _live(tenant)

    brief = build_posture_brief(client)

    assert len([f for f in brief.findings if f.area == "exposure"]) == 5
    critical_reads = [url for url in _urls(client) if url.startswith(f"{_VULNERABILITIES}?")]
    assert [url.rpartition("&$skip=")[2] for url in critical_reads] == ["0", "2", "4"]


def test_live_brief_reports_the_tenants_exploited_critical_cve_with_its_receipts() -> None:
    exposed_managed, exposed_unjoined, medium = "c" * 40, "d" * 40, "e" * 40
    aad_id = "6f1c2d3e-0000-4000-8000-000000000003"
    tenant = _empty_tenant()
    tenant[_MANAGED_DEVICES] = _collection(_managed_device("FLEET-LT-03", aad_id))
    tenant[_VULNERABILITIES] = _critical_list(
        # A wider critical CVE without a verified exploit isn't the finding.
        _vulnerability("CVE-2025-3001", "Critical", 5),
        _vulnerability("CVE-2025-3002", "Critical", 3, public=True, verified=True),
    )
    tenant[f"{_VULNERABILITIES}/CVE-2025-3002/machineReferences"] = _collection(
        *(
            {"id": machine, "computerDnsName": f"{machine[:4]}.fleet.example"}
            for machine in (exposed_managed, exposed_unjoined, medium)
        )
    )
    tenant[_MACHINES] = _collection(
        _machine(exposed_managed, "lt-03.fleet.example", "High", aad_id),
        _machine(exposed_unjoined, "srv-01.fleet.example", "High", None),
        _machine(medium, "lt-04.fleet.example", "Medium", None),
    )
    client = _live(tenant)

    brief = build_posture_brief(client)

    [exposure] = [finding for finding in brief.findings if finding.area == "exposure"]
    assert exposure.severity is Severity.CRITICAL
    assert exposure.headline == "Critical CVE CVE-2025-3002 exploited, on 3 devices"
    assert "FLEET-LT-03" in exposure.detail  # joined to Intune by Entra device ID
    assert "dddd.fleet.example" in exposure.detail  # not Entra-joined: Defender's name
    # Every exposed machine counts, whatever its exposure level.
    assert "eeee.fleet.example" in exposure.detail
    receipt_urls = [receipt.call.url for receipt in exposure.receipts]
    assert receipt_urls == [
        f"{_VULNERABILITIES}?$filter=severity eq 'Critical'&$top=8000&$skip=0",
        f"{_VULNERABILITIES}/CVE-2025-3002/machineReferences",
        _MACHINES_LISTING,
        _MANAGED_DEVICES,
    ]
    assert exposure.receipts[0].evidence["id"] == "CVE-2025-3002"
    # Each side of the join cites the call that returned it: the Intune name came
    # from the managed-device listing, not Defender's machine listing.
    assert exposure.receipts[2].evidence == [{"id": exposed_managed, "aadDeviceId": aad_id}]
    assert exposure.receipts[3].evidence == [
        {"azureADDeviceId": aad_id, "deviceName": "FLEET-LT-03"}
    ]
    assert all(
        receipt.source.startswith("https://learn.microsoft.com") for receipt in exposure.receipts
    )
    per_machine = [url for url in _urls(client) if url.startswith(f"{_MACHINES}/")]
    assert all(url.startswith(_INVENTORY) for url in per_machine)
    assert client.write_calls == []


def test_live_compliance_findings_follow_intunes_compliance_states() -> None:
    tenant = _empty_tenant()
    states = ["noncompliant", "inGracePeriod", "conflict", "error", "unknown", "configManager"]
    tenant[_MANAGED_DEVICES] = _collection(
        *(
            _managed_device(f"PC-{n}", f"6f1c2d3e-0000-4000-8000-00000000010{n}", state)
            for n, state in enumerate(states)
        ),
        _managed_device("PC-OK", "6f1c2d3e-0000-4000-8000-000000000199"),
    )
    client = _live(tenant)

    brief = build_posture_brief(client)

    compliance = {f.headline: f.severity for f in brief.findings if f.area == "compliance"}
    assert compliance == {
        "1 device noncompliant": Severity.HIGH,
        "1 device in compliance grace period": Severity.MEDIUM,
        "1 device with a compliance conflict": Severity.MEDIUM,
        "1 device with a compliance error": Severity.MEDIUM,
        "1 device with unknown compliance": Severity.LOW,
    }
    rendered = brief.render()
    assert "PC-5" not in rendered and "PC-OK" not in rendered  # configManager, compliant
    for finding in brief.findings:
        assert sources.COMPLIANCE_STATE in [r.source for r in finding.receipts]


def test_inv13_a_compliance_finding_names_its_devices_in_name_order() -> None:
    """Graph's order isn't the kept devices' order, and a change brief compares the
    detail word for word."""
    tenant = _empty_tenant()
    tenant[_MANAGED_DEVICES] = _collection(
        _managed_device("PC-B", "6f1c2d3e-0000-4000-8000-000000000101", "noncompliant"),
        _managed_device("PC-A", "6f1c2d3e-0000-4000-8000-000000000102", "noncompliant"),
    )

    brief = build_posture_brief(_live(tenant))

    [compliance] = [f for f in brief.findings if f.area == "compliance"]
    assert compliance.detail.endswith(": PC-A, PC-B.")


def test_live_access_finding_searches_the_tenants_whole_sign_in_retention() -> None:
    """The sign-in log is filtered by time range only (Learn: "To avoid having the
    request time out"); msx keeps the Conditional Access failures itself. Live on
    the pilot tenant (2026-10-16), adding conditionalAccessStatus to the filter made one
    call outlast 60 s. With no day kept (fleet.signin_history), the 30 days are read a
    day at a time, newest first: the 23 days before the last week, read whole,
    outlasted the read's bound run after run (as reported on 2026-10-27), and so did 2.9 days
    on the pilot tenant that day, while one-day reads mostly answered."""
    filters: list[str] = []

    def signins(request: httpx.Request) -> dict[str, Any]:
        filters.append(request.url.params["$filter"])
        if "createdDateTime ge 2026-10-14T00:00:00.000Z" in request.url.params["$filter"]:
            return _collection(
                {
                    "id": "s-0",
                    "createdDateTime": "2026-10-14T09:00:00Z",
                    "userPrincipalName": "user10@fleet.example",
                    "conditionalAccessStatus": "success",
                    "status": {"errorCode": 0},
                    "appliedConditionalAccessPolicies": [],
                }
            )
        if "createdDateTime ge 2026-09-25T00:00:00.000Z" in request.url.params["$filter"]:
            return _collection(
                {
                    "id": "s-1",
                    "createdDateTime": "2026-09-25T09:00:00Z",
                    "userPrincipalName": "user9@fleet.example",
                    "conditionalAccessStatus": "failure",
                    "status": {"errorCode": 53003, "failureReason": "Blocked"},
                    "appliedConditionalAccessPolicies": [
                        {"displayName": "Block legacy auth", "result": "failure"}
                    ],
                }
            )
        return _collection()

    tenant = _empty_tenant()
    tenant[_SKUS] = _collection(_P2)
    tenant[_SIGNINS] = signins
    client = _live(tenant)

    brief = build_posture_brief(client, now=datetime(2026, 10, 15, 12, tzinfo=UTC))

    # Today's half day, the 29 whole days before it, and the half day the 30 days begin in.
    midnights = [f"{date(2026, 10, 15) - timedelta(days=back)}T00:00:00.000Z" for back in range(30)]
    bounds = ["2026-10-15T12:00:00.000Z", *midnights, "2026-09-15T12:00:00.000Z"]
    assert filters == [
        f"(createdDateTime ge {start} and createdDateTime lt {end})"
        for end, start in zip(bounds, bounds[1:], strict=False)
    ]
    [access] = [f for f in brief.findings if f.area == "access"]
    assert "user9@fleet.example" in access.detail
    assert "user10@fleet.example" not in access.detail  # signed in: not a block
    assert "Searched the last 30 days of sign-ins, all that Microsoft Entra ID P2 keeps." in (
        access.detail
    )
    assert f"$filter={filters[20]}&" in access.receipts[0].call.url  # 2026-09-25
    assert access.receipts[-1].source == sources.SIGNIN_RETENTION
    # What each range read cost is on the brief, found or not.
    assert [
        (f"$filter={f}&" in read.url, read.pages, read.rows, read.failures, read.kept_at)
        for read, f in zip(brief.signin_search, filters, strict=True)
    ] == [
        (True, 1, int(at in (1, 20)), int(at == 20), None)  # 2026-10-14 and 2026-09-25
        for at in range(31)
    ]
    assert all(read.seconds >= 0 for read in brief.signin_search)


def test_empty_live_tenant_gets_a_valid_brief_with_no_findings() -> None:
    client = _live(_empty_tenant())

    digest = build_posture_brief(client)
    per_event = build_posture_brief(client, notify=NotificationMode.PER_EVENT)

    assert digest.findings == []
    assert digest.headline == "No fleet posture findings."
    assert digest.notifications == ["Fleet posture digest: no findings."]
    assert per_event.notifications == []
    assert "NOTIFY: digest (rendered, not sent)" in digest.render()
    assert snapshot(client).findings == []
    assert not any("/api/vulnerabilities/CVE-" in url for url in _urls(client))
    assert client.write_calls == []


def test_live_end_of_support_names_a_product_once() -> None:
    """Live on the pilot tenant (2026-10-16) the brief said "openssl openssl 3.4.6.0":
    Defender's vendor and product are the same word. The vendor leads only when it adds
    something, as the expedite refusal already names software (chassis.subjects)."""

    def row(vendor: str, name: str, version: str, device: str) -> dict[str, Any]:
        return {
            "deviceName": device,
            "softwareVendor": vendor,
            "softwareName": name,
            "softwareVersion": version,
            "endOfSupportStatus": "Upcoming EOS Version",
            "endOfSupportDate": "2026-10-22T00:00:00Z",
        }

    tenant = _empty_tenant()
    tenant[_INVENTORY] = _collection(
        row("openssl", "openssl", "3.4.6.0", "msx-vm-01"),
        row("openssl", "openssl", "3.4.6.0", "msx-vm-02"),
        row("microsoft", "edge_chromium-based", "120.0.0.0", "msx-vm-01"),
    )

    brief = build_posture_brief(_live(tenant))

    [apps] = [finding for finding in brief.findings if finding.area == "apps"]
    assert "openssl 3.4.6.0, Upcoming EOS Version (2026-10-22), on 2 devices" in apps.detail
    assert "openssl openssl" not in apps.detail
    assert "microsoft edge_chromium-based 120.0.0.0" in apps.detail


def test_live_brief_survives_a_sign_in_read_microsoft_does_not_answer_in_time() -> None:
    """Live on the pilot tenant (2026-10-16) one sign-in read outlasted its 100 s bound and
    the whole brief failed. Now the rest of the brief stands and the access findings
    name the days left unsearched."""

    def signins(request: httpx.Request) -> dict[str, Any]:
        since = request.url.params["$filter"].split("createdDateTime ge ")[1].split(" ")[0]
        if since >= "2026-10-09":  # the last six and a half days, each read alone
            raise live._DeadlinePassed  # what LiveGraphClient sees when time runs out
        if since != "2026-09-25T00:00:00.000Z":
            return _collection()
        return _collection(
            {
                "id": "s-1",
                "createdDateTime": "2026-09-25T09:00:00Z",
                "userPrincipalName": "user9@fleet.example",
                "conditionalAccessStatus": "failure",
                "status": {"errorCode": 53003, "failureReason": "Blocked"},
                "appliedConditionalAccessPolicies": [
                    {"displayName": "Block legacy auth", "result": "failure"}
                ],
            }
        )

    tenant = _empty_tenant()
    tenant[_SKUS] = _collection(_P2)
    tenant[_SIGNINS] = signins
    client = _live(tenant)

    brief = build_posture_brief(client, now=datetime(2026, 10, 15, 12, tzinfo=UTC))

    access = {f.headline: f for f in brief.findings if f.area == "access"}
    blocked = access["1 user blocked by Conditional Access"]
    assert "user9@fleet.example" in blocked.detail
    assert "Searched 23 of the last 30 days of sign-ins" in blocked.detail
    assert "Microsoft didn't answer for the other 7." in blocked.detail
    gap = access["Conditional Access blocks not fully checked"]
    assert gap.severity == Severity.LOW
    assert "7 of the last 30 days" in gap.detail
    assert len(gap.receipts) == 7
    assert "createdDateTime ge 2026-10-15T00:00:00.000Z" in gap.receipts[0].call.url
    assert "Microsoft hadn't finished answering" in gap.receipts[0].evidence["error"]
    # Today's half day and the six before it, then the 24 days that answered.
    assert [read.unanswered is not None for read in brief.signin_search] == [True] * 7 + [
        False
    ] * 24


def test_live_brief_with_no_sign_ins_answered_says_it_checked_no_blocks() -> None:
    def signins(request: httpx.Request) -> dict[str, Any]:
        raise live._DeadlinePassed

    tenant = _empty_tenant()
    tenant[_SKUS] = _collection(_P2)
    tenant[_SIGNINS] = signins

    brief = build_posture_brief(_live(tenant), now=datetime(2026, 10, 15, 12, tzinfo=UTC))

    [gap] = [f for f in brief.findings if f.area == "access"]
    assert gap.headline == "Conditional Access blocks not fully checked"
    assert "30 of the last 30 days" in gap.detail
    assert len(gap.receipts) == 31  # a day at a time: 30 days from midday span 31 dates
