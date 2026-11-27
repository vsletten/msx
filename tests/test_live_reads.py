"""Tenant-reading briefs judge a real tenant: LiveGraphClient over an
httpx.MockTransport answering in the documented response shapes, with the
extras a real tenant adds (``@odata.context``, ``@odata.type``, more fields).
Every value is synthetic."""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Collection
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx
import pytest
from fake_graph import token_provider, unbatch

from msx_agent import sources
from msx_agent.chassis import patch_exposure
from msx_agent.chassis.diagnosis import diagnose_blocked_user
from msx_agent.chassis.patch_exposure import ExposureTargetKind, UrgencyLevel
from msx_agent.chassis.provisioning import diagnose_provisioning_failure
from msx_agent.chassis.receipts import ApiCall
from msx_agent.fleet.posture import NotificationMode, build_posture_brief
from msx_agent.graph.live import LiveGraphClient
from msx_agent.monitor.rca import diagnose_update_failure
from msx_agent.monitor.rollout import DeviceRow
from msx_agent.watchdog.expiry import NotifyMode, run_watchdog

GRAPH = f"{sources.GRAPH}/v1.0"
BETA = f"{sources.GRAPH}/beta"
MDE = f"{sources.MDE_API}/api"
Route = dict[str, Any] | Callable[[httpx.Request], dict[str, Any]]


def _live(routes: dict[str, Route], wire: list[httpx.Request] | None = None) -> LiveGraphClient:
    """Answer each route by URL path (query ignored unless the route reads it);
    anything else is the documented 404 envelope. ``wire`` collects every HTTP request
    as it was sent, a ``$batch`` as one."""

    def handle(request: httpx.Request) -> httpx.Response:
        url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
        if url not in routes:
            return httpx.Response(
                404, json={"error": {"code": "ResourceNotFound", "message": "not in tenant"}}
            )
        route = routes[url]
        return httpx.Response(200, json=route(request) if callable(route) else route)

    answer = unbatch(handle)

    def sent(request: httpx.Request) -> httpx.Response:
        if wire is not None:
            wire.append(request)
        return answer(request)

    return LiveGraphClient(token_provider, transport=httpx.MockTransport(sent))


def _collection(*items: dict[str, Any]) -> dict[str, Any]:
    return {"@odata.context": "https://example.invalid/$metadata#Collection", "value": list(items)}


def _stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _q(when: datetime) -> str:
    """A time as the sign-in query writes it: UTC to the millisecond."""
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


# -- 1. diagnosis: interrupts and later successes are not blocks -------------

UPN = "casey@tenant.example"
USER_ID = "26be570a-ae82-4189-b4e2-a37c6808512d"
TEAMS = ("1fec8e78-bce4-4aaf-ab1b-5451cc387264", "Microsoft Teams")
SHAREPOINT = ("00000003-0000-0ff1-ce00-000000000000", "Office 365 SharePoint Online")


def _signin(
    when: str, code: int, app: tuple[str, str] = TEAMS, *, ca: str = "notApplied"
) -> dict[str, Any]:
    """A signIn resource (https://learn.microsoft.com/graph/api/resources/signin)."""
    return {
        "id": f"signin-{when}-{code}",
        "createdDateTime": when,
        "userPrincipalName": UPN,
        "userId": USER_ID,
        "appId": app[0],
        "appDisplayName": app[1],
        "resourceId": app[0],
        "resourceDisplayName": app[1],
        "clientAppUsed": "Browser",
        "conditionalAccessStatus": ca,
        "isInteractive": True,
        "status": {
            "errorCode": code,
            "failureReason": None if code == 0 else f"synthetic failure {code}",
            "additionalDetails": None,
        },
        "deviceDetail": {"deviceId": "", "displayName": "", "operatingSystem": "Windows10"},
        "appliedConditionalAccessPolicies": (
            [
                {
                    "id": "policy-1",
                    "displayName": "Block unmanaged access to SharePoint",
                    "enforcedGrantControls": ["Block"],
                    "enforcedSessionControls": [],
                    "result": "failure",
                }
            ]
            if ca == "failure"
            else []
        ),
    }


def _signins_of(user_id: str, *signins: dict[str, Any]) -> Route:
    """The sign-in log, answering only a query for ``user_id``'s object id."""

    def answer(request: httpx.Request) -> dict[str, Any]:
        assert f"userId eq '{user_id}'" in request.url.params["$filter"]
        return _collection(*signins)

    return answer


# subscribedSkus (https://learn.microsoft.com/graph/api/subscribedsku-list): a tenant
# with no Entra ID P1 or P2 plan keeps sign-ins 7 days, one with either keeps 30.
FREE_SKUS = _collection(
    {
        "skuPartNumber": "O365_BUSINESS_ESSENTIALS",
        "capabilityStatus": "Enabled",
        "servicePlans": [
            {
                "servicePlanId": "8c098270-9dd4-4350-9b30-ba4703f3b36b",
                "servicePlanName": "ADALLOM_S_O365",
            }
        ],
    }
)


def _premium_skus(plan_id: str, name: str, status: str = "Enabled") -> dict[str, Any]:
    return _collection(
        {
            "skuPartNumber": "ENTERPRISEPREMIUM",
            "capabilityStatus": status,
            "servicePlans": [{"servicePlanId": plan_id, "servicePlanName": name}],
        }
    )


P2_SKUS = _premium_skus("eec0eb4f-6444-4f95-aba0-50c24d67f998", "AAD_PREMIUM_P2")
P1_SKUS = _premium_skus("41781fb2-bc02-4b7c-bd55-b576c07bb09d", "AAD_PREMIUM")


def _diagnose(*signins: dict[str, Any], skus: dict[str, Any] = FREE_SKUS, now=None):
    client = _live(
        {
            f"{GRAPH}/users/{UPN}": {"id": USER_ID},
            f"{GRAPH}/subscribedSkus": skus,
            f"{BETA}/auditLogs/signIns": _signins_of(USER_ID, *signins),
            f"{GRAPH}/identityProtection/riskyUsers": _collection(),
            f"{GRAPH}/users/{UPN}/licenseDetails": _collection(),
        }
    )
    return diagnose_blocked_user(client, UPN, now=now)


def test_live_interrupts_before_a_success_are_not_a_block() -> None:
    # A real log: KMSI and MFA prompts, then the sign-in completes.
    diagnosis = _diagnose(
        _signin("2026-10-14T09:00:02Z", 0),
        _signin("2026-10-14T09:00:01Z", 50140),
        _signin("2026-10-14T09:00:00Z", 50074),
        _signin("2026-10-14T08:59:59Z", 50076),
    )

    assert diagnosis.verdict.startswith(f"{UPN} is not blocked")
    assert not [f for f in diagnosis.findings if f.kind == "cause"]
    assert all(f.receipts for f in diagnosis.findings)


def test_live_block_followed_by_success_to_the_same_app_is_not_a_block() -> None:
    diagnosis = _diagnose(
        _signin("2026-10-14T10:00:00Z", 0, SHAREPOINT, ca="success"),
        _signin("2026-10-14T09:00:00Z", 53003, SHAREPOINT, ca="failure"),
    )

    assert "is not blocked" in diagnosis.verdict
    assert not [f for f in diagnosis.findings if f.kind == "cause"]


def test_live_newest_failure_being_an_interrupt_is_not_a_block() -> None:
    diagnosis = _diagnose(
        _signin("2026-10-14T11:00:00Z", 50074),
        _signin("2026-10-14T10:00:00Z", 0),
        _signin("2026-10-14T09:00:00Z", 53000, ca="failure"),
    )

    assert "No blocking sign-in failure" in diagnosis.verdict
    assert "50074" in diagnosis.verdict
    assert not [f for f in diagnosis.findings if f.kind == "cause"]


def test_live_unresolved_ca_block_is_the_cause_amid_interrupts() -> None:
    # Blocked from SharePoint by CA; Teams still works after its MFA prompt.
    diagnosis = _diagnose(
        _signin("2026-10-14T12:00:00Z", 0),
        _signin("2026-10-14T11:59:00Z", 50074),
        _signin("2026-10-14T11:00:00Z", 53003, SHAREPOINT, ca="failure"),
        _signin("2026-10-14T10:00:00Z", 50140, SHAREPOINT),
        _signin("2026-10-13T10:00:00Z", 0, SHAREPOINT, ca="success"),
    )

    causes = [f for f in diagnosis.findings if f.kind == "cause"]
    assert len(causes) == 1
    assert "BlockedByConditionalAccess" in causes[0].summary
    assert "Block unmanaged access to SharePoint" in causes[0].summary
    assert "Office 365 SharePoint Online at 2026-10-14T11:00:00Z" in diagnosis.verdict
    assert "53003" in diagnosis.verdict
    # The block is specific to SharePoint: the user's latest sign-in succeeded.
    assert "specific to Office 365 SharePoint Online" in diagnosis.verdict


def test_live_non_ca_error_without_a_later_success_is_the_cause() -> None:
    diagnosis = _diagnose(_signin("2026-10-14T09:00:00Z", 50057))

    causes = [f for f in diagnosis.findings if f.kind == "cause"]
    assert len(causes) == 1
    assert "UserDisabled" in diagnosis.verdict


# -- 1b. diagnosis: the window is the tenant's own sign-in retention ---------

DIAGNOSED_AT = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)


def _sliced_log(week: list[dict[str, Any]], older: list[dict[str, Any]]) -> tuple[Route, list[str]]:
    """The sign-in log by time range: the last week, or before it. Records the
    $filter of every request, in order."""
    filters: list[str] = []

    def answer(request: httpx.Request) -> dict[str, Any]:
        query = request.url.params["$filter"]
        filters.append(query)
        assert f"userId eq '{USER_ID}'" in query
        week_ago = _q(DIAGNOSED_AT - timedelta(days=7))
        return _collection(*(older if f"createdDateTime lt {week_ago}" in query else week))

    return answer, filters


def _diagnose_sliced(week: list[dict[str, Any]], older: list[dict[str, Any]], skus: dict[str, Any]):
    log, filters = _sliced_log(week, older)
    client = _live(
        {
            f"{GRAPH}/users/{UPN}": {"id": USER_ID},
            f"{GRAPH}/subscribedSkus": skus,
            f"{BETA}/auditLogs/signIns": log,
            f"{GRAPH}/identityProtection/riskyUsers": _collection(),
            f"{GRAPH}/users/{UPN}/licenseDetails": _collection(),
        }
    )
    return diagnose_blocked_user(client, UPN, now=DIAGNOSED_AT), filters


@pytest.mark.parametrize(("skus", "edition"), [(P2_SKUS, "P2"), (P1_SKUS, "P1")])
def test_live_premium_tenant_diagnosis_searches_30_days_newest_week_first(
    skus: dict[str, Any], edition: str
) -> None:
    diagnosis, filters = _diagnose_sliced([], [], skus)

    week_ago, month_ago = (_q(DIAGNOSED_AT - timedelta(days=d)) for d in (7, 30))
    assert filters == [
        f"(createdDateTime ge {week_ago} and createdDateTime lt {_q(DIAGNOSED_AT)})"
        f" and userId eq '{USER_ID}'",
        f"(createdDateTime ge {month_ago} and createdDateTime lt {week_ago})"
        f" and userId eq '{USER_ID}'",
    ]
    month_ago = _stamp(DIAGNOSED_AT - timedelta(days=30))
    assert f"the 30 days Microsoft Entra ID {edition} keeps sign-in logs" in diagnosis.verdict
    assert f"from {month_ago} to {_stamp(DIAGNOSED_AT)}" in diagnosis.verdict
    [ruled_out] = diagnosis.findings
    assert any(r.source == sources.SIGNIN_RETENTION for r in ruled_out.receipts)


def test_live_free_tenant_diagnosis_searches_the_7_days_it_keeps_and_says_so() -> None:
    diagnosis, filters = _diagnose_sliced([], [], FREE_SKUS)

    assert filters == [
        f"(createdDateTime ge {_q(DIAGNOSED_AT - timedelta(days=7))} and createdDateTime lt "
        f"{_q(DIAGNOSED_AT)}) and userId eq '{USER_ID}'"
    ]
    assert "the 7 days Microsoft Entra ID Free keeps sign-in logs" in diagnosis.verdict


def test_live_lapsed_premium_subscription_is_not_counted_for_retention() -> None:
    diagnosis, filters = _diagnose_sliced(
        [], [], _premium_skus("eec0eb4f-6444-4f95-aba0-50c24d67f998", "AAD_PREMIUM_P2", "Deleted")
    )

    assert len(filters) == 1
    assert "the 7 days Microsoft Entra ID Free keeps" in diagnosis.verdict


def test_live_a_block_older_than_a_week_is_found_on_a_premium_tenant() -> None:
    diagnosis, filters = _diagnose_sliced([], [_signin("2026-09-20T09:00:00Z", 50057)], P2_SKUS)

    assert len(filters) == 2
    assert "UserDisabled" in diagnosis.verdict
    [cause] = [f for f in diagnosis.findings if f.kind == "cause"]
    assert (
        f"createdDateTime lt {_q(DIAGNOSED_AT - timedelta(days=7))}" in cause.receipts[0].call.url
    )


def test_live_diagnosis_stops_at_the_newest_unresolved_block() -> None:
    diagnosis, filters = _diagnose_sliced(
        [_signin("2026-10-14T09:00:00Z", 53003, SHAREPOINT, ca="failure")],
        [_signin("2026-09-20T09:00:00Z", 0, SHAREPOINT, ca="success")],
        P2_SKUS,
    )

    assert len(filters) == 1  # nothing older can resolve a newer block
    assert "BlockedByConditionalAccess" in diagnosis.verdict


def test_live_a_newer_success_resolves_a_block_from_an_older_slice() -> None:
    diagnosis, _ = _diagnose_sliced(
        [_signin("2026-10-14T09:00:00Z", 0, SHAREPOINT, ca="success")],
        [_signin("2026-09-20T09:00:00Z", 53003, SHAREPOINT, ca="failure")],
        P2_SKUS,
    )

    assert "is not blocked" in diagnosis.verdict


def _signin_url(query: str) -> str:
    return (
        f"{BETA}/auditLogs/signIns?$filter={query}"
        "&$top=150&$orderby=createdDateTime desc&source=kds"
    )


def test_live_sign_in_read_is_the_entra_admin_centers_request() -> None:
    """The Entra admin center's sign-in logs blade (captured 2026-10-16) asks beta for
    150 rows, newest first, from source=kds, by a closed time range; msx asks the same."""
    seen: list[httpx.Request] = []

    def log(request: httpx.Request) -> dict[str, Any]:
        seen.append(request)
        return _collection()

    _diagnose_with_log(log)

    [request] = seen
    assert request.url.path == "/beta/auditLogs/signIns"
    params = request.url.params
    assert (params["$top"], params["$orderby"], params["source"]) == (
        "150",
        "createdDateTime desc",
        "kds",
    )
    assert params["$filter"].startswith("(createdDateTime ge ")
    assert " and createdDateTime lt " in params["$filter"]


def _diagnose_with_log(log: Route):
    client = _live(
        {
            f"{GRAPH}/users/{UPN}": {"id": USER_ID},
            f"{GRAPH}/subscribedSkus": FREE_SKUS,
            f"{BETA}/auditLogs/signIns": log,
            f"{GRAPH}/identityProtection/riskyUsers": _collection(),
            f"{GRAPH}/users/{UPN}/licenseDetails": _collection(),
        }
    )
    return diagnose_blocked_user(client, UPN, now=DIAGNOSED_AT)


def test_live_a_receipt_cites_the_slice_that_returned_its_sign_in() -> None:
    # Found live on 2026-10-16: the latest sign-in (newest week) was cited with the
    # older range's query, which cannot have returned it. An interrupt in the older
    # range keeps the search going past the week.
    diagnosis, filters = _diagnose_sliced(
        [_signin("2026-10-14T21:48:25Z", 0)],
        [_signin("2026-09-20T09:00:00Z", 50074)],
        P2_SKUS,
    )

    week, older = filters
    assert "is not blocked" in diagnosis.verdict
    [ruled_out] = diagnosis.findings
    [latest] = [r for r in ruled_out.receipts if r.claim.startswith("Latest sign-in")]
    assert "2026-10-14T21:48:25Z succeeded" in latest.claim
    assert latest.call.url == _signin_url(week)
    # A claim about the whole search cites every range it read, each scoped to its own.
    searched = [r for r in ruled_out.receipts if r.source == sources.CA_ERROR_CODES]
    assert [r.call.url for r in searched] == [_signin_url(week), _signin_url(older)]
    assert [r.evidence["failed"] for r in searched] == [0, 1]


def test_live_no_failure_receipts_cite_every_slice_searched() -> None:
    diagnosis, filters = _diagnose_sliced([_signin("2026-10-14T09:00:00Z", 0)], [], P2_SKUS)

    [ruled_out] = diagnosis.findings
    searched = [r for r in ruled_out.receipts if r.source == sources.SIGNIN_LIST]
    assert [r.call.url for r in searched] == [_signin_url(query) for query in filters]
    assert [r.evidence["signIns"] for r in searched] == [1, 0]


# -- 1c. diagnosis: a stale check-in is the tenant's threshold, at ``now`` ----

DEVICE_AAD = "aad-device-0042"


def _compliance_block_client(last_sync: datetime, threshold: int | None) -> LiveGraphClient:
    block = _signin("2026-10-14T09:00:00Z", 53000, SHAREPOINT, ca="failure") | {
        "deviceDetail": {"deviceId": DEVICE_AAD, "displayName": "PC-42"},
    }
    settings: dict[str, Any] = {"@odata.type": "#microsoft.graph.deviceManagementSettings"}
    if threshold is not None:
        settings["deviceComplianceCheckinThresholdDays"] = threshold
    return _live(
        {
            f"{GRAPH}/users/{UPN}": {"id": USER_ID},
            f"{GRAPH}/subscribedSkus": FREE_SKUS,
            f"{BETA}/auditLogs/signIns": _signins_of(USER_ID, block),
            f"{GRAPH}/deviceManagement/managedDevices": _collection(
                {
                    "id": "md-42",
                    "deviceName": "PC-42",
                    "azureADDeviceId": DEVICE_AAD,
                    "complianceState": "noncompliant",
                    "complianceGracePeriodExpirationDateTime": "2026-10-01T00:00:00Z",
                    "isEncrypted": True,
                    "lastSyncDateTime": _stamp(last_sync),
                }
            ),
            f"{GRAPH}/deviceManagement": {
                "@odata.context": f"{GRAPH}/$metadata#deviceManagement(settings)",
                "settings": settings,
            },
            f"{GRAPH}/identityProtection/riskyUsers": _collection(),
            f"{GRAPH}/users/{UPN}/licenseDetails": _collection(),
        }
    )


@pytest.mark.parametrize(
    ("silent_days", "threshold", "stale"),
    [(10, 30, False), (6, 5, True), (40, 30, True)],
)
def test_live_stale_check_in_is_judged_by_the_tenants_threshold_at_the_diagnosis_time(
    silent_days: int, threshold: int, stale: bool
) -> None:
    client = _compliance_block_client(DIAGNOSED_AT - timedelta(days=silent_days), threshold)

    diagnosis = diagnose_blocked_user(client, UPN, now=DIAGNOSED_AT)

    flagged = [f for f in diagnosis.findings if f.code == "stale_check_in"]
    assert bool(flagged) is stale
    if stale:
        assert f"{threshold}-day check-in threshold" in flagged[0].summary
        threshold_receipt = flagged[0].receipts[-1]
        assert threshold_receipt.evidence == {"deviceComplianceCheckinThresholdDays": threshold}


def test_live_stale_check_in_isnt_claimed_when_the_tenant_names_no_threshold() -> None:
    client = _compliance_block_client(DIAGNOSED_AT - timedelta(days=90), None)

    diagnosis = diagnose_blocked_user(client, UPN, now=DIAGNOSED_AT)

    assert not [f for f in diagnosis.findings if f.code == "stale_check_in"]
    assert [f.code for f in diagnosis.findings if f.kind == "cause"] == ["device_noncompliant"]


# -- 2. watchdog: live payload extras and absent Apple artifacts -------------

AS_OF = date(2026, 10, 15)
APNS = f"{GRAPH}/deviceManagement/applePushNotificationCertificate"
VPP = f"{GRAPH}/deviceAppManagement/vppTokens"
DEP = f"{BETA}/deviceManagement/depOnboardingSettings"


def _apns_certificate() -> dict[str, Any]:
    """applePushNotificationCertificate with every property Learn lists."""
    return {
        "@odata.type": "#microsoft.graph.applePushNotificationCertificate",
        "id": "apns-1",
        "appleIdentifier": "mdm@tenant.example",
        "topicIdentifier": "com.apple.mgmt.External.00000000-0000-4000-8000-000000000001",
        "lastModifiedDateTime": "2025-11-01T00:00:35.1329464Z",
        "expirationDateTime": "2026-11-01T00:00:35.1329464Z",
        "certificateUploadStatus": "active",
        "certificateUploadFailureReason": None,
        "certificateSerialNumber": "00AA",
        "certificate": "synthetic",
    }


@pytest.mark.parametrize("wrapped", [False, True])
def test_live_watchdog_reads_payloads_with_odata_extras(wrapped: bool) -> None:
    certificate = _apns_certificate()
    context = f"{GRAPH}/$metadata#deviceManagement/applePushNotificationCertificate/$entity"
    body = {"value": certificate} if wrapped else {"@odata.context": context, **certificate}
    vpp = {
        "@odata.type": "#microsoft.graph.vppToken",
        "id": "vpp-1",
        "organizationName": "Tenant Ops",
        "appleId": "vpp@tenant.example",
        "expirationDateTime": "2027-03-01T00:00:00Z",
        "lastSyncDateTime": "2026-10-14T00:00:00Z",
        "state": "valid",
        "lastSyncStatus": "completed",
        "vppTokenAccountType": "business",
        "automaticallyUpdateApps": True,
        "countryOrRegion": "us",
        "lastModifiedDateTime": "2026-10-01T00:00:00Z",
        "token": "synthetic",
        "dataSharingConsentGranted": True,
        "displayName": "Ops",
        "locationName": "HQ",
        "claimTokenManagementFromExternalMdm": False,
        "roleScopeTagIds": ["0"],
    }
    dep = {
        "@odata.type": "#microsoft.graph.depOnboardingSetting",
        "id": "dep-1",
        "appleIdentifier": "ade@tenant.example",
        "tokenExpirationDateTime": "2026-10-30T00:00:00Z",
        "lastModifiedDateTime": "2026-10-01T00:00:00Z",
        "lastSuccessfulSyncDateTime": "2026-10-14T00:00:00Z",
        "lastSyncTriggeredDateTime": "2026-10-14T00:00:00Z",
        "shareTokenWithSchoolDataSyncService": False,
        "lastSyncErrorCode": 0,
        "tokenType": "dep",
        "tokenName": "Tenant ADE",
        "syncedDeviceCount": 4,
        "dataSharingConsentGranted": True,
        "roleScopeTagIds": ["0"],
    }
    client = _live({APNS: body, VPP: _collection(vpp), DEP: _collection(dep)})

    brief = run_watchdog(client, AS_OF, within_days=30)

    assert [item.kind for item in brief.items] == ["dep", "apns", "vpp"]
    assert brief.items[0].severity == "critical"
    assert brief.not_configured == []
    assert "Not configured" not in brief.headline


def test_live_watchdog_without_apple_artifacts_says_not_configured() -> None:
    # No APNs certificate (404) and no VPP or DEP tokens: nothing to renew.
    client = _live({VPP: _collection(), DEP: _collection()})

    brief = run_watchdog(client, AS_OF)

    assert brief.items == []
    assert [absent.kind for absent in brief.not_configured] == ["apns", "vpp", "dep"]
    assert "Not configured: Apple MDM push certificate, VPP tokens, DEP/ADE tokens" in (
        brief.headline
    )
    assert brief.headline_receipts and brief.notify.digest[0].receipts
    assert all(r.source.startswith("https://learn.microsoft.com") for r in brief.headline_receipts)
    assert "NOT CONFIGURED" in brief.render(NotifyMode.DIGEST)
    assert client.write_calls == []


def test_live_watchdog_unset_apns_expiry_is_not_configured() -> None:
    certificate = _apns_certificate() | {"expirationDateTime": "0001-01-01T00:00:00Z"}
    client = _live({APNS: certificate, VPP: _collection(), DEP: _collection()})

    brief = run_watchdog(client, AS_OF)

    assert "apns" in [absent.kind for absent in brief.not_configured]


# -- 3. patch exposure: coverage from the tenant's real expedite assignments --

CVE = "CVE-2026-12345"
GROUP = "group-ring-1"
NESTED = "group-ring-nested"
EXCLUDED = "group-ring-excluded"
PROFILE = "profile-1"
FIX_KB = "5050001"
FIX_RELEASE = "2026-10-14T00:00:00Z"  # the catalog release carrying FIX_KB
EARLIER_RELEASE = "2026-09-09T00:00:00Z"
DEVICES = {"m-1": "aad-device-0001", "m-2": "aad-device-0002"}


def _device(aad: str) -> dict[str, Any]:
    return {
        "@odata.type": "#microsoft.graph.device",
        "id": f"directory-object-{aad[-4:]}",
        "deviceId": aad,
    }


def _patch_tenant(
    now: datetime,
    *,
    members: list[str],
    nested: list[str] = (),
    excluded: list[str] = (),
    cve: str = CVE,
    profile_name: str | None = None,
    release: str = FIX_RELEASE,
    last_seen: datetime | None = None,
    fixing_kb: str | None = FIX_KB,
    product: tuple[str, str, str] = ("microsoft", "windows_11", "10.0.26100.4061"),
    devices: dict[str, str | None] | None = None,
    intune_stale: Collection[str] = (),
) -> dict[str, Route]:
    """``devices``: Defender machine id → Entra device id (None: not joined), DEVICES
    unless given. ``intune_stale``: Entra ids whose last Intune sync is past
    INTUNE_STALE_AFTER."""
    devices = DEVICES if devices is None else devices
    fresh = _stamp(now - timedelta(hours=1))
    seen = _stamp(last_seen) if last_seen else fresh
    stale_sync = _stamp(now - patch_exposure.INTUNE_STALE_AFTER - timedelta(hours=1))

    def managed(request: httpx.Request) -> dict[str, Any]:
        query = request.url.params.get("$filter", "")
        return _collection(
            *(
                {
                    "id": f"md-{machine}",
                    "deviceName": f"PC-{machine}",
                    "azureADDeviceId": aad,
                    "complianceState": "compliant",
                    "lastSyncDateTime": stale_sync if aad in intune_stale else fresh,
                }
                for machine, aad in devices.items()
                if aad is not None and f"'{aad}'" in query
            )
        )

    def fixing_kbs(request: httpx.Request) -> dict[str, Any]:
        assert request.url.params["$filter"] == f"cveId eq '{cve}'"
        vendor, name, version = product
        return _collection(
            *(
                {
                    "id": f"{m}-_-{cve}-_-{vendor}-_-{name}-_-{version}-_-{fixing_kb or ''}",
                    "cveId": cve,
                    "machineId": m,
                    "fixingKbId": fixing_kb,
                    "productName": name,
                    "productVendor": vendor,
                    "productVersion": version,
                    "severity": "Critical",
                }
                for m in devices
            )
        )

    def machine(machine_id: str, aad: str | None) -> dict[str, Any]:
        return {
            "id": machine_id,
            "computerDnsName": f"pc-{machine_id}.tenant.example",
            "aadDeviceId": aad,
            "riskScore": "High",
            "exposureLevel": "High",
            "healthStatus": "Active",
            "lastSeen": seen,
        }

    profile = {
        "@odata.type": "#microsoft.graph.windowsQualityUpdateProfile",
        "id": PROFILE,
        "displayName": profile_name or f"{cve} expedite",
        "expeditedUpdateSettings": {"qualityUpdateRelease": release, "daysUntilForcedReboot": 1},
    }
    assignments = [
        {
            "id": "assignment-1",
            "target": {"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": GROUP},
        }
    ]
    if excluded:
        assignments.append(
            {
                "id": "assignment-2",
                "target": {
                    "@odata.type": "#microsoft.graph.exclusionGroupAssignmentTarget",
                    "groupId": EXCLUDED,
                },
            }
        )
    routes: dict[str, Route] = {
        f"{MDE}/vulnerabilities/{cve}": {
            "@odata.context": f"{MDE}/$metadata#Vulnerabilities/$entity",
            "id": cve,
            "severity": "Critical",
            "cvssV3": 9.8,
            "publicExploit": True,
            "exploitVerified": True,
            "exploitInKit": False,
            "exposedMachines": len(devices),
        },
        f"{MDE}/vulnerabilities/{cve}/machineReferences": _collection(
            *({"id": m, "computerDnsName": f"pc-{m}.tenant.example"} for m in devices)
        ),
        f"{MDE}/vulnerabilities/machinesVulnerabilities": fixing_kbs,
        f"{MDE}/machines": _collection(*(machine(m, aad) for m, aad in devices.items())),
        f"{BETA}/deviceManagement/windowsUpdateCatalogItems": _collection(
            *(
                {
                    "@odata.type": "#microsoft.graph.windowsQualityUpdateCatalogItem",
                    "id": f"catalog-{kb}",
                    "displayName": name,
                    "releaseDateTime": when,
                    "kbArticleId": kb,
                    "classification": "security",
                    "isExpeditable": True,
                    "productRevisions": [],
                }
                for when, name, kb in (
                    (FIX_RELEASE, "2026.10 B SecurityUpdate", FIX_KB),
                    (EARLIER_RELEASE, "2026.09 B SecurityUpdate", "5040001"),
                )
            )
        ),
        f"{GRAPH}/deviceManagement/managedDevices": managed,
        f"{BETA}/deviceManagement/windowsQualityUpdateProfiles": _collection(profile),
        f"{BETA}/deviceManagement/windowsQualityUpdateProfiles/{PROFILE}": profile,
        f"{BETA}/deviceManagement/windowsQualityUpdateProfiles/{PROFILE}/assignments": (
            _collection(*assignments)
        ),
        # Direct members: the nested group is a member, its devices aren't.
        f"{GRAPH}/groups/{GROUP}/members/microsoft.graph.device": _collection(
            *(_device(aad) for aad in members)
        ),
        # Transitive members: the nested group, its devices, and a user, flat.
        f"{GRAPH}/groups/{GROUP}/transitiveMembers": _collection(
            *(_device(aad) for aad in members),
            *(
                [{"@odata.type": "#microsoft.graph.group", "id": NESTED}]
                + [_device(aad) for aad in nested]
                if nested
                else []
            ),
            {"@odata.type": "#microsoft.graph.user", "id": "user-1"},
        ),
        f"{GRAPH}/groups/{EXCLUDED}/transitiveMembers": _collection(
            *(_device(aad) for aad in excluded)
        ),
        f"{GRAPH}/groups/{EXCLUDED}/members/microsoft.graph.device": _collection(
            *(_device(aad) for aad in excluded)
        ),
    }
    for machine_id, aad in devices.items():
        routes[f"{MDE}/machines/{machine_id}"] = machine(machine_id, aad)
    return routes


def _patch_run(tmp_path, members: list[str], **tenant: Any):
    client = _live(_patch_tenant(datetime.now(UTC), members=members, **tenant))
    run = patch_exposure.run(client, tenant.get("cve", CVE), kind=ExposureTargetKind.CVE)
    return client, run


def test_live_group_members_are_matched_on_device_id(tmp_path) -> None:
    client, run = _patch_run(tmp_path, ["aad-device-0001", "aad-device-0002"])

    assert run.cohorts.targeted == ["aad-device-0001", "aad-device-0002"]
    assert run.cohorts.uncovered == []
    assert f"{GRAPH}/groups/{GROUP}/transitiveMembers" in [call.url for call in client.transcript]


def test_live_missing_report_rows_are_report_unavailable_not_stale(tmp_path) -> None:
    _, run = _patch_run(tmp_path, ["aad-device-0001", "aad-device-0002"])

    assert run.cohorts.stale == []
    assert run.cohorts.report_unavailable == ["aad-device-0001", "aad-device-0002"]
    assert run.urgency.freshness_ok
    assert run.urgency.level is UrgencyLevel.WATCH_FOR_DEFENDER_CLOSURE
    assert "report unavailable=2" in run.urgency.summary


def test_live_untargeted_device_is_uncovered_and_acts_now(tmp_path) -> None:
    _, run = _patch_run(tmp_path, ["aad-device-0001"])

    assert run.cohorts.uncovered == ["aad-device-0002"]
    assert run.cohorts.report_unavailable == ["aad-device-0001"]
    assert run.urgency.level is UrgencyLevel.ACT_NOW


def test_live_an_admins_own_expedite_covers_the_cve_whatever_its_name(tmp_path) -> None:
    # Named by an admin, not by msx: its release fixes the CVE and it reaches both devices.
    _, run = _patch_run(
        tmp_path, ["aad-device-0001", "aad-device-0002"], profile_name="October expedite"
    )

    assert run.cohorts.targeted == ["aad-device-0001", "aad-device-0002"]
    assert [expedite.profile_name for expedite in run.expedites] == ["October expedite"]
    assert run.expedites[0].release == FIX_RELEASE


def test_live_an_expedite_older_than_the_fix_doesnt_cover_even_when_named_for_it(
    tmp_path,
) -> None:
    # CVE-2026-1234 is a prefix of the profile's CVE-2026-12345, and its release predates
    # the fix: neither the name nor the assignment makes it coverage.
    _, run = _patch_run(
        tmp_path,
        ["aad-device-0001", "aad-device-0002"],
        cve="CVE-2026-1234",
        profile_name="CVE-2026-12345 expedite",
        release=EARLIER_RELEASE,
    )

    assert run.expedites == []
    assert run.cohorts.targeted == []
    assert run.cohorts.uncovered == ["aad-device-0001", "aad-device-0002"]
    assert run.urgency.level is UrgencyLevel.ACT_NOW


def test_live_a_fixing_kb_the_catalog_doesnt_carry_leaves_devices_uncovered(tmp_path) -> None:
    # Defender names a KB, so a quality update fixes the CVE, but msx can't tell which
    # release carries it: no expedite counts as coverage, and the devices stay uncovered.
    _, run = _patch_run(tmp_path, ["aad-device-0001", "aad-device-0002"], fixing_kb="5099999")

    assert run.expedites == []
    assert run.cohorts.uncovered == ["aad-device-0001", "aad-device-0002"]
    assert run.cohorts.no_fixing_kb == []
    assert any(
        receipt.claim.startswith("msx could not confirm a Windows quality update fixes")
        for receipt in run.receipts
    )


OPENSSL = ("openssl", "openssl", "3.6.3.0")
OPENSSL_NOTE = (
    f"Defender names no fixing KB for {CVE}: it reports the CVE in openssl 3.6.3.0 on 2 "
    "devices, which a Windows quality update doesn't fix. Update that software; an "
    "expedite can't."
)


def test_live_without_a_fixing_kb_no_device_is_uncovered_by_an_expedite(tmp_path) -> None:
    # As the pilot tenant's Defender reports its CVEs: OpenSSL, and no fixing KB. The tenant's
    # expedite names a release, but no Windows quality update fixes the CVE.
    _, run = _patch_run(
        tmp_path, ["aad-device-0001", "aad-device-0002"], fixing_kb=None, product=OPENSSL
    )

    assert run.expedites == []
    assert run.cohorts.no_fixing_kb == ["aad-device-0001", "aad-device-0002"]
    assert run.cohorts.uncovered == []
    assert run.cohorts.targeted == []
    # Still critical, so still urgent: the remedy is the software, not an expedite.
    assert run.urgency.level is UrgencyLevel.ACT_NOW
    assert "noFixingKb=2" in run.urgency.factors
    assert run.urgency.summary == (
        f"ACT NOW: {CVE} exposed=2, covered=0, failed=0, uncovered=0, stale=0, "
        "no fixing KB=2 (update openssl 3.6.3.0; an expedite can't fix it)."
    )
    assert run.urgency.rationale == f"Immediate action is needed: {OPENSSL_NOTE}"
    assert run.notifications == [run.urgency.summary]
    assert any(
        receipt.claim == f"No Windows quality update fixes {CVE}, so no expedite policy covers it"
        for receipt in run.receipts
    )
    assert "No fixing KB" in run.render()


def test_live_without_a_fixing_kb_per_event_notifications_name_the_software(tmp_path) -> None:
    client = _live(
        _patch_tenant(
            datetime.now(UTC),
            members=["aad-device-0001"],
            fixing_kb=None,
            product=OPENSSL,
        )
    )

    run = patch_exposure.run(
        client, CVE, kind=ExposureTargetKind.CVE, notify=NotificationMode.PER_EVENT
    )

    assert f"{CVE}: 0 targeted, 0 uncovered" in run.notifications
    assert (
        f"{CVE}: 2 devices need openssl 3.6.3.0 updated; an expedite can't fix it"
        in run.notifications
    )


def test_live_a_device_in_a_nested_group_is_targeted(tmp_path) -> None:
    _, run = _patch_run(tmp_path, ["aad-device-0001"], nested=["aad-device-0002"])

    assert run.cohorts.targeted == ["aad-device-0001", "aad-device-0002"]
    assert run.cohorts.uncovered == []


def test_live_an_excluded_group_leaves_its_devices_uncovered(tmp_path) -> None:
    _, run = _patch_run(
        tmp_path, ["aad-device-0001", "aad-device-0002"], excluded=["aad-device-0002"]
    )

    assert run.cohorts.targeted == ["aad-device-0001"]
    assert run.cohorts.uncovered == ["aad-device-0002"]


def test_live_exposed_machines_are_read_in_one_list_call(tmp_path) -> None:
    client, _ = _patch_run(tmp_path, ["aad-device-0001", "aad-device-0002"])

    machine_reads = [call.url for call in client.transcript if "/api/machines" in call.url]
    assert machine_reads == [f"{MDE}/machines?$top=10000&$skip=0"]  # get-machines: $top, $skip


def _exposed(n: int) -> dict[str, str | None]:
    """``n`` Defender machines, each joined to Entra under its own device id."""
    return {f"m-{i}": f"aad-device-{i:04d}" for i in range(1, n + 1)}


def _managed_lookup(aad: str) -> str:
    return f"{GRAPH}/deviceManagement/managedDevices?$filter=azureADDeviceId eq '{aad}'"


@pytest.mark.parametrize("n", [2, 45])
def test_live_exposure_receipts_cite_the_call_that_returned_their_evidence(tmp_path, n) -> None:
    # Found live on 2026-10-16: "Machine '…' maps to AAD device …" cited the Intune
    # managedDevices query, though the mapping and its evidence come from Defender's
    # machine listing; each managed device cited a GET msx never made.
    # PX-2: sent inside a $batch, each managed device still cites its own GET.
    devices = _exposed(n)
    client, run = _patch_run(tmp_path, list(devices.values()), devices=devices)

    made = {(call.method, call.url) for call in client.transcript}
    assert [r.claim for r in run.receipts if (r.call.method, r.call.url) not in made] == []
    assert not [r for r in run.receipts if "$batch" in r.call.url]
    mapped = [r for r in run.receipts if " maps to AAD device " in r.claim]
    assert len(mapped) == n
    for receipt in mapped:
        assert receipt.call.url == f"{MDE}/machines?$top=10000&$skip=0"
        assert receipt.source == sources.MDE_MACHINES_LIST
        assert receipt.claim.endswith(receipt.evidence["aadDeviceId"])
    managed = [r for r in run.receipts if r.claim.startswith("Managed device ")]
    assert sorted(r.evidence["azureADDeviceId"] for r in managed) == sorted(devices.values())
    for receipt in managed:
        assert receipt.call == ApiCall(
            method="GET", url=_managed_lookup(receipt.evidence["azureADDeviceId"])
        )


# The brief's other reads, whatever the exposure: the CVE, its machines, Defender's
# machine listing, the fixing KBs, the update catalog, the expedite policies, the
# policy's assignments and its group's devices.
OTHER_READS = [
    ("GET", "/api/vulnerabilities/CVE-2026-12345"),
    ("GET", "/api/vulnerabilities/CVE-2026-12345/machineReferences"),
    ("GET", "/api/machines"),
    ("GET", "/api/vulnerabilities/machinesVulnerabilities"),
    ("GET", "/beta/deviceManagement/windowsUpdateCatalogItems"),
    ("GET", "/beta/deviceManagement/windowsQualityUpdateProfiles"),
    ("GET", f"/beta/deviceManagement/windowsQualityUpdateProfiles/{PROFILE}/assignments"),
    ("GET", f"/v1.0/groups/{GROUP}/transitiveMembers"),
]


def _batched_lookups(wire: list[httpx.Request]) -> list[list[str]]:
    """The URLs each ``$batch`` request carried, batch by batch, made absolute."""
    return [
        [f"{GRAPH}{inner['url']}" for inner in json.loads(request.content)["requests"]]
        for request in wire
        if (request.method, request.url.path) == ("POST", "/v1.0/$batch")
    ]


@pytest.mark.parametrize("n", [1, 20, 21, 300])
def test_live_exposed_machines_are_looked_up_in_intune_20_to_a_batch(n) -> None:
    # PX-1: one managedDevices lookup per exposed machine, ⌈n/20⌉ requests instead of n.
    devices = _exposed(n)
    wire: list[httpx.Request] = []
    client = _live(
        _patch_tenant(datetime.now(UTC), members=list(devices.values()), devices=devices), wire
    )

    run = patch_exposure.run(client, CVE, kind=ExposureTargetKind.CVE)

    batches = _batched_lookups(wire)
    assert len(batches) == math.ceil(n / 20)
    assert all(len(batch) <= 20 for batch in batches)
    assert sorted(url for batch in batches for url in batch) == sorted(
        _managed_lookup(aad) for aad in devices.values()
    )
    others = [(r.method, r.url.path) for r in wire if r.url.path != "/v1.0/$batch"]
    assert others == OTHER_READS  # nothing else changed, and no lookup went alone
    assert len(wire) == client.request_attempts == len(OTHER_READS) + math.ceil(n / 20)
    assert run.cohorts.exposed == sorted(devices.values())
    assert run.cohorts.unmatched == []


def test_live_a_device_is_looked_up_once_and_a_machine_outside_entra_not_at_all() -> None:
    # PX-1: two Defender machines with one Entra device id; one machine not joined to Entra.
    devices = {"m-1": "aad-device-0001", "m-2": "aad-device-0001", "m-3": None}
    wire: list[httpx.Request] = []
    client = _live(
        _patch_tenant(datetime.now(UTC), members=["aad-device-0001"], devices=devices), wire
    )

    run = patch_exposure.run(client, CVE, kind=ExposureTargetKind.CVE)

    assert _batched_lookups(wire) == [[_managed_lookup("aad-device-0001")]]
    assert run.cohorts.exposed == ["aad-device-0001"]
    # PX-6: keyed by its Defender machine id, named as Defender names it (PX-7).
    assert run.cohorts.unmatched == ["m-3"]
    assert run.device_names["m-3"] == "pc-m-3.tenant.example"


class _OneByOne:
    """The live client without ``get_each``: each Intune lookup goes alone, as before PX-1."""

    def __init__(self, client: LiveGraphClient) -> None:
        self._client = client

    @property
    def write_calls(self) -> list[Any]:
        return self._client.write_calls

    @property
    def transcript(self) -> list[Any]:
        return self._client.transcript

    def get(self, url: str, purpose: str = "") -> dict[str, Any]:
        return self._client.get(url, purpose)


def test_live_batched_lookups_conclude_what_lookups_one_by_one_do() -> None:
    # PX-4: still this run's live answers. Stale check-ins fall in each of the 3 batches.
    devices = _exposed(45)
    stale = ["aad-device-0003", "aad-device-0025", "aad-device-0044"]
    members = [aad for aad in devices.values() if aad != "aad-device-0030"]

    def brief(batched: bool):
        tenant = _patch_tenant(
            datetime.now(UTC), members=members, devices=devices, intune_stale=stale
        )
        client = _live(tenant)
        run = patch_exposure.run(
            client if batched else _OneByOne(client), CVE, kind=ExposureTargetKind.CVE
        )
        lookups = [c.url for c in client.transcript if "/managedDevices" in c.url]
        return run, lookups, client.request_attempts

    batched, batched_lookups, batched_requests = brief(batched=True)
    alone, alone_lookups, alone_requests = brief(batched=False)

    assert batched.cohorts == alone.cohorts
    assert batched.urgency == alone.urgency
    assert batched.device_names == alone.device_names
    assert batched.cohorts.stale == stale
    assert batched.cohorts.uncovered == ["aad-device-0030"]
    assert batched.urgency.level is UrgencyLevel.ACT_NOW
    assert sorted(batched_lookups) == sorted(alone_lookups)  # the same 45 GETs
    assert (batched_requests, alone_requests) == (len(OTHER_READS) + 3, len(OTHER_READS) + 45)


def test_live_defender_last_seen_is_stale_after_three_missed_daily_reports(tmp_path) -> None:
    now = datetime.now(UTC)
    # Defender sends a full report about every 24 hours: 30 hours is one late report.
    _, run = _patch_run(
        tmp_path, ["aad-device-0001", "aad-device-0002"], last_seen=now - timedelta(hours=30)
    )
    assert run.cohorts.stale == []

    _, run = _patch_run(
        tmp_path, ["aad-device-0001", "aad-device-0002"], last_seen=now - timedelta(days=4)
    )
    assert run.cohorts.stale == ["aad-device-0001", "aad-device-0002"]


# -- 4. RCA: freshness against the tenant's threshold; unknown codes said plainly

AAD = "aad-device-0009"
NOW = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
RECEIVED = ApiCall(method="POST", url="/api/rca/update-failure")


def _rca_client(last_signal: datetime, threshold: int | None = 30) -> LiveGraphClient:
    stamp = _stamp(last_signal)

    def machines(request: httpx.Request) -> dict[str, Any]:
        # get-machines: $filter on aadDeviceId, so one call finds the device.
        assert request.url.params["$filter"] == f"aadDeviceId eq '{AAD}'"
        return _collection(
            {"id": "m-9", "aadDeviceId": AAD, "healthStatus": "Active", "lastSeen": stamp}
        )

    settings: dict[str, Any] = {"@odata.type": "#microsoft.graph.deviceManagementSettings"}
    if threshold is not None:
        settings["deviceComplianceCheckinThresholdDays"] = threshold
    return _live(
        {
            f"{GRAPH}/deviceManagement/managedDevices": _collection(
                {
                    "id": "md-9",
                    "deviceName": "PC-9",
                    "azureADDeviceId": AAD,
                    "complianceState": "compliant",
                    "lastSyncDateTime": stamp,
                }
            ),
            f"{MDE}/machines": machines,
            f"{GRAPH}/deviceManagement": {"settings": settings},
        }
    )


def _row(code: str | None) -> DeviceRow:
    return DeviceRow(
        device_name="PC-9",
        aad_device_id=AAD,
        client_state="failed",
        client_substate="downloadFailed",
        hex_error_code=code,
        last_check_in=NOW,
    )


def test_live_rca_judges_a_months_silent_device_offline() -> None:
    client = _rca_client(NOW - timedelta(days=120))

    diagnosis = diagnose_update_failure(
        client, _row("0x80072EE2"), received=RECEIVED, clock=lambda: NOW
    )

    assert not [f for f in diagnosis.findings if f.kind == "exonerated"]
    assert "stale" in diagnosis.verdict
    assert "selective" not in diagnosis.verdict


def test_live_rca_fresh_device_isolates_selective_egress() -> None:
    client = _rca_client(NOW - timedelta(hours=2))

    diagnosis = diagnose_update_failure(
        client, _row("0x80072ee2"), received=RECEIVED, clock=lambda: NOW
    )

    assert "selective proxy/firewall filtering" in diagnosis.verdict
    assert [f.kind for f in diagnosis.findings].count("exonerated") == 2


@pytest.mark.parametrize(("silent_days", "threshold", "fresh"), [(5, 7, True), (2, 1, False)])
def test_live_rca_freshness_is_the_tenants_checkin_threshold(
    silent_days: int, threshold: int, fresh: bool
) -> None:
    client = _rca_client(NOW - timedelta(days=silent_days), threshold)

    diagnosis = diagnose_update_failure(
        client, _row("0x80072EE2"), received=RECEIVED, clock=lambda: NOW
    )

    assert ("selective proxy/firewall filtering" in diagnosis.verdict) is fresh
    exonerated = [f for f in diagnosis.findings if f.kind == "exonerated"]
    assert len(exonerated) == (2 if fresh else 0)
    for finding in exonerated:
        assert f"{threshold}-day check-in threshold" in finding.receipts[0].claim
        assert finding.receipts[-1].source == sources.DEVICE_MANAGEMENT_SETTINGS


def test_live_rca_without_a_tenant_threshold_says_it_cant_tell() -> None:
    client = _rca_client(NOW - timedelta(hours=2), threshold=None)

    diagnosis = diagnose_update_failure(
        client, _row("0x80072EE2"), received=RECEIVED, clock=lambda: NOW
    )

    assert "can't tell" in diagnosis.verdict
    assert "selective" not in diagnosis.verdict and "stale" not in diagnosis.verdict
    assert not [f for f in diagnosis.findings if f.kind == "exonerated"]


def test_live_rca_finds_the_defender_machine_in_one_filtered_call() -> None:
    client = _rca_client(NOW - timedelta(hours=2))

    diagnose_update_failure(client, _row("0x80072EE2"), received=RECEIVED, clock=lambda: NOW)

    machine_calls = [c.url for c in client.transcript if c.url.startswith(f"{MDE}/machines")]
    assert machine_calls == [f"{MDE}/machines?$filter=aadDeviceId eq '{AAD}'"]


def test_live_rca_unknown_error_code_has_no_runbook() -> None:
    client = _rca_client(NOW - timedelta(hours=2))

    diagnosis = diagnose_update_failure(
        client, _row("0x80070005"), received=RECEIVED, clock=lambda: NOW
    )

    assert diagnosis.verdict == "PC-9 failed with 0x80070005; msx has no runbook for that code."
    assert diagnosis.remediation is None
    causes = [f for f in diagnosis.findings if f.kind == "cause"]
    assert len(causes) == 1
    assert f"{sources.WU_COMMON_ERRORS}#0x80070005" in causes[0].summary
    text = diagnosis.render()
    assert "0x80072EE2" not in text and "Windows Update endpoints" not in text


def test_live_rca_runbook_states_learns_mitigation_for_0x80072ee2() -> None:
    client = _rca_client(NOW - timedelta(hours=2))

    diagnosis = diagnose_update_failure(
        client, _row("0x80072EE2"), received=RECEIVED, clock=lambda: NOW
    )

    [cause] = [f for f in diagnosis.findings if f.kind == "cause"]
    kb = cause.receipts[1]
    assert kb.call.url == f"{sources.WU_COMMON_ERRORS}#0x80072ee2"
    assert "Configuration Manager or WSUS" in kb.claim
    assert "update source" in (diagnosis.remediation or "")


# -- 5. fleet posture: end of support is Defender's word, not the app's name --

INVENTORY = f"{MDE}/machines/SoftwareInventoryByMachine"


def _software(
    device: str, vendor: str, name: str, version: str, status: str, date: str | None = None
) -> dict[str, Any]:
    """One SoftwareInventoryByMachine row (get-assessment-software-inventory)."""
    return {
        "deviceId": f"{device:0<40}",
        "rbacGroupName": "Unassigned",
        "deviceName": f"{device}.tenant.example",
        "osPlatform": "Windows11",
        "softwareVendor": vendor,
        "softwareName": name,
        "softwareVersion": version,
        "numberOfWeaknesses": 0,
        "diskPaths": [],
        "registryPaths": [],
        "softwareFirstSeenTimestamp": "2026-06-01 09:00:00",
        "endOfSupportStatus": status,
        "endOfSupportDate": date,
    }


def _posture_tenant(**overrides: Route) -> dict[str, Route]:
    return {
        f"{GRAPH}/deviceManagement/managedDevices": _collection(),
        f"{MDE}/vulnerabilities": _collection(),
        INVENTORY: _collection(),
        f"{GRAPH}/subscribedSkus": FREE_SKUS,
        f"{BETA}/auditLogs/signIns": _collection(),
        **overrides,
    }


def test_live_apps_at_end_of_support_come_from_defenders_inventory() -> None:
    client = _live(
        _posture_tenant(
            **{
                INVENTORY: _collection(
                    _software("pc1", "fabrikam", "viewer", "4.2", "EOS Version", "2026-01-31"),
                    _software("pc2", "fabrikam", "viewer", "4.2", "EOS Version", "2026-01-31"),
                    _software(
                        "pc1", "contoso", "agent", "7.0", "Upcoming EOS Software", "2027-01-01"
                    ),
                    # A name that sounds old is not end of support; Defender's status is.
                    _software("pc1", "contoso", "legacy_tools_eol", "1.0", "None"),
                )
            }
        )
    )

    brief = build_posture_brief(client)

    apps = {f.severity.value: f for f in brief.findings if f.area == "apps"}
    assert set(apps) == {"medium", "low"}
    assert apps["medium"].headline == "1 app version past end of support"
    assert "fabrikam viewer 4.2, EOS Version (2026-01-31), on 2 devices" in apps["medium"].detail
    assert "contoso agent 7.0" in apps["low"].detail
    assert "legacy_tools_eol" not in brief.render()
    assert not any("detectedApps" in call.url for call in client.transcript)
    [inventory_call] = [c.url for c in client.transcript if c.url.startswith(INVENTORY)]
    # Learn: "Each record is 0.5KB"; a page stays within the client's body bound.
    from msx_agent.graph.live import MAX_RESPONSE_BYTES

    page_size = int(inventory_call.partition("pageSize=")[2])
    assert page_size * 512 <= MAX_RESPONSE_BYTES


def test_live_brief_says_apps_went_unchecked_when_defender_refuses_the_inventory() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/SoftwareInventoryByMachine"):
            return httpx.Response(403, json={"error": {"code": "Forbidden", "message": "no"}})
        routes = _posture_tenant()
        url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
        route = routes[url]
        return httpx.Response(200, json=route(request) if callable(route) else route)

    client = LiveGraphClient(token_provider, transport=httpx.MockTransport(unbatch(handle)))

    brief = build_posture_brief(client)

    [apps] = [f for f in brief.findings if f.area == "apps"]
    assert apps.headline == "Software end of support not checked"
    assert "Software.Read" in apps.detail
    assert apps.receipts[0].source == sources.MDE_SOFTWARE_INVENTORY


# -- 6. provisioning: tenant-neutral verdict ---------------------------------


def test_live_provisioning_without_events_names_the_tenant_not_fixtures() -> None:
    client = _live({f"{BETA}/deviceManagement/autopilotEvents": _collection()})

    diagnosis = diagnose_provisioning_failure(client, "PC-404")

    assert "no Autopilot evidence in the tenant" in diagnosis.verdict
    assert "fixture" not in diagnosis.verdict


def test_patch_exposure_counts_a_machine_outside_entra_as_unmatched() -> None:
    from msx_agent.chassis.patch_exposure import Machine

    machine = Machine.model_validate(
        {"id": "m1", "computerDnsName": "kiosk-01", "aadDeviceId": None, "@odata.context": "x"}
    )
    assert machine.aadDeviceId is None and machine.lastSeen is None


def test_a_device_isnt_stale_within_three_intune_check_ins() -> None:
    from datetime import UTC, datetime, timedelta

    from msx_agent.chassis.patch_exposure import INTUNE_STALE_AFTER, _is_stale

    now = datetime(2026, 10, 15, 12, tzinfo=UTC)
    nine_hours = (now - timedelta(hours=9)).isoformat()
    two_days = (now - timedelta(days=2)).isoformat()
    assert not _is_stale(now, nine_hours, INTUNE_STALE_AFTER)  # one missed 8-hour check-in
    assert _is_stale(now, two_days, INTUNE_STALE_AFTER)


# -- 7. pickers: every subject the tenant has, searched in the browser -------


def _top_and_skip(rows: list[dict[str, Any]]) -> Route:
    """machinesVulnerabilities as Learn leaves it open: `$top` (at most 10,000) and
    `$skip` are documented, a nextLink isn't, so an answer here stops at 10,000 rows
    and never links onward (get-all-vulnerabilities-by-machines)."""

    def answer(request: httpx.Request) -> dict[str, Any]:
        top = min(int(request.url.params.get("$top", 10_000)), 10_000)
        skip = int(request.url.params.get("$skip", 0))
        wanted = request.url.params.get("$filter")
        matching = [r for r in rows if not wanted or wanted == f"cveId eq '{r['cveId']}'"]
        return _collection(*matching[skip : skip + top])

    return answer


def _vulnerable(machine: int, cve: str, kb: str | None = None) -> dict[str, Any]:
    return {
        "id": f"{machine:040x}-_-{cve}-_-openssl-_-openssl-_-3.0.1-_-{kb or ''}",
        "cveId": cve,
        "machineId": f"{machine:040x}",
        "fixingKbId": kb,
        "productName": "openssl",
        "productVendor": "openssl",
        "productVersion": "3.0.1",
        "severity": "High",
    }


def test_live_cve_list_reads_past_ten_thousand_rows() -> None:
    from msx_agent.chassis.subjects import exposed_cves

    rows = [_vulnerable(n, "CVE-2026-1000") for n in range(10_000)]
    rows.append(_vulnerable(1, "CVE-2026-2000"))  # the 10,001st row
    client = _live({f"{MDE}/vulnerabilities/machinesVulnerabilities": _top_and_skip(rows)})

    assert {cve.id for cve in exposed_cves(client)} == {"CVE-2026-1000", "CVE-2026-2000"}


def test_live_cve_fix_reads_past_ten_thousand_rows() -> None:
    from msx_agent.chassis.cve_fix import cve_fix

    rows = [_vulnerable(n, "CVE-2026-1000") for n in range(10_000)]
    rows.append(_vulnerable(10_000, "CVE-2026-1000", kb="5041234"))
    client = _live(
        {
            f"{MDE}/vulnerabilities/machinesVulnerabilities": _top_and_skip(rows),
            f"{BETA}/deviceManagement/windowsUpdateCatalogItems": _collection(),
        }
    )

    assert cve_fix(client, "CVE-2026-1000").fixing_kbs == ["5041234"]


def test_live_cve_picker_lists_every_cve_on_the_tenants_devices() -> None:
    from msx_agent.chassis.subjects import exposed_cves

    def row(machine: int, cve: str, severity: str) -> dict[str, Any]:
        """One machinesVulnerabilities row (get-all-vulnerabilities-by-machines)."""
        return {
            "id": f"{machine:040x}-_-{cve}-_-microsoft-_-windows_11-_-10.0.26100.1-_-",
            "cveId": cve,
            "machineId": f"{machine:040x}",
            "fixingKbId": None,
            "productName": "windows_11",
            "productVendor": "microsoft",
            "productVersion": "10.0.26100.1",
            "severity": severity,
        }

    cves = [f"CVE-2025-{5000 + n}" for n in range(60)]
    client = _live(
        {
            f"{MDE}/vulnerabilities/machinesVulnerabilities": _collection(
                row(1, "CVE-2025-9999", "Critical"),
                *(row(n % 3, cve, "Medium") for n, cve in enumerate(cves)),
            )
        }
    )

    listed = exposed_cves(client)

    assert len(listed) == 61
    assert listed[0].id == "CVE-2025-9999"  # worst first
    assert {cve.id for cve in listed} == {"CVE-2025-9999", *cves}
