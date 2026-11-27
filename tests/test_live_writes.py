"""Tenant-writing playbooks against a live tenant: no fixture id, placeholder or
release reaches Graph, and verification judges only what happened after the write.

Each test drives ``LiveGraphClient`` over an ``httpx.MockTransport``: the fake-Graph
harness (Learn-cited fixtures behind HTTP) or a handler answering Learn-shaped rows.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

import httpx
import pytest
from fake_graph import FakeGraph, token_provider, unbatch
from fake_tenant.client import DATA_DIR, FakeTenantClient
from fastapi.testclient import TestClient

from msx_agent.chassis.diagnosis import Diagnosis, Finding
from msx_agent.graph.live import LiveGraphClient
from msx_agent.plan.artifact import PlanStatus
from msx_agent.playbooks import compliance_rescue, remediation_dispatch, vra_expedite
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore
from msx_agent.verbs.remediation import APP_ID_TOKEN, FIX_PACKS, PublishFixPack
from msx_agent.verbs.vra import CreateEntraGroup, SetDeploymentAudience

DEVICE_ID = "705c034c-034c-705c-4c03-5c704c035c70"  # DEVICE-01 (Intune id)
USER1_ENTRA_DEVICE_ID = "3a1f9e42-77c1-4a55-9e6e-0d3f41c30b01"  # its Entra deviceId
USER1_OBJECT_ID = "c5d0b8a1-4e2f-4a7b-9c31-6d8e2f0a1b01"  # its directory object id
USER1 = "user1@contoso.example"
CVE = "CVE-2026-0001"
# Synthetic ids a live operator would pick: an Intune Win32 app and an Entra group.
APP_ID = "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f"
GROUP_ID = "8d2e4f60-1a3b-4c5d-9e7f-0a1b2c3d4e5f"
NEWEST_EXPEDITABLE = "2026-07-14T00:00:00Z"  # fake tenant catalog items
SYMPTOM = "Win32 app install is stuck in Company Portal"
PRECONDITIONS = {
    "windows_enterprise_or_education_e3": True,
    "intune_management_extension": True,
    "device_online": True,
}


@pytest.fixture
def backend(tmp_path) -> FakeTenantClient:
    return FakeTenantClient(DATA_DIR, tmp_path / "tenant_state.json")


@pytest.fixture
def fake(backend) -> FakeGraph:
    return FakeGraph(backend)


def _live(transport: httpx.BaseTransport, *, allow_writes: bool = False) -> LiveGraphClient:
    return LiveGraphClient(
        token_provider, transport=transport, allow_writes=allow_writes, sleep=lambda _: None
    )


def _paths(fake: FakeGraph) -> list[str]:
    return [unquote(request.url.raw_path.decode()) for request in fake.requests]


def _diagnosis(code: str) -> Diagnosis:
    return Diagnosis(
        question="Why is this user blocked?",
        subject=USER1,
        subject_device_id=DEVICE_ID,
        subject_device_name="DEVICE-01",
        subject_aad_device_id=USER1_ENTRA_DEVICE_ID,
        verdict="The device is noncompliant.",
        findings=[Finding(kind="cause", code=code, summary=code, receipts=[])],
        generated_at=datetime(2026, 8, 4, tzinfo=UTC),
    )


def _live_portal(tmp_path, transport: httpx.BaseTransport) -> TestClient:
    store = PortalStore(data_dir=tmp_path / "portal")
    store.client = lambda **_: _live(transport)  # type: ignore[method-assign]
    return TestClient(create_app(store))


# -- 1. remediation dispatch: the operator names the app and the group --------------


def test_live_escalation_assigns_the_operators_app_and_group(fake) -> None:
    live = _live(fake.transport())
    plan = remediation_dispatch.build_plan(
        SYMPTOM,
        DEVICE_ID,
        pack_id="win32-grs-reset",
        preconditions=PRECONDITIONS,
        app_id=APP_ID.upper(),
        escalate_to_required=True,
        target_group_id=GROUP_ID,
        client=live,
    )
    remediation_dispatch.run_dry_run(live, plan)

    publish, _, assign = plan.steps
    assert publish.params["app_id"] == APP_ID
    assert assign.verb == "set_app_assignment"
    assert assign.params["app_id"] == APP_ID
    assert assign.params["target_group_id"] == GROUP_ID
    assert assign.params["group_ids"] == [GROUP_ID]
    write = assign.dry_run.planned_writes[0]
    assert write.url.endswith(f"/mobileApps/{APP_ID}/assign")
    assert write.payload["mobileAppAssignments"][-1]["target"]["groupId"] == GROUP_ID
    assert not any("fixture-" in path for path in _paths(fake))
    assert live.write_calls == []


def test_live_escalation_without_a_group_is_refused_and_says_why(fake) -> None:
    with pytest.raises(ValueError, match=r"target_group_id"):
        remediation_dispatch.build_plan(
            SYMPTOM,
            DEVICE_ID,
            pack_id="win32-grs-reset",
            preconditions=PRECONDITIONS,
            app_id=APP_ID,
            escalate_to_required=True,
            client=_live(fake.transport()),
        )
    assert fake.requests == []


def test_symptom_words_never_add_the_required_assignment_escalation(fake) -> None:
    # Regression: "required assignment" or "reinstall app" in the symptom silently added
    # a group-wide required install. Only the operator's explicit choice adds it now.
    words = "Win32 reinstall app needs required assignment escalation"
    plan = remediation_dispatch.build_plan(
        words, DEVICE_ID, pack_id="win32-grs-reset", app_id=APP_ID, client=_live(fake.transport())
    )
    assert [step.verb for step in plan.steps] == ["publish_fix_pack", "run_fix_pack"]

    with pytest.raises(ValueError, match="escalate_to_required"):
        remediation_dispatch.build_plan(
            words,
            DEVICE_ID,
            pack_id="win32-grs-reset",
            app_id=APP_ID,
            target_group_id=GROUP_ID,
            client=_live(fake.transport()),
        )


def test_live_escalation_of_a_device_pack_is_refused(fake) -> None:
    with pytest.raises(ValueError, match="acts on the device, not an app"):
        remediation_dispatch.build_plan(
            "Device reports low disk space",
            DEVICE_ID,
            pack_id="disk-cleanup",
            app_id=APP_ID,
            escalate_to_required=True,
            target_group_id=GROUP_ID,
            client=_live(fake.transport()),
        )


def test_live_grs_reset_without_an_app_is_refused(fake) -> None:
    live = _live(fake.transport())
    with pytest.raises(ValueError, match=r"Intune id \(app_id\)"):
        remediation_dispatch.build_plan(SYMPTOM, DEVICE_ID, pack_id="win32-grs-reset", client=live)
    assert fake.requests == []


@pytest.mark.parametrize(
    ("field", "value"),
    [("app_id", "win32-app"), ("target_group_id", "required-apps")],
)
def test_live_ids_must_be_guids(fake, field, value) -> None:
    ids = {"app_id": APP_ID, "target_group_id": GROUP_ID, field: value}
    with pytest.raises(ValueError, match="must be a GUID"):
        remediation_dispatch.build_plan(
            SYMPTOM,
            DEVICE_ID,
            pack_id="win32-grs-reset",
            escalate_to_required=True,
            client=_live(fake.transport()),
            **ids,
        )


def test_portal_dispatch_takes_the_app_and_group_and_refuses_live_without_them(
    tmp_path, fake
) -> None:
    portal = _live_portal(tmp_path, fake.transport())
    body = {
        "symptom": SYMPTOM,
        "pack_id": "win32-grs-reset",
        "device_id": DEVICE_ID,
        "preconditions": PRECONDITIONS,
    }

    refused = portal.post("/api/remediation-dispatch/plans", json=body)
    assert refused.status_code == 409
    assert "app_id" in refused.json()["detail"]

    created = portal.post(
        "/api/remediation-dispatch/plans",
        json=body
        | {"app_id": f" {APP_ID} ", "escalate_to_required": True, "target_group_id": GROUP_ID},
    )
    assert created.status_code == 200, created.text
    assign = created.json()["steps"][-1]
    assert assign["verb"] == "set_app_assignment"
    assert (assign["params"]["app_id"], assign["params"]["target_group_id"]) == (
        APP_ID,
        GROUP_ID,
    )
    assert created.json()["status"] == "dry_run"


# -- 2. the GRS reset pack is bound to the operator's app ----------------------------


def _scripts(payload: dict) -> tuple[str, str]:
    return tuple(  # type: ignore[return-value]
        base64.b64decode(payload[key]).decode()
        for key in ("detectionScriptContent", "remediationScriptContent")
    )


def test_live_publish_renders_the_app_into_both_scripts_and_the_hash(fake) -> None:
    live = _live(fake.transport())
    other = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"

    dry = PublishFixPack().run(live, pack_id="win32-grs-reset", app_id=APP_ID)
    second = PublishFixPack().run(live, pack_id="win32-grs-reset", app_id=other)

    detection, remediation = _scripts(dry.planned_writes[0].payload)
    assert f"$appId = '{APP_ID}'" in detection and f"$appId = '{APP_ID}'" in remediation
    assert APP_ID_TOKEN not in detection + remediation
    assert dry.output["app_id"] == APP_ID
    default = FIX_PACKS["win32-grs-reset"].content_hash
    assert len({default, dry.output["content_hash"], second.output["content_hash"]}) == 3
    assert dry.output["content_hash"] in dry.planned_writes[0].payload["description"]
    assert live.write_calls == []


def test_live_publish_without_an_app_is_refused_before_any_request(fake) -> None:
    with pytest.raises(ValueError, match=r"app_id"):
        PublishFixPack().run(_live(fake.transport()), pack_id="win32-grs-reset")
    assert fake.requests == []


@pytest.mark.parametrize(
    "app_id",
    [
        "x'; Remove-Item -Recurse C:\\ ; '",
        "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f'",
        "0f3c9a1e 5b7d",
        "$(Restart-Computer)",
    ],
)
def test_script_injection_is_refused_in_both_modes(fake, client, app_id) -> None:
    for graph in (_live(fake.transport()), client):
        with pytest.raises(ValueError):
            PublishFixPack().run(graph, pack_id="win32-grs-reset", app_id=app_id)
        with pytest.raises(ValueError):
            remediation_dispatch.build_plan(
                "Win32 app install is stuck",
                DEVICE_ID,
                pack_id="win32-grs-reset",
                app_id=app_id,
                client=graph,
            )


# -- 3. an audience for a profile this plan creates is predicted, not read ---------------


def test_live_expedite_dry_run_never_reads_a_placeholder_profile(fake) -> None:
    live = _live(fake.transport())
    plan = vra_expedite.build_plan(live, CVE, days_until_forced_reboot=1)
    vra_expedite.run_dry_run(live, plan)

    assert plan.status is PlanStatus.DRY_RUN
    assert not any("created earlier" in path or "<" in path for path in _paths(fake))
    audience = plan.steps[-1].dry_run
    assert audience.receipts == []  # nothing was read
    [write] = audience.planned_writes
    assert write.payload["assignments"][0]["target"]["groupId"].startswith("<group_id")


def test_placeholder_profile_is_refused_outside_a_dry_run(client) -> None:
    with pytest.raises(ValueError, match="was not created before its audience"):
        SetDeploymentAudience().run(
            client,
            mode="execute",
            profile_id="<profile_id (created earlier in this plan)>",
            group_ids=[GROUP_ID],
        )


# -- 4. group members bind by directory object id --------------------------------------


def test_live_group_binds_resolved_directory_object_ids(fake) -> None:
    live = _live(fake.transport())
    dry = CreateEntraGroup().run(
        live,
        display_name="MSX test ring",
        mail_nickname="msx-test-ring",
        member_device_ids=[USER1_ENTRA_DEVICE_ID],
    )

    assert dry.output["member_object_ids"] == [USER1_OBJECT_ID]
    assert dry.planned_writes[0].payload["members@odata.bind"] == [
        f"https://graph.microsoft.com/v1.0/directoryObjects/{USER1_OBJECT_ID}"
    ]
    assert dry.receipts[0].evidence == {"deviceId": USER1_ENTRA_DEVICE_ID, "id": USER1_OBJECT_ID}
    assert f"/v1.0/devices?$filter=deviceId eq '{USER1_ENTRA_DEVICE_ID}'&$select=id" in _paths(fake)
    assert live.write_calls == []


def test_live_group_refuses_a_device_entra_doesnt_know(fake) -> None:
    unknown = "11111111-2222-4333-8444-555555555555"
    with pytest.raises(ValueError, match="0 devices with deviceId"):
        CreateEntraGroup().run(
            _live(fake.transport()),
            display_name="MSX test ring",
            mail_nickname="msx-test-ring",
            member_device_ids=[unknown],
        )


def test_live_expedite_lifecycle_creates_the_group_from_object_ids(fake, backend) -> None:
    live = _live(fake.transport(), allow_writes=True)
    plan = vra_expedite.build_plan(live, CVE, days_until_forced_reboot=1)
    vra_expedite.run_dry_run(live, plan)
    plan.approve("alex")
    vra_expedite.execute(live, plan)

    group_post = next(call for call in live.write_calls if call.url.endswith("/v1.0/groups"))
    binds = group_post.payload["members@odata.bind"]
    assert binds and all("/v1.0/directoryObjects/" in bind for bind in binds)
    object_ids = {d["id"] for d in json.loads(_devices_fixture())["value"]}
    assert {bind.rsplit("/", 1)[-1] for bind in binds} <= object_ids
    assert all(c.passed for c in vra_expedite.verify(live, plan))


def _devices_fixture() -> str:
    return (DATA_DIR / "graph" / "devices.json").read_text()


# -- 5. a rescue verifies on the sign-ins after it ran -----------------------------------


def _executed_rescue(client):
    plan = compliance_rescue.build_plan(_diagnosis("stale_check_in"))
    compliance_rescue.run_dry_run(client, plan)
    plan.approve("alex")
    compliance_rescue.execute(client, plan)
    executed_at = next(t.at for t in plan.transitions if t.to_status is PlanStatus.EXECUTED)
    return plan, executed_at


def _signin(at: datetime, error_code: int) -> dict:
    return {
        "id": f"signin-{at.timestamp():.0f}-{error_code}",
        "createdDateTime": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "userPrincipalName": USER1,
        "conditionalAccessStatus": "failure" if error_code else "success",
        "status": {"errorCode": error_code, "failureReason": None, "additionalDetails": None},
    }


RESCUED_USER_ID = "26be570a-ae82-4189-b4e2-a37c6808512d"


def _rescue_tenant(
    signins: list[dict],
    seen: list[str],
    *,
    compliance: str = "compliant",
    synced: datetime | None = None,
) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        path = unquote(request.url.raw_path.decode())
        seen.append(path)
        if f"/deviceManagement/managedDevices/{DEVICE_ID}" in path:
            device = {"id": DEVICE_ID, "deviceName": "DEVICE-01", "complianceState": compliance}
            if synced is not None:
                device["lastSyncDateTime"] = synced.strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(200, json=device)
        if "/v1.0/users/" in path:
            return httpx.Response(200, json={"id": RESCUED_USER_ID})
        if "/auditLogs/signIns" in path:
            assert f"userId eq '{RESCUED_USER_ID}'" in path  # the log answers by object id
            # Newest first, the whole log: the client must drop what predates the rescue.
            ordered = sorted(signins, key=lambda s: s["createdDateTime"], reverse=True)
            return httpx.Response(200, json={"value": ordered})
        return httpx.Response(404, json={"error": {"code": "itemNotFound", "message": path}})

    return httpx.MockTransport(unbatch(handle))


def test_live_rescue_verifies_on_a_clean_sign_in_after_the_old_failure(client) -> None:
    plan, executed_at = _executed_rescue(client)
    seen: list[str] = []
    log = [
        _signin(executed_at - timedelta(hours=2), 53000),  # the failure that brought the user here
        _signin(executed_at + timedelta(minutes=5), 0),
    ]

    checks = compliance_rescue.verify(_live(_rescue_tenant(log, seen)), plan)

    assert plan.status is PlanStatus.VERIFIED, [c.description for c in checks]
    signin_check = checks[1]
    assert [e["status"]["errorCode"] for e in signin_check.receipts[0].evidence] == [0]
    assert "since the rescue ran" in signin_check.description
    utc = executed_at.astimezone(UTC)
    since = f"{utc.strftime('%Y-%m-%dT%H:%M:%S')}.{utc.microsecond // 1000:03d}Z"
    assert any(f"createdDateTime ge {since}" in path for path in seen)


def test_live_rescue_without_a_sign_in_since_waits_instead_of_failing(client) -> None:
    plan, executed_at = _executed_rescue(client)
    log = [_signin(executed_at - timedelta(hours=2), 53000)]

    checks = compliance_rescue.verify(_live(_rescue_tenant(log, [])), plan)

    assert plan.status is PlanStatus.EXECUTED  # verify again after they sign in
    signin_check = checks[1]
    assert signin_check.passed is False and signin_check.pending is True
    assert signin_check.description.startswith(f"Not verified yet: {USER1} hasn't signed in since")
    assert signin_check.receipts[0].evidence == []
    assert checks[0].passed is True  # compliance itself is green


def test_live_rescue_fails_on_the_same_block_after_the_device_checked_in(client) -> None:
    plan, executed_at = _executed_rescue(client)
    log = [
        _signin(executed_at + timedelta(minutes=1), 0),
        _signin(executed_at + timedelta(minutes=9), 53000),
    ]
    tenant = _rescue_tenant(
        log, [], compliance="noncompliant", synced=executed_at + timedelta(minutes=5)
    )

    checks = compliance_rescue.verify(_live(tenant), plan)

    assert plan.status is PlanStatus.FAILED
    assert checks[0].passed is False and checks[0].pending is False
    assert checks[1].passed is False and checks[1].pending is False
    assert "still blocked as noncompliant (error 53000)" in checks[1].description
    assert len(checks[1].receipts[0].evidence) == 2


def test_live_rescue_waits_on_a_block_from_before_intune_re_evaluated(client) -> None:
    plan, executed_at = _executed_rescue(client)
    log = [_signin(executed_at + timedelta(minutes=1), 53000)]  # signed in too soon

    checks = compliance_rescue.verify(
        _live(_rescue_tenant(log, [], compliance="noncompliant")), plan
    )

    assert plan.status is PlanStatus.EXECUTED
    assert all(check.pending for check in checks)
    assert "hasn't checked in with Intune since the rescue" in checks[0].description
    assert "came before Intune re-evaluated the device" in checks[1].description


def test_live_rescue_judges_the_newest_sign_in_since_it_ran(client) -> None:
    plan, executed_at = _executed_rescue(client)
    log = [
        _signin(executed_at + timedelta(minutes=1), 53000),  # before compliance settled
        _signin(executed_at + timedelta(minutes=9), 0),
    ]
    tenant = _rescue_tenant(log, [], synced=executed_at + timedelta(minutes=5))

    checks = compliance_rescue.verify(_live(tenant), plan)

    assert plan.status is PlanStatus.VERIFIED, [c.description for c in checks]


# -- 6. a patch-age rescue expedites a release the tenant offers --------------------------


def _without_catalog(fake: FakeGraph) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if "windowsUpdateCatalogItems" in request.url.path:
            return httpx.Response(200, json={"value": []})
        return fake.handle(request)

    return httpx.MockTransport(handle)


def test_live_patch_age_rescue_expedites_the_newest_catalog_release(fake) -> None:
    live = _live(fake.transport())
    plan = compliance_rescue.build_plan(
        _diagnosis("patch_age"), days_until_forced_reboot=2, client=live
    )
    compliance_rescue.run_dry_run(live, plan)

    group, expedite, audience, _ = plan.steps
    assert expedite.params["quality_update_release"] == NEWEST_EXPEDITABLE
    assert group.dry_run.output["member_object_ids"] == [USER1_OBJECT_ID]
    assert audience.dry_run.planned_writes  # predicted from an empty audience
    assert not any("created earlier" in path for path in _paths(fake))


def test_live_patch_age_rescue_refuses_an_empty_catalog(fake) -> None:
    live = _live(_without_catalog(fake))
    with pytest.raises(ValueError, match="no expeditable security release"):
        compliance_rescue.build_plan(
            _diagnosis("patch_age"), days_until_forced_reboot=2, client=live
        )


def test_patch_age_rescue_needs_a_tenant_or_a_release() -> None:
    with pytest.raises(ValueError, match="expeditable quality updates"):
        compliance_rescue.build_plan(_diagnosis("patch_age"), days_until_forced_reboot=2)


# -- 7. an expedite names a release the tenant's catalog offers -----------------------------


def test_live_expedite_targets_the_release_carrying_the_fixing_kb(fake) -> None:
    # The fake tenant's Defender names KB 5062553, the July security release, as the fix.
    plan = vra_expedite.build_plan(_live(fake.transport()), CVE, days_until_forced_reboot=1)
    expedite = plan.steps[1]
    assert expedite.params["quality_update_release"] == NEWEST_EXPEDITABLE
    assert NEWEST_EXPEDITABLE in expedite.params["display_name"]


def test_live_expedite_refuses_a_release_the_catalog_doesnt_offer(fake) -> None:
    with pytest.raises(ValueError, match=r"'2026-07-01T00:00:00Z' is not an expeditable") as error:
        vra_expedite.build_plan(_live(fake.transport()), CVE, "2026-07-01T00:00:00Z", 1)
    assert NEWEST_EXPEDITABLE in str(error.value)
    # The catalog's own non-expeditable D release is refused too.
    with pytest.raises(ValueError, match="not an expeditable"):
        vra_expedite.build_plan(_live(fake.transport()), CVE, "2026-07-22T00:00:00Z", 1)


def test_live_expedite_refuses_an_expeditable_release_older_than_the_fix(fake) -> None:
    with pytest.raises(ValueError, match=r"'2026-06-09T00:00:00Z' is not an expeditable"):
        vra_expedite.build_plan(_live(fake.transport()), CVE, "2026-06-09T00:00:00Z", 1)


def test_live_wait_plan_needs_no_catalog(fake) -> None:
    plan = vra_expedite.build_plan(_live(_without_catalog(fake)), "CVE-2026-0002")
    assert plan.decision == "wait" and plan.steps == []


def test_portal_maps_a_release_the_catalog_doesnt_offer_to_409(tmp_path, fake) -> None:
    portal = _live_portal(tmp_path, fake.transport())

    refused = portal.post(
        "/api/plans",
        json={"cve_id": CVE, "release": "2026-07-01T00:00:00Z", "days_until_forced_reboot": 1},
    )
    assert refused.status_code == 409
    assert "not an expeditable quality update" in refused.json()["detail"]

    created = portal.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1})
    assert created.status_code == 200, created.text
    assert created.json()["steps"][1]["params"]["quality_update_release"] == NEWEST_EXPEDITABLE


def test_portal_empty_catalog_is_409_for_an_expedite(tmp_path, fake) -> None:
    portal = _live_portal(tmp_path, _without_catalog(fake))
    refused = portal.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1})
    assert refused.status_code == 409
    assert refused.json()["detail"].startswith(
        f"Intune's quality update catalog has no expeditable security release to target for {CVE}."
    )
