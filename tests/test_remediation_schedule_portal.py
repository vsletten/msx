"""Portal adapters for remediation dispatch and restart-safe schedules."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from threading import Event, current_thread

from fastapi.testclient import TestClient
from live_harness import ADMIN

from msx_agent.identity import person_id
from msx_agent.judgment.typesafe import SystemOneResponse
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.plan.policy import AutonomyLevel, GrantScope, NotifyWindow, class_key
from msx_agent.playbooks.remediation_dispatch import build_plan
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore
from msx_agent.schedule import ScheduleService

DEVICE_ID = "705c034c-034c-705c-4c03-5c704c035c70"
SYMPTOM = "Win32 app install is stuck in Company Portal"
PRECONDITIONS = {
    "windows_enterprise_or_education_e3": True,
    "intune_management_extension": True,
    "device_online": True,
}


def _portal(tmp_path) -> tuple[TestClient, PortalStore]:
    store = PortalStore(data_dir=tmp_path / "portal")
    return TestClient(create_app(store)), store


def _signed_in(live) -> tuple[TestClient, PortalStore]:
    """The deployment on its tenant with ADMIN signed in: schedules act as their connection."""
    return live.signed_in(), live.store


def _admin_connection_id(store) -> str:
    return str(store.m365.connections.get(person_id(ADMIN)).connection_id)


def test_twenty_run_now_requests_admit_five_and_refuse_full_capacity_before_creation(
    live, monkeypatch
):
    portal, store = _signed_in(live)
    params = {
        "symptom": SYMPTOM,
        "pack_id": "win32-grs-reset",
        "device_id": DEVICE_ID,
        "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        "preconditions": PRECONDITIONS,
    }
    key = class_key(build_plan(**params))
    store.approvals().grant(
        key,
        ADMIN,
        now=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
        m365_connection_id=_admin_connection_id(store),
    )
    body = {
        "params": params,
        "binding": key,
        "cadence": "0 0 1 1 *",
        "timezone": "UTC",
        "run_now": True,
    }
    # Preempt a background worker at its dispatch boundary. Previously it could
    # claim this newly published run first, then wait on HTTP's dispatch lock;
    # HTTP returned PROCESSING and admitted a sixth schedule before reservation.
    attempted = Event()
    original_mutex = store.backend.locks.mutex

    @contextmanager
    def observed_mutex(name):
        if name == "dispatch" and current_thread().name.startswith("schedule-peer"):
            attempted.set()
        with original_mutex(name):
            yield

    monkeypatch.setattr(store.backend.locks, "mutex", observed_mutex)
    original_add = store.schedules().add
    background = []
    with (
        ThreadPoolExecutor(max_workers=1, thread_name_prefix="schedule-peer") as worker,
        ThreadPoolExecutor(max_workers=20) as pool,
    ):

        def add(request, **kwargs):
            schedule = original_add(request, **kwargs)
            if not background:
                background.append(
                    worker.submit(ScheduleService(store).tick, schedule_id=schedule.id)
                )
                assert attempted.wait(5)
            return schedule

        monkeypatch.setattr(portal.app.state.schedule_service.store, "add", add)
        responses = list(pool.map(lambda _: portal.post("/api/schedules", json=body), range(20)))
        for task in background:
            task.result(timeout=5)
    assert Counter(response.status_code for response in responses) == {200: 5, 409: 15}
    live.settle()
    assert all(
        store.schedules().get(response.json()["id"]).last_outcome.value == "verified"
        for response in responses
        if response.status_code == 200
    )
    assert all(
        "nothing was scheduled or executed" in response.json()["detail"]
        for response in responses
        if response.status_code == 409
    )
    schedules = store.schedules()
    assert len(schedules.list()) == 5
    assert len(schedules.list_runs()) == 5
    assert all(run.status.value == "verified" for run in schedules.list_runs())
    executions = store.execution().store.list()
    assert len(executions) == 5
    assert all(run.status.value == "verified" for run in executions)
    assert sum(run.reserved_targets for run in executions) == 5
    # A future schedule remains valid even when today's immediate allowance is full.
    future = portal.post("/api/schedules", json={**body, "run_now": False})
    assert future.status_code == 200
    assert future.json()["run_count"] == 0


def test_remediation_dispatch_portal_runs_guarded_lifecycle(live) -> None:
    portal, _ = _signed_in(live)

    options = portal.get("/api/remediation-dispatch/options")
    assert options.status_code == 200
    assert any(device["id"] == DEVICE_ID for device in options.json()["devices"])
    assert {pack["id"] for pack in options.json()["fix_packs"]} == {
        "disk-cleanup",
        "win32-grs-reset",
    }
    assert all("remediation_script" not in pack for pack in options.json()["fix_packs"])

    created = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": SYMPTOM,
            "pack_id": "win32-grs-reset",
            "device_id": DEVICE_ID,
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            "preconditions": PRECONDITIONS,
        },
    )
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["scenario_id"] == "remediation-dispatch"
    assert plan["status"] == "dry_run"
    assert [step["verb"] for step in plan["steps"]] == [
        "publish_fix_pack",
        "run_fix_pack",
    ]
    assert portal.post(f"/api/plans/{plan['plan_id']}/execute", json={}).status_code == 409

    approved = portal.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={"by": "alex", "autonomy": "approve_each"},
    )
    assert approved.json()["status"] == "approved"
    assert (
        portal.post(f"/api/plans/{plan['plan_id']}/execute", json={}).json()["status"] == "executed"
    )
    verified = portal.post(f"/api/plans/{plan['plan_id']}/verify", json={})
    assert verified.status_code == 200
    assert verified.json()["status"] == "verified"
    assert verified.json()["verification"][0]["passed"] is True


def test_remediation_dispatch_portal_surfaces_choice_and_refusal(tmp_path, monkeypatch) -> None:
    portal, _ = _portal(tmp_path)

    class FakeTypeSafe:
        model = "jev-test"
        probabilities = {
            "disk-cleanup": 0.03,
            "win32-grs-reset": 0.94,
            "none_of_these": 0.03,
        }

        def system_one(self, *, state, questions):
            top = max(self.probabilities, key=lambda key: self.probabilities[key])
            return SystemOneResponse.model_validate(
                {
                    "model": self.model,
                    "answers": {
                        "fix_pack": {
                            "type": "choice",
                            "choice": top,
                            "probabilities": self.probabilities,
                            "confidence": 0.91,
                        }
                    },
                }
            )

    fake = FakeTypeSafe()
    monkeypatch.setattr("msx_agent.portal.app.backend_from_name", lambda name: fake)
    response = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "Disk is fine but the Win32 install is stuck",
            "device_id": DEVICE_ID,
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            "judgment": "typesafe",
            "preconditions": PRECONDITIONS,
        },
    )
    assert response.status_code == 200
    plan = response.json()
    assert plan["decision"] == "win32-grs-reset"
    assert plan["confidence"] == 0.91
    assert plan["signals"] == fake.probabilities

    fake.probabilities = {
        "disk-cleanup": 0.06,
        "win32-grs-reset": 0.04,
        "none_of_these": 0.90,
    }
    refused = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "VPN certificate expired",
            "device_id": DEVICE_ID,
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            "judgment": "typesafe",
            "preconditions": PRECONDITIONS,
        },
    )
    assert refused.status_code == 409
    assert "none_of_these=0.90" in refused.json()["detail"]
    assert "threshold 0.80" in refused.json()["detail"]


def test_run_now_answers_at_once_and_the_run_finishes_off_the_request(live, monkeypatch) -> None:
    # A run can outlast the edge's 60 s; the request must not wait for it.
    portal, store = _signed_in(live)
    now = datetime.now(UTC)
    key = class_key(
        build_plan(
            SYMPTOM,
            DEVICE_ID,
            pack_id="win32-grs-reset",
            app_id="0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            now=now,
        )
    )
    store.approvals().grant(
        key,
        ADMIN,
        now=now,
        expires_at=now + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
        m365_connection_id=_admin_connection_id(store),
    )
    body = {
        "params": {
            "symptom": SYMPTOM,
            "pack_id": "win32-grs-reset",
            "device_id": DEVICE_ID,
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            "preconditions": PRECONDITIONS,
        },
        "cadence": "45 6 * * *",
        "timezone": "UTC",
        "binding": key,
        "run_now": True,
    }
    started, release = Event(), Event()
    original = ScheduleService.tick

    def held_tick(self, *args, **kwargs):
        started.set()
        assert release.wait(10)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(ScheduleService, "tick", held_tick)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(portal.post, "/api/schedules", json=body)
        try:
            answer = pending.result(timeout=5)
            assert answer.status_code == 200, answer.text
            assert answer.json()["run_count"] == 0  # the run hasn't happened yet
            assert started.wait(5)
        finally:
            release.set()
    live.settle()
    runs = portal.get(f"/api/schedules/{answer.json()['id']}/runs").json()
    assert [run["status"] for run in runs] == ["verified"]


def test_schedule_api_creates_immediate_run_history_and_filters_audit(live) -> None:
    portal, store = _signed_in(live)
    now = datetime.now(UTC)
    template = build_plan(
        SYMPTOM,
        DEVICE_ID,
        pack_id="win32-grs-reset",
        app_id="0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        now=now,
    )
    key = class_key(template)
    store.approvals().grant(
        key,
        ADMIN,
        now=now,
        expires_at=now + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
        m365_connection_id=_admin_connection_id(store),
    )

    created = portal.post(
        "/api/schedules",
        json={
            "scenario_id": "remediation-dispatch",
            "params": {
                "symptom": SYMPTOM,
                "pack_id": "win32-grs-reset",
                "device_id": DEVICE_ID,
                "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
                "preconditions": PRECONDITIONS,
            },
            "cadence": "45 6 * * *",
            "timezone": "America/Los_Angeles",
            "binding": key,
            "notify": "per_event",
            "created_by": "alex",
            "run_now": True,
        },
    )
    assert created.status_code == 200, created.text
    schedule_id = created.json()["id"]
    live.settle()

    schedules = portal.get("/api/schedules").json()
    schedule = next(item for item in schedules if item["id"] == schedule_id)
    assert schedule["last_outcome"] == "verified"
    assert schedule["run_count"] == 1

    runs = portal.get(f"/api/schedules/{schedule_id}/runs").json()
    assert len(runs) == 1
    assert runs[0]["status"] == "verified"
    assert runs[0]["plan_id"]
    audited = portal.get("/api/plans", params={"schedule_id": schedule_id}).json()
    assert [plan["plan_id"] for plan in audited] == [runs[0]["plan_id"]]

    paused = portal.post(f"/api/schedules/{schedule_id}/pause", json={"enabled": False})
    assert paused.json()["enabled"] is False
    assert (
        portal.delete(
            f"/api/schedules/{schedule_id}", headers={"Content-Type": "application/json"}
        ).status_code
        == 200
    )
    assert portal.get("/api/schedules").json() == []
    assert portal.get(f"/api/schedules/{schedule_id}/runs").json() == runs


def test_uncovered_run_parks_and_notify_window_can_be_canceled_through_api(live) -> None:
    portal, store = _signed_in(live)
    uncovered = portal.post(
        "/api/schedules",
        json={
            "timezone": "UTC",
            "params": {
                "symptom": SYMPTOM,
                "pack_id": "win32-grs-reset",
                "device_id": DEVICE_ID,
                "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
                "preconditions": PRECONDITIONS,
            },
            "cadence": "0 2 * * *",
            "created_by": "alex",
            "run_now": True,
        },
    ).json()
    live.settle()
    parked = portal.get(f"/api/schedules/{uncovered['id']}/runs").json()[0]
    assert parked["status"] == "proposed"
    plan_id = parked["plan_id"]
    assert (
        portal.post(
            f"/api/plans/{plan_id}/approve", json={"by": "alex", "autonomy": "approve_each"}
        ).status_code
        == 200
    )
    assert portal.post(f"/api/plans/{plan_id}/execute", json={}).status_code == 200
    assert portal.post(f"/api/plans/{plan_id}/verify", json={}).status_code == 200
    reconciled = portal.get(f"/api/schedules/{uncovered['id']}/runs").json()[0]
    assert reconciled["status"] == "verified"
    assert "manually completed" in reconciled["note"]

    now = datetime.now(UTC)
    template = build_plan(
        SYMPTOM,
        DEVICE_ID,
        pack_id="win32-grs-reset",
        app_id="0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        now=now,
    )
    key = class_key(template)
    webhook = {"channels": ["webhook"], "webhook_url": "https://hooks.contoso.example/msx"}
    assert portal.put("/api/notifications/config", json=webhook).status_code == 200
    store.approvals().grant(
        key,
        ADMIN,
        now=now,
        expires_at=now + timedelta(days=30),
        autonomy=AutonomyLevel.NOTIFY_WINDOW,
        granted_scope=GrantScope(max_targets_per_run=1),
        notify_window=NotifyWindow(minutes=15),
        m365_connection_id=_admin_connection_id(store),
    )
    waiting_schedule = portal.post(
        "/api/schedules",
        json={
            "timezone": "UTC",
            "params": {
                "symptom": SYMPTOM,
                "pack_id": "win32-grs-reset",
                "device_id": DEVICE_ID,
                "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
                "preconditions": PRECONDITIONS,
            },
            "cadence": "0 2 * * *",
            "binding": key,
            "created_by": "alex",
            "run_now": True,
        },
    ).json()
    live.settle()
    waiting = portal.get(f"/api/schedules/{waiting_schedule['id']}/runs").json()[0]
    assert waiting["status"] == "waiting"
    canceled = portal.post(
        f"/api/schedules/{waiting_schedule['id']}/runs/{waiting['id']}/cancel",
        json={"by": "alex"},
    )
    assert canceled.status_code == 200
    assert canceled.json()["status"] == "canceled"
    assert store.load(waiting["plan_id"]).status.value == "rejected"

    already_canceled = portal.post(
        f"/api/schedules/{waiting_schedule['id']}/runs/{waiting['id']}/cancel",
        json={"by": "alex"},
    )
    assert already_canceled.status_code == 409
    assert already_canceled.json()["detail"] == (
        f"schedule run {waiting['id']} is no longer waiting"
    )


def test_assignment_escalation_builds_a_dry_run_instead_of_500(tmp_path) -> None:
    portal, _ = _portal(tmp_path)
    response = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "Win32 app install is stuck in Company Portal",
            "pack_id": "win32-grs-reset",
            "device_id": DEVICE_ID,
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            # The operator's explicit choice: assign the app as required to this group.
            "escalate_to_required": True,
            "target_group_id": "8d2e4f60-1a3b-4c5d-9e7f-0a1b2c3d4e5f",
            "preconditions": PRECONDITIONS,
        },
    )
    assert response.status_code == 200
    assignment = next(
        step for step in response.json()["steps"] if step["verb"] == "set_app_assignment"
    )
    assert assignment["params"]["device_ids"] == [DEVICE_ID]
    assert assignment["dry_run"] is not None


def test_a_device_id_is_checked_against_the_tenant_not_by_its_length(tmp_path) -> None:
    # Graph ids are opaque (not always GUIDs): the tenant says whether one exists.
    portal, _ = _portal(tmp_path)
    response = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": SYMPTOM,
            "pack_id": "win32-grs-reset",
            "device_id": "d" * 300,
            "app_id": "a" * 100,
            "preconditions": PRECONDITIONS,
        },
    )
    assert response.status_code == 409, response.text
    assert "managed device" in response.json()["detail"]


def _dispatch_plan(portal: TestClient) -> dict:
    created = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": SYMPTOM,
            "pack_id": "win32-grs-reset",
            "device_id": DEVICE_ID,
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            "preconditions": PRECONDITIONS,
        },
    )
    assert created.status_code == 200, created.text
    return created.json()


def test_an_approval_through_an_expired_link_is_refused(live) -> None:
    portal, store = _signed_in(live)
    plan = _dispatch_plan(portal)
    lapsed = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    for path in (
        f"/api/plans/{plan['plan_id']}/approve",
        f"/api/plans/{plan['plan_id']}/steps/0/approve",
    ):
        refused = portal.post(path, json={"approval_link_expires_at": lapsed})
        assert refused.status_code == 409, refused.text
        assert "approval link expired" in refused.json()["detail"]
    assert store.load(plan["plan_id"]).status.value == "dry_run"

    current = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    approved = portal.post(
        f"/api/plans/{plan['plan_id']}/approve", json={"approval_link_expires_at": current}
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"


def test_a_standing_grant_takes_the_grantors_expiry_and_cancel_window(live) -> None:
    portal, store = _signed_in(live)
    plan = _dispatch_plan(portal)
    assert plan["grantable"] is True
    scope = {"scope_tag": "0", "max_targets_per_run": 1, "max_targets_per_day": 2}
    expiry = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    attempts = [
        ({"autonomy": "approve_class", "granted_scope": scope}, "choose when"),
        (
            {"autonomy": "notify_window", "granted_scope": scope, "expires_at": expiry},
            "choose the notify window",
        ),
        (
            {
                "autonomy": "notify_window",
                "granted_scope": scope,
                "expires_at": expiry,
                "notify_window_minutes": 100_000,
            },
            "cancel window minutes",
        ),
    ]
    for body, refusal in attempts:
        refused = portal.post(f"/api/plans/{plan['plan_id']}/approve", json=body)
        assert refused.status_code == 409, refused.text
        assert refusal in refused.json()["detail"]
    assert store.approvals().list() == []

    # A notify-window grant needs a channel that tells people before each change.
    store.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )
    granted = portal.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "autonomy": "notify_window",
            "granted_scope": scope,
            "expires_at": expiry,
            "notify_window_minutes": 7,
        },
    )
    assert granted.status_code == 200, granted.text
    [grant] = store.approvals().list()
    assert grant.expires_at == datetime.fromisoformat(expiry)
    assert grant.notify_window.minutes == 7


def test_role_scope_tags_are_read_from_the_tenant(live) -> None:
    portal, _ = _signed_in(live)
    tags = portal.get("/api/role-scope-tags")
    assert tags.status_code == 200, tags.text
    assert tags.json() == [
        {
            "id": "0",
            "display_name": "Default",
            "description": "Built-in scope tag",
            "is_built_in": True,
        },
        {
            "id": "4",
            "display_name": "Field devices",
            "description": "Devices managed by field support",
            "is_built_in": False,
        },
    ]


def test_role_scope_tags_name_the_missing_permission_when_graph_refuses(live) -> None:
    portal, _ = _signed_in(live)
    live.graph.inject(403, method="GET")
    refused = portal.get("/api/role-scope-tags")
    assert refused.status_code == 403, refused.text
    detail = refused.json()["detail"]
    assert "DeviceManagementRBAC.Read.All" in detail
    assert "tenant admin must grant consent" in detail


def test_options_give_each_packs_requirements_settings_and_app_need(live, monkeypatch) -> None:
    portal, _ = _signed_in(live)

    options = portal.get("/api/remediation-dispatch/options").json()

    packs = {pack["id"]: pack for pack in options["fix_packs"]}
    assert packs["win32-grs-reset"]["needs_app"] is True
    assert packs["disk-cleanup"]["needs_app"] is False
    requirements = {item["key"]: item for item in packs["disk-cleanup"]["preconditions"]}
    assert requirements["windows_enterprise_or_education_e3"]["check"] == "tenant"
    assert requirements["intune_management_extension"]["check"] == "attestation"
    assert requirements["device_online"]["check"] == "attestation"
    assert all(item["reason"] and item["source_url"] for item in requirements.values())
    settings = {item["name"]: item for item in packs["disk-cleanup"]["parameters"]}
    assert settings["min_free_gb"]["default"] == 5
    assert settings["min_age_days"]["default"] == 7
    assert all("default" in item["default_source"] for item in settings.values())
    assert packs["win32-grs-reset"]["parameters"] == []
    device = next(item for item in options["devices"] if item["id"] == DEVICE_ID)
    assert device["user_id"] and device["last_sync_date_time"].startswith("2026-07-09")
    assert options["dispatch_min_confidence"] == 0.8

    monkeypatch.setenv("MSX_DISPATCH_MIN_CONFIDENCE", "0.65")
    assert portal.get("/api/remediation-dispatch/options").json()["dispatch_min_confidence"] == 0.65


def test_options_say_the_dispatch_threshold_is_uncalibrated(live, monkeypatch) -> None:
    # Issue #83: the 0.8 default stays until there's outcome data, labelled as such.
    portal, _ = _signed_in(live)
    monkeypatch.delenv("MSX_DISPATCH_MIN_CONFIDENCE", raising=False)

    options = portal.get("/api/remediation-dispatch/options").json()
    assert options["dispatch_min_confidence"] == 0.8
    assert options["dispatch_min_confidence_basis"] == (
        "uncalibrated: msx has no outcome data yet to set it from; "
        "MSX_DISPATCH_MIN_CONFIDENCE sets it"
    )

    monkeypatch.setenv("MSX_DISPATCH_MIN_CONFIDENCE", "0.65")
    options = portal.get("/api/remediation-dispatch/options").json()
    assert options["dispatch_min_confidence"] == 0.65
    assert options["dispatch_min_confidence_basis"] == (
        "set by this deployment's MSX_DISPATCH_MIN_CONFIDENCE"
    )


def test_options_list_only_grants_that_can_still_bind(live) -> None:
    # Regression: an expired standing grant was offered as bindable and shown as active.
    from datetime import timedelta

    from msx_agent.playbooks.remediation_dispatch import standing_class_key

    portal, store = _signed_in(live)
    now = datetime.now(UTC)
    active = standing_class_key("disk-cleanup")
    expired = standing_class_key("win32-grs-reset")
    # Each grant runs for the 90 days its grantor chose; the second lapsed a day ago.
    for key, granted_at in ((active, now), (expired, now - timedelta(days=91))):
        store.approvals().grant(
            key,
            ADMIN,
            now=granted_at,
            expires_at=granted_at + timedelta(days=90),
            autonomy=AutonomyLevel.APPROVE_CLASS,
            granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
            m365_connection_id=_admin_connection_id(store),
        )

    grants = portal.get("/api/remediation-dispatch/options").json()["grants"]

    assert [grant["class_key"] for grant in grants] == [active]


def test_status_reports_the_tenant_timezone_caps_and_windows_use(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("MSX_TENANT_TIMEZONE", "Europe/Oslo")
    portal, _ = _portal(tmp_path)

    assert portal.get("/api/status").json()["tenant_timezone"] == "Europe/Oslo"


def test_rules_dispatch_without_a_named_pack_is_refused_and_asks_for_one(tmp_path) -> None:
    portal, _ = _portal(tmp_path)

    refused = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "Device reports low disk space",
            "device_id": DEVICE_ID,
            "preconditions": PRECONDITIONS,
        },
    )

    assert refused.status_code == 409
    assert "choose the fix pack yourself" in refused.json()["detail"]


def test_dispatch_applies_the_operators_pack_settings(tmp_path) -> None:
    portal, _ = _portal(tmp_path)
    body = {
        "symptom": "Device reports low disk space",
        "pack_id": "disk-cleanup",
        "device_id": DEVICE_ID,
        "preconditions": PRECONDITIONS,
    }

    chosen = portal.post(
        "/api/remediation-dispatch/plans",
        json=body | {"pack_parameters": {"disk-cleanup": {"min_free_gb": 12}}},
    )
    refused = portal.post(
        "/api/remediation-dispatch/plans",
        json=body | {"pack_parameters": {"disk-cleanup": {"min_free_gb": 0}}},
    )

    assert chosen.status_code == 200, chosen.text
    assert chosen.json()["steps"][0]["params"]["parameters"] == {
        "min_free_gb": 12,
        "min_age_days": 7,
    }
    assert refused.status_code == 409
    assert "at least 1 GB" in refused.json()["detail"]


def test_portal_verify_waits_for_the_devices_report_instead_of_failing(live) -> None:
    # Regression: execute failed (uncertain write) when the device hadn't reported
    # within three immediate re-reads of deviceRunStates.
    portal, _ = _signed_in(live)
    live.tenant.hold_remediation_reports()
    plan = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "Device reports low disk space",
            "pack_id": "disk-cleanup",
            "device_id": DEVICE_ID,
            "preconditions": PRECONDITIONS,
        },
    ).json()
    portal.post(
        f"/api/plans/{plan['plan_id']}/approve", json={"by": "alex", "autonomy": "approve_each"}
    )

    executed = portal.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    assert executed.status_code == 200, executed.text
    assert executed.json()["status"] == "executed"
    assert executed.json()["run"]["status"] == "executed"
    pending = portal.post(f"/api/plans/{plan['plan_id']}/verify", json={})
    assert pending.status_code == 409
    assert "no result reported yet" in pending.json()["detail"]
    assert portal.get(f"/api/plans/{plan['plan_id']}").json()["status"] == "executed"

    policy_id = executed.json()["steps"][1]["execution"]["output"]["script_policy_id"]
    live.tenant.report_remediation(policy_id, DEVICE_ID)
    verified = portal.post(f"/api/plans/{plan['plan_id']}/verify", json={})
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "verified"


def test_the_grants_record_lists_expired_grants_marked_inactive(live) -> None:
    from datetime import timedelta

    from msx_agent.playbooks.remediation_dispatch import standing_class_key

    portal, store = _signed_in(live)
    now = datetime.now(UTC)
    active = standing_class_key("disk-cleanup")
    expired = standing_class_key("win32-grs-reset")
    # Each grant runs for the 90 days its grantor chose; the second lapsed a day ago.
    for key, granted_at in ((active, now), (expired, now - timedelta(days=91))):
        store.approvals().grant(
            key,
            ADMIN,
            now=granted_at,
            expires_at=granted_at + timedelta(days=90),
            autonomy=AutonomyLevel.APPROVE_CLASS,
            granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
            m365_connection_id=_admin_connection_id(store),
        )

    record = {grant["class_key"]: grant for grant in portal.get("/api/grants").json()}

    assert record[active]["active"] is True
    assert record[expired]["active"] is False
    assert record[expired]["expires_at"]


def test_portal_verify_says_not_reported_past_the_tenants_checkin_threshold(live) -> None:
    from datetime import timedelta

    portal, store = _signed_in(live)
    live.tenant.hold_remediation_reports()
    live.tenant.set_checkin_threshold_days(2)
    plan = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "Device reports low disk space",
            "pack_id": "disk-cleanup",
            "device_id": DEVICE_ID,
            "preconditions": PRECONDITIONS,
        },
    ).json()
    portal.post(
        f"/api/plans/{plan['plan_id']}/approve", json={"by": "alex", "autonomy": "approve_each"}
    )
    executed = portal.post(f"/api/plans/{plan['plan_id']}/execute", json={}).json()
    with live.acting():
        stored = store.load(plan["plan_id"])
        stored.steps[1].execution.output["dispatched_at"] = (
            datetime.now(UTC) - timedelta(days=3)
        ).isoformat()
        store.save(stored)

    unreported = portal.post(f"/api/plans/{plan['plan_id']}/verify", json={})

    assert unreported.status_code == 409
    assert "not reported: no result in the 2 days" in unreported.json()["detail"]
    after = portal.get(f"/api/plans/{plan['plan_id']}").json()
    assert after["status"] == "executed"
    # Not a failure: if the device reports after all, verifying still records it.
    policy_id = executed["steps"][1]["execution"]["output"]["script_policy_id"]
    live.tenant.report_remediation(policy_id, DEVICE_ID)
    verified = portal.post(f"/api/plans/{plan['plan_id']}/verify", json={})
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "verified"


def test_portal_verify_reads_a_scheduled_runs_result_before_the_schedulers_next_read(
    live,
) -> None:
    portal, store = _signed_in(live)
    live.tenant.hold_remediation_reports()
    now = datetime.now(UTC)
    app_id = "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f"
    key = class_key(build_plan(SYMPTOM, DEVICE_ID, pack_id="win32-grs-reset", app_id=app_id))
    store.approvals().grant(
        key,
        ADMIN,
        now=now,
        expires_at=now + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
        m365_connection_id=_admin_connection_id(store),
    )
    created = portal.post(
        "/api/schedules",
        json={
            "params": {
                "symptom": SYMPTOM,
                "pack_id": "win32-grs-reset",
                "device_id": DEVICE_ID,
                "app_id": app_id,
                "preconditions": PRECONDITIONS,
            },
            "cadence": "0 2 * * *",
            "timezone": "UTC",
            "binding": key,
            "created_by": "alex",
            "run_now": True,
        },
    )
    assert created.status_code == 200, created.text
    schedule_id = created.json()["id"]
    live.settle()  # run-now runs off the request
    [awaiting] = portal.get(f"/api/schedules/{schedule_id}/runs").json()
    assert awaiting["status"] == "claimed"
    assert datetime.fromisoformat(awaiting["verify_after"]) > datetime.now(UTC)
    plan = portal.get(f"/api/plans/{awaiting['plan_id']}").json()
    live.tenant.report_remediation(
        plan["steps"][1]["execution"]["output"]["script_policy_id"], DEVICE_ID
    )

    # The operator's verify reads the tenant now, whenever the scheduler reads next.
    verified = portal.post(f"/api/plans/{awaiting['plan_id']}/verify", json={})

    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "verified"
    [run] = portal.get(f"/api/schedules/{schedule_id}/runs").json()
    assert run["status"] == "verified"
