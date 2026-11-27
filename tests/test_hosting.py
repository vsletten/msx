"""HOST rules exercised through the hosted HTTP boundary and the real server."""

import json
import math
import os
import signal
import socket
import subprocess
import time
from datetime import UTC, datetime, timedelta
from importlib.metadata import version

import httpx
import pytest
from fastapi.testclient import TestClient

from msx_agent.hosting import EDGE_REQUEST_TIMEOUT_S
from msx_agent.identity import person_id
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.portal.app import BUSY_RETRY_AFTER, create_app
from msx_agent.portal.auth import Role, resolve_actor
from msx_agent.portal.store import PortalStore


@pytest.fixture
def hosted_portal(tmp_path, monkeypatch):
    monkeypatch.setenv("MSX_AUTH_PROVIDER", "proxy")
    for key in ("MSX_PROXY_EMAIL_HEADER", "MSX_PROXY_NAME_HEADER", "MSX_PROXY_SIGN_OUT_URL"):
        monkeypatch.delenv(key, raising=False)
    store = PortalStore(data_dir=tmp_path)

    # Authority comes from the Entra roles claim of a live sign-in (covered by the
    # live harness); these tests exercise identity binding with an admin claim.
    def admin(request):
        actor = resolve_actor(request)
        return actor.model_copy(update={"role": Role.admin}) if actor else None

    monkeypatch.setattr("msx_agent.portal.app.resolve_actor", admin)
    return TestClient(create_app(store)), store


@pytest.fixture
def operator_portal(hosted_portal, monkeypatch):
    # Exercise the shared role guard independently of M1's fixture authority.
    # PR-7 owns the live Entra-claim resolver; email never selects a role.
    def operator(request):
        actor = resolve_actor(request)
        return actor.model_copy(update={"role": Role.operator}) if actor else None

    monkeypatch.setattr("msx_agent.portal.app.resolve_actor", operator)
    return hosted_portal


def _headers(email="approver@checks.invalid"):
    return {"x-forwarded-email": email, "x-forwarded-preferred-username": "Test Operator"}


def test_a_busy_answer_asks_for_a_retry_once_the_holders_bounded_work_is_done():
    # Whatever holds the dispatch lock is a request, done within the edge's limit, or
    # one call of a plan that outlived its request, done within the same bound.
    assert BUSY_RETRY_AFTER == str(math.ceil(EDGE_REQUEST_TIMEOUT_S)) == "60"


def test_health_never_reads_store_and_unsigned_status_is_refused(hosted_portal, monkeypatch):
    portal, store = hosted_portal
    monkeypatch.setattr(store, "list_plans", lambda: pytest.fail("health touched plans"))
    health = portal.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "version": version("msx-agent")}
    assert portal.get("/api/status").status_code == 401
    assert portal.post("/api/plans/unknown/execute", json={}).status_code == 401
    assert portal.get("/").status_code == 401


@pytest.mark.parametrize("email", [" APPROVER@checks.invalid ", "any-person@checks.invalid"])
def test_me_and_approval_use_edge_identity_not_body_names(live, email):
    store = live.store
    portal = live.signed_in(email)
    me = portal.get("/api/me").json()
    assert me["id"] == str(person_id(email))
    assert me["email"] == email.strip().lower()
    assert me["name"] == email.split("@")[0].strip()
    assert me["role"] == "admin"
    plan = portal.post(
        "/api/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    approved = portal.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={"by": "admin@checks.invalid"},
    )
    assert approved.status_code == 200
    retained = store.load(plan["plan_id"])
    assert retained.approved_by == me["email"]
    assert retained.approved_by_id == me["id"]
    assert retained.transitions[-1].actor_id == me["id"]
    for action, status in [("execute", "executed"), ("verify", "verified")]:
        result = portal.post(f"/api/plans/{plan['plan_id']}/{action}", json={})
        assert result.status_code == 200, result.text
        assert result.json()["status"] == status


@pytest.mark.parametrize(
    "path",
    [
        "/api/plans/unknown/approve",
        "/api/vra/plans/unknown/approve",
        "/api/plans/unknown/reject",
        "/api/vra/plans/unknown/reject",
        "/api/plans/unknown/execute",
        "/api/vra/plans/unknown/execute",
        "/api/plans/unknown/verify",
        "/api/vra/plans/unknown/verify",
        "/api/plans/unknown/steps/0/approve",
        "/api/plans/unknown/steps/-1/approve",
        "/api/schedules/unknown/runs/unknown/cancel",
        "/api/gates/sign",
    ],
)
def test_operator_cannot_reach_privileged_actions(operator_portal, path):
    portal, _ = operator_portal
    assert (
        portal.post(
            path, headers=_headers("operator@checks.invalid"), json={"by": "admin@checks.invalid"}
        ).status_code
        == 403
    )


def test_operator_can_diagnose_plan_and_poll_but_cannot_configure(operator_portal):
    portal, _ = operator_portal
    headers = _headers("operator@checks.invalid")
    assert (
        portal.post(
            "/api/diagnose", headers=headers, json={"upn": "user1@contoso.example"}
        ).status_code
        == 200
    )
    assert (
        portal.post(
            "/api/plans",
            headers=headers,
            json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1},
        ).status_code
        == 200
    )
    assert (
        portal.post("/api/plans/unknown/deployment/poll", headers=headers, json={}).status_code
        == 404
    )
    assert portal.put("/api/notifications/config", headers=headers, json={}).status_code == 403
    assert (
        portal.delete(
            "/api/schedules/unknown", headers=headers | {"content-type": "application/json"}
        ).status_code
        == 403
    )


def test_another_auth_provider_still_needs_the_proxy_headers_and_is_never_production(
    tmp_path, monkeypatch
):
    # Readiness is fixed when the app is built, so this builds its own.
    monkeypatch.setenv("MSX_AUTH_PROVIDER", "proxi")  # misspelled: fails safe
    portal = TestClient(create_app(PortalStore(data_dir=tmp_path)))
    assert portal.get("/api/me").status_code == 401
    me = portal.get("/api/me", headers=_headers("operator@checks.invalid")).json()
    assert me["email"] == "operator@checks.invalid"
    assert "not behind a sign-in proxy" in me["live_blockers"]


def test_the_proxy_identity_headers_are_configurable(hosted_portal, monkeypatch):
    portal, _ = hosted_portal
    monkeypatch.setenv("MSX_PROXY_EMAIL_HEADER", "Cf-Access-Authenticated-User-Email")
    monkeypatch.setenv("MSX_PROXY_NAME_HEADER", "X-Display-Name")
    # The default headers are no longer the proxy's, so they identify nobody.
    assert portal.get("/api/me", headers=_headers()).status_code == 401
    me = portal.get(
        "/api/me",
        headers={
            "cf-access-authenticated-user-email": " Operator@Checks.Invalid ",
            "x-display-name": "Op",
        },
    ).json()
    assert (me["email"], me["name"]) == ("operator@checks.invalid", "Op")


@pytest.mark.parametrize("port", [None, "8700"])
def test_local_identity_comes_from_os_not_untrusted_headers(tmp_path, monkeypatch, port):
    for key in ("MSX_AUTH_PROVIDER", "PORT"):
        monkeypatch.delenv(key, raising=False)
    if port is not None:
        monkeypatch.setenv("PORT", port)
    monkeypatch.setattr("msx_agent.portal.auth.getpass.getuser", lambda: "local-operator")
    portal = TestClient(create_app(PortalStore(data_dir=tmp_path)))
    me = portal.get("/api/me", headers=_headers("forged@checks.invalid")).json()
    assert me["email"] == "local-operator"
    assert me["role"] == "admin"


@pytest.mark.parametrize(
    "browser_headers, expected",
    [
        ({"origin": "https://other.example"}, 403),
        ({"origin": "null"}, 403),
        ({"sec-fetch-site": "same-site"}, 403),
        ({"sec-fetch-site": "cross-site"}, 403),
        ({"origin": "http://testserver"}, 200),
        ({"sec-fetch-site": "same-origin"}, 200),
        ({}, 200),
    ],
)
def test_changes_require_own_origin(hosted_portal, browser_headers, expected):
    portal, _ = hosted_portal
    response = portal.post(
        "/api/diagnose",
        headers=_headers() | browser_headers,
        json={"upn": "user1@contoso.example"},
    )
    assert response.status_code == expected


@pytest.mark.parametrize(
    "content_type", ["text/plain", "application/x-www-form-urlencoded", "application/json-evil"]
)
def test_changes_require_json(hosted_portal, content_type):
    portal, _ = hosted_portal
    response = portal.post(
        "/api/diagnose",
        headers=_headers() | {"content-type": content_type},
        content='{"upn":"user1@contoso.example"}',
    )
    assert response.status_code == 415


def test_server_uses_port_json_logs_and_drains_on_sigterm(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = os.environ | {
        "PORT": str(port),
        "XDG_STATE_HOME": str(tmp_path),
        "MSX_AUTH_PROVIDER": "proxy",
    }
    logfile = tmp_path / "server.log"
    with logfile.open("w") as log:
        process = subprocess.Popen(["msx", "serve"], env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                try:
                    health = httpx.get(f"http://127.0.0.1:{port}/api/health", timeout=1)
                    if health.status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.1)
            else:
                pytest.fail("server did not answer on PORT")
            start = time.monotonic()
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=25)
            assert time.monotonic() - start < 25
            assert process.returncode in {0, -signal.SIGTERM}
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    lines = [json.loads(line) for line in logfile.read_text().splitlines() if line]
    assert any("0.0.0.0" in line["msg"] for line in lines)
    assert any(line["msg"] == "Application shutdown complete." for line in lines)
    assert all("level" in line for line in lines)
    assert all(line.get("logger") != "uvicorn.access" for line in lines)


def _notify_by_webhook(store) -> None:
    store.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )


def test_a_notify_window_grant_is_refused_until_a_channel_delivers(live):
    from datetime import UTC, datetime, timedelta

    portal = live.signed_in("approver@checks.invalid")
    params = {
        "symptom": "Win32 app install is stuck in Company Portal",
        "pack_id": "win32-grs-reset",
        "device_id": "705c034c-034c-705c-4c03-5c704c035c70",
        "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        "preconditions": {
            "windows_enterprise_or_education_e3": True,
            "intune_management_extension": True,
            "device_online": True,
        },
    }
    plan = portal.post("/api/remediation-dispatch/plans", json=params).json()
    grant = {
        "autonomy": "notify_window",
        "notify_window_minutes": 15,
        "granted_scope": {"max_targets_per_run": 2, "max_targets_per_day": 10},
        "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
    }
    refused = portal.post(f"/api/plans/{plan['plan_id']}/approve", json=grant)
    assert refused.status_code == 409
    assert "no notification channel is set up" in refused.json()["detail"]
    assert live.store.approvals().list() == []
    _notify_by_webhook(live.store)
    granted = portal.post(f"/api/plans/{plan['plan_id']}/approve", json=grant)
    assert granted.status_code == 200, granted.text


def test_schedule_creator_grantor_and_rejecter_are_server_bound(live):

    from msx_agent.schedule import ScheduleService

    store = live.store
    _notify_by_webhook(store)
    portal = live.signed_in("approver@checks.invalid")
    operator = live.signed_in("operator@checks.invalid")
    params = {
        "symptom": "Win32 app install is stuck in Company Portal",
        "pack_id": "win32-grs-reset",
        "device_id": "705c034c-034c-705c-4c03-5c704c035c70",
        "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        "preconditions": {
            "windows_enterprise_or_education_e3": True,
            "intune_management_extension": True,
            "device_online": True,
        },
    }
    plan = portal.post("/api/remediation-dispatch/plans", json=params).json()
    grant_result = portal.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "by": "forged",
            "autonomy": "notify_window",
            "notify_window_minutes": 15,
            "granted_scope": {"max_targets_per_run": 2, "max_targets_per_day": 10},
            "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        },
    )
    assert grant_result.status_code == 200, grant_result.text
    grant = store.approvals().find(grant_result.json()["approval_basis"]["class_key"])
    assert grant is not None
    assert grant.granted_by == "approver@checks.invalid"
    assert grant.granted_by_id == str(person_id(grant.granted_by))
    schedule = operator.post(
        "/api/schedules",
        json={
            "timezone": "UTC",
            "params": params,
            "cadence": "0 2 * * *",
            "created_by": "forged",
            "binding": grant.class_key,
            "run_now": True,
        },
    ).json()
    assert schedule["created_by"] == "operator@checks.invalid"
    assert schedule["created_by_id"] == str(person_id(schedule["created_by"]))
    live.settle()
    run = portal.get(f"/api/schedules/{schedule['id']}/runs").json()[0]
    assert run["status"] == "waiting"
    canceled = portal.post(
        f"/api/schedules/{schedule['id']}/runs/{run['id']}/cancel",
        json={"by": "forged", "canceled_by": "forged"},
    )
    assert canceled.status_code == 200, canceled.text
    assert canceled.json()["canceled_by"] == "approver@checks.invalid"
    assert canceled.json()["canceled_by_id"] == str(person_id("approver@checks.invalid"))
    pending = portal.post(
        "/api/schedules",
        json={
            "timezone": "UTC",
            "params": params,
            "cadence": "0 2 * * *",
            "binding": grant.class_key,
            "run_now": True,
        },
    ).json()
    live.settle()
    pending_run = portal.get(f"/api/schedules/{pending['id']}/runs").json()[0]
    removed = portal.delete(
        f"/api/schedules/{pending['id']}", headers={"Content-Type": "application/json"}
    )
    assert removed.status_code == 200, removed.text
    removed_run = portal.get(f"/api/schedules/{pending['id']}/runs").json()[0]
    assert removed_run["id"] == pending_run["id"]
    assert removed_run["canceled_by"] == "approver@checks.invalid"
    assert removed_run["canceled_by_id"] == str(person_id("approver@checks.invalid"))
    # Rejection is also independent of arbitrary request-body names.
    other = portal.post(
        "/api/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    rejected = portal.post(
        f"/api/plans/{other['plan_id']}/reject",
        json={"by": "forged", "reason": "Change freeze"},
    ).json()
    assert rejected["transitions"][-1]["actor"] == "approver@checks.invalid"
    assert ScheduleService(store).store.get_run(run["id"]).canceled_by == "approver@checks.invalid"


def test_failed_lifecycle_approval_does_not_create_standing_authority(live):
    store = live.store
    portal = live.signed_in()
    plan = portal.post(
        "/api/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    assert portal.post(f"/api/plans/{plan['plan_id']}/approve", json={}).status_code == 200
    failed = portal.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "autonomy": "approve_class",
            "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    )
    assert failed.status_code == 409
    assert store.approvals().list() == []


def test_approval_serializes_plan_revision_and_grant(live, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from msx_agent.plan.policy import ApprovalStore

    store = live.store
    portal = live.signed_in("approver@checks.invalid")
    # A plan a standing grant may approve: vulnerability plans are approve-each.
    plan = portal.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "Win32 app install is stuck in Company Portal",
            "pack_id": "win32-grs-reset",
            "device_id": "705c034c-034c-705c-4c03-5c704c035c70",
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            "preconditions": {
                "windows_enterprise_or_education_e3": True,
                "intune_management_extension": True,
                "device_online": True,
            },
        },
    ).json()
    granting, writer_started, written, release = Event(), Event(), Event(), Event()
    original = ApprovalStore.grant

    def paused_grant(*args, **kwargs):
        granting.set()
        assert release.wait(5)
        return original(*args, **kwargs)

    def competing_writer():
        writer_started.set()
        with store.backend.locks.mutex("execution"):
            current = store.load(plan["plan_id"])
            store.save(current)
            written.set()

    monkeypatch.setattr(ApprovalStore, "grant", paused_grant)
    with ThreadPoolExecutor(max_workers=2) as pool:
        approval = pool.submit(
            portal.post,
            f"/api/plans/{plan['plan_id']}/approve",
            json={
                "autonomy": "approve_class",
                "granted_scope": {"max_targets_per_run": 1, "max_targets_per_day": 5},
                "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
            },
        )
        try:
            assert granting.wait(5)
            writer = pool.submit(competing_writer)
            assert writer_started.wait(5)
            assert not written.wait(0.1)
        finally:
            release.set()
        assert approval.result(timeout=5).status_code == 200
        writer.result(timeout=5)
    assert len(store.approvals().list()) == 1
    assert store.load(plan["plan_id"]).approved_by == "approver@checks.invalid"


def test_audit_ids_distinguish_people_from_service_transitions(hosted_portal):
    portal, store = hosted_portal
    plan = portal.post(
        "/api/plans",
        headers=_headers(),
        json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1},
    ).json()
    artifact = store.load(plan["plan_id"])
    assert artifact.transitions[-1].actor == "agent"
    assert artifact.transitions[-1].actor_id is None
    artifact.approve("obo:approver@checks.invalid")
    assert artifact.approved_by_id == str(person_id("approver@checks.invalid"))
    assert artifact.transitions[-1].actor_id == artifact.approved_by_id


def test_json_logs_keep_exception_and_stack_details():
    import logging
    import sys

    from msx_agent.portal.logging import JsonFormatter

    try:
        raise ValueError("fixture log proof")
    except ValueError:
        record = logging.LogRecord(
            "uvicorn.error", logging.ERROR, __file__, 1, "request failed", (), sys.exc_info()
        )
    record.stack_info = "stack proof"
    payload = json.loads(JsonFormatter().format(record))
    assert "ValueError: fixture log proof" in payload["exc_info"]
    assert payload["stack_info"] == "stack proof"


def test_status_reports_configured_compiler_backends(hosted_portal, monkeypatch):
    portal, _ = hosted_portal
    for key in ("TYPESAFE_API_KEY", "OLLAMA_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(key, "fixture-only-test-marker")
    monkeypatch.setenv("MSX_ANTHROPIC_MODEL", "claude-test-model")
    status = portal.get("/api/status", headers=_headers()).json()
    assert status["judgment_backends"] == {
        "rules": True,
        "typesafe": True,
        "ollama": True,
        "anthropic": True,
    }


def test_sign_out_is_offered_only_when_the_proxy_names_its_sign_out(hosted_portal, monkeypatch):
    portal, _ = hosted_portal
    assert portal.get("/api/me", headers=_headers()).json()["sign_out_url"] is None
    monkeypatch.setenv("MSX_PROXY_SIGN_OUT_URL", "/oauth2/sign_out")
    assert portal.get("/api/me", headers=_headers()).json()["sign_out_url"] == "/oauth2/sign_out"
    monkeypatch.setenv("MSX_AUTH_PROVIDER", "other")
    assert portal.get("/api/me", headers=_headers()).json()["sign_out_url"] is None


@pytest.mark.parametrize(
    ("marker", "expected_host"),
    [
        (None, "127.0.0.1"),
        ("MSX_AUTH_PROVIDER", "0.0.0.0"),
    ],
)
def test_port_changes_bind_address_only_behind_a_sign_in_proxy(monkeypatch, marker, expected_host):
    import uvicorn
    from typer.testing import CliRunner

    from msx_agent.cli import app as cli_app

    monkeypatch.delenv("MSX_AUTH_PROVIDER", raising=False)
    monkeypatch.setenv("PORT", "18762")
    if marker:
        monkeypatch.setenv(marker, "proxy")
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append(kwargs))

    result = CliRunner().invoke(cli_app, ["serve"])

    assert result.exit_code == 0, result.output
    assert calls[0]["host"] == expected_host
    assert calls[0]["port"] == 18762


def test_every_version_msx_reports_is_its_installed_package_version(tmp_path):
    app = create_app(PortalStore(data_dir=tmp_path / "portal"))
    assert app.version == version("msx-agent")
    assert TestClient(app).get("/openapi.json").json()["info"]["version"] == version("msx-agent")


def test_serve_outlasts_the_edges_idle_connections_and_drains_inside_the_pods_grace(
    monkeypatch,
):
    import uvicorn

    from msx_agent import cli

    served = {}
    monkeypatch.setattr(uvicorn, "run", lambda *_args, **kwargs: served.update(kwargs))
    cli.serve(host="127.0.0.1", port=8700)
    # Traefik reuses an idle connection for up to 90 s; uvicorn must not close it first.
    assert served["timeout_keep_alive"] > 90
    # The web pod is killed 30 s after SIGTERM; requests get the starters' 25 s of it.
    assert served["timeout_graceful_shutdown"] <= 25


def test_shutdown_pauses_a_run_now_before_its_next_write_and_waits_for_it(tmp_path, monkeypatch):
    from msx_agent.portal.store import PortalStore
    from msx_agent.schedule import ScheduleService, ScheduleTimer

    stopped: list[bool] = []

    def run_until_told_to_stop(self, *, now=None, schedule_id=None):
        deadline = time.monotonic() + 5
        while not self.should_stop() and time.monotonic() < deadline:
            time.sleep(0.01)
        stopped.append(self.should_stop())
        return []

    monkeypatch.setattr(ScheduleService, "tick", run_until_told_to_stop)
    monkeypatch.setattr(ScheduleTimer, "start", lambda _self: None)
    app = create_app(PortalStore(data_dir=tmp_path / "portal"))
    with TestClient(app):
        app.state.schedule_timer.run_soon("schedule-1")
    # The lifespan's shutdown told the run to stop, and waited until it had.
    assert stopped == [True]
