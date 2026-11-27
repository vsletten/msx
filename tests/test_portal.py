"""Portal API: the web tier is a faithful adapter and cannot weaken the safety
contract — the lifecycle guards surface as HTTP status, never as a bypass."""

import getpass
import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from portal_jobs import finished_job, fleet_result

from msx_agent.gates import HardGate, load_default_policy, save_customer_policy
from msx_agent.judgment.typesafe import SystemOneResponse
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore


@pytest.fixture
def client(tmp_path):
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "portal" / "tenant_state.json",
    )
    store.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )
    return TestClient(create_app(store))


def test_health_and_scenarios(client, monkeypatch) -> None:
    monkeypatch.delenv("OLLAMA_API_KEY", raising=False)
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("MSX_ANTHROPIC_MODEL", "claude-test-model")
    health = client.get("/api/status").json()
    assert health["status"] == "ok"
    # availability = key presence only (never values); keyless backends 401 →
    # rules fallback, so the portal must say so up front.
    assert health["judgment_backends"] == {
        "rules": True,
        "typesafe": False,
        "ollama": False,
        "anthropic": True,
    }
    monkeypatch.setenv("TYPESAFE_API_KEY", "present-never-returned")
    available = client.get("/api/status").json()["judgment_backends"]
    assert available["typesafe"] is True
    assert "present-never-returned" not in str(available)
    found = client.get("/api/scenarios/users", params={"q": "user1"}).json()
    assert [u["upn"] for u in found["users"]] == ["user1@contoso.example"]
    # The CVEs on the tenant's devices are a job both CVE pickers follow.
    cves = finished_job(
        client, client.post("/api/scenarios/cves/jobs", json={}), "/api/scenarios/cves/jobs"
    )
    assert any(c["id"] == "CVE-2026-0001" for c in cves["result"]["cves"])


@pytest.mark.parametrize("typesafe_key", [None, "", "typesafe-test-secret"])
@pytest.mark.parametrize("ollama_key", [None, "", "ollama-test-secret"])
@pytest.mark.parametrize("anthropic_key", [None, "", "anthropic-test-secret"])
def test_status_reports_all_backend_availability(
    client, monkeypatch, typesafe_key, ollama_key, anthropic_key
) -> None:
    for name, value in (
        ("TYPESAFE_API_KEY", typesafe_key),
        ("OLLAMA_API_KEY", ollama_key),
        ("ANTHROPIC_API_KEY", anthropic_key),
    ):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    monkeypatch.setenv("MSX_ANTHROPIC_MODEL", "claude-test-model")

    response = client.get("/api/status")
    assert response.status_code == 200
    assert response.json()["judgment_backends"] == {
        "rules": True,
        "typesafe": bool(typesafe_key),
        "ollama": bool(ollama_key),
        "anthropic": bool(anthropic_key),
    }
    for value in (typesafe_key, ollama_key, anthropic_key):
        if value:
            assert value not in response.text
    assert "judgment_backends" not in client.get("/api/health").json()


def test_status_names_the_model_each_backend_is_configured_with(client, monkeypatch) -> None:
    for name in ("MSX_TYPESAFE_MODEL", "MSX_OLLAMA_MODEL", "MSX_ANTHROPIC_MODEL"):
        monkeypatch.delenv(name, raising=False)
    assert client.get("/api/status").json()["judgment_models"] == {
        "typesafe": "jev-1.13.0",
        "ollama": "glm-5.3-flash",
        "anthropic": None,
    }
    monkeypatch.setenv("MSX_OLLAMA_MODEL", "some-other-model")
    monkeypatch.setenv("MSX_TYPESAFE_MODEL", "jev-1.14.0")
    monkeypatch.setenv("MSX_ANTHROPIC_MODEL", "claude-test-model")
    models = client.get("/api/status").json()["judgment_models"]
    assert models["ollama"] == "some-other-model"
    assert models["typesafe"] == "jev-1.14.0"
    assert models["anthropic"] == "claude-test-model"


def test_anthropic_is_unavailable_until_a_model_is_named(client, monkeypatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.delenv("MSX_ANTHROPIC_MODEL", raising=False)
    assert client.get("/api/status").json()["judgment_backends"]["anthropic"] is False
    monkeypatch.setenv("MSX_ANTHROPIC_MODEL", "claude-test-model")
    assert client.get("/api/status").json()["judgment_backends"]["anthropic"] is True


def test_diagnose_returns_causal_verdict_read_only(client) -> None:
    latest = client.get("/api/diagnose/latest")
    assert latest.status_code == 200
    assert latest.json() is None
    resp = client.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert resp.status_code == 200
    body = resp.json()
    assert "Require compliant device for Microsoft 365" in body["verdict"]
    assert any(f["kind"] == "cause" for f in body["findings"])
    assert any(f["kind"] == "exonerated" for f in body["findings"])
    # every finding carries receipts with a Learn source
    for finding in body["findings"]:
        assert finding["receipts"]
        for receipt in finding["receipts"]:
            assert receipt["source"].startswith("https://learn.microsoft.com")
    latest = client.get("/api/diagnose/latest")
    assert latest.status_code == 200
    assert latest.json() == body


@pytest.mark.file_backend
def test_corrupt_latest_diagnosis_degrades_to_empty(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    store.latest_diagnosis_path.write_text("{partial")
    response = TestClient(create_app(store)).get("/api/diagnose/latest")
    assert response.status_code == 200
    assert response.json() is None


def test_wait_cve_creates_plan_with_no_steps(client) -> None:
    resp = client.post("/api/vra/plans", json={"cve_id": "CVE-2026-0002"})
    assert resp.status_code == 200
    plan = resp.json()
    assert plan["decision"] == "wait"
    assert plan["steps"] == []


def test_typesafe_plan_surfaces_typed_confidence_and_signals(tmp_path, monkeypatch) -> None:
    class FakeTypeSafe:
        model = "jev-1.13.0"

        def system_one(self, *, state, questions):
            return SystemOneResponse.model_validate(
                {
                    "model": self.model,
                    "answers": {
                        "action": {
                            "type": "choice",
                            "choice": "expedite",
                            "probabilities": {"expedite": 0.94, "wait": 0.06},
                            "confidence": 0.88,
                        },
                    },
                }
            )

    monkeypatch.setattr("msx_agent.portal.app.backend_from_name", lambda name: FakeTypeSafe())
    # A tenant policy with no hard gates leaves even the Critical CVE-2026-0001 to Jev.
    # Defender names its fixing KB, so the plan expedites the release that carries it.
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "portal" / "tenant_state.json",
    )
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    customer.hard_gates = []
    save_customer_policy(customer, store.state_path, backend=store.backend)
    client = TestClient(create_app(store))
    response = client.post(
        "/api/vra/plans",
        json={
            "cve_id": "CVE-2026-0001",
            "days_until_forced_reboot": 1,
            "judgment": "typesafe",
        },
    )
    assert response.status_code == 200
    plan = response.json()
    assert plan["judgment_source"] == "jev:jev-1.13.0"
    assert plan["confidence"] == 0.88
    assert "decision_gate=action" in plan["rationale"]
    assert plan["policy_hash"]
    summary = client.get("/api/plans").json()[0]
    assert summary["policy_hash"] == plan["policy_hash"]
    assert summary["gate_summary"]["disposition"] in {"approve_each", "confirm", "act"}
    assert "action" in summary["gate_summary"]["fired_judgment_gates"]


class _FakeReplayTypeSafe:
    model = "jev-portal-test"

    def system_one(self, *, state, questions):
        severity = state.get("vulnerability", {}).get("severity")
        expedite = severity in {"Critical", "High"}
        answers = {}
        for gate_id, question in questions.items():
            if question["type"] == "choice":
                choice = "expedite" if expedite else "wait"
                answers[gate_id] = {
                    "type": "choice",
                    "choice": choice,
                    "probabilities": {
                        "expedite": 0.95 if expedite else 0.05,
                        "wait": 0.05 if expedite else 0.95,
                    },
                    "confidence": 0.95,
                }
            else:
                answers[gate_id] = {"type": "noul", "noul": 0.9 if expedite else 0.1}
        return SystemOneResponse.model_validate({"model": self.model, "answers": answers})


class _FakeCompiler:
    name = "fake/portal-compiler"

    def __init__(self, *, invalid: bool = False):
        self.invalid = invalid

    def complete(self, system, user):
        path = "devices.missing" if self.invalid else "devices.count"
        return json.dumps(
            {
                "hard_gates": [
                    {
                        "id": "ring-cap",
                        "field": path,
                        "op": "gt",
                        "value": 50,
                        "effect": "force_wait",
                        "message": "Use the regular ring.",
                        "source_clause": "Never expedite more than 50 devices in one ring.",
                    }
                ],
                "judgments": [
                    {
                        "id": "customer-facing",
                        "primitive": "noul",
                        "instructions": "Do the names identify customer-facing systems?",
                        "criteria": {"true": "Yes", "false": "No"},
                        "state_paths": ["devices.names"],
                        "source_clause": "Customer-facing systems require review.",
                    }
                ],
                "composition": {"kind": "all_of", "threshold": 0.5},
            }
        )


def test_gates_get_returns_effective_default_and_readable_lines(client) -> None:
    response = client.get("/api/gates/vuln-remediation")
    assert response.status_code == 200
    body = response.json()
    assert body["origin"] == "default"
    assert body["policy"]["status"] == "active"
    assert body["policy_hash"] == body["policy"]["policy_hash"]
    assert body["provenance"] == body["policy"]["provenance"]
    assert body["empty_state"] == "Package default active — no customer policy."
    assert "Direct decision gate 'action'" in body["decision_mode"]
    assert len(body["gate_lines"]) == (
        len(body["policy"]["hard_gates"]) + len(body["policy"]["judgments"])
    )
    assert all("line" in gate and gate["line"] for gate in body["gate_lines"])


def test_gates_get_says_the_packaged_thresholds_are_uncalibrated(client) -> None:
    # Issue #83: the packaged act and confirm values stay until there's outcome data,
    # and the server says so beside them.
    body = client.get("/api/gates/vuln-remediation").json()
    assert body["policy"]["thresholds"] == {"act": 0.9, "confirm": 0.75}
    assert body["thresholds_basis"] == (
        "uncalibrated: packaged with msx, which has no outcome data yet to set them from"
    )


def test_gates_get_prefers_active_customer_policy(tmp_path) -> None:
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "portal" / "tenant_state.json",
    )
    source = (
        Path(__file__).parents[1] / "docs" / "examples" / "gates" / "vuln-remediation-strict.json"
    )
    store.backend.docs.put("gate_policies", "vuln-remediation", json.loads(source.read_text()))

    body = TestClient(create_app(store)).get("/api/gates/vuln-remediation").json()
    assert body["origin"] == "customer"
    assert body["version"] == 2
    assert body["empty_state"] is None
    assert body["thresholds_basis"] == "set by the reviewer at signing"
    assert any(gate["id"] == "broad-tenant-change-window" for gate in body["gate_lines"])
    assert "weighted composition controls outcome" in body["decision_mode"]


def test_portal_plan_executes_policy_from_same_explicit_state_path_as_gates(tmp_path) -> None:
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "tenant" / "tenant_state.json",
    )
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    customer.hard_gates = [
        HardGate(
            id="portal-critical-wait",
            field="vulnerability.severity",
            op="eq",
            value="Critical",
            effect="force_wait",
            message="portal tenant policy requires wait",
        )
    ]
    save_customer_policy(customer, store.state_path, backend=store.backend)
    portal = TestClient(create_app(store))

    shown = portal.get("/api/gates/vuln-remediation")
    planned = portal.post(
        "/api/vra/plans",
        json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1, "judgment": "rules"},
    )

    assert shown.status_code == 200
    assert planned.status_code == 200
    assert shown.json()["policy_hash"] == customer.policy_hash
    assert planned.json()["policy_hash"] == shown.json()["policy_hash"]
    assert planned.json()["decision"] == "wait"
    assert planned.json()["gate_results"]["fired_gate_ids"] == ["portal-critical-wait"]


def test_gates_replay_returns_structured_rows_and_table_without_exposing_key(
    client, monkeypatch
) -> None:
    monkeypatch.setenv("TYPESAFE_API_KEY", "portal-test-key-never-returned")
    monkeypatch.setattr(
        "msx_agent.portal.app.backend_from_name", lambda name: _FakeReplayTypeSafe()
    )

    response = client.post("/api/gates/vuln-remediation/replay", json={})
    job = finished_job(client, response)
    assert job["status"] == "done", job
    assert job["kind"] == "replay"
    body = job["result"]
    assert [row["cve"] for row in body["rows"]] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert body["exposed_cves"] == 2
    assert body["coverage_note"] is None
    assert body["policy_hash"]
    assert "diff vs active" in body["table"]
    assert "portal-test-key-never-returned" not in response.text
    assert "portal-test-key-never-returned" not in json.dumps(job)


def test_gates_replay_requires_typesafe_key(client, monkeypatch) -> None:
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    response = client.post("/api/gates/vuln-remediation/replay", json={})
    assert response.status_code == 409
    assert response.json()["detail"] == "TYPESAFE_API_KEY is not set"


def test_portal_compiles_replays_and_signs_a_named_policy_draft(tmp_path, monkeypatch) -> None:
    from msx_agent.persistence.file import FileBackend

    obstruction = tmp_path / "not-a-directory"
    obstruction.write_text("no direct draft file access")
    store = PortalStore(
        data_dir=obstruction / "portal",
        state_path=obstruction / "state.json",
        backend=FileBackend(tmp_path / "actual", tmp_path / "actual" / "state.json"),
    )
    portal = TestClient(create_app(store))
    monkeypatch.setenv("OLLAMA_API_KEY", "compile-key-never-returned")
    monkeypatch.setenv("TYPESAFE_API_KEY", "replay-key-never-returned")
    compiler = _FakeCompiler()
    replay = _FakeReplayTypeSafe()
    monkeypatch.setattr(
        "msx_agent.portal.app.compiler_backend_from_name",
        lambda name: compiler,
    )
    monkeypatch.setattr(
        "msx_agent.portal.app.backend_from_name",
        lambda name: replay,
    )
    prose = (
        "Never expedite more than 50 devices in one ring. Customer-facing systems require review."
    )

    started = portal.post(
        "/api/gates/vuln-remediation/compile",
        json={"prose": prose, "backend": "ollama"},
    )
    job = finished_job(portal, started)

    assert job["status"] == "done", job
    draft = job["result"]
    compiled = started
    assert draft["draft"]["status"] == "draft"
    assert "draft_path" not in draft
    assert store.backend.docs.get("gate_drafts", draft["draft_id"]) is not None
    assert {gate["source_clause"] for gate in draft["gate_lines"]} == {
        "Never expedite more than 50 devices in one ring.",
        "Customer-facing systems require review.",
    }
    assert draft["replay_rows"]
    assert portal.get("/api/gates/vuln-remediation").json()["origin"] == "default"
    assert "compile-key-never-returned" not in compiled.text + json.dumps(job)
    assert "replay-key-never-returned" not in compiled.text + json.dumps(job)
    assert draft["draft"]["thresholds"] is None
    assert draft["replay_exposed_cves"] == 2

    refused_path = portal.post(
        "/api/gates/sign",
        json={"draft_id": store.backend.docs.reference("gate_drafts", draft["draft_id"])},
    )
    assert refused_path.status_code == 422

    unset = portal.post("/api/gates/sign", json={"draft_id": draft["draft_id"]})
    assert unset.status_code == 409
    assert "set the act and confirm thresholds" in unset.json()["detail"]

    signed = portal.post(
        "/api/gates/sign",
        json={
            "draft_id": draft["draft_id"],
            "by": "Ada Admin",
            "thresholds": {"act": 0.95, "confirm": 0.7},
        },
    )
    assert signed.status_code == 200, signed.text
    body = signed.json()
    assert body["policy"]["status"] == "active"
    assert body["policy"]["thresholds"] == {"act": 0.95, "confirm": 0.7}
    assert body["policy"]["provenance"]["reviewed_by"] == getpass.getuser()
    assert body["policy"]["provenance"]["reviewed_at"]
    assert store.backend.docs.list("gate_history")
    active = portal.get("/api/gates/vuln-remediation").json()
    assert active["origin"] == "customer"
    assert active["policy_hash"] == body["policy"]["policy_hash"]


def test_portal_compiler_lists_validator_errors(client, monkeypatch) -> None:
    monkeypatch.setenv("OLLAMA_API_KEY", "present")
    monkeypatch.setenv("TYPESAFE_API_KEY", "present")
    invalid = _FakeCompiler(invalid=True)
    monkeypatch.setattr(
        "msx_agent.portal.app.compiler_backend_from_name",
        lambda name: invalid,
    )
    monkeypatch.setattr(
        "msx_agent.portal.app.backend_from_name",
        lambda name: _FakeReplayTypeSafe(),
    )
    response = client.post(
        "/api/gates/vuln-remediation/compile",
        json={
            "prose": (
                "Never expedite more than 50 devices in one ring. "
                "Customer-facing systems require review."
            ),
            "backend": "ollama",
        },
    )
    job = finished_job(client, response)
    assert job["status"] == "failed"
    assert job["error_status"] == 422
    assert "ring-cap" in job["error"]
    assert "unknown evidence path" in job["error"]


def test_gates_lists_scenarios_with_a_policy(client) -> None:
    response = client.get("/api/gates")
    assert response.status_code == 200
    assert response.json() == {
        "scenarios": [{"id": "vuln-remediation", "label": "Vulnerability remediation"}]
    }


def test_compile_names_its_compiler_explicitly(client, monkeypatch) -> None:
    monkeypatch.setenv("OLLAMA_API_KEY", "present")
    monkeypatch.setenv("TYPESAFE_API_KEY", "present")
    response = client.post(
        "/api/gates/vuln-remediation/compile", json={"prose": "Expedite critical CVEs."}
    )
    assert response.status_code == 422
    assert "backend" in response.text


def test_a_gate_job_is_visible_only_to_whoever_started_it(tmp_path) -> None:
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "portal" / "tenant_state.json",
    )
    portal = TestClient(create_app(store))
    me = portal.get("/api/me").json()["id"]
    now = datetime.now(UTC).isoformat()
    job = {
        "job_id": "job-1",
        "kind": "compile",
        "scenario_id": "vuln-remediation",
        "status": "running",
        "started_by": me,
        "started_at": now,
        "heartbeat_at": now,
    }
    store.backend.docs.put("gate_jobs", "job-1", job)
    store.backend.docs.put("gate_jobs", "job-2", job | {"job_id": "job-2", "started_by": "other"})

    mine = portal.get("/api/gates/jobs/job-1")
    assert mine.status_code == 200
    assert "started_by" not in mine.json() and "heartbeat_at" not in mine.json()
    assert portal.get("/api/gates/jobs/job-2").status_code == 404
    assert portal.get("/api/gates/jobs/unknown").status_code == 404


@pytest.mark.parametrize("heartbeat", ["fresh", "stale"])
def test_a_running_job_reads_by_its_heartbeat_from_any_process(tmp_path, heartbeat) -> None:
    # The job's thread is not in this process: only its heartbeat says whether it lives,
    # as it would for a poll that lands on another web replica mid-release.
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "portal" / "tenant_state.json",
    )
    portal = TestClient(create_app(store))
    me = portal.get("/api/me").json()["id"]
    lease = store.schedules().lease_seconds
    beat = datetime.now(UTC) - (
        timedelta(seconds=1) if heartbeat == "fresh" else timedelta(seconds=lease + 1)
    )
    store.backend.docs.put(
        "gate_jobs",
        "job-1",
        {
            "job_id": "job-1",
            "kind": "replay",
            "scenario_id": "vuln-remediation",
            "status": "running",
            "started_by": me,
            "started_at": (beat - timedelta(seconds=5)).isoformat(),
            "heartbeat_at": beat.isoformat(),
        },
    )

    job = portal.get("/api/gates/jobs/job-1").json()

    if heartbeat == "fresh":
        assert job["status"] == "running"
        assert job["error"] is None
    else:
        assert job["status"] == "failed"
        assert job["error_status"] == 409
        assert "stopped working on this replay: no heartbeat" in job["error"]


def test_full_lifecycle_over_http(client) -> None:
    created = client.post(
        "/api/vra/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    plan_id = created["plan_id"]
    assert created["decision"] == "expedite"
    assert created["status"] == "dry_run"
    # dry-run rendered payloads without writing
    assert created["steps"][0]["dry_run"]["planned_writes"][0]["payload"]["securityEnabled"] is True

    # execute before approve is refused with 409, not silently allowed
    early = client.post(f"/api/vra/plans/{plan_id}/execute", json={})
    assert early.status_code == 409

    approved = client.post(f"/api/vra/plans/{plan_id}/approve", json={"by": "alex"}).json()
    assert approved["status"] == "approved"
    assert approved["approved_by"] == getpass.getuser()

    executed = client.post(f"/api/vra/plans/{plan_id}/execute", json={}).json()
    assert executed["status"] == "executed"

    verified = client.post(f"/api/vra/plans/{plan_id}/verify", json={}).json()
    assert verified["status"] == "verified"
    assert all(check["passed"] for check in verified["verification"])
    assert len(verified["verification"]) == 3


def test_reject_closes_the_plan_and_blocks_further_transitions(client) -> None:
    created = client.post(
        "/api/vra/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    plan_id = created["plan_id"]

    rejected = client.post(
        f"/api/vra/plans/{plan_id}/reject",
        json={"by": "alex", "reason": "wrong maintenance window"},
    ).json()
    assert rejected["status"] == "rejected"
    assert any("wrong maintenance window" in (t.get("note") or "") for t in rejected["transitions"])

    # rejected is terminal: approve and execute are both refused
    re_approve = client.post(f"/api/vra/plans/{plan_id}/approve", json={"by": "alex"})
    assert re_approve.status_code == 409
    assert client.post(f"/api/vra/plans/{plan_id}/execute", json={}).status_code == 409


def test_reject_after_execution_is_refused(client) -> None:
    created = client.post(
        "/api/vra/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    plan_id = created["plan_id"]
    client.post(f"/api/vra/plans/{plan_id}/approve", json={"by": "alex"})
    client.post(f"/api/vra/plans/{plan_id}/execute", json={})
    resp = client.post(
        f"/api/vra/plans/{plan_id}/reject", json={"by": "alex", "reason": "too late"}
    )
    assert resp.status_code == 409


def test_a_vulnerability_plan_refuses_every_standing_grant(client) -> None:
    created = client.post(
        "/api/vra/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    assert created["grantable"] is False
    for autonomy in ("approve_class", "notify_window"):
        refused = client.post(
            f"/api/vra/plans/{created['plan_id']}/approve",
            json={"by": "alex", "autonomy": autonomy},
        )
        assert refused.status_code == 409
        assert refused.json()["detail"] == "vuln-remediation plans require approve-each"
    plan = client.get(f"/api/vra/plans/{created['plan_id']}").json()
    assert plan["status"] == "dry_run"


def test_a_standing_grant_needs_a_microsoft_sign_in(client) -> None:
    created = client.post(
        "/api/remediation-dispatch/plans",
        json={
            "symptom": "Win32 app install is stuck in Company Portal",
            "pack_id": "win32-grs-reset",
            "device_id": "705c034c-034c-705c-4c03-5c704c035c70",
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        },
    )
    assert created.status_code == 200, created.text
    approved = client.post(
        f"/api/plans/{created.json()['plan_id']}/approve",
        json={"by": "alex", "autonomy": "approve_class"},
    )
    # A standing class grant acts tenant-wide: it needs a Microsoft sign-in with an
    # MSX app role, which a laptop actor without one does not have.
    assert approved.status_code == 403
    assert "Sign in to Microsoft" in approved.json()["detail"]
    plan = client.get(f"/api/plans/{created.json()['plan_id']}").json()
    assert plan["status"] == "dry_run"


def test_a_dispatch_plan_names_the_packs_it_could_have_used(client) -> None:
    """pack_id is checked against the server's own pack list, whatever its length."""
    from msx_agent.verbs.remediation import FIX_PACKS

    for pack_id in ("win32-grs-rest", "x" * 101):
        refused = client.post(
            "/api/remediation-dispatch/plans",
            json={
                "symptom": "Win32 app install is stuck in Company Portal",
                "pack_id": pack_id,
                "device_id": "705c034c-034c-705c-4c03-5c704c035c70",
            },
        )
        assert refused.status_code == 422, refused.text
        message = refused.json()["detail"][0]["msg"]
        assert all(known in message for known in FIX_PACKS), message


def test_unknown_plan_is_404(client) -> None:
    assert client.get("/api/vra/plans/nope").status_code == 404
    assert client.post("/api/vra/plans/nope/execute", json={}).status_code == 404


def test_provisioning_events_table(client) -> None:
    """The Provision picker is the fleet's real Autopilot state, not a curated list."""
    events = client.get("/api/provisioning/events").json()
    assert len(events) >= 3
    by_device = {e["device"]: e for e in events}
    assert by_device["DEVICE-01"]["deployment_state"] == "failure"
    assert by_device["DEVICE-01"]["failure_details"]
    assert by_device["DEVICE-03"]["deployment_state"] == "success"
    assert by_device["DEVICE-03"]["failure_details"] is None
    ats = [e["event_at"] for e in events]
    assert ats == sorted(ats, reverse=True), "newest first"
    ids = [e["id"] for e in events]
    assert len(set(ids)) == len(ids), "event ids are per-event unique (React keys)"


def test_provisioning_diagnose_returns_causal_verdict_read_only(client) -> None:
    resp = client.post("/api/provisioning/diagnose", json={"device": "DEVICE-01"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["findings"], "failed deployment must yield findings"
    assert any(f["kind"] == "cause" for f in body["findings"])
    for finding in body["findings"]:
        for receipt in finding["receipts"]:
            assert receipt["source"].startswith("https://learn.microsoft.com")


def test_expiry_brief_carries_runway_and_both_notify_shapes(client) -> None:
    resp = client.get("/api/expiry/brief", params={"within_days": 30, "as_of": "2026-07-01"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["as_of"] == "2026-07-01"
    assert body["items"], "fixtures define apns/vpp/dep items"
    assert {item["kind"] for item in body["items"]} == {"apns", "vpp", "dep"}
    for item in body["items"]:
        assert item["severity"] in {"critical", "ok"}
        assert item["receipt"]["source"].startswith("https://learn.microsoft.com")
    # the payload carries both cadences so the UI can switch without a refetch
    assert body["notify"]["per_event"]
    assert body["notify"]["digest"]


def test_expiry_brief_rejects_bad_params(client) -> None:
    assert client.get("/api/expiry/brief", params={"as_of": "not-a-date"}).status_code == 400
    assert client.get("/api/expiry/brief", params={"within_days": -1}).status_code == 400


def test_fleet_briefs_run_as_jobs_and_render_both_cadences(client) -> None:
    brief = fleet_result(
        client,
        client.post("/api/fleet/runs", params={"mode": "posture"}, json={"notify": "per_event"}),
    )
    assert brief["findings"], "the tenant's posture yields findings"
    assert brief["notify"] == "per_event"
    for finding in brief["findings"]:
        assert finding["receipts"]

    fleet_result(client, client.post("/api/fleet/snapshot", json={}))
    changes = fleet_result(
        client,
        client.post("/api/fleet/runs", params={"mode": "changes"}, json={"notify": "digest"}),
    )
    assert set(changes) >= {"headline", "new_findings", "resolved_findings", "notifications"}
    assert changes["notifications"], "digest mode still renders one summary line"


def test_a_fleet_brief_slower_than_a_request_still_finishes(client, monkeypatch) -> None:
    """Live on the pilot tenant (2026-10-16): the posture brief was still reading 30 days of
    Conditional Access failures when its request's 60 s ran out, and answered 504. The
    brief runs as a job, so a sign-in read that outlasts the request still completes."""
    import msx_agent.portal.app as portal_app
    from msx_agent.deadline import current_deadline, time_left
    from msx_agent.graph.live import GraphDeadlineExceeded
    from msx_agent.store import TenantStore

    request_s = 0.05
    monkeypatch.setattr(portal_app, "EDGE_REQUEST_TIMEOUT_S", request_s)
    tenant = TenantStore.client

    class SlowSignIns:
        """The tenant, but its sign-in log answers after the request's time is up."""

        def __init__(self, inner):
            self.inner = inner

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def get(self, url, purpose=""):
            if "/auditLogs/signIns" in url:
                time.sleep(request_s * 2)
                left = time_left()
                if left is not None and left <= 0:  # as graph.live refuses a late answer
                    raise GraphDeadlineExceeded(
                        "GET",
                        "/beta/auditLogs/signIns",
                        None,
                        None,
                        current_deadline(),
                        "Microsoft hadn't finished answering",
                    )
            return self.inner.get(url, purpose)

    monkeypatch.setattr(
        TenantStore,
        "client",
        lambda self, *, writes=False: SlowSignIns(tenant(self, writes=writes)),
    )

    started = client.post("/api/fleet/runs", params={"mode": "posture"}, json={"notify": "digest"})

    brief = fleet_result(client, started)
    assert brief["findings"]
    assert brief["notifications_recorded"] == 1


def test_a_fleet_job_is_read_only_by_whoever_started_it_and_only_as_a_fleet_job(
    tmp_path,
) -> None:
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "portal" / "tenant_state.json",
    )
    portal = TestClient(create_app(store))
    me = portal.get("/api/me").json()["id"]
    now = datetime.now(UTC).isoformat()
    job = {
        "job_id": "job-1",
        "kind": "fleet-posture",
        "scenario_id": "fleet-posture-brief",
        "status": "running",
        "started_by": me,
        "started_at": now,
        "heartbeat_at": now,
    }
    store.backend.docs.put("gate_jobs", "job-1", job)
    store.backend.docs.put("gate_jobs", "job-2", job | {"job_id": "job-2", "started_by": "other"})
    store.backend.docs.put(
        "gate_jobs", "job-3", job | {"job_id": "job-3", "kind": "replay", "scenario_id": "x"}
    )

    assert portal.get("/api/fleet/jobs/job-1").status_code == 200
    assert portal.get("/api/fleet/jobs/job-2").status_code == 404
    # Each page reads only its own kind of job.
    assert portal.get("/api/fleet/jobs/job-3").status_code == 404
    assert portal.get("/api/gates/jobs/job-1").status_code == 404
    assert portal.get("/api/gates/jobs/job-3").status_code == 200


def test_every_live_scenario_has_a_portal_flow() -> None:
    """Iron rule 5: a scenario may not be `live` without a customer-facing flow.

    React maps catalog ids to views in catalogActions; a live id missing there
    renders the catalog card without a route — the dishonesty this test prevents.
    """
    from pathlib import Path

    from msx_agent.catalog import CATALOG

    catalog_view = (
        Path(__file__).parents[1] / "frontend" / "src" / "views" / "CatalogView.tsx"
    ).read_text()
    actions_block = catalog_view.split("export const catalogActions", 1)[1].split("};", 1)[0]
    for scenario in CATALOG:
        if scenario.status == "live":
            assert f'"{scenario.id}"' in actions_block, (
                f"live scenario {scenario.id!r} has no portal flow in CATALOG_ACTIONS"
            )


def test_fleet_snapshot_reconciliation_loop(client) -> None:
    """Save a baseline, then the change brief reconciles against it."""
    # before any save there is no baseline to reconcile against: refused at once
    none = client.post("/api/fleet/runs", params={"mode": "changes"}, json={})
    assert none.status_code == 409
    assert "save a snapshot first" in none.json()["detail"]
    assert client.get("/api/fleet/baseline").json()["baseline"] == "none"

    saved = fleet_result(client, client.post("/api/fleet/snapshot", json={}))
    assert saved["findings"] > 0 and saved["saved_at"]

    # against the just-saved baseline the tenant is unchanged: zero net change
    mine = fleet_result(client, client.post("/api/fleet/runs", params={"mode": "changes"}, json={}))
    assert mine["baseline"] == "saved"
    assert mine["baseline_saved_at"] == saved["saved_at"]
    assert mine["new_findings"] == [] and mine["resolved_findings"] == []

    # the baseline endpoint reports the same truth the UI hint shows on load
    status = client.get("/api/fleet/baseline").json()
    assert status["baseline"] == "saved"
    assert status["baseline_saved_at"] == saved["saved_at"]
    assert status["findings"] == saved["findings"]


def test_fleet_run_records_notifications(client) -> None:
    assert client.get("/api/notifications/outbox").json() == []
    run = fleet_result(
        client,
        client.post("/api/fleet/runs", params={"mode": "posture"}, json={"notify": "per_event"}),
    )
    assert run["notifications_recorded"] == len(run["notifications"]) > 1
    outbox = client.get("/api/notifications/outbox").json()
    assert len(outbox) == run["notifications_recorded"]
    assert any("critical" in entry["event"].lower() for entry in outbox)

    no_baseline = client.post(
        "/api/fleet/runs", params={"mode": "changes"}, json={"notify": "digest"}
    )
    assert no_baseline.status_code == 409
    fleet_result(client, client.post("/api/fleet/snapshot", json={}))
    changes = fleet_result(
        client,
        client.post("/api/fleet/runs", params={"mode": "changes"}, json={"notify": "digest"}),
    )
    assert changes["baseline"] == "saved"
    assert changes["notifications_recorded"] == 1  # digest = one summary line
    assert client.post("/api/fleet/runs", params={"mode": "bogus"}, json={}).status_code == 400


def test_watchdog_run_records_and_scrubs_time(client) -> None:
    run = client.post(
        "/api/watchdog/runs", json={"within_days": 30, "as_of": "2026-07-01", "notify": "digest"}
    ).json()
    assert run["as_of"] == "2026-07-01"
    assert run["notify_mode"] == "digest"
    assert run["notifications_recorded"] >= 1
    assert len(client.get("/api/notifications/outbox").json()) == run["notifications_recorded"]

    # the runway is a function of the run date: a year out, nothing is healthy
    later = client.post(
        "/api/watchdog/runs", json={"within_days": 30, "as_of": "2027-06-30"}
    ).json()
    sev_now = {i["name"]: i["severity"] for i in run["items"]}
    sev_later = {i["name"]: i["severity"] for i in later["items"]}
    assert sev_now != sev_later, "moving as_of must recompute severities"
    assert all(s == "critical" for s in sev_later.values())

    assert client.post("/api/watchdog/runs", json={"as_of": "junk"}).status_code == 400
    assert client.post("/api/watchdog/runs", json={"within_days": -2}).status_code == 400


def test_watchdog_default_runway_comes_from_the_server_with_its_reason(client) -> None:
    defaults = client.get("/api/watchdog/defaults")
    assert defaults.status_code == 200
    body = defaults.json()
    assert body["within_days"] == 7
    assert "within seven days" in body["reason"]
    assert body["source"].startswith("https://learn.microsoft.com/intune/")

    # A run that names no runway uses that one, and says so in the brief.
    run = client.post("/api/watchdog/runs", json={"as_of": "2026-07-01"}).json()
    assert run["within_days"] == 7
    assert run["default_window"] == body
    assert (
        client.get("/api/expiry/brief", params={"as_of": "2026-07-01"}).json()["within_days"] == 7
    )


def test_patch_exposure_options_run_and_history(client) -> None:
    options = client.get("/api/patch-exposure/options").json()
    assert options["recommendations"], "recommendation picker comes from the tenant"

    first = client.post(
        "/api/patch-exposure/run",
        json={"target": "CVE-2026-0001", "kind": "cve", "notify": "digest"},
    ).json()
    assert first["target_id"] == "CVE-2026-0001"
    assert first["target_kind"] == "cve"
    assert first["urgency"]["level"] == "ACT NOW"
    assert first["notifications_recorded"] == len(first["notifications"])

    second = client.post(
        "/api/patch-exposure/run",
        json={"target": "CVE-2026-0001", "kind": "cve", "notify": "per_event"},
    ).json()
    assert second["target_id"] == "CVE-2026-0001"
    assert second["delta"] is not None
    assert second["delta"]["prior_run_id"] == first["run_id"]
    # nothing changed between the runs, so per-event mode has nothing to send
    assert second["notifications"] == []
    assert second["notifications_recorded"] == 0

    history = client.get("/api/patch-exposure/history").json()
    assert history[0]["run_id"] == second["run_id"]
    assert len(history) >= 2
    assert (
        client.get(f"/api/patch-exposure/history/{first['run_id']}").json()["run_id"]
        == first["run_id"]
    )
    assert client.get("/api/patch-exposure/history/nope").status_code == 404

    outbox = client.get("/api/notifications/outbox").json()
    assert outbox
    assert any(entry["scenario"] == "patch-exposure" for entry in outbox)


def test_patch_exposure_runs_aliases_round_trip_and_pagination(client) -> None:
    first = client.post(
        "/api/patch-exposure/run",
        json={"target": "CVE-2026-0002", "kind": "cve", "notify": "digest"},
    ).json()
    second = client.post(
        "/api/patch-exposure/runs",
        json={"target": "CVE-2026-0002", "kind": "cve", "notify": "per_event"},
    ).json()

    assert first["run_id"] != second["run_id"]
    assert second["delta"] is not None
    assert second["delta"]["prior_run_id"] == first["run_id"]

    history = client.get("/api/patch-exposure/history").json()
    runs_alias = client.get("/api/patch-exposure/runs").json()
    assert history == runs_alias
    assert runs_alias[0]["run_id"] == second["run_id"]

    old_detail = client.get(f"/api/patch-exposure/history/{second['run_id']}").json()
    new_detail = client.get(f"/api/patch-exposure/runs/{second['run_id']}").json()
    assert old_detail == new_detail == second


def test_served_patch_intelligence_surface_is_in_portal_contract() -> None:
    root = Path(__file__).parents[1] / "frontend" / "src"
    app_source = (root / "App.tsx").read_text()
    api_source = (root / "api.ts").read_text()
    view_source = (root / "views" / "PatchExposureView.tsx").read_text()

    assert 'case "patch-intelligence"' in app_source
    assert "PatchExposureView" in app_source
    assert "/api/patch-exposure/options" in api_source
    # Its CVE targets are the tenant's CVE list job, which the Remediate page follows too.
    assert "/api/scenarios/cves/jobs" in api_source
    assert "cveList={cveList}" in app_source
    assert "/api/patch-exposure/runs" in api_source
    assert "Run patch exposure brief" in view_source


def test_served_gates_surface_and_plan_card_hooks_are_in_portal_contract() -> None:
    root = Path(__file__).parents[1] / "frontend" / "src"
    app_source = (root / "App.tsx").read_text()
    api_source = (root / "api.ts").read_text()
    gates_source = (root / "views" / "GatesView.tsx").read_text()
    plan_source = (root / "views" / "PlanRecordView.tsx").read_text()

    assert 'case "gates"' in app_source
    assert "/api/gates/" in api_source
    assert "Replay the tenant's CVEs" in gates_source
    assert "Compile an unsigned customer draft" in gates_source
    assert "GatesPanel" in plan_source
    assert "policyHash" in plan_source


def test_reject_needs_a_reason_of_any_length(client) -> None:
    created = client.post(
        "/api/vra/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    pid = created["plan_id"]
    assert (
        client.post(f"/api/vra/plans/{pid}/reject", json={"by": "alex", "reason": ""}).status_code
        == 422
    )
    # The plan record keeps the whole reason; no length was ever chosen for it.
    rejected = client.post(f"/api/vra/plans/{pid}/reject", json={"reason": "x" * 2001})
    assert rejected.status_code == 200, rejected.text


def test_a_wait_past_the_edge_timeout_is_a_504_that_names_the_wait_and_the_edge(
    client, monkeypatch
) -> None:
    import httpx
    from fake_graph import token_provider

    from msx_agent.graph.live import LiveGraphClient
    from msx_agent.store import TenantStore

    def throttled(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            headers={"Retry-After": "120"},
            json={"error": {"code": "TooManyRequests", "message": "slow down"}},
        )

    live = LiveGraphClient(
        token_provider, transport=httpx.MockTransport(throttled), sleep=lambda _s: None
    )
    monkeypatch.setattr(TenantStore, "client", lambda self, *, writes=False: live)

    response = client.post("/api/diagnose", json={"upn": "user1@contoso.example"})

    assert response.status_code == 504
    detail = response.json()["detail"]
    assert "Microsoft answered 429 and asked us to wait 120 s" in detail
    assert "(60 s: the sign-in proxy cancels an HTTP/1.1 request 60 s after it arrives)" in detail
    assert "user1" not in detail


def test_a_graph_read_with_no_answer_is_a_504_not_a_500(client, monkeypatch) -> None:
    import httpx

    from msx_agent.store import TenantStore

    class Silent:
        """The sign-in log never answers; everything before it does."""

        def get(self, url, purpose=""):
            if "/auditLogs/signIns" not in url:
                return {"id": "26be570a-ae82-4189-b4e2-a37c6808512d", "value": []}
            raise httpx.ReadTimeout("no answer", request=httpx.Request("GET", url))

    monkeypatch.setattr(TenantStore, "client", lambda self, *, writes=False: Silent())
    response = client.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert response.status_code == 504
    assert response.json()["detail"] == (
        "Microsoft didn't answer in time (GET /beta/auditLogs/signIns: ReadTimeout). Try again."
    )
    assert "user1" not in response.json()["detail"]  # never the query's values
