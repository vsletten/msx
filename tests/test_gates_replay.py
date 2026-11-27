"""Replay over the tenant's exposed CVEs and the raw TypeSafe response cache."""

from __future__ import annotations

import importlib

import pytest

from msx_agent.gates import HardGate, load_default_policy, replay
from msx_agent.judgment.typesafe import SystemOneResponse
from msx_agent.persistence.file import backend_for_state

# The package re-exports the replay function under the module's own name.
replay_module = importlib.import_module("msx_agent.gates.replay")


class RuleAnswerClient:
    """Answers the packaged default's one question: is the exposure broad? Never here."""

    model = "jev-replay-test"

    def __init__(self) -> None:
        self.calls = 0

    def system_one(self, *, state, questions):
        self.calls += 1
        assert list(questions) == ["action"]
        return SystemOneResponse.model_validate(
            {
                "model": self.model,
                "answers": {
                    "action": {
                        "type": "choice",
                        "choice": "wait",
                        "probabilities": {"expedite": 0.05, "wait": 0.95},
                        "confidence": 0.9,
                    },
                },
            }
        )


def test_replay_covers_the_tenants_exposed_cves_and_cache_hit_avoids_client(
    client, tmp_path
) -> None:
    policy = load_default_policy("vuln-remediation")
    judge = RuleAnswerClient()
    state = tmp_path / "tenant_state.json"

    first = replay(
        policy,
        judge,
        tenant=client,
        state_path=state,
        active_policy=policy,
    )
    first_call_count = judge.calls
    second = replay(
        policy,
        judge,
        tenant=client,
        state_path=state,
        active_policy=policy,
    )

    # Worst first: exposed_cves ranks the Critical finding ahead of the Medium one.
    assert [row.cve for row in first.rows] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert [row.outcome for row in first.rows] == ["expedite", "wait"]
    assert {row.diff for row in first.rows} == {"same"}
    assert first.table == second.table
    # The Critical CVE is decided by hard gates; only the Medium one asks Jev.
    assert judge.calls == first_call_count == 1
    assert len(backend_for_state(state).docs.list("replay")) == 1


def test_replay_diff_names_outcome_changed_by_hard_gate(client, tmp_path) -> None:
    active = load_default_policy("vuln-remediation")
    candidate = active.model_copy(deep=True)
    candidate.hard_gates.append(
        HardGate(
            id="critical-wait",
            field="vulnerability.severity",
            op="eq",
            value="Critical",
            effect="force_wait",
            message="customer policy waits on this class",
        )
    )
    judge = RuleAnswerClient()
    result = replay(
        candidate,
        judge,
        tenant=client,
        state_path=tmp_path / "tenant_state.json",
        active_policy=active,
    )
    critical = next(row for row in result.rows if row.cve == "CVE-2026-0001")
    assert critical.outcome == "wait"
    assert critical.diff == "expedite -> wait"
    assert "critical-wait" in critical.fired_gates


def test_target_choice_changes_behavior_hash_and_replay_cache_key(client, tmp_path) -> None:
    state = tmp_path / "tenant_state.json"
    original = load_default_policy("vuln-remediation")
    reordered = original.model_copy(deep=True)
    action = next(gate for gate in reordered.judgments if gate.id == "action")
    assert isinstance(action.criteria, dict)
    action.criteria = {
        "wait": action.criteria["wait"],
        "expedite": action.criteria["expedite"],
    }
    retargeted = reordered.model_copy(deep=True)
    next(gate for gate in retargeted.judgments if gate.id == "action").target_choice = "wait"
    judge = RuleAnswerClient()

    original_report = replay(
        original,
        judge,
        tenant=client,
        state_path=state,
        active_policy=original,
    )
    calls_after_original = judge.calls
    reordered_report = replay(
        reordered,
        judge,
        tenant=client,
        state_path=state,
        active_policy=reordered,
    )
    calls_after_reorder = judge.calls
    retargeted_report = replay(
        retargeted,
        judge,
        tenant=client,
        state_path=state,
        active_policy=retargeted,
    )

    assert original.policy_hash == reordered.policy_hash
    assert original_report.table == reordered_report.table
    assert calls_after_original == calls_after_reorder == 1
    assert retargeted.policy_hash != original.policy_hash
    assert judge.calls == 2
    # Retargeted to "wait", Jev's "wait" for the Medium CVE now meets the target.
    assert [row.outcome for row in retargeted_report.rows] == ["expedite", "expedite"]
    assert len(backend_for_state(state).docs.list("replay")) == 2


def test_replay_reads_only_the_tenant_and_refuses_a_tenant_without_cves(
    client, tmp_path, monkeypatch
) -> None:
    policy = load_default_policy("vuln-remediation")
    replay(policy, RuleAnswerClient(), tenant=client, state_path=tmp_path / "s.json")
    assert client.write_calls == []
    assert any("machinesVulnerabilities" in call.url for call in client.transcript)

    monkeypatch.setattr(replay_module, "exposed_cves", lambda tenant: [])
    with pytest.raises(ValueError, match="no CVEs on this tenant"):
        replay(policy, RuleAnswerClient(), tenant=client, state_path=tmp_path / "s.json")


def test_replay_covers_every_exposed_cve_within_defenders_lookup_limit(
    client, tmp_path, monkeypatch
) -> None:
    # Twelve exposed CVEs (the fake tenant's two, repeated) needing 30 device lookups:
    # more CVEs than the old cap of ten, well within Defender's 100 a minute.
    real = replay_module.exposed_cves(client)[:2]
    exposed = [real[index % 2] for index in range(12)]
    monkeypatch.setattr(replay_module, "exposed_cves", lambda tenant: exposed)

    report = replay(
        load_default_policy("vuln-remediation"),
        RuleAnswerClient(),
        tenant=client,
        state_path=tmp_path / "s.json",
    )

    assert [row.cve for row in report.rows] == [cve.id for cve in exposed]
    assert report.exposed_cves == 12
    assert report.coverage_note is None


def _machine_lookups(client) -> int:
    return sum("/api/machines/" in call.url for call in client.transcript)


@pytest.mark.parametrize(
    ("budget", "replayed"),
    [
        # CVE-2026-0001 (Critical) needs 3 device lookups, CVE-2026-0002 (Medium) needs 2.
        (4, ["CVE-2026-0001"]),
        (2, ["CVE-2026-0002"]),
    ],
)
def test_replay_over_the_lookup_limit_covers_the_worst_and_widest_that_fit_and_says_so(
    client, tmp_path, monkeypatch, budget, replayed
) -> None:
    monkeypatch.setattr(replay_module, "MACHINE_LOOKUPS_PER_MINUTE", budget)
    before = _machine_lookups(client)

    report = replay(
        load_default_policy("vuln-remediation"),
        RuleAnswerClient(),
        tenant=client,
        state_path=tmp_path / "s.json",
    )

    assert [row.cve for row in report.rows] == replayed
    assert report.exposed_cves == 2
    assert report.coverage_note is not None
    assert "Replayed 1 of 2 exposed CVEs: all of them need 5 device lookups" in (
        report.coverage_note
    )
    assert f"Defender allows {budget} a minute" in report.coverage_note
    assert _machine_lookups(client) - before <= budget


def test_replay_refuses_when_no_cve_fits_the_lookup_limit(client, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(replay_module, "MACHINE_LOOKUPS_PER_MINUTE", 1)
    with pytest.raises(ValueError, match="none can be replayed"):
        replay(
            load_default_policy("vuln-remediation"),
            RuleAnswerClient(),
            tenant=client,
            state_path=tmp_path / "s.json",
        )


class _OpenSslTenant:
    """The fake tenant, with Defender reporting CVE-2026-0001 in OpenSSL and no fixing KB,
    as the pilot tenant's Defender reports its CVEs (2026-10-16)."""

    def __init__(self, tenant) -> None:
        self._tenant = tenant

    def __getattr__(self, name):
        return getattr(self._tenant, name)

    def get(self, url: str, purpose: str = ""):
        answer = self._tenant.get(url, purpose)
        if "/api/vulnerabilities/machinesVulnerabilities" not in url:
            return answer
        rows = []
        for row in answer["value"]:
            if row["cveId"] == "CVE-2026-0001":
                version = "3.5.7.0" if row["productName"] == "windows_10" else "3.6.3.0"
                row = row | {
                    "fixingKbId": None,
                    "productVendor": "openssl",
                    "productName": "openssl",
                    "productVersion": version,
                }
            rows.append(row)
        return answer | {"value": rows}


def test_replay_never_reports_an_expedite_no_quality_update_fixes_as_one_to_carry_out(
    client, tmp_path
) -> None:
    policy = load_default_policy("vuln-remediation")

    report = replay(
        policy,
        RuleAnswerClient(),
        tenant=_OpenSslTenant(client),
        state_path=tmp_path / "s.json",
        active_policy=policy,
    )

    rows = {row.cve: row for row in report.rows}
    openssl = rows["CVE-2026-0001"]
    # The policy's decision stands (Critical expedites); the row says it can't be done.
    assert openssl.outcome == "expedite"
    assert openssl.fixable_by_quality_update is False
    assert openssl.fix_basis == (
        "Defender names no fixing KB for CVE-2026-0001: it reports the CVE in openssl "
        "3.5.7.0, 3.6.3.0 on 3 devices, which a Windows quality update doesn't fix. "
        "Update that software; an expedite can't."
    )
    assert "expedite (no quality update fixes it)" in report.table


def test_replay_marks_the_fake_tenants_cve_without_a_fixing_kb(client, tmp_path) -> None:
    policy = load_default_policy("vuln-remediation")

    report = replay(policy, RuleAnswerClient(), tenant=client, state_path=tmp_path / "s.json")

    rows = {row.cve: row for row in report.rows}
    assert (rows["CVE-2026-0001"].fixable_by_quality_update, rows["CVE-2026-0001"].fix_basis) == (
        True,
        None,
    )
    assert rows["CVE-2026-0002"].fixable_by_quality_update is False
    assert "internet_explorer 11.0.26100.1" in (rows["CVE-2026-0002"].fix_basis or "")
