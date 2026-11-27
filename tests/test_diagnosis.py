"""The wedge end-to-end: causal answer with receipts, strictly read-only."""

import pytest

from msx_agent.chassis.diagnosis import diagnose_blocked_user


@pytest.fixture
def client(graph_client):
    """Run every test here on the fixture client and on LiveGraphClient over fake Graph."""
    return graph_client


def test_user1_diagnosis_names_the_cause(client) -> None:
    diagnosis = diagnose_blocked_user(client, "user1@contoso.example")

    assert "Require compliant device for Microsoft 365" in diagnosis.verdict
    assert "noncompliant" in diagnosis.verdict
    assert "DEVICE-01" in diagnosis.verdict

    causes = [f for f in diagnosis.findings if f.kind == "cause"]
    assert len(causes) == 1
    assert diagnosis.remediation and "Intune" in diagnosis.remediation


def test_user1_diagnosis_exonerates_risk_and_licensing(client) -> None:
    diagnosis = diagnose_blocked_user(client, "user1@contoso.example")
    exonerated = [f.summary for f in diagnosis.findings if f.kind == "exonerated"]
    assert any("risk" in s.lower() for s in exonerated)
    assert any("licens" in s.lower() for s in exonerated)


def test_every_finding_carries_receipts_with_sources(client) -> None:
    diagnosis = diagnose_blocked_user(client, "user1@contoso.example")
    for finding in diagnosis.findings:
        assert finding.receipts, f"finding without receipts: {finding.summary}"
        for receipt in finding.receipts:
            assert receipt.call.url.startswith("https://")
            assert receipt.source.startswith("https://learn.microsoft.com")


def test_diagnosis_is_read_only(client) -> None:
    diagnose_blocked_user(client, "user1@contoso.example")
    assert client.write_calls == []
    assert all(call.method == "GET" for call in client.transcript)


def test_unblocked_user_gets_no_blocked_verdict(client) -> None:
    diagnosis = diagnose_blocked_user(client, "user2@contoso.example")
    assert "No failed sign-ins" in diagnosis.verdict
    assert not [f for f in diagnosis.findings if f.kind == "cause"]


def test_sign_in_query_is_a_week_of_one_user_by_object_id(tmp_path) -> None:
    # Learn (List signIns): "To avoid having the request time out, apply the $filter
    # parameter with a time range". A user filter alone timed out on a real tenant,
    # and a week filtered by UPN took 57-78 s in the Entra admin center (5-15 s by id).
    from datetime import UTC, datetime

    from fake_tenant.client import DATA_DIR, FakeTenantClient

    tenant = FakeTenantClient(DATA_DIR, tmp_path / "state.json")
    now = datetime(2026, 10, 15, 18, tzinfo=UTC)
    diagnose_blocked_user(tenant, "user1@contoso.example", now=now)
    signins = [c.url for c in tenant.transcript if "/auditLogs/signIns" in c.url]
    assert signins == [
        "https://graph.microsoft.com/beta/auditLogs/signIns?$filter=(createdDateTime ge "
        "2026-10-08T18:00:00.000Z and createdDateTime lt 2026-10-15T18:00:00.000Z) and "
        "userId eq '26be570a-ae82-4189-b4e2-a37c6808512d'"
        "&$top=150&$orderby=createdDateTime desc&source=kds"
    ]
