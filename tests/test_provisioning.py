"""Windows Autopilot diagnosis: typed, causal, receipt-backed, and read-only."""

from msx_agent.chassis.provisioning import _mapped_cause, diagnose_provisioning_failure


def test_failed_device_names_esp_phase_and_app_timeout(client) -> None:
    diagnosis = diagnose_provisioning_failure(client, "DEVICE-01")

    assert "ESP device setup phase" in diagnosis.verdict
    assert "app-install timeout" in diagnosis.verdict
    causes = [finding for finding in diagnosis.findings if finding.kind == "cause"]
    assert len(causes) == 1
    assert diagnosis.remediation and "ESP timeout" in diagnosis.remediation


def test_failed_device_exonerates_account_setup(client) -> None:
    diagnosis = diagnose_provisioning_failure(client, "0F1MKN553300721")
    exonerated = [finding.summary for finding in diagnosis.findings if finding.kind == "exonerated"]
    assert any("account setup" in summary for summary in exonerated)


def test_every_provisioning_finding_has_learn_receipts(client) -> None:
    diagnosis = diagnose_provisioning_failure(client, "3a1f9e42-77c1-4a55-9e6e-0d3f41c30b01")
    for finding in diagnosis.findings:
        assert finding.receipts, f"finding without receipts: {finding.summary}"
        for receipt in finding.receipts:
            assert receipt.call.url.startswith("https://")
            assert receipt.source.startswith("https://learn.microsoft.com")


def test_provisioning_diagnosis_is_read_only(client) -> None:
    diagnose_provisioning_failure(client, "DEVICE-01")
    assert client.write_calls == []
    assert all(call.method == "GET" for call in client.transcript)


def test_success_control_has_no_failure_verdict(client) -> None:
    diagnosis = diagnose_provisioning_failure(client, "DEVICE-03")
    assert "successfully" in diagnosis.verdict
    assert "no failed ESP phase" in diagnosis.verdict
    assert not [finding for finding in diagnosis.findings if finding.kind == "cause"]


def test_success_with_timeout_is_reported_as_degraded_not_failed(client) -> None:
    diagnosis = diagnose_provisioning_failure(client, "DEVICE-02")
    assert "did not end in failure" in diagnosis.verdict
    assert "successWithTimeout" in diagnosis.verdict


def test_error_code_mapping_normalizes_prefix_case_and_leading_zeroes() -> None:
    cause, _, _, code = _mapped_cause("Enrollment failed with 0X000080180005 during OOBE")

    assert "unsupported computer name" in cause
    assert code == "0x80180005"


def test_error_code_mapping_does_not_match_inside_larger_numeric_token() -> None:
    details = "Unrelated diagnostic token 1801800059 does not identify an enrollment error"

    cause, _, _, code = _mapped_cause(details)

    assert cause == details
    assert code is None
