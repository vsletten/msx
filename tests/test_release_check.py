"""The release check's smoke flow: a signed-in person with no Microsoft connection.

release-checks.toml runs these requests against a fresh release. The tenant
refusal (409) must come before any role check, and an unsigned execute is a 401."""

from fastapi.testclient import TestClient
from live_harness import HOST


def test_release_check_person_without_a_tenant_connection_gets_the_exact_answers(live) -> None:
    browser = live.browser("someone@checks.invalid")  # signed in at the proxy, not to Microsoft

    plan = browser.post("/api/plans", json={"cve_id": "CVE-2026-0001"})
    assert plan.status_code == 409, plan.text

    diagnose = browser.post("/api/diagnose", json={"upn": "someone@checks.invalid"})
    assert diagnose.status_code == 409, diagnose.text

    unsigned = TestClient(live.app, base_url=f"https://{HOST}")
    execute = unsigned.post("/api/plans/unknown/execute", json={})
    assert execute.status_code == 401, execute.text
