"""The tenant's CVE list is a background job (msx_agent.jobs), never a request's read.

Defender's machinesVulnerabilities has a row per machine, software and CVE: a few hundred
devices with a few hundred CVEs each is 100,000 rows and more, read 10,000 a request. That
can outlast the sign-in proxy's 60 s limit, and inside a request it also spent the time of the
lists read after it. Here the edge's limit is shortened and Defender answers each request
slowly, past 10,000 rows, so the whole read outlasts a request."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx
import pytest
from fake_graph import token_provider
from fastapi.testclient import TestClient
from live_harness import Live
from portal_jobs import finished_job

from msx_agent import jobs, sources
from msx_agent.graph.live import LiveGraphClient
from msx_agent.portal import app as portal_app
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore
from msx_agent.store import TenantStore

MDE = f"{sources.MDE_API}/api"
VULNERABILITIES = f"{MDE}/vulnerabilities/machinesVulnerabilities"
USERS = f"{sources.GRAPH}/v1.0/users"
CATALOG = f"{sources.GRAPH}/beta/deviceManagement/windowsUpdateCatalogItems"
RECOMMENDATIONS = f"{MDE}/recommendations"
JOBS = "/api/scenarios/cves/jobs"

# The test's edge, and how long Defender takes to answer each request: three requests
# outlast the edge, as a 100,000-row list outlasts 60 s on a real tenant.
EDGE_S = 0.3
DEFENDER_S = 0.2
CVES, MACHINES = 50, 500  # 25,000 rows: three requests of at most 10,000


def _row(n: int) -> dict[str, Any]:
    """One machinesVulnerabilities row (get-all-vulnerabilities-by-machines): the even
    CVEs are in Windows, with a fixing KB, and the odd ones in OpenSSL, with none."""
    cve, machine = n % CVES, f"{n // CVES:040x}"
    windows = cve % 2 == 0
    product = (
        ("microsoft", "windows_11", "10.0.26100.1") if windows else ("openssl", "openssl", "3.0.1")
    )
    return {
        "id": f"{machine}-_-CVE-2026-{1000 + cve}-_-{'-_-'.join(product)}-_-",
        "cveId": f"CVE-2026-{1000 + cve}",
        "machineId": machine,
        "fixingKbId": "5041234" if windows else None,
        "productVendor": product[0],
        "productName": product[1],
        "productVersion": product[2],
        "severity": "Critical" if cve == 0 else "High",
    }


ROWS = [_row(n) for n in range(CVES * MACHINES)]


class Tenant:
    """Graph and Defender as Learn documents them, with a Defender that answers slowly.

    ``fail`` names a URL that gets no answer at all (a transport timeout)."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.fail: str | None = None
        self.retry_once = False
        # From this $skip on, Defender takes longer than a job's call may.
        self.slow_from: int | None = None

    def client(self) -> LiveGraphClient:
        return LiveGraphClient(token_provider, transport=httpx.MockTransport(self.answer))

    def answer(self, request: httpx.Request) -> httpx.Response:
        url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
        self.calls.append(url)
        if url == self.fail:
            raise httpx.ReadTimeout("no answer", request=request)
        if url == VULNERABILITIES:
            if self.retry_once and self.calls.count(VULNERABILITIES) == 1:
                return httpx.Response(503, headers={"Retry-After": "0"})
            top = min(int(request.url.params["$top"]), 10_000)
            skip = int(request.url.params["$skip"])
            slow = self.slow_from is not None and skip >= self.slow_from
            time.sleep(DEFENDER_S * (5 if slow else 1))
            return httpx.Response(200, json={"value": ROWS[skip : skip + top]})
        if url == USERS:
            user = {
                "id": "00000000-0000-0000-0000-000000000001",
                "displayName": "User One",
                "userPrincipalName": "user1@contoso.example",
                "accountEnabled": True,
            }
            return httpx.Response(200, json={"value": [user]})
        if url == CATALOG:
            release = {
                "@odata.type": "#microsoft.graph.windowsQualityUpdateCatalogItem",
                "id": "release-1",
                "displayName": "2026.10 B SecurityUpdate",
                "releaseDateTime": "2026-10-13T00:00:00Z",
                "kbArticleId": "5041234",
                "isExpeditable": True,
            }
            return httpx.Response(200, json={"value": [release]})
        if url == RECOMMENDATIONS:
            recommendation = {
                "id": "va-_-openssl-_-openssl",
                "productName": "openssl",
                "recommendationName": "Update OpenSSL",
                "recommendationCategory": "Application",
                "remediationType": "Update",
                "status": "Active",
                "exposureImpact": 1.2,
            }
            return httpx.Response(200, json={"value": [recommendation]})
        return httpx.Response(404, json={"error": {"code": "ResourceNotFound", "message": "-"}})


@pytest.fixture
def tenant(monkeypatch) -> Tenant:
    tenant = Tenant()
    monkeypatch.setattr(TenantStore, "client", lambda _store, *, writes=False: tenant.client())
    monkeypatch.setattr(portal_app, "EDGE_REQUEST_TIMEOUT_S", EDGE_S)
    return tenant


@pytest.fixture
def portal(tmp_path, tenant) -> TestClient:
    store = PortalStore(
        data_dir=tmp_path / "portal", state_path=tmp_path / "portal" / "tenant_state.json"
    )
    return TestClient(create_app(store))


def test_no_request_reads_the_tenants_cve_list(portal: TestClient, tenant: Tenant) -> None:
    """Before: /api/scenarios read the list, spent the request's time, and returned
    releases_error for the list read after it; patch exposure's options answered 504.
    Now no page load reads a tenant-wide list: users are searched, one page at a time."""
    found = portal.get("/api/scenarios/users", params={"q": "user"})
    assert found.status_code == 200, found.text
    assert [user["upn"] for user in found.json()["users"]] == ["user1@contoso.example"]
    assert CATALOG not in tenant.calls  # the update catalog no picker used

    options = portal.get("/api/patch-exposure/options")
    assert options.status_code == 200, options.text
    assert [rec["id"] for rec in options.json()["recommendations"]] == ["va-_-openssl-_-openssl"]
    assert "vulnerabilities" not in options.json()

    assert VULNERABILITIES not in tenant.calls


def test_the_cve_list_is_a_job_that_reads_every_row_and_records_what_it_cost(
    portal: TestClient, tenant: Tenant
) -> None:
    job = finished_job(portal, portal.post(JOBS, json={}), JOBS)

    assert (job["kind"], job["status"], job["error"]) == ("cve-list", "done", None), job
    cves = job["result"]["cves"]
    assert len(cves) == CVES  # every CVE, past the first 10,000 rows
    assert cves[0]["id"] == "CVE-2026-1000"  # worst first: the Critical one
    assert {cve["exposed_machines"] for cve in cves} == {MACHINES}
    assert {cve["id"]: cve["fixing_kbs"] for cve in cves}["CVE-2026-1000"] == ["5041234"]
    openssl = next(cve for cve in cves if cve["id"] == "CVE-2026-1001")
    assert [(p["vendor"], p["product"], p["versions"]) for p in openssl["unfixed_products"]] == [
        ("openssl", "openssl", ["3.0.1"])
    ]
    # The list is a picker: the machines behind each CVE (which grow with the fleet)
    # stay out of it; a run for the chosen CVE reads them live.
    assert "machine_ids" not in json.dumps(job["result"])

    read = job["result"]["read"]
    assert {k: read[k] for k in ("url", "requests", "pages", "rows")} == {
        "url": VULNERABILITIES,
        "requests": 3,
        "pages": 3,
        "rows": CVES * MACHINES,
    }
    # It took longer than the request that started it had, and finished anyway.
    assert read["seconds"] >= 3 * DEFENDER_S > EDGE_S
    assert tenant.calls.count(VULNERABILITIES) == 3


def test_a_cve_list_defender_refuses_fails_its_job_not_the_page(
    portal: TestClient, tenant: Tenant
) -> None:
    tenant.fail = VULNERABILITIES
    job = finished_job(portal, portal.post(JOBS, json={}), JOBS)

    assert (job["status"], job["error_status"]) == ("failed", 504), job
    assert "didn't answer in time" in job["error"]
    assert "0 rows in 1 request" in job["error"]
    assert portal.get("/api/scenarios/users", params={"q": "user"}).status_code == 200


def test_the_cve_list_read_cost_counts_retries_not_only_pages(
    portal: TestClient, tenant: Tenant
) -> None:
    tenant.retry_once = True

    job = finished_job(portal, portal.post(JOBS, json={}), JOBS)

    assert job["status"] == "done", job
    assert job["result"]["read"]["pages"] == 3
    assert job["result"]["read"]["requests"] == 4
    assert tenant.calls.count(VULNERABILITIES) == 4


def test_a_cve_list_read_that_runs_out_of_time_says_how_far_it_got(
    portal: TestClient, tenant: Tenant, monkeypatch
) -> None:
    # Each call a job makes gets its own bound (jobs.JOB_CALL_S, shortened here): the
    # first two requests answer within it, the third doesn't.
    monkeypatch.setattr(jobs, "JOB_CALL_S", 3 * DEFENDER_S)
    tenant.slow_from = 20_000
    job = finished_job(portal, portal.post(JOBS, json={}), JOBS)

    assert (job["status"], job["error_status"]) == ("failed", 504), job
    assert "the CVE list had read 20,000 rows in 3 requests" in job["error"]


def test_a_user_search_microsoft_doesnt_answer_says_so(portal: TestClient, tenant: Tenant) -> None:
    tenant.fail = USERS
    answer = portal.get("/api/scenarios/users", params={"q": "user"})

    assert answer.status_code == 504
    assert "didn't answer in time" in answer.json()["detail"]
    assert "user1" not in answer.text  # the query carries user names: never echoed


def test_a_cve_list_job_is_read_only_by_whoever_started_it_and_only_as_one(
    portal: TestClient,
) -> None:
    started = portal.post(JOBS, json={})
    assert started.status_code == 202
    finished_job(portal, started, JOBS)
    fleet = portal.post("/api/fleet/snapshot", json={}).json()

    assert portal.get(f"{JOBS}/{fleet['job_id']}").status_code == 404
    assert portal.get(f"{JOBS}/not-a-job").status_code == 404


def test_a_viewer_reads_the_cve_list_as_they_read_any_subject(live: Live) -> None:
    """Reading the list changes nothing, so a viewer starts it, as they read users."""
    viewer = live.signed_in("carol@ops.example", roles=["MSX.Viewer"])
    assert viewer.get("/api/me").json()["role"] == "viewer"

    job = finished_job(viewer, viewer.post(JOBS, json={}), JOBS)
    assert job["status"] == "done", job
    assert job["result"]["cves"]
    # Its other changes are still refused: a viewer runs no patch exposure brief.
    assert viewer.post("/api/patch-exposure/runs", json={}).status_code == 403

    # And the job is theirs alone.
    other = live.signed_in("dana@ops.example")
    assert other.get(f"{JOBS}/{job['job_id']}").status_code == 404
