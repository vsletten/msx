"""Defender's export APIs for the inventory sync, for tests (sources.MDE_VULN_EXPORT,
sources.MDE_SOFTWARE_INVENTORY).

As Learn shows them: ``GET /api/machines/SoftwareVulnerabilitiesByMachine`` and
``SoftwareInventoryByMachine`` answer ``value`` a ``pageSize`` at a time (default 50,000),
with an ``@odata.nextLink`` carrying a ``$skiptoken`` while more remain;
``SoftwareVulnerabilityChangesByMachine?sinceTime=`` answers every change in the 6-hour
period ``sinceTime`` falls in and in each period after, and refuses a ``sinceTime`` more
than 14 days back. Records are camelCase, as Learn's JSON examples are.

A test hands this the records each export holds. It answers those routes and hands
every other request to the fake tenant (``wrap``).
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from fake_graph import TOKENS

from msx_agent.graph.live import DEFENDER_AUDIENCE

API = "https://api.security.microsoft.com/api/machines"
VULNERABILITIES = f"{API}/SoftwareVulnerabilitiesByMachine"
CHANGES = f"{API}/SoftwareVulnerabilityChangesByMachine"
SOFTWARE = f"{API}/SoftwareInventoryByMachine"
DEFAULT_PAGE = 50_000
PERIOD = timedelta(hours=6)
REACH = timedelta(days=14)

Handler = Callable[[httpx.Request], httpx.Response]


def vulnerability(device: str, software: str, version: str, cve: str, **more: Any) -> dict:
    """A full export record, shaped as Learn's example (with a column Learn's table
    doesn't document, which msx mustn't keep)."""
    return {
        "id": f"{device}_{software}_{version}_{cve}_",
        "deviceId": device,
        "rbacGroupName": "Servers",
        "deviceName": f"{device}.contoso.example",
        "osPlatform": "Windows11",
        "osVersion": "10.0.26100.1",
        "softwareVendor": "microsoft",
        "softwareName": software,
        "softwareVersion": version,
        "cveId": cve,
        "cvssScore": 7.5,
        "vulnerabilitySeverityLevel": "High",
        "recommendedSecurityUpdate": None,
        "recommendedSecurityUpdateId": None,
        "diskPaths": [f"C:\\Program Files\\{software}\\{software}.exe"],
        "registryPaths": [],
        "lastSeenTimestamp": "2026-10-27 14:17:26",
        "firstSeenTimestamp": "2026-10-20 11:07:15",
        "exploitabilityLevel": "NoExploit",
        "recommendationReference": f"va-_-microsoft-_-{software}",
        "securityUpdateAvailable": True,
        **more,
    }


def change(record: dict, status: str, at: str, **more: Any) -> dict:
    """A changes export record: the full record and its status and EventTimestamp."""
    return {**record, "isOnboarded": True, "status": status, "eventTimestamp": at, **more}


def software(device: str, name: str, version: str, **more: Any) -> dict:
    return {
        "deviceId": device,
        "rbacGroupName": "Servers",
        "deviceName": f"{device}.contoso.example",
        "osPlatform": "Windows11",
        "softwareVendor": "microsoft",
        "softwareName": name,
        "softwareVersion": version,
        "numberOfWeaknesses": 0,
        "diskPaths": [],
        "registryPaths": [],
        "softwareFirstSeenTimestamp": "2026-10-20 11:07:15",
        "endOfSupportStatus": "None",
        "endOfSupportDate": None,
        **more,
    }


def defender_time(value: str) -> datetime:
    at = datetime.fromisoformat(value)
    return at if at.tzinfo else at.replace(tzinfo=UTC)


@dataclass
class FakeDefender:
    vulnerabilities: list[dict] = field(default_factory=list)
    changes: list[dict] = field(default_factory=list)
    software: list[dict] = field(default_factory=list)
    # Now, for the changes export's 14 days; None: never refused for its age.
    now: datetime | None = None
    # An answer for a route instead of its records (403, 500, ...), by its URL.
    refuse: dict[str, int] = field(default_factory=dict)
    # Routes that answer a page without its ``value`` list.
    without_records: set[str] = field(default_factory=set)
    requests: list[httpx.Request] = field(default_factory=list)

    def wrap(self, handle: Handler) -> Handler:
        routes = {VULNERABILITIES: "vulnerabilities", CHANGES: "changes", SOFTWARE: "software"}

        def answer(request: httpx.Request) -> httpx.Response:
            url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
            if url not in routes:
                return handle(request)
            self.requests.append(request)
            if request.headers.get("Authorization") != f"Bearer {TOKENS[DEFENDER_AUDIENCE]}":
                return _error(401, "Unauthorized")
            if url in self.refuse:
                return _error(self.refuse[url], "Forbidden")
            if url in self.without_records:
                return httpx.Response(200, json={"@odata.context": f"{url}/$metadata"})
            records = getattr(self, routes[url])
            if url == CHANGES:
                since = request.url.params.get("sinceTime")
                if since is None:
                    return _error(400, "InvalidRequestBody")
                since_at = datetime.fromisoformat(since)
                if self.now is not None and since_at < self.now - REACH:
                    return _error(400, "InvalidRequestBody")
                period = datetime.fromtimestamp(
                    since_at.timestamp() // PERIOD.total_seconds() * PERIOD.total_seconds(), UTC
                )
                records = [r for r in records if defender_time(r["eventTimestamp"]) >= period]
            return self._page(request, url, records)

        return answer

    def _page(self, request: httpx.Request, url: str, records: list[dict]) -> httpx.Response:
        params = request.url.params
        size = int(params.get("pageSize") or params.get("pagesize") or DEFAULT_PAGE)
        token = params.get("$skiptoken")
        start = int(base64.b64decode(token)) if token else 0
        body: dict[str, Any] = {
            "@odata.context": "https://api.security.microsoft.com/api/$metadata#Collection",
            "value": records[start : start + size],
        }
        if start + size < len(records):
            following = {k: v for k, v in params.items() if k != "$skiptoken"}
            following["$skiptoken"] = base64.b64encode(str(start + size).encode()).decode()
            body["@odata.nextLink"] = str(httpx.URL(url, params=following))
        return httpx.Response(200, json=body)


def _error(status: int, code: str) -> httpx.Response:
    return httpx.Response(status, json={"error": {"code": code, "message": "fake-defender"}})
