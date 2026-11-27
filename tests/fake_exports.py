"""Intune's report export API, for tests (sources.INTUNE_REPORT_EXPORT).

As Learn's export-graph-apis page shows it: ``POST /deviceManagement/reports/exportJobs``
with ``reportName``, ``format`` and ``select`` answers the job ``notStarted``, without a
``url``; each ``GET`` of ``exportJobs/{id}`` says how the job stands, until ``completed``
with a ``url`` on Azure blob storage whose query is its credential (a shared access
signature). The file there is a zip of one CSV whose headers are the report's received
column names (sources.INTUNE_REPORT_NAMES).

The fake tenant doesn't build reports, so a test hands this the rows the export holds,
each as the headers name its columns. It answers the export's routes and the storage
link, and hands every other request to the fake tenant (``wrap``).
"""

from __future__ import annotations

import csv
import io
import json
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from fake_graph import TOKENS

from msx_agent.graph.live import GRAPH_AUDIENCE

EXPORT_JOBS = "https://graph.microsoft.com/v1.0/deviceManagement/reports/exportJobs"
JOB_ID = "DevicesWithInventory_05e62361-783b-4cec-b635-0aed0ecf14a3"
# Learn's example's form: seven fractional digits.
REQUESTED = "2026-10-27T14:59:30.1405758Z"
STORAGE = "https://amsua0702repexpstorage.blob.core.windows.net"
# The query is the credential: no log line may carry it (INV-7).
SIGNATURE = "sig=%2BP%2B4gGiZf0YzlQRuAV5Ji9Beorg4nnOtP%2F7bbFGH7GY%3D"
LINK = f"{STORAGE}/cec055a4/{JOB_ID}.zip?sv=2019-02-02&sr=b&{SIGNATURE}&sp=r"

Handler = Callable[[httpx.Request], httpx.Response]


def zipped(headers: list[str], rows: list[dict[str, str]]) -> bytes:
    """A zip of one CSV, as the export's file is."""
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=headers, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        # Intune's CSVs open with a byte order mark.
        archive.writestr(f"{JOB_ID}.csv", text.getvalue().encode("utf-8-sig"))
    return data.getvalue()


@dataclass
class FakeExports:
    rows: list[dict[str, str]] = field(default_factory=list)
    # The CSV's headers; None: the first row's columns.
    headers: list[str] | None = None
    # How the job stands at each look after it was asked for; the last one repeats.
    statuses: list[str] = field(default_factory=lambda: ["inProgress", "completed"])
    # The completed job's url, and what the storage link answers.
    url: str | None = LINK
    file: bytes | None = None  # None: the rows, zipped
    file_status: int = 200
    # An answer for the export request instead of the job (401, 403, ...).
    refuse: int | None = None
    jobs: list[dict[str, Any]] = field(default_factory=list)  # each export request's body
    looks: int = 0
    downloads: list[httpx.Request] = field(default_factory=list)

    def wrap(self, handle: Handler) -> Handler:
        def answer(request: httpx.Request) -> httpx.Response:
            url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
            if request.url.host.endswith(".blob.core.windows.net"):
                return self._download(request)
            if url == EXPORT_JOBS or url.startswith(f"{EXPORT_JOBS}/"):
                if request.headers.get("Authorization") != f"Bearer {TOKENS[GRAPH_AUDIENCE]}":
                    return _error(401, "unauthenticated")
                if url == EXPORT_JOBS and request.method == "POST":
                    return self._ask(request)
                if url == f"{EXPORT_JOBS}/{JOB_ID}" and request.method == "GET":
                    return self._look()
                return _error(404, "itemNotFound")
            return handle(request)

        return answer

    def _job(self, status: str) -> dict[str, Any]:
        body = self.jobs[-1]
        return {
            "@odata.context": "https://graph.microsoft.com/v1.0/$metadata"
            "#deviceManagement/reports/exportJobs/$entity",
            "id": JOB_ID,
            "reportName": body["reportName"],
            "filter": "",
            "select": body["select"],
            "format": body["format"],
            "snapshotId": None,
            "status": status,
            "url": self.url if status == "completed" else None,
            "requestDateTime": REQUESTED,
            "expirationDateTime": "0001-01-01T00:00:00Z",
        }

    def _ask(self, request: httpx.Request) -> httpx.Response:
        if self.refuse is not None:
            return _error(self.refuse, "Forbidden" if self.refuse == 403 else "unauthenticated")
        self.jobs.append(json.loads(request.content))
        self.looks = 0
        return httpx.Response(201, json=self._job("notStarted"))

    def _look(self) -> httpx.Response:
        status = self.statuses[min(self.looks, len(self.statuses) - 1)]
        self.looks += 1
        return httpx.Response(200, json=self._job(status))

    def _download(self, request: httpx.Request) -> httpx.Response:
        self.downloads.append(request)
        if self.file_status in (301, 302, 307):
            return httpx.Response(self.file_status, headers={"Location": f"{STORAGE}/elsewhere"})
        if self.file_status != 200:
            return httpx.Response(self.file_status)
        headers = self.headers or (list(self.rows[0]) if self.rows else [])
        content = self.file if self.file is not None else zipped(headers, self.rows)
        return httpx.Response(200, content=content, headers={"Content-Type": "application/zip"})


def _error(status: int, code: str) -> httpx.Response:
    return httpx.Response(status, json={"error": {"code": code, "message": "fake-exports"}})
