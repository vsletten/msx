"""Protocol boundary for Microsoft Graph and Defender API clients."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel


class RecordedCall(BaseModel):
    """One call a client made, as its transcript records it (method, URL, body, why)."""

    method: str
    url: str
    payload: dict[str, Any] | None = None
    purpose: str = ""


class GraphRouteError(KeyError):
    """The requested API route or resource does not exist."""


@runtime_checkable
class GraphPort(Protocol):
    """The API surface used by domain reads, verbs, and plan execution."""

    @property
    def write_calls(self) -> Sequence[object]: ...

    @property
    def transcript(self) -> Sequence[object]: ...

    def get(self, url: str, purpose: str = "") -> dict[str, Any]: ...

    def post(
        self,
        url: str,
        payload: dict[str, Any] | None = None,
        purpose: str = "",
    ) -> dict[str, Any]: ...

    def patch(
        self,
        url: str,
        payload: dict[str, Any],
        purpose: str = "",
    ) -> dict[str, Any]: ...

    def delete(self, url: str, purpose: str = "") -> dict[str, Any]: ...


def pages(client: GraphPort, url: str, purpose: str = "") -> Iterator[dict[str, Any]]:
    """``url``'s pages one at a time, so a caller can fold rows as they arrive.

    A client that pages (``LiveGraphClient.pages``) hands over each page as it
    lands; any other ``GraphPort`` answers with the whole collection as one page."""
    paged = getattr(client, "pages", None)
    if callable(paged):
        yield from paged(url, purpose)
    else:
        yield client.get(url, purpose)


def batched_pages(client: GraphPort, url: str, purpose: str = "") -> Iterator[dict[str, Any]]:
    """``pages``, each asked for inside a ``$batch`` where the client can
    (``LiveGraphClient.batched_pages``); any other client reads them as ``pages`` does."""
    batched = getattr(client, "batched_pages", None)
    if callable(batched):
        yield from batched(url, purpose)
    else:
        yield from pages(client, url, purpose)


def get_each(client: GraphPort, urls: Sequence[str], purpose: str = "") -> list[dict[str, Any]]:
    """Each URL's answer, in order, as ``get`` gives it: sent 20 to a ``$batch`` where
    the client can (``LiveGraphClient.get_each``); any other client GETs them one by one."""
    batched = getattr(client, "get_each", None)
    if callable(batched):
        return batched(urls, purpose)
    return [client.get(url, purpose) for url in urls]


def post_read(client: GraphPort, url: str, payload: dict[str, Any]) -> dict[str, Any]:
    """POST a request that changes nothing in the tenant (Intune's report export jobs)
    where the client can (``LiveGraphClient.post_read``): only a client on a tenant can."""
    send = getattr(client, "post_read", None)
    if not callable(send):
        raise TypeError(f"{type(client).__name__} can't ask Intune for a report export")
    return send(url, payload)


def download(client: GraphPort, url: str) -> bytes:
    """A report export's file from its storage link (``LiveGraphClient.download``)."""
    fetch = getattr(client, "download", None)
    if not callable(fetch):
        raise TypeError(f"{type(client).__name__} can't download a report export")
    return fetch(url)


def skip_pages(
    client: GraphPort,
    url: str,
    rows_per_request: int,
    purpose: str = "",
    *,
    empty_is_404: bool = False,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Every row of a list whose Learn page documents ``$top`` and ``$skip`` but no
    ``@odata.nextLink``: ``rows_per_request`` rows at a time (the page's documented
    maximum), skipping forward while a request comes back full. Yields each request's
    URL with each of its pages; a request Microsoft links onward anyway is followed to
    its end (``pages``). ``empty_is_404`` is for an API whose page says it answers 404
    when it has nothing to return (get-machines): past the first request, that 404 ends
    the list. Anywhere else a 404 fails the read."""
    joiner = "&" if "?" in url else "?"
    skip = 0
    while True:
        request = f"{url}{joiner}$top={rows_per_request}&$skip={skip}"
        rows = 0
        try:
            for page in pages(client, request, purpose):
                rows += len(page["value"])
                yield request, page
        except GraphRouteError:
            if skip == 0 or not empty_is_404:
                raise
            return
        if rows < rows_per_request:
            return
        skip += rows
