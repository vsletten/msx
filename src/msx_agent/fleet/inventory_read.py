"""The kept inventory as msx's own readers take it (docs/inventory-sync-design.md INV-13).

A dataset is fresh when the sync keeps it and its last read was whole and finished no more
than the cadence ago (INV-5). A reader folds a fresh dataset's rows a page at a time (INV-6: no read
holds a whole dataset), and reads Microsoft live, as before, when the dataset isn't fresh,
a pass replaces it mid-read, or the store can't be read.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from psycopg import Error as DatabaseError

from msx_agent.chassis.receipts import ApiCall, KeptSource
from msx_agent.fleet import inventory
from msx_agent.fleet.inventory import DEVICES, SOFTWARE, VULNERABILITIES
from msx_agent.persistence import Backend

LOGGER = logging.getLogger(__name__)

# The rows a page reads: the Inventory API's largest page (inventory_out.MAX_LIMIT), about
# 1 MB at Learn's 1 KB a vulnerability record.
PAGE = 1_000
# The request each dataset's full read makes, which a receipt built from its kept rows cites.
CALLS = {
    DEVICES: ApiCall(method="POST", url=inventory.EXPORT_JOBS),
    VULNERABILITIES: ApiCall(
        method="GET", url=f"{inventory.VULNERABILITIES_URL}?pageSize={inventory.PAGE_SIZE}"
    ),
    SOFTWARE: ApiCall(method="GET", url=f"{inventory.SOFTWARE_URL}?pageSize={inventory.PAGE_SIZE}"),
}


class Replaced(RuntimeError):
    """A pass replaced the dataset while a reader read it."""


@dataclass(frozen=True)
class Held[T]:
    """What a reader folded from a kept dataset: the fold, the read it came from, the
    request that read made, and the pages of rows the reader read."""

    value: T
    source: KeptSource
    call: ApiCall
    pages: int


class KeptInventory:
    """One tenant's kept inventory, each dataset judged fresh by ``clock`` when a reader
    reads it: a job can start, or reach its second dataset, after one ages out."""

    page = PAGE

    def __init__(self, backend: Backend, tenant: str, clock: Callable[[], datetime]) -> None:
        self.backend = backend
        self.tenant = tenant
        self.clock = clock

    def _kept(self, dataset: str) -> inventory.Kept | None:
        current = inventory.sync(self.backend, self.tenant)
        state = current.datasets.get(dataset) if current else None
        return state.kept if state else None

    def fresh(self, dataset: str) -> KeptSource | None:
        """The dataset's last read, if it's fresh (INV-13): whole, and finished no more
        than the cadence ago. Defender's changes alone can leave a fixed CVE, so
        vulnerabilities last read as changes on an older whole read aren't fresh (INV-3)."""
        kept = self._kept(dataset)
        if kept is None or kept.baseline_at != kept.produced_at:
            return None
        if self.clock() - kept.read_at > inventory.CADENCE:
            return None
        return KeptSource(
            dataset=dataset,
            produced_at=kept.produced_at,
            produced=kept.produced,
            read_at=kept.read_at,
        )

    def pages(self, source: KeptSource) -> Iterator[list[dict[str, Any]]]:
        """Every row of ``source``'s read, in key order, a page at a time. Each page is read
        with the sync in one snapshot; a page from a later read raises ``Replaced``."""
        after: str | None = None
        while True:
            doc, found = self.backend.inventory.page(
                self.tenant, source.dataset, filters={}, after=after, limit=self.page
            )
            current = inventory.Sync.model_validate(doc) if doc else None
            state = current.datasets.get(source.dataset) if current else None
            if state is None or state.kept is None or state.kept.read_at != source.read_at:
                raise Replaced(f"msx read the {source.dataset} again while a reader read them")
            yield [row for _, row in found]
            if len(found) < self.page:
                return
            after = found[-1][0]

    def devices[T](self, fold: Callable[[Iterator[dict[str, Any]]], T | None]) -> Held[T] | None:
        return self.fold(DEVICES, fold)

    def vulnerabilities[T](
        self, fold: Callable[[Iterator[dict[str, Any]]], T | None]
    ) -> Held[T] | None:
        return self.fold(VULNERABILITIES, fold)

    def software[T](self, fold: Callable[[Iterator[dict[str, Any]]], T | None]) -> Held[T] | None:
        return self.fold(SOFTWARE, fold)

    def fold[T](
        self, dataset: str, fold: Callable[[Iterator[dict[str, Any]]], T | None]
    ) -> Held[T] | None:
        """``fold`` over a fresh dataset's kept rows; None when the dataset isn't fresh, a
        pass replaced it mid-read, the store can't be read, or ``fold`` answers None (the
        rows can't answer the reader's question)."""
        pages = 0

        def rows(source: KeptSource) -> Iterator[dict[str, Any]]:
            nonlocal pages
            for page in self.pages(source):
                pages += 1
                yield from page

        try:
            source = self.fresh(dataset)
            if source is None:
                return None
            folded = fold(rows(source))
        except Replaced as error:
            LOGGER.info("inventory: %s; reading Microsoft live", error)
            return None
        # ValueError: a file that isn't JSON, or a sync this version can't read (pydantic's
        # ValidationError is one).
        except (OSError, ValueError, DatabaseError):
            LOGGER.exception("inventory: the kept %s could not be read; reading live", dataset)
            return None
        return None if folded is None else Held(folded, source, CALLS[dataset], pages)
