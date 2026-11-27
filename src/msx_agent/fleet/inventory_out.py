"""The kept inventory offered out of msx (docs/inventory-sync-design.md, INV-12, INV-15,
INV-16): a dataset's rows and the changes, a page at a time, and as CSV files.

Built only from what the inventory sync kept (``fleet.inventory``): nothing here calls
Microsoft. The portal's ``/api/inventory`` routes and the MCP's ``msx_inventory`` tools
(INV-17) both answer through it.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, get_args, get_origin

from msx_agent.deadline import outlives_its_request
from msx_agent.fleet import inventory
from msx_agent.fleet.inventory import DATASETS, DEVICES, SOFTWARE, VULNERABILITIES, Sync
from msx_agent.persistence import Backend

# INV-15: rows a page unless asked, and at most. The 1,000 is owned: about 1 MB at
# Learn's 1 KB a vulnerability record (sources.MDE_VULN_EXPORT), which the page or a
# script parses whole; the CSV is for everything.
LIMIT = 100
MAX_LIMIT = 1_000
# INV-10's changes: msx's for devices and software, Defender's (inventory.STATUSES).
CHANGES = ("added", "removed", "changed", *inventory.STATUSES.values())
# INV-11, on every answer and every CSV row.
TIMES = ("produced_at", "produced", "read_at")
CHANGE_COLUMNS = ("dataset", "key", "change", "at", "columns", "before")
# INV-16: what a spreadsheet reads a formula from (OWASP, CSV injection), and a line feed
# (owned: a line break, as the carriage return is).
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "\n")
# INV-16: Excel opens a UTF-8 CSV normally only with a byte-order mark (Microsoft
# Support, "Opening CSV UTF-8 files correctly in Excel").
BOM = "﻿"

# Each dataset's columns in the order a file writes them: devices as INV-2 asks for
# them, Defender's alphabetically.
COLUMNS: dict[str, tuple[str, ...]] = {
    DEVICES: tuple(inventory.DEVICE_COLUMNS.values()),
    VULNERABILITIES: tuple(sorted(inventory.VULNERABILITY_COLUMNS, key=str.lower)),
    SOFTWARE: tuple(sorted(inventory.SOFTWARE_COLUMNS, key=str.lower)),
}
# Columns holding a list, which no filter matches (INV-15).
LISTS = frozenset(
    name
    for model in (inventory.VulnerabilityRecord, inventory.SoftwareRecord)
    for name, field in model.model_fields.items()
    if any(get_origin(arg) is list for arg in get_args(field.annotation))
)


OTHER_QUESTION = (
    "That cursor continues another question: ask with the same filters it came from, or "
    "start again without it"
)


class Refused(ValueError):
    """A question msx can't answer as asked (400); it says what can be asked."""


class NotKept(RuntimeError):
    """Nothing kept to answer from (409); it says why and what to do (INV-12)."""


class ReadAgain(RuntimeError):
    """A later pass replaced the read a cursor or a file started on (409, INV-15)."""


@dataclass(frozen=True)
class Page:
    """A page of an answer: what it says of the datasets (``head``), its items, and for
    each item the cursor that continues after it."""

    head: dict[str, Any]
    name: str  # "rows" or "changes"
    items: list[dict[str, Any]]
    cursors: list[str]
    more: bool

    def answer(self, count: int | None = None) -> dict[str, Any]:
        """The answer with its first ``count`` items (all of them by default)."""
        count = len(self.items) if count is None else count
        more = self.more or count < len(self.items)
        return {
            **self.head,
            self.name: self.items[:count],
            "next": self.cursors[count - 1] if more and count else None,
        }


def _in_order(dataset: str, row: dict[str, Any] | None) -> dict[str, Any] | None:
    """A kept row with its columns in the file's order (INV-15), so a page and an agent see
    them as the file has them. The store's order isn't it: Postgres's jsonb "does not
    preserve the order of object keys" (PostgreSQL, JSON Types). A column the dataset
    doesn't name, like a Defender change's own, follows in the order kept."""
    if row is None:
        return None
    return {**{column: row[column] for column in COLUMNS[dataset] if column in row}, **row}


def filterable(dataset: str) -> tuple[str, ...]:
    return tuple(column for column in COLUMNS[dataset] if column not in LISTS)


def _filters(dataset: str, given: Mapping[str, str]) -> dict[str, str]:
    allowed = filterable(dataset)
    unknown = [column for column in given if column not in allowed]
    if unknown:
        raise Refused(
            f"The {dataset} can't be filtered by {', '.join(unknown)}. "
            f"Filter by one of: {', '.join(allowed)}"
        )
    if not all(_storable(value) for value in given.values()):
        # No kept value holds one, and Postgres text can't carry one.
        raise Refused("A filter's value can't hold a NUL character or a lone surrogate")
    return dict(given)


def _limit(limit: int) -> int:
    if not 1 <= limit <= MAX_LIMIT:
        raise Refused(f"limit is from 1 to {MAX_LIMIT:,}; for everything, download the CSV")
    return limit


def _storable(text: str) -> bool:
    """Postgres text holds no NUL, and UTF-8 encodes no lone surrogate (which JSON allows)."""
    if "\x00" in text:
        return False
    try:
        text.encode()
    except UnicodeEncodeError:
        return False
    return True


def _question(**parts: Any) -> str:
    """What a cursor was given for: a page continues only the question it answered, as
    matching takes it (columns in order, values ignoring case), so other filters can't
    pick up after its last row and miss the rows before it (INV-15)."""
    if isinstance(parts.get("filters"), Mapping):
        parts["filters"] = sorted((c, v.casefold()) for c, v in parts["filters"].items())
    text = json.dumps(parts, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _cursor(fields: dict[str, str]) -> str:
    text = json.dumps(fields, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _uncursor(cursor: str, fields: tuple[str, ...]) -> dict[str, str]:
    try:
        value = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except (binascii.Error, ValueError):
        value = None
    if not isinstance(value, dict) or any(
        not isinstance(value.get(f), str) or not _storable(value[f]) for f in fields
    ):
        raise Refused("That cursor isn't one msx gave for this question. Start again without it")
    return value


def _held(sync: Sync, dataset: str) -> dict[str, Any] | None:
    """What an answer says of a dataset msx kept (INV-11, INV-9), or None."""
    state = sync.datasets.get(dataset)
    kept = state.kept if state else None
    if kept is None:
        return None
    return {
        "produced_at": kept.produced_at.isoformat(),
        "produced": kept.produced,
        "read_at": kept.read_at.isoformat(),
        "error": inventory.latest_failure(state),
    }


def _not_kept(
    backend: Backend, tenant: str, sync: Sync | None, dataset: str | None, now: datetime
) -> NotKept:
    if sync is None:
        return NotKept(
            "msx doesn't keep this tenant's inventory. An Operator turns on Inventory sync "
            "on the Fleet page"
        )
    what = f"the {dataset}" if dataset else "any of the inventory"
    if sync.paused:
        return NotKept(
            f"msx hasn't kept {what} yet, and the sync is paused: {sync.paused}. An "
            "Operator turns it on again on the Fleet page"
        )
    states = inventory.status(backend, tenant, now)["datasets"]
    named = [states[name] for name in ([dataset] if dataset else DATASETS)]
    due = min((state["next_at"] for state in named if state["next_at"]), default=None)
    when = f"The next read is due at {due}" if due else "No read is due"
    failed = next((state["error"] for state in named if state["error"]), None)
    if failed:
        return NotKept(f"msx hasn't kept {what} yet: its last read failed ({failed}). {when}")
    return NotKept(f"msx hasn't kept {what} yet. {when}")


def rows(
    backend: Backend,
    tenant: str,
    dataset: str,
    *,
    filters: Mapping[str, str],
    now: datetime,
    limit: int = LIMIT,
    cursor: str | None = None,
) -> Page:
    """A page of a dataset's kept rows, in key order (INV-15)."""
    wanted = _filters(dataset, filters)
    _limit(limit)
    question = _question(dataset=dataset, filters=wanted)
    after = started = None
    if cursor is not None:
        fields = _uncursor(cursor, ("dataset", "after", "read_at", "question"))
        if fields["dataset"] != dataset:
            raise Refused(f"That cursor is for the {fields['dataset']}, not the {dataset}")
        if fields["question"] != question:
            raise Refused(OTHER_QUESTION)
        after, started = fields["after"], fields["read_at"]
    doc, found = backend.inventory.page(
        tenant, dataset, filters=wanted, after=after, limit=limit + 1
    )
    sync = Sync.model_validate(doc) if doc else None
    held = _held(sync, dataset) if sync else None
    if held is None:
        raise _not_kept(backend, tenant, sync, dataset, now)
    if started is not None and started != held["read_at"]:
        raise ReadAgain(
            f"msx read the {dataset} again at {held['read_at']}, after this cursor's first "
            "page. Start again without the cursor"
        )
    more, found = len(found) > limit, found[:limit]
    return Page(
        head={
            "dataset": dataset,
            **held,
            "paused": sync.paused,
            "filterable": list(filterable(dataset)),
        },
        name="rows",
        items=[_in_order(dataset, row) for _, row in found],
        cursors=[
            _cursor(
                {"dataset": dataset, "after": key, "read_at": held["read_at"], "question": question}
            )
            for key, _ in found
        ],
        more=more,
    )


def _since(since: str | None) -> datetime | None:
    if since is None:
        return None
    try:
        at = datetime.fromisoformat(since)
    except ValueError:
        at = None
    if at is None or at.tzinfo is None:
        raise Refused("since is an ISO 8601 time with its offset, like 2026-10-28T00:00:00Z")
    return at


def _change(found: dict[str, Any]) -> dict[str, Any]:
    """A kept change as an answer gives it: a ``changed`` change's row, the columns that
    changed and their values before; any other's row as the change left it (INV-15)."""
    doc, dataset = found["doc"], found["dataset"]
    answer = {
        "dataset": dataset,
        "key": found["key"],
        "change": found["change"],
        "at": found["at"],
    }
    if found["change"] == "changed":
        return {
            **answer,
            "row": _in_order(dataset, doc.get("row")),
            "columns": doc.get("columns"),
            "before": _in_order(dataset, doc.get("before")),
        }
    return {**answer, "row": _in_order(dataset, doc)}


def changes(
    backend: Backend,
    tenant: str,
    *,
    filters: Mapping[str, str],
    now: datetime,
    dataset: str | None = None,
    change: str | None = None,
    since: str | None = None,
    limit: int = LIMIT,
    cursor: str | None = None,
) -> Page:
    """A page of the kept changes, newest first (INV-15)."""
    if dataset is not None and dataset not in DATASETS:
        raise Refused(f"dataset is one of: {', '.join(DATASETS)}")
    if filters and dataset is None:
        raise Refused("Filter changes by a column only with a dataset: each has its own columns")
    wanted = _filters(dataset, filters) if dataset else {}
    if change is not None and change not in CHANGES:
        raise Refused(f"change is one of: {', '.join(CHANGES)}")
    start = _since(since)
    _limit(limit)
    question = _question(
        dataset=dataset,
        change=change,
        since=start.isoformat() if start else None,
        filters=wanted,
    )
    after = None
    if cursor is not None:
        fields = _uncursor(cursor, ("at", "dataset", "key", "change", "question"))
        if fields["question"] != question:
            raise Refused(OTHER_QUESTION)
        try:
            at = datetime.fromisoformat(fields["at"])
        except ValueError:
            raise Refused("That cursor isn't one msx gave for this question") from None
        after = (at, fields["dataset"], fields["key"], fields["change"])
    doc, found = backend.inventory.changes_page(
        tenant,
        dataset=dataset,
        change=change,
        since=start,
        filters=wanted,
        after=after,
        limit=limit + 1,
    )
    sync = Sync.model_validate(doc) if doc else None
    covered = [dataset] if dataset else list(DATASETS)
    held = {name: _held(sync, name) for name in covered} if sync else {}
    if not any(held.values()):
        raise _not_kept(backend, tenant, sync, dataset, now)
    assert sync is not None
    datasets = {
        name: state
        or {
            **dict.fromkeys(TIMES),
            "error": inventory.latest_failure(sync.datasets.get(name)),
        }
        for name, state in held.items()
    }
    more, found = len(found) > limit, found[:limit]
    return Page(
        head={
            "datasets": datasets,
            "paused": sync.paused,
            "filterable": list(filterable(dataset)) if dataset else [],
        },
        name="changes",
        items=[_change(each) for each in found],
        cursors=[
            _cursor(
                {
                    **{key: each[key] for key in ("at", "dataset", "key", "change")},
                    "question": question,
                }
            )
            for each in found
        ],
        more=more,
    )


def _cell(value: Any) -> str:
    """A value as a CSV cell: a string as itself and anything else as its JSON, and an
    apostrophe before what a spreadsheet would read as a formula (INV-16)."""
    text = "" if value is None else value if isinstance(value, str) else json.dumps(value)
    return f"'{text}" if text.startswith(FORMULA_STARTS) else text


def _lines(rows: list[list[Any]]) -> str:
    buffer = io.StringIO()
    # RFC 4180: CRLF line ends, a field quoted when it holds a comma, quote or line break.
    csv.writer(buffer, lineterminator="\r\n").writerows(
        [[_cell(value) for value in row] for row in rows]
    )
    return buffer.getvalue()


def _stamp(at: str | datetime) -> str:
    when = datetime.fromisoformat(at) if isinstance(at, str) else at
    return when.strftime("%Y%m%dT%H%MZ")


def _file(
    first: Page,
    following: Iterator[Page],
    header: list[str],
    line: Callable[[dict[str, Any]], list[Any]],
) -> Iterator[str]:
    yield BOM + _lines([header])
    page = first
    while True:
        yield _lines([line(item) for item in page.items])
        if not page.more:
            return
        # Past the request's own 60 s (hosting.EDGE_REQUEST_TIMEOUT_S), a download goes
        # on over HTTP/2: each page reads under its own bound (INV-16).
        with outlives_its_request():
            page = next(following)


def rows_file(
    backend: Backend, tenant: str, dataset: str, *, filters: Mapping[str, str], now: datetime
) -> tuple[str, Iterator[str]]:
    """Every row the filters select, as a CSV file's name and its text a page at a time
    (INV-16). Nothing is held but a page; a pass that replaces the dataset while it's
    written ends the file unfinished (``ReadAgain``)."""
    first = rows(backend, tenant, dataset, filters=filters, now=now, limit=MAX_LIMIT)

    def following() -> Iterator[Page]:
        page = first
        while page.more:
            page = rows(
                backend,
                tenant,
                dataset,
                filters=filters,
                now=now,
                limit=MAX_LIMIT,
                cursor=page.cursors[-1],
            )
            yield page

    def line(row: dict[str, Any]) -> list[Any]:
        return [row.get(column) for column in COLUMNS[dataset]] + [
            first.head[time] for time in TIMES
        ]

    name = f"msx-{dataset}-{_stamp(first.head['read_at'])}.csv"
    return name, _file(first, following(), [*COLUMNS[dataset], *TIMES], line)


def changes_file(
    backend: Backend,
    tenant: str,
    dataset: str | None,
    *,
    filters: Mapping[str, str],
    now: datetime,
    change: str | None = None,
    since: str | None = None,
) -> tuple[str, Iterator[str]]:
    """The changes the filters select, newest first, as a CSV file (INV-16). One dataset
    a file: each has its own columns. Every row carries the first page's times, so a pass
    while it's written ends the file unfinished (``ReadAgain``), as a rows file does."""
    if dataset is None:
        raise Refused("A changes file is of one dataset: name it, since each has its own columns")
    asked = {"filters": filters, "now": now, "dataset": dataset, "change": change, "since": since}
    first = changes(backend, tenant, limit=MAX_LIMIT, **asked)
    times = first.head["datasets"][dataset]

    def following() -> Iterator[Page]:
        page = first
        while page.more:
            page = changes(backend, tenant, limit=MAX_LIMIT, cursor=page.cursors[-1], **asked)
            now_read = page.head["datasets"][dataset]["read_at"]
            if now_read != times["read_at"]:
                raise ReadAgain(
                    f"msx read the {dataset} again at {now_read}, while this file was "
                    "written. Download it again"
                )
            yield page

    def line(found: dict[str, Any]) -> list[Any]:
        row = found["row"] or {}
        return [
            found["dataset"],
            found["key"],
            found["change"],
            found["at"],
            found.get("columns"),
            found.get("before"),
            *(row.get(column) for column in COLUMNS[dataset]),
            *(times[time] for time in TIMES),
        ]

    name = f"msx-{dataset}-changes-{_stamp(now)}-read-{_stamp(times['read_at'])}.csv"
    header = [*CHANGE_COLUMNS, *COLUMNS[dataset], *TIMES]
    return name, _file(first, following(), header, line)
