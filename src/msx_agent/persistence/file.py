"""The existing file layouts and durable replacements behind repository ports."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from msx_agent.persistence.locking import atomic_write_json, locked_file
from msx_agent.persistence.protocols import Document, StagingLost
from msx_agent.state_paths import default_state_path


class FileLocks:
    def __init__(self, paths: dict[str, Path]):
        self.paths = paths

    @contextmanager
    def mutex(self, name: str):
        with locked_file(self.paths[name]):
            yield

    def read(self, name: str):
        return self.mutex(name)


class FileJsonRepo:
    def __init__(self, path: Path):
        self.path = Path(path)

    def check_visible(self, kind: str, key: str) -> None:
        pass

    def renew_lease(
        self, run_id: str, worker_token: str, *, at: datetime, expires_at: datetime
    ) -> bool | None:
        return None  # File execution uses the normal locked document mutation.

    def admission_snapshot(self, grant_class_key: str) -> Document | None:
        return None

    def read(self) -> Document:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def write(self, payload: Document) -> None:
        atomic_write_json(self.path, payload)


class FilePlanRepo:
    def __init__(self, directory: Path):
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)

    def reference(self, plan_id: str) -> str:
        return str(self.directory / f"{_key(plan_id)}.json")

    def get(self, plan_id: str) -> Document | None:
        try:
            _key(plan_id)
        except ValueError:
            return None
        path = Path(self.reference(plan_id))
        return json.loads(path.read_text()) if path.exists() else None

    def put(self, plan_id: str, doc: Document) -> None:
        atomic_write_json(Path(self.reference(plan_id)), doc)

    def list(self) -> list[Document]:
        docs = []
        for path in self.directory.glob("*.json"):
            try:
                docs.append(json.loads(path.read_text()))
            except (OSError, ValueError):
                continue
        return docs


def _text(value: object) -> str | None:
    """A value as Postgres's ``->>`` gives it: a string as itself, anything else as its
    JSON, a null as nothing."""
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value)


def _matches(doc: Document, filters: Mapping[str, str]) -> bool:
    for column, value in filters.items():
        text = _text(doc.get(column))
        if text is None or text.lower() != value.lower():
            return False
    return True


def _key(key: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]+", key) or key in {".", ".."}:
        raise ValueError("invalid document id")
    return key


class FileDocRepo:
    def __init__(self, data_dir: Path, state_path: Path):
        self.data_dir = data_dir
        self.gates_dir = state_path.parent / "gates"

    def _path(self, collection: str, key: str) -> Path:
        key = _key(key)
        if collection == "diagnoses":
            if key != "latest":  # a live tenant's own latest answer (TenantStore)
                return self.data_dir / f"access_diagnosis_{key}.json"
            return self.data_dir / "latest_access_diagnosis.json"
        if collection == "fleet":
            return self.data_dir / "fleet_snapshot.json"
        if collection == "notification_config":
            return self.data_dir / "notifications_config.json"
        if collection == "patch_exposure":
            return self.data_dir / "patch_exposure_runs" / f"{key}.json"
        if collection == "last_runs":
            return self.data_dir / "last_runs" / f"{key}.json"
        if collection == "signin_history":
            return self.data_dir / "signin_history" / f"{key}.json"
        if collection == "gate_policies":
            return self.gates_dir / f"{key}.json"
        folders = {
            "gate_drafts": "drafts",
            "gate_history": "history",
            "gate_jobs": "jobs",
            "replay": "replay",
        }
        if collection in folders:
            return self.gates_dir / folders[collection] / f"{key}.json"
        raise ValueError(f"unknown document collection {collection}")

    def reference(self, collection: str, key: str) -> str:
        return str(self._path(collection, key))

    def key(self, collection: str, reference: str) -> str:
        # CLI compatibility accepts existing file references. HTTP uses ids.
        if "/" not in reference and "\\" not in reference and not reference.endswith(".json"):
            return _key(reference)
        candidate = Path(reference).expanduser().resolve()
        key = candidate.stem
        if candidate != self._path(collection, key).resolve():
            raise ValueError("document reference is outside its collection")
        return _key(key)

    def get(self, collection: str, key: str) -> Document | None:
        try:
            _key(key)
        except ValueError:
            return None
        path = self._path(collection, key)
        return json.loads(path.read_text()) if path.exists() else None

    def put(self, collection: str, key: str, doc: Document, *, create: bool = False) -> None:
        path = self._path(collection, key)
        if create:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x") as handle:
                json.dump(doc, handle, indent=2)
        else:
            atomic_write_json(path, doc)

    def delete(self, collection: str, key: str) -> None:
        self._path(collection, key).unlink()

    def list(self, collection: str) -> list[Document]:
        singletons = {"diagnoses": "latest", "fleet": "latest", "notification_config": "config"}
        if collection in singletons:
            doc = self.get(collection, singletons[collection])
            return [doc] if doc is not None else []
        sample = self._path(collection, "sample")
        docs = []
        for path in sample.parent.glob("*.json"):
            try:
                docs.append(json.loads(path.read_text()))
            except (OSError, ValueError):
                continue
        return docs


class FileInventoryRepo:
    """One JSON file per tenant, replaced whole under its lock: the sync, each dataset's
    rows and the changes (``InventoryRepo``)."""

    def __init__(self, directory: Path):
        self.directory = directory

    def _path(self, tenant: str) -> Path:
        return self.directory / f"{_key(tenant)}.json"

    def _read(self, tenant: str) -> Document:
        path = self._path(tenant)
        return json.loads(path.read_text()) if path.exists() else {}

    def _fenced(self, state: Document, fence: str) -> bool:
        return (state.get("sync") or {}).get("fence") == fence

    def sync(self, tenant: str) -> Document | None:
        return self._read(tenant).get("sync")

    def syncs(self) -> list[Document]:
        found = []
        for path in self.directory.glob("*.json"):
            try:
                sync = json.loads(path.read_text()).get("sync")
            except (OSError, ValueError):
                continue
            if sync:
                found.append(sync)
        return found

    def start(self, tenant: str, doc: Document) -> Document:
        with locked_file(self._path(tenant).with_suffix(".lock")):
            state = self._read(tenant)
            started = {**doc, "datasets": (state.get("sync") or {}).get("datasets", {})}
            atomic_write_json(self._path(tenant), {**state, "sync": started})
            return started

    def update(self, tenant: str, fence: str, doc: Document) -> bool:
        with locked_file(self._path(tenant).with_suffix(".lock")):
            state = self._read(tenant)
            if not self._fenced(state, fence):
                return False
            atomic_write_json(self._path(tenant), {**state, "sync": doc})
            return True

    def _staging(self, run: str) -> Path:
        return self.directory / "staging" / f"{_key(run)}.json"

    def _staged_state(self, run: str, tenant: str, dataset: str) -> Document:
        path = self._staging(run)
        if path.exists():
            return json.loads(path.read_text())
        return {"tenant": tenant, "dataset": dataset, "rows": {}, "changes": []}

    def stage(self, run: str, tenant: str, dataset: str, rows: dict[str, Document]) -> list[str]:
        with locked_file(self._staging(run).with_suffix(".lock")):
            state = self._staged_state(run, tenant, dataset)
            repeated = [key for key in rows if key in state["rows"]]
            state["rows"].update({key: row for key, row in rows.items() if key not in repeated})
            atomic_write_json(self._staging(run), state)
        return repeated

    def stage_changes(self, run: str, tenant: str, dataset: str, changes: list[Document]) -> int:
        with locked_file(self._staging(run).with_suffix(".lock")):
            state = self._staged_state(run, tenant, dataset)
            seen = {_once(change) for change in state["changes"]}
            new = []
            for change in changes:
                if _once(change) not in seen:
                    seen.add(_once(change))
                    new.append(change)
            state["changes"].extend(new)
            atomic_write_json(self._staging(run), state)
        return len(new)

    def unstage(self, run: str) -> None:
        with locked_file(self._staging(run).with_suffix(".lock")):
            self._staging(run).unlink(missing_ok=True)

    def _drop_staging(self, run: str) -> None:
        """After a commit is saved: a run left behind is pruned later (``prune_staging``),
        so failing to drop it mustn't turn a kept read into a failed one."""
        try:
            self.unstage(run)
        except OSError:
            pass

    def _take(self, run: str, staged: int) -> Document:
        state = self._staged_state(run, "", "")
        found = len(state["rows"]) + len(state["changes"])
        if found != staged:
            raise StagingLost(staged, found)
        return state

    def replace(
        self,
        tenant: str,
        fence: str,
        dataset: str,
        run: str,
        *,
        staged: int,
        at: datetime,
        ignore: tuple[str, ...] | None,
        to_the_second: tuple[str, ...] = (),
        doc: Callable[[int, int], Document],
        prune_before: datetime,
    ) -> tuple[int, int] | None:
        with locked_file(self._path(tenant).with_suffix(".lock")):
            state = self._read(tenant)
            if not self._fenced(state, fence):
                self.unstage(run)
                return None
            taken = self._take(run, staged)
            rows = taken["rows"]
            previous = state.get("rows", {}).get(dataset, {})
            found = self._new(state, dataset, taken["changes"])
            if ignore is not None:
                found += row_changes(previous, rows, at, ignore, to_the_second)
            state["rows"] = {**state.get("rows", {}), dataset: rows}
            self._keep(state, tenant, dataset, found, doc(len(rows), len(found)), prune_before)
            self._drop_staging(run)
            return len(rows), len(found)

    @staticmethod
    def _new(state: Document, dataset: str, changes: list[Document]) -> list[Document]:
        """The staged changes not kept before (INV-3)."""
        kept = {
            _once(change) for change in state.get("changes", []) if change["dataset"] == dataset
        }
        return [change for change in changes if _once(change) not in kept]

    def _keep(
        self,
        state: Document,
        tenant: str,
        dataset: str,
        changes: list[Document],
        doc: Document,
        prune_before: datetime,
    ) -> None:
        kept = [
            change
            for change in state.get("changes", [])
            if datetime.fromisoformat(change["at"]) >= prune_before
        ]
        state["changes"] = kept + [{**change, "dataset": dataset} for change in changes]
        state["sync"] = doc
        atomic_write_json(self._path(tenant), state)

    def rows(self, tenant: str, dataset: str) -> dict[str, Document]:
        return self._read(tenant).get("rows", {}).get(dataset, {})

    def changes(self, tenant: str, since: datetime) -> list[Document]:
        found = [
            change
            for change in self._read(tenant).get("changes", [])
            if datetime.fromisoformat(change["at"]) >= since
        ]
        return sorted(found, key=lambda change: change["at"], reverse=True)

    def page(
        self,
        tenant: str,
        dataset: str,
        *,
        filters: Mapping[str, str],
        after: str | None,
        limit: int,
    ) -> tuple[Document | None, list[tuple[str, Document]]]:
        state = self._read(tenant)  # one file, replaced whole: one snapshot
        rows = state.get("rows", {}).get(dataset, {})
        found = sorted(
            (key, doc)
            for key, doc in rows.items()
            if (after is None or key > after) and _matches(doc, filters)
        )
        return state.get("sync"), found[:limit]

    def changes_page(
        self,
        tenant: str,
        *,
        dataset: str | None,
        change: str | None,
        since: datetime | None,
        filters: Mapping[str, str],
        after: tuple[datetime, str, str, str] | None,
        limit: int,
    ) -> tuple[Document | None, list[Document]]:
        state = self._read(tenant)

        def order(found: Document) -> tuple:
            # Newest first, then dataset, key and change: negate the time to sort once.
            at = datetime.fromisoformat(found["at"])
            return (-at.timestamp(), found["dataset"], found["key"], found["change"])

        last = None if after is None else (-after[0].timestamp(), *after[1:])
        found = sorted(
            (
                found
                for found in state.get("changes", [])
                if (dataset is None or found["dataset"] == dataset)
                and (change is None or found["change"] == change)
                and (since is None or datetime.fromisoformat(found["at"]) >= since)
                and (last is None or order(found) > last)
                and _matches(
                    found["doc"].get("row", {}) if found["change"] == "changed" else found["doc"],
                    filters,
                )
            ),
            key=order,
        )
        return state.get("sync"), found[:limit]

    def prune(self, tenant: str, before: datetime) -> None:
        with locked_file(self._path(tenant).with_suffix(".lock")):
            state = self._read(tenant)
            if "sync" not in state:
                return
            kept = [
                change
                for change in state.get("changes", [])
                if datetime.fromisoformat(change["at"]) >= before
            ]
            if len(kept) != len(state.get("changes", [])):
                atomic_write_json(self._path(tenant), {**state, "changes": kept})

    def prune_staging(self, before: datetime) -> None:
        for path in (self.directory / "staging").glob("*.json"):
            try:
                if datetime.fromtimestamp(path.stat().st_mtime, UTC) < before:
                    path.unlink(missing_ok=True)
            except OSError:
                continue

    def drop(self, tenant: str) -> None:
        with locked_file(self._path(tenant).with_suffix(".lock")):
            self._path(tenant).unlink(missing_ok=True)
            for path in (self.directory / "staging").glob("*.json"):
                try:
                    if json.loads(path.read_text()).get("tenant") == tenant:
                        path.unlink(missing_ok=True)
                except (OSError, ValueError):
                    continue


def _once(change: Document) -> tuple[str, str, datetime]:
    """What makes a change one change (INV-3): its key, kind and time."""
    return change["key"], change["change"], datetime.fromisoformat(change["at"])


def row_changes(
    previous: dict[str, Document],
    current: dict[str, Document],
    at: datetime,
    ignore: tuple[str, ...],
    to_the_second: tuple[str, ...] = (),
) -> list[Document]:
    """What changed between two full reads (INV-10), as ``PgInventory.replace`` finds it
    in SQL: each row added or removed, and each changed, naming the columns whose values
    differ (either side's, ``ignore`` left out, ``to_the_second`` compared without the
    fraction after a ".")."""

    def compared(column: str, row: Document) -> object:
        value = row.get(column)
        if column in to_the_second and isinstance(value, str):
            return value.split(".", 1)[0]
        return value

    when = at.isoformat()
    changes: list[Document] = []
    for key in sorted(current.keys() - previous.keys()):
        changes.append({"key": key, "change": "added", "at": when, "doc": current[key]})
    for key in sorted(previous.keys() - current.keys()):
        changes.append({"key": key, "change": "removed", "at": when, "doc": previous[key]})
    for key in sorted(current.keys() & previous.keys()):
        before, after = previous[key], current[key]
        columns = sorted(
            column
            for column in after.keys() | before.keys()
            if column not in ignore and compared(column, after) != compared(column, before)
        )
        if columns:
            changes.append(
                {
                    "key": key,
                    "change": "changed",
                    "at": when,
                    "doc": {
                        "columns": columns,
                        "before": {column: before.get(column) for column in columns},
                        "row": after,
                    },
                }
            )
    return changes


class FileConnectionRepo:
    """One JSON object keyed by person id; callers write under the "m365" mutex."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def _read(self) -> dict[str, Document]:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def get(self, person_id: str) -> Document | None:
        return self._read().get(_key(person_id))

    def put(self, person_id: str, doc: Document) -> None:
        connections = self._read()
        connections[_key(person_id)] = doc
        atomic_write_json(self.path, connections)

    def list(self) -> list[Document]:
        return list(self._read().values())


class FileOutboxRepo:
    def __init__(self, path: Path):
        self.path = path
        self.lock_path = path.with_suffix(path.suffix + ".lock")

    def list(self) -> list[Document]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]

    def _write(self, entries: list[Document]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("".join(json.dumps(entry) + "\n" for entry in entries))

    def append(self, entries: list[Document]) -> list[str]:
        """Append entries; return the dedup keys stored (those not already present)."""
        with locked_file(self.lock_path):
            known = {entry.get("dedup_key") for entry in self.list()}
            fresh = [entry for entry in entries if entry.get("dedup_key") not in known]
            if fresh:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a") as handle:
                    for entry in fresh:
                        handle.write(json.dumps(entry) + "\n")
        return [entry.get("dedup_key", "") for entry in fresh]

    def claim(
        self, dedup_key: str, token: str, *, now: datetime, until: datetime
    ) -> Document | None:
        with locked_file(self.lock_path):
            entries = self.list()
            for index, entry in enumerate(entries):
                if entry.get("dedup_key") == dedup_key and _claimable(entry, now):
                    entries[index] = entry | {
                        "status": "sending",
                        "claim_token": token,
                        "claim_until": until.isoformat(),
                    }
                    self._write(entries)
                    return entries[index]
        return None

    def finish(self, dedup_key: str, token: str, doc: Document) -> bool:
        with locked_file(self.lock_path):
            entries = self.list()
            for index, entry in enumerate(entries):
                if entry.get("dedup_key") == dedup_key and entry.get("claim_token") == token:
                    entries[index] = doc
                    self._write(entries)
                    return True
        return False


def _claimable(entry: Document, now: datetime) -> bool:
    """Due to send: pending and past its next attempt, or a sender's claim lapsed."""

    def at(field: str) -> datetime | None:
        value = entry.get(field)
        return datetime.fromisoformat(value) if value else None

    if entry.get("status") == "pending":
        due = at("next_attempt_at")
        return due is None or due <= now
    lapsed = at("claim_until")
    return entry.get("status") == "sending" and lapsed is not None and lapsed <= now


class FileBackend:
    uses_postgres = False

    def __init__(self, data_dir: Path, state_path: Path, *, plans_dir: Path | None = None):
        self.data_dir = Path(data_dir)
        self.state_path = Path(state_path)
        self.plans = FilePlanRepo(plans_dir or self.data_dir / "plans")
        (self.data_dir / "patch_exposure_runs").mkdir(parents=True, exist_ok=True)
        self.executions = FileJsonRepo(self.data_dir / "execution-runs.json")
        self.grants = FileJsonRepo(self.data_dir / "class_approvals.json")
        self.schedules = FileJsonRepo(self.data_dir / "schedules.json")
        self.outbox = FileOutboxRepo(self.data_dir / "notifications_outbox.jsonl")
        self.docs = FileDocRepo(self.data_dir, self.state_path)
        self.connections = FileConnectionRepo(self.data_dir / "m365_connections.json")
        self.inventory = FileInventoryRepo(self.data_dir / "inventory")
        self.locks = FileLocks(
            {
                "execution": self.data_dir / ".execution.lock",
                "dispatch": self.data_dir / ".tenant-dispatch.lock",
                "schedule": self.data_dir / "schedules.json.lock",
                "policy_sign": self.state_path.parent / "gates" / ".policy-sign.lock",
                "m365": self.data_dir / ".m365.lock",
            }
        )

    masked_count = 0

    def remember_person(self, person_id: str, email: str, name: str) -> None:
        pass

    def tick_worker(self, worker: str) -> None:
        pass

    def last_worker_tick(self) -> str | None:
        return None

    def close(self) -> None:
        pass


def backend_for_state(state_path: Path | None = None):
    state = Path(state_path) if state_path is not None else default_state_path()
    from msx_agent.persistence import select_backend

    return select_backend(state.parent, state)
