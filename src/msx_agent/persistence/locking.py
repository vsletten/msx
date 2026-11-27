"""Cross-process locks and crash-safe JSON replacement for plan ledgers."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_THREAD_LOCK = threading.RLock()
_HELD = threading.local()


@contextmanager
def locked_file(path: Path) -> Iterator[None]:
    """Hold one process-wide reentrant guard plus an advisory file lock."""

    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _THREAD_LOCK:
        held = getattr(_HELD, "paths", set())
        if path in held:
            yield
            return
        with path.open("a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            _HELD.paths = held | {path}
            try:
                yield
            finally:
                _HELD.paths = held
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def atomic_write_json(path: Path, payload: Any) -> None:
    """Durably replace a JSON file without exposing a half-written document."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as handle:
            temporary = Path(handle.name)
            json.dump(payload, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


__all__ = ["atomic_write_json", "locked_file"]
