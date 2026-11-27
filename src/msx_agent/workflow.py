"""ID-only workflow events on stdout (one JSON line each) for a log pipeline, scoped
to web and worker service work."""

from __future__ import annotations

import json
import sys
import threading
from contextlib import contextmanager
from contextvars import ContextVar

_ENABLED: ContextVar[bool] = ContextVar("msx_workflow_events", default=False)
_OUTPUT = threading.Lock()


@contextmanager
def workflow_events():
    token = _ENABLED.set(True)
    try:
        yield
    finally:
        _ENABLED.reset(token)


def emit(name: str, plan_id: str, *, related: list[str] | None = None, failed: bool = False):
    record(name, f"plan:{plan_id}", related=related, failed=failed)


def record(
    name: str,
    entity: str,
    *,
    related: list[str] | None = None,
    failed: bool = False,
    attrs: dict[str, str | int | float] | None = None,
):
    """One step of a process that happened to ``entity`` (``type:id``, an opaque id).
    ``attrs`` carry ids, counts and fixed words only, never names or emails."""
    if not _ENABLED.get():
        return
    event = {
        "msx": "event",
        "name": name,
        "entity": entity,
        "related": related or [],
        "status": "failed" if failed else "ok",
        "attrs": attrs or {},
    }
    # One write, including the newline, preserves records under competing HTTP
    # threads. No actor, error message, request body or other free text belongs here.
    with _OUTPUT:
        sys.stdout.write(json.dumps(event, separators=(",", ":")) + "\n")
        sys.stdout.flush()
