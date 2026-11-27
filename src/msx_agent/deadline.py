"""The caller's deadline: one per piece of work, read by every wait inside it.

A portal request declares the sign-in proxy's limit (``hosting.EDGE_REQUEST_TIMEOUT_S``)
with ``deadline()``; Microsoft calls (``graph.live``), token acquisition
(``m365.entra``), database waits (``persistence.pg``) and notification sends
(``monitor.notify``) each take what is left of it. Work nobody declared a deadline
for (the worker, a scheduled run, a plan that outlives its request) gets
``default_deadline()``: the shortest limit msx has, for that one call or wait.
"""

from __future__ import annotations

import contextvars
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from msx_agent.hosting import EDGE_DEADLINE_WHY, EDGE_REQUEST_TIMEOUT_S


@dataclass(frozen=True)
class Deadline:
    """When the calls made inside ``deadline()`` must be done, and whose limit that is."""

    at: float  # time.monotonic()
    seconds: float
    why: str


_DEADLINE: contextvars.ContextVar[Deadline | None] = contextvars.ContextVar(
    "msx_graph_deadline", default=None
)
# The bound a call with no declared deadline gets, when the work it runs in has its own
# (``each_call_bounded``); None: the edge's.
_PER_CALL: contextvars.ContextVar[tuple[float, str] | None] = contextvars.ContextVar(
    "msx_per_call_bound", default=None
)


@contextmanager
def deadline(seconds: float, why: str) -> Iterator[Deadline]:
    """Work inside (Microsoft calls, database waits, notification sends) finishes
    within ``seconds`` or fails naming ``why``.

    ``why`` says whose limit it is ("the sign-in proxy cancels an HTTP/1.1 request
    60 s after it arrives").
    An enclosing deadline that ends sooner stays in force."""
    mine = Deadline(time.monotonic() + seconds, seconds, why)
    outer = _DEADLINE.get()
    token = _DEADLINE.set(outer if outer is not None and outer.at <= mine.at else mine)
    try:
        yield _DEADLINE.get() or mine
    finally:
        _DEADLINE.reset(token)


def current_deadline() -> Deadline | None:
    return _DEADLINE.get()


def time_left() -> float | None:
    """Seconds left on the innermost declared deadline, or None outside any.

    Token acquisition (``m365.entra``) bounds Entra's answers with this, and
    database waits (``persistence.pg``) their lock and pool waits."""
    current = _DEADLINE.get()
    return None if current is None else current.at - time.monotonic()


@contextmanager
def outlives_its_request() -> Iterator[None]:
    """For background work that outlives its request: the calls inside drop the
    request's deadline.

    A thread started from a request runs in a copy of the request's context, its
    deadline included, so every Microsoft read it made would fail once the request's
    time was up: the very limit the work was moved off the request to escape. Inside,
    each call falls back to ``default_deadline()``'s bound for that one call, as if
    no caller had declared a deadline. A ``deadline()`` declared inside still applies."""
    token = _DEADLINE.set(None)
    try:
        yield
    finally:
        _DEADLINE.reset(token)


@contextmanager
def bounded(due: Deadline) -> Iterator[None]:
    """``due`` for the calls inside, unless an enclosing deadline ends sooner."""
    outer = _DEADLINE.get()
    token = _DEADLINE.set(outer if outer is not None and outer.at <= due.at else due)
    try:
        yield
    finally:
        _DEADLINE.reset(token)


@contextmanager
def each_call_bounded(seconds: float, why: str) -> Iterator[None]:
    """Inside, a call or wait with no declared deadline gets ``seconds`` for itself, not
    the edge's limit: for work no request waits on (a background job), whose calls
    answer to no edge. ``why`` says whose bound it is."""
    token = _PER_CALL.set((seconds, why))
    try:
        yield
    finally:
        _PER_CALL.reset(token)


def default_deadline() -> Deadline:
    """The caller's deadline, or, with none declared, the bound for this one call: the
    work's own (``each_call_bounded``), else the edge's limit."""
    declared = _DEADLINE.get()
    if declared is not None:
        return declared
    per_call = _PER_CALL.get()
    if per_call is not None:
        seconds, why = per_call
        return Deadline(time.monotonic() + seconds, seconds, why)
    return Deadline(
        time.monotonic() + EDGE_REQUEST_TIMEOUT_S,
        EDGE_REQUEST_TIMEOUT_S,
        "no caller declared a deadline, so the shortest limit msx has applies: "
        + EDGE_DEADLINE_WHY,
    )
