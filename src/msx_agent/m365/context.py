"""The Microsoft connection the current request or scheduled run acts as.

Unset means no Microsoft connection: nothing reads the tenant. Kept import-light:
the store reads it on every ``client()`` call, including from the CLI.
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from msx_agent.m365.connections import M365Connection

acting_connection: ContextVar[M365Connection | None] = ContextVar(
    "msx_acting_connection", default=None
)
