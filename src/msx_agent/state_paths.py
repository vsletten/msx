"""Shared mutable-state path resolution.

The CLI, portal, MCP server, and plugin bootstrap must all resolve tenant and
portal state identically so that plans, receipts, and approval records written
by one entry point are visible to the others. Relative overrides are ignored in
favor of the XDG default so a relative `MSX_STATE` / `MSX_PORTAL_DATA` /
`XDG_STATE_HOME` value can never place mutable state relative to the current
working directory (including a source checkout).
"""

from __future__ import annotations

import os
from pathlib import Path


def state_root() -> Path:
    """Return the mutable state root shared by every local entry point."""

    configured = os.environ.get("XDG_STATE_HOME")
    configured_path = Path(configured).expanduser() if configured else None
    xdg_state_home = (
        configured_path
        if configured_path is not None and configured_path.is_absolute()
        else Path.home() / ".local" / "state"
    )
    return xdg_state_home / "msx-agent"


def default_state_path() -> Path:
    """Absolute `MSX_STATE` override or the shared XDG tenant-state file."""

    configured = os.environ.get("MSX_STATE")
    configured_path = Path(configured).expanduser() if configured else None
    if configured_path is not None and configured_path.is_absolute():
        return configured_path
    return state_root() / "tenant_state.json"


def default_portal_data_dir() -> Path:
    """Absolute `MSX_PORTAL_DATA` override or the shared XDG portal directory."""

    configured = os.environ.get("MSX_PORTAL_DATA")
    configured_path = Path(configured).expanduser() if configured else None
    if configured_path is not None and configured_path.is_absolute():
        return configured_path
    return state_root() / "portal"
