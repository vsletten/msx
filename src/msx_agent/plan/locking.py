"""Compatibility imports for file persistence callers."""

from msx_agent.persistence.locking import atomic_write_json, locked_file

__all__ = ["atomic_write_json", "locked_file"]
