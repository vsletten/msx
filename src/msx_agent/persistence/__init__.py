"""Persistence boundaries shared by the laptop and hosted tenant stores."""

from msx_agent.persistence.file import FileBackend
from msx_agent.persistence.protocols import Backend

__all__ = ["Backend", "FileBackend"]


def select_backend(data_dir, state_path, *, plans_dir=None):
    import os

    if url := os.environ.get("DATABASE_URL"):
        from msx_agent.persistence.pg import pg_backend

        return pg_backend(url)
    return FileBackend(data_dir, state_path, plans_dir=plans_dir)
