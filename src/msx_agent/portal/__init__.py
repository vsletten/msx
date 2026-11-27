from msx_agent.portal.store import PortalStore

__all__ = ["PortalStore", "create_app"]


def __getattr__(name: str):
    """Load the FastAPI factory lazily so schedule imports cannot cycle through portal.app."""

    if name == "create_app":
        from msx_agent.portal.app import create_app

        return create_app
    raise AttributeError(name)
