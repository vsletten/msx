"""Compatibility exports for the former portal-local tenant store."""

from msx_agent.store import TenantStore

PortalStore = TenantStore

__all__ = ["PortalStore"]
