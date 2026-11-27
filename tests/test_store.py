"""TenantStore is the domain state root; the portal path remains compatible."""

from pathlib import Path

import pytest

from msx_agent.portal.store import PortalStore
from msx_agent.store import TenantStore, TenantUnavailable


@pytest.mark.no_tenant
def test_portal_store_is_deprecation_alias_for_tenant_store(tmp_path) -> None:
    assert PortalStore is TenantStore
    store = TenantStore(data_dir=tmp_path / "tenant")
    assert store.plans_dir == tmp_path / "tenant" / "plans"
    with pytest.raises(TenantUnavailable):
        store.client()  # no Microsoft tenant: nothing to read


def test_xdg_state_defaults_are_shared_and_outside_the_checkout(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.delenv("MSX_STATE", raising=False)
    monkeypatch.delenv("MSX_PORTAL_DATA", raising=False)

    store = TenantStore()

    assert store.state_path == tmp_path / "xdg-state" / "msx-agent" / "tenant_state.json"
    assert store.data_dir == tmp_path / "xdg-state" / "msx-agent" / "portal"


def test_relative_xdg_state_home_is_ignored(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", "relative-state")
    monkeypatch.delenv("MSX_STATE", raising=False)
    monkeypatch.delenv("MSX_PORTAL_DATA", raising=False)

    store = TenantStore()

    expected_root = tmp_path / "home" / ".local" / "state" / "msx-agent"
    assert store.state_path == expected_root / "tenant_state.json"
    assert store.data_dir == expected_root / "portal"
    assert not (Path.cwd() / "relative-state").exists()


def test_relative_msx_state_and_portal_data_overrides_are_ignored(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.setenv("MSX_STATE", "relative-state/tenant_state.json")
    monkeypatch.setenv("MSX_PORTAL_DATA", "relative-portal")

    store = TenantStore()

    expected_root = tmp_path / "xdg-state" / "msx-agent"
    assert store.state_path == expected_root / "tenant_state.json"
    assert store.data_dir == expected_root / "portal"
    assert not (Path.cwd() / "relative-state").exists()
    assert not (Path.cwd() / "relative-portal").exists()


def test_relative_msx_state_does_not_shadow_explicit_data_dir(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("MSX_STATE", "relative-state/tenant_state.json")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))

    store = TenantStore(data_dir=tmp_path / "embedded" / "portal")

    # Explicit stores remain self-contained; a relative override is ignored,
    # not treated as an absolute pointer to the global XDG default.
    assert store.state_path == tmp_path / "embedded" / "portal" / "tenant_state.json"
    assert store.data_dir == tmp_path / "embedded" / "portal"
    assert not (Path.cwd() / "relative-state").exists()


def test_explicit_state_paths_override_xdg_defaults(tmp_path, monkeypatch) -> None:
    state = tmp_path / "explicit" / "tenant.json"
    portal = tmp_path / "explicit" / "portal"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.setenv("MSX_STATE", str(state))
    monkeypatch.setenv("MSX_PORTAL_DATA", str(portal))

    store = TenantStore()

    assert store.state_path == state
    assert store.data_dir == portal


def test_domain_modules_do_not_import_store_from_portal_package() -> None:
    source_root = Path(__file__).parents[1] / "src" / "msx_agent"
    offenders = [
        str(path.relative_to(source_root))
        for path in source_root.rglob("*.py")
        if "portal" not in path.relative_to(source_root).parts
        and "from msx_agent.portal.store" in path.read_text()
    ]
    assert offenders == []
