"""Static portal mode and packaging contracts."""

from __future__ import annotations

import re
from pathlib import Path
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient

from msx_agent.portal import app as portal_app
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore


def _client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(PortalStore(data_dir=tmp_path / "portal")))


def test_react_mode_serves_packaged_shell_assets_and_fonts(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("MSX_UI", "react")
    client = _client(tmp_path)

    index = client.get("/#/plans/example")
    assert index.status_code == 200
    assert index.headers["cache-control"] == "no-store"
    assert '<div id="root"></div>' in index.text
    refs = re.findall(r'["\'](/assets/[^"\']+)["\']', index.text)
    assert refs
    assert all("app.js" not in ref for ref in refs)
    for ref in refs:
        response = client.get(ref)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-cache"
        assert "etag" in response.headers

    font = client.get("/fonts/inter-latin-opsz-normal.woff2")
    assert font.status_code == 200
    assert font.headers["cache-control"] == "no-cache"
    assert client.get("/assets/app.js").status_code == 404


def test_default_mode_serves_the_packaged_react_surface(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("MSX_UI", raising=False)
    client = _client(tmp_path)
    index = client.get("/")
    assert index.status_code == 200
    assert index.headers["cache-control"] == "no-store"
    assert '<div id="root"></div>' in index.text
    assert client.get("/assets/app.js").status_code == 404
    assert client.get("/fonts/inter-latin-opsz-normal.woff2").status_code == 200


@pytest.mark.parametrize("mode", ["spa", "hybrid"])
def test_legacy_and_invalid_ui_modes_fail_closed(tmp_path, monkeypatch, mode) -> None:
    monkeypatch.setenv("MSX_UI", mode)
    with pytest.raises(RuntimeError, match=f"Invalid MSX_UI='{mode}'"):
        create_app(PortalStore(data_dir=tmp_path / "portal"))


def test_default_mode_refuses_missing_or_corrupt_build(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("MSX_UI", raising=False)
    missing = tmp_path / "missing"
    monkeypatch.setattr(portal_app, "_REACT_WEB_DIR", missing)
    with pytest.raises(RuntimeError, match="complete packaged build"):
        create_app(PortalStore(data_dir=tmp_path / "portal-missing"))

    corrupt = tmp_path / "corrupt-missing-asset"
    (corrupt / "assets").mkdir(parents=True)
    (corrupt / "fonts").mkdir()
    (corrupt / "fonts" / "one.woff2").write_bytes(b"one")
    (corrupt / "fonts" / "two.woff2").write_bytes(b"two")
    (corrupt / "assets" / "index-12345678.css").write_text(
        "@font-face{src:url('/fonts/one.woff2')}@font-face{src:url('/fonts/two.woff2')}",
        encoding="utf-8",
    )
    (corrupt / "index.html").write_text(
        '<div id="root"></div><script type="module" src="/assets/index-missing1.js"></script>'
        '<link rel="stylesheet" href="/assets/index-12345678.css">',
        encoding="utf-8",
    )
    monkeypatch.setattr(portal_app, "_REACT_WEB_DIR", corrupt)
    with pytest.raises(RuntimeError, match="references missing assets"):
        create_app(PortalStore(data_dir=tmp_path / "portal-corrupt"))

    css_only = tmp_path / "corrupt-css-only"
    (css_only / "assets").mkdir(parents=True)
    (css_only / "fonts").mkdir()
    (css_only / "assets" / "index-12345678.css").write_text("body{}", encoding="utf-8")
    (css_only / "index.html").write_text(
        '<div id="root"></div><link rel="stylesheet" href="/assets/index-12345678.css">',
        encoding="utf-8",
    )
    monkeypatch.setattr(portal_app, "_REACT_WEB_DIR", css_only)
    with pytest.raises(RuntimeError, match="root plus hashed JS and CSS"):
        create_app(PortalStore(data_dir=tmp_path / "portal-css-only"))

    missing_font = tmp_path / "corrupt-missing-font"
    (missing_font / "assets").mkdir(parents=True)
    (missing_font / "fonts").mkdir()
    (missing_font / "assets" / "index-12345678.js").write_text("// module", encoding="utf-8")
    (missing_font / "assets" / "index-12345678.css").write_text(
        "@font-face{src:url('/fonts/one.woff2')}@font-face{src:url('/fonts/two.woff2')}",
        encoding="utf-8",
    )
    (missing_font / "index.html").write_text(
        '<div id="root"></div><script type="module" src="/assets/index-12345678.js"></script>'
        '<link rel="stylesheet" href="/assets/index-12345678.css">',
        encoding="utf-8",
    )
    monkeypatch.setattr(portal_app, "_REACT_WEB_DIR", missing_font)
    with pytest.raises(RuntimeError, match="references missing fonts"):
        create_app(PortalStore(data_dir=tmp_path / "portal-missing-font"))


def test_built_wheel_contains_complete_react_portal() -> None:
    wheels = sorted((Path(__file__).parents[1] / "dist").glob("msx_agent-*.whl"))
    if not wheels:
        pytest.skip("wheel inspection runs after `uv build`; no local wheel present")
    with ZipFile(wheels[-1]) as wheel:
        names = set(wheel.namelist())
    prefix = "msx_agent/portal/web_dist/"
    assert prefix + "index.html" in names
    assert any(name.startswith(prefix + "assets/") and name.endswith(".js") for name in names)
    assert any(name.startswith(prefix + "assets/") and name.endswith(".css") for name in names)
    assert prefix + "fonts/inter-latin-opsz-normal.woff2" in names
    assert prefix + "fonts/jetbrains-mono-latin-wght-normal.woff2" in names
    assert not any(name.startswith("msx_agent/portal/web/") for name in names)


def test_legacy_portal_source_is_removed() -> None:
    legacy = Path(__file__).parents[1] / "src" / "msx_agent" / "portal" / "web"
    assert not legacy.exists()
