#!/usr/bin/env python3
"""Install a built wheel in isolation and smoke its packaged React portal."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def _request(url: str) -> tuple[int, dict[str, str], bytes]:
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            return (
                response.status,
                {key.lower(): value for key, value in response.headers.items()},
                response.read(),
            )
    except urllib.error.HTTPError as exc:
        return exc.code, {key.lower(): value for key, value in exc.headers.items()}, exc.read()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=180,
    )
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout.strip()


def smoke(wheel: Path, repo_root: Path) -> dict[str, object]:
    wheel = wheel.resolve()
    if not wheel.is_file() or wheel.suffix != ".whl":
        raise ValueError(f"expected one built wheel, got {wheel}")

    with tempfile.TemporaryDirectory(prefix="msx-installed-wheel-") as raw_temp:
        root = Path(raw_temp).resolve()
        if root == repo_root or repo_root in root.parents or root in repo_root.parents:
            raise RuntimeError("temporary installed-wheel environment overlaps the source checkout")
        venv = root / "venv"
        _run(["uv", "venv", "--python", sys.executable, str(venv)], cwd=root)
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        msx = venv / ("Scripts/msx.exe" if os.name == "nt" else "bin/msx")
        _run(["uv", "pip", "install", "--python", str(python), str(wheel)], cwd=root)

        clean_env = os.environ.copy()
        for name in (
            "PYTHONPATH",
            "MSX_STATE",
            "MSX_PORTAL_DATA",
            "MSX_ARTIFACTS",
            "TYPESAFE_API_KEY",
        ):
            clean_env.pop(name, None)
        clean_env.update(
            {
                "HOME": str(root / "home"),
                "XDG_STATE_HOME": str(root / "state"),
                "MSX_STATE": str(root / "state" / "tenant.json"),
                "MSX_PORTAL_DATA": str(root / "state" / "portal"),
            }
        )
        (root / "home").mkdir()

        imported_from = Path(
            _run(
                [str(python), "-c", "import msx_agent; print(msx_agent.__file__)"],
                cwd=root,
                env=clean_env,
            )
        ).resolve()
        if repo_root in imported_from.parents:
            raise RuntimeError(f"installed smoke imported from source checkout: {imported_from}")
        if venv not in imported_from.parents:
            raise RuntimeError(
                f"installed smoke imported outside temporary environment: {imported_from}"
            )

        port = _free_port()
        log_path = root / "serve.log"
        with log_path.open("w+", encoding="utf-8") as log:
            process = subprocess.Popen(
                [str(msx), "serve", "--host", "127.0.0.1", "--port", str(port)],
                cwd=root,
                env=clean_env,
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                base = f"http://127.0.0.1:{port}"
                deadline = time.monotonic() + 45
                while True:
                    if process.poll() is not None:
                        log.seek(0)
                        raise RuntimeError(f"installed portal exited early:\n{log.read()}")
                    try:
                        health_status, _, health_body = _request(base + "/api/health")
                        if health_status == 200:
                            break
                    except OSError:
                        pass
                    if time.monotonic() >= deadline:
                        log.seek(0)
                        raise RuntimeError(
                            f"installed portal did not become healthy:\n{log.read()}"
                        )
                    time.sleep(0.25)

                health = json.loads(health_body)
                if health.get("status") != "ok":
                    raise RuntimeError(f"unexpected health payload: {health}")
                root_status, root_headers, root_body = _request(base + "/")
                if root_status != 200 or "no-store" not in root_headers.get("cache-control", ""):
                    raise RuntimeError(
                        "portal root did not return 200 with Cache-Control: no-store"
                    )
                html = root_body.decode("utf-8")
                asset_match = re.search(r'["\'](/assets/[^"\']+\.(?:js|css))["\']', html)
                if not asset_match or not re.search(
                    r"-[A-Za-z0-9_-]{8,}\.(?:js|css)$", asset_match[1]
                ):
                    raise RuntimeError("portal root did not reference a content-hashed React asset")
                asset_status, asset_headers, _ = _request(base + asset_match[1])
                if asset_status != 200 or "no-cache" not in asset_headers.get("cache-control", ""):
                    raise RuntimeError(
                        "hashed asset did not return 200 with Cache-Control: no-cache"
                    )
                if "etag" not in asset_headers:
                    raise RuntimeError("hashed asset response did not include an ETag")
                deep_status, deep_headers, deep_body = _request(base + "/#/plans/installed-smoke")
                if (
                    deep_status != 200
                    or "no-store" not in deep_headers.get("cache-control", "")
                    or b'<div id="root"></div>' not in deep_body
                ):
                    raise RuntimeError("hash deep link did not serve the packaged React shell")
                legacy_status, _, _ = _request(base + "/assets/app.js")
                legacy_source_status, _, _ = _request(base + "/portal/web/app.js")
                if legacy_status != 404 or legacy_source_status != 404:
                    raise RuntimeError("legacy portal assets remained reachable")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)

        return {
            "ok": True,
            "wheel": wheel.name,
            "imported_from_temporary_venv": True,
            "health": 200,
            "root": 200,
            "deep_link": 200,
            "asset": asset_match[1],
            "asset_cache_control": asset_headers["cache-control"],
            "legacy_asset": legacy_status,
            "legacy_source_asset": legacy_source_status,
            "process_exit": process.returncode,
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    if shutil.which("uv") is None:
        print("installed-wheel smoke requires uv", file=sys.stderr)
        return 2
    try:
        receipt = smoke(args.wheel, args.repo_root.resolve())
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"installed-wheel portal smoke failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
