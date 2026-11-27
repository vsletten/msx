#!/usr/bin/env python3
"""Validate the lockfile-backed dependency and license inventory."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

PYTHON_LICENSES = {
    "cryptography": "Apache-2.0 OR BSD-3-Clause",
    "fastapi": "MIT",
    "httpcore": "BSD-3-Clause",
    "httpx": "BSD-3-Clause",
    "jsonschema": "MIT",
    "mcp": "MIT",
    "msal": "MIT",
    "pydantic": "MIT",
    "psycopg": "LGPL-3.0-only",
    "pytest": "MIT",
    "pyyaml": "MIT",
    "ruff": "MIT",
    "typer": "MIT",
    "uvicorn": "BSD-3-Clause",
    "watchfiles": "MIT",
}

PYTHON_USE = {
    "fastapi": "Runtime HTTP API and portal",
    "httpcore": "Runtime socket layer under httpx (live Graph call deadline)",
    "httpx": "Runtime HTTP client",
    "mcp": "Runtime MCP server",
    "msal": "Runtime delegated Microsoft sign-in (auth code + PKCE)",
    "cryptography": "Runtime AES-GCM encryption of stored Microsoft token caches",
    "pydantic": "Runtime validation and models",
    "psycopg": "Runtime Postgres repositories (binary and pool extras)",
    "typer": "Runtime CLI",
    "uvicorn": "Runtime ASGI server",
    "jsonschema": "Development manifest validation",
    "pytest": "Development test runner",
    "pyyaml": "Development YAML test data and checks",
    "ruff": "Development lint and format gate",
    "watchfiles": "Development worker reload",
}

NPM_USE = {
    "react": "Shipped portal runtime",
    "react-dom": "Shipped portal renderer",
    "@eslint/js": "Lint configuration",
    "@testing-library/jest-dom": "DOM assertions",
    "@testing-library/react": "React component tests",
    "@types/node": "Node type declarations",
    "@types/react": "React type declarations",
    "@types/react-dom": "React DOM type declarations",
    "@vitejs/plugin-react": "React build integration",
    "eslint": "Lint runner",
    "eslint-plugin-react-hooks": "React hooks lint rules",
    "globals": "Lint environment globals",
    "jsdom": "Test DOM",
    "typescript": "Type checker",
    "typescript-eslint": "TypeScript lint integration",
    "vite": "Portal bundler",
    "vitest": "Frontend test runner",
}

# Runtime closure plus exceptional-license packages called out by the existing review.
NPM_TRANSITIVE = {
    "scheduler": ("node_modules/scheduler", "React runtime scheduler (shipped)"),
    "@csstools/color-helpers": (
        "node_modules/@csstools/color-helpers",
        "Test DOM/CSS toolchain; exceptional MIT-0 license",
    ),
    "@csstools/css-syntax-patches-for-csstree": (
        "node_modules/@csstools/css-syntax-patches-for-csstree",
        "Test DOM/CSS toolchain; exceptional MIT-0 license",
    ),
    "jsdom → lru-cache": (
        "node_modules/jsdom/node_modules/lru-cache",
        "Test DOM cache; exceptional BlueOak-1.0.0 license",
    ),
    "minimatch": (
        "node_modules/minimatch",
        "Lint/build matching; exceptional BlueOak-1.0.0 license",
    ),
}


def _python_name(requirement: str) -> str:
    return re.split(r"[\[<>=!~; ]", requirement, maxsplit=1)[0].lower().replace("_", "-")


def _markdown_table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def _locked_python_versions(root: Path) -> dict[str, str]:
    lock = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
    return {
        str(package["name"]).lower().replace("_", "-"): str(package["version"])
        for package in lock["package"]
        if "version" in package
    }


def _npm_entry(lock: dict[str, Any], name: str) -> dict[str, Any]:
    try:
        return lock["packages"][f"node_modules/{name}"]
    except KeyError as exc:
        raise ValueError(f"package-lock.json does not contain node_modules/{name}") from exc


def render(root: Path) -> str:
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    py_versions = _locked_python_versions(root)
    package_json = json.loads((root / "frontend" / "package.json").read_text(encoding="utf-8"))
    npm_lock = json.loads((root / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    npm_root = npm_lock["packages"][""]
    for group in ("dependencies", "devDependencies"):
        manifest_group = package_json.get(group, {})
        lock_group = npm_root.get(group, {})
        if manifest_group != lock_group:
            raise ValueError(
                f"frontend/package.json {group} does not match package-lock.json root: "
                f"manifest={manifest_group!r}, lock={lock_group!r}"
            )

    runtime_names = [_python_name(item) for item in pyproject["project"]["dependencies"]]
    dev_names = [_python_name(item) for item in pyproject["dependency-groups"].get("dev", [])]
    unknown = sorted((set(runtime_names) | set(dev_names)) - PYTHON_LICENSES.keys())
    if unknown:
        raise ValueError(
            "add a reviewed license classification to PYTHON_LICENSES for: " + ", ".join(unknown)
        )

    def python_rows(names: list[str]) -> list[list[str]]:
        return [
            [f"`{name}`", py_versions[name], PYTHON_LICENSES[name], PYTHON_USE[name]]
            for name in names
        ]

    def npm_rows(dependencies: dict[str, str], scope: str) -> list[list[str]]:
        rows = []
        for name in dependencies:
            entry = _npm_entry(npm_lock, name)
            rows.append(
                [
                    f"`{name}`",
                    str(entry["version"]),
                    str(entry.get("license", "UNDECLARED")),
                    f"{scope}: {NPM_USE[name]}",
                ]
            )
        return rows

    transitive_rows = []
    for name, (lock_path, use) in NPM_TRANSITIVE.items():
        try:
            entry = npm_lock["packages"][lock_path]
        except KeyError as exc:
            raise ValueError(f"package-lock.json does not contain {lock_path}") from exc
        transitive_rows.append(
            [f"`{name}`", str(entry["version"]), str(entry.get("license", "UNDECLARED")), use]
        )

    lines = [
        "# Dependency and license audit",
        "",
        "This inventory is generated deterministically from `pyproject.toml`, `uv.lock`,",
        "`frontend/package.json`, and `frontend/package-lock.json`. It inventories every direct",
        "Python and frontend dependency, the shipped React runtime closure, and transitive",
        "packages with exceptional licenses identified by the repository review.",
        "",
        "Check drift with `uv run python scripts/check_dependency_audit.py`. Refresh after",
        "reviewing a lockfile change with",
        "`uv run python scripts/check_dependency_audit.py --write`.",
        "The refresh is offline: versions and npm license declarations come only from committed",
        "lockfiles; a new Python direct dependency requires an explicit reviewed license mapping",
        "in the checker before the inventory can be regenerated.",
        "",
        "## Python runtime dependencies",
        "",
        *_markdown_table(
            ["Package", "Locked version", "License", "Use"], python_rows(runtime_names)
        ),
        "",
        "## Python development dependencies",
        "",
        *_markdown_table(["Package", "Locked version", "License", "Use"], python_rows(dev_names)),
        "",
        "## Frontend runtime dependencies",
        "",
        *_markdown_table(
            ["Package", "Locked version", "License", "Use"],
            npm_rows(npm_root.get("dependencies", {}), "Runtime"),
        ),
        "",
        "## Frontend development dependencies",
        "",
        *_markdown_table(
            ["Package", "Locked version", "License", "Use"],
            npm_rows(npm_root.get("devDependencies", {}), "Development"),
        ),
        "",
        "## Material frontend transitive dependencies",
        "",
        *_markdown_table(["Package", "Locked version", "License", "Why tracked"], transitive_rows),
        "",
        "The two MIT-0 and two BlueOak-1.0.0 entries are development-only and retain the",
        "manual disposition in `frontend/DEPENDENCY_LICENSE_REVIEW.md`. `scheduler` is the only",
        "current transitive package in the shipped React/React DOM runtime closure.",
        "",
        "Vendored font files and their SIL OFL 1.1 redistribution terms remain recorded in",
        "`frontend/DEPENDENCY_LICENSE_REVIEW.md`; they are committed assets, not lockfile",
        "packages.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    output = root / "docs" / "dependency-license-audit.md"
    try:
        expected = render(root)
    except (KeyError, ValueError, tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        print(f"dependency audit error: {exc}", file=sys.stderr)
        return 2
    if args.write:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(expected, encoding="utf-8")
        print(f"wrote {output}")
        return 0
    actual = output.read_text(encoding="utf-8") if output.exists() else ""
    if actual != expected:
        print(
            "dependency audit is stale; review lockfile changes, then run "
            "`uv run python scripts/check_dependency_audit.py --write`",
            file=sys.stderr,
        )
        return 1
    print("dependency audit matches committed manifests and lockfiles")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
