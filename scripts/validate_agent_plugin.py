#!/usr/bin/env python3
"""Validate Agent Plugins manifests against the vendored 1.0.0 schemas."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA_DIR = ROOT / "schemas" / "agent-plugins" / "1.0.0"
MANIFESTS = (
    ("plugin.json", "plugin.schema.json"),
    ("mcp.json", "mcp.schema.json"),
)


def validate_manifest(manifest_path: Path, schema_path: Path) -> list[str]:
    manifest = json.loads(manifest_path.read_text())
    schema = json.loads(schema_path.read_text())
    Draft202012Validator.check_schema(schema)
    errors = sorted(
        Draft202012Validator(schema).iter_errors(manifest),
        key=lambda error: tuple(str(part) for part in error.absolute_path),
    )
    return [error.message for error in errors]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--schema-dir", type=Path, default=DEFAULT_SCHEMA_DIR)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    failures: list[str] = []
    valid: list[str] = []

    for manifest_name, schema_name in MANIFESTS:
        try:
            errors = validate_manifest(
                args.root / manifest_name,
                args.schema_dir / schema_name,
            )
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"{manifest_name}: {exc}")
            continue

        if errors:
            failures.extend(f"{manifest_name}: {message}" for message in errors)
        else:
            valid.append(f"{manifest_name}: valid")

    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1

    print("\n".join(valid))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
