# Dependency and license audit

This inventory is generated deterministically from `pyproject.toml`, `uv.lock`,
`frontend/package.json`, and `frontend/package-lock.json`. It inventories every direct
Python and frontend dependency, the shipped React runtime closure, and transitive
packages with exceptional licenses identified by the repository review.

Check drift with `uv run python scripts/check_dependency_audit.py`. Refresh after
reviewing a lockfile change with
`uv run python scripts/check_dependency_audit.py --write`.
The refresh is offline: versions and npm license declarations come only from committed
lockfiles; a new Python direct dependency requires an explicit reviewed license mapping
in the checker before the inventory can be regenerated.

## Python runtime dependencies

| Package | Locked version | License | Use |
| --- | --- | --- | --- |
| `pydantic` | 2.13.4 | MIT | Runtime validation and models |
| `typer` | 0.26.8 | MIT | Runtime CLI |
| `fastapi` | 0.139.0 | MIT | Runtime HTTP API and portal |
| `uvicorn` | 0.51.0 | BSD-3-Clause | Runtime ASGI server |
| `httpx` | 0.28.1 | BSD-3-Clause | Runtime HTTP client |
| `httpcore` | 1.0.9 | BSD-3-Clause | Runtime socket layer under httpx (live Graph call deadline) |
| `mcp` | 1.29.0 | MIT | Runtime MCP server |
| `msal` | 1.39.0 | MIT | Runtime delegated Microsoft sign-in (auth code + PKCE) |
| `cryptography` | 50.0.0 | Apache-2.0 OR BSD-3-Clause | Runtime AES-GCM encryption of stored Microsoft token caches |
| `psycopg` | 3.3.6 | LGPL-3.0-only | Runtime Postgres repositories (binary and pool extras) |

## Python development dependencies

| Package | Locked version | License | Use |
| --- | --- | --- | --- |
| `jsonschema` | 4.26.0 | MIT | Development manifest validation |
| `pytest` | 9.1.1 | MIT | Development test runner |
| `pyyaml` | 6.0.3 | MIT | Development YAML test data and checks |
| `ruff` | 0.15.21 | MIT | Development lint and format gate |
| `watchfiles` | 1.2.0 | MIT | Development worker reload |

## Frontend runtime dependencies

| Package | Locked version | License | Use |
| --- | --- | --- | --- |
| `react` | 19.2.7 | MIT | Runtime: Shipped portal runtime |
| `react-dom` | 19.2.7 | MIT | Runtime: Shipped portal renderer |

## Frontend development dependencies

| Package | Locked version | License | Use |
| --- | --- | --- | --- |
| `@eslint/js` | 10.0.1 | MIT | Development: Lint configuration |
| `@testing-library/jest-dom` | 6.9.1 | MIT | Development: DOM assertions |
| `@testing-library/react` | 16.3.2 | MIT | Development: React component tests |
| `@types/node` | 26.1.1 | MIT | Development: Node type declarations |
| `@types/react` | 19.2.17 | MIT | Development: React type declarations |
| `@types/react-dom` | 19.2.3 | MIT | Development: React DOM type declarations |
| `@vitejs/plugin-react` | 6.0.3 | MIT | Development: React build integration |
| `eslint` | 10.7.0 | MIT | Development: Lint runner |
| `eslint-plugin-react-hooks` | 7.1.1 | MIT | Development: React hooks lint rules |
| `globals` | 17.7.0 | MIT | Development: Lint environment globals |
| `jsdom` | 29.1.1 | MIT | Development: Test DOM |
| `typescript` | 6.0.3 | Apache-2.0 | Development: Type checker |
| `typescript-eslint` | 8.64.0 | MIT | Development: TypeScript lint integration |
| `vite` | 8.1.4 | MIT | Development: Portal bundler |
| `vitest` | 4.1.10 | MIT | Development: Frontend test runner |

## Material frontend transitive dependencies

| Package | Locked version | License | Why tracked |
| --- | --- | --- | --- |
| `scheduler` | 0.27.0 | MIT | React runtime scheduler (shipped) |
| `@csstools/color-helpers` | 6.1.0 | MIT-0 | Test DOM/CSS toolchain; exceptional MIT-0 license |
| `@csstools/css-syntax-patches-for-csstree` | 1.1.6 | MIT-0 | Test DOM/CSS toolchain; exceptional MIT-0 license |
| `jsdom → lru-cache` | 11.5.2 | BlueOak-1.0.0 | Test DOM cache; exceptional BlueOak-1.0.0 license |
| `minimatch` | 10.2.5 | BlueOak-1.0.0 | Lint/build matching; exceptional BlueOak-1.0.0 license |

The two MIT-0 and two BlueOak-1.0.0 entries are development-only and retain the
manual disposition in `frontend/DEPENDENCY_LICENSE_REVIEW.md`. `scheduler` is the only
current transitive package in the shipped React/React DOM runtime closure.

Vendored font files and their SIL OFL 1.1 redistribution terms remain recorded in
`frontend/DEPENDENCY_LICENSE_REVIEW.md`; they are committed assets, not lockfile
packages.
