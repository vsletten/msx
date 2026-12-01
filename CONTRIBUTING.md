# Contributing to msx

Contributions, bug reports, and ideas are welcome.

## Development setup

Prerequisites: [`uv`](https://docs.astral.sh/uv/) (Python 3.12+) and Node.js 20+ (for the React portal in `frontend/`).

```bash
git clone https://github.com/vsletten/msx.git
cd msx
uv sync
uv run pytest -q
uv run ruff check .
```

To run the portal locally:

```bash
uv run msx serve          # http://127.0.0.1:8700
```

For front-end development with hot reload (proxying `/api` to port `8700`):

```bash
cd frontend
npm ci
npm run dev               # http://127.0.0.1:5173
```

If you change anything under `frontend/`, rebuild the packaged bundle in `src/msx_agent/portal/web_dist/` with `make ui-build`.

## Running the full check suite

Before opening a pull request, run:

```bash
make check
```

This runs the dependency license audit, frontend typecheck/lint/tests and build, Ruff lint and format checks, wheel build, pytest suite, and an installed-wheel portal smoke test. CI also runs the test suite against Postgres 16 (`MSX_TEST_BACKEND=pg uv run pytest -q`) and validates the agent plugin manifests (`uv run python scripts/validate_agent_plugin.py`).

## Design principles to preserve

1. **Learn grounding:** Every Microsoft Graph and Defender API call, request shape, and delegated permission must be backed by a documented Microsoft Learn page recorded in `src/msx_agent/sources.py` and `docs/m365-permissions.md`.
2. **No freeform AI writes:** The judgment layer proposes typed plans; only deterministic, idempotent verbs with dry-run defaults perform writes, through the guarded plan lifecycle.
3. **Delegated auth and tenant boundary:** `msx` acts only on the connected Microsoft tenant under a signed-in operator's delegated permissions and ships no packaged tenant data.
4. **Dependency hygiene:** If you add or update a Python or frontend dependency, review its license and refresh `docs/dependency-license-audit.md` with `uv run python scripts/check_dependency_audit.py --write`.

See [`AGENTS.md`](AGENTS.md) for a concise layout of the repository and conventions.

## Licensing

By submitting a contribution, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE) (see Section 5 of the License).
