.PHONY: check python-check frontend-check ui-deps ui-build dependency-audit installed-wheel-smoke

check: dependency-audit frontend-check python-check

dependency-audit:
	uv run python scripts/check_dependency_audit.py

python-check: ui-build
	uv run ruff check src tests scripts
	uv run ruff format --check src tests scripts
	uv build --wheel
	uv run pytest -q -p no:cacheprovider
	$(MAKE) installed-wheel-smoke

installed-wheel-smoke:
	uv run python scripts/installed_wheel_portal_smoke.py dist/msx_agent-*.whl

ui-deps:
	npm --prefix frontend ci

ui-build: ui-deps
	npm --prefix frontend run build

frontend-check: ui-deps
	npm --prefix frontend run typecheck
	npm --prefix frontend run lint
	npm --prefix frontend test -- --run
