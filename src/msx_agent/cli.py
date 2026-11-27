"""msx CLI: run the portal, the worker and the MCP server, and inspect policy.

The CLI never holds a Microsoft tenant connection, so it has no tenant
commands. Tenant work happens in the portal of a deployment connected to its
Microsoft tenant; ``msx mcp`` on a laptop refuses every tenant tool with
"This deployment isn't connected to a Microsoft tenant."
"""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path

import typer
from pydantic import ValidationError

from msx_agent.gates import ScenarioPolicy, gates_root, load_effective_policy
from msx_agent.gates.presentation import policy_decision_line, policy_gate_lines
from msx_agent.gates.storage import PolicyLoadError
from msx_agent.hosting import KEEP_ALIVE_S, SHUTDOWN_S
from msx_agent.mcp.server import LOCAL_TENANT, LocalOperatorVerifier, create_mcp_server
from msx_agent.state_paths import default_portal_data_dir, default_state_path, state_root
from msx_agent.store import TenantStore

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)
gates_app = typer.Typer(no_args_is_help=True, help="Inspect and validate scenario policies")
app.add_typer(gates_app, name="gates")


def _state_path() -> Path:
    return default_state_path()


def _artifacts_dir() -> Path:
    configured = os.environ.get("MSX_ARTIFACTS")
    return Path(configured).expanduser() if configured else state_root()


def _store() -> TenantStore:
    """The durable store shared with the portal; it never carries a tenant connection."""
    return TenantStore(state_path=_state_path())


@app.command("paths")
def paths(
    shell: bool = typer.Option(False, "--shell", help="print exports for the portal process"),
) -> None:
    """Print the mutable paths shared by the CLI, portal, and MCP server."""

    resolved = {
        "state": _state_path(),
        "portal_data": default_portal_data_dir(),
        "artifacts": _artifacts_dir(),
        "gates": gates_root(_state_path()),
    }
    if shell:
        typer.echo(f"export MSX_STATE={shlex.quote(str(resolved['state']))}")
        typer.echo(f"export MSX_PORTAL_DATA={shlex.quote(str(resolved['portal_data']))}")
        return
    for name, path in resolved.items():
        typer.echo(f"{name}: {path}")


@gates_app.command("show")
def gates_show(scenario: str) -> None:
    """Show the effective customer or packaged policy in operator-readable form."""

    try:
        effective = load_effective_policy(scenario, _state_path())
    except PolicyLoadError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    policy = effective.policy
    origin = "package default" if effective.origin == "default" else "customer policy"
    typer.echo(f"scenario: {policy.scenario_id}")
    typer.echo(f"origin: {origin}")
    typer.echo(f"version: {policy.version}")
    typer.echo(f"status: {policy.status}")
    typer.echo(f"policy hash: {policy.policy_hash}")
    typer.echo(f"decision mode: {policy_decision_line(policy)}")
    typer.echo(
        "provenance: "
        + json.dumps(policy.provenance.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
    )
    lines = policy_gate_lines(policy)
    if not lines:
        typer.echo("gates: none")
    for gate in lines:
        typer.echo(f"{gate['kind']}: {gate['line']}")


@gates_app.command("validate")
def gates_validate(policy_file: Path) -> None:
    """Parse a ScenarioPolicy document and print its canonical hash."""

    try:
        policy = ScenarioPolicy.model_validate_json(policy_file.read_text())
    except (OSError, ValidationError) as exc:
        # Keep the original Pydantic/IO text intact: policy authors need the
        # exact failing path and validator message, not a Typer paraphrase.
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"policy hash: {policy.policy_hash}")


# Where a laptop's portal listens unless told otherwise; links msx hands out on a
# laptop point here (plan.lifecycle.portal_base_url).
SERVE_HOST = "127.0.0.1"
SERVE_PORT = 8700


@app.command("serve")
def serve(
    host: str = typer.Option(SERVE_HOST, help="bind address"),
    port: int = typer.Option(SERVE_PORT, help="port"),
) -> None:
    """Run the web portal (FastAPI + served operator UI)."""
    import uvicorn

    from msx_agent.portal.auth import hosted
    from msx_agent.portal.logging import LOG_CONFIG

    if os.environ.get("PORT"):
        port = int(os.environ["PORT"])
        if hosted():
            host = "0.0.0.0"
    uvicorn.run(
        "msx_agent.portal.app:app",
        host=host,
        port=port,
        log_level="info",
        log_config=LOG_CONFIG,
        access_log=False,
        timeout_keep_alive=KEEP_ALIVE_S,
        timeout_graceful_shutdown=SHUTDOWN_S,
    )


@app.command("worker")
def worker(
    once: bool = typer.Option(False, help="run one recovery/schedule tick and exit"),
) -> None:
    """Recover durable runs and process schedules outside the web service."""
    from logging.config import dictConfig

    from msx_agent.portal.logging import LOG_CONFIG
    from msx_agent.worker import main

    dictConfig(LOG_CONFIG)
    main(once=once)


@app.command("mcp")
def mcp(
    mode: str | None = typer.Option(
        None,
        help="read | guarded (default: MSX_MCP_MODE, else read)",
    ),
    transport: str = typer.Option("stdio", help="stdio"),
) -> None:
    """Run the MCP server as the local operator over stdio.

    A local process has no Microsoft tenant connection, so every tenant tool
    refuses with "This deployment isn't connected to a Microsoft tenant."
    """
    # The server owns the default (read-only); the CLI only passes a choice on.
    if mode is not None and mode.strip().lower() not in {"read", "guarded"}:
        raise typer.BadParameter("must be 'read' or 'guarded'", param_hint="--mode")
    if transport != "stdio":
        raise typer.BadParameter("only 'stdio' is supported", param_hint="--transport")
    verifier = LocalOperatorVerifier(tenant_id=os.environ.get("MSX_MCP_TENANT_ID", LOCAL_TENANT))
    try:
        server = create_mcp_server(_store(), token_verifier=verifier, mode=mode, transport="stdio")
    except ValueError as exc:  # MSX_MCP_MODE names no mode
        raise typer.BadParameter(str(exc), param_hint="MSX_MCP_MODE") from exc
    server.run(transport="stdio")


if __name__ == "__main__":
    app()
