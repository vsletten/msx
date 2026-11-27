#!/usr/bin/env python3
"""Drive an installed ``msx mcp`` binary: it starts, lists its tools, and refuses tenant work.

A local stdio process has no Microsoft tenant connection, so every tenant tool
must refuse with the deployment's sentence instead of answering.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

EXPECTED_GUARDED = {
    "msx_diagnose_access",
    "msx_plan",
    "msx_request_approval",
    "msx_execute_plan",
    "msx_get_run_status",
    "msx_verify_plan",
}
NOT_CONNECTED = "This deployment isn't connected to a Microsoft tenant."


def _error_text(result: Any) -> str:
    if not result.isError:
        raise RuntimeError("expected a tenant tool to refuse without a tenant connection")
    return result.content[0].text if result.content else ""


def _clean_env(state_home: Path) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("MSX_") and key not in {"PYTHONPATH", "DATABASE_URL"}
    }
    env["XDG_STATE_HOME"] = str(state_home)
    return env


async def run(command: str = "msx") -> dict[str, Any]:
    executable = shutil.which(command) or command
    with tempfile.TemporaryDirectory(prefix="msx-mcp-stdio-") as temp:
        server = StdioServerParameters(
            command=executable,
            args=["mcp", "--mode", "guarded", "--transport", "stdio"],
            env=_clean_env(Path(temp) / "state"),
        )
        async with stdio_client(server) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                names = {tool.name for tool in tools.tools}
                missing = EXPECTED_GUARDED - names
                if missing:
                    raise RuntimeError(f"guarded tools missing: {sorted(missing)}")

                refused = await session.call_tool(
                    "msx_diagnose_access", {"upn": "someone@example.com"}
                )
                refusal = _error_text(refused)
                if NOT_CONNECTED not in refusal:
                    raise RuntimeError(f"tenant tool refused without the sentence: {refusal}")
                return {
                    "command": executable,
                    "tools": len(names),
                    "tenant_tool_refused": NOT_CONNECTED,
                }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--command", default="msx", help="installed msx executable")
    args = parser.parse_args()
    print(json.dumps(asyncio.run(run(args.command)), indent=2))


if __name__ == "__main__":
    main()
