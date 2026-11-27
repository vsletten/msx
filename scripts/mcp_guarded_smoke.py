#!/usr/bin/env python3
"""Real streamable-HTTP tools-only smoke for the guarded MCP lifecycle.

The server must already be running in guarded mode, signed in to its Microsoft
tenant, with a bearer and a covering standing grant. The bearer is read from MSX_MCP_BEARER and is
never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

EXPECTED_GUARDED = {
    "msx_plan",
    "msx_request_approval",
    "msx_approve_plan",
    "msx_execute_plan",
    "msx_get_run_status",
    "msx_verify_plan",
    "msx_standing_approvals",
    "msx_schedules",
}


def _structured(result: Any) -> dict[str, Any]:
    if result.isError:
        detail = (
            result.content[0].text
            if result.content
            else "tool returned an empty MCP error response"
        )
        raise RuntimeError(detail)
    if result.structuredContent is None:
        raise RuntimeError("tool returned no structuredContent")
    return result.structuredContent


async def run(url: str, bearer: str, device_id: str) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {bearer}"}
    async with httpx.AsyncClient(headers=headers) as client:
        async with streamable_http_client(url, http_client=client) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                names = {tool.name for tool in tools.tools}
                missing = EXPECTED_GUARDED - names
                if missing:
                    raise RuntimeError(f"guarded tools missing: {sorted(missing)}")
                created = _structured(
                    await session.call_tool(
                        "msx_plan",
                        {
                            "scenario": "remediation-dispatch",
                            "params": {
                                "symptom": "Win32 app install is stuck in Company Portal",
                                "pack_id": "win32-grs-reset",
                                "device_id": device_id,
                                "preconditions": {
                                    "windows_enterprise_or_education_e3": True,
                                    "intune_management_extension": True,
                                    "device_online": True,
                                },
                            },
                        },
                    )
                )
                plan_id = created["plan_id"]
                approval = _structured(
                    await session.call_tool("msx_request_approval", {"plan_id": plan_id})
                )
                approved = _structured(
                    await session.call_tool("msx_approve_plan", {"plan_id": plan_id})
                )
                executed = _structured(
                    await session.call_tool("msx_execute_plan", {"plan_id": plan_id})
                )
                repeated = _structured(
                    await session.call_tool("msx_execute_plan", {"plan_id": plan_id})
                )
                status = await _poll_run(
                    session, executed["run_id"], {"executed", "failed", "uncertain"}
                )
                verified = _structured(
                    await session.call_tool("msx_verify_plan", {"plan_id": plan_id})
                )
                final_status = await _poll_run(session, executed["run_id"], {"verified", "failed"})
                verified_plan = _structured(
                    await session.call_tool("msx_get_plan", {"plan_id": plan_id})
                )
                return {
                    "tools": len(names),
                    "plan_id": plan_id,
                    "approval_url": approval["approval_url"],
                    "approval_expires_at": approval["expires_at"],
                    "approved_by": approved["approved_by"],
                    "execute_status": status["status"],
                    "repeat_execute_same_run": repeated["run_id"] == executed["run_id"],
                    "repeat_execute_same_revision": repeated["revision"] == executed["revision"],
                    "verify_status": final_status["status"],
                    "verify_receipt_status": verified["status"],
                    "checks_passed": all(
                        check["passed"] for check in verified_plan["verification"]
                    ),
                }


async def _poll_run(
    session: ClientSession,
    run_id: str,
    terminal: set[str],
    *,
    attempts: int = 60,
) -> dict[str, Any]:
    for _ in range(attempts):
        status = _structured(await session.call_tool("msx_get_run_status", {"run_id": run_id}))
        if status["status"] in terminal:
            return status
        await asyncio.sleep(0.25)
    raise RuntimeError(f"run {run_id} did not reach {sorted(terminal)}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8700/mcp")
    parser.add_argument(
        "--device-id",
        default="705c034c-034c-705c-4c03-5c704c035c70",
    )
    args = parser.parse_args()
    bearer = os.environ.get("MSX_MCP_BEARER")
    if not bearer:
        raise SystemExit("MSX_MCP_BEARER is required")
    print(json.dumps(asyncio.run(run(args.url, bearer, args.device_id)), indent=2))


if __name__ == "__main__":
    main()
