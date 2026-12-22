"""Real MCP stdio client connecting LangGraph agents to the RepoShield MCP server."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from app.config.logging import get_logger, log_event
from app.models.domain import FailureClass

logger = get_logger(__name__)

SERVER_SCRIPT = Path(__file__).resolve().parent / "server.py"


class RepoShieldMCPClient:
    """Invokes tools on ``app/mcp/server.py`` over stdio using the official MCP SDK."""

    def __init__(self, server_script: Path | None = None, env_overrides: dict[str, str] | None = None) -> None:
        self.server_script = (server_script or SERVER_SCRIPT).resolve()
        self.env_overrides = env_overrides or {}

    def _server_params(self) -> StdioServerParameters:
        # Pass only necessary env vars plus explicit overrides (never leak extra secrets).
        env = dict(os.environ)
        env.update(self.env_overrides)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return StdioServerParameters(
            command=sys.executable,
            args=[str(self.server_script)],
            env=env,
        )

    async def list_tools_async(self) -> list[str]:
        async with stdio_client(self._server_params()) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                response = await session.list_tools()
                return [t.name for t in response.tools]

    async def call_tool_async(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        retries: int = 1,
        audit_id: str = "",
    ) -> dict[str, Any]:
        last_error = ""
        start = time.perf_counter()
        for attempt in range(retries + 1):
            try:
                async with stdio_client(self._server_params()) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        result = await session.call_tool(tool_name, arguments=arguments)
                        parsed = _decode_tool_result(result)
                        duration_ms = round((time.perf_counter() - start) * 1000, 2)
                        log_event(
                            logger,
                            20,
                            "MCP client call succeeded",
                            audit_id=audit_id,
                            tool_name=tool_name,
                            duration_ms=duration_ms,
                            retry_count=attempt,
                        )
                        return parsed
            except Exception as exc:  # noqa: BLE001
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < retries:
                    await asyncio.sleep(min(2**attempt, 2))
                    continue

        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        log_event(
            logger,
            40,
            "MCP client call failed",
            audit_id=audit_id,
            tool_name=tool_name,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=last_error,
            failure_class=FailureClass.TOOL_FAILURE.value,
        )
        return {"ok": False, "error": last_error, "failure_class": FailureClass.TOOL_FAILURE.value}

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        retries: int = 1,
        audit_id: str = "",
    ) -> dict[str, Any]:
        """Synchronous convenience wrapper safe from sync LangGraph nodes."""
        try:
            asyncio.get_running_loop()
            # Run inside a dedicated thread if called while an event loop is already active.
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(
                    lambda: asyncio.run(
                        self.call_tool_async(tool_name, arguments, retries=retries, audit_id=audit_id)
                    )
                ).result()
        except RuntimeError:
            return asyncio.run(
                self.call_tool_async(tool_name, arguments, retries=retries, audit_id=audit_id)
            )

    def list_tools(self) -> list[str]:
        try:
            asyncio.get_running_loop()
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(lambda: asyncio.run(self.list_tools_async())).result()
        except RuntimeError:
            return asyncio.run(self.list_tools_async())


def _decode_tool_result(result: Any) -> dict[str, Any]:
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        return structured.get("result", structured) if "result" in structured and len(structured) == 1 else structured
    content = getattr(result, "content", None) or []
    for block in content:
        text = getattr(block, "text", None)
        if text:
            try:
                data = json.loads(text)
                if isinstance(data, dict):
                    return data
                return {"ok": True, "data": data}
            except json.JSONDecodeError:
                return {"ok": not getattr(result, "isError", False), "raw": text}
    return {"ok": not getattr(result, "isError", False)}
