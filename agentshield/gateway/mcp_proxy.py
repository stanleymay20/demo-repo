"""MCP security gateway: an MCP server that fronts one upstream MCP server over stdio.

The agent (for example Claude Code) connects to this gateway instead of the upstream server.
The gateway:

* lists only upstream tools named in the policy, and refuses calls to anything else;
* sends every call through :class:`Governor` (signed evidence, exact-effect grant, human
  approval for REVIEW, emergency stop, strict evidence);
* forwards a call upstream only from inside the governed executor.

Boundary: this mediates only traffic to the wrapped server. It does not cover the agent's
built-in tools, other MCP servers, or anything the upstream server does on its own.
Requires the optional ``mcp`` dependency (``pip install agentshield-runtime[mcp]``).
"""

from __future__ import annotations

import json
import os
from typing import Any

import anyio
from anyio import from_thread, to_thread
from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from .governor import GatewayPolicy, Governor, Outcome, StateDir


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=True)


async def run_gateway(policy: GatewayPolicy, state: StateDir, passphrase: bytes,
                      upstream_command: list[str], *, upstream_env: dict[str, str] | None = None) -> None:
    governor = Governor(policy, state, passphrase=passphrase)
    params = StdioServerParameters(command=upstream_command[0], args=upstream_command[1:],
                                   env=upstream_env if upstream_env is not None else dict(os.environ))
    async with stdio_client(params) as (up_read, up_write), ClientSession(up_read, up_write) as upstream:
        await upstream.initialize()
        server: Server = Server("agentshield-gateway")

        @server.list_tools()
        async def _list() -> list[types.Tool]:
            listed = await upstream.list_tools()
            return [tool for tool in listed.tools if tool.name in policy.tools]

        # validate_input=False: schema checks belong to the upstream server; the gateway must
        # record and decide every call, including malformed ones, rather than drop them early.
        @server.call_tool(validate_input=False)
        async def _call(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
            failed: list[types.CallToolResult] = []

            def forward(tool: str, args: Any) -> types.CallToolResult:
                result = from_thread.run(upstream.call_tool, tool, dict(args))
                if result.isError:  # recorded as a failed execution in the signed chain
                    failed.append(result)
                    raise RuntimeError("upstream reported a tool error")
                return result

            governed = await to_thread.run_sync(governor.call, name, arguments or {}, forward,
                                                abandon_on_cancel=False)
            if governed.outcome is Outcome.EXECUTED:
                result: types.CallToolResult = governed.output
                return result
            if governed.outcome is Outcome.UPSTREAM_ERROR and failed:
                return failed[0]
            return _error(json.dumps({"agentshield": governed.outcome.value, "reason": governed.reason,
                                      "request_id": governed.request_id, "stream_id": governor.stream_id}))

        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


def main_async(policy: GatewayPolicy, state: StateDir, passphrase: bytes, upstream_command: list[str]) -> None:
    anyio.run(run_gateway, policy, state, passphrase, upstream_command)
