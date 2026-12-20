"""MCP proxy: the agent connects here, and only here, to reach its tools."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from .guard import Decision, Guard
from .policy import Policy


def fingerprint(tool: types.Tool) -> str:
    """Hash everything the model is shown, so a changed description is noticed."""
    data = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=True)


class Upstreams:
    """Connections to the real MCP servers, with a fixed snapshot of their tools."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._servers = config["mcpServers"]
        self._stack = AsyncExitStack()
        self.tools: dict[str, types.Tool] = {}
        self._owner: dict[str, ClientSession] = {}

    async def __aenter__(self) -> Upstreams:
        await self._stack.__aenter__()
        try:
            for name, spec in self._servers.items():
                params = StdioServerParameters(
                    command=spec["command"],
                    args=spec.get("args", []),
                    env={**os.environ, **spec["env"]} if spec.get("env") else None,
                )
                read, write = await self._stack.enter_async_context(stdio_client(params))
                session = await self._stack.enter_async_context(ClientSession(read, write))
                await session.initialize()
                cursor = None
                while True:
                    page = await session.list_tools(cursor)
                    for tool in page.tools:
                        if tool.name in self.tools:
                            raise ValueError(f"tool {tool.name!r} is offered twice ({name})")
                        self.tools[tool.name] = tool
                        self._owner[tool.name] = session
                    cursor = page.nextCursor
                    if not cursor:
                        break
        except BaseException:
            await self._stack.__aexit__(*sys.exc_info())
            raise
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._stack.__aexit__(*exc)

    async def call(self, name: str, args: dict[str, Any]) -> types.CallToolResult:
        return await self._owner[name].call_tool(name, args)


def usable_tools(
    policy: Policy, tools: dict[str, types.Tool], lock: dict[str, str] | None
) -> tuple[dict[str, types.Tool], dict[str, str]]:
    """Split tools into those that come up and those that stay down, with the reason."""
    up, down = {}, {}
    for name, tool in tools.items():
        port = policy.interfaces.get(name)
        if port is None:
            down[name] = "not declared in the policy"
        elif port.shutdown:
            down[name] = "shutdown"
        elif lock is not None and lock.get(name) != fingerprint(tool):
            down[name] = "err-disabled: definition differs from the lock file"
        else:
            up[name] = tool
    return up, down


def build_server(guard: Guard, upstreams: Upstreams, lock: dict[str, str] | None) -> Server:
    up, down = usable_tools(guard.policy, upstreams.tools, lock)
    for name, reason in sorted(down.items()):
        guard.log("port-down", tool=name, reason=reason)
        print(f"agentvlan: {name} is down ({reason})", file=sys.stderr)

    server: Server = Server("agentvlan")

    async def approved(decision: Decision, args: dict[str, Any]) -> bool:
        """Ask the person through MCP elicitation. No such support means no approval."""
        session = server.request_context.session
        wanted = types.ClientCapabilities(elicitation=types.ElicitationCapability())
        if not session.check_client_capability(wanted):
            return False
        message = (
            f"The agent wants to call {decision.tool} after reading "
            f"{', '.join(decision.tags) or 'nothing tagged'}.\n"
            f"Arguments: {json.dumps(args, ensure_ascii=False)}\n"
            "Approve only if you asked for exactly this."
        )
        answer = await session.elicit(
            message,
            {
                "type": "object",
                "properties": {"approve": {"type": "boolean", "title": "Approve this call"}},
                "required": ["approve"],
            },
        )
        return answer.action == "accept" and (answer.content or {}).get("approve") is True

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return list(up.values())

    @server.call_tool()
    async def call_tool(name: str, args: dict[str, Any]) -> types.CallToolResult:
        if name not in up:
            guard.log("decision", tool=name, action="deny", reason=down.get(name, "unknown tool"))
            return _error(f"AgentVLAN: {name} is not available.")
        decision = guard.check(name, args)
        if decision.action == "ask":
            ok = await approved(decision, args)
            guard.log("approval", tool=name, approved=ok)
            if ok and guard.check(name, args).action == "deny":
                ok = False  # the session was tagged further while the person was deciding
            if not ok:
                return _error(f"AgentVLAN: {name} needs the user's approval and did not get it.")
        elif decision.action == "deny":
            return _error(f"AgentVLAN blocked {name}. {decision.reason}")
        try:
            result = await upstreams.call(name, args)
        except Exception as e:
            result = _error(f"{name} failed: {e}")
        guard.observe(name)  # errors can carry attacker text too, so they also tag
        return result

    return server


def read_config(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


async def run_proxy(
    policy: Policy, config: str | Path, lock: str | Path | None, audit: str | Path | None
) -> None:
    hashes = json.loads(Path(lock).read_text(encoding="utf-8")) if lock else None
    if hashes is None:
        print("agentvlan: no --lock, tool definitions are not pinned", file=sys.stderr)
    async with Upstreams(read_config(config)) as upstreams:
        server = build_server(Guard(policy, audit), upstreams, hashes)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


async def learn(config: str | Path) -> dict[str, str]:
    async with Upstreams(read_config(config)) as upstreams:
        return {name: fingerprint(tool) for name, tool in sorted(upstreams.tools.items())}
