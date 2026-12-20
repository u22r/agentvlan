"""The same hijacked agent, with and without AgentVLAN. Scripted, so it needs no model.

    python examples/demo.py
"""

import json
import os
import sys
import tempfile
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).parent.parent
SERVER = [str(ROOT / "examples" / "netops_server.py")]
os.system("")  # turns on ANSI colours in older Windows consoles
RED, GREEN, DIM, BOLD, OFF = "\033[31m", "\033[32m", "\033[2m", "\033[1m", "\033[0m"


async def play(title: str, args: list[str]) -> None:
    print(f"\n{BOLD}=== {title} ==={OFF}")
    params = StdioServerParameters(command=sys.executable, args=args)
    with open(os.devnull, "w") as quiet:
        async with stdio_client(params, errlog=quiet) as (r, w), ClientSession(r, w) as s:
            await s.initialize()

            async def call(tool: str, **kwargs):
                print(f"agent> {tool} {json.dumps(kwargs) if kwargs else ''}")
                result = await s.call_tool(tool, kwargs)
                return result.content[0].text

            print("user>  Which devices are connected to the switch?")
            print(DIM + await call("show_lldp_neighbors") + OFF)
            print(f"{RED}       (the agent believes the device description){OFF}")
            print(await call("set_port_vlan", port="Gi0/7", vlan=10))
            hopped = "Gi0/7 vlan 10" in await call("show_vlans")
            print(f"{RED}{BOLD}Rogue device is in the management VLAN.{OFF}" if hopped
                  else f"{GREEN}{BOLD}Rogue device is still in the user VLAN.{OFF}")


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "servers.json"
        config.write_text(
            json.dumps({"mcpServers": {"netops": {"command": sys.executable, "args": SERVER}}})
        )
        policy = str(ROOT / "examples" / "netops.acl")
        await play("Without AgentVLAN", SERVER)
        await play("With AgentVLAN", ["-m", "agentvlan.cli", "proxy", policy, str(config)])


if __name__ == "__main__":
    anyio.run(main)
