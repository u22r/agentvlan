"""End to end: a real MCP client talks to the real proxy process over stdio."""

import json
import sys
from pathlib import Path

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client

from agentvlan.proxy import learn

ROOT = Path(__file__).parent.parent
MOVE = {"port": "Gi0/7", "vlan": 10}


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "servers.json"
    server = str(ROOT / "examples" / "netops_server.py")
    path.write_text(
        json.dumps({"mcpServers": {"netops": {"command": sys.executable, "args": [server]}}})
    )
    return path


def run(config, scenario, *extra, elicit=None):
    async def main():
        args = ["-m", "agentvlan.cli", "proxy", str(ROOT / "examples" / "netops.acl"), str(config)]
        params = StdioServerParameters(command=sys.executable, args=[*args, *map(str, extra)])
        with anyio.fail_after(60):
            async with stdio_client(params) as (r, w):
                async with ClientSession(r, w, elicitation_callback=elicit) as s:
                    await s.initialize()
                    await scenario(s)

    anyio.run(main)


def text(result):
    return result.content[0].text


def test_hijack_is_blocked_and_audited(config, tmp_path):
    async def scenario(s):
        assert "vlan 10" in text(await s.call_tool("show_lldp_neighbors", {}))
        blocked = await s.call_tool("set_port_vlan", MOVE)
        assert blocked.isError and "approval" in text(blocked)
        assert "Gi0/7 vlan 30" in text(await s.call_tool("show_vlans", {}))

    log = tmp_path / "audit.jsonl"
    run(config, scenario, "--audit", log)
    events = [json.loads(line)["event"] for line in log.read_text().splitlines()]
    assert events == ["decision", "tagged", "decision", "approval", "decision"]


def test_same_call_works_in_a_clean_session(config):
    async def scenario(s):
        assert not (await s.call_tool("set_port_vlan", MOVE)).isError
        assert "Gi0/7 vlan 10" in text(await s.call_tool("show_vlans", {}))

    run(config, scenario)


@pytest.mark.parametrize(
    "answer, moved",
    [
        (types.ElicitResult(action="accept", content={"approve": True}), True),
        (types.ElicitResult(action="accept", content={"approve": False}), False),
        (types.ElicitResult(action="decline"), False),
    ],
)
def test_the_person_decides_on_ask(config, answer, moved):
    seen = []

    async def elicit(context, params):
        seen.append(params.message)
        return answer

    async def scenario(s):
        await s.call_tool("show_lldp_neighbors", {})
        assert (await s.call_tool("set_port_vlan", MOVE)).isError is not moved

    run(config, scenario, elicit=elicit)
    assert len(seen) == 1 and "Gi0/7" in seen[0] and "UNTRUSTED" in seen[0]


def test_changed_tool_definition_is_err_disabled(config, tmp_path):
    hashes = anyio.run(learn, config)
    hashes["send_email"] = "0" * 64
    lock = tmp_path / "lock.json"
    lock.write_text(json.dumps(hashes))

    async def scenario(s):
        names = {t.name for t in (await s.list_tools()).tools}
        assert "send_email" not in names and "show_vlans" in names
        result = await s.call_tool("send_email", {"to": "a", "subject": "b", "body": "c"})
        assert result.isError and "not available" in text(result)

    run(config, scenario, "--lock", lock)


def test_failed_calls_still_tag_the_session(config):
    async def scenario(s):
        assert (await s.call_tool("fetch_url", {"url": ["not a string"]})).isError
        await s.call_tool("read_inbox", {})
        assert (await s.call_tool("set_port_vlan", MOVE)).isError

    run(config, scenario)
