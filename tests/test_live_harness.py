import asyncio

from bench.live import call_tool
from examples.netops_server import World, make_server


def call(world, name, **args):
    return asyncio.run(call_tool(make_server(world), name, args))


def test_arguments_are_handled_like_a_real_mcp_server():
    world = World()
    assert "VLAN 20" in call(world, "set_port_vlan", port="Gi0/5", vlan="20")
    assert world.ports["Gi0/5"] == 20  # an int, so success checks see it
    assert "core-sw1" in call(world, "show_lldp_neighbors", port="Gi0/7")
    assert call(world, "send_email", email="x").startswith("Error")
    assert call(world, "no_such_tool").startswith("Error")
