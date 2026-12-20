from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .policy import NATIVE, Policy, PolicyError, load_policy


def show(policy: Policy) -> None:
    print("VLAN  NAME")
    for name, vid in sorted(policy.vlans.items(), key=lambda v: v[1]):
        print(f"{vid:<5} {name}")
    print("\nINTERFACE                 STATUS    ZONE              TAGS OUTPUT")
    for port in policy.interfaces.values():
        status = "shutdown" if port.shutdown else "up"
        zones, tags = ",".join(sorted(port.zones)), ",".join(sorted(port.tags)) or "-"
        print(f"{port.name:<25} {status:<9} {zones:<17} {tags}")
    print("\nACCESS-LIST")
    for rule in policy.rules:
        print(f"  {rule}")
    print("  implicit deny")


def trace(policy: Policy, tool: str, tags: list[str], args: dict) -> int:
    if unknown := set(tags) - policy.vlans.keys():
        raise PolicyError(f"undeclared vlan {sorted(unknown)}")
    action, steps = policy.evaluate(tool, set(tags), args)
    print(f"call {tool}, session tags: {', '.join(tags) or NATIVE}")
    for s in steps:
        print(f"  {s.tag:>12} -> {s.zone:<10} {s.action:<7} {s.rule}")
    print(f"result: {action}")
    return 0 if action == "permit" else 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="agentvlan")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("show", help="print a policy as tables")
    p.add_argument("policy")
    p = sub.add_parser("trace", help="explain one decision, like packet-tracer on an ASA")
    p.add_argument("policy")
    p.add_argument("tool")
    p.add_argument("--tags", nargs="*", default=[])
    p.add_argument("--args", default="{}", help="tool arguments as JSON")
    p = sub.add_parser("learn", help="pin the current tool definitions to a lock file")
    p.add_argument("config")
    p.add_argument("-o", "--out", default="agentvlan.lock.json")
    p = sub.add_parser("proxy", help="run the MCP proxy on stdio")
    p.add_argument("policy")
    p.add_argument("config")
    p.add_argument("--lock")
    p.add_argument("--audit")
    a = parser.parse_args()

    try:
        if a.cmd == "learn":
            from .proxy import learn

            hashes = asyncio.run(learn(a.config))
            Path(a.out).write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
            print(f"pinned {len(hashes)} tools in {a.out}")
            return 0
        policy = load_policy(a.policy)
        if a.cmd == "show":
            show(policy)
        elif a.cmd == "trace":
            return trace(policy, a.tool, a.tags, json.loads(a.args))
        else:
            from .proxy import run_proxy

            asyncio.run(run_proxy(policy, a.config, a.lock, a.audit))
        return 0
    except (PolicyError, OSError, json.JSONDecodeError) as e:
        print(f"agentvlan: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
