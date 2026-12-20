"""Parser and evaluator for the Cisco-flavoured policy language.

    vlan 66 name UNTRUSTED          declare a tag
    interface fetch_url             declare a tool (undeclared tools are shut down)
      tag UNTRUSTED                 tags its output adds to the session
      zone WEB                      what kind of destination calling it reaches
    access-list
      10 permit UNTRUSTED to EMAIL when to matches "[a-z.]+@corp\\.example"
      20 deny UNTRUSTED to EMAIL
      30 permit any to any

Rules are checked in sequence order, first match wins, and the list ends in an
implicit deny. A session can carry several tags: every one of them must be let
through, so the strictest answer applies.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

NATIVE = "NATIVE"  # the untagged session, like a native VLAN
ANY = "any"
SEVERITY = {"permit": 0, "ask": 1, "deny": 2}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    seq: int
    action: str
    tag: str
    zone: str
    arg: str | None = None
    pattern: str | None = None

    def matches(self, tag: str, zone: str, args: dict[str, Any]) -> bool:
        if self.tag not in (ANY, tag) or self.zone not in (ANY, zone):
            return False
        if self.arg is None:
            return True
        value = args.get(self.arg)
        values = value if isinstance(value, list) else [value]
        # fullmatch on every element: one bad recipient fails the whole call.
        return bool(values) and all(
            isinstance(v, str) and re.fullmatch(self.pattern or "", v) for v in values
        )

    def __str__(self) -> str:
        text = f"{self.seq} {self.action} {self.tag} to {self.zone}"
        return text + (f' when {self.arg} matches "{self.pattern}"' if self.arg else "")


@dataclass
class Interface:
    name: str
    tags: set[str] = field(default_factory=set)
    zones: set[str] = field(default_factory=set)
    shutdown: bool = False


@dataclass(frozen=True)
class Step:
    """One tag checked against one zone, kept so decisions can be explained."""

    tag: str
    zone: str
    action: str
    rule: str


@dataclass
class Policy:
    vlans: dict[str, int]
    interfaces: dict[str, Interface]
    rules: list[Rule]

    def evaluate(self, tool: str, tags: set[str], args: dict[str, Any]) -> tuple[str, list[Step]]:
        port = self.interfaces.get(tool)
        if port is None:
            return "deny", [Step("-", "-", "deny", "undeclared tool")]
        if port.shutdown:
            return "deny", [Step("-", "-", "deny", "interface is shutdown")]
        steps = []
        for tag in sorted(tags) or [NATIVE]:
            for zone in sorted(port.zones):
                rule = next((r for r in self.rules if r.matches(tag, zone, args)), None)
                steps.append(
                    Step(tag, zone, rule.action, str(rule))
                    if rule
                    else Step(tag, zone, "deny", "implicit deny")
                )
        return max((s.action for s in steps), key=SEVERITY.__getitem__), steps


def parse_policy(text: str) -> Policy:
    vlans: dict[str, int] = {}
    interfaces: dict[str, Interface] = {}
    rules: list[Rule] = []
    context: Interface | str | None = None

    for number, raw in enumerate(text.splitlines(), 1):
        if raw.strip().startswith("!") or not raw.strip():
            continue
        try:
            lexer = shlex.shlex(raw, posix=True)
            lexer.whitespace_split, lexer.commenters, lexer.escape = True, "!", ""
            words = list(lexer)
            match words:
                case ["vlan", vid, "name", name]:
                    if name in vlans or int(vid) in vlans.values():
                        raise PolicyError(f"duplicate vlan {vid} {name}")
                    if name in (ANY, NATIVE):
                        raise PolicyError(f"{name} is reserved")
                    vlans[name], context = int(vid), None
                case ["interface", name]:
                    if name in interfaces:
                        raise PolicyError(f"duplicate interface {name}")
                    context = interfaces[name] = Interface(name)
                case ["access-list"]:
                    context = "acl"
                case ["tag", *names] if isinstance(context, Interface) and names:
                    context.tags.update(names)
                case ["zone", *names] if isinstance(context, Interface) and names:
                    context.zones.update(names)
                case ["shutdown"] if isinstance(context, Interface):
                    context.shutdown = True
                case [seq, ("permit" | "ask" | "deny") as action, tag, "to", zone, *rest] if (
                    context == "acl"
                ):
                    arg = pattern = None
                    if rest:
                        match rest:
                            case ["when", arg, "matches", pattern]:
                                re.compile(pattern)
                            case _:
                                raise PolicyError('expected: when <arg> matches "<regex>"')
                        if action == "deny":
                            # A renamed or missing argument would silently skip it.
                            raise PolicyError("'when' is only allowed on permit and ask")
                    rules.append(Rule(int(seq), action, tag, zone, arg, pattern))
                case _:
                    raise PolicyError(f"cannot parse {raw.strip()!r}")
        except (ValueError, re.error) as e:
            raise PolicyError(f"line {number}: {e}") from None

    zones = {z for i in interfaces.values() for z in i.zones}
    if len({r.seq for r in rules}) != len(rules):
        raise PolicyError("duplicate access-list sequence number")
    for port in interfaces.values():
        if not port.zones and not port.shutdown:
            raise PolicyError(f"interface {port.name} needs a zone")
        if unknown := port.tags - vlans.keys():
            raise PolicyError(f"interface {port.name}: undeclared vlan {sorted(unknown)}")
    # Typos in a security policy must fail loudly, not turn into dead rules.
    for rule in rules:
        if rule.tag not in vlans and rule.tag not in (ANY, NATIVE):
            raise PolicyError(f"rule {rule.seq}: undeclared vlan {rule.tag}")
        if rule.zone not in zones and rule.zone != ANY:
            raise PolicyError(f"rule {rule.seq}: no interface is in zone {rule.zone}")
    return Policy(vlans, interfaces, sorted(rules, key=lambda r: r.seq))


def load_policy(path: str | Path) -> Policy:
    return parse_policy(Path(path).read_text(encoding="utf-8"))
