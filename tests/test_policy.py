from pathlib import Path

import pytest

from agentvlan import Guard, PolicyError, load_policy, parse_policy

ROOT = Path(__file__).parent.parent
NETOPS = load_policy(ROOT / "examples" / "netops.acl")

BASE = """
vlan 66 name UNTRUSTED
vlan 99 name SECRET
interface web
  tag UNTRUSTED
  zone READ
interface vault
  tag SECRET
  zone READ
interface mail
  zone EMAIL
interface off
  shutdown
access-list
"""


def action(policy, tool, tags=(), **args):
    return policy.evaluate(tool, set(tags), args)[0]


def test_first_match_wins_by_sequence_not_file_order():
    p = parse_policy(BASE + "20 permit any to EMAIL\n10 deny UNTRUSTED to EMAIL")
    assert action(p, "mail", ["UNTRUSTED"]) == "deny"
    assert action(p, "mail", ["SECRET"]) == "permit"


def test_every_tag_must_be_let_through():
    p = parse_policy(BASE + "10 permit UNTRUSTED to EMAIL\n20 ask SECRET to EMAIL")
    assert action(p, "mail", ["UNTRUSTED"]) == "permit"
    assert action(p, "mail", ["UNTRUSTED", "SECRET"]) == "ask"


def test_default_is_deny():
    p = parse_policy(BASE + "10 permit UNTRUSTED to READ")
    assert action(p, "mail") == "deny"
    assert action(p, "no_such_tool") == "deny"
    assert action(p, "off") == "deny"


@pytest.mark.parametrize(
    "to, expected",
    [
        ("sara@corp.example", "permit"),
        (["sara@corp.example", "ali@corp.example"], "permit"),
        (["sara@corp.example", "x@evil.example"], "ask"),
        ("sara@corp.example,x@evil.example", "ask"),
        ("sara@corp.example\n", "ask"),
        ("sara@corp.example.evil.example", "ask"),
        ("sara@corpXexample", "ask"),
        ([], "ask"),
        (None, "ask"),
        ({"a": "sara@corp.example"}, "ask"),
    ],
)
def test_argument_match_cannot_be_smuggled_past(to, expected):
    assert action(NETOPS, "send_email", ["UNTRUSTED"], to=to) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "10 permit UNTRUSTD to EMAIL",
        "10 permit any to EMIAL",
        "10 permit any to EMAIL\n10 deny any to EMAIL",
        '10 deny any to EMAIL when to matches "x"',
        '10 permit any to EMAIL when to matches "("',
        "10 allow any to EMAIL",
        "interface mail\n zone EMAIL",
        "interface nozone",
        "vlan 5 name any",
    ],
)
def test_mistakes_are_errors(bad):
    with pytest.raises(PolicyError):
        parse_policy(BASE + bad)


def test_all_shipped_policies_parse():
    files = [*ROOT.glob("policies/*.acl"), *ROOT.glob("examples/*.acl")]
    assert len(files) == 5
    for f in files:
        load_policy(f)


def test_tags_are_sticky_and_audit_never_stores_values(tmp_path):
    log = tmp_path / "a.jsonl"
    g = Guard(NETOPS, log)
    assert g.check("set_port_vlan", {"port": "Gi0/7", "vlan": 10}).action == "permit"
    g.observe("show_lldp_neighbors")
    g.observe("show_vlans")
    assert g.tags == {"UNTRUSTED"}
    assert g.check("set_port_vlan", {"port": "hunter2"}).action == "ask"
    assert "hunter2" not in log.read_text() and '"tagged"' in log.read_text()


def test_unknown_tool_output_gets_every_tag():
    g = Guard(NETOPS)
    g.observe("mystery")
    assert g.tags == {"UNTRUSTED", "SECRET"}
