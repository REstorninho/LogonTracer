"""Sigma evaluator: typed pySigma values (regex, null, empty, fieldref, expansions, comparisons, cased).

Before the fix these were compared against the repr() of the pySigma object and never matched.
Synthetic events only (placeholders).
"""
import os
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.argv = ["logontracer.py"]

import pytest  # noqa: E402

lt = pytest.importorskip("logontracer")
etree = pytest.importorskip("lxml.etree")
collection = pytest.importorskip("sigma.collection")


def _rule(selection, condition="sel"):
    yaml = textwrap.dedent("""\
        title: t
        status: test
        logsource: {product: windows, service: security}
        detection:
          sel:
            EventID: 4688
        %s
          condition: %s
        level: high
        """) % (textwrap.indent(textwrap.dedent(selection), "    "), condition)
    rule = collection.SigmaCollection.from_yaml(yaml).rules[0]
    assert not rule.errors
    return lt.extract_detection_conditions(rule)


def _event(**fields):
    out = []
    for name, value in list(fields.items()) + [("EventID", "4688")]:
        e = etree.Element("Data")
        e.set("Name", name)
        e.text = value
        out.append(e)
    return out


def _match(rule, **fields):
    return lt.evaluate_sigma_condition(rule, _event(**fields))


def test_regex_is_case_sensitive_by_default():
    rule = _rule("WorkstationName|re: '^[A-Z0-9]{16}$'")
    assert _match(rule, WorkstationName="ABCDEFGH12345678")
    assert not _match(rule, WorkstationName="WS01")
    assert not _match(rule, WorkstationName="abcdefgh12345678")


def test_regex_i_flag():
    rule = _rule("WorkstationName|re|i: '^[A-Z0-9]{16}$'")
    assert _match(rule, WorkstationName="abcdefgh12345678")


def test_null_matches_missing_or_empty_field():
    yaml = """\
title: t
status: test
logsource: {product: windows, service: security}
detection:
  sel:
    EventID: 4688
    LogonType: '10'
  filter:
    IpAddress: null
  condition: sel and not filter
level: high
"""
    rule = lt.extract_detection_conditions(collection.SigmaCollection.from_yaml(yaml).rules[0])
    assert _match(rule, LogonType="10", IpAddress="203.0.113.5")
    assert not _match(rule, LogonType="10", IpAddress=None)
    assert not _match(rule, LogonType="10")


def test_empty_string_matches_empty_data_element():
    rule = _rule("IpAddress: ''")
    assert _match(rule, IpAddress=None)
    assert not _match(rule, IpAddress="192.0.2.10")


def test_fieldref():
    rule = _rule("SubjectUserName|fieldref: TargetUserName")
    assert _match(rule, SubjectUserName="Ana", TargetUserName="ana")
    assert not _match(rule, SubjectUserName="ana", TargetUserName="rui")
    assert not _match(rule, SubjectUserName="ana")


def test_windash_and_base64offset_expansions():
    rule = _rule("CommandLine|windash|contains: ' -enc '")
    assert _match(rule, CommandLine="powershell /enc AAA")
    assert not _match(rule, CommandLine="powershell -nop")
    rule = _rule("CommandLine|base64offset|contains: 'IEX'")
    assert _match(rule, CommandLine="x SUVY y")
    assert not _match(rule, CommandLine="x QUJD y")


def test_numeric_comparison():
    rule = _rule("Count|gt: 5")
    assert _match(rule, Count="10")
    assert _match(rule, Count="0x10")
    assert not _match(rule, Count="5")
    assert not _match(rule, Count="abc")


def test_cased():
    rule = _rule("CommandLine|cased: ABC")
    assert _match(rule, CommandLine="ABC")
    assert not _match(rule, CommandLine="abc")


def test_exists():
    rule = _rule("Foo|exists: true")
    assert _match(rule, Foo="v")
    assert not _match(rule)


def test_plain_values_keep_wildcards_and_case_insensitive():
    rule = _rule("CommandLine|contains: Mimikatz")
    assert _match(rule, CommandLine="x MIMIKATZ y")
    assert not _match(rule, CommandLine="x y")


def test_unsupported_construct_is_rejected_not_dropped():
    # A sub-condition that cannot be evaluated must not be silently removed from an AND
    from sigma.conditions import ConditionAND

    class Unknown:
        pass

    node = ConditionAND([Unknown()])
    with pytest.raises(lt.UnsupportedSigmaRule):
        lt._parse_condition_node(node)
