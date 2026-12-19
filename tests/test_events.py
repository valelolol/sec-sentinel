"""Tests for the Event model and the parser registry."""

import json

from sentinel import parsers
from sentinel.events import Event


def make_event():
    return Event(
        source="authlog",
        timestamp=1797696000.0,
        event_type="ssh_failed",
        raw="raw line",
        fields={"source_ip": "203.0.113.66", "user": "root"},
    )


def test_describe_contains_core_fields():
    ev = make_event()
    d = ev.describe()
    assert d["source"] == "authlog"
    assert d["event_type"] == "ssh_failed"
    assert d["source_ip"] == "203.0.113.66"
    assert d["user"] == "root"


def test_to_prompt_json_roundtrips():
    ev = make_event()
    ev.label = "malicious"
    ev.attack = "ssh_bruteforce"
    parsed = json.loads(ev.to_prompt_json())
    assert parsed["source_ip"] == "203.0.113.66"


def test_labels_default_to_none():
    ev = make_event()
    assert ev.label is None
    assert ev.attack is None


def test_registry_dispatch():
    line = "Dec 19 10:15:32 web-01 sshd[1]: Failed password for root from 203.0.113.66 port 1 ssh2"
    ev = parsers.parse_line("authlog", line, year=2026)
    assert ev is not None and ev.event_type == "ssh_failed"


def test_registry_rejects_unknown_source():
    try:
        parsers.parse_line("syslog", "whatever")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "unknown log source" in str(exc)