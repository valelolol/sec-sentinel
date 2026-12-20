"""Tests for the auth.log parser (sshd + sudo)."""

from datetime import datetime

from sentinel.parsers import authlog

YEAR = 2026

FAILED_VALID = "Dec 19 10:15:32 web-01 sshd[21451]: Failed password for root from 203.0.113.66 port 40123 ssh2"
FAILED_INVALID = "Dec 19 10:15:35 web-01 sshd[21452]: Failed password for invalid user admin from 203.0.113.66 port 40124 ssh2"
ACCEPTED_PW = "Dec 19 10:16:02 web-01 sshd[21460]: Accepted password for vale from 203.0.113.10 port 40130 ssh2"
ACCEPTED_PUBKEY = "Dec 19 10:16:05 web-01 sshd[21461]: Accepted publickey for vale from 203.0.113.10 port 40131 ssh2"
SUDO_CMD = "Dec 19 10:20:00 web-01 sudo: vale : TTY=pts/0 ; PWD=/home/vale ; USER=root ; COMMAND=/usr/bin/apt update"
CRON_NOISE = "Dec 19 10:21:00 web-01 CRON[21500]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)"
# Older sshd format: bare enumeration attempt, no "Failed password ... port N" wrapper.
INVALID_USER_BARE = "Dec  1 08:31:05 web-01 sshd[24765]: Invalid user test from 203.0.113.66"
# Same attempt on a modern build must keep parsing via _FAILED_RE, not the bare form.
FAILED_INVALID_MODERN = "Dec 19 10:15:35 web-01 sshd[21452]: Failed password for invalid user admin from 203.0.113.66 port 40124 ssh2"


def _epoch(month, day, hh, mm, ss):
    return datetime(YEAR, month, day, hh, mm, ss).timestamp()


def test_failed_password_valid_user():
    ev = authlog.parse_line(FAILED_VALID, year=YEAR)
    assert ev is not None
    assert ev.source == "authlog"
    assert ev.event_type == "ssh_failed"
    assert ev.fields["source_ip"] == "203.0.113.66"
    assert ev.fields["user"] == "root"
    assert ev.fields["invalid_user"] is False
    assert ev.timestamp == _epoch(12, 19, 10, 15, 32)


def test_failed_password_invalid_user():
    ev = authlog.parse_line(FAILED_INVALID, year=YEAR)
    assert ev is not None
    assert ev.event_type == "ssh_failed"
    assert ev.fields["user"] == "admin"
    assert ev.fields["invalid_user"] is True


def test_invalid_user_bare_line():
    """Older sshd builds emit 'Invalid user X from IP' with no port/wrapper."""
    ev = authlog.parse_line(INVALID_USER_BARE, year=YEAR)
    assert ev is not None
    assert ev.event_type == "ssh_failed"
    assert ev.fields["source_ip"] == "203.0.113.66"
    assert ev.fields["user"] == "test"
    assert ev.fields["invalid_user"] is True
    # Space-padded day ("Dec  1") must still parse.
    assert ev.timestamp == _epoch(12, 1, 8, 31, 5)


def test_bare_form_does_not_shadow_failed_password_form():
    """The 'Failed password for invalid user ...' line keeps parsing via
    _FAILED_RE (port captured, invalid flag set) and is not double-counted."""
    ev = authlog.parse_line(FAILED_INVALID_MODERN, year=YEAR)
    assert ev is not None
    assert ev.event_type == "ssh_failed"
    assert ev.fields["user"] == "admin"
    assert ev.fields["invalid_user"] is True
    assert ev.fields["source_ip"] == "203.0.113.66"


def test_preauth_companion_lines_not_parsed():
    """Companion noise lines must stay unparsed (no double counting)."""
    assert authlog.parse_line(
        "Dec  1 08:31:05 web-01 sshd[24765]: input_userauth_request: invalid user test [preauth]",
        year=YEAR,
    ) is None
    assert authlog.parse_line(
        "Dec  1 08:31:02 web-01 sshd[24756]: Received disconnect from 203.0.113.66: 11: Bye Bye [preauth]",
        year=YEAR,
    ) is None


def test_accepted_password():
    ev = authlog.parse_line(ACCEPTED_PW, year=YEAR)
    assert ev is not None
    assert ev.event_type == "ssh_success"
    assert ev.fields["source_ip"] == "203.0.113.10"
    assert ev.fields["user"] == "vale"
    assert ev.fields["auth_method"] == "password"


def test_accepted_publickey():
    ev = authlog.parse_line(ACCEPTED_PUBKEY, year=YEAR)
    assert ev is not None
    assert ev.event_type == "ssh_success"
    assert ev.fields["auth_method"] == "publickey"


def test_sudo_command():
    ev = authlog.parse_line(SUDO_CMD, year=YEAR)
    assert ev is not None
    assert ev.event_type == "sudo"
    assert ev.fields["user"] == "vale"
    assert ev.fields["run_as"] == "root"
    assert ev.fields["command"] == "/usr/bin/apt update"
    assert ev.timestamp == _epoch(12, 19, 10, 20, 0)


def test_cron_noise_returns_none():
    assert authlog.parse_line(CRON_NOISE, year=YEAR) is None


def test_garbage_returns_none():
    assert authlog.parse_line("this is not a log line", year=YEAR) is None
    assert authlog.parse_line("", year=YEAR) is None


def test_unknown_month_returns_none():
    line = "Xyz 19 10:15:32 web-01 sshd[1]: Failed password for root from 203.0.113.66 port 1 ssh2"
    assert authlog.parse_line(line, year=YEAR) is None


def test_parse_lines_skips_unparseable():
    events = list(authlog.parse_lines([FAILED_VALID, CRON_NOISE, ACCEPTED_PW], year=YEAR))
    assert [e.event_type for e in events] == ["ssh_failed", "ssh_success"]