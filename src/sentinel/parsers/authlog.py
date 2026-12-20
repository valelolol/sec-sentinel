"""Parser for ``/var/log/auth.log`` (sshd authentication and sudo entries).

Handles the classic syslog format::

    Dec 19 10:15:32 web-01 sshd[21451]: Failed password for invalid user admin from 203.0.113.66 port 40123 ssh2
    Dec 19 10:16:02 web-01 sshd[21460]: Accepted password for vale from 203.0.113.10 port 40130 ssh2
    Dec 19 10:20:00 web-01 sudo: vale : TTY=pts/0 ; PWD=/home/vale ; USER=root ; COMMAND=/usr/bin/apt update

Older OpenSSH builds also emit bare enumeration attempts without the
"Failed password ... port N ssh2" wrapper::

    Dec  1 08:31:05 web-01 sshd[24765]: Invalid user test from 203.0.113.66

Syslog timestamps carry no year; pass ``year`` explicitly (deterministic
replay/tests) or accept the current-year default.
"""

from __future__ import annotations

import re
from datetime import datetime

from ..events import Event

_MONTHS = {
    name: idx
    for idx, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}

_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hh>\d{2}):(?P<mm>\d{2}):(?P<ss>\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)

_FAILED_RE = re.compile(
    r"sshd\[\d+\]: Failed (?:password|keyboard-interactive) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
# Older sshd builds log enumeration attempts as a bare "Invalid user X from IP"
# line (no "Failed password" wrapper, no port). Distinct from the
# "Failed password for invalid user ..." form, which _FAILED_RE already covers.
_INVALID_USER_RE = re.compile(r"sshd\[\d+\]: Invalid user (?P<user>\S+) from (?P<ip>\S+)")

_ACCEPTED_RE = re.compile(
    r"sshd\[\d+\]: Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

_SUDO_RE = re.compile(
    r"sudo:\s+(?P<user>\S+)\s+:\s+TTY=(?P<tty>[^;]+);\s*PWD=(?P<pwd>[^;]+);\s*"
    r"USER=(?P<run_as>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse one auth.log line into an Event, or None if not recognized."""
    line = line.rstrip("\n")
    m = _SYSLOG_RE.match(line)
    if not m:
        return None
    mon = _MONTHS.get(m.group("mon"))
    if mon is None:
        return None
    ts = datetime(
        year or datetime.now().year,
        mon,
        int(m.group("day")),
        int(m.group("hh")),
        int(m.group("mm")),
        int(m.group("ss")),
    ).timestamp()
    rest = m.group("rest")

    mf = _FAILED_RE.search(rest)
    if mf:
        return Event(
            source="authlog",
            timestamp=ts,
            event_type="ssh_failed",
            raw=line,
            fields={
                "source_ip": mf.group("ip"),
                "user": mf.group("user"),
                "invalid_user": bool(mf.group("invalid")),
                "host": m.group("host"),
            },
        )

    mi = _INVALID_USER_RE.search(rest)
    if mi:
        return Event(
            source="authlog",
            timestamp=ts,
            event_type="ssh_failed",
            raw=line,
            fields={
                "source_ip": mi.group("ip"),
                "user": mi.group("user"),
                "invalid_user": True,
                "host": m.group("host"),
            },
        )

    ma = _ACCEPTED_RE.search(rest)
    if ma:
        return Event(
            source="authlog",
            timestamp=ts,
            event_type="ssh_success",
            raw=line,
            fields={
                "source_ip": ma.group("ip"),
                "user": ma.group("user"),
                "auth_method": ma.group("method"),
                "host": m.group("host"),
            },
        )

    ms = _SUDO_RE.search(rest)
    if ms:
        return Event(
            source="authlog",
            timestamp=ts,
            event_type="sudo",
            raw=line,
            fields={
                "user": ms.group("user"),
                "run_as": ms.group("run_as"),
                "command": ms.group("command").strip(),
                "pwd": ms.group("pwd").strip(),
                "host": m.group("host"),
            },
        )

    return None


def parse_lines(lines, year: int | None = None):
    """Yield events for every parseable line; unparseable lines are skipped."""
    for line in lines:
        event = parse_line(line, year=year)
        if event is not None:
            yield event