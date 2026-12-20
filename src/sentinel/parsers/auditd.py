"""Parser for Linux auditd records (``/var/log/audit/audit.log``).

Focuses on the event types that matter for this project::

    type=EXECVE  -> command executions (full argv in a0..aN fields)
    type=SYSCALL with exe="/usr/bin/sudo" -> sudo executions

Other record types parse to None; the parser stays cheap so it can run over
high-volume audit streams. Timestamps come from the audit epoch in
``msg=audit(<epoch>:<serial>)`` and are unambiguous (no year guessing).
"""

from __future__ import annotations

import re

from ..events import Event

_TS_RE = re.compile(r"msg=audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\)")
_TYPE_RE = re.compile(r"(?:^|\s)type=(?P<type>\w+)")
_KV_RE = re.compile(r'(?P<key>[a-z_][a-z0-9_]*)=(?:"(?P<quoted>[^"]*)"|(?P<bare>\S+))')

_MAX_ARGV = 32


def _keyvalues(line: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for m in _KV_RE.finditer(line):
        value = m.group("quoted")
        if value is None:
            value = m.group("bare")
        kv[m.group("key")] = value
    return kv


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse one auditd record into an Event, or None if not recognized."""
    line = line.rstrip("\n")
    m_ts = _TS_RE.search(line)
    m_type = _TYPE_RE.search(line)
    if not m_ts or not m_type:
        return None

    typ = m_type.group("type")
    ts = float(m_ts.group("epoch"))
    kv = _keyvalues(line)
    base = {"serial": int(m_ts.group("serial"))}

    if typ == "EXECVE":
        argc = int(kv.get("argc", "0") or 0)
        argv = [
            kv[f"a{i}"] for i in range(min(argc, _MAX_ARGV)) if f"a{i}" in kv
        ]
        return Event(
            source="auditd",
            timestamp=ts,
            event_type="execve",
            raw=line,
            fields={
                "command": " ".join(argv),
                "argv": argv,
                "argc": argc,
                "pid": kv.get("pid"),
                "uid": kv.get("uid"),
                **base,
            },
        )

    if typ == "SYSCALL":
        exe = kv.get("exe", "")
        success = kv.get("success")
        pid = kv.get("pid")
        uid = kv.get("uid")
        if exe.endswith("/sudo"):
            return Event(
                source="auditd",
                timestamp=ts,
                event_type="sudo",
                raw=line,
                fields={
                    "exe": exe,
                    "success": success,
                    "pid": pid,
                    "uid": uid,
                    "auid": kv.get("auid"),
                    **base,
                },
            )
        if exe:
            return Event(
                source="auditd",
                timestamp=ts,
                event_type="exec",
                raw=line,
                fields={"exe": exe, "success": success, "pid": pid, "uid": uid, **base},
            )

    return None


def parse_lines(lines, year: int | None = None):
    for line in lines:
        event = parse_line(line, year=year)
        if event is not None:
            yield event