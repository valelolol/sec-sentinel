"""Parser for nginx combined-format access logs::

    203.0.113.66 - - [19/Dec/2026:10:15:32 +0000] "GET /../../etc/passwd HTTP/1.1" 403 169 "-" "curl/8.5.0"

Malformed request lines (``"-"`` or missing protocol) are kept as events with
empty method/path so rate-based detection still sees the request.
"""

from __future__ import annotations

import re
from datetime import datetime

from ..events import Event

_NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse one nginx access-log line into an Event, or None if malformed."""
    line = line.rstrip("\n")
    m = _NGINX_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None

    req = m.group("req").strip()
    parts = req.split()
    method = parts[0] if len(parts) >= 1 and parts[0] != "-" else ""
    path = parts[1] if len(parts) >= 2 and parts[1] != "-" else ""

    size_raw = m.group("size")
    return Event(
        source="nginx",
        timestamp=ts,
        event_type="http_request",
        raw=line,
        fields={
            "source_ip": m.group("ip"),
            "method": method,
            "path": path,
            "status": int(m.group("status")),
            "size": 0 if size_raw == "-" else int(size_raw),
            "referer": m.group("referer"),
            "user_agent": m.group("ua"),
        },
    )


def parse_lines(lines, year: int | None = None):
    for line in lines:
        event = parse_line(line, year=year)
        if event is not None:
            yield event