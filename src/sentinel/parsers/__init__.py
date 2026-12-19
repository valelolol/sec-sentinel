"""Parser registry: map source names to parser functions."""

from __future__ import annotations

from ..events import Event
from . import auditd, authlog, nginx

PARSERS = {
    "authlog": authlog.parse_line,
    "nginx": nginx.parse_line,
    "auditd": auditd.parse_line,
}


def parse_line(source: str, line: str, **kwargs) -> Event | None:
    try:
        parser = PARSERS[source]
    except KeyError:
        raise ValueError(f"unknown log source: {source!r} (have: {sorted(PARSERS)})")
    return parser(line, **kwargs)


def parse_lines(source: str, lines, **kwargs):
    parser = PARSERS.get(source)
    if parser is None:
        raise ValueError(f"unknown log source: {source!r} (have: {sorted(PARSERS)})")
    for line in lines:
        event = parser(line, **kwargs)
        if event is not None:
            yield event