"""Tests for the nginx combined-format access log parser."""

from datetime import datetime, timezone

from sentinel.parsers import nginx

OK_200 = '203.0.113.20 - - [19/Dec/2026:10:15:00 +0000] "GET /index.html HTTP/1.1" 200 612 "-" "Mozilla/5.0 (X11; Linux x86_64)"'
TRAVERSAL_403 = '203.0.113.66 - - [19/Dec/2026:10:15:32 +0000] "GET /../../etc/passwd HTTP/1.1" 403 169 "-" "curl/8.5.0"'
MALFORMED = '203.0.113.5 - - [19/Dec/2026:10:16:00 +0000] "-" 400 0 "-" "-"'
CRAWLER = '198.51.100.7 - - [19/Dec/2026:10:17:00 +0000] "GET /robots.txt HTTP/1.1" 200 24 "-" "Googlebot/2.1 (+http://www.google.com/bot.html)"'


def _epoch():
    return datetime(2026, 12, 19, 10, 15, 0, tzinfo=timezone.utc).timestamp()


def test_normal_request():
    ev = nginx.parse_line(OK_200)
    assert ev is not None
    assert ev.source == "nginx"
    assert ev.event_type == "http_request"
    assert ev.fields["source_ip"] == "203.0.113.20"
    assert ev.fields["method"] == "GET"
    assert ev.fields["path"] == "/index.html"
    assert ev.fields["status"] == 200
    assert ev.fields["size"] == 612
    assert ev.timestamp == _epoch()


def test_traversal_request():
    ev = nginx.parse_line(TRAVERSAL_403)
    assert ev is not None
    assert ev.fields["path"] == "/../../etc/passwd"
    assert ev.fields["status"] == 403
    assert ev.fields["user_agent"] == "curl/8.5.0"


def test_malformed_request_line_kept():
    ev = nginx.parse_line(MALFORMED)
    assert ev is not None
    assert ev.fields["method"] == ""
    assert ev.fields["path"] == ""
    assert ev.fields["status"] == 400


def test_crawler_user_agent_parsed():
    ev = nginx.parse_line(CRAWLER)
    assert ev is not None
    assert ev.fields["user_agent"].startswith("Googlebot")
    assert ev.fields["path"] == "/robots.txt"


def test_garbage_returns_none():
    assert nginx.parse_line("not an nginx line") is None
    assert nginx.parse_line("") is None


def test_bad_timestamp_returns_none():
    line = '203.0.113.5 - - [not-a-timestamp] "GET / HTTP/1.1" 200 5 "-" "-"'
    assert nginx.parse_line(line) is None


def test_parse_lines_skips_unparseable():
    events = list(nginx.parse_lines([OK_200, "junk", TRAVERSAL_403]))
    assert [e.fields["status"] for e in events] == [200, 403]