"""Tests for markdown report rendering."""

from sentinel.classifier import Decision
from sentinel.metrics import ClassifierMetrics, compute_metrics
from sentinel.report import render_report

from factories import make_event


def _run():
    mal = make_event("ssh_failed", ts=1000.0)
    mal.label = "malicious"
    mal.attack = "ssh_bruteforce"
    ben = make_event("http_request", ts=1001.0)
    ben.label = "benign"
    d_mal = Decision(event=mal, reasons=["ssh_failed"], suspicious=True, severity="high",
                     action="block_ip", rationale="burst of failed logins", classifier="fallback")
    d_ben = Decision(event=ben, reasons=["high_request_rate"], suspicious=False, severity="low",
                     action="alert_only", rationale="crawler", classifier="llm",
                     latency_ms=95.0, tokens_in=50, tokens_out=10)
    events = [mal, ben]
    metrics = compute_metrics(events, [d_mal, d_ben])
    metrics.classifier = "fallback"
    return {"corpus": "samples-mini", "mode": "replay"}, metrics, [d_mal, d_ben]


def test_report_contains_comparison_and_log():
    meta, metrics, decisions = _run()
    text = render_report(meta, [metrics], decisions)
    assert "# sec-sentinel evaluation report" in text
    assert "## Side-by-side comparison" in text
    assert "detection rate" in text
    assert "false positive rate" in text
    assert "## Decision log" in text
    assert "203.0.113.66" in text
    assert "SUSPICIOUS" in text
    assert "fallback" in text


def test_report_two_classifiers_side_by_side():
    meta, metrics, decisions = _run()
    m2 = ClassifierMetrics(classifier="llm")
    m2.events_total = m2.labeled_events = metrics.events_total
    m2.malicious_events, m2.benign_events = 1, 1
    m2.tp, m2.fn = 1, 0
    m2.tn = 1
    m2.llm_decisions = 2
    text = render_report(meta, [metrics, m2], decisions)
    header = [l for l in text.splitlines() if l.startswith("| metric |")][0]
    assert "fallback" in header
    assert "llm" in header


def test_report_none_rates_render_na():
    meta, metrics, _ = _run()
    empty = ClassifierMetrics(classifier="empty")
    text = render_report(meta, [empty], [])
    assert "n/a" in text


def test_report_ascii_only():
    meta, metrics, decisions = _run()
    text = render_report(meta, [metrics], decisions)
    assert text.isascii(), "report must stay plain ASCII"