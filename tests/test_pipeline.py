"""Tests for the pipeline: context-aware classification and fallback labeling."""

from sentinel.classifier import LLMError, RuleClassifier
from sentinel.detect import Detector
from sentinel.pipeline import Pipeline

from factories import ssh_failed, ssh_success


class ExplodingLLM:
    name = "llm"

    def decide(self, candidate, context):
        raise LLMError("endpoint unreachable")


def test_failed_then_success_cleared_by_context():
    """The tricky benign case must survive a full pipeline pass."""
    pipe = Pipeline()
    pipe.ingest(ssh_failed(ts=1000.0, user="vale"))
    pipe.ingest(ssh_success(ts=1008.0, user="vale"))
    decisions = pipe.flush()
    assert len(decisions) == 1
    d = decisions[0]
    assert d.suspicious is False
    assert d.action == "alert_only"
    assert d.classifier == "fallback"
    assert d.executed is False


def test_brute_force_blocked_end_to_end():
    pipe = Pipeline()
    for i in range(6):
        pipe.ingest(ssh_failed(ts=1000.0 + i, ip="203.0.113.66"))
    decisions = pipe.flush()
    assert len(decisions) == 6  # every failure promotes
    flagged = [d for d in decisions if d.suspicious]
    assert flagged, "burst must be flagged"
    assert all(d.action == "block_ip" for d in flagged)
    assert "(dry-run) would run:" in flagged[-1].exec_output


def test_llm_error_falls_back_with_label():
    pipe = Pipeline(classifier=ExplodingLLM(), fallback_on_error=True)
    for i in range(5):
        pipe.ingest(ssh_failed(ts=1000.0 + i))
    decisions = pipe.flush()
    assert decisions
    assert all(d.classifier == "fallback(llm-error)" for d in decisions)
    assert all(d.error for d in decisions)
    # fallback still made a correct decision
    assert any(d.suspicious for d in decisions)


def test_llm_error_without_fallback_reraises():
    pipe = Pipeline(classifier=ExplodingLLM(), fallback_on_error=False)
    pipe.ingest(ssh_failed(ts=1000.0))
    try:
        pipe.flush()
        assert False, "expected LLMError"
    except LLMError:
        pass


def test_on_decision_callback():
    seen = []
    pipe = Pipeline(on_decision=lambda d: seen.append(d))
    pipe.ingest(ssh_failed(ts=1000.0))
    pipe.flush()
    assert len(seen) == 1


def test_decisions_labeled_with_classifier():
    pipe = Pipeline(classifier=RuleClassifier())
    pipe.ingest(ssh_failed(ts=1000.0))
    decisions = pipe.flush()
    assert all(d.classifier in ("llm", "fallback", "fallback(llm-error)") for d in decisions)