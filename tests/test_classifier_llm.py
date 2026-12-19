"""Tests for the LLM classifier with an injected fake transport."""

import pytest

from sentinel.classifier import LLMClassifier, LLMError, _extract_json
from sentinel.detect import Detector

from factories import ssh_failed


class FakeTransport:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def __call__(self, url, payload, headers, timeout):
        self.calls.append((url, payload, headers, timeout))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def llm_response(verdict="malicious", action="block_ip", severity="high",
                 rationale="brute force", usage=None):
    import json
    content = json.dumps({
        "verdict": verdict,
        "severity": severity,
        "action": action,
        "confidence": 0.9,
        "rationale": rationale,
    })
    return {
        "choices": [{"message": {"content": content}}],
        "usage": usage or {"prompt_tokens": 321, "completion_tokens": 45},
    }


def make_classifier(response):
    transport = FakeTransport(response)
    clf = LLMClassifier("http://fake-host:8090/v1", "test-model", transport=transport)
    return clf, transport


def candidate():
    det = Detector()
    last = None
    for i in range(5):
        last = det.process(ssh_failed(ts=1000.0 + i))
    return last


def test_valid_json_response_becomes_decision():
    clf, transport = make_classifier(llm_response())
    d = clf.decide(candidate(), [])
    assert d.suspicious is True
    assert d.action == "block_ip"
    assert d.severity == "high"
    assert d.classifier == "llm"
    assert d.model == "test-model"
    assert d.tokens_in == 321
    assert d.tokens_out == 45
    assert d.latency_ms is not None and d.latency_ms >= 0


def test_endpoint_url_is_chat_completions():
    clf, transport = make_classifier(llm_response())
    clf.decide(candidate(), [])
    url = transport.calls[0][0]
    assert url == "http://fake-host:8090/v1/chat/completions"


def test_prompt_contains_event_and_context():
    clf, transport = make_classifier(llm_response(verdict="benign", action="alert_only"))
    from factories import ssh_success
    ctx = [ssh_success(ts=1005.0)]
    clf.decide(candidate(), ctx)
    user_prompt = transport.calls[0][1]["messages"][1]["content"]
    assert "ssh_failed" in user_prompt
    assert "ssh_success" in user_prompt


def test_fenced_json_is_parsed():
    content = '```json\n{"verdict": "benign", "severity": "low", "action": "alert_only", "confidence": 0.8, "rationale": "typo"}\n```'
    clf, _ = make_classifier({"choices": [{"message": {"content": content}}], "usage": {}})
    d = clf.decide(candidate(), [])
    assert d.suspicious is False
    assert d.tokens_in is None
    assert d.tokens_out is None


def test_garbage_response_raises():
    clf, _ = make_classifier({"choices": [{"message": {"content": "I cannot help with that."}}]})
    with pytest.raises(LLMError):
        clf.decide(candidate(), [])


def test_network_error_raises_llmerror():
    clf, _ = make_classifier(ConnectionRefusedError("connection refused"))
    with pytest.raises(LLMError):
        clf.decide(candidate(), [])


def test_invalid_action_raises():
    clf, _ = make_classifier(llm_response(action="rm_rf_everything"))
    with pytest.raises(LLMError):
        clf.decide(candidate(), [])


def test_extract_json_prose_wrapped():
    data = _extract_json('Sure! Here is my answer: {"verdict": "benign"} hope that helps')
    assert data == {"verdict": "benign"}


def test_classifier_requires_config():
    with pytest.raises(ValueError):
        LLMClassifier("", "")