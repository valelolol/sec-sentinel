"""Tests for corpus loading and full-corpus replay."""

import pytest

from sentinel.classifier import RuleClassifier
from sentinel.pipeline import Pipeline
from sentinel.replay import ManifestError, load_corpus

from factories import write_mini_samples


def test_load_corpus_parses_and_labels(tmp_path):
    d = write_mini_samples(tmp_path / "samples")
    events = load_corpus(d)
    assert len(events) == 14  # 10 auth + 2 nginx + 2 audit
    malicious = [e for e in events if e.label == "malicious"]
    benign = [e for e in events if e.label == "benign"]
    assert len(malicious) == 8
    assert len(benign) == 6
    attacks = {e.attack for e in malicious}
    assert attacks == {"ssh_bruteforce", "path_traversal", "sudo_abuse"}


def test_missing_manifest_raises(tmp_path):
    with pytest.raises(ManifestError):
        load_corpus(tmp_path)


def test_malformed_manifest_raises(tmp_path):
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ManifestError):
        load_corpus(tmp_path)


def test_replay_mini_corpus_fallback():
    """End-to-end: mini corpus through the pipeline with the fallback classifier."""
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as td:
        d = write_mini_samples(Path(td) / "samples")
        events = load_corpus(d)
        pipe = Pipeline(classifier=RuleClassifier())
        for ev in events:
            pipe.ingest(ev)
        decisions = pipe.flush()

    from sentinel.metrics import compute_metrics

    m = compute_metrics(events, decisions)
    # brute force: 3 of 5 failures flagged (enum at user 3, burst at failure 5)
    # plus traversal, malicious sudo, pipe-to-shell execve = 6 TP
    assert m.tp == 6
    assert m.fp == 0
    assert m.fn == 2  # the first two brute-force failures, below thresholds
    assert m.detection_rate == 0.75
    assert m.false_positive_rate == 0.0
    # typo failure cleared by context, legit sudo cleared
    assert all(d.classifier == "fallback" for d in decisions)
    # nothing executed: dry-run everywhere
    assert all(not d.executed for d in decisions)