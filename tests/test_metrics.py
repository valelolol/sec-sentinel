"""Tests for evaluation metrics: confusion matrix, rates, classifier split."""

from sentinel.classifier import Decision
from sentinel.metrics import compute_metrics, decision_record

from factories import make_event


def labeled_event(label=None, attack=None, event_type="ssh_failed", **kw):
    ev = make_event(event_type, **kw)
    ev.label = label
    ev.attack = attack
    return ev


def dec(ev, suspicious, classifier="fallback", latency_ms=None,
        tokens_in=None, tokens_out=None, action=None):
    return Decision(
        event=ev,
        reasons=["ssh_failed"],
        suspicious=suspicious,
        severity="high" if suspicious else "low",
        action=action or ("block_ip" if suspicious else "alert_only"),
        rationale="test",
        classifier=classifier,
        latency_ms=latency_ms,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
    )


def test_confusion_matrix_and_rates():
    mal1 = labeled_event("malicious", "ssh_bruteforce")
    mal2 = labeled_event("malicious", "path_traversal")
    ben1 = labeled_event("benign")
    ben2 = labeled_event("benign")
    ben3 = labeled_event("benign")
    events = [mal1, mal2, ben1, ben2, ben3]
    # mal1 flagged (TP), mal2 never promoted (FN), ben1 flagged (FP),
    # ben2/ben3 not promoted (TN)
    decisions = [dec(mal1, True), dec(ben1, True)]
    m = compute_metrics(events, decisions)
    assert (m.tp, m.fp, m.tn, m.fn) == (1, 1, 2, 1)
    assert m.detection_rate == 0.5
    assert abs(m.false_positive_rate - 1 / 3) < 1e-9
    assert m.labeled_events == 5
    assert m.malicious_events == 2
    assert m.benign_events == 3


def test_unlabeled_events_excluded_from_scoring():
    ev = make_event("ssh_failed")  # no label
    m = compute_metrics([ev], [])
    assert m.labeled_events == 0
    assert m.tp == m.fp == m.tn == m.fn == 0
    assert m.detection_rate is None
    assert m.false_positive_rate is None


def test_classifier_breakdown_never_mixes():
    mal = labeled_event("malicious", "ssh_bruteforce")
    d_llm = dec(mal, True, classifier="llm", latency_ms=120.0,
                tokens_in=100, tokens_out=20)
    d_fb = dec(labeled_event("benign"), True, classifier="fallback")
    d_err = dec(labeled_event("benign"), False, classifier="fallback(llm-error)")
    m = compute_metrics([mal, d_fb.event, d_err.event], [d_llm, d_fb, d_err])
    assert m.llm_decisions == 1
    assert m.fallback_decisions == 2
    assert m.llm_error_decisions == 1
    assert m.tokens_in == 100
    assert m.tokens_out == 20
    assert m.mean_latency_ms == 120.0


def test_mttr_recorded_for_flagged_only():
    flagged = labeled_event("malicious", "ssh_bruteforce")
    quiet = labeled_event("benign")
    m = compute_metrics([flagged, quiet], [dec(flagged, True), dec(quiet, False)])
    assert len(m.mttr_s) == 1
    assert m.mean_mttr_s >= 0.0


def test_attack_breakdown():
    hit = labeled_event("malicious", "ssh_bruteforce")
    miss = labeled_event("malicious", "path_traversal")
    m = compute_metrics([hit, miss], [dec(hit, True)])
    assert m.attack_tp == {"ssh_bruteforce": 1}
    assert m.attack_fn == {"path_traversal": 1}


def test_to_dict_has_rates():
    m = compute_metrics([], [])
    d = m.to_dict()
    assert "detection_rate" in d
    assert "false_positive_rate" in d
    assert d["classifier"] == "unknown"


def test_decision_record_shape():
    ev = labeled_event("malicious", "ssh_bruteforce", source_ip="203.0.113.66")
    r = decision_record(dec(ev, True))
    assert r["source_ip"] == "203.0.113.66"
    assert r["label"] == "malicious"
    assert r["attack"] == "ssh_bruteforce"
    assert r["suspicious"] is True