"""Evaluation metrics: detection rate, false positives, MTTR, per classifier.

Ground truth comes from the corpus manifest (``label`` / ``attack`` on each
Event). Scoring rules, kept deliberately strict:

* malicious event flagged suspicious  -> true positive
* malicious event judged benign       -> false negative (missed)
* malicious event never promoted      -> false negative (detector miss)
* benign event flagged suspicious     -> false positive
* benign event judged benign          -> true negative
* benign event never promoted         -> true negative (no alert raised)

Every decision carries the classifier that made it, so metrics can be split
and compared side by side without the fallback inflating LLM numbers.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .classifier import Decision
from .events import Event


@dataclass
class ClassifierMetrics:
    classifier: str = "unknown"
    events_total: int = 0
    labeled_events: int = 0
    malicious_events: int = 0
    benign_events: int = 0
    decisions: int = 0
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    llm_decisions: int = 0
    llm_error_decisions: int = 0
    fallback_decisions: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    latency_ms: list[float] = field(default_factory=list)
    mttr_s: list[float] = field(default_factory=list)
    attack_tp: dict[str, int] = field(default_factory=dict)
    attack_fn: dict[str, int] = field(default_factory=dict)

    @property
    def detection_rate(self) -> float | None:
        denom = self.tp + self.fn
        return self.tp / denom if denom else None

    @property
    def false_positive_rate(self) -> float | None:
        denom = self.fp + self.tn
        return self.fp / denom if denom else None

    @property
    def mean_latency_ms(self) -> float | None:
        return sum(self.latency_ms) / len(self.latency_ms) if self.latency_ms else None

    @property
    def mean_mttr_s(self) -> float | None:
        return sum(self.mttr_s) / len(self.mttr_s) if self.mttr_s else None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["detection_rate"] = self.detection_rate
        data["false_positive_rate"] = self.false_positive_rate
        data["mean_latency_ms"] = self.mean_latency_ms
        data["mean_mttr_s"] = self.mean_mttr_s
        return data


def compute_metrics(events: list[Event], decisions: list[Decision]) -> ClassifierMetrics:
    by_event = {id(d.event): d for d in decisions}
    m = ClassifierMetrics()
    m.events_total = len(events)
    m.decisions = len(decisions)

    for ev in events:
        if ev.label in ("malicious", "benign"):
            m.labeled_events += 1
        d = by_event.get(id(ev))

        if ev.label == "malicious":
            m.malicious_events += 1
            attack = ev.attack or "unknown"
            detected = d is not None and d.suspicious
            if detected:
                m.tp += 1
                m.attack_tp[attack] = m.attack_tp.get(attack, 0) + 1
            else:
                m.fn += 1
                m.attack_fn[attack] = m.attack_fn.get(attack, 0) + 1
        elif ev.label == "benign":
            m.benign_events += 1
            if d is not None and d.suspicious:
                m.fp += 1
            else:
                m.tn += 1

        if d is not None:
            if d.classifier == "llm":
                m.llm_decisions += 1
                if d.latency_ms is not None:
                    m.latency_ms.append(d.latency_ms)
                m.tokens_in += d.tokens_in or 0
                m.tokens_out += d.tokens_out or 0
            else:
                m.fallback_decisions += 1
                if d.classifier == "fallback(llm-error)":
                    m.llm_error_decisions += 1
            if d.suspicious:
                m.mttr_s.append(max(0.0, d.decided_ts - ev.ingest_ts))

    return m


def decision_record(d: Decision) -> dict:
    """JSON-serializable view of one decision, for --json dumps and reports."""
    ev = d.event
    return {
        "timestamp": ev.timestamp,
        "source": ev.source,
        "event_type": ev.event_type,
        "source_ip": ev.fields.get("source_ip", ""),
        "label": ev.label,
        "attack": ev.attack,
        "suspicious": d.suspicious,
        "severity": d.severity,
        "action": d.action,
        "rationale": d.rationale,
        "classifier": d.classifier,
        "model": d.model,
        "latency_ms": d.latency_ms,
        "tokens_in": d.tokens_in,
        "tokens_out": d.tokens_out,
        "executed": d.executed,
        "exec_output": d.exec_output,
    }