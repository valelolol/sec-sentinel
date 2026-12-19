"""Pipeline glue: ingest events, promote candidates, classify with context, act.

In replay/evaluation mode, ingest the whole corpus then ``flush()`` once: the
classifier sees full context (e.g. a failed login followed by a successful one).
In tail mode, the CLI ingests continuously and calls ``flush()`` each cycle.

When the LLM classifier errors, ``fallback_on_error`` (default True) decides
the candidate with the rule-based classifier instead and labels the decision
``fallback(llm-error)`` so evaluation never mixes the two.
"""

from __future__ import annotations

from .actions import ActionExecutor, build_plan
from .classifier import Decision, LLMError, RuleClassifier
from .detect import Detector
from .events import Event


class Pipeline:
    def __init__(
        self,
        detector: Detector | None = None,
        classifier=None,
        executor: ActionExecutor | None = None,
        context_window: float = 600.0,
        fallback_on_error: bool = True,
        on_decision=None,
    ):
        self.detector = detector or Detector()
        self.classifier = classifier or RuleClassifier()
        self.executor = executor or ActionExecutor()
        self.context_window = context_window
        self.fallback_on_error = fallback_on_error
        self.on_decision = on_decision
        self._events: list[Event] = []
        self._pending = []
        self.decisions: list[Decision] = []

    def ingest(self, event: Event):
        """Feed one event; returns the promoted Candidate, or None."""
        self._events.append(event)
        candidate = self.detector.process(event)
        if candidate is not None:
            self._pending.append(candidate)
        return candidate

    def _context_for(self, candidate) -> list[Event]:
        ev = candidate.event
        ip = ev.fields.get("source_ip", "")
        lo = ev.timestamp - self.context_window
        hi = ev.timestamp + self.context_window
        return [
            e
            for e in self._events
            if e is not ev
            and e.fields.get("source_ip") == ip
            and lo <= e.timestamp <= hi
        ]

    def flush(self) -> list[Decision]:
        """Classify every pending candidate (with context) and build action plans."""
        results: list[Decision] = []
        for candidate in self._pending:
            context = self._context_for(candidate)
            decision: Decision
            try:
                decision = self.classifier.decide(candidate, context)
            except LLMError as exc:
                if not self.fallback_on_error:
                    self._pending.append(candidate)
                    raise
                decision = RuleClassifier().decide(candidate, context)
                decision.classifier = "fallback(llm-error)"
                decision.error = str(exc)
            plan = build_plan(decision)
            result = self.executor.run(plan)
            decision.executed = result.executed
            decision.exec_output = result.output
            self.decisions.append(decision)
            results.append(decision)
            if self.on_decision is not None:
                self.on_decision(decision)
        self._pending.clear()
        return results