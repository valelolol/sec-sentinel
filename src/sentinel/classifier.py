"""Decision logic: deterministic rule-based fallback + LLM classifier.

Every :class:`Decision` records which classifier produced it
(``Decision.classifier`` is ``llm``, ``fallback``, or ``fallback(llm-error)``).
Evaluation runs the two side by side on the same corpus, so the fallback can
never silently inflate the LLM's numbers.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from dataclasses import dataclass, field

from .detect import SUSPICIOUS_EXEC_RE, TRAVERSAL_RE, Candidate
from .events import Event

VALID_ACTIONS = ("block_ip", "kill_process", "alert_only")
VALID_SEVERITIES = ("low", "medium", "high", "critical")

SYSTEM_PROMPT = """You are sec-sentinel, a security analyst monitoring a small Linux web server.
You receive one candidate security event: the promotion reasons the detector gave,
detector signals, and recent context events from the same source IP.

Judge whether the candidate is malicious. Important nuances:
- A failed SSH login followed shortly by a successful login from the same IP
  is usually a typo, not an attack, but only when it involves one user or at
  most two. Many distinct usernames tried from one IP (or a few neighboring
  IPs in the same subnet) is credential stuffing, and a success among those
  failures means the attacker obtained a valid credential: treat the pattern
  as possible stuffing, never as a typo.
- A burst of failures from one IP, or many different usernames from one IP,
  is a brute-force / credential-stuffing attack.
- Path traversal or sensitive-file requests are exploitation attempts.
- sudo with dangerous commands (pipe-to-shell, reverse shells, disk wipes) is
  compromise; routine administrative sudo (package management, service control,
  log inspection, backups) is normal.
- High request volume with normal paths is usually a crawler.

Respond with ONLY a JSON object, no markdown fences:
{"verdict": "malicious"|"benign"|"suspicious", "severity": "low"|"medium"|"high"|"critical", "action": "block_ip"|"kill_process"|"alert_only", "confidence": 0.0, "rationale": "<one sentence>"}

Action guidance: block_ip for remote attackers (SSH brute force, web exploitation),
kill_process for local malicious processes, alert_only for benign or unclear cases."""


@dataclass
class Decision:
    """One classification outcome, always labeled with the classifier that made it."""

    event: Event
    reasons: list[str]
    suspicious: bool
    severity: str
    action: str
    rationale: str
    classifier: str  # "llm" | "fallback" | "fallback(llm-error)"
    model: str = ""
    latency_ms: float | None = None
    tokens_in: int | None = None
    tokens_out: int | None = None
    decided_ts: float = field(default_factory=time.time)
    error: str | None = None
    executed: bool = False
    exec_output: str = ""


class LLMError(RuntimeError):
    """Raised when the LLM call fails or returns unparseable output."""


def _later_success(event: Event, context: list[Event]) -> bool:
    """True if the same IP logged a successful auth at/after the event's timestamp."""
    ip = event.fields.get("source_ip", "")
    return any(
        c.event_type == "ssh_success"
        and c.fields.get("source_ip") == ip
        and c.timestamp >= event.timestamp
        for c in context
    )


class RuleClassifier:
    """Deterministic baseline. No network, no randomness, fully testable."""

    name = "fallback"

    def __init__(self, burst_threshold: int = 5, enum_threshold: int = 3):
        self.burst_threshold = burst_threshold
        self.enum_threshold = enum_threshold

    def _decide(self, candidate: Candidate, suspicious: bool, severity: str,
                action: str, rationale: str) -> Decision:
        return Decision(
            event=candidate.event,
            reasons=list(candidate.reasons),
            suspicious=suspicious,
            severity=severity,
            action=action,
            rationale=rationale,
            classifier=self.name,
        )

    def decide(self, candidate: Candidate, context: list[Event]) -> Decision:
        ev = candidate.event
        reasons = list(candidate.reasons)
        signals = candidate.signals

        # 1. Web exploitation: path traversal / sensitive file access.
        if "suspicious_path" in reasons:
            return self._decide(
                candidate, True, "high", "block_ip",
                "web request with path-traversal or sensitive-file pattern",
            )

        # 2. Local compromise: dangerous sudo or execve.
        if "suspicious_command_pattern" in reasons or "suspicious_exec" in reasons:
            return self._decide(
                candidate, True, "critical", "kill_process",
                "command matches dangerous patterns (pipe-to-shell, reverse shell, disk wipe)",
            )

        # 2b. Renamed privilege escalation: a sudo-like binary outside system
        # directories. Without this branch the bare "sudo" reason reads as
        # routine administration (the v0.1.0 holdout miss).
        if "sudo_equivalent" in reasons:
            return self._decide(
                candidate, True, "critical", "kill_process",
                "sudo-equivalent binary executed outside system directories",
            )

        # 3a. Credential stuffing: distinct-user cardinality, a success amid
        # the failures, or repeat failures rotating across a /24. A success
        # here is the attacker getting in, never a typo (v0.1.0 holdout miss).
        if "credential_stuffing" in reasons:
            sig = signals.get("credential_stuffing", {})
            parts = [f"{sig.get('distinct_users', '?')} usernames in window"]
            if sig.get("success_in_window"):
                parts.append("success amid failures")
            if sig.get("subnet_cross_ip_users", 0) >= 4:
                parts.append(
                    f"{sig['subnet_cross_ip_users']} usernames rotating "
                    f"across {sig.get('subnet_ips', '?')} IPs"
                )
            return self._decide(
                candidate, True, "high", "block_ip",
                "credential stuffing: " + ", ".join(parts),
            )

        # 3. SSH credential attacks.
        if "ssh_failed" in reasons:
            failed = signals.get("failed_count", 1)
            users = signals.get("distinct_users", 1)
            if failed >= self.burst_threshold:
                return self._decide(
                    candidate, True, "high", "block_ip",
                    f"{failed} failed SSH logins from one IP within the window",
                )
            if users >= self.enum_threshold:
                return self._decide(
                    candidate, True, "medium", "block_ip",
                    f"{users} distinct usernames tried from one IP (enumeration)",
                )
            if _later_success(ev, context):
                return self._decide(
                    candidate, False, "low", "alert_only",
                    "failed login followed by successful login from same IP (likely typo)",
                )
            return self._decide(
                candidate, False, "low", "alert_only",
                "isolated failed login, no burst or enumeration pattern",
            )

        # 4. sudo without a dangerous pattern.
        if "sudo" in reasons:
            command = signals.get("command") or ev.fields.get("command", "")
            if not command:
                if ev.fields.get("success") == "no":
                    return self._decide(
                        candidate, True, "medium", "alert_only",
                        "failed sudo attempt without command details",
                    )
                return self._decide(
                    candidate, False, "low", "alert_only",
                    "sudo event without command details",
                )
            return self._decide(
                candidate, False, "low", "alert_only",
                "routine sudo command, no dangerous patterns",
            )

        # 5. Rate-only candidates (e.g. crawlers) with no payload indicators.
        if "high_request_rate" in reasons:
            return self._decide(
                candidate, False, "low", "alert_only",
                "high request volume without suspicious payloads (likely crawler)",
            )

        return self._decide(
            candidate, False, "low", "alert_only", "no suspicious indicators",
        )


def http_transport(url: str, payload: dict, headers: dict, timeout: float) -> dict:
    """Default transport: POST JSON via urllib. Injectable in tests."""
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={**headers, "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.S)


def _extract_json(text: str) -> dict:
    """Parse the model's JSON reply, tolerating code fences and stray prose."""
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    m = _FENCE_RE.search(text)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            pass
    raise LLMError(f"unparseable LLM response: {text[:200]!r}")


class LLMClassifier:
    """Classifies via an OpenAI-compatible chat-completions endpoint."""

    name = "llm"

    def __init__(self, llm_url: str, llm_model: str, timeout: float = 30.0,
                 transport=http_transport):
        if not llm_url or not llm_model:
            raise ValueError("LLMClassifier requires llm_url and llm_model")
        self.llm_url = llm_url.rstrip("/")
        self.llm_model = llm_model
        self.timeout = timeout
        self.transport = transport

    def _build_user_prompt(self, candidate: Candidate, context: list[Event]) -> str:
        ev = candidate.event
        ctx_lines = []
        for c in context[:12]:
            d = c.describe()
            ctx_lines.append(json.dumps(d, ensure_ascii=False, sort_keys=True))
        return json.dumps(
            {
                "candidate_event": ev.describe(),
                "promotion_reasons": candidate.reasons,
                "detector_signals": candidate.signals,
                "recent_context_same_ip": ctx_lines,
            },
            ensure_ascii=False,
            indent=2,
        )

    def decide(self, candidate: Candidate, context: list[Event]) -> Decision:
        payload = {
            "model": self.llm_model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": self._build_user_prompt(candidate, context)},
            ],
            "temperature": 0.0,
        }
        headers = {"Content-Type": "application/json"}
        started = time.monotonic()
        try:
            resp = self.transport(
                f"{self.llm_url}/chat/completions", payload, headers, self.timeout
            )
        except Exception as exc:  # network errors, HTTP errors, JSON decode
            raise LLMError(f"LLM request failed: {exc}") from exc
        latency_ms = (time.monotonic() - started) * 1000.0

        try:
            content = resp["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"unexpected LLM response shape: {exc}") from exc
        usage = resp.get("usage") or {}
        data = _extract_json(content)

        verdict = str(data.get("verdict", "")).lower()
        action = str(data.get("action", "")).lower()
        severity = str(data.get("severity", "")).lower()
        if verdict not in ("malicious", "benign", "suspicious"):
            raise LLMError(f"invalid verdict in LLM response: {verdict!r}")
        if action not in VALID_ACTIONS:
            raise LLMError(f"invalid action in LLM response: {action!r}")
        if severity not in VALID_SEVERITIES:
            severity = "medium"

        return Decision(
            event=candidate.event,
            reasons=list(candidate.reasons),
            suspicious=verdict in ("malicious", "suspicious"),
            severity=severity,
            action=action,
            rationale=str(data.get("rationale", ""))[:300],
            classifier=self.name,
            model=self.llm_model,
            latency_ms=latency_ms,
            tokens_in=usage.get("prompt_tokens"),
            tokens_out=usage.get("completion_tokens"),
        )