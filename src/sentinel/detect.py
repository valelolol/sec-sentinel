"""Enrichment and candidate promotion.

The detector keeps a rolling window of events per source IP and decides which
events deserve classification. Every promoted event becomes a :class:`Candidate`
with promotion reasons and a snapshot of detector signals; the classifier
(LLM or rule-based fallback) then judges it with surrounding context.

Candidate rules:
  * any failed SSH login            -> ``ssh_failed``
  * any sudo invocation             -> ``sudo`` (+ pattern check on the command)
  * execve matching dangerous patterns -> ``suspicious_exec``
  * HTTP path traversal patterns    -> ``suspicious_path`` (raw path and a
    repeatedly URL-decoded, backslash-normalized variant of it)
  * request rate over threshold     -> ``high_request_rate`` (once per window per IP)
"""

from __future__ import annotations

import re
import urllib.parse
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .events import Event

DEFAULT_WINDOW_S = 600.0
DEFAULT_BURST_THRESHOLD = 5   # SSH failures from one IP within the window
DEFAULT_ENUM_THRESHOLD = 3    # distinct usernames from one IP within the window
DEFAULT_RATE_THRESHOLD = 15   # HTTP requests from one IP within the window

TRAVERSAL_RE = re.compile(
    r"(\.\./|%2e%2e|\.\.%2f|/etc/(?:passwd|shadow|group)|wp-config|(^|/)\.env|/\.git/)",
    re.I,
)

SUSPICIOUS_EXEC_RE = re.compile(
    r"(\|\s*[A-Za-z0-9_./-]*(?:ba|z|da|k)?sh\b)"   # pipe into a shell
    r"|(base64\s+(?:-d|--decode))"                  # base64 decode
    r"|(nc\s+-[A-Za-z]*e\s)"                        # netcat with -e
    r"|(/dev/(?:tcp|udp)/)"                         # bash reverse-shell device
    r"|(mkfs(?:\.\w+)?\s)"                          # filesystem format
    r"|(dd\s+if=\S+\s+of=/dev/)",                   # raw disk write
    re.I,
)

MAX_DECODE_ROUNDS = 3


def decode_path(raw: str) -> str:
    """Return a best-effort decoded form of a request path for pattern matching.

    Attackers stack URL encodings (``%252e`` -> ``%2e`` -> ``.``) and swap
    slashes for backslashes (``%5c``) to slip traversal past literal patterns.
    Decoding is repeated up to ``MAX_DECODE_ROUNDS`` times (bounded, so a
    malformed path cannot loop) with ``errors="replace"`` so invalid UTF-8
    sequences never raise, and backslashes are normalized to forward slashes.
    The decoded variant is matched *in addition to* the raw path: decoding can
    reveal new matches but never hides the original evidence.
    """
    decoded = raw
    for _ in range(MAX_DECODE_ROUNDS):
        nxt = urllib.parse.unquote(decoded, errors="replace")
        if nxt == decoded:
            break
        decoded = nxt
    return decoded.replace("\\", "/")


@dataclass
class Candidate:
    """An event promoted for classification, with why and what the detector saw."""

    event: Event
    reasons: list[str] = field(default_factory=list)
    signals: dict = field(default_factory=dict)


class Detector:
    def __init__(
        self,
        window_s: float = DEFAULT_WINDOW_S,
        burst_threshold: int = DEFAULT_BURST_THRESHOLD,
        enum_threshold: int = DEFAULT_ENUM_THRESHOLD,
        rate_threshold: int = DEFAULT_RATE_THRESHOLD,
    ):
        self.window_s = window_s
        self.burst_threshold = burst_threshold
        self.enum_threshold = enum_threshold
        self.rate_threshold = rate_threshold
        self._failed: dict[str, deque] = defaultdict(deque)   # ip -> [(ts, user)]
        self._success: dict[str, float] = {}                   # ip -> latest ts
        self._requests: dict[str, deque] = defaultdict(deque)  # ip -> [ts]
        self._rate_cooled: dict[str, float] = {}               # ip -> last rate candidate ts
        self._ip_max: dict[str, float] = {}                    # ip -> latest ts seen on that stream

    def _prune(self, ip: str, now: float) -> None:
        cutoff = now - self.window_s
        dq = self._failed[ip]
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        rq = self._requests[ip]
        while rq and rq[0] < cutoff:
            rq.popleft()

    def process(self, event: Event) -> Candidate | None:
        """Update rolling state and return a Candidate if the event is promoted."""
        ip = event.fields.get("source_ip", "")
        # Per-source high-water mark. The rolling windows are per-IP, so a
        # single global max would prune an entire file's events whenever files
        # are ingested out of chronological order (replay across multiple log
        # files: e.g. auth.log ending at 16:20 ingested before nginx.log
        # starting at 15:00 would pin the cutoff past every nginx request).
        now = max(self._ip_max.get(ip, 0.0), event.timestamp)
        self._ip_max[ip] = now
        etype = event.event_type
        reasons: list[str] = []
        signals: dict = {}

        if etype == "ssh_failed" and ip:
            self._failed[ip].append((event.timestamp, event.fields.get("user", "")))
            self._prune(ip, now)
            users = [u for _, u in self._failed[ip]]
            signals["failed_count"] = len(users)
            signals["distinct_users"] = len(set(users))
            last_success = self._success.get(ip, 0.0)
            signals["recent_success"] = bool(last_success and now - last_success <= self.window_s)
            reasons.append("ssh_failed")

        elif etype == "ssh_success" and ip:
            self._success[ip] = event.timestamp
            return None

        elif etype == "http_request" and ip:
            self._requests[ip].append(event.timestamp)
            self._prune(ip, now)
            signals["request_count"] = len(self._requests[ip])
            path = event.fields.get("path", "")
            decoded_path = decode_path(path)
            if TRAVERSAL_RE.search(path) or TRAVERSAL_RE.search(decoded_path):
                reasons.append("suspicious_path")
                signals["path"] = path
                if decoded_path != path:
                    signals["decoded_path"] = decoded_path
            count = signals["request_count"]
            if (
                count > self.rate_threshold
                and now - self._rate_cooled.get(ip, 0.0) > self.window_s
            ):
                reasons.append("high_request_rate")
                self._rate_cooled[ip] = now

        elif etype == "sudo":
            command = event.fields.get("command", "")
            reasons.append("sudo")
            signals["command"] = command
            if command and SUSPICIOUS_EXEC_RE.search(command):
                reasons.append("suspicious_command_pattern")

        elif etype == "execve":
            command = event.fields.get("command", "")
            if command and SUSPICIOUS_EXEC_RE.search(command):
                reasons.append("suspicious_exec")
                signals["command"] = command

        if not reasons:
            return None
        return Candidate(event=event, reasons=reasons, signals=signals)