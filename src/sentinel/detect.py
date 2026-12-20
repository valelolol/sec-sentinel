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
# Credential-stuffing windows run longer than the burst window: campaigns drag
# on, and a success among the failures must not demote the pattern to "typo".
DEFAULT_STUFF_WINDOW_S = 1800.0    # stuffing lookback window
DEFAULT_STUFF_USERS = 4            # distinct usernames from one IP => stuffing
DEFAULT_STUFF_SUBNET_USERS = 4     # repeat-failing usernames per /24 (>=2 IPs) => distributed stuffing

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


# Directories where a privilege-elevation binary is expected to live. A copy
# invoked from anywhere else is treated as suspect regardless of its name.
_SYSTEM_BIN_DIRS = (
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/usr/local/bin/", "/usr/local/sbin/", "/usr/libexec/", "/snap/bin/",
)

# Arguments that make an arbitrary binary behave like sudo: user/group
# selection or an interactive/login shell.
_SUDOISH_FLAGS = frozenset({"-u", "--user", "-g", "--group", "-i", "--login", "-s", "--shell"})
_SUDOISH_FLAG_PREFIXES = ("--user=", "--group=")


def sudo_equivalent(prog: str, argv: list[str] | None = None) -> str | None:
    """Return a rationale string if prog+argv behave like a renamed sudo.

    The match is behavioral, not nominal: a program outside the standard
    system directories invoked with sudo-style arguments (``-u``/``--user``,
    ``-g``/``--group``, ``-i``/``--login``, ``-s``/``--shell``, or their
    ``=``-forms) is flagged no matter what the binary is called. The name
    alone never flags anything, so ordinary tools stay quiet. Hash-based
    matching would need a binary-hash feed the logs do not carry; the
    behavior signature is what auditd EXECVE records support (see README
    limitations).
    """
    if not prog or prog.startswith(_SYSTEM_BIN_DIRS):
        return None
    # Only a path-qualified invocation says something about where the
    # binary lives. A bare name resolved through PATH (e.g. "journalctl
    # -u orders-api.service") carries no location signal, and flagging
    # it would false-positive on ordinary admin tooling that happens to
    # use a sudo-shaped flag.
    if not prog.startswith(("/", "./", "../")):
        return None
    args = argv[1:] if argv and len(argv) > 1 else []
    for arg in args:
        if arg in _SUDOISH_FLAGS or arg.startswith(_SUDOISH_FLAG_PREFIXES):
            return (
                f"non-system binary {prog!r} invoked with sudo-style "
                f"argument {arg!r}"
            )
    return None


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
        stuff_window_s: float = DEFAULT_STUFF_WINDOW_S,
        stuff_users: int = DEFAULT_STUFF_USERS,
        stuff_subnet_users: int = DEFAULT_STUFF_SUBNET_USERS,
    ):
        self.window_s = window_s
        self.burst_threshold = burst_threshold
        self.enum_threshold = enum_threshold
        self.rate_threshold = rate_threshold
        self.stuff_window_s = stuff_window_s
        self.stuff_users = stuff_users
        self.stuff_subnet_users = stuff_subnet_users
        self._failed: dict[str, deque] = defaultdict(deque)   # ip -> [(ts, user)]
        self._success: dict[str, float] = {}                   # ip -> latest ts
        self._requests: dict[str, deque] = defaultdict(deque)  # ip -> [ts]
        self._rate_cooled: dict[str, float] = {}               # ip -> last rate candidate ts
        self._ip_max: dict[str, float] = {}                    # ip -> latest ts seen on that stream
        # Stuffing windows are intentionally longer than the burst window:
        # campaigns drag on for tens of minutes and a success among the
        # failures must not demote the campaign to "typo".
        self._stuff: dict[str, deque] = defaultdict(deque)        # ip -> [(ts, user)]
        self._subnet_fail: dict[str, deque] = defaultdict(deque)  # /24 -> [(ts, user, ip)]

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
            stuffing = self._stuffing_hit(ip, now, event.fields.get("user", ""),
                                          last_success)
            if stuffing:
                signals["credential_stuffing"] = stuffing
                reasons.append("credential_stuffing")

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
            parts = command.split()
            rationale = sudo_equivalent(parts[0] if parts else "", parts)
            if rationale:
                reasons.append("sudo_equivalent")
                signals["sudo_equivalent"] = rationale

        elif etype == "execve":
            command = event.fields.get("command", "")
            argv = event.fields.get("argv") or (command.split() if command else [])
            if command and SUSPICIOUS_EXEC_RE.search(command):
                reasons.append("suspicious_exec")
                signals["command"] = command
            rationale = sudo_equivalent(argv[0] if argv else "", argv)
            if rationale:
                reasons.append("sudo_equivalent")
                signals["sudo_equivalent"] = rationale
                signals["command"] = command or " ".join(argv)

        if not reasons:
            return None
        return Candidate(event=event, reasons=reasons, signals=signals)

    def _stuffing_hit(self, ip: str, now: float, user: str,
                      last_success: float) -> dict | None:
        """Credential-stuffing signatures for one ssh_failed event.

        Returns the stuffing signal dict when any signature fires, else None:

        * cardinality: ``stuff_users`` distinct usernames failed from this IP
          within the stuffing window (a typo involves one user, not four);
        * success amid failures: at least two distinct usernames failing from
          this IP *and* a successful login from it inside the window. The
          success is the attacker getting in, not evidence against the
          campaign, so it never demotes the pattern;
        * distributed stuffing: ``stuff_subnet_users`` usernames within the
          same /24 that each failed at least twice from at least two
          distinct source IPs (attackers rotating addresses to stay under
          per-IP thresholds). Repeat failures pinned to a single IP do not
          count: those are a per-IP brute force, already covered above.
        """
        dq = self._stuff[ip]
        dq.append((now, user))
        cutoff = now - self.stuff_window_s
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        stuff_users = {u for _, u in dq}
        stuff_success = bool(last_success and now - last_success <= self.stuff_window_s)

        subnet = ip.rsplit(".", 1)[0] if "." in ip else ip
        sdq = self._subnet_fail[subnet]
        sdq.append((now, user, ip))
        while sdq and sdq[0][0] < cutoff:
            sdq.popleft()
        subnet_users = {u for _, u, _ in sdq}
        # A username only counts toward the distributed signature when it
        # failed at least twice AND from at least two distinct source IPs:
        # repeat failures pinned to one IP are a per-IP brute force (the
        # per-IP signatures already cover that), not address rotation.
        cross_ip_users = {
            u for u in subnet_users
            if sum(1 for _, x, _ in sdq if x == u) >= 2
            and len({s for _, x, s in sdq if x == u}) >= 2
        }
        subnet_ips = {s for _, _, s in sdq}

        distributed = len(cross_ip_users) >= self.stuff_subnet_users
        if (
            len(stuff_users) >= self.stuff_users
            or (len(stuff_users) >= 2 and stuff_success)
            or distributed
        ):
            return {
                "distinct_users": len(stuff_users),
                "success_in_window": stuff_success,
                "subnet_cross_ip_users": len(cross_ip_users),
                "subnet_ips": len(subnet_ips),
            }
        return None