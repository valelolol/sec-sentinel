"""Normalized security event model shared by every parser.

Parsers turn raw log lines into :class:`Event` objects. Ground-truth labels
(``label`` / ``attack``) are attached only by the evaluation harness from
``samples/manifest.json``; parsers never set them.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field


@dataclass
class Event:
    """One normalized log event.

    Attributes:
        source: which parser produced it (``authlog`` | ``nginx`` | ``auditd``).
        timestamp: epoch seconds of the event as recorded in the log.
        event_type: normalized type, e.g. ``ssh_failed``, ``ssh_success``,
            ``http_request``, ``sudo``, ``execve``, ``exec``.
        raw: the original log line.
        fields: parser-specific details (source_ip, user, path, status, ...).
        ingest_ts: wall-clock time the pipeline ingested the event. Used for
            MTTR (time from ingestion to action recommendation).
        label: ground truth for evaluation only: ``malicious`` or ``benign``.
        attack: ground-truth attack family for malicious events
            (``ssh_bruteforce`` | ``path_traversal`` | ``sudo_abuse``).
    """

    source: str
    timestamp: float
    event_type: str
    raw: str
    fields: dict = field(default_factory=dict)
    ingest_ts: float = field(default_factory=time.time)
    label: str | None = None
    attack: str | None = None

    def describe(self) -> dict:
        """Compact dict used for prompts, decisions, and reports."""
        return {
            "source": self.source,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            **self.fields,
        }

    def to_prompt_json(self) -> str:
        return json.dumps(self.describe(), ensure_ascii=False, sort_keys=True)