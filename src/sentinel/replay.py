"""Corpus loading and replay execution.

A corpus is a directory containing ``manifest.json`` plus log files. The
manifest maps each file to a parser source and labels individual lines with
ground truth (1-based line numbers), so logs stay byte-identical to real log
files while evaluation still knows what is malicious::

    {
      "files": [
        {"path": "auth.log", "source": "authlog",
         "labels": {"3": {"label": "malicious", "attack": "ssh_bruteforce"}}}
      ]
    }
"""

from __future__ import annotations

import json
from pathlib import Path

from .events import Event
from .parsers import parse_line


class ManifestError(RuntimeError):
    """Raised when the corpus manifest is missing or malformed."""


def load_manifest(samples_dir: str | Path) -> dict:
    manifest_path = Path(samples_dir) / "manifest.json"
    if not manifest_path.is_file():
        raise ManifestError(f"no manifest.json in {samples_dir}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest.json is not valid JSON: {exc}") from exc
    if not isinstance(manifest.get("files"), list) or not manifest["files"]:
        raise ManifestError("manifest.json must contain a non-empty 'files' list")
    return manifest


def load_corpus(samples_dir: str | Path) -> list[Event]:
    """Parse every log file in the corpus, attaching ground-truth labels."""
    manifest = load_manifest(samples_dir)
    events: list[Event] = []
    for entry in manifest["files"]:
        path = Path(samples_dir) / entry["path"]
        source = entry.get("source", "")
        if not path.is_file():
            raise ManifestError(f"corpus file missing: {path}")
        if source not in ("authlog", "nginx", "auditd"):
            raise ManifestError(f"unknown source {source!r} for {entry['path']}")
        labels = entry.get("labels", {}) or {}
        with path.open(encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                event = parse_line(source, line.rstrip("\n"))
                if event is None:
                    continue  # unparseable line: skipped, labels stay aligned
                lab = labels.get(str(lineno))
                if lab:
                    event.label = lab.get("label")
                    event.attack = lab.get("attack")
                events.append(event)
    return events