#!/usr/bin/env python3
"""Prepare the external evaluation slice from a public log dataset.

Source: SecRepo "auth.log" (a real Ubuntu server's authentication log from
2014, dominated by SSH scanning activity).

  * URL:      https://www.secrepo.com/auth.log/auth.log.gz
  * License:  CC BY 4.0 (attribution required; see samples_external/README.md)

The script downloads the dataset once (cached in ``data/``, gitignored),
extracts one contiguous attack window, and writes ``samples_external/``:

  auth.log        the window's lines, byte-identical to the source
  manifest.json   labels for the unambiguous attack lines (see below)
  README.md       provenance, license, window, and labeling rules

Labeling rules (semantic, applied before any model ever sees the data):

  malicious  a line of the form ``sshd[<pid>]: Invalid user <name> from <ip>``
             (attack family: ssh_bruteforce). These are authentication
             attempts against accounts that do not exist on the host, from
             a single external IP cycling a username list -- scan activity,
             not typos.

  unlabeled  everything else (preauth disconnect noise, companion
             ``input_userauth_request`` lines, CRON entries). Companion and
             noise lines are deliberately not parsed by the authlog parser,
             so they cannot be double-counted.

The slice contains no successful logins, so it measures detection (recall)
only; false-positive rate is not measurable on this set and is reported as
n/a. The window is one sustained burst from one IP, so candidate decisions
are correlated -- noted in the results write-up.

Usage:
    .venv/bin/python scripts/prepare_external.py
"""

from __future__ import annotations

import gzip
import json
import re
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DATA_DIR = REPO / "data"
OUT_DIR = REPO / "samples_external"

SOURCE_URL = "https://www.secrepo.com/auth.log/auth.log.gz"
LICENSE = "CC BY 4.0"
# Contiguous window inside the source log (syslog header has no year).
WINDOW_RE = re.compile(r"^Dec\s+1 08:(?:3[0-9]|40):")
# Malicious: bare "Invalid user <name> from <ip>" enumeration attempts.
MALICIOUS_RE = re.compile(r"sshd\[\d+\]: Invalid user \S+ from \d")


def download() -> Path:
    DATA_DIR.mkdir(exist_ok=True)
    cache = DATA_DIR / "auth.log.gz"
    if cache.exists() and cache.stat().st_size > 0:
        print(f"using cached dataset: {cache}")
        return cache
    print(f"downloading {SOURCE_URL} ...")
    # Custom UA: some CDNs reject the default urllib agent.
    req = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "sec-sentinel-eval-prep/0.1"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(cache, "wb") as fh:
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            fh.write(chunk)
    print(f"saved {cache.stat().st_size} bytes -> {cache}")
    return cache


def main() -> int:
    gz = download()
    with gzip.open(gz, "rt", errors="replace") as fh:
        lines = [ln.rstrip("\n") for ln in fh if WINDOW_RE.match(ln)]

    if not lines:
        print("ERROR: window matched zero lines; dataset layout changed?", file=sys.stderr)
        return 1

    labels: dict[str, dict] = {}
    n_mal = 0
    for i, ln in enumerate(lines, start=1):
        if MALICIOUS_RE.search(ln):
            labels[str(i)] = {"label": "malicious", "attack": "ssh_bruteforce"}
            n_mal += 1

    OUT_DIR.mkdir(exist_ok=True)
    (OUT_DIR / "auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = {
        "files": [
            {
                "path": "auth.log",
                "source": "authlog",
                "labels": labels,
            }
        ],
        "note": (
            "External slice: SecRepo auth.log (CC BY 4.0), window Dec 1 "
            "08:30:00-08:40:59, byte-identical lines. Labels mark bare "
            "'Invalid user X from IP' enumeration attempts as malicious "
            "(ssh_bruteforce); all other lines are unlabeled noise. No "
            "successful logins in the window: detection-only slice, FPR "
            "n/a. See samples_external/README.md for full provenance."
        ),
    }
    (OUT_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(f"wrote {len(lines)} lines ({n_mal} malicious / {len(lines) - n_mal} unlabeled noise)")
    print(f"manifest: {len(labels)} labeled lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())