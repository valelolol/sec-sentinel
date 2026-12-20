### Corpora

| Set | Origin | Events | Malicious | Benign | Benign:malicious |
|---|---|---|---|---|---|
| `samples` | `scripts/generate_samples.py` (deterministic) | 128 | 25 | 103 | 4.12x |
| `samples_holdout` (v1) | `scripts/generate_holdout.py` (deterministic) | 127 | 29 | 98 | 3.38x |
| `samples_holdout_v2` | `scripts/generate_holdout_v2.py` (seed 20261221) | 121 | 30 | 91 | 3.03x |
| `samples_external` | SecRepo auth.log slice, CC BY 4.0 (see `samples_external/README.md`) | see table above | 139 | 0 | detection-only |

All synthetic events use TEST-NET documentation IPs only. The external slice
is byte-identical lines from a real 2014 log; its attacker IPs are the
dataset's own public addresses.

### Labeling and scoring

Ground truth comes from each corpus's `manifest.json`. The external slice is
labeled by documented semantic rules applied before any model saw the data
(bare `Invalid user X from IP` enumeration attempts = malicious,
`ssh_bruteforce`; everything else unlabeled noise). Scoring is strict:
a malicious event the detector never promotes counts as a miss; an
unpromoted benign event counts as a true negative.

### Evaluation discipline

* `samples_holdout` (v1) was run **once**, at v0.1.0 (tag `v0.1.0`, commit
  `c76e255`). Its misses were then used to target the round-2 fixes (URL-
  decoded path matching, sudo-equivalent exec detection, credential-
  stuffing signatures, and the path-qualification correction they forced).
  v1 is therefore **seen and tuned against**: its scores are historical
  context, not an unbiased estimate.
* `samples_holdout_v2` is the clean holdout: a new generator seed and new
  variants (new encodings, a different renamed binary, stuffing
  distributed across three IPs). It is run **once**, after all round-2
  code was final. No prompt, detector regex, or threshold was tuned
  against its results. Corpus quirk: the manifest labels 121 events, but
  the replay loads 119 because two CRON noise lines have no parser
  grammar and never reach the detector or the scorer; they are benign,
  so detection and false-positive metrics are unaffected.
* `samples_external` was run once after all code was final, before the
  round-2 fixes. The round-2 detector changes (decoding, sudo-equivalent
  check, stuffing signatures) are path/authlog behaviors that the
  external slice's single-IP burst does not exercise, but its score on
  record predates them; re-running it would violate the same once-only
  discipline, so it is reported as-is with that caveat.
* Code changes made before the v1 run, and why:
  * per-IP high-water mark in the detector (bug found by the first
    `samples` run: a global max timestamp pruned out-of-order files);
  * the authlog parser learned the older bare `Invalid user X from IP`
    line shape so the external slice is ingestible. Verified behaviorally
    neutral for the other two corpora: neither contains that line shape,
    and the full test suite passes;
  * the classifier prompt's sudo examples were generalized from
    sample-specific commands to categories (leakage audit below).
* Leakage audit: every IP, username, path, and command appearing in the
  corpora was checked against the classifier prompt and the detector
  regexes. The prompt contained no corpus-specific identifiers; its sudo
  examples named commands that also appear in `samples`, so they were
  rewritten as categories. Detector regexes are standard WAF/SIEM patterns
  (`../`, `%2e%2e`, pipe-to-shell, base64 decode, netcat `-e`, ...) and
  were intentionally left unchanged.

### Known limitations

* `samples_external` is one sustained burst from a single IP: its 139
  candidates are correlated, and the window contains no successful logins,
  so it measures detection only (FPR n/a).
* Syslog timestamps carry no year; replay parses them with the current
  year, which preserves intra-year ordering but not calendar accuracy.
* Results reflect one model (`qwen4`) on a local endpoint; other models
  will score differently.
* Replay-mode MTTR measures pipeline latency (ingest to decision), not
  real-world response time.