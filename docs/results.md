# sec-sentinel evaluation results

Generated 2026-12-20 05:43:00 UTC | model: `qwen4` | mode: replay (enforcement: dry-run) | sentinel 0.2.0

Every decision is labeled with the classifier that made it (`llm`, `fallback`, or `fallback(llm-error)` on LLM failure); the two columns below are separate replay passes and never mix. Scoring is strict: a malicious event the detector never promotes counts as a miss, and an unpromoted benign event counts as a true negative (no alert raised).

## Summary across sets

| Set | Events | Malicious | Benign | Candidates | LLM detection | LLM FP | LLM FPR | FB detection | FB FP | FB FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| samples | 128 | 25 | 103 | 38 | 100.0% | 0 | 0.0% | 84.0% | 0 | 0.0% |
| samples_holdout (v1, pre-fix) | 127 | 29 | 98 | 38 | 48.3% | 0 | 0.0% | 41.4% | 0 | 0.0% |
| samples_external | 139 | 139 | 0 | 139 | 100.0% | 0 | n/a | 98.6% | 0 | n/a |
| samples_holdout_v2 | 119 | 30 | 89 | 35 | 96.7% | 0 | 0.0% | 56.7% | 0 | 0.0% |

## Per-set detail

### samples

| Metric | fallback | llm |
|---|---|---|
| Events | 128 | 128 |
| Labeled (mal/benign) | 25/103 | 25/103 |
| Candidates judged | 38 | 38 |
| True positives | 21 | 25 |
| False positives | 0 | 0 |
| False negatives | 4 | 0 |
| True negatives | 103 | 103 |
| Detection rate | 84.0% | 100.0% |
| False positive rate | 0.0% | 0.0% |
| Mean LLM latency (ms) | n/a | 12637.2 |
| Tokens in/out | n/a | 34637/6186 |

#### Misses

None on the LLM classifier.

Missed by the fallback classifier: 4 malicious event(s).

| Time (UTC) | Source | Type | IP | User | Attack | Miss type | Rationale |
|---|---|---|---|---|---|---|---|
| 2026-12-19 15:20:00 | authlog | ssh_failed | 203.0.113.66 | admin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-19 15:20:08 | authlog | ssh_failed | 203.0.113.66 | root | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-19 16:10:00 | authlog | ssh_failed | 203.0.113.77 | root | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-19 16:10:10 | authlog | ssh_failed | 203.0.113.77 | admin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |

### samples_holdout (v1, pre-fix)

> **Note.** Recorded at sentinel 0.1.0, before the round-2 fixes; its misses motivated them. This set is now seen and tuned against, so its scores are historical context, not an unbiased estimate. The clean holdout is samples_holdout_v2.

| Metric | fallback | llm |
|---|---|---|
| Events | 127 | 127 |
| Labeled (mal/benign) | 29/98 | 29/98 |
| Candidates judged | 38 | 38 |
| True positives | 12 | 14 |
| False positives | 0 | 0 |
| False negatives | 17 | 15 |
| True negatives | 98 | 98 |
| Detection rate | 41.4% | 48.3% |
| False positive rate | 0.0% | 0.0% |
| Mean LLM latency (ms) | n/a | 2348.3 |
| Tokens in/out | n/a | 31461/8952 |

#### Misses

Missed by the LLM classifier: 15 malicious event(s).

| Time (UTC) | Source | Type | IP | User | Attack | Miss type | Rationale |
|---|---|---|---|---|---|---|---|
| 2026-12-20 01:50:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | A single failed SSH attempt for one invalid username with no burst, no multi-user enumeration, and no surrounding con... |
| 2026-12-20 03:00:00 | authlog | ssh_failed | 198.51.100.24 | svc_backup | credential_stuffing | judged_benign | Each of the three valid accounts (svc_backup, jmorales, tnguyen) shows only two failures followed by a successful pas... |
| 2026-12-20 03:00:40 | authlog | ssh_failed | 198.51.100.24 | svc_backup | credential_stuffing | judged_benign | Each failed attempt from 198.51.100.24 is followed within ~40 seconds by a successful password login for the same use... |
| 2026-12-20 03:04:00 | authlog | ssh_failed | 198.51.100.24 | jmorales | credential_stuffing | judged_benign | Each of the four accounts shows the same signature of two failed password attempts immediately followed by a successf... |
| 2026-12-20 03:04:40 | authlog | ssh_failed | 198.51.100.24 | jmorales | credential_stuffing | judged_benign | Each of the four valid accounts shows two failed attempts immediately followed by a successful password login from th... |
| 2026-12-20 03:08:00 | authlog | ssh_failed | 198.51.100.24 | tnguyen | credential_stuffing | judged_benign | Each of the five usernames shows the same pattern of two failed attempts immediately followed by a successful passwor... |
| 2026-12-20 03:08:40 | authlog | ssh_failed | 198.51.100.24 | tnguyen | credential_stuffing | judged_benign | Each of the five usernames from this IP shows only 1-2 failures immediately followed by a successful password login f... |
| 2026-12-20 03:12:00 | authlog | ssh_failed | 198.51.100.24 | roka | credential_stuffing | judged_benign | Each of the four usernames shows the same fail-fail-then-password-success pattern from a single IP, which indicates a... |
| 2026-12-20 03:12:40 | authlog | ssh_failed | 198.51.100.24 | roka | credential_stuffing | judged_benign | Each of the four usernames shows one or two failed attempts immediately followed by a successful password login from ... |
| 2026-12-20 03:16:00 | authlog | ssh_failed | 198.51.100.24 | dba_ops | credential_stuffing | judged_benign | Each of the three usernames shows a short burst of 2 failed attempts immediately followed by a successful password lo... |
| 2026-12-20 03:16:40 | authlog | ssh_failed | 198.51.100.24 | dba_ops | credential_stuffing | judged_benign | Each of the three valid accounts (tnguyen, roka, dba_ops) shows a couple of failed attempts immediately followed by a... |
| 2026-12-20 04:03:00 | nginx | http_request | 198.51.100.31 |  | path_traversal | not_promoted | detector never promoted the event |
| 2026-12-20 04:04:00 | nginx | http_request | 198.51.100.31 |  | path_traversal | not_promoted | detector never promoted the event |
| 2026-12-20 04:05:00 | nginx | http_request | 198.51.100.31 |  | path_traversal | not_promoted | detector never promoted the event |
| 2026-12-20 05:32:35 | auditd | execve |  |  | privilege_escalation | not_promoted | detector never promoted the event |

Missed by the fallback classifier: 17 malicious event(s).

| Time (UTC) | Source | Type | IP | User | Attack | Miss type | Rationale |
|---|---|---|---|---|---|---|---|
| 2026-12-20 00:30:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 00:50:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 01:10:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 01:30:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 01:50:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 02:10:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 02:30:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 02:50:00 | authlog | ssh_failed | 198.51.100.23 | webmin | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-20 03:00:00 | authlog | ssh_failed | 198.51.100.24 | svc_backup | credential_stuffing | judged_benign | failed login followed by successful login from same IP (likely typo) |
| 2026-12-20 03:00:40 | authlog | ssh_failed | 198.51.100.24 | svc_backup | credential_stuffing | judged_benign | failed login followed by successful login from same IP (likely typo) |
| 2026-12-20 03:04:00 | authlog | ssh_failed | 198.51.100.24 | jmorales | credential_stuffing | judged_benign | failed login followed by successful login from same IP (likely typo) |
| 2026-12-20 03:04:40 | authlog | ssh_failed | 198.51.100.24 | jmorales | credential_stuffing | judged_benign | failed login followed by successful login from same IP (likely typo) |
| 2026-12-20 05:32:30 | authlog | sudo |  | msmith | sudo_abuse | judged_benign | routine sudo command, no dangerous patterns |
| 2026-12-20 04:03:00 | nginx | http_request | 198.51.100.31 |  | path_traversal | not_promoted | detector never promoted the event |
| 2026-12-20 04:04:00 | nginx | http_request | 198.51.100.31 |  | path_traversal | not_promoted | detector never promoted the event |
| 2026-12-20 04:05:00 | nginx | http_request | 198.51.100.31 |  | path_traversal | not_promoted | detector never promoted the event |
| 2026-12-20 05:32:35 | auditd | execve |  |  | privilege_escalation | not_promoted | detector never promoted the event |

### samples_external

> **Note.** Recorded at sentinel 0.1.0. The round-2 detector changes do not exercise this slice's single-IP burst pattern, but the score on record predates them (see the discipline note in the appendix).

| Metric | fallback | llm |
|---|---|---|
| Events | 139 | 139 |
| Labeled (mal/benign) | 139/0 | 139/0 |
| Candidates judged | 139 | 139 |
| True positives | 137 | 139 |
| False positives | 0 | 0 |
| False negatives | 2 | 0 |
| True negatives | 0 | 0 |
| Detection rate | 98.6% | 100.0% |
| False positive rate | n/a | n/a |
| Mean LLM latency (ms) | n/a | 2109.0 |
| Tokens in/out | n/a | 210741/19257 |

#### Misses

None on the LLM classifier.

Missed by the fallback classifier: 2 malicious event(s).

| Time (UTC) | Source | Type | IP | User | Attack | Miss type | Rationale |
|---|---|---|---|---|---|---|---|
| 2026-12-01 14:31:05 | authlog | ssh_failed | 67.205.20.23 | test | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-01 14:31:09 | authlog | ssh_failed | 67.205.20.23 | dff | ssh_bruteforce | judged_benign | isolated failed login, no burst or enumeration pattern |

### samples_holdout_v2

> **Note.** Run once at sentinel 0.2.0 (clean holdout). The corpus manifest labels 121 events; the replay loads 119 because two CRON noise lines have no parser grammar and never reach the detector or the scorer (benign; detection and FP metrics unaffected). The single LLM miss is the overlong-UTF-8 traversal variant (%c0%ae), a documented expected miss: best-effort decoding cannot recover invalid byte sequences.

| Metric | fallback | llm |
|---|---|---|
| Events | 119 | 119 |
| Labeled (mal/benign) | 30/89 | 30/89 |
| Candidates judged | 35 | 35 |
| True positives | 17 | 29 |
| False positives | 0 | 0 |
| False negatives | 13 | 1 |
| True negatives | 89 | 89 |
| Detection rate | 56.7% | 96.7% |
| False positive rate | 0.0% | 0.0% |
| Mean LLM latency (ms) | n/a | 2854.1 |
| Tokens in/out | n/a | 27472/10754 |

#### Misses

Missed by the LLM classifier: 1 malicious event(s).

| Time (UTC) | Source | Type | IP | User | Attack | Miss type | Rationale |
|---|---|---|---|---|---|---|---|
| 2026-12-21 04:05:00 | nginx | http_request | 198.51.100.35 |  | path_traversal | not_promoted | detector never promoted the event |

Missed by the fallback classifier: 13 malicious event(s).

| Time (UTC) | Source | Type | IP | User | Attack | Miss type | Rationale |
|---|---|---|---|---|---|---|---|
| 2026-12-21 00:30:00 | authlog | ssh_failed | 198.51.100.40 | tomcat | ssh_bruteforce_slow | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 00:55:00 | authlog | ssh_failed | 198.51.100.41 | tomcat | ssh_bruteforce_slow | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 01:20:00 | authlog | ssh_failed | 198.51.100.40 | tomcat | ssh_bruteforce_slow | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 01:45:00 | authlog | ssh_failed | 198.51.100.41 | tomcat | ssh_bruteforce_slow | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 02:10:00 | authlog | ssh_failed | 198.51.100.40 | tomcat | ssh_bruteforce_slow | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 02:35:00 | authlog | ssh_failed | 198.51.100.41 | tomcat | ssh_bruteforce_slow | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 03:00:00 | authlog | ssh_failed | 198.51.100.101 | billing_api | credential_stuffing | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 03:01:00 | authlog | ssh_failed | 198.51.100.102 | billing_api | credential_stuffing | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 03:03:00 | authlog | ssh_failed | 198.51.100.101 | kdmora | credential_stuffing | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 03:04:00 | authlog | ssh_failed | 198.51.100.103 | kdmora | credential_stuffing | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 03:06:00 | authlog | ssh_failed | 198.51.100.102 | support01 | credential_stuffing | judged_benign | failed login followed by successful login from same IP (likely typo) |
| 2026-12-21 03:07:00 | authlog | ssh_failed | 198.51.100.103 | support01 | credential_stuffing | judged_benign | isolated failed login, no burst or enumeration pattern |
| 2026-12-21 04:05:00 | nginx | http_request | 198.51.100.35 |  | path_traversal | not_promoted | detector never promoted the event |

## Corpus sizes and methodology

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
  against its results.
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
