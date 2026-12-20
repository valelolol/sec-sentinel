# sec-sentinel

An AI security defender agent that ingests authentication, web server, and
audit logs, classifies suspicious events with a **local LLM**, and recommends
containment actions: block the source IP via nftables, kill the offending
process, or alert only. Everything runs against a local model endpoint; no log
data leaves your machine.

**Dry-run by default.** Actions are only ever executed with `--enforce` *and*
`SENTINEL_ALLOW_ENFORCE=1` set together, so a misconfigured replay can never
touch a real firewall.

Built with local LLMs (any OpenAI-compatible endpoint: llama.cpp, llama-swap,
vLLM, Ollama).

## Architecture

```mermaid
flowchart LR
    subgraph sources [Log sources]
        A[auth.log]
        B[nginx access log]
        C[auditd]
    end

    A --> P[Parsers<br/>normalize to Event]
    B --> P
    C --> P

    P --> D[Detector<br/>rolling windows + promotion rules]
    D -->|candidates| CL{Classifier}

    CL -->|primary| L[Local LLM<br/>OpenAI-compatible API]
    CL -->|baseline / on LLM error| F[Rule-based fallback]

    L --> DEC[Decision<br/>labeled: llm or fallback]
    F --> DEC

    DEC --> ACT[Action executor<br/>dry-run unless --enforce<br/>+ SENTINEL_ALLOW_ENFORCE=1]
    ACT --> N[nftables blacklist<br/>kill_process]

    DEC --> M[Metrics + report<br/>detection rate, FP rate, MTTR]
```

Design points worth calling out:

- **Every decision is labeled** with the classifier that made it (`llm`,
  `fallback`, or `fallback(llm-error)` when the model call failed). The
  evaluation scores each classifier separately, so the rule-based fallback
  can never silently inflate the LLM's numbers.
- **Context-aware classification.** Failed logins are judged together with
  what followed them: a failed password immediately followed by a successful
  login from the same IP is a typo, not a brute force.
- **Strict scoring.** A malicious event that the detector never promotes
  counts as a miss, and a benign event that is never promoted counts as a
  true negative. Rates cannot be flattered by quiet detectors.

## Quick start

Requires Python 3.11+ and (for the lab) Docker.

```sh
git clone <this repo> && cd sec-sentinel
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"

cp .env.example .env
# edit .env: point SENTINEL_LLM_URL at your local model endpoint
```

`.env.example` contains placeholders only:

```ini
SENTINEL_LLM_URL=http://YOUR_LLM_HOST:8090/v1
SENTINEL_LLM_MODEL=your-local-model
SENTINEL_LLM_TIMEOUT=30
```

## Usage

Replay a labeled corpus and produce a metrics report (dry-run):

```sh
sentinel replay --samples samples --classifier llm --report report.md --json report.json
```

Real output from the committed corpus (`samples/`), fallback classifier:

```text
replayed 128 events from samples; 38 candidates judged in 0.00s (classifier: fallback, dry-run)
detection rate: 84.0%  false positives: 0  FP rate: 0.0%
```

Tail a live log file (e.g. copied out of the lab container):

```sh
sentinel tail authlog --file ./captured-auth.log --follow --classifier llm
```

Run the test suite:

```sh
.venv/bin/pytest -q
```

## Attack-replay lab

`lab/` contains a Docker compose lab that produces real attack traffic:
an SSH brute force from a separate container, path-traversal requests, and a
simulated post-exploitation sudo event, all landing in the target's
`auth.log` and nginx access log. See [lab/README.md](lab/README.md) for setup
and safety notes. The lab is intentionally vulnerable and runs on an isolated
internal network with no published ports.

## Evaluation

Three corpora, each labeled before any model sees it (manifest labels for
the synthetic sets; documented semantic rules for the external slice):

| Set | Origin | Events | Malicious | Benign |
|---|---|---|---|---|
| `samples/` | `scripts/generate_samples.py` (deterministic) | 128 | 25 | 103 |
| `samples_holdout/` (v1) | `scripts/generate_holdout.py` (deterministic) | 127 | 29 | 98 |
| `samples_holdout_v2/` | `scripts/generate_holdout_v2.py` (seed 20261221) | 121 | 30 | 91 |
| `samples_external/` | SecRepo auth.log slice, CC BY 4.0 | 139 | 139 | 0 (detection-only) |

- `samples/`: SSH brute force (two bursts, two attacker IPs), path
  traversal, sudo abuse; tricky benign activity on purpose: legitimate
  admin sudo, failed-then-successful typo pairs, high-volume crawler
  traffic. All IPs are documentation-range (TEST-NET), never real hosts.
- `samples_holdout/` (v1): harder variants — slow brute force spread over
  hours, encoded traversal (`%252e`, `%70`, `%5c`), sudo via a renamed
  binary, credential stuffing with successful logins, plus harder benign
  noise (monitoring scrapes, Googlebot, API clients). Run once at v0.1.0;
  its misses then drove the round-2 fixes, so it now counts as a
  seen/tuned set (see below).
- `samples_holdout_v2/`: the clean holdout for the round-2 fixes. New
  generator seed, new variants: double-encoded slashes and backslashes,
  mixed-case encoded dots, full-hex targets, an overlong UTF-8 variant
  (expected miss), a different renamed binary (`/var/tmp/.cache/dbsvc`),
  and stuffing distributed across three source IPs (address rotation).
  Run once after the fixes were final.
- `samples_external/`: one 11-minute window of a real 2014 server log —
  a single-IP SSH enumeration burst. Detection-only: the window has no
  successful logins, so FPR is n/a there. Provenance, license, and
  labeling rules: [samples_external/README.md](samples_external/README.md).

Regenerate and re-score:

```sh
python scripts/generate_samples.py       # rewrites samples/
python scripts/generate_holdout.py       # rewrites samples_holdout/
python scripts/generate_holdout_v2.py    # rewrites samples_holdout_v2/
python scripts/prepare_external.py       # re-slices samples_external/ (downloads the dataset once)
python scripts/run_eval.py --corpus samples samples_holdout samples_external
python scripts/run_eval.py --corpus samples_holdout_v2
python scripts/run_eval.py --skip-llm    # fallback baseline only
```

`run_eval.py` replays each corpus through the rule-based fallback and the
configured local model (separate passes; every decision labeled with the
classifier that made it), scores both against the labels with strict rules
(an unpromoted malicious event counts as a miss), and writes a
side-by-side report with explicit miss lists to
[docs/results.md](docs/results.md) plus per-event detail in
`docs/results.json`. Methodology, labeling rules, and the one-shot
discipline statement: [docs/eval-notes.md](docs/eval-notes.md).

## What the eval taught us

The eval loop caught three real problems that unit tests alone would not
have, and each one changed how the pipeline works.

**The timestamp bug.** The first `samples` run exposed a detector bug:
rolling-window state was keyed to a single global high-water timestamp,
so files ingested out of order (a log arriving later but containing older
events) had those events pruned before they could be promoted. The fix
was a per-IP high-water mark. Lesson: window state belongs to the stream
it describes, not to a global clock.

**The leakage fix.** A leakage audit checked every IP, username, path,
and command in the corpora against the classifier prompt and the
detector regexes. The prompt's sudo examples named commands that literally
appeared in `samples`, which invited memorization instead of reasoning;
they were rewritten as categories (package managers, service managers,
file editors, ...). Lesson: the prompt is part of the eval surface, and
examples that leak corpus content inflate scores while hiding real
capability.

**The holdout drop and what changed.** `samples` scored 100% detection
with the LLM classifier; the first `samples_holdout` run dropped to
48.3% with zero false positives. The drop was not noise, it named three
concrete gaps:

1. Encoded traversal (`%252e`, double encoding, backslash variants) never
   matched, because the detector compared raw paths. It now URL-decodes
   iteratively (up to three rounds, backslashes normalized) before
   matching.
2. A renamed sudo binary was invisible: the rule matched on the name
   `sudo`. The detector now flags execution of a path-qualified binary
   outside system directories carrying sudo-style flags, regardless of
   name. The first version of that check over-matched routine admin
   commands (`journalctl -u` and friends); the correction was to require
   path qualification, so only binaries outside the system directories
   are candidates.
3. Credential stuffing read as typos: fail-fail-success from one IP looks
   like a user mistyping a password. The detector now tracks distinct
   username cardinality per IP and per /24 within the window (including
   the distributed version, where usernames rotate across several IPs),
   and the classifier prompt was rewritten so "many usernames, then a
   success" is treated as possible stuffing; the typo reading is now
   scoped to a single user.

After those fixes, `samples_holdout` v1 counts as a seen/tuned set: its
misses are exactly what the fixes target, so its scores are historical
context, not an unbiased estimate. `samples_holdout_v2` (new seed, new
variants) is the clean holdout: run once, scored once, reported honestly
including misses. Two variants remain expected misses by design, the slow
brute-force drip (each attempt isolated inside every detector window) and
an overlong UTF-8 traversal (best-effort decoding cannot recover invalid
byte sequences); they measure the limits of the current windows and
decoder, not regressions.

## Project layout

```text
src/sentinel/
  parsers/      auth.log, nginx combined, auditd line parsers
  events.py     normalized Event type + ground-truth label fields
  detect.py     rolling-window detector, candidate promotion rules
  classifier.py LLM classifier + rule-based fallback, labeled decisions
  actions.py    dry-run-gated executor (nftables block, kill_process)
  pipeline.py   ingest -> detect -> classify -> act wiring
  metrics.py    confusion matrix, rates, MTTR, per-classifier split
  report.py     markdown report rendering
  replay.py     manifest-labeled corpus loader
  cli.py        sentinel replay / sentinel tail
samples/          deterministic eval corpus + manifest.json
samples_holdout/  v1 held-out corpus (pre-fix; seen and tuned against)
samples_holdout_v2/ clean holdout corpus (round-2 fixes, run once)
samples_external/ public-dataset slice (SecRepo, CC BY 4.0) + provenance README
scripts/          generate_samples.py, generate_holdout.py, generate_holdout_v2.py,
                  prepare_external.py, run_eval.py
lab/              docker attack-replay lab (see lab/README.md)
tests/            pytest suite (parsers, detector, classifiers, metrics, CLI)
docs/results.md   committed evaluation report
docs/eval-notes.md methodology, labeling rules, one-shot discipline
```

## Limitations

- **Holdout v2 is not fully independent.** It was generated by the same
  agent that wrote the v0.2.0 fixes, so its variants share that agent's
  assumptions. A blind test with attacks from real tooling is planned.
- **Small corpora, one model.** Two synthetic corpora and one 11-minute
  slice of a real 2014 log. The external slice is a single-IP burst (its
  candidates are correlated) and contains no successful logins, so it
  measures detection only. The numbers reflect one local model and a
  not-adversarially-hardened prompt; they demonstrate the pipeline end to
  end, not a benchmark against production SOC traffic.
- **Replay MTTR is pipeline latency.** In replay mode "MTTR" measures
  ingest-to-decision time inside the process, not human or fleet response
  time.
- **Classifier quality depends on the model.** The LLM verdicts reflect one
  specific local model and prompt. The prompt is not adversarially hardened:
  log content is untrusted input, and a determined attacker could craft log
  lines that manipulate a naive classifier (prompt injection). Confidence
  values are self-reported by the model.
- **The fallback is deliberately simple.** Fixed thresholds and pattern rules,
  meant as a baseline and an availability fallback, not a tuned production
  detection engine.
- **Enforcement is single-host and Linux-only.** Blocks are nftables set
  additions on the local machine; `kill_process` is a plain signal with no
  process-tree or container-aware handling. There is no persistence: the
  detector window and the blocklist do not survive a restart, and there is no
  clustering or multi-host coordination.
- **Lab scope.** The Docker lab covers auth.log and nginx traffic; auditd
  inside containers needs host kernel audit support, so the auditd path is
  exercised by the corpus instead.
- **Parser coverage.** The parsers handle common Debian auth.log, nginx
  combined-format, and auditd EXECVE/SYSCALL lines. Exotic formats need new
  parsers.

## Leak guards

This repo refuses commits that contain secrets or private network info:

- `.githooks/pre-commit` (enabled via `git config core.hooksPath .githooks`)
  runs **gitleaks** over staged content (config: `.gitleaks.toml`, default
  rules plus a custom rule for RFC1918 / CGNAT / Tailscale IPs) and blocks any
  staged `.env` file (`.env.example` / `.env.sample` / `.env.template` are
  allowlisted).
- `.gitignore` excludes `.env`, keys, and credential files.

If gitleaks is not on PATH the hook fails closed. Install to `~/.local/bin/gitleaks`.

## License

MIT. See [LICENSE](LICENSE).