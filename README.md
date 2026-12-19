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

The evaluation corpus in `samples/` is generated deterministically by
`scripts/generate_samples.py` (byte-identical on every run):

- 128 events: 25 malicious, 103 benign (**4.1x** benign-to-malicious ratio)
- attack families: SSH brute force (two bursts, two attacker IPs), path
  traversal, sudo abuse
- tricky benign activity included on purpose: legitimate admin sudo
  (`apt update`, `systemctl restart nginx`, ...), failed logins immediately
  followed by successful ones (typos), and high-volume crawler traffic
- all IPs are documentation-range (TEST-NET), never real hosts

Regenerate and re-score:

```sh
python scripts/generate_samples.py          # rewrites samples/
python scripts/run_eval.py                  # both classifiers -> docs/results.md
python scripts/run_eval.py --skip-llm       # fallback baseline only
```

`run_eval.py` runs the same corpus through the rule-based fallback and the
configured local model, scores both against the manifest labels, and writes
the side-by-side report to `docs/results.md` plus per-event latency and token
usage to `docs/results.json`. The committed results are in
[docs/results.md](docs/results.md).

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
samples/        deterministic eval corpus + manifest.json
scripts/        generate_samples.py, run_eval.py
lab/            docker attack-replay lab (see lab/README.md)
tests/          pytest suite (parsers, detector, classifiers, metrics, CLI)
docs/results.md committed evaluation report
```

## Limitations

- **Synthetic corpus.** The reported numbers come from a generated corpus,
  not production traffic. They demonstrate the pipeline end to end; they are
  not a benchmark against real SOC data and will not generalize as-is.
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