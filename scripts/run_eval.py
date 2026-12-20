#!/usr/bin/env python3
"""Run the sec-sentinel evaluation harness over one or more corpora.

For each corpus directory (a ``manifest.json`` plus log files, e.g.
``samples/`` or ``samples_holdout/``):

1. Load every event (labels come from the manifest, attached at load time).
2. Replay through the pipeline with the **rule-based fallback classifier**
   (no LLM) -> metrics.
3. Replay through the pipeline with the **real LLM classifier** (needs
   ``SENTINEL_LLM_URL``/``SENTINEL_LLM_MODEL`` in the environment or in a
   ``.env`` file) -> metrics. Every decision is labeled with the classifier
   that made it, so the two runs never mix.

Writes ``docs/results.md`` (side-by-side summary across all sets, per-set
detail, and an explicit miss list) and ``docs/results.json`` (full metrics +
every miss with rationale). Nothing here enforces anything: replay mode is
always dry-run.

Usage:
    .venv/bin/python scripts/run_eval.py --corpus samples samples_holdout samples_external
    .venv/bin/python scripts/run_eval.py --skip-llm   # fallback baseline only
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from sentinel import __version__  # noqa: E402
from sentinel.classifier import LLMClassifier, RuleClassifier  # noqa: E402
from sentinel.config import Config  # noqa: E402
from sentinel.detect import Detector  # noqa: E402
from sentinel.metrics import compute_metrics  # noqa: E402
from sentinel.pipeline import Pipeline  # noqa: E402
from sentinel.replay import load_corpus  # noqa: E402

NOTES_PATH = REPO / "docs" / "eval-notes.md"
MISS_LIST_CAP = 30  # per run per set in markdown; JSON always has the full list


def _pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def _ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _progress(label: str, n: int, total: int, t0: float) -> None:
    if total and (n % 50 == 0 or n == total):
        el = time.monotonic() - t0
        print(f"  [{label}] {n}/{total} judged ({el:.0f}s)", flush=True)


def run_set(samples_dir: Path, use_llm: bool, cfg: Config) -> dict:
    """Replay one corpus under both classifiers; return results bundle."""
    events = load_corpus(samples_dir)
    n_mal = sum(1 for e in events if e.label == "malicious")
    n_ben = sum(1 for e in events if e.label == "benign")
    print(f"corpus {samples_dir.name}: {len(events)} events "
          f"({n_mal} malicious, {n_ben} benign, {len(events) - n_mal - n_ben} unlabeled)")

    bundle: dict = {
        "dir": samples_dir.name,
        "events_total": len(events),
        "labeled": n_mal + n_ben,
        "malicious": n_mal,
        "benign": n_ben,
        "runs": {},
        "misses": {},
    }

    # --- fallback classifier (always) ---
    detector = Detector()
    pipeline = Pipeline(detector=detector, classifier=RuleClassifier())
    t0 = time.monotonic()
    for i, ev in enumerate(events, 1):
        pipeline.ingest(ev)
        if i % 200 == 0:
            _progress("fallback", i, len(events), t0)
    pipeline.flush()
    bundle["runs"]["fallback"] = compute_metrics(events, pipeline.decisions).to_dict()
    bundle["misses"]["fallback"] = _misses(events, pipeline.decisions)
    m = bundle["runs"]["fallback"]
    print(f"  fallback: detection={_pct(m['detection_rate'])} fp={m['fp']} "
          f"fn={m['fn']} in {time.monotonic() - t0:.1f}s")

    # --- LLM classifier (optional) ---
    if use_llm:
        detector = Detector()
        llm = LLMClassifier(cfg.llm_url, cfg.llm_model, cfg.llm_timeout)
        pipeline = Pipeline(detector=detector, classifier=llm)
        t0 = time.monotonic()
        for i, ev in enumerate(events, 1):
            pipeline.ingest(ev)
            _progress("llm", i, len(events), t0)
        pipeline.flush()
        bundle["runs"]["llm"] = compute_metrics(events, pipeline.decisions).to_dict()
        bundle["misses"]["llm"] = _misses(events, pipeline.decisions)
        m = bundle["runs"]["llm"]
        print(f"  llm: detection={_pct(m['detection_rate'])} fp={m['fp']} fn={m['fn']} "
              f"latency_ms={m['mean_latency_ms'] and round(m['mean_latency_ms'], 1)} "
              f"in {time.monotonic() - t0:.1f}s")

    return bundle


def _misses(events, decisions) -> list[dict]:
    """Every malicious event the run failed to flag, with why."""
    by_event = {id(d.event): d for d in decisions}
    out = []
    for ev in events:
        if ev.label != "malicious":
            continue
        d = by_event.get(id(ev))
        if d is None:
            miss_type = "not_promoted"
            rationale = "detector never promoted the event"
        elif d.suspicious:
            continue
        else:
            miss_type = "judged_benign"
            rationale = d.rationale
        out.append({
            "timestamp": _ts(ev.timestamp),
            "source": ev.source,
            "event_type": ev.event_type,
            "source_ip": ev.fields.get("source_ip", ""),
            "user": ev.fields.get("user", ""),
            "attack": ev.attack or "",
            "miss_type": miss_type,
            "rationale": rationale,
        })
    return out


def _set_table(m_fb: dict, m_llm: dict | None) -> str:
    rows = [
        ("Events", m_fb["events_total"], m_llm and m_llm["events_total"]),
        ("Labeled (mal/benign)",
         f"{m_fb['malicious_events']}/{m_fb['benign_events']}",
         m_llm and f"{m_llm['malicious_events']}/{m_llm['benign_events']}"),
        ("Candidates judged", m_fb["decisions"], m_llm and m_llm["decisions"]),
        ("True positives", m_fb["tp"], m_llm and m_llm["tp"]),
        ("False positives", m_fb["fp"], m_llm and m_llm["fp"]),
        ("False negatives", m_fb["fn"], m_llm and m_llm["fn"]),
        ("True negatives", m_fb["tn"], m_llm and m_llm["tn"]),
        ("Detection rate", _pct(m_fb["detection_rate"]), m_llm and _pct(m_llm["detection_rate"])),
        ("False positive rate", _pct(m_fb["false_positive_rate"]),
         m_llm and _pct(m_llm["false_positive_rate"])),
        ("Mean LLM latency (ms)", "n/a",
         m_llm and (round(m_llm["mean_latency_ms"], 1) if m_llm["mean_latency_ms"] else "n/a")),
        ("Tokens in/out", "n/a", m_llm and f"{m_llm['tokens_in']}/{m_llm['tokens_out']}"),
    ]
    lines = ["| Metric | fallback | llm |", "|---|---|---|"]
    for name, a, b in rows:
        lines.append(f"| {name} | {a} | {b if b is not None else 'n/a'} |")
    return "\n".join(lines)


def _miss_section(name: str, misses: list[dict]) -> str:
    if not misses:
        return f"None on {name}.\n"
    lines = [f"Missed by {name}: {len(misses)} malicious event(s).", ""]
    shown = misses[:MISS_LIST_CAP]
    lines.append("| Time (UTC) | Source | Type | IP | User | Attack | Miss type | Rationale |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for miss in shown:
        rat = miss["rationale"].replace("|", "\\|")
        if len(rat) > 120:
            rat = rat[:117] + "..."
        lines.append(
            f"| {miss['timestamp']} | {miss['source']} | {miss['event_type']} "
            f"| {miss['source_ip']} | {miss['user']} | {miss['attack']} "
            f"| {miss['miss_type']} | {rat} |"
        )
    if len(misses) > MISS_LIST_CAP:
        kinds: dict[str, int] = {}
        for miss in misses[MISS_LIST_CAP:]:
            key = f"{miss['miss_type']} / {miss['attack'] or miss['event_type']}"
            kinds[key] = kinds.get(key, 0) + 1
        rest = ", ".join(f"{v}x {k}" for k, v in sorted(kinds.items()))
        lines.append(f"| ... | | | | | | | {len(misses) - MISS_LIST_CAP} more: {rest} (full list in results.json) |")
    return "\n".join(lines) + "\n"


def render_markdown(payload: dict) -> str:
    meta = payload["meta"]
    corpora = payload["corpora"]
    names = list(corpora)
    lines = [
        "# sec-sentinel evaluation results",
        "",
        f"Generated {meta['generated']} | model: `{meta['model']}` | "
        f"mode: {meta['mode']} (enforcement: {meta['enforcement']}) | "
        f"sentinel {meta['sentinel_version']}",
        "",
        "Every decision is labeled with the classifier that made it "
        "(`llm`, `fallback`, or `fallback(llm-error)` on LLM failure); the two "
        "columns below are separate replay passes and never mix. Scoring is "
        "strict: a malicious event the detector never promotes counts as a miss, "
        "and an unpromoted benign event counts as a true negative (no alert "
        "raised).",
        "",
        "## Summary across sets",
        "",
        "| Set | Events | Malicious | Benign | Candidates | LLM detection | LLM FP | LLM FPR | FB detection | FB FP | FB FPR |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name in names:
        c = corpora[name]
        fb = c["runs"]["fallback"]
        llm = c["runs"].get("llm")
        lines.append(
            f"| {c.get('label', name)} | {c['events_total']} | {c['malicious']} | {c['benign']} "
            f"| {fb['decisions']} "
            f"| {_pct(llm['detection_rate']) if llm else 'n/a'} "
            f"| {llm['fp'] if llm else 'n/a'} "
            f"| {_pct(llm['false_positive_rate']) if llm else 'n/a'} "
            f"| {_pct(fb['detection_rate'])} | {fb['fp']} | {_pct(fb['false_positive_rate'])} |"
        )
    lines += ["", "## Per-set detail", ""]
    for name in names:
        c = corpora[name]
        lines += [f"### {c.get('label', name)}", ""]
        if c.get("note"):
            lines += [f"> **Note.** {c['note']}", ""]
        lines += [
            _set_table(c["runs"]["fallback"], c["runs"].get("llm")),
            "",
            "#### Misses",
            "",
            _miss_section("the LLM classifier", c["misses"].get("llm", [])),
            _miss_section("the fallback classifier", c["misses"]["fallback"]),
        ]
    if NOTES_PATH.exists():
        lines += ["## Corpus sizes and methodology", "",
                  NOTES_PATH.read_text(encoding="utf-8").strip(), ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="sec-sentinel evaluation harness (multi-corpus)")
    ap.add_argument("--corpus", nargs="+", default=["samples"],
                    help="corpus directories to evaluate (default: samples)")
    ap.add_argument("--out", default=str(REPO / "docs"), help="output directory")
    ap.add_argument("--skip-llm", action="store_true", help="only run the fallback classifier")
    ap.add_argument("--no-merge", action="store_true",
                    help="rebuild results from scratch instead of carrying forward "
                         "previously recorded corpora")
    args = ap.parse_args(argv)

    cfg = Config.from_env(REPO / ".env")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    use_llm = not args.skip_llm
    if use_llm and not cfg.llm_configured:
        print("LLM not configured (SENTINEL_LLM_URL/SENTINEL_LLM_MODEL); "
              "running fallback only.", file=sys.stderr)
        use_llm = False

    corpora: dict[str, dict] = {}

    # Carry forward corpora recorded in an existing results.json so a
    # single-corpus run (e.g. the clean holdout) does not erase the record
    # of earlier sets. Previous entries keep their original numbers,
    # labels, and notes; --no-merge forces a full rebuild.
    json_path = out_dir / "results.json"
    if not args.no_merge and json_path.exists():
        try:
            prev = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"WARNING: existing results.json unreadable ({exc}); "
                  "starting fresh", file=sys.stderr)
        else:
            corpora.update(prev.get("corpora", {}))

    for name in args.corpus:
        d = REPO / name
        if not (d / "manifest.json").exists():
            print(f"WARNING: {d}/manifest.json not found; skipping {name}", file=sys.stderr)
            continue
        corpora[d.name] = run_set(d, use_llm, cfg)

    payload = {
        "meta": {
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "corpora": [c["dir"] for c in corpora.values()],
            "mode": "replay",
            "enforcement": "dry-run",
            "model": cfg.llm_model if use_llm else None,
            "sentinel_version": __version__,
        },
        "corpora": corpora,
    }

    md_path = out_dir / "results.md"
    json_path = out_dir / "results.json"
    md_path.write_text(render_markdown(payload), encoding="utf-8")
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {md_path} and {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())