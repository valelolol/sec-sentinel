"""Command-line interface.

    sentinel replay --samples samples [--classifier llm|fallback] [--report out.md] [--json out.json]
    sentinel tail authlog --file /var/log/auth.log [--follow] [--classifier ...]

Dry-run by default. Real actions require BOTH ``--enforce`` and
``SENTINEL_ALLOW_ENFORCE=*** in the environment (see actions.py).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .actions import ActionExecutor
from .classifier import LLMClassifier, RuleClassifier
from .config import Config
from .metrics import compute_metrics, decision_record
from .parsers import parse_line
from .pipeline import Pipeline
from .replay import ManifestError, load_corpus
from .report import render_report


def _build_classifier(name: str, cfg: Config):
    if name == "fallback":
        return RuleClassifier()
    if not cfg.llm_configured:
        print(
            "error: --classifier llm needs SENTINEL_LLM_URL and SENTINEL_LLM_MODEL "
            "(copy .env.example to .env and fill in your endpoint)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return LLMClassifier(cfg.llm_url, cfg.llm_model, cfg.llm_timeout)


def _build_executor(args, cfg: Config) -> ActionExecutor:
    return ActionExecutor(enforce=args.enforce, enforce_env_ok=cfg.enforce_allowed_by_env)


def format_decision(d) -> str:
    ev = d.event
    verdict = "SUSPICIOUS" if d.suspicious else "benign"
    ip = ev.fields.get("source_ip") or "-"
    when = time.strftime("%H:%M:%S", time.gmtime(ev.timestamp))
    line = (
        f"[{when}] {verdict:<9} {d.severity:<8} {d.action:<12} ({d.classifier}) "
        f"{ev.source}/{ev.event_type} ip={ip} - {d.rationale}"
    )
    if d.exec_output:
        line += f"\n         {d.exec_output}"
    return line


def cmd_replay(args, cfg: Config) -> int:
    try:
        events = load_corpus(args.samples)
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    classifier = _build_classifier(args.classifier, cfg)
    executor = _build_executor(args, cfg)

    pipe = Pipeline(classifier=classifier, executor=executor)
    started = time.time()
    for ev in events:
        pipe.ingest(ev)
    decisions = pipe.flush()
    elapsed = time.time() - started

    metrics = compute_metrics(events, decisions)
    metrics.classifier = args.classifier

    print(
        f"replayed {len(events)} events from {args.samples}; "
        f"{len(decisions)} candidates judged in {elapsed:.2f}s "
        f"(classifier: {args.classifier}, {'ENFORCE' if executor.will_execute else 'dry-run'})"
    )
    print(
        f"detection rate: {_fmt_pct(metrics.detection_rate)}  "
        f"false positives: {metrics.fp}  "
        f"FP rate: {_fmt_pct(metrics.false_positive_rate)}"
    )
    flagged = [d for d in decisions if d.suspicious]
    if flagged:
        print(f"\n{len(flagged)} flagged decision(s):")
        for d in flagged:
            print("  " + format_decision(d).replace("\n", "\n  "))

    if args.report:
        meta = {
            "corpus": str(args.samples),
            "mode": "replay",
            "enforcement": "ENFORCE" if executor.will_execute else "dry-run (nothing executed)",
            "model": cfg.llm_model if args.classifier == "llm" else "",
        }
        Path(args.report).write_text(
            render_report(meta, [metrics], decisions), encoding="utf-8"
        )
        print(f"\nreport written to {args.report}")

    if args.json:
        payload = {
            "meta": {"corpus": str(args.samples), "classifier": args.classifier},
            "metrics": metrics.to_dict(),
            "decisions": [decision_record(d) for d in decisions],
        }
        Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"json written to {args.json}")

    return 0


def _fmt_pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def cmd_tail(args, cfg: Config) -> int:
    classifier = _build_classifier(args.classifier, cfg)
    executor = _build_executor(args, cfg)
    pipe = Pipeline(classifier=classifier, executor=executor)

    path = args.file or "-"
    if path == "-":
        fh = sys.stdin
        close_at_end = False
    else:
        p = Path(path)
        if not p.is_file():
            print(f"error: no such log file: {path}", file=sys.stderr)
            return 2
        fh = p.open(encoding="utf-8", errors="replace")
        close_at_end = True

    ingested = 0

    def flush_if_due() -> None:
        nonlocal ingested
        if ingested >= args.flush_every:
            for d in pipe.flush():
                print(format_decision(d))
            ingested = 0

    try:
        while True:
            line = fh.readline()
            if not line:
                if not args.follow:
                    break
                time.sleep(0.5)
                continue
            event = parse_line(args.source, line.rstrip("\n"))
            if event is not None:
                pipe.ingest(event)
                ingested += 1
                flush_if_due()
    except KeyboardInterrupt:
        pass
    finally:
        if close_at_end:
            fh.close()

    for d in pipe.flush():
        print(format_decision(d))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="sec-sentinel: local-LLM security triage for log streams (dry-run by default)",
    )
    parser.add_argument("--version", action="version", version=f"sec-sentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_replay = sub.add_parser("replay", help="replay a labeled corpus and report metrics")
    p_replay.add_argument("--samples", default="samples", help="corpus directory (default: samples/)")
    p_replay.add_argument("--classifier", choices=["llm", "fallback"], default="fallback")
    p_replay.add_argument("--enforce", action="store_true",
                          help="actually run actions (also needs SENTINEL_ALLOW_ENFORCE=1)")
    p_replay.add_argument("--report", metavar="PATH", help="write a markdown report")
    p_replay.add_argument("--json", metavar="PATH", help="dump decisions + metrics as JSON")

    p_tail = sub.add_parser("tail", help="stream one log source through the pipeline")
    p_tail.add_argument("source", choices=["authlog", "nginx", "auditd"])
    p_tail.add_argument("--file", help="log file path ('-' for stdin; default from config)")
    p_tail.add_argument("--follow", "-f", action="store_true", help="keep waiting for new lines")
    p_tail.add_argument("--classifier", choices=["llm", "fallback"], default="fallback")
    p_tail.add_argument("--enforce", action="store_true")
    p_tail.add_argument("--flush-every", type=int, default=25,
                        help="classify every N ingested events (default 25)")

    args = parser.parse_args(argv)
    cfg = Config.from_env()
    if args.command == "replay":
        return cmd_replay(args, cfg)
    if args.command == "tail":
        return cmd_tail(args, cfg)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())