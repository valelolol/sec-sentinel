"""Tests for the CLI: replay and tail subcommands."""

import json

import pytest

from sentinel.cli import main

from factories import MINI_AUTH_LINES, write_mini_samples


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    """Isolate config: no leaked SENTINEL_* vars, cwd has no .env."""
    for var in ("SENTINEL_LLM_URL", "SENTINEL_LLM_MODEL", "SENTINEL_ALLOW_ENFORCE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)


def test_replay_fallback_end_to_end(tmp_path, capsys):
    samples = write_mini_samples(tmp_path / "samples")
    report = tmp_path / "report.md"
    payload = tmp_path / "out.json"
    rc = main([
        "replay", "--samples", str(samples),
        "--classifier", "fallback",
        "--report", str(report), "--json", str(payload),
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "detection rate: 75.0%" in out
    assert "false positives: 0" in out
    assert "dry-run" in out
    assert report.is_file()
    text = report.read_text()
    assert "fallback" in text
    assert "Decision log" in text
    data = json.loads(payload.read_text())
    assert data["metrics"]["tp"] == 6
    assert data["metrics"]["fp"] == 0
    assert len(data["decisions"]) > 0


def test_replay_missing_manifest_exit2(tmp_path):
    rc = main(["replay", "--samples", str(tmp_path / "nope")])
    assert rc == 2


def test_replay_llm_without_config_exit2(tmp_path):
    samples = write_mini_samples(tmp_path / "samples")
    with pytest.raises(SystemExit) as excinfo:
        main(["replay", "--samples", str(samples), "--classifier", "llm"])
    assert excinfo.value.code == 2


def test_tail_file_flags_brute_force(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(MINI_AUTH_LINES) + "\n", encoding="utf-8")
    rc = main([
        "tail", "authlog", "--file", str(log),
        "--classifier", "fallback", "--flush-every", "100",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "SUSPICIOUS" in out
    assert "block_ip" in out
    assert "(dry-run) would run:" in out
    assert "nft add element" in out


def test_tail_missing_file_exit2(tmp_path):
    rc = main(["tail", "authlog", "--file", str(tmp_path / "missing.log")])
    assert rc == 2


def test_version_flag():
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0