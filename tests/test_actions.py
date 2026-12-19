"""Tests for action plans and the double-gated executor."""

import pytest

from sentinel import actions
from sentinel.actions import ActionExecutor, build_plan
from sentinel.classifier import Decision
from sentinel.detect import Detector

from factories import execve, ssh_failed, sudo


def decision_for(event, action="block_ip"):
    det = Detector()
    cand = det.process(event)
    assert cand is not None
    return Decision(
        event=event, reasons=cand.reasons, suspicious=True,
        severity="high", action=action, rationale="test", classifier="fallback",
    )


def test_block_ip_plan_contains_command():
    plan = build_plan(decision_for(ssh_failed(ip="203.0.113.66")))
    assert plan.action == "block_ip"
    assert "203.0.113.66" in plan.command
    assert plan.command.startswith("nft add element")


def test_block_ip_without_ip_downgrades():
    plan = build_plan(decision_for(sudo(command="x", ts=1000.0)))  # no source_ip
    assert plan.action == "alert_only"
    assert plan.command is None


def test_kill_process_with_pid():
    plan = build_plan(decision_for(execve(command="sh -c curl x|sh", pid="9001"), action="kill_process"))
    assert plan.action == "kill_process"
    assert plan.command == "kill -TERM 9001"


def test_kill_process_without_pid_downgrades():
    plan = build_plan(decision_for(ssh_failed(), action="kill_process"))
    assert plan.action == "alert_only"


def test_alert_only_has_no_command():
    plan = build_plan(decision_for(ssh_failed(), action="alert_only"))
    assert plan.action == "alert_only"
    assert plan.command is None


def test_dry_run_never_executes(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("subprocess.run must not be called in dry-run")

    monkeypatch.setattr(actions.subprocess, "run", boom)
    executor = ActionExecutor(enforce=False, enforce_env_ok=False)
    result = executor.run(build_plan(decision_for(ssh_failed())))
    assert result.executed is False
    assert "(dry-run) would run:" in result.output


def test_enforce_flag_alone_is_not_enough(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("must not execute without env interlock")

    monkeypatch.setattr(actions.subprocess, "run", boom)
    executor = ActionExecutor(enforce=True, enforce_env_ok=False)
    result = executor.run(build_plan(decision_for(ssh_failed())))
    assert result.executed is False


def test_both_gates_enable_execution(monkeypatch):
    recorded = {}

    def fake_run(cmd, **kwargs):
        recorded["cmd"] = cmd
        class P:
            stdout = ""
            stderr = "ok"
        return P()

    monkeypatch.setattr(actions.subprocess, "run", fake_run)
    executor = ActionExecutor(enforce=True, enforce_env_ok=True)
    result = executor.run(build_plan(decision_for(ssh_failed())))
    assert result.executed is True
    assert "203.0.113.66" in recorded["cmd"]


def test_alert_plan_returns_info(monkeypatch):
    monkeypatch.setattr(actions.subprocess, "run", lambda *a, **k: pytest.fail("no exec"))
    executor = ActionExecutor(enforce=True, enforce_env_ok=True)
    result = executor.run(build_plan(decision_for(ssh_failed(), action="alert_only")))
    assert result.executed is False
    assert "(alert only)" in result.output