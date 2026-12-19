"""Action recommendations and opt-in execution.

Safety model: plans are only ever *constructed* here. Execution requires BOTH
``--enforce`` on the command line AND ``SENTINEL_ALLOW_ENFORCE=*** in the
environment; without both, everything is a dry-run that prints the command it
would have run. Never run enforce mode against a host you did not set up for
it, and never against production infrastructure.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

from .classifier import Decision

DEFAULT_NFT_TABLE = "inet sentinel_filter"
DEFAULT_NFT_SET = "blacklist"


@dataclass
class ActionPlan:
    action: str            # block_ip | kill_process | alert_only
    command: str | None    # constructed command; None for alert_only
    detail: str


@dataclass
class ExecResult:
    executed: bool
    output: str


def build_plan(
    decision: Decision,
    nft_table: str = DEFAULT_NFT_TABLE,
    nft_set: str = DEFAULT_NFT_SET,
) -> ActionPlan:
    """Turn a decision into a concrete (but inert) action plan."""
    ev = decision.event
    ip = ev.fields.get("source_ip", "")

    if decision.action == "block_ip":
        if ip:
            return ActionPlan(
                "block_ip",
                f"nft add element {nft_table} {nft_set} {{ {ip} }}",
                f"block {ip}",
            )
        return ActionPlan(
            "alert_only", None,
            "block_ip recommended but event has no source IP; downgraded to alert",
        )

    if decision.action == "kill_process":
        pid = ev.fields.get("pid")
        if pid:
            return ActionPlan("kill_process", f"kill -TERM {pid}", f"kill pid {pid}")
        return ActionPlan(
            "alert_only", None,
            "kill_process recommended but event has no pid; downgraded to alert",
        )

    return ActionPlan("alert_only", None, decision.rationale)


class ActionExecutor:
    """Runs (or, by default, only reports) action plans."""

    def __init__(self, enforce: bool = False, enforce_env_ok: bool = False):
        self.enforce = enforce
        self.enforce_env_ok = enforce_env_ok

    @property
    def will_execute(self) -> bool:
        return self.enforce and self.enforce_env_ok

    def run(self, plan: ActionPlan) -> ExecResult:
        if plan.command is None:
            return ExecResult(False, f"(alert only) {plan.detail}")
        if not self.will_execute:
            return ExecResult(False, f"(dry-run) would run: {plan.command}")
        proc = subprocess.run(  # noqa: S602 - command is constructed internally
            plan.command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return ExecResult(True, (proc.stdout + proc.stderr).strip())