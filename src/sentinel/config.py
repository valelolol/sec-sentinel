"""Configuration for sec-sentinel.

Values come from (in order of precedence):
  1. real environment variables
  2. a local ``.env`` file (gitignored; holds real endpoints/credentials)
  3. built-in defaults

The repository only ever ships ``.env.example`` with placeholders. Never commit
real hostnames, IPs, or credentials: the pre-commit hook blocks them anyway.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ENV_FILE = ".env"


def load_dotenv(path: str | os.PathLike | None = DEFAULT_ENV_FILE) -> dict[str, str]:
    """Parse a simple KEY=*** .env file into a dict.

    Lines starting with ``#`` and blank lines are ignored. Values may be
    quoted; surrounding quotes are stripped. Missing files yield an empty dict.
    Real environment variables always take precedence (enforced in Config.from_env).
    """
    if path is None:
        return {}
    p = Path(path)
    if not p.is_file():
        return {}
    values: dict[str, str] = {}
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            values[key] = value
    return values


@dataclass(frozen=True)
class Config:
    """Runtime configuration for the sentinel pipeline."""

    # OpenAI-compatible chat-completions base URL, e.g. http://YOUR_LLM_HOST:8090/v1
    # (placeholder shown; the real value lives only in the untracked .env)
    llm_url: str = ""
    # Model name as served by the inference server
    llm_model: str = ""
    # Per-request timeout, seconds
    llm_timeout: float = 30.0
    # Default log paths to tail
    auth_log: str = "/var/log/auth.log"
    nginx_log: str = "/var/log/nginx/access.log"
    audit_log: str = "/var/log/audit/audit.log"
    # Safety interlocks: enforce mode requires BOTH --enforce on the CLI and
    # SENTINEL_ALLOW_ENFORCE=*** in the environment. Nothing executes without both.
    enforce_allowed_by_env: bool = False

    @classmethod
    def from_env(cls, dotenv: str | os.PathLike | None = DEFAULT_ENV_FILE) -> "Config":
        file_values = load_dotenv(dotenv)

        def get(key: str, default: str = "") -> str:
            return os.environ.get(key) or file_values.get(key) or default

        return cls(
            llm_url=get("SENTINEL_LLM_URL").rstrip("/"),
            llm_model=get("SENTINEL_LLM_MODEL"),
            llm_timeout=float(get("SENTINEL_LLM_TIMEOUT", "30")),
            auth_log=get("SENTINEL_AUTH_LOG", "/var/log/auth.log"),
            nginx_log=get("SENTINEL_NGINX_LOG", "/var/log/nginx/access.log"),
            audit_log=get("SENTINEL_AUDIT_LOG", "/var/log/audit/audit.log"),
            enforce_allowed_by_env=get("SENTINEL_ALLOW_ENFORCE") == "1",
        )

    @property
    def llm_configured(self) -> bool:
        return bool(self.llm_url and self.llm_model)