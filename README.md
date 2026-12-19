# sec-sentinel

_TODO: one-paragraph description of what this project does._

## Leak guards

This repo refuses commits that contain secrets or private network info:

- `.git/hooks/pre-commit` runs **gitleaks** over staged content (config: `.gitleaks.toml`,
  default rules plus a custom rule for RFC1918 / CGNAT / Tailscale IPs)
  and blocks any staged `.env` file.
- `.gitignore` excludes `.env`, keys, and credential files.

If gitleaks is not on PATH the hook fails closed. Install to `~/.local/bin/gitleaks`.
