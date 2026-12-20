# samples_external — public-dataset eval slice

## Provenance

| | |
|---|---|
| Source | SecRepo "auth.log" — a real Ubuntu server's authentication log (2014), dominated by SSH scanning activity |
| URL | https://www.secrepo.com/auth.log/auth.log.gz |
| License | CC BY 4.0 (attribution: SecRepo / dataset authors) |
| Retrieved | 2026-12-20 via `scripts/prepare_external.py` |
| Transformations | None — lines in `auth.log` are byte-identical to the source |

## Window and composition

The slice is one contiguous 11-minute window, `Dec 1 08:30:00–08:40:59`
(syslog headers carry no year; replay parses them with the current year,
which preserves ordering).

* 1,073 lines total.
* 139 labeled **malicious**: bare `sshd[<pid>]: Invalid user <name> from <ip>`
  enumeration attempts — one external IP cycling a username list against
  accounts that do not exist on the host (scan activity, not typos).
  Attack family: `ssh_bruteforce`.
* 934 **unlabeled** noise lines: preauth disconnects, companion
  `input_userauth_request` lines, and CRON entries. The authlog parser does
  not emit events for these, so they cannot be double-counted.

The source log also contains `Too many authentication failures for <user>`
events during other windows; those lines carry no source IP, and the
detector keys on source IP, so the parser deliberately does not emit events
for them. They would remain unlabeled noise in any slice.

## Known limitations (stated up front)

* **Detection-only slice.** The window contains zero successful logins, so
  there is no benign ground truth here: false-positive rate is not
  measurable on this set and is reported as n/a.
* **Correlated candidates.** The window is one sustained burst from a single
  IP; the 139 candidates are not independent samples.
* Labels were derived from the documented semantic rules above, applied
  before any model saw the data. No threshold, prompt, or detector code was
  tuned against this set.