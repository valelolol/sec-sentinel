# sec-sentinel attack-replay lab

A self-contained Docker lab that produces realistic attack traffic so
sec-sentinel can be watched detecting it live. It is intentionally unsafe by
design and must only ever run inside this compose network.

> **Warning:** the target image contains a deliberately weak credential
> (`demo:demo123`) and live attack tooling. The compose network is `internal:
> true` and publishes no ports to the host. Never run this on a machine you
> care about, never expose the target to a real network, and never run
> sec-sentinel with `--enforce` outside this lab.

## What it does

| service    | role                                                                  |
|------------|-----------------------------------------------------------------------|
| `target`   | sshd + nginx + rsyslog on hostname `web-01`; logs to `/var/log/auth.log` and `/var/log/nginx/access.log` |
| `attacker` | one-shot container that runs an SSH brute force (4 users x 5 passwords) and six path-traversal requests against the target |

The target also simulates one harmless post-exploitation sudo event at startup
(curl piped into sh against the discard port, so nothing actually executes) to
give the logs a `sudo_abuse` sample.

## Quick start

```sh
# 1. Run the attack once, then inspect the logs it produced
docker compose up --build attacker
docker compose exec target tail -n 40 /var/log/auth.log

# 2. Keep the target running and watch sec-sentinel detect live traffic
docker compose up --build -d target
# from the repo root, on the host (or inside a container on the same network):
sentinel tail authlog --file <path-to-target-auth.log> --follow
# or replay the captured logs offline:
docker compose cp target:/var/log/auth.log ./captured-auth.log
```

## Teardown

```sh
docker compose down --rmi local   # remove containers and built images
```

## Notes

- `auditd` is not enabled in the lab image: kernel audit support is often
  unavailable inside unprivileged containers. The `auditd` parser and its
  coverage are exercised by the deterministic corpus in `samples/` instead.
- The attacker waits for sshd to accept connections before firing, so
  `docker compose up attacker` right after a fresh build is safe.
- To re-fire the attack against a running target: `docker compose run --rm attacker`.