"""Shared event factories for tests. All sample IPs use documentation ranges
(TEST-NET-1/2/3) so no real network info ever appears in fixtures."""

from sentinel.events import Event


def make_event(event_type, source_ip="203.0.113.66", ts=1000.0, source="authlog", **fields):
    return Event(
        source=source,
        timestamp=ts,
        event_type=event_type,
        raw="fixture line",
        fields={"source_ip": source_ip, **fields},
    )


def ssh_failed(ip="203.0.113.66", ts=1000.0, user="root"):
    return make_event("ssh_failed", source_ip=ip, ts=ts, user=user)


def ssh_success(ip="203.0.113.66", ts=1000.0, user="vale"):
    return make_event("ssh_success", source_ip=ip, ts=ts, user=user)


def http_request(ip="203.0.113.20", ts=1000.0, path="/index.html", status=200, ua="Mozilla/5.0"):
    return make_event(
        "http_request", source_ip=ip, ts=ts, source="nginx",
        method="GET", path=path, status=status, size=612, user_agent=ua,
    )


def sudo(command="/usr/bin/apt update", ts=1000.0, user="vale", run_as="root", success=None, pid=None):
    fields = {"user": user, "run_as": run_as, "command": command, "pwd": "/home/vale"}
    if success is not None:
        fields["success"] = success
    if pid is not None:
        fields["pid"] = pid
    return make_event("sudo", source_ip="", ts=ts, **fields)


def execve(command="sh -c 'echo hi'", ts=1000.0, pid="9001"):
    return make_event("execve", source_ip="", ts=ts, source="auditd", command=command, argc=3, pid=pid)