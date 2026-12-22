"""Single-writer replication loop. CLI restricted to isolated LocalStack."""
import argparse
import fcntl
import json
import os
from pathlib import Path
from time import sleep, time

from s3_archive import b, replicate


def load_state(directory):
    try:
        return json.loads((directory / "status.json").read_text())
    except FileNotFoundError:
        return dict(generation=0, failures=0, last_success=None, pending_since=None)


def report(directory, grace, state=None):
    if state is None:
        state = load_state(directory)
    now = time()
    local = b.head()[0]["number"]
    pending = local - state["generation"]
    start = state["pending_since"]
    if pending > 0:
        first = b.receipt(state["generation"] + 1).stat().st_mtime
        start = min(first, start or now)
    age = now - (start or now)
    heartbeat = now - state.get("finished", 0)
    issues = []
    if not state["last_success"]:
        issues.append("unconfirmed")
    if state["failures"]:
        issues.append("failed")
    if pending < 0 or age < 0 or heartbeat < 0:
        issues.append("inconsistent")
    if pending > 0 and age >= grace:
        issues.append("lagging")
    if heartbeat >= grace:
        issues.append("stale")
    return dict(state, pending=pending, lag_seconds=int(age) if pending else 0,
                heartbeat_seconds=int(heartbeat), issues=issues)


def monitor(directory, grace):
    from s3_notify import observe

    def snapshot():
        try:
            return report(directory, grace)
        except Exception:
            return {"issues": ["monitor_unavailable"]}

    try:
        return observe(directory, snapshot, grace=grace)
    except Exception:
        status = snapshot()
        status["issues"].append("notification_failed")
        return status


def serve(client, backups, receipts, days, directory, interval, grace):
    if not 0 < interval < grace:
        raise ValueError("invalid schedule")
    with (directory / "worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = load_state(directory)
        while True:
            started = time()
            try:
                generation, digest = replicate(client, backups, receipts, days)
                b.check(generation >= state["generation"])
                if generation == state["generation"]:
                    b.check(digest == state["digest"])
                state.update(generation=generation, digest=digest, failures=0,
                             last_success=time(), pending_since=None, error=None)
            except Exception as exc:
                state["failures"] += 1
                state["pending_since"] = state["pending_since"] or started
                state["error"] = type(exc).__name__
            state.update(started=started, finished=time())
            try:
                issues = report(directory, grace, state)['issues']
            except Exception:
                issues = ["source_unavailable"]
            changed = state.get("issues") != issues
            state["issues"] = issues
            save(directory, state)
            if "notification_failed" in monitor(directory, grace)["issues"]:
                print("notification_failed", flush=True)
            if changed:
                print(json.dumps(dict(event="alert" if issues else "healthy",
                                      issues=issues, generation=state["generation"],
                                      error=state["error"])), flush=True)
            sleep(interval)


def save(directory, state):
    temp = directory / "status.tmp"
    with temp.open("w") as stream:
        json.dump(state, stream)
        stream.flush()
        os.fsync(stream.fileno())
    temp.replace(directory / "status.json")


def simulator():
    import boto3
    from botocore.config import Config
    if os.listdir("/sys/class/net") != ["lo"]:
        raise RuntimeError("isolated loopback required")
    return boto3.client("s3", endpoint_url="http://127.0.0.1:4566", region_name="us-east-1",
        aws_access_key_id="test", aws_secret_access_key="test",
        config=Config(signature_version="s3v4", proxies={}, retries={"max_attempts":0},
                      s3={"addressing_style":"path"}, connect_timeout=2, read_timeout=5))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["lab", "health"])
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--interval", type=int, default=300)
    parser.add_argument("--grace", type=int, default=900)
    args = parser.parse_args()
    if args.action == "health":
        status = monitor(args.state, args.grace)
        print(json.dumps(status))
        raise SystemExit(int(bool(status["issues"])))
    serve(simulator(), "scheduled-sealed", "scheduled-receipt", 30,
          args.state, args.interval, args.grace)
