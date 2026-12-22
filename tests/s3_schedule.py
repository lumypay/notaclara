import json
import sqlite3
from contextlib import closing
from s3_notify import observe, receive
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from s3_archive import replicate


def messages(path):
    with closing(sqlite3.connect(Path(path, "inbox.sqlite"))) as db:
        return [json.loads(row[0]) for row in db.execute("SELECT payload FROM inbox ORDER BY rowid")]


def lost_ack():
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)

        def lost(folder, event):
            receive(folder, event)
            raise TimeoutError()

        try:
            observe(directory, lambda: {"issues": ["failed"]}, lost)
        except TimeoutError:
            pass
        else:
            raise AssertionError("missing timeout")
        observe(directory, lambda: {"issues": ["lagging", "failed"]})
        observe(directory, lambda: {"issues": ["failed"]})
        observe(directory, lambda: {"issues": ["lagging"]})
        observe(directory, lambda: {"issues": []})
        observe(directory, lambda: {"issues": []})
        events = messages(directory)
        assert [e["kind"] for e in events] == ["failure", "delay", "recovery"]
        assert len({e["incident"] for e in events}) == 1


def exercise(s):
    lost_ack()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        missing = lambda: {"issues": ["unconfirmed", "stale"]}
        observe(directory, missing, grace=10)
        assert not (directory / "inbox.sqlite").exists()
        observe(directory, missing, grace=0)
        assert [e["kind"] for e in messages(directory)] == ["delay"]
    with tempfile.TemporaryDirectory() as path:
        cmd = [sys.executable, "-B", "/app/s3_worker.py"]
        opts = ["--state", path, "--interval", "1", "--grace", "3"]

        def wait_for(predicate):
            for _ in range(100):
                file = Path(path, "status.json")
                if file.exists():
                    state = json.loads(file.read_text())
                    if predicate(state):
                        return state
                time.sleep(.15)
            raise AssertionError("worker timeout")

        def health(expected):
            probe = subprocess.run(cmd + ["health"] + opts, capture_output=True)
            assert probe.returncode == expected
            return json.loads(probe.stdout)

        worker = subprocess.Popen(cmd + ["lab"] + opts, stdout=subprocess.PIPE)
        try:
            wait_for(lambda st: st["failures"] >= 2 and "lagging" in st["issues"])
            status = health(1)
            assert status["pending"] == 3 and "failed" in status["issues"]
            second = subprocess.run(cmd + ["lab"] + opts, capture_output=True, timeout=5)
            assert second.returncode and b"BlockingIOError" in second.stderr
            for bucket in ("scheduled-sealed", "scheduled-receipt"):
                s.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
            success = wait_for(lambda st: st["generation"] == 3 and not st["issues"])
            wait_for(lambda st: st["finished"] > success["finished"])
            assert health(0)["pending"] == 0
        finally:
            worker.terminate()
            output = worker.communicate(timeout=5)[0]
        events = [json.loads(line) for line in output.splitlines()]
        assert events[-1]["event"] == "healthy"
        assert sum("lagging" in e["issues"] for e in events) == 1
        time.sleep(3.2)
        assert "stale" in health(1)["issues"]
        assert "stale" in health(1)["issues"]
        worker = subprocess.Popen(cmd + ["lab"] + opts)
        try:
            wait_for(lambda st: st["finished"] > success["finished"] + 3)
            assert health(0)["generation"] == 3
            replicate(s, "scheduled-sealed", "scheduled-receipt", 30, audit=True)
        finally:
            worker.terminate()
            worker.wait(timeout=5)
        events = messages(path)
        assert [e["kind"] for e in events] == ["failure", "delay", "recovery", "delay", "recovery"]
        assert len({e["incident"] for e in events}) == 2
        print("S3 notifications failure, delay, recovery, stale, restart, lost ACK OK")
        print("S3 scheduler failure, lag, exclusive lock, recovery, stale and restart OK")
