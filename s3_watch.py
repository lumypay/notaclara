"""Read a Docker observation supplied by the host, without Docker socket access."""
from datetime import datetime
import json
from pathlib import Path
import sys
from time import time

from s3_notify import observe


def check(directory, running, started, grace):
    def snapshot():
        if not running:
            return {"issues": ["container_down"]}
        try:
            state = json.loads((directory / "status.json").read_text())
            if state["started"] < started:
                if time() - started >= grace:
                    return {"issues": ["stale"]}
                return {"issues": ["awaiting_cycle"]}
            if time() - state["finished"] >= grace:
                state["issues"].append("stale")
            return state
        except FileNotFoundError:
            if time() - started >= grace:
                return {"issues": ["stale"]}
            return {"issues": ["awaiting_cycle"]}
        except (ValueError, TypeError, KeyError, OSError):
            return {"issues": ["monitor_unavailable"]}

    return observe(directory, snapshot, external=True)


if __name__ == "__main__":
    stamp = sys.argv[1]
    running = stamp != "down"
    started = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() if running else 0
    status = check(Path("/state"), running, started, 900)
    print(json.dumps({"issues": status["issues"]}), flush=True)
