"""Local incident journal and idempotent simulated notification receiver."""
from contextlib import closing
import json
import sqlite3
from time import time
from uuid import uuid4


def receive(directory, event):
    with closing(sqlite3.connect(directory / "inbox.sqlite")) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS inbox(id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("INSERT INTO inbox VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                   (event["id"], json.dumps(event, sort_keys=True)))


def observe(directory, snapshot, send=receive, *, grace=0, external=False):
    with closing(sqlite3.connect(directory / "notifications.sqlite")) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS incident(slot INTEGER PRIMARY KEY, "
                       "token TEXT NOT NULL, seen TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
            status = snapshot()
            row = db.execute("SELECT token,seen FROM incident WHERE slot=1").fetchone()
            issues = set(status["issues"])
            db.execute("CREATE TABLE IF NOT EXISTS outage(slot INTEGER PRIMARY KEY)")
            if external:
                if "container_down" in issues:
                    db.execute("INSERT OR IGNORE INTO outage VALUES (1)")
                elif "awaiting_cycle" in issues:
                    if not row:
                        return status
                    if not db.execute("SELECT 1 FROM outage").fetchone():
                        return status
                    issues.clear()
                elif not issues:
                    db.execute("DELETE FROM outage")
            if db.execute("SELECT 1 FROM outage").fetchone():
                issues.add("container_down")
            status["issues"] = sorted(issues)
            if not row and "unconfirmed" in issues and "finished" not in status:
                db.execute("CREATE TABLE IF NOT EXISTS startup(first_seen REAL)")
                if not db.execute("SELECT 1 FROM startup").fetchone():
                    db.execute("INSERT INTO startup VALUES (?)", (time(),))
                first = db.execute("SELECT first_seen FROM startup").fetchone()[0]
                if time() - first < grace:
                    return status
            token, seen = (row[0], set(json.loads(row[1]))) if row else (uuid4().hex, set())
            kinds = []
            if issues:
                if issues - {"lagging", "stale", "unconfirmed"} or issues == {"unconfirmed"}:
                    kinds.append("failure")
                if issues & {"lagging", "stale"}:
                    kinds.append("delay")
                db.execute("INSERT OR REPLACE INTO incident VALUES (1,?,?)",
                           (token, json.dumps(sorted(seen.union(kinds)))))
            elif row:
                kinds.append("recovery")
                db.execute("DELETE FROM incident")
            for kind in kinds:
                if kind in seen:
                    continue
                event = dict(id=token + "." + kind, incident=token, kind=kind,
                             observed=time(), issues=sorted(issues),
                             pending=status.get("pending"), generation=status.get("generation"))
                db.execute("INSERT INTO queue VALUES (?,?)", (event["id"], json.dumps(event)))

        # Commit before delivery. A lost acknowledgement retries the same ID.
        while True:
            with db:
                db.execute("BEGIN IMMEDIATE")
                item = db.execute("SELECT id,payload FROM queue ORDER BY rowid LIMIT 1").fetchone()
                if not item:
                    return status
                send(directory, json.loads(item[1]))
                db.execute("DELETE FROM queue WHERE id=?", (item[0],))
