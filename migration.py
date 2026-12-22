"""Offline, one-time migration from a stopped single-account SQLite queue."""
import hashlib
import json
from pathlib import Path
import sqlite3
from contextlib import closing

TABLES = ("jobs", "replacements", "cancellations", "attempts", "reconciliation", "manual_checks")


def migrate_queue(path, target):
    path = Path(path).resolve(strict=True)
    if Path(str(path)+"-wal").exists() or Path(str(path)+"-journal").exists():
        raise ValueError("checkpoint_required")
    source = hashlib.sha256(path.read_bytes()).hexdigest()
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as db, target:
        target.execute("BEGIN IMMEDIATE")
        db.execute("BEGIN")
        if target.execute("SELECT 1 FROM imports WHERE source=?", (source,)):
            return False
        if any(target.execute("SELECT 1 FROM "+t+" LIMIT 1") for t in (*TABLES, "imports")):
            raise ValueError("target_not_empty")
        accounts = db.execute("SELECT DISTINCT account FROM jobs").fetchall()
        if accounts != [(target.account,)]:
            raise ValueError("source_account_mismatch")
        identifiers = set()
        for seq, data in db.execute("SELECT seq,data FROM jobs"):
            snapshot = json.loads(data)
            provider = snapshot["provider"]
            series = snapshot.get("issue", {}).get("series", "00001")
            identifiers.add(f"DPS{provider['city']}2{provider['cnpj']}{series}{seq:015d}")
        for table in TABLES:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                if table == "attempts":
                    continue
                raise ValueError("incomplete_queue")
            columns = [x[0] for x in target.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=? AND table_name=? ORDER BY ordinal_position",
                (target.schema, table))]
            fields = ",".join(columns)
            stmt = "INSERT INTO "+table+"("+fields+") VALUES ("+",".join("?" for _ in columns)+")"
            for row in db.execute("SELECT "+fields+" FROM "+table):
                if table == "attempts" and row[0] not in identifiers:
                    raise ValueError("unmatched_attempt")
                if table in ("replacements","cancellations"):
                    if json.loads(row[columns.index("body")])["tenantReference"] != target.account:
                        raise ValueError("foreign_event")
                target.execute(stmt, row)
        target.execute("SELECT setval(pg_get_serial_sequence('jobs','seq'),max(seq)) FROM jobs")
        target.execute("INSERT INTO imports(source) VALUES (?)", (source,))
        return True



if __name__ == "__main__":
    import argparse
    import os
    from postgres import Postgres

    parser = argparse.ArgumentParser()
    parser.add_argument("settings",type=Path)
    parser.add_argument("source",type=Path)
    args = parser.parse_args()
    if set(os.listdir("/sys/class/net")) != {"lo"} or args.settings.stat().st_mode & 0o077:
        raise SystemExit("requires isolated network and private settings")
    tenants = json.loads(args.settings.read_text())["tenants"]
    if len(tenants) != 1:
        raise SystemExit("one account per import")
    spec = tenants[0]
    with closing(Postgres(spec["dsn"],spec["account"])) as target:
        print("imported" if migrate_queue(args.source,target) else "already imported")
