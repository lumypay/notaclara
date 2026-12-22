"""Migração local transacional. As definições são constantes do serviço."""
from uuid import UUID


def migrate(db, table, definition, keys):
    columns = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
    old = bool(columns) and "active" not in columns
    if old:
        db.execute(f"ALTER TABLE {table} RENAME TO {table}_old")
    db.execute(f"CREATE TABLE IF NOT EXISTS {table} ({definition}, active INTEGER NOT NULL DEFAULT 1)")
    if old:
        names = ",".join(columns)
        db.execute(f"INSERT INTO {table}({names}) SELECT {names} FROM {table}_old")
        db.execute(f"DROP TABLE {table}_old")
    for i, key in enumerate(keys):
        db.execute(f"CREATE UNIQUE INDEX IF NOT EXISTS {table}_active_{i} ON {table}({key}) WHERE active=1")


def previous_id(obj):
    if "previousId" not in obj:
        return None
    value = obj["previousId"]
    if type(value) is not str or str(UUID(value)) != value:
        raise ValueError("invalid_previous_id")
    return value
