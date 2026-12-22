"""Small libpq adapter for the fixed queries in the fiscal queue."""
import ctypes as c
import re
from uuid import UUID


class DatabaseError(RuntimeError):
    pass


def driver():
    pq = c.CDLL("libpq.so.5")
    ptr, txt, num = c.c_void_p, c.c_char_p, c.c_int
    for name, result, *args in (
        ("PQconnectdb", ptr, txt), ("PQstatus", num, ptr), ("PQfinish", None, ptr),
        ("PQexecParams", ptr, ptr, txt, num, ptr, c.POINTER(txt), ptr, ptr, num),
        ("PQresultStatus", num, ptr), ("PQclear", None, ptr),
        ("PQntuples", num, ptr), ("PQnfields", num, ptr), ("PQcmdTuples", txt, ptr),
        ("PQftype", c.c_uint, ptr, num), ("PQgetisnull", num, ptr, num, num),
        ("PQgetvalue", txt, ptr, num, num), ("PQresultErrorField", txt, ptr, num),
    ):
        fn = getattr(pq, name)
        fn.restype, fn.argtypes = result, args
    return pq


def encode(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return b"\\x" + value.hex().encode()
    raw = str(value).encode()
    if b"\0" in raw:
        raise ValueError("invalid_parameter")
    return raw


def decode(oid, raw):
    if oid == 17:
        return bytes.fromhex(raw[2:].decode())
    if oid in (20, 21, 23):
        return int(raw)
    if oid in (700, 701):
        return float(raw)
    if oid == 16:
        return raw == b"t"
    return raw.decode()


class Rows(list):
    def fetchone(self):
        return self[0] if self else None

    def fetchall(self):
        return self


class Postgres:
    def __init__(self, dsn, account, *, provision=False):
        self.account = str(UUID(account))
        self.schema = "tenant_" + UUID(account).hex
        self.pq = driver()
        self.conn = self.pq.PQconnectdb(dsn.encode())
        if not self.conn or self.pq.PQstatus(self.conn):
            self.close()
            raise DatabaseError("connect_failed")
        try:
            self.execute("SET statement_timeout = '15s'")
            self.execute("SET bytea_output = 'hex'")
            self.execute("SET client_encoding = 'UTF8'")
            self.execute("SET search_path = pg_catalog")
            if provision:
                self.execute("CREATE SCHEMA IF NOT EXISTS " + self.schema)
            if not self.execute("SELECT 1 FROM pg_namespace WHERE nspname=?", (self.schema,)):
                raise DatabaseError("unknown_account")
            self.execute("SET search_path = " + self.schema)
            if provision:
                self.setup()
        except Exception:
            self.close()
            raise

    def close(self):
        if self.conn:
            self.pq.PQfinish(self.conn)
            self.conn = None

    def __enter__(self):
        self.execute("BEGIN")
        return self

    def __exit__(self, exc, *rest):
        self.execute("ROLLBACK" if exc else "COMMIT")

    def execute(self, sql, params=()):
        if not self.conn:
            raise DatabaseError("closed")
        if sql == "BEGIN IMMEDIATE":
            return self.execute("SELECT pg_advisory_xact_lock(hashtextextended(?,0))", (self.account,))
        if sql.startswith("INSERT OR IGNORE"):
            sql = sql.replace("INSERT OR IGNORE", "INSERT", 1) + " ON CONFLICT DO NOTHING"
        sql = sql.replace("(? IS NULL OR event=", "(?::text IS NULL OR event=")
        sql = sql.replace("json_extract(payload,'$.documentUrl')", "(convert_from(payload,'UTF8')::jsonb ->> 'documentUrl')")
        indices = iter(range(1, len(params)+1))
        sql = re.sub(r"\?", lambda _: "$" + str(next(indices)), sql)
        values = (c.c_char_p * len(params))(*(encode(v) for v in params))
        pq = self.pq
        result = pq.PQexecParams(self.conn, sql.encode(), len(params), None, values, None, None, 0)
        if not result:
            raise DatabaseError("connection_lost")
        try:
            if pq.PQresultStatus(result) not in (1, 2):
                state = pq.PQresultErrorField(result, ord("C")) or b"query_failed"
                raise DatabaseError(state.decode())
            columns = [pq.PQftype(result, k) for k in range(pq.PQnfields(result))]
            rows = Rows(tuple(None if pq.PQgetisnull(result, i, k) else
                              decode(oid, pq.PQgetvalue(result, i, k))
                              for k, oid in enumerate(columns))
                        for i in range(pq.PQntuples(result)))
            rows.rowcount = int(pq.PQcmdTuples(result) or 0)
            return rows
        finally:
            pq.PQclear(result)

    def setup(self):
        from pathlib import Path
        with self:
            self.execute("BEGIN IMMEDIATE")
            for sql in Path(__file__).with_name("queue.sql").read_text().split(";"):
                if sql.strip():
                    self.execute(sql.strip().replace("ACCOUNT_UUID", self.account))
