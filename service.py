"""Legacy SQLite preview demo only. See runtime.py for the authenticated service."""
import datetime
import json
import re
import sqlite3
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PATH = "/v1/requests"
FIELDS = {"issuer", "recipient", "service_ref", "municipality", "competence", "amount_cents"}


def valid(data):
    if type(data) is not dict or set(data) != FIELDS:
        return False
    amount = data["amount_cents"]
    if type(amount) is not int or not 0 < amount <= 10**10:
        return False
    date = data["competence"]
    if not isinstance(date, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date):
        return False
    try:
        datetime.date.fromisoformat(date)
    except ValueError:
        return False
    return all(isinstance(data[k], str) and re.fullmatch("test_[a-z]{1,24}", data[k])
               for k in FIELDS - {"competence", "amount_cents"})


def server(database, port=0):
    def connect():
        return sqlite3.connect(database, timeout=10)

    with closing(connect()) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS requests(
            id TEXT PRIMARY KEY, idem TEXT UNIQUE, service TEXT UNIQUE, body TEXT)""")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, body):
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def result(self, code, uid):
            self.reply(code, {"id": uid, "status": "blocked", "reason": "provider_unconfigured"})

        def do_POST(self):
            match = re.fullmatch(PATH + "/([a-f0-9]{32})/(preview|signed-preview)", self.path)
            if self.path != PATH and not match:
                return self.reply(404, {})
            key = self.headers.get("Idempotency-Key", "")
            if not re.fullmatch("test_[a-z]{1,32}", key):
                return self.reply(400, {})
            if self.headers.get_content_type() != "application/json":
                return self.reply(415, {})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 2048:
                    return self.reply(413, {})
                data = json.loads(self.rfile.read(size))
            except (ValueError, RecursionError):
                return self.reply(400, {})
            if match:
                from nacional import gate, preview, xml
                if type(data) is not dict or set(data) != {"kind", "completed", "reviewed", "voided"}:
                    return self.reply(422, {})
                with closing(connect()) as db:
                    row = db.execute("SELECT rowid,body FROM requests WHERE id=? AND idem=?",
                                     (match[1], key)).fetchone()
                if not row:
                    return self.reply(404, {})
                decision = gate(**data)
                if decision != "preview":
                    return self.reply(409, {"decision": decision})
                try:
                    if match[2] == "signed-preview":
                        from assinatura import sign_fixture, xmlsec
                        try:
                            raw, _ = sign_fixture(json.loads(row[1]), row[0])
                        except xmlsec.Error:
                            return self.reply(503, {"error": "signature_failure"})
                        return self.reply(200, {"status": "blocked", "signed_preview": raw.decode()})
                    draft = preview(json.loads(row[1]), row[0])
                except ValueError:
                    return self.reply(422, {"error": "outside_fixture"})
                except (OSError, xml.LxmlError):
                    return self.reply(503, {"error": "schema_unavailable_or_invalid"})
                return self.reply(200, {"status": "blocked", "unsigned_preview": draft})
            if not valid(data):
                return self.reply(422, {})
            body = json.dumps(data, sort_keys=True)
            with closing(connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT id,body FROM requests WHERE idem=?", (key,)).fetchone()
                if row:
                    if row[1] != body:
                        return self.reply(409, {})
                    return self.result(200, row[0])
                uid = uuid.uuid4().hex
                try:
                    db.execute("INSERT INTO requests VALUES (?,?,?,?)",
                               (uid, key, data["service_ref"], body))
                except sqlite3.IntegrityError:
                    return self.reply(409, {})
            self.result(201, uid)

        def do_GET(self):
            if re.fullmatch(PATH + "/[a-f0-9]{32}", self.path):
                uid = self.path.split("/")[-1]
                with closing(connect()) as db:
                    if db.execute("SELECT 1 FROM requests WHERE id=?", (uid,)).fetchone():
                        return self.result(200, uid)
            self.reply(404, {})

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    server("lab.sqlite", 8080).serve_forever()
