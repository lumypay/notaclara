import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path
from service import server, valid, PATH

DATA = json.loads(Path("example.json").read_text())


class Lab(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = directory.name + "/test.db"
        self.start()

    def start(self):
        self.http = server(self.db)
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        threading.Thread(target=self.http.serve_forever, args=(0.02,), daemon=True).start()

    def call(self, data=DATA, key="test_one", path=PATH):
        conn = HTTPConnection(*self.http.server_address, timeout=5)
        conn.request("POST" if data else "GET", path, json.dumps(data),
                     {"Idempotency-Key": key, "Content-Type": "application/json"})
        response = conn.getresponse()
        return response.status, json.loads(response.read())

    def test_restart(self):
        code, body = self.call()
        self.assertEqual((code, body["status"]), (201, "blocked"))
        self.http.shutdown()
        self.start()
        self.assertEqual(self.call(None, path=PATH + "/" + body["id"]), (200, body))
        self.assertEqual(self.call(dict(reversed(list(DATA.items())))), (200, body))

    def test_conflict(self):
        self.call()
        self.assertEqual(self.call(key="test_two")[0], 409)
        self.assertEqual(self.call(dict(DATA, amount_cents=10))[0], 409)

    def test_parallel(self):
        with ThreadPoolExecutor(5) as pool:
            results = list(pool.map(lambda _: self.call(), range(5)))
        self.assertEqual(sorted(c for c, _ in results), [200]*4 + [201])
        self.assertEqual(len({b["id"] for _, b in results}), 1)

    def test_invalid(self):
        for change in [dict(amount_cents=x) for x in (True, 0, -1, 1.2)] + [
                dict(competence="2026-02-29"), dict(issuer="123"), dict(notes="x")]:
            self.assertFalse(valid(DATA | change))
        self.assertEqual(self.call({"reference":"test_one"})[0], 422)
        self.assertEqual(self.call(key="")[0], 400)
        self.assertEqual(self.call(None, path=PATH + "/" + "0"*32)[0], 404)
