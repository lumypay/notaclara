import schemas
import unittest
from unittest.mock import patch
import test_service as base
from nacional import gate, SCHEMA, NS, xml

FLAGS = dict(kind="pj", completed=True, reviewed=True, voided=False)


class National(unittest.TestCase):
    setUp = base.Lab.setUp
    start = base.Lab.start
    call = base.Lab.call

    def create(self, **changes):
        _, obj = self.call(base.DATA | changes)
        return base.PATH + "/" + obj["id"] + "/preview"

    def test_gate(self):
        for flag in [dict(completed=False), dict(reviewed=False), dict(voided=True),
                     dict(reviewed=1), dict(voided=None)]:
            self.assertEqual(gate(**(FLAGS | flag)), "blocked")
        self.assertEqual(gate(**(FLAGS | dict(kind="pf"))), "manual")

    def test_schema(self):
        path = self.create(amount_cents=10001)
        code, result = self.call(FLAGS, path=path)
        self.assertEqual(code, 200)
        self.assertEqual(result["status"], "blocked")
        root = xml.fromstring(result["unsigned_preview"].encode())
        schema = schemas.schema(SCHEMA)
        schema.assertValid(root)
        for tag, value in [("tpAmb", "2"), ("vServ", "100.01"), ("cLocEmi", "3106200")]:
            self.assertEqual(root.findtext(f".//{{{NS}}}{tag}"), value)
        root.find(f".//{{{NS}}}tpAmb").text = "9"
        self.assertFalse(schema.validate(root))
        self.http.shutdown()
        self.start()
        self.assertEqual(self.call(FLAGS, path=path), (code, result))
        self.assertEqual(self.call(None, path=path[:-8])[1]["status"], "blocked")

    def test_rejections(self):
        path = self.create()
        self.assertEqual(self.call(FLAGS, "test_bad", path)[0], 404)
        self.assertEqual(self.call(FLAGS | dict(kind="pf"), path=path)[0], 409)
        self.assertEqual(self.call(FLAGS | dict(tpAmb=1), path=path)[0], 422)
        with patch("nacional.SCHEMA", "/missing"):
            self.assertEqual(self.call(FLAGS, path=path)[0], 503)

    def test_city(self):
        path = self.create(municipality="test_other")
        self.assertEqual(self.call(FLAGS, path=path)[0], 422)
