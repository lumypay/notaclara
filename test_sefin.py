import json
import sqlite3
import unittest
from unittest.mock import Mock

import xmlsec
from assinatura import sign_fixture, verify_internal
from nacional import NS
from sefin import Sefin, Pending, Rejected, pack, unpack
from test_service import DATA, Lab as _Lab
from test_nacional import FLAGS

KEY = "0" * 50
NOTE = f'<NFSe xmlns="{NS}"><infNFSe Id="NFS{KEY}"/></NFSe>'.encode()
OK = (201, json.dumps(dict(chaveAcesso=KEY, nfseXmlGZipB64=pack(NOTE))))
LOOKUP = (200, json.dumps(dict(chaveAcesso=KEY)))


class Flow(unittest.TestCase):
    setUp = _Lab.setUp
    start = _Lab.start
    call = _Lab.call

    @classmethod
    def setUpClass(cls):
        cls.raw, cls.pem = sign_fixture(DATA, 1)
        cls.identifier = verify_internal(cls.raw, cls.pem)

    def submit(self, *responses):
        self.transport = Mock(side_effect=responses)
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        return Sefin(self.transport).submit(self.raw, self.pem, conn)

    def test_endpoint(self):
        _, created = self.call()
        path = "/v1/requests/" + created["id"] + "/signed-preview"
        self.assertEqual(self.call(FLAGS | dict(kind="pf"), path=path)[0], 409)
        code, result = self.call(FLAGS, path=path)
        self.assertEqual((code, result["status"]), (200, "blocked"))
        raw = result["signed_preview"]
        self.assertIn("X509Certificate", raw)
        self.assertNotIn("PRIVATE KEY", raw)

    def test_tamper(self):
        with self.assertRaises(xmlsec.Error):
            verify_internal(self.raw.replace(b"150.00", b"149.00"), self.pem)
        with self.assertRaises(xmlsec.Error):
            verify_internal(self.raw, sign_fixture(DATA, 1)[1])

    def test_post(self):
        self.assertEqual(self.submit(OK), (KEY, NOTE))
        method, path, payload = self.transport.call_args.args
        self.assertEqual((method, path), ("POST", "/nfse"))
        self.assertEqual(unpack(json.loads(payload)["dpsXmlGZipB64"]), self.raw)
        self.assertEqual(self.submit(LOOKUP, OK), (KEY, NOTE))
        self.assertEqual([c.args[0] for c in self.transport.call_args_list], ["GET", "GET"])

    def test_timeout(self):
        self.assertEqual(self.submit(TimeoutError(), LOOKUP, OK), (KEY, NOTE))
        self.assertEqual([c.args[1] for c in self.transport.call_args_list],
                         ["/nfse", "/dps/" + self.identifier, "/nfse/" + KEY])

    def test_unknown(self):
        with self.assertRaises(Pending):
            self.submit((503, b""), (404, b"{}"))
        self.assertEqual(self.submit(LOOKUP, OK), (KEY, NOTE))

    def test_rejected(self):
        with self.assertRaises(Rejected):
            self.submit((400, '{"erros":[{"Codigo":"TESTE"}]}'))
        with self.assertRaises(Rejected):
            self.submit()
        self.transport.assert_not_called()

    def test_bad_note(self):
        with self.assertRaises(Pending):
            self.submit(TimeoutError(), LOOKUP, (200, json.dumps(
                dict(nfseXmlGZipB64=pack(NOTE.replace(KEY.encode(), b"1"*50))))))

    def test_rotation(self):
        self.submit(OK)
        self.raw, self.pem = sign_fixture(DATA, 1)
        self.assertEqual(self.submit(LOOKUP, OK), (KEY, NOTE))
        self.assertEqual(self.transport.call_args_list[0].args[0], "GET")
        self.raw, self.pem = sign_fixture(DATA | {"amount_cents": 123}, 1)
        with self.assertRaisesRegex(ValueError, "conflicting_dps"):
            self.submit()
        self.transport.assert_not_called()

    def test_invalid_compression(self):
        for value in ["!", pack(b"x"*1000001), "YWJj"]:
            with self.assertRaises(Pending):
                unpack(value)

del _Lab
