import json
import sqlite3
import unittest
from uuid import uuid4

from fila import accept, setup


class Revision(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        setup(self.db)
        self.ref = str(uuid4())
        self.payload = dict(reference=self.ref, sourceReference=str(uuid4()),
                            tenantReference=str(uuid4()), fiscal={
            "schema": 1, "amountCents": 15000,
            "provider": dict(city="3106200", cnpj="1"*14, simple="1",
                             registration="00001", name="TESTE CLINICA"),
            "service": dict(description="TESTE INICIAL", versionId=str(uuid4()),
                            completed=True, reviewed=True, sameBeneficiary=True,
                            code="040101", competence="2026-12-01",
                            buyer=dict(name="TESTE TOMADOR", cpf="2"*11))})
        self.assertEqual(self.post(1)[0], 202)

    def post(self, rev, key=None):
        headers = {"Authorization": "Bearer test",
                   "Idempotency-Key": key or (self.ref if rev == 1 else f"{self.ref}:{rev}")}
        return accept(self.db, "test", headers, json.dumps(dict(self.payload, revision=rev)))

    def test_block_unconfirmed(self):
        self.payload["fiscal"]["service"]["description"] = "TESTE OUTRA"
        self.assertEqual(self.post(2)[0], 409)
        for event in [dict(status="issued"), dict(status="failed"),
                      dict(status="failed", rejectionCode="UNKNOWN")]:
            with self.db:
                self.db.execute("UPDATE jobs SET payload=?", (json.dumps(event),))
            self.assertEqual(self.post(2)[0], 409)

    def test_version_chain(self):
        raw = json.dumps(dict(status="failed", rejectionCode="TESTE")).encode()
        with self.db:
            self.db.execute("UPDATE jobs SET payload=?,delivered=1", (raw,))
        self.assertEqual(self.post(2)[0], 409)
        self.payload["fiscal"]["service"]["description"] = "TESTE CORRIGIDO"
        self.assertEqual(self.post(1)[0], 409)
        self.assertEqual(self.post(2, self.ref)[0], 409)
        self.assertEqual(self.post(3)[0], 409)
        code, body = self.post(2)
        self.assertEqual(code, 202)
        setup(self.db)
        self.assertEqual(self.post(2), (200, body))
        self.assertEqual(self.db.execute("SELECT seq,revision,payload FROM jobs ORDER BY seq").fetchall(),
                         [(1, 1, raw), (2, 2, None)])
