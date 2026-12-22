import json
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock
from uuid import uuid4

import xmlsec
from fila import setup
from assinatura import verify_internal
from cancelamento import accept_cancel, dispatch_cancel, setup_cancel, signed_event, EVENT_SCHEMA
from sefin import Sefin


class Cancellation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = tmp.name + "/test.db"
        self.connect()
        self.key = "1"*50
        self.obj = {k: str(uuid4()) for k in
                    ("cancellationId","reference","tenantReference","providerReference")}
        self.obj.update(reason="2",revision=2)
        with self.db:
            self.db.execute("""INSERT INTO jobs(ref,source,account,data,provider,event,payload,revision)
                               VALUES (?,?,?,?,?,?,?,2)""",
                            (self.obj["reference"],str(uuid4()),self.obj["tenantReference"],
                             json.dumps({"provider":{"cnpj":"2"*14}}),self.obj["providerReference"],
                             str(uuid4()),json.dumps({"status":"issued",
                             "documentUrl":"https://example.invalid/"+self.key})))
    def connect(self):
        self.db=sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        setup(self.db)
        setup_cancel(self.db)

    def accept(self, **changes):
        obj=self.obj | changes
        headers={"Authorization":"Bearer test","Idempotency-Key":obj["cancellationId"]}
        return accept_cancel(self.db,"test",headers,json.dumps(obj))[0]

    def test_conflicts(self):
        self.assertEqual(self.accept(tenantReference=str(uuid4())),409)
        self.assertEqual(self.accept(revision=1),409)
        self.assertEqual(self.accept(reason="9"),422)
        self.assertEqual(self.accept(),202)
        self.assertEqual(self.accept(),200)
        self.assertEqual(self.accept(reason="1"),409)
        self.assertEqual(self.accept(cancellationId=str(uuid4())),409)
        self.assertEqual(self.db.execute("SELECT count(*) FROM cancellations").fetchone()[0],1)

    def test_restart_pending_and_callback(self):
        self.assertEqual(self.accept(),202)
        result=dict(chaveAcesso=self.key,tipoEvento="101101",registrado=True)
        transport=Mock(side_effect=[TimeoutError(),(404,b"{}"),
            (200,json.dumps(result | {"chaveAcesso":"0"*50})),(200,json.dumps(result))])
        send=Mock(side_effect=[503,200])
        for i in range(6):
            dispatch_cancel(self.db,Sefin(transport),"test",send)
            if i<3:
                send.assert_not_called()
            self.db.close()
            self.connect()
        self.assertEqual([c.args[0] for c in transport.call_args_list],["POST","GET","GET","GET"])
        self.assertEqual(send.call_count,2)
        self.assertEqual(send.call_args_list[0].args[1],send.call_args_list[1].args[1])
        self.assertEqual(json.loads(send.call_args.args[1])["status"],"cancelled")

    def test_rejected_attempt(self):
        self.assertEqual(self.accept(),202)
        original=self.obj["cancellationId"]
        retry=dict(previousId=original,cancellationId=str(uuid4()),reason="1")
        self.assertEqual(self.accept(**retry),409)
        transport=Mock(return_value=(400,'{"erros":[{"Codigo":"CANCEL_TESTE"}]}'))
        dispatch_cancel(self.db,Sefin(transport),"test",Mock(return_value=200))
        self.assertEqual(self.accept(**(retry | {"reason":"2"})),409)
        self.assertEqual(self.accept(**retry),202)
        self.db.close()
        self.connect()
        self.assertEqual(self.accept(**retry),200)
        self.assertEqual(self.accept(),200)
        self.assertEqual(self.accept(**(retry | {"cancellationId":str(uuid4())})),409)
        self.assertEqual(self.db.execute("SELECT count(distinct signed) FROM cancellations").fetchone()[0],2)
        self.assertEqual(transport.call_count,1)

    def test_tamper(self):
        raw,pem=signed_event(self.key,"2"*14,"2","2026-12-01T10:00:00-03:00")
        self.assertEqual(verify_internal(raw,pem,EVENT_SCHEMA),"PRE"+self.key+"101101")
        with self.assertRaises(xmlsec.Error):
            verify_internal(raw.replace(b"Servico",b"Registro"),pem,EVENT_SCHEMA)
