import json
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock

import fila
import cancelamento
from conciliacao import recover, run_due, setup
from sefin import Sefin


class Scheduler(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=tmp.name+"/test.sqlite"
        self.connect()
        self.transport=Mock(side_effect=AssertionError("no external calls"))
        self.send=Mock(return_value=200)
        self.add_job("a")

    def connect(self):
        self.db=sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        fila.setup(self.db)
        cancelamento.setup_cancel(self.db)
        setup(self.db)

    def add_job(self, name):
        with self.db:
            self.db.execute("""INSERT INTO jobs(ref,source,account,provider,event,payload)
                VALUES(?,?,?,?,?,?)""",(name,name,"acc",name,name,json.dumps({"eventId":name}).encode()))

    def tick(self,t):
        run_due(self.db,Sefin(self.transport),"secret",self.send,str,now=t)
        self.transport.assert_not_called()

    def test_backoff_restart(self):
        self.send.side_effect=[503,TimeoutError(),200]
        self.tick(100)
        self.db.close()
        self.connect()
        self.tick(101)
        self.assertEqual(self.send.call_count,1)
        self.tick(102)
        self.tick(105)
        self.assertEqual(self.send.call_count,2)
        self.tick(106)
        self.tick(999)
        self.assertEqual(self.send.call_count,3)
        self.assertEqual(len({x.args[1] for x in self.send.call_args_list}),1)
        self.assertEqual(self.db.execute("SELECT count(*) FROM reconciliation").fetchone()[0],0)

    def test_isolation_and_expiry(self):
        self.add_job("b")
        self.add_job("c")
        self.send.side_effect=[ValueError(),200,200,200]
        with self.db:
            self.db.execute("INSERT INTO reconciliation(kind,event,lease,expires) VALUES('jobs','c','old',105)")
        self.tick(100)
        self.assertEqual(self.send.call_count,2)
        self.assertEqual(self.db.execute("SELECT phase FROM reconciliation WHERE event='a'").fetchone()[0],"error")
        self.tick(104)
        self.assertEqual(self.send.call_count,3)
        self.tick(105)
        self.assertEqual(self.send.call_count,4)

    def test_replay_authorization(self):
        self.tick(100)
        body=dict(tenantReference="acc",reference="a",revision=1,operation="issue",operationId="a")
        def query(token="test",**changes):
            return recover(self.db,"test",{"Authorization":"Bearer "+token},
                           json.dumps(body | changes))[0]
        self.assertEqual(query("wrong"),401)
        self.assertEqual(query(tenantReference="other"),404)
        self.assertEqual(query(revision=2),404)
        self.assertEqual(query(operationId="other"),422)
        self.tick(101)
        self.assertEqual(self.send.call_count,1)
        self.assertEqual(query(),200)
        self.assertEqual(query(),200)
        self.tick(102)
        self.assertEqual(self.send.call_count,2)
        self.assertEqual(self.send.call_args_list[0].args[1],self.send.call_args_list[1].args[1])

    def test_manual_dedup_and_lease(self):
        from uuid import uuid4
        self.send.side_effect=[503,503,200]
        self.tick(100)
        data=dict(tenantReference="acc",reference="a",revision=1,
                  operation="issue",operationId="a",actionId=str(uuid4()))
        def query():
            return recover(self.db,"test",{"Authorization":"Bearer test"},json.dumps(data))[0]
        self.assertEqual(query(),200)
        self.tick(101)
        self.assertEqual(self.send.call_count,2)
        self.db.close()
        self.connect()
        self.assertEqual(query(),200)
        self.tick(102)
        self.assertEqual(self.send.call_count,2)
        with self.db:
            self.db.execute("UPDATE reconciliation SET expires=9999999999,lease='other'")
        data["actionId"]=str(uuid4())
        self.assertEqual(query(),200)
        self.tick(110)
        self.assertEqual(self.send.call_count,2)
        self.assertEqual(self.db.execute("SELECT count(*) FROM manual_checks").fetchone()[0],2)

    def test_unknown_not_created(self):
        from uuid import uuid4
        data=dict(tenantReference="acc",reference="unknown",revision=1,
                  operation="issue",operationId="unknown",actionId=str(uuid4()))
        self.assertEqual(recover(self.db,"test",{"Authorization":"Bearer test"},
                                 json.dumps(data))[0],404)
        self.assertEqual(self.db.execute("SELECT count(*) FROM manual_checks").fetchone()[0],0)
        self.assertEqual(self.db.execute("SELECT count(*) FROM jobs").fetchone()[0],1)
