import json
import threading
import hmac
from http.client import HTTPConnection
from runtime import api as serve, Tenant, callback
from http.server import BaseHTTPRequestHandler, HTTPServer
import test_restricted
import test_a1
import tests_pki
import crl_store
from a1 import private_file
from restricted import RestrictedSefin
from custody import Custody,Broker
from assinatura import verify_internal
from sefin import Pending
from cryptography.hazmat.primitives import serialization as ser
import os
import secrets
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

from gateway import Gateway, OPERATIONS
from migration import migrate_queue
from postgres import Postgres, DatabaseError
from conciliacao import run_due
from sefin import Sefin

DSN = "host=127.0.0.1 user=postgres dbname=postgres connect_timeout=3"
OLD = "/tmp/prior.sqlite"
DATA = json.loads(Path("example-v2.json").read_text())


class Queue(unittest.TestCase):
    def connect(self, account, provision=True):
        db = Postgres(DSN,account,provision=provision)
        self.addCleanup(db.close)
        return db

    def test_sqlite_import(self):
        a = os.environ["TEST_ACCOUNT"]
        db = self.connect(a)
        with self.assertRaises(ValueError):
            migrate_queue(OLD,self.connect(str(uuid4())))
        self.assertTrue(migrate_queue(OLD,db))
        self.assertFalse(migrate_queue(OLD,db))
        old = sqlite3.connect(OLD)
        self.addCleanup(old.close)
        for table in ("jobs","attempts","reconciliation"):
            self.assertEqual(db.execute("SELECT * FROM "+table),old.execute("SELECT * FROM "+table).fetchall())
        db.close()
        db = self.connect(a,False)
        calls = []
        def unavailable(verb,path,body):
            calls.append(verb)
            return 503, "{}"
        run_due(db,Sefin(unavailable),"test",None,None,now=2)
        self.assertEqual(calls,["GET"])
        self.assertEqual(db.execute("SELECT runs FROM reconciliation"),[(3,)])
        self.assertEqual(db.execute("SELECT nextval(pg_get_serial_sequence('jobs','seq'))"),[(2,)])

    def test_http_to_tls(self):
        a = str(uuid4())
        db = self.connect(a)
        key, secret = secrets.token_hex(32),secrets.token_hex(32)
        gateway = Gateway({a:(key,db)},issuers={a:("1"*14,"00042")})
        receiver = serve(gateway,0)
        self.addCleanup(receiver.server_close)
        thread = threading.Thread(target=receiver.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(receiver.shutdown)
        ref = str(uuid4())
        body = dict(reference=ref,tenantReference=a,sourceReference=str(uuid4()),fiscal=DATA)
        def post():
            conn = HTTPConnection("127.0.0.1",receiver.server_port,timeout=5)
            try:
                conn.request("POST","/requests",json.dumps(body),
                             {"Content-Type":"application/json","Authorization":"Bearer "+key,
                              "Idempotency-Key":ref})
                res = conn.getresponse()
                return res.status, json.loads(res.read())
            finally:
                conn.close()
        body["fiscal"] = DATA | {"issue":DATA["issue"] | {"series":"00043"}}
        self.assertEqual(post()[0],403)
        body["fiscal"] = DATA
        status, value = post()
        self.assertEqual(status,202)
        self.assertEqual(post(),(200,value))
        fixture = test_restricted.Restricted
        fixture.setUpClass()
        self.addCleanup(fixture.doClassCleanups)
        callbacks = []
        class Receiver(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass

            def do_POST(self):
                if self.path != "/events":
                    return self.send_error(404)
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                ts = self.headers["x-notaclara-timestamp"]
                signature = hmac.digest(secret.encode(),ts.encode()+b"."+raw,"sha256").hex()
                callbacks.append((signature == self.headers["x-notaclara-signature"],json.loads(raw)))
                self.send_response(204)
                self.end_headers()

        target = HTTPServer(("127.0.0.1",0),Receiver)
        self.addCleanup(target.server_close)
        threading.Thread(target=target.serve_forever,daemon=True).start()
        self.addCleanup(target.shutdown)
        directory = fixture.directory
        store = test_a1.store(directory,a)
        _,issuer = tests_pki.provision(directory/"trust",fixture.ca)
        pfx,password,cert = test_a1.synthetic(issuer)
        store.install(pfx,password)
        path = directory/"broker.sock"
        server = Broker(path,os.getuid(),store,{"port":fixture.port,"ca":directory/"ca"})
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        db.vault = Custody(path,os.getuid(),a,store.cnpj)
        db.vault.ready()
        client = RestrictedSefin(db.vault,(directory/"server").read_bytes())
        tenant = Tenant(db,client,secret,callback(target.server_port))
        tenant.tick()
        tenant.tick()
        self.assertEqual(len(callbacks),1)
        self.assertTrue(callbacks[0][0])
        self.assertEqual(callbacks[0][1]["status"],"issued")
        self.assertEqual(callbacks[0][1]["requestId"],ref)
        self.assertEqual(db.execute("SELECT count(*) FROM signed_dps"),[(1,)])
        signed = db.execute("SELECT document FROM signed_dps").fetchone()[0]
        verify_internal(signed,cert.public_bytes(ser.Encoding.PEM))
        self.assertEqual(db.execute("SELECT access_key FROM invoices"),[(test_restricted.KEY,)])
        self.assertEqual(db.execute("SELECT delivered FROM jobs"),[(1,)])
        self.assertEqual(fixture.peers[-1],cert.public_bytes(ser.Encoding.DER))
        second,passwd,replacement = test_a1.synthetic(issuer)
        store.install(second,passwd,previous=test_a1.fingerprint(cert))
        client.request("GET","/dps/"+fixture.identifier)
        self.assertEqual(fixture.peers[-1],replacement.public_bytes(ser.Encoding.DER))
        calls = len(fixture.calls)
        trust = directory/"trust"
        before = crl_store.current(directory/"crl-guard",private_file)
        replay = (trust/(before["issuer"]["hash"]+".crl")).read_bytes()
        tests_pki.crl(trust/"issuer.crl",issuer,revoked=replacement)
        with self.assertRaises(ValueError):
            crl_store.publish(trust,{"issuer":replay})
        with self.assertRaises(Pending):
            client.request("GET","/dps/"+fixture.identifier)
        self.assertEqual(len(fixture.calls),calls)
        store.path.unlink()
        with self.assertRaises(Pending):
            client.request("GET","/dps/"+fixture.identifier)
        self.assertEqual(len(fixture.calls),calls)

    def test_database_roles(self):
        a,b = str(uuid4()),str(uuid4())
        admin = self.connect(a)
        other = self.connect(b)
        role = "lab_" + uuid4().hex
        admin.execute("CREATE ROLE "+role+" LOGIN")
        admin.execute("GRANT USAGE ON SCHEMA "+admin.schema+" TO "+role)
        admin.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA "+admin.schema+" TO "+role)
        admin.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA "+admin.schema+" TO "+role)
        limited = Postgres(DSN.replace("user=postgres","user="+role),a)
        self.addCleanup(limited.close)
        self.assertEqual(limited.execute("SELECT count(*) FROM jobs"),[(0,)])
        with self.assertRaises(DatabaseError):
            limited.execute("SELECT * FROM "+other.schema+".jobs")
        with self.assertRaises(DatabaseError):
            limited.execute("DROP TABLE jobs")

    def test_accounts(self):
        a,b = str(uuid4()),str(uuid4())
        x,y = self.connect(a),self.connect(b)
        k,l = secrets.token_hex(32),secrets.token_hex(32)
        api = Gateway({a:(k,x),b:(l,y)})
        with self.assertRaises(ValueError):
            Gateway({a:(k,x), b:(k,y)})
        ref = str(uuid4())
        body = dict(reference=ref,tenantReference=a,sourceReference=str(uuid4()),fiscal=DATA)
        def send(api, path="/requests", token=k, data=body):
            return api.post(path,{"Authorization":"Bearer "+token,"Idempotency-Key":ref},
                            json.dumps(data).encode())
        for path in OPERATIONS:
            self.assertEqual(send(api,path,"bad")[0],401)
            self.assertEqual(send(api,path,l)[0],403)
        second = Gateway({a:(k,self.connect(a,False))})
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(send,(api,second)))
        self.assertEqual(sorted(r[0] for r in results),[200,202])
        self.assertEqual(results[0][1],results[1][1])
        self.assertEqual(y.execute("SELECT count(*) FROM jobs"),[(0,)])
        self.assertEqual(send(api,token=l,data=body|{"tenantReference":b})[0],202)
        self.assertNotEqual(x.execute("SELECT provider FROM jobs"), y.execute("SELECT provider FROM jobs"))
        with self.assertRaises(DatabaseError):
            with x:
                x.execute("UPDATE jobs SET account=?",(b,))
        self.assertEqual(x.execute("SELECT account FROM jobs"),[(a,)])
        self.assertFalse(x.execute("SELECT 1 FROM jobs WHERE data=?",("a' OR true --",)))


if __name__ == "__main__":
    unittest.main()
