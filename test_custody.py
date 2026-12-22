import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser

from a1 import Unavailable, fingerprint
from custody import Custody
import test_a1
import tests_pki
import crl_store
import key_admin


class Trust(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.v = test_a1.store(self.base,str(uuid4()))
        self.trust = self.base/"trust"
        self.root,self.issuer = tests_pki.provision(self.trust)
        raw,pw,self.cert = test_a1.synthetic(self.issuer)
        self.current = self.v.install(raw,pw)

    def test_invalid_chain_or_profile(self):
        foreign = tests_pki.authority("LAB INTERMEDIATE",tests_pki.authority("LAB ROOT"))
        for raw,pw,_ in (test_a1.synthetic(foreign),test_a1.synthetic(self.root),
                         test_a1.synthetic(self.issuer,cnpj="2"*14),
                         test_a1.synthetic(self.issuer,policy=x509.ObjectIdentifier("1.2.3.4"))):
            with self.assertRaises(Unavailable):
                self.v.install(raw,pw,previous=self.current)
        self.assertEqual(fingerprint(self.v.load()[1]),self.current)
        tests_pki.save(self.trust/"root.der",foreign[1].public_bytes(ser.Encoding.DER))
        with self.assertRaises(Unavailable):
            self.v.load()

    def test_revocation_and_recovery(self):
        tests_pki.crl(self.trust/"issuer.crl",self.issuer,revoked=self.cert)
        with self.assertRaises(Unavailable):
            self.v.load()
        data,pw,new = test_a1.synthetic(self.issuer)
        self.v.install(data,pw,previous=self.current)
        self.assertEqual(fingerprint(self.v.load()[1]),fingerprint(new))
        tests_pki.crl(self.trust/"root.crl",self.root,revoked=self.issuer[1])
        with self.assertRaises(Unavailable):
            self.v.load()

    def test_rekey(self):
        new = self.base/"new"
        new.mkdir(mode=0o700)
        key = self.base/"master2"
        key_admin.generate(key)
        with self.assertRaises(FileExistsError):
            key_admin.generate(key)
        duplicate = self.base/"duplicate"
        tests_pki.save(duplicate,self.v.master.read_bytes())
        with self.assertRaises(Unavailable):
            key_admin.rekey(self.v,new,duplicate)
        original = self.v.path.read_bytes()
        self.assertEqual(key_admin.rekey(self.v,new,key),self.current)
        self.assertEqual(self.v.path.read_bytes(),original)
        self.assertNotEqual((new/self.v.path.name).read_bytes(),original)
        with self.assertRaises(Unavailable):
            key_admin.rekey(self.v,new,key)
        with self.assertRaises(Unavailable):
            test_a1.Vault(new,self.v.master,self.v.account,self.v.cnpj).load()

    def test_crls_required(self):
        from a1 import private_file
        state = crl_store.current(self.base/"crl-guard",private_file)
        for kind,ca in (("root",self.root),("issuer",self.issuer)):
            path = self.trust/(state[kind]["hash"]+".crl")
            good = path.read_bytes()
            path.unlink()
            with self.assertRaises(Unavailable):
                self.v.load()
            for raw in (tests_pki.make_crl(ca,expired=True,number=2),
                        tests_pki.make_crl(ca,signer=tests_pki.authority("LAB WRONG")[0],number=2)):
                with self.assertRaises(ValueError):
                    crl_store.publish(self.trust,{kind:raw})
                tests_pki.save(path,raw)
                with self.assertRaises(Unavailable):
                    self.v.load()
            crl_store.publish(self.trust,{kind:good})
        self.v.load()

    @unittest.skipUnless(os.geteuid()==0,"isolated Docker root required for distinct worker UID")
    def test_distinct_users(self):
        self.base.chmod(0o710)
        os.chown(self.base,0,65534)
        sock = self.base/"custody.sock"
        conf = self.base/"config"
        settings = dict(account=self.v.account,cnpj=self.v.cnpj,workerUid=65534,socket=str(sock),
                        vaultDirectory=str(self.v.directory),masterFile=str(self.v.master),
                        tls=dict(port=1,ca=str(self.trust/"root.der")))
        tests_pki.save(conf,json.dumps(settings).encode())
        broker = subprocess.Popen([sys.executable,"-B","custody.py",str(conf)],group=65534)
        self.addCleanup(broker.wait,5)
        self.addCleanup(broker.terminate)
        for _ in range(200):
            if sock.exists() and sock.stat().st_mode & 0o060:
                break
            self.assertIsNone(broker.poll())
            time.sleep(.01)
        self.assertTrue(sock.exists())
        # Even root cannot use this endpoint through the wrong peer UID.
        with self.assertRaises(Unavailable):
            Custody(sock,0,self.v.account,self.v.cnpj).ready()
        def worker(mode):
            result = subprocess.run([sys.executable,"-B","tests/isolated_worker.py",str(sock),
                                     self.v.account,self.v.cnpj,mode],env={"PYTHONPATH":"/lab"},
                                    user=65534,group=65534,extra_groups=[],timeout=10)
            self.assertEqual(result.returncode,0)
        worker("active")
        tests_pki.crl(self.trust/"issuer.crl",self.issuer,revoked=self.cert)
        worker("revoked")
