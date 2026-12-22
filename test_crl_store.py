from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from a1 import Vault, Unavailable, private_file
import crl_store
from cryptography.hazmat.primitives.serialization import Encoding
import test_a1
import tests_pki


class Updates(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.v = test_a1.store(self.base,str(uuid4()))
        self.trust = self.base/"trust"
        self.guard = self.base/"crl-guard"
        self.root,self.ca = tests_pki.provision(self.trust)
        raw,pw,self.leaf = test_a1.synthetic(self.ca)
        self.v.install(raw,pw)
        self.first = crl_store.current(self.guard,private_file)

    def publish(self,**changes):
        return crl_store.publish(self.trust,changes)

    def blob(self,meta):
        return self.trust/(meta["hash"]+".crl")

    def test_bootstrap_pins(self):
        directory = self.base/"other"
        directory.mkdir(mode=0o700)
        trust = directory/"trust"
        trust.mkdir(mode=0o700)
        root = tests_pki.authority("LAB ROOT")
        issuer = tests_pki.authority("LAB ISSUER",root)
        for name,ca in (("root.der",root),("issuer.der",issuer)):
            tests_pki.save(trust/name,ca[1].public_bytes(Encoding.DER))
        pair = dict(root=tests_pki.make_crl(root),issuer=tests_pki.make_crl(issuer))
        expected = crl_store.pins([root[1],issuer[1]])+[crl_store.digest(x) for x in pair.values()]
        with self.assertRaises(ValueError):
            crl_store.publish(trust,pair,bootstrap=expected[:-1]+["0"*64])
        self.assertFalse((directory/"crl-guard").exists())
        self.assertEqual(crl_store.publish(trust,pair,bootstrap=expected),1)
        with self.assertRaises(ValueError):
            crl_store.publish(trust,pair,bootstrap=expected)

    def test_atomic_monotonic_both(self):
        root = tests_pki.make_crl(self.root,number=3)
        issuer = tests_pki.make_crl(self.ca,number=4)
        broken = issuer[:-1]+bytes([issuer[-1]^1])
        with self.assertRaises(ValueError):
            self.publish(root=root,issuer=broken)
        self.assertEqual(crl_store.current(self.guard,private_file),self.first)
        self.assertEqual(self.publish(root=root,issuer=issuer),2)
        self.assertEqual(self.publish(issuer=issuer,root=root),2)
        for bad in (tests_pki.make_crl(self.ca,number=3),
                    tests_pki.make_crl(self.ca,number=4,age=2),
                    tests_pki.make_crl(self.ca,number=5,age=5),
                    tests_pki.make_crl(self.ca,number=None),
                    tests_pki.make_crl(self.ca,number=5,age=-1),root,broken):
            with self.assertRaises(ValueError):
                self.publish(issuer=bad)
        with self.assertRaises(ValueError):
            self.publish(root=self.blob(self.first["root"]).read_bytes())
        self.v.load()

    def test_revoked_restart_and_checkpoint(self):
        old = self.blob(self.first["issuer"]).read_bytes()
        floor = self.base/"crl-floor"
        previous = floor.read_bytes()
        new = tests_pki.make_crl(self.ca,revoked=self.leaf,number=2)
        self.publish(issuer=new)
        reopened = Vault(self.v.directory,self.v.master,self.v.account,self.v.cnpj)
        for raw in (old,tests_pki.make_crl(self.ca,number=3)):
            with self.assertRaises(ValueError):
                self.publish(issuer=raw)
        with self.assertRaises(Unavailable):
            reopened.load()
        current = crl_store.current(self.guard,private_file)
        self.blob(current["issuer"]).write_bytes(old)
        with self.assertRaises(Unavailable):
            reopened.load()
        self.assertEqual(self.publish(issuer=new),2)
        self.assertEqual(self.blob(current["issuer"]).read_bytes(),new)
        floor.write_bytes(previous)
        with self.assertRaises(Unavailable):
            reopened.load()
        with self.assertRaises(ValueError):
            self.publish(issuer=old)

    def test_state_missing_or_tampered(self):
        self.publish(root=tests_pki.make_crl(self.root,number=2))
        state = self.guard/"0000000000000002.state"
        raw = state.read_bytes()
        state.write_bytes(raw[:-1]+b"!")
        with self.assertRaises(Unavailable):
            self.v.load()
        state.unlink()
        with self.assertRaises(Unavailable):
            self.v.load()

    def test_concurrent(self):
        signed = tests_pki.make_crl(self.ca,number=2)
        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(list(pool.map(lambda _:self.publish(issuer=signed),range(4))),[2]*4)
            a = pool.submit(self.publish,issuer=tests_pki.make_crl(self.ca,number=3))
            b = pool.submit(self.publish,root=tests_pki.make_crl(self.root,number=9))
            self.assertEqual(sorted([a.result(),b.result()]),[3,4])
        pair = crl_store.current(self.guard,private_file)
        self.assertEqual((pair["root"]["number"],pair["issuer"]["number"]),(9,3))
        self.v.load()

    def test_interrupted_commit(self):
        save = crl_store.persist
        def interrupt(directory,name,raw,**options):
            if name=="crl-floor":
                raise OSError("test_interruption")
            save(directory,name,raw,**options)
        with patch.object(crl_store,"persist",interrupt):
            with self.assertRaises(OSError):
                self.publish(issuer=tests_pki.make_crl(self.ca,number=2,revoked=self.leaf))
        with self.assertRaises(Unavailable):
            self.v.load()
        self.assertEqual(crl_store.finish(self.trust),2)
        with self.assertRaises(Unavailable):
            self.v.load()
        with self.assertRaises(FileNotFoundError):
            crl_store.finish(self.trust)
        self.assertEqual(crl_store.current(self.guard,private_file)["generation"],2)

    def test_cli(self):
        candidate = self.base/"candidate"
        tests_pki.save(candidate,tests_pki.make_crl(self.root,number=7))
        cmd = [sys.executable,"-B","crl_store.py",str(self.trust),"--root",str(candidate)]
        for _ in range(2):
            result = subprocess.run(cmd,capture_output=True)
            self.assertEqual((result.returncode,result.stdout),(0,b"2\n"))
        candidate.write_bytes(self.blob(self.first["root"]).read_bytes())
        result = subprocess.run(cmd,capture_output=True)
        self.assertEqual(result.stderr,b"crl_update_refused\n")
        self.assertNotEqual(result.returncode,0)
        self.v.load()
