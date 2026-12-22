import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import crl_reference as ref
import reference_backup as b
import retention


class Backups(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        folders = ("STORE","ARCHIVE","FLOOR","DEST")
        paths = {name:root/name for name in folders}
        for path in paths.values():
            path.mkdir(mode=0o700)
        mappings = patch.multiple(b,**paths,OFFLINE=root/"key",RECIPIENT=root/"recipient",PUBLIC=root/"pin")
        mappings.start()
        self.addCleanup(mappings.stop)
        b.keygen()
        self.secret = b.secrets.token_bytes(32)
        self.key = Ed25519PrivateKey.generate()
        b.append(b.PUBLIC,self.key.public_key().public_bytes_raw())
        b.append(b.STORE/"signing.key",self.key.private_bytes_raw())
        b.append(b.STORE/"writer.key",self.secret)
        self.db = sqlite3.connect(b.STORE/"witness.sqlite")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE identity(public BLOB PRIMARY KEY)")
        self.db.execute("INSERT INTO identity VALUES (?)",(b.PUBLIC.read_bytes(),))
        self.db.execute("CREATE TABLE revisions(scope TEXT,version INTEGER,checkpoint BLOB,PRIMARY KEY(scope,version))")
        self.db.commit()
        self.stores = {kind:retention.Store(path,kind,b.PUBLIC.read_bytes(),b.recipient()[1],b.ARCHIVE)
                       for kind,path in (("sealed",b.ARCHIVE),("receipt",b.FLOOR))}
        local = patch.object(retention,"submit",lambda kind,n,data:self.stores[kind].put(n,data))
        local.start()
        self.addCleanup(local.stop)
        self.raw = b.snapshot(self.db,self.key,self.secret)
        b.save(self.raw,self.key,None)
        self.record = dict(scope="a"*64,version=1,digest="b"*64,root=dict(number=1,hash="c"*64,issued=1),
                           issuer=dict(number=1,hash="d"*64,issued=1))

    def advance(self):
        return ref.commit(self.db,self.record["scope"],"advance",None,self.record,self.key,self.secret)

    def test_duplicate_and_altered_archive(self):
        for _ in range(2):
            self.assertEqual(self.advance(),self.record)
        self.assertEqual(b.head()[0]["number"],2)
        newest = b.sealed(2).read_bytes()
        for sensitive in (self.key.private_bytes_raw(),self.secret,self.secret.hex().encode(),
                          self.key.private_bytes_raw().hex().encode(),b.encode(self.record)):
            self.assertNotIn(sensitive,newest)
        b.sealed(2).chmod(0o600)
        b.sealed(2).write_bytes(newest[:-1]+bytes([newest[-1]^1]))
        with self.assertRaises(InvalidSignature):
            b.recover(2)
        b.sealed(2).write_bytes(b.sealed(1).read_bytes())
        with self.assertRaises(b.Blocked):
            b.recover(2)
        self.assertFalse((b.DEST/"private").exists())

    def test_stale_or_missing_receipt(self):
        self.advance()
        b.receipt(2).chmod(0o600)
        b.receipt(2).write_bytes(b.receipt(1).read_bytes())
        with self.assertRaises(b.Blocked):
            b.recover(2)
        b.receipt(2).unlink()
        with self.assertRaises(b.Blocked):
            b.recover(1)
        self.assertFalse((b.DEST/"private").exists())

    def test_wrong_offline_key(self):
        correct = b.OFFLINE.read_bytes()
        original_public = b.RECIPIENT.read_bytes()
        b.OFFLINE.unlink()
        b.RECIPIENT.unlink()
        b.keygen()
        b.RECIPIENT.write_bytes(original_public)
        with self.assertRaises(b.Blocked):
            b.recover(1)
        self.assertFalse((b.DEST/"private").exists())
        b.OFFLINE.write_bytes(correct)
        self.assertEqual(b.recover(1),1)
        with self.assertRaises(b.Blocked):
            b.recover(1)

    def test_failure_before_snapshot(self):
        with patch.object(b,"append",side_effect=OSError("simulated")):
            with self.assertRaises(OSError):
                self.advance()
        self.assertEqual(self.db.execute("SELECT count(*) FROM revisions").fetchone(),(0,))
        self.assertEqual(b.verified(self.db,self.key,self.secret)[0]["number"],1)
        self.advance()
        self.assertEqual(b.head()[0]["number"],2)

    def test_failure_after_sealing(self):
        append = b.append
        def interrupt(path,raw):
            if path.parent==b.FLOOR:
                raise OSError("simulated")
            append(path,raw)
        with patch.object(b,"append",interrupt):
            with self.assertRaises(OSError):
                self.advance()
        with self.assertRaises(b.Blocked):
            b.recover(1)
        self.assertEqual(b.finish(2),2)
        with self.assertRaises(b.Blocked):
            b.finish(2)
        with self.assertRaises(b.Blocked):
            b.verified(self.db,self.key,self.secret)
        self.assertEqual(b.recover(2),2)
        with patch.object(b,"STORE",b.DEST/"private"):
            raw,_ = b.inventory()
            self.assertEqual(json.loads(raw)["records"],[self.record])
            self.assertEqual(b.sha(raw),b.head()[0]["state"])
