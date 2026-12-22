import copy
from pathlib import Path
import secrets
import socket
import tempfile
import unittest
from unittest.mock import patch

import crl_reference as witness


def record():
    return {"generation":1,"pins":[secrets.token_hex(32),secrets.token_hex(32)],
            "root":{"number":1,"issued":100,"hash":"a"*64},
            "issuer":{"number":1,"issued":100,"hash":"b"*64}}


class Reference(unittest.TestCase):
    def test_branches_and_retries(self):
        start = record()
        witness.advance(None,start)
        other = copy.deepcopy(start)
        other["issuer"]["hash"] = "c"*64
        with self.assertRaises(witness.ReferenceError):
            witness.confirm(other)
        with self.assertRaises(witness.ReferenceError):
            witness.advance(None,other,enroll=True)
        next_state = copy.deepcopy(start)
        next_state["generation"] = 2
        next_state["issuer"].update(number=2,hash="d"*64)
        for _ in range(2):
            witness.advance(start,next_state)
        with self.assertRaises(witness.ReferenceError):
            witness.advance(None,start,enroll=True)
        stale = copy.deepcopy(next_state)
        stale["generation"] = 3
        stale["issuer"].update(number=1)
        with self.assertRaises(witness.ReferenceError):
            witness.advance(next_state,stale)
        witness.confirm(next_state)

    def test_replay(self):
        active = record()
        witness.advance(None,active)
        scope = witness.marker(active)["scope"]
        message = ["0"*64,scope,"read",None,None]
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.connect(str(witness.IPC/"reference.sock"))
            sock.sendall(witness.canonical([message,None])+b"\n")
            with sock.makefile("rb") as stream:
                captured = witness.receive(stream)
        self.assertEqual(captured[0],witness.marker(active))
        with patch.object(witness,"receive",return_value=captured):
            with self.assertRaises(witness.ReferenceError):
                witness.confirm(active)

    def test_incorrect_writer(self):
        active = record()
        mount = witness.IPC
        with tempfile.TemporaryDirectory() as temp:
            ipc = Path(temp)
            for name in ("reference.sock","witness.pub"):
                (ipc/name).symlink_to(mount/name)
            (ipc/"writer.key").write_bytes(secrets.token_bytes(32))
            with patch.object(witness,"IPC",ipc), patch.object(witness,"WRITER",ipc/"writer.key"):
                with self.assertRaises(witness.ReferenceError):
                    witness.advance(None,active)
        self.assertIsNone(witness.exchange(witness.marker(active)["scope"]))

    def test_read_only_without_writer(self):
        active = record()
        witness.advance(None,active)
        mount = witness.IPC
        with tempfile.TemporaryDirectory() as temp:
            ipc = Path(temp)
            for name in ("reference.sock","witness.pub"):
                (ipc/name).symlink_to(mount/name)
            with patch.object(witness,"IPC",ipc), patch.object(witness,"WRITER",ipc/"writer.key"):
                witness.confirm(active)
                with self.assertRaises(witness.ReferenceError):
                    witness.advance(None,active)
