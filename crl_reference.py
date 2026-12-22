"""Independent lab witness for CRL revisions, Unix sockets only."""
from contextlib import closing
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import sqlite3
import sys
import ssl
import threading
import reference_backup as backup

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

IPC = Path("/run/crl-reference")
PRIVATE = Path("/reference-private")
WRITER = Path("/run/crl-writer/writer.key")
MAX = 4096


class ReferenceError(ValueError):
    pass


def require(condition):
    if not condition:
        raise ReferenceError("crl_reference_mismatch")


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":")).encode()


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def marker(state):
    return {"scope":sha(state["pins"]), "version":state["generation"],
            "digest":sha(state), "root":state["root"], "issuer":state["issuer"]}


def receive(stream):
    line = stream.readline(MAX+1)
    require(len(line)<=MAX and line.endswith(b"\n"))
    return json.loads(line)


def exchange(scope,operation="read",previous=None,target=None):
    # A signature must cover both the fresh challenge and the exact request.
    message = [secrets.token_hex(32),scope,operation,previous,target]
    try:
        mac = None
        if operation!="read":
            secret = WRITER.read_bytes()
            require(len(secret)==32)
            mac = hmac.digest(secret,canonical(message),"sha256").hex()
        verifier = Ed25519PublicKey.from_public_bytes((IPC/"witness.pub").read_bytes())
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            sock.connect(str(IPC/"reference.sock"))
            sock.sendall(canonical([message,mac])+b"\n")
            with sock.makefile("rb") as stream:
                result,signature = receive(stream)
        verifier.verify(bytes.fromhex(signature),canonical([message,result]))
        return result
    except (InvalidSignature,OSError,ValueError,TypeError,RecursionError):
        raise ReferenceError("crl_reference_unavailable") from None


def confirm(state):
    expected = marker(state)
    require(exchange(expected["scope"])==expected)


def advance(old,new,*,enroll=False):
    value = marker(new)
    operation = "enroll" if enroll else "advance"
    require(exchange(value["scope"],operation,marker(old) if old else None,value)==value)


def compare(previous,target,operation):
    require(type(target["version"]) is int and target["version"]>=1)
    if previous is None:
        require(operation=="enroll" or target["version"]==1)
        return
    require(operation=="advance" and target["version"]==previous["version"]+1)
    changed = False
    for ca in ("root","issuer"):
        before,after = previous[ca],target[ca]
        if before!=after:
            require(after["number"]>before["number"] and after["issued"]>=before["issued"])
            changed = True
    require(changed)


def commit(db,scope,operation,previous,target,key,secret):
    with db:
        db.execute("BEGIN IMMEDIATE")
        prior = backup.verified(db,key,secret)
        row = db.execute("SELECT checkpoint FROM revisions WHERE scope=? ORDER BY version DESC LIMIT 1",
                         (scope,)).fetchone()
        latest = json.loads(row[0]) if row else None
        if operation=="read":
            return latest
        require(target["scope"]==scope)
        if latest==target:
            return latest  # Lost acknowledgement, no additional revision.
        require(latest==previous)
        compare(latest,target,operation)
        db.execute("INSERT INTO revisions VALUES (?,?,?)",
                   (scope,target["version"],canonical(target)))
        # Persist the signed recovery point before SQLite commits or a reply can leave.
        backup.save(backup.snapshot(db,key,secret),key,prior)
        return target


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        try:
            message,mac = receive(self.rfile)
            nonce,scope,operation,previous,target = message
            require(operation in ("advance","read","enroll") and len(nonce)==64 and len(scope)==64)
            if isinstance(self.connection, ssl.SSLSocket):
                require(operation in self.connection.allowed_operations)
            if operation!="read":
                expected = hmac.digest(self.server.secret,canonical(message),"sha256").hex()
                require(hmac.compare_digest(expected,mac))
            with self.server.transaction:
                result = commit(self.server.db,scope,operation,previous,target,self.server.key,self.server.secret)
            signature = self.server.key.sign(canonical([message,result])).hex()
            self.wfile.write(canonical([result,signature])+b"\n")
        except Exception:
            # Do not leak client state or credentials in errors.
            return


def initialize():
    # Explicit, single-use provisioning. Serving never recreates a lost database.
    database = PRIVATE/"witness.sqlite"
    require(not any(PRIVATE.iterdir()) and not any(IPC.iterdir()) and not WRITER.exists())
    key = Ed25519PrivateKey.generate()
    secret = secrets.token_bytes(32)
    with closing(sqlite3.connect(database)) as db:
        db.execute("CREATE TABLE revisions(scope TEXT,version INTEGER,checkpoint BLOB NOT NULL,PRIMARY KEY(scope,version))")
        db.execute("CREATE TABLE identity(public BLOB PRIMARY KEY)")
        db.execute("INSERT INTO identity VALUES (?)",(key.public_key().public_bytes_raw(),))
        db.commit()
    (PRIVATE/"signing.key").write_bytes(key.private_bytes_raw())
    (PRIVATE/"writer.key").write_bytes(secret)
    (IPC/"witness.pub").write_bytes(key.public_key().public_bytes_raw())
    WRITER.write_bytes(secret)


def unix_listener():
    path = IPC/"reference.sock"
    if path.is_socket():
        path.unlink()
    return socketserver.UnixStreamServer(str(path),Handler)


def serve(listener=unix_listener):
    key = Ed25519PrivateKey.from_private_bytes((PRIVATE/"signing.key").read_bytes())
    secret = (PRIVATE/"writer.key").read_bytes()
    require(len(secret)==32)
    public = key.public_key().public_bytes_raw()
    require(public==(IPC/"witness.pub").read_bytes())
    with backup.exclusive(), (PRIVATE/"signing.key").open("rb") as lock, closing(
            sqlite3.connect((PRIVATE/"witness.sqlite").as_uri()+"?mode=rw",uri=True,check_same_thread=False)) as db:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(db.execute("SELECT public FROM identity").fetchall()==[(public,)])
        db.execute("PRAGMA synchronous=FULL")
        backup.verified(db,key,secret)
        with listener() as server:
            server.transaction = threading.Lock()
            server.db,server.key,server.secret = db,key,secret
            server.serve_forever()


if __name__=="__main__":
    os.umask(0o077)
    require(set(os.listdir("/sys/class/net"))=={"lo"})
    {"init":initialize,"serve":serve}[sys.argv[1]]()
