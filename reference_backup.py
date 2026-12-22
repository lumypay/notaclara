"""Offline recovery and synchronous sealed snapshots for the lab witness."""
import argparse
from contextlib import closing,contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import tempfile

from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STORE = Path("/reference-private")
ARCHIVE = Path("/reference-backups")
FLOOR = Path("/reference-control")
PUBLIC = Path("/run/crl-reference/witness.pub")
RECIPIENT = Path("/run/recovery-public/recipient.der")
OFFLINE = Path("/recovery-key/private.der")
DEST = Path("/recovered")
LIMIT = 24*1024*1024
DOMAIN = b"nfse-lab/reference/v1/"
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=DOMAIN)


class Blocked(ValueError):
    pass


def check(condition):
    if not condition:
        raise Blocked("reference_backup_blocked")


def encode(value):
    return json.dumps(value,sort_keys=True,separators=(",",":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path,limit=LIMIT,private=False):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and 0<info.st_size<=limit)
        if private:
            check(info.st_uid==os.geteuid() and not info.st_mode & 0o077)
        raw = stream.read(limit+1)
        check(len(raw)==info.st_size)
        return raw


def sync(directory):
    fd = os.open(directory,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def append(path,data):
    if path.parent in (ARCHIVE,FLOOR):
        import retention
        kind = "sealed" if path.parent==ARCHIVE else "receipt"
        number = int(path.stem)
        check(path.name==retention.filename(number,kind))
        retention.submit(kind,number,data)
        check(read(path)==data)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.link(stream.name,path)
        finally:
            Path(stream.name).unlink(missing_ok=True)
    sync(path.parent)


def recipient():
    raw = read(RECIPIENT,4096)
    key = ser.load_der_public_key(raw)
    check(isinstance(key,rsa.RSAPublicKey) and key.key_size==3072)
    return key,sha(raw)


def keygen():
    check(not OFFLINE.exists() and not RECIPIENT.exists())
    key = rsa.generate_private_key(public_exponent=65537,key_size=3072)
    append(OFFLINE,key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
    append(RECIPIENT,key.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))
    return recipient()[1]


def snapshot(db,key,secret):
    public = key.public_key().public_bytes_raw()
    check(len(secret)==32 and public==read(PUBLIC,32))
    check(db.execute("SELECT public FROM identity").fetchall()==[(public,)])
    rows = []
    for scope,version,payload in db.execute(
            "SELECT scope,version,checkpoint FROM revisions ORDER BY scope,version"):
        item = json.loads(payload)
        check(item["scope"]==scope and item["version"]==version and encode(item)==payload)
        rows.append(item)
    raw = encode({"identity":public.hex(),"key":key.private_bytes_raw().hex(),
                  "writer":secret.hex(),"records":rows})
    check(len(raw)<LIMIT-4096)
    return raw


def latest(directory,suffix):
    files = sorted(directory.glob("*."+suffix))
    if files:
        check(files[-1].name==f"{len(files):016d}."+suffix)
    return len(files)


def receipt(number):
    return FLOOR/f"{number:016d}.receipt"


def sealed(number):
    return ARCHIVE/f"{number:016d}.sealed"


def validate(number,previous):
    blob = read(sealed(number))
    check(len(blob)>64+384+12+16)
    public = read(PUBLIC,32)
    Ed25519PublicKey.from_public_bytes(public).verify(blob[:64],DOMAIN+blob[64:])
    header,body = blob[64:].split(b"\n",1)
    meta = json.loads(header)
    check(meta["format"]==1 and meta["number"]==number and meta["previous"]==previous
          and meta["identity"]==public.hex() and meta["recipient"]==recipient()[1])
    return meta,header,body,sha(blob).encode()


def head():
    number = latest(FLOOR,"receipt")
    check(number>0 and number==latest(ARCHIVE,"sealed"))
    previous = read(receipt(number-1),64).decode() if number>1 else None
    meta,header,body,digest = validate(number,previous)
    check(read(receipt(number),64)==digest)
    return meta,header,body,digest


def save(raw,key,prior):
    number = prior[0]["number"]+1 if prior else 1
    check(latest(FLOOR,"receipt")==latest(ARCHIVE,"sealed")==number-1)
    pub,fingerprint = recipient()
    header = encode({"format":1,"number":number,"identity":key.public_key().public_bytes_raw().hex(),
                     "recipient":fingerprint,"previous":prior[3].decode() if prior else None,
                     "state":sha(raw)})
    dek,nonce = secrets.token_bytes(32),secrets.token_bytes(12)
    body = pub.encrypt(dek,OAEP)+nonce+AESGCM(dek).encrypt(nonce,raw,header)
    content = header+b"\n"+body
    append(sealed(number),key.sign(DOMAIN+content)+content)
    meta,_,_,digest = validate(number,prior[3].decode() if prior else None)
    check(meta["state"]==sha(raw))
    append(receipt(number),digest)
    return number


@contextmanager
def exclusive():
    # The control volume must be shared with any alternative instance or recovery job.
    fd = os.open(FLOOR,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verified(db,key,secret):
    before = head()
    check(before[0]["state"]==sha(snapshot(db,key,secret)))
    return before


def inventory():
    key = Ed25519PrivateKey.from_private_bytes(read(STORE/"signing.key",32,True))
    secret = read(STORE/"writer.key",32,True)
    with closing(sqlite3.connect((STORE/"witness.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        check(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)])
        return snapshot(db,key,secret),key


def recover(number):
    meta,header,body,digest = head()
    check(meta["number"]==number and not (DEST/"private").exists())
    private = ser.load_der_private_key(read(OFFLINE,4096,True),password=None)
    check(private.public_key().public_numbers()==recipient()[0].public_numbers())
    dek = private.decrypt(body[:384],OAEP)
    raw = AESGCM(dek).decrypt(body[384:396],body[396:],header)
    check(sha(raw)==meta["state"])
    data = json.loads(raw)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data["key"]))
    writer = bytes.fromhex(data["writer"])
    with tempfile.TemporaryDirectory(dir=DEST) as tmp:
        stage = Path(tmp)
        append(stage/"signing.key",key.private_bytes_raw())
        append(stage/"writer.key",writer)
        with closing(sqlite3.connect(stage/"witness.sqlite")) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE identity(public BLOB PRIMARY KEY)")
            db.execute("INSERT INTO identity VALUES (?)",(key.public_key().public_bytes_raw(),))
            db.execute("CREATE TABLE revisions(scope TEXT,version INTEGER,checkpoint BLOB NOT NULL,PRIMARY KEY(scope,version))")
            db.executemany("INSERT INTO revisions VALUES (?,?,?)",
                           [(r["scope"],r["version"],encode(r)) for r in data["records"]])
            db.commit()
            check(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)])
            check(snapshot(db,key,writer)==raw)
        sync(stage)
        check(head()[3]==digest and not (DEST/"private").exists())
        stage.rename(DEST/"private")
        sync(DEST)
    return number


def finish(n):
    check(n==latest(ARCHIVE,"sealed") and n==latest(FLOOR,"receipt")+1)
    _,_,_,digest = validate(n,read(receipt(n-1),64).decode() if n>1 else None)
    append(receipt(n),digest)
    return n


def import_previous(expected):
    """Validate an entire signed legacy chain before appending a single object."""
    import retention
    archive,control = Path("/previous-backups"),Path("/previous-control")
    total = latest(control,"receipt")
    check(total>0 and total==latest(archive,"sealed"))
    committed,stored = latest(FLOOR,"receipt"),latest(ARCHIVE,"sealed")
    check(committed<=stored<=committed+1 and stored<=total)
    previous = None
    public = read(PUBLIC,32)
    recipient_id = recipient()[1]
    approved = []
    for n in range(1,total+1):
        blob = read(archive/sealed(n).name)
        previous = retention.validate(blob,n,previous,public,recipient_id)
        check(read(control/receipt(n).name,64)==previous)
        approved.append(previous)
        if n<=stored:
            check(retention.digest(read(sealed(n)))==previous)
        if n<=committed:
            check(read(receipt(n),64)==previous)
    check(previous.decode()==expected)
    for n in range(committed+1,total+1):
        blob = read(archive/sealed(n).name)
        digest = read(control/receipt(n).name,64)
        check(retention.digest(blob)==digest==approved[n-1])
        if n>stored:
            append(sealed(n),blob)
        append(receipt(n),digest)
    check(head()[3].decode()==expected)
    return total


def main():
    os.umask(0o077)
    check(set(os.listdir("/sys/class/net"))=={"lo"})
    parser = argparse.ArgumentParser()
    parser.add_argument("action",choices=["keygen","inventory","adopt","status","restore","finish","import"])
    parser.add_argument("confirm",nargs="?")
    args = parser.parse_args()
    if args.action=="keygen":
        return keygen()
    with exclusive():
        if args.action=="import":
            return import_previous(args.confirm)
        if args.action=="status":
            return head()[0]["number"]
        if args.action=="restore":
            return recover(int(args.confirm))
        if args.action=="finish":
            return finish(int(args.confirm))
        with (STORE/"signing.key").open("rb") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            raw,key = inventory()
            if args.action=="inventory":
                return sha(raw)
            check(args.confirm==sha(raw))
            return save(raw,key,None)


if __name__=="__main__":
    try:
        print(main())
    except Exception:
        raise SystemExit("reference_backup_blocked") from None
