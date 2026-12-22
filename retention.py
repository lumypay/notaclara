"""Single-purpose, create-only storage for one reference identity on Linux."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import stat
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path("/retained")
SOURCE = Path("/reference-backups")
PUBLIC = Path("/run/crl-reference/witness.pub")
RECIPIENT = Path("/run/recovery-public/recipient.der")
LIMIT = 24*1024*1024
DOMAIN = b"nfse-lab/reference/v1/"
MAGIC = b"PUT1"
HEADER = struct.Struct("!4sQI")


def require(ok):
    if not ok:
        raise ValueError("retention_refused")


def filename(number,kind):
    require(type(number) is int and 0<number<10**16 and kind in ("sealed","receipt"))
    return f"{number:016d}.{kind}"


def read(path,limit=LIMIT):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        meta = os.fstat(f.fileno())
        require(stat.S_ISREG(meta.st_mode) and 0<meta.st_size<=limit)
        data = f.read(limit+1)
        require(len(data)==meta.st_size)
        return data


def digest(raw):
    return hashlib.sha256(raw).hexdigest().encode()


def validate(raw,number,previous,public,recipient):
    require(64+384+12+16<len(raw)<=LIMIT)
    Ed25519PublicKey.from_public_bytes(public).verify(raw[:64],DOMAIN+raw[64:])
    header = json.loads(raw[64:].split(b"\n",1)[0])
    require(header["format"]==1 and header["number"]==number
            and header["previous"]==(previous.decode() if previous else None)
            and header["identity"]==public.hex() and header["recipient"]==recipient)
    return digest(raw)


def material(kind,number,data,previous,public,recipient,source):
    if kind=="sealed":
        validate(data,number,previous,public,recipient)
    else:
        require(len(data)==64)
        blob = read(source/filename(number,"sealed"))
        require(data==validate(blob,number,previous,public,recipient))


def catalog(root,kind,public,recipient,source):
    previous = None
    files = sorted(root.glob("*."+kind))
    for number,path in enumerate(files,1):
        require(path.name==filename(number,kind))
        require(stat.S_IMODE(path.lstat().st_mode)==0o400)
        raw = read(path)
        material(kind,number,raw,previous,public,recipient,source)
        previous = digest(raw) if kind=="sealed" else raw
    return len(files),previous


def create(root,name,data):
    # The object has no pathname until all bytes have been flushed. No overwrite.
    directory = os.open(root,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        with os.fdopen(os.open(root,os.O_TMPFILE|os.O_WRONLY,0o400),"wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.link(f"/proc/self/fd/{f.fileno()}",name,dst_dir_fd=directory,follow_symlinks=True)
        os.fsync(directory)
    finally:
        os.close(directory)


class Store:
    def __init__(self,root,kind,public,recipient,source=SOURCE):
        self.root,self.kind,self.source = root,kind,source
        self.public,self.recipient = public,recipient
        self.number,self.previous = catalog(root,kind,public,recipient,source)

    def put(self,number,data):
        name = filename(number,self.kind)
        if number==self.number:
            require(read(self.root/name)==data)
            return digest(data)
        require(number==self.number+1)
        material(self.kind,number,data,self.previous,self.public,self.recipient,self.source)
        create(self.root,name,data)
        self.number = number
        self.previous = digest(data) if self.kind=="sealed" else data
        return digest(data)


def exact(sock,size):
    value = bytearray()
    while len(value)<size:
        part = sock.recv(min(size-len(value),65536))
        require(part)
        value.extend(part)
    return bytes(value)


def endpoint(kind):
    return f"/run/retain-{kind}/append.sock"


def submit(kind,number,data):
    filename(number,kind)
    require(0<len(data)<=LIMIT)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(15)
        sock.connect(endpoint(kind))
        sock.sendall(HEADER.pack(MAGIC,number,len(data)))
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
        require(exact(sock,64)==digest(data))


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        try:
            uid = struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]
            require(uid==os.geteuid())
            magic,number,size = HEADER.unpack(exact(sock,HEADER.size))
            require(magic==MAGIC and 0<size<=LIMIT)
            if self.server.store.kind=="receipt":
                require(size==64)
            data = exact(sock,size)
            require(sock.recv(1)==b"")
            sock.sendall(self.server.store.put(number,data))
        except Exception:
            # No untrusted payload or path in errors.
            return


def serve(kind):
    import retention_guard
    require(kind in ("sealed","receipt") and set(os.listdir("/sys/class/net"))=={"lo"})
    os.umask(0o077)
    fd = os.open(ROOT/".retention.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        store = Store(ROOT,kind,read(PUBLIC,32),digest(read(RECIPIENT,4096)).decode())
        path = Path(endpoint(kind))
        if path.is_socket():
            path.unlink()
        with socketserver.UnixStreamServer(str(path),Handler) as server:
            server.store = store
            retention_guard.restrict()
            server.serve_forever()
    finally:
        os.close(fd)


if __name__=="__main__":
    try:
        serve(sys.argv[1])
    except Exception:
        raise SystemExit("retention_startup_refused") from None
