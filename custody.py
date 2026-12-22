"""Linux-only, per-account signing and mTLS broker. No private key RPC."""
import base64
import json
import os
from pathlib import Path
import socket
import socketserver
import stat
import signal
import struct

from cryptography.hazmat.primitives import serialization

from a1 import Vault, Unavailable, private_file
from assinatura import sign_root, verify_internal
from nacional import NS, SCHEMA, xml
from restricted import MutualTLS
from schemas import parse_document
from sefin import unpack

BOUND = 3_000_000
EVENT = SCHEMA.with_name("pedRegEvento_v1.02.xsd")
N = "{"+NS+"}"


def peer(sock):
    return struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]


def encode(raw):
    return base64.b64encode(raw).decode("ascii")


def decode(text):
    return base64.b64decode(text,validate=True)


def write(sock, fields):
    raw = json.dumps(fields,separators=(",",":")).encode()
    if len(raw)>BOUND:
        raise Unavailable()
    sock.sendall(struct.pack("!I",len(raw))+raw)


def read(sock):
    def exact(size):
        data = bytearray()
        while len(data)<size:
            chunk = sock.recv(min(size-len(data),65536))
            if not chunk:
                raise Unavailable()
            data.extend(chunk)
        return data
    size, = struct.unpack("!I",exact(4))
    if not 0<size<=BOUND:
        raise Unavailable()
    return json.loads(exact(size))


class Custody:
    """Client used by the worker. The server UID is independent of socket ownership."""
    def __init__(self, path, uid, account, cnpj):
        self.path, self.uid, self.account, self.cnpj = str(path),uid,account,cnpj

    def request(self, operation, *fields):
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
                sock.settimeout(35)
                sock.connect(self.path)
                if peer(sock)!=self.uid:
                    raise Unavailable()
                write(sock,[self.account,self.cnpj,operation,*fields])
                result = read(sock)
                if not isinstance(result,list):
                    raise Unavailable()
                return result
        except (OSError,ValueError,RecursionError,TypeError):
            raise Unavailable() from None

    def ready(self):
        if self.request("ready") != [True]:
            raise Unavailable()

    def sign(self,root,schema):
        raw,pem = map(decode,self.request("sign",encode(xml.tostring(root))))
        verify_internal(raw,pem,schema)
        if (xml.tostring(xml.fromstring(raw)[0],method="c14n",exclusive=True) !=
                xml.tostring(root[0],method="c14n",exclusive=True)):
            raise Unavailable()
        return raw,pem

    def __call__(self,method,path,body):
        status,data = self.request("tls",method,path,encode(body) if body is not None else None)
        return status,decode(data)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            if peer(self.request)!=self.server.allowed_uid:
                raise Unavailable()
            result = self.server.dispatch(*read(self.request))
        except Exception:
            # Never return request data, exception strings or secret paths.
            result = None
        try:
            write(self.request,result)
        except OSError:
            pass


class Broker(socketserver.UnixStreamServer):
    def __init__(self,path,uid,vault,tls):
        self.allowed_uid,self.vault = uid,vault
        self.transport = MutualTLS(vault=vault,**tls)
        vault.load()
        super().__init__(str(path),Handler)

    def dispatch(self,account,cnpj,op,*fields):
        v = self.vault
        if (account,cnpj)!=(v.account,v.cnpj):
            raise Unavailable()
        if op=="ready" and not fields:
            v.load()
            return [True]
        if op=="sign":
            value, = fields
            raw = decode(value)
            if len(raw)>1_000_000:
                raise Unavailable()
            tag = xml.fromstring(raw,xml.XMLParser(resolve_entities=False,no_network=True)).tag
            kind,schema = {N+"DPS":("DPS",SCHEMA),N+"pedRegEvento":("pedRegEvento",EVENT)}[tag]
            root = parse_document(raw,kind)
            if len(root)!=1 or (schema==EVENT and root[0].find(N+"e101101") is None):
                raise Unavailable()
            signed,pem = sign_root(root,schema,vault=v)
            return [encode(signed),encode(pem)]
        if op!="tls":
            raise Unavailable()
        method,path,payload = fields
        body = decode(payload) if payload is not None else None
        if method=="POST":
            is_dps = path=="/nfse"
            field = "dpsXmlGZipB64" if is_dps else "pedidoRegistroEventoXmlGZipB64"
            obj = json.loads(body)
            if set(obj)!={field}:
                raise Unavailable()
            raw = unpack(obj[field])
            pem = v.load()[1].public_bytes(serialization.Encoding.PEM)
            info = parse_document(raw,"DPS" if is_dps else "pedRegEvento")[0]
            verify_internal(raw,pem,SCHEMA if is_dps else EVENT)
            if is_dps:
                if info.findtext(N+"prest/"+N+"CNPJ")!=cnpj:
                    raise Unavailable()
            elif (info.findtext(N+"CNPJAutor")!=cnpj or info.find(N+"e101101") is None
                  or path!="/nfse/"+info.findtext(N+"chNFSe")+"/eventos"):
                raise Unavailable()
        if path.startswith("/dps/") and path[16:30]!=cnpj:
            raise Unavailable()
        status,reply = self.transport(method,path,body)
        return [status,encode(reply)]


def run(settings):
    if set(os.listdir("/sys/class/net"))!={"lo"}:
        raise Unavailable()
    cfg = json.loads(private_file(settings,65536))
    uid = cfg["workerUid"]
    path = Path(cfg["socket"])
    parent = path.parent.stat()
    if (type(uid) is not int or uid<=0 or uid==os.geteuid() or not path.is_absolute()
            or parent.st_uid!=os.geteuid() or parent.st_mode & 0o022):
        raise Unavailable()
    vault = Vault(cfg["vaultDirectory"],cfg["masterFile"],cfg["account"],cfg["cnpj"])
    os.umask(0o077)
    def stop(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM,stop)
    with Broker(path,uid,vault,cfg["tls"]) as server:
        try:
            os.chmod(path,0o660)
            server.serve_forever()
        finally:
            if stat.S_ISSOCK(path.lstat().st_mode):
                path.unlink()


if __name__=="__main__":
    import sys
    try:
        run(sys.argv[1])
    except Exception:
        raise SystemExit("custody_unavailable") from None
