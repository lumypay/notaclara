"""Private IPv4 mTLS endpoint and local Unix relay for the lab CRL witness."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import stat
import sys
import threading

import crl_reference as ref

TLS = Path("/run/reference-tls")
ACCESS = {"reader":{"read"}, "publisher":{"read","advance"}, "registrar":{"read","enroll"}}
NETWORKS = (ipaddress.ip_network("127.0.0.0/8"),)


def address(config):
    ip = ipaddress.IPv4Address(config["address"])
    port = config["port"]
    ref.require(any(ip in network for network in NETWORKS))
    ref.require(type(port) is int and 1024<=port<=65535)
    return str(ip),port


def context(server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    if not server:
        ctx.hostname_checks_common_name = False
    key = TLS/"key.pem"
    attrs = key.lstat()
    ref.require(stat.S_ISREG(attrs.st_mode) and attrs.st_uid==os.geteuid() and not attrs.st_mode & 0o077)
    ctx.load_cert_chain(TLS/"cert.pem",key)
    ctx.load_verify_locations(cafile=TLS/"ca.pem")
    return ctx


def pin(sock):
    return hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()


def validate_pins(pins):
    ref.require(isinstance(pins,list) and pins and all(re.fullmatch("[0-9a-f]{64}",v) for v in pins))


class Endpoint(socketserver.ThreadingMixIn,socketserver.TCPServer):
    allow_reuse_address = True
    request_queue_size = 32
    daemon_threads = False

    def __init__(self,config):
        self.permitted = {}
        for role,values in config["clients"].items():
            validate_pins(values)
            for value in values:
                ref.require(value not in self.permitted)
                self.permitted[value] = ACCESS[role]
        ref.require(self.permitted)
        self.ctx = context(True)
        self.capacity = threading.BoundedSemaphore(16)
        super().__init__(address(config),ref.Handler)

    def process_request(self,request,client_address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,client_address)
        except Exception:
            self.capacity.release()
            raise

    def process_request_thread(self,request,client_address):
        try:
            request.settimeout(3)
            with self.ctx.wrap_socket(request,server_side=True) as secured:
                allowed = self.permitted.get(pin(secured))
                if allowed:
                    secured.allowed_operations = allowed
                    self.finish_request(secured,client_address)
        except (OSError,ValueError):
            pass
        finally:
            request.close()
            self.capacity.release()


class Forward(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        try:
            payload = self.rfile.readline(ref.MAX+1)
            if not payload.endswith(b"\n") or len(payload)>ref.MAX:
                return
            with socket.create_connection(self.server.destination,timeout=3) as raw:
                with self.server.ctx.wrap_socket(raw,server_hostname=self.server.name) as channel:
                    ref.require(pin(channel) in self.server.pins)
                    channel.sendall(payload)
                    with channel.makefile("rb") as incoming:
                        result = incoming.readline(ref.MAX+1)
                    if len(result)<=ref.MAX and result.endswith(b"\n"):
                        self.wfile.write(result)
        except (OSError,ValueError):
            # No local database or unauthenticated fallback.
            pass


def relay(config):
    name = config["serverName"]
    ref.require(isinstance(name,str) and 0<len(name)<=253)
    validate_pins(config["servers"])
    ctx = context(False)
    destination = address(config)
    path = ref.IPC/"reference.sock"
    if path.is_socket():
        path.unlink()
    with socketserver.UnixStreamServer(str(path),Forward) as server:
        server.destination,server.name = destination,name
        server.ctx,server.pins = ctx,config["servers"]
        server.serve_forever()


def main():
    os.umask(0o077)
    ref.require(os.geteuid()!=0)
    if sys.argv[1]=="probe":
        ref.exchange("0"*64)
        return
    config = json.loads((TLS/"config.json").read_text())
    if sys.argv[1]=="server":
        ref.serve(lambda:Endpoint(config))
    elif sys.argv[1]=="relay":
        relay(config)
    else:
        raise ValueError("invalid mode")


if __name__=="__main__":
    try:
        main()
    except Exception:
        raise SystemExit("reference_configuration_or_startup_failed") from None
