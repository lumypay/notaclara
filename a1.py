"""Encrypted credential store, restricted to synthetic PKCS#12 on Linux."""
from datetime import datetime, timezone
import fcntl
import chain_lab
import os
from pathlib import Path
import re
import stat
import tempfile
from uuid import UUID

from cryptography import x509
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import pkcs12

LIMIT = 1024 * 1024


class Unavailable(ValueError):
    def __init__(self):
        super().__init__("a1_unavailable")


def private_file(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        meta = os.fstat(f.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o077 or meta.st_nlink != 1 or meta.st_size > limit):
            raise Unavailable()
        return f.read(limit+1)


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


class Vault:
    def __init__(self, directory, master, account, cnpj):
        self.directory = Path(directory).resolve(strict=True)
        self.master = Path(master).absolute()
        meta = self.directory.stat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077
                or self.master.resolve().is_relative_to(self.directory)
                or not re.fullmatch(r"([0-9])\1{13}", cnpj)):
            raise Unavailable()
        self.account = str(UUID(account))
        self.cnpj = cnpj
        self.path = self.directory / (self.account+".a1enc")
        self.aad = f"lab-a1:v1:{self.account}:{cnpj}".encode()

    def cipher(self):
        meta = self.directory.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
            raise Unavailable()
        secret = private_file(self.master, 32)
        if len(secret) != 32:
            raise Unavailable()
        return AESGCM(secret)

    def validate(self, raw, password, *, allow_expired=False):
        if not raw or len(raw) > LIMIT:
            raise Unavailable()
        key, cert, chain = pkcs12.load_key_and_certificates(raw, password)
        now = datetime.now(timezone.utc)
        if (not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048 or not cert
                or cert.subject != x509.Name([x509.NameAttribute(
                    x509.NameOID.COMMON_NAME, "LAB A1 "+self.cnpj)])
                or cert.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)
                != key.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)
                or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not cert.not_valid_before_utc <= now
                or (not allow_expired and now >= cert.not_valid_after_utc)):
            raise Unavailable()
        # Old metadata is readable solely for a fingerprint-matched replacement.
        if not allow_expired:
            chain_lab.verify(self.master.parent/"trust",cert,chain,self.cnpj,private_file)
        return key, cert, chain

    def _read(self, *, allow_expired=False):
        raw = private_file(self.path, LIMIT+28)
        if len(raw) < 29:
            raise Unavailable()
        plain = self.cipher().decrypt(raw[:12],raw[12:],self.aad)
        return self.validate(plain,None,allow_expired=allow_expired)

    def load(self):
        try:
            return self._read()
        except (OSError, ValueError, TypeError, InvalidTag, UnsupportedAlgorithm, x509.ExtensionNotFound):
            raise Unavailable() from None

    def install(self, data, password, *, previous=None):
        """Compare and swap the active certificate. No password is retained."""
        try:
            if not password:
                raise Unavailable()
            key, cert, chain = self.validate(data,password)
            with os.fdopen(os.open(self.directory/".lock", os.O_RDWR | os.O_CREAT |
                                   os.O_NOFOLLOW, 0o600), "r+b") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                if self.path.exists():
                    old = self._read(allow_expired=True)[1]
                    if fingerprint(old) == fingerprint(cert):
                        return fingerprint(cert)
                    if previous != fingerprint(old):
                        raise Unavailable()
                elif previous is not None:
                    raise Unavailable()
                plain = pkcs12.serialize_key_and_certificates(None,key,cert,chain,ser.NoEncryption())
                if len(plain)>LIMIT:
                    raise Unavailable()
                nonce = os.urandom(12)
                blob = nonce + self.cipher().encrypt(nonce, plain, self.aad)
                with tempfile.NamedTemporaryFile(dir=self.directory,delete=False) as out:
                    try:
                        out.write(blob)
                        out.flush()
                        os.fsync(out.fileno())
                        os.replace(out.name,self.path)
                        fd = os.open(self.directory,os.O_DIRECTORY)
                        try:
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                    finally:
                        Path(out.name).unlink(missing_ok=True)
                return fingerprint(cert)
        except (OSError, ValueError, TypeError, InvalidTag, UnsupportedAlgorithm, x509.ExtensionNotFound):
            raise Unavailable() from None

    def configure_tls(self, context):
        key, cert, chain = self.load()
        with os.fdopen(os.memfd_create("lab-client",os.MFD_CLOEXEC),"w+b") as stream:
            os.fchmod(stream.fileno(),0o600)
            for item in [cert,*chain]:
                stream.write(item.public_bytes(ser.Encoding.PEM))
            stream.write(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
            stream.flush()
            context.load_cert_chain(f"/proc/self/fd/{stream.fileno()}")


if __name__ == "__main__":
    import argparse
    import sys
    parser = argparse.ArgumentParser(description="Synthetic A1 only. PFX on stdin, password on fd 3.")
    for arg in ("directory","master","account","cnpj"):
        parser.add_argument(arg)
    parser.add_argument("--previous")
    args = parser.parse_args()
    if set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("loopback_required")
    try:
        vault = Vault(args.directory,args.master,args.account,args.cnpj)
        with os.fdopen(3,"rb") as source:
            password = source.readline(4097).rstrip(b"\r\n")
        print(vault.install(sys.stdin.buffer.read(LIMIT+1),password,previous=args.previous))
    except (OSError,ValueError):
        raise SystemExit("a1_unavailable") from None
