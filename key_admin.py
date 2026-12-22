"""Offline administrative operations, not exposed by the broker."""
import fcntl
import os
from pathlib import Path
import secrets
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.serialization import pkcs12

from a1 import Vault, Unavailable, fingerprint, private_file


def generate(path):
    path = Path(path)
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise Unavailable()
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as out:
        out.write(secrets.token_bytes(32))
        out.flush()
        os.fsync(out.fileno())


def rekey(source,directory,master):
    dest = Vault(directory,master,source.account,source.cnpj)
    if (source.directory == dest.directory or secrets.compare_digest(
            private_file(source.master,32),private_file(dest.master,32))
            or source.master.resolve().is_relative_to(dest.directory)
            or dest.master.resolve().is_relative_to(source.directory) or dest.path.exists()):
        raise Unavailable()
    with os.fdopen(os.open(source.directory/".lock",os.O_RDONLY|os.O_NOFOLLOW),"rb") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        key,cert,chain = source.load()
        password = secrets.token_urlsafe(32).encode()
        data = pkcs12.serialize_key_and_certificates(None,key,cert,chain,ser.BestAvailableEncryption(password))
        dest.install(data,password)
        result = fingerprint(dest.load()[1])
        if result != fingerprint(cert):
            raise Unavailable()
        return result


if __name__ == "__main__":
    import argparse
    import json
    parser = argparse.ArgumentParser()
    parser.add_argument("new_master")
    parser.add_argument("--from-config")
    parser.add_argument("--to-directory")
    args = parser.parse_args()
    if set(os.listdir("/sys/class/net"))!={"lo"}:
        raise SystemExit("loopback_required")
    try:
        if not args.from_config and not args.to_directory:
            generate(args.new_master)
        else:
            cfg = json.loads(private_file(args.from_config,65536))
            source = Vault(cfg["vaultDirectory"],cfg["masterFile"],cfg["account"],cfg["cnpj"])
            print(rekey(source,args.to_directory,args.new_master))
    except Exception:
        raise SystemExit("key_operation_failed") from None
