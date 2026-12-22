"""Offline, numbered full CRLs. Only an administrative update can advance the guard."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import crl_reference as witness
import hmac
import json
import os
from pathlib import Path
import stat
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

KINDS = ("root","issuer")
MAX = 1 << 20


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check(condition):
    if not condition:
        raise ValueError("invalid_crl_state")


def private(directory):
    owner = directory.parent.lstat()
    check(stat.S_ISDIR(owner.st_mode) and owner.st_uid==os.geteuid() and not owner.st_mode & 0o022)
    info = directory.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode & 0o077)


def persist(directory,name,raw,*,replace=False):
    # fsync the complete file before making it visible.
    with tempfile.NamedTemporaryFile(dir=directory,delete=False) as tmp:
        try:
            tmp.write(raw)
            tmp.flush()
            os.fsync(tmp.fileno())
            if replace:
                os.replace(tmp.name,directory/name)
            else:
                os.link(tmp.name,directory/name)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    fd = os.open(directory,os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked(directory,write):
    private(directory)
    guard = directory.parent/"crl-guard"
    private(guard)
    fd = os.open(guard,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        yield guard
    finally:
        os.close(fd)


def signed_list(raw,ca,now,*,legacy=False):
    check(0<len(raw)<=MAX)
    crl = x509.load_der_x509_crl(raw)
    check(crl.public_bytes(serialization.Encoding.DER)==raw)
    check(crl.issuer==ca.subject and crl.next_update_utc is not None
          and crl.last_update_utc<=now and (legacy or now<crl.next_update_utc)
          and crl.signature_hash_algorithm.name in ("sha256","sha384","sha512")
          and crl.is_signature_valid(ca.public_key()))
    check(not any(e.critical or isinstance(e.value,(x509.DeltaCRLIndicator,x509.IssuingDistributionPoint))
                  for e in crl.extensions))
    try:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        check(legacy)
        number = -1
    check((legacy or number>=0) and -1<=number<2**159)
    serials = set()
    for entry in crl:
        check(entry.serial_number not in serials and entry.revocation_date_utc<=now)
        check(not any(e.critical or isinstance(e.value,x509.CertificateIssuer) or
                      (isinstance(e.value,x509.CRLReason) and e.value.reason==x509.ReasonFlags.remove_from_crl)
                      for e in entry.extensions))
        serials.add(entry.serial_number)
    return {"number":number,"issued":int(crl.last_update_utc.timestamp()),"hash":digest(raw)},serials


def authorities(directory,read):
    result = [x509.load_der_x509_certificate(read(directory/(kind+".der"),65536)) for kind in KINDS]
    root,issuer = result
    check(root.subject==root.issuer and root.subject!=issuer.subject)
    root.verify_directly_issued_by(root)
    issuer.verify_directly_issued_by(root)
    now = datetime.now(timezone.utc)
    for ca in result:
        usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        check(ca.not_valid_before_utc<=now<ca.not_valid_after_utc and usage.crl_sign and usage.key_cert_sign
              and ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    return result


def pins(cas):
    return [ca.fingerprint(hashes.SHA256()).hex() for ca in cas]


def guard_key(guard,read):
    key = read(guard/"auth.key",32)
    check(len(key)==32)
    return key


def authenticated(guard,generation,read):
    raw = read(guard/f"{generation:016d}.state",MAX*2)
    check(hmac.compare_digest(raw[:32],hmac.digest(guard_key(guard,read),raw[32:],"sha256")))
    record = json.loads(raw[32:])
    check(record["generation"]==generation)
    return record,hashlib.sha256(raw).digest()


def local_checkpoint(guard,read):
    # Never search backwards if a generation is damaged or missing.
    checkpoint = read(guard.parent/"crl-floor",40)
    check(len(checkpoint)==40)
    generation = int.from_bytes(checkpoint[:8],"big")
    check(not (guard/f"{generation+1:016d}.state").exists())
    record,expected = authenticated(guard,generation,read)
    check(expected==checkpoint[8:])
    return record


def current(guard,read):
    record = local_checkpoint(guard,read)
    witness.confirm(record)
    return record


def status(directory):
    """Read-only diagnosis. No serials or raw certificate material."""
    from a1 import private_file as read
    with locked(Path(directory),False) as guard:
        record = local_checkpoint(guard,read)
        local = witness.marker(record)
        try:
            remote = witness.exchange(local["scope"])
        except witness.ReferenceError:
            return {"status":"unavailable","local":local["version"]}
        if remote is None:
            return {"status":"unregistered","local":local["version"]}
        if remote==local:
            checked_pair(Path(directory),authorities(Path(directory),read),record,read,datetime.now(timezone.utc))
            result = "current"
        elif remote["version"]>local["version"]:
            result = "rollback"
        elif remote["version"]<local["version"]:
            result = "reference_behind"
        else:
            result = "conflict"
        return {"status":result,"local":local["version"],"reference":remote["version"]}


def enroll(directory,expected):
    """Manual migration from an independently approved pre-witness checkpoint."""
    from a1 import private_file as read
    directory = Path(directory)
    with locked(directory,True) as guard:
        record = local_checkpoint(guard,read)
        check(witness.sha(record)==expected)
        checked_pair(directory,authorities(directory,read),record,read,datetime.now(timezone.utc))
        witness.advance(None,record,enroll=True)
        return record["generation"]


def checked_pair(directory,cas,state,read,now):
    check(state["pins"]==pins(cas))
    revoked = []
    for kind,ca in zip(KINDS,cas):
        meta = state[kind]
        raw = read(directory/(meta["hash"]+".crl"),MAX)
        check(digest(raw)==meta["hash"])
        actual,serials = signed_list(raw,ca,now)
        check(actual==meta and sorted(serials)==state[kind+"_revoked"])
        revoked.append(serials)
    return revoked


def finish(directory):
    """Advance only to the single already authenticated, interrupted generation."""
    from a1 import private_file as read
    directory = Path(directory)
    with locked(directory,True) as guard:
        floor = guard.parent/"crl-floor"
        generation = 1
        prior = None
        if floor.exists():
            previous = read(floor,40)
            check(len(previous)==40)
            generation = int.from_bytes(previous[:8],"big")+1
            prior,expected = authenticated(guard,generation-1,read)
            check(expected==previous[8:])
        check(not (guard/f"{generation+1:016d}.state").exists())
        state,expected = authenticated(guard,generation,read)
        checked_pair(directory,authorities(directory,read),state,read,datetime.now(timezone.utc))
        witness.advance(prior,state)
        persist(guard.parent,"crl-floor",generation.to_bytes(8,"big")+expected,replace=generation>1)
        return generation


def active(directory,cas,read,now):
    with locked(directory,False) as guard:
        state = current(guard,read)
        return checked_pair(directory,cas,state,read,now)


def publish(directory,candidates,*,bootstrap=None):
    """bootstrap requires trusted CA fingerprints and exact initial CRL digests."""
    from a1 import private_file as read
    directory = Path(directory)
    check(candidates and set(candidates)<=set(KINDS))
    cas = authorities(directory,read)
    if bootstrap is not None:
        check(set(candidates)==set(KINDS))
        check(bootstrap==pins(cas)+[digest(candidates[k]) for k in KINDS])
        check(not (directory.parent/"crl-floor").exists())
        now = datetime.now(timezone.utc)
        for k,ca in zip(KINDS,cas):
            new,serials = signed_list(candidates[k],ca,now)
            legacy_path = directory/(k+".crl")
            if legacy_path.exists():
                old,revoked = signed_list(read(legacy_path,MAX),ca,now,legacy=True)
                check(old["issued"]<=new["issued"] and revoked<=serials)
                check(old["number"]<new["number"] or old==new)
        private(directory)
        check(witness.exchange(witness.sha(pins(cas))) is None)
        guard = directory.parent/"crl-guard"
        guard.mkdir(mode=0o700)
        persist(guard,"auth.key",os.urandom(32))
    with locked(directory,True) as guard:
        prior = current(guard,read) if bootstrap is None else None
        check(not prior or prior["pins"]==pins(cas))
        state = {"pins":pins(cas),"generation":prior["generation"]+1 if prior else 1}
        now = datetime.now(timezone.utc)
        for kind,ca in zip(KINDS,cas):
            old = prior[kind] if prior else None
            raw = candidates[kind] if kind in candidates else read(directory/(old["hash"]+".crl"),MAX)
            meta,serials = signed_list(raw,ca,now)
            if old and meta!=old:
                check(meta["number"]>old["number"] and meta["issued"]>=old["issued"])
                # Synthetic full lists may never silently drop a revocation.
                check(set(prior[kind+"_revoked"])<=serials)
            state[kind] = meta
            state[kind+"_revoked"] = sorted(serials)
        data = json.dumps(state,sort_keys=True,separators=(",",":")).encode()
        check(len(data)+32<=MAX*2)
        for kind,raw in candidates.items():
            name = state[kind]["hash"]+".crl"
            if not (directory/name).exists() or read(directory/name,MAX)!=raw:
                persist(directory,name,raw,replace=True)
        if prior and all(prior[k]==state[k] for k in KINDS):
            return prior["generation"]
        # Append before advancing the checkpoint. Interrupted commits block reads.
        mac = hmac.digest(guard_key(guard,read),data,"sha256")
        persist(guard,f"{state['generation']:016d}.state",mac+data)
        witness.advance(prior,state)
        checkpoint = state["generation"].to_bytes(8,"big")+hashlib.sha256(mac+data).digest()
        persist(guard.parent,"crl-floor",checkpoint,replace=prior is not None)
        return state["generation"]


if __name__=="__main__":
    import argparse
    from a1 import private_file
    parser = argparse.ArgumentParser()
    parser.add_argument("directory",type=Path)
    for kind in KINDS:
        parser.add_argument("--"+kind,type=Path)
    parser.add_argument("--finish",action="store_true")
    parser.add_argument("--status",action="store_true")
    parser.add_argument("--enroll",metavar="APPROVED_STATE_SHA256")
    parser.add_argument("--bootstrap",nargs=4,metavar=("ROOT_SHA","ISSUER_SHA","ROOT_CRL_SHA","ISSUER_CRL_SHA"))
    args = parser.parse_args()
    if set(os.listdir("/sys/class/net"))!={"lo"}:
        raise SystemExit("loopback_required")
    try:
        values = {k:private_file(getattr(args,k),MAX) for k in KINDS if getattr(args,k)}
        if args.status:
            check(not values and not args.bootstrap and not args.enroll and not args.finish)
            result = status(args.directory)
            print(json.dumps(result,sort_keys=True))
            raise SystemExit(0 if result["status"]=="current" else 2)
        if args.enroll:
            check(not args.finish and not values and not args.bootstrap)
            print(enroll(args.directory,args.enroll))
        elif args.finish:
            check(not values and not args.bootstrap)
            print(finish(args.directory))
        else:
            print(publish(args.directory,values,bootstrap=args.bootstrap))
    except Exception:
        raise SystemExit("crl_update_refused") from None
