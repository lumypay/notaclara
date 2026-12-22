"""Synthetic test authorities only."""
import crl_store
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa


def authority(label, parent=None):
    key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,label)])
    now = datetime.now(timezone.utc)
    signer = parent[0] if parent else key
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(parent[1].subject if parent else subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(hours=4))
            .add_extension(x509.BasicConstraints(True,0 if parent else 1),True)
            .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),False)
            .sign(signer,hashes.SHA256()))
    return key,cert


def save(path,raw):
    path.touch(mode=0o600)
    path.write_bytes(raw)


def make_crl(ca,revoked=None,expired=False,signer=None,number=1,age=3):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca[1].subject)
               .last_update(now-timedelta(minutes=age))
               .next_update(now+timedelta(minutes=-1 if expired else 30)))
    if number is not None:
        builder = builder.add_extension(x509.CRLNumber(number),False)
    if revoked:
        item = (x509.RevokedCertificateBuilder().serial_number(revoked.serial_number)
                .revocation_date(now-timedelta(minutes=4)).build())
        builder = builder.add_revoked_certificate(item)
    return builder.sign(signer or ca[0],hashes.SHA256()).public_bytes(ser.Encoding.DER)


def crl(path,ca,revoked):
    return crl_store.publish(path.parent,{path.stem:make_crl(ca,revoked,number=2)})


def provision(directory, root=None):
    root = root or authority("LAB ROOT")
    issuer = authority("LAB INTERMEDIATE",root)
    directory.mkdir(mode=0o700)
    save(directory/"root.der",root[1].public_bytes(ser.Encoding.DER))
    save(directory/"issuer.der",issuer[1].public_bytes(ser.Encoding.DER))
    candidates = {"root":make_crl(root),"issuer":make_crl(issuer)}
    bootstrap = crl_store.pins([root[1],issuer[1]])+[crl_store.digest(raw) for raw in candidates.values()]
    crl_store.publish(directory,candidates,bootstrap=bootstrap)
    return root,issuer
