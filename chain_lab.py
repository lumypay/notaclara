"""Restricted synthetic client PKI. No system trust store, AIA or network."""
from datetime import datetime, timezone
from crl_store import active

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

# Private UUID-based test policy. Never a production policy.
LAB_POLICY = x509.ObjectIdentifier("2.25.301902474130592617181734036118987325248")
CNPJ_OTHER_NAME = x509.ObjectIdentifier("2.16.76.1.3.3")


def extension(obj, kind):
    return obj.extensions.get_extension_for_class(kind).value


def verify(directory, cert, chain, cnpj, read):
    now = datetime.now(timezone.utc)
    try:
        anchor = x509.load_der_x509_certificate(read(directory/"root.der",65536))
        if (len(chain) != 1 or anchor.subject != anchor.issuer
                or not anchor.not_valid_before_utc <= now < anchor.not_valid_after_utc):
            raise ValueError("invalid_path")
        anchor.verify_directly_issued_by(anchor)
        verifier = (PolicyBuilder().store(Store([anchor])).time(now)
                    .max_chain_depth(1).build_client_verifier())
        path = verifier.verify(cert,chain).chain
        if path != [cert,chain[0],anchor]:
            raise ValueError("wrong_path")
        for ca in path[1:]:
            usage = extension(ca,x509.KeyUsage)
            if not (extension(ca,x509.BasicConstraints).ca and usage.key_cert_sign and usage.crl_sign):
                raise ValueError("invalid_ca")
        ids = [item.value for item in extension(cert,x509.SubjectAlternativeName)
               if isinstance(item,x509.OtherName) and item.type_id == CNPJ_OTHER_NAME]
        policies = {p.policy_identifier for p in extension(cert,x509.CertificatePolicies)}
        if (ids != [b"\x0c\x0e"+cnpj.encode("ascii")] or policies != {LAB_POLICY}
                or not extension(cert,x509.KeyUsage).digital_signature
                or x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in extension(cert,x509.ExtendedKeyUsage)):
            raise ValueError("invalid_profile")
        root_list,issuer_list = active(directory,[anchor,chain[0]],read,now)
        if chain[0].serial_number in root_list or cert.serial_number in issuer_list:
            raise ValueError("revoked")
    except (InvalidSignature, UnsupportedAlgorithm, VerificationError, x509.ExtensionNotFound,
            x509.DuplicateExtension, x509.UnsupportedGeneralNameType, TypeError, ValueError, AttributeError):
        raise ValueError("invalid_chain") from None
