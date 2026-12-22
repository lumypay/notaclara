"""Assinatura exclusiva de prévias internas com identidade efêmera."""
from datetime import datetime, timedelta, timezone

import xmlsec
from schemas import schema as validator
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from nacional import NS, SCHEMA, preview, xml


def sign_fixture(data, number, original=None, *, vault=None):
    root = xml.fromstring(preview(data, number, original).encode())
    return sign_root(root, SCHEMA, vault=vault)


def sign_root(root, schema, *, vault=None):
    info = root[0]
    if info.findtext(f"{{{NS}}}tpAmb") != "2":
        raise ValueError("restricted_only")
    if vault is not None:
        cnpj = info.findtext(f"{{{NS}}}prest/{{{NS}}}CNPJ") or info.findtext(f"{{{NS}}}CNPJAutor")
        if cnpj != vault.cnpj:
            raise ValueError("wrong_issuer")
        if hasattr(vault,"sign"):
            return vault.sign(root,schema)
        private, cert, _ = vault.load()
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "LAB SEM VALOR FISCAL")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(private.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(minutes=15))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(private, hashes.SHA256()))
    pem = cert.public_bytes(ser.Encoding.PEM)
    key = xmlsec.Key.from_memory(private.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()), xmlsec.KeyFormat.PEM)
    key.load_cert_from_memory(pem, xmlsec.KeyFormat.CERT_PEM)
    t = xmlsec.Transform
    template = xmlsec.template
    node = template.create(root, t.C14N, t.RSA_SHA256, ns="ds")
    root.append(node)
    ref = template.add_reference(node, t.SHA256, uri="#" + info.get("Id"))
    template.add_transform(ref, t.ENVELOPED)
    template.add_transform(ref, t.C14N)
    template.add_x509_data(template.ensure_key_info(node))
    xmlsec.tree.add_ids(root, ["Id"])
    ctx = xmlsec.SignatureContext()
    ctx.key = key
    ctx.sign(node)
    raw = xml.tostring(root, encoding="UTF-8")
    verify_internal(raw, pem, schema)
    return raw, pem


def verify_internal(raw, pem, schema=SCHEMA):
    root = xml.fromstring(raw, xml.XMLParser(resolve_entities=False, no_network=True))
    validator(schema).assertValid(root)
    ds = "{http://www.w3.org/2000/09/xmldsig#}"
    if (len(root) != 2 or root[1].tag != ds + "Signature"
            or root[0].findtext(f"{{{NS}}}tpAmb") != "2"):
        raise ValueError("invalid_dps")
    refs = root[1].findall(f"{ds}SignedInfo/{ds}Reference")
    if len(refs) != 1 or refs[0].get("URI") != "#" + root[0].get("Id"):
        raise ValueError("invalid_reference")
    xmlsec.tree.add_ids(root, ["Id"])
    ctx = xmlsec.SignatureContext()
    ctx.key = xmlsec.Key.from_memory(pem, xmlsec.KeyFormat.CERT_PEM)
    ctx.verify(root[1])
    return root[0].get("Id")
