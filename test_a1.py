from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import tests_pki
from chain_lab import LAB_POLICY, CNPJ_OTHER_NAME
import tempfile
import unittest
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from a1 import Vault, Unavailable, fingerprint
from assinatura import sign_fixture, verify_internal
from cancelamento import signed_event, EVENT_SCHEMA
from nacional import NS, xml, preview

CNPJ = "1"*14
DATA = json.loads(Path("example-v2.json").read_text())


def synthetic(ca, *, policy=LAB_POLICY,cnpj=CNPJ,name="LAB A1 "+CNPJ, expired=False):
    private = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,name)])
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(ca[1].subject if ca else subject)
            .public_key(private.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(days=2))
            .not_valid_after(now+dt.timedelta(hours=-1 if expired else 1))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
            .add_extension(x509.KeyUsage(True,True,False,False,False,False,False,False,False),True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),False)
            .add_extension(x509.CertificatePolicies([x509.PolicyInformation(policy,None)]),False)
            .add_extension(x509.SubjectAlternativeName([x509.OtherName(CNPJ_OTHER_NAME,b"\x0c\x0e"+cnpj.encode())]),False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca[0].public_key()),False)
            .sign(ca[0],hashes.SHA256()))
    password = secrets.token_hex(24).encode()
    pfx = pkcs12.serialize_key_and_certificates(b"lab",private,cert,[ca[1]] if ca else [],
                                                ser.BestAvailableEncryption(password))
    return pfx,password,cert


def store(directory,account):
    root = Path(directory)
    vault = root/"store"
    vault.mkdir(mode=0o700)
    master = root/"master"
    master.touch(mode=0o600)
    master.write_bytes(os.urandom(32))
    return Vault(vault,master,account,CNPJ)


class Credentials(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.v = store(tmp.name,str(uuid4()))
        self.trust = self.v.master.parent/"trust"
        self.root,self.issuer = tests_pki.provision(self.trust)
        self.pfx,self.password,self.cert = synthetic(self.issuer)
        self.active = self.v.install(self.pfx,self.password)

    def test_no_plaintext_and_binding(self):
        blob = self.v.path.read_bytes()
        self.assertEqual(self.v.path.stat().st_mode & 0o777,0o600)
        for secret in (self.pfx,self.password,self.cert.public_bytes(ser.Encoding.DER),b"PRIVATE KEY"):
            self.assertNotIn(secret,blob)
        self.assertEqual(list(self.v.directory.glob("*.a1enc")),[self.v.path])
        for account,cnpj in [(str(uuid4()),CNPJ),(self.v.account,"2"*14)]:
            other = Vault(self.v.directory,self.v.master,account,cnpj)
            if other.path != self.v.path:
                other.path.touch(mode=0o600)
                other.path.write_bytes(blob)
            with self.assertRaises(Unavailable):
                other.load()
        self.v.path.write_bytes(blob[:-1]+bytes([blob[-1]^1]))
        with self.assertRaises(Unavailable):
            sign_fixture(DATA,1,vault=self.v)

    def test_rotation(self):
        old = self.v.path.read_bytes()
        self.assertEqual(self.v.install(self.pfx,self.password),self.active)
        self.assertEqual(self.v.path.read_bytes(),old)
        pfx,password,cert = synthetic(self.issuer)
        for bad in (None,"stale"):
            with self.assertRaises(Unavailable):
                self.v.install(pfx,password,previous=bad)
        self.assertEqual(self.v.install(pfx,password,previous=self.active),fingerprint(cert))
        reopened = Vault(self.v.directory,self.v.master,self.v.account,CNPJ)
        self.assertEqual(fingerprint(reopened.load()[1]),fingerprint(cert))
        pem = cert.public_bytes(ser.Encoding.PEM)
        signed, signer = sign_fixture(DATA,1,vault=reopened)
        self.assertEqual(signer,pem)
        verify_internal(signed,pem)
        event, signer = signed_event("2"*50,CNPJ,"1","2026-12-02T10:16:00-03:00",vault=reopened)
        self.assertEqual(signer,pem)
        verify_internal(event,pem,EVENT_SCHEMA)
        with self.assertRaises(ValueError):
            signed_event("2"*50,"2"*14,"1","2026-12-02T10:16:00-03:00",vault=reopened)

    def test_invalid_preserves_active(self):
        for pfx,password in ((self.pfx,b"wrong"),(b"invalid",self.password),
                             synthetic(self.issuer,expired=True)[:2],synthetic(self.issuer,name="LAB A1 "+"3"*14)[:2],
                             synthetic(self.issuer,name="TESTE SEM MARCADOR")[:2]):
            with self.assertRaisesRegex(Unavailable,"^a1_unavailable$"):
                self.v.install(pfx,password,previous=self.active)
        self.assertEqual(fingerprint(self.v.load()[1]),self.active)
        self.v.master.chmod(0o644)
        with self.assertRaises(Unavailable):
            self.v.load()
        self.v.master.chmod(0o600)
        self.v.master.write_bytes(os.urandom(32))
        with self.assertRaises(Unavailable):
            self.v.load()

    def test_simultaneous_rotation(self):
        candidates = [synthetic(self.issuer),synthetic(self.issuer)]
        def rotate(candidate):
            try:
                return self.v.install(*candidate[:2],previous=self.active)
            except Unavailable:
                return None
        with ThreadPoolExecutor(2) as pool:
            winners = list(filter(None,pool.map(rotate,candidates)))
        self.assertEqual(winners,[fingerprint(self.v.load()[1])])

    def test_registration(self):
        for version in (1,2):
            data = DATA | {"schema":version}
            if version==1:
                data.pop("issue")
            for value in (None,"00001"):
                raw,_ = sign_fixture(data|{"provider":data["provider"]|{"registration":value}},1,vault=self.v)
                provider = xml.fromstring(raw)[0].find("{"+NS+"}prest")
                self.assertEqual(provider.findtext("{"+NS+"}IM"),value)
                self.assertEqual(provider.findtext("{"+NS+"}xNome"),"TESTE CLINICA")
            for bad in ("","0000X",False):
                with self.assertRaises(ValueError):
                    preview(data|{"provider":data["provider"]|{"registration":bad}},1)
            with self.assertRaises(ValueError):
                preview(data|{"provider":{k:v for k,v in data["provider"].items() if k!="registration"}},1)
