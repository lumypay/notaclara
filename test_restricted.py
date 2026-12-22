import datetime as dt
import ipaddress
import json
import sqlite3
import ssl
import tempfile
import threading
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

import xmlsec
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from assinatura import sign_fixture
from cancelamento import signed_event
from nacional import preview, xml
from restricted import MutualTLS, RestrictedSefin, N, NS
from sefin import Pending, pack, unpack

KEY = "1"*50
DATA = json.loads(Path("example-v2.json").read_text())


def identity(directory, name, issuer=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dn = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(dn).issuer_name(issuer[1].subject if issuer else dn)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), True))
    if not issuer:
        cert = (cert.add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False))
    if name == "server":
        cert = cert.add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
    signed = cert.sign(issuer[0] if issuer else key, hashes.SHA256())
    (directory/name).write_bytes(signed.public_bytes(ser.Encoding.PEM))
    (directory/(name+".key")).write_bytes(key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    return key, signed


def response(directory, raw, event=False, code="101101"):
    root = xml.Element(N+("evento" if event else "NFSe"), nsmap={None:NS}, versao="1.02")
    info = xml.SubElement(root, N+("infEvento" if event else "infNFSe"),
                          Id="EVT"+KEY+code+"001" if event else "NFS"+KEY)
    def fields(parent, **values):
        for tag, text in values.items():
            xml.SubElement(parent,N+tag).text = text
    if event:
        fields(info, verAplic="teste", ambGer="2", nSeqEvento="1")
    else:
        fields(info, xLocEmi="TESTE", xLocPrestacao="TESTE", nNFSe="1", xTribNac="TESTE",
               verAplic="teste", ambGer="2", tpEmis="1", cStat="100")
    fields(info, dhProc="2026-12-02T10:16:00-03:00", nDFSe="1")
    if not event:
        emit = xml.SubElement(info,N+"emit")
        fields(emit,CNPJ="1"*14,xNome="TESTE")
        fields(xml.SubElement(emit,N+"enderNac"), xLgr="TESTE",nro="1",xBairro="TESTE",
               cMun="3106200",UF="MG",CEP="00000000")
        fields(xml.SubElement(info,N+"valores"),vLiq="150.00")
    info.append(xml.fromstring(raw))
    t = xmlsec.Transform
    node = xmlsec.template.create(root, t.C14N, t.RSA_SHA256, ns="ds")
    root.append(node)
    ref = xmlsec.template.add_reference(node,t.SHA256,uri="#"+info.get("Id"))
    for method in (t.ENVELOPED,t.C14N):
        xmlsec.template.add_transform(ref,method)
    xmlsec.template.add_x509_data(xmlsec.template.ensure_key_info(node))
    xmlsec.tree.add_ids(root,["Id"])
    ctx = xmlsec.SignatureContext()
    ctx.key = xmlsec.Key.from_file(str(directory/"server.key"),xmlsec.KeyFormat.PEM)
    ctx.key.load_cert_from_file(str(directory/"server"),xmlsec.KeyFormat.CERT_PEM)
    ctx.sign(node)
    return xml.tostring(root)


class Restricted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.directory = d = Path(tmp.name)
        cls.ca = ca = identity(d,"ca")
        identity(d,"server",ca)
        identity(d,"client",ca)
        identity(d,"untrusted")
        cls.raw, cls.pem = sign_fixture(DATA, 9)
        cls.identifier = xml.fromstring(cls.raw)[0].get("Id")
        cls.note = response(d,cls.raw)
        cls.cancel = signed_event(KEY, "1"*14, "1", "2026-12-02T10:16:00-03:00")[0]
        cls.event = response(d,cls.cancel,True)
        replaced = xml.fromstring(cls.cancel)
        replaced.remove(replaced[1])
        replaced[0].set("Id","PRE"+KEY+"105102")
        node = replaced[0].find(N+"e101101")
        node.tag = N+"e105102"
        node.find(N+"xDesc").text = "Cancelamento de NFS-e por Substituição"
        node.find(N+"cMotivo").text = "99"
        xml.SubElement(node,N+"chSubstituta").text = "2"*50
        cls.replaced = response(d,xml.tostring(replaced),True,"105102")
        cls.calls = []
        cls.peers = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass

            def do_GET(self):
                cls.calls.append((self.command,self.path))
                cls.peers.append(self.connection.getpeercert(binary_form=True))
                result = dict(tipoAmbiente=2, chaveAcesso=KEY, idDps=cls.identifier)
                if "/eventos" in self.path:
                    result.update(eventoXmlGZipB64=pack(cls.replaced if "/105102/" in self.path else cls.event))
                elif "/nfse" in self.path:
                    result.update(nfseXmlGZipB64=pack(cls.note))
                if self.command == "POST":
                    payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    posted = unpack(next(iter(payload.values())))
                    if "dpsXmlGZipB64" in payload:
                        result.update(nfseXmlGZipB64=pack(response(d,posted)),
                                      idDps=xml.fromstring(posted)[0].get("Id"))
                    else:
                        assert posted == cls.cancel
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.end_headers()
                self.wfile.write(json.dumps(result).encode())
            do_POST = do_GET
        server = HTTPServer(("127.0.0.1",0),Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d/"server",d/"server.key")
        ctx.load_verify_locations(d/"ca")
        ctx.verify_mode=ssl.CERT_REQUIRED
        server.socket = ctx.wrap_socket(server.socket,server_side=True)
        cls.addClassCleanup(server.server_close)
        thread=threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(server.shutdown)
        cls.port = server.server_port

    def client(self, name="client", ca="ca"):
        d = self.directory
        return RestrictedSefin(MutualTLS(port=self.port,ca=d/ca,certificate=d/name,
                               key=d/(name+".key")), (d/"server").read_bytes())

    def test_full(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        client = self.client()
        self.calls.clear()
        for _ in range(2):
            self.assertEqual(client.submit(self.raw,self.pem,db)[0],KEY)
        self.assertEqual(self.calls,[("POST","/SefinNacional/nfse"),
            ("GET","/SefinNacional/dps/"+self.identifier),("GET","/SefinNacional/nfse/"+KEY)])
        path = "/nfse/"+KEY+"/eventos"
        result = client.request("POST",path,{"pedidoRegistroEventoXmlGZipB64":pack(self.cancel)})
        self.assertEqual(result["tipoEvento"],"101101")
        self.assertEqual(client.request("GET",path+"/101101/1"),result)

    def test_replacement_event(self):
        client = self.client()
        result = client.request("GET","/nfse/"+KEY+"/eventos/105102/1")
        self.assertEqual(result["chSubstituta"],"2"*50)
        with self.assertRaises(Pending):
            client.request("GET","/nfse/"+"3"*50+"/eventos/105102/1")
        raw, _ = sign_fixture(DATA,10,KEY)
        self.assertEqual(xml.fromstring(raw).findtext(".//"+N+"chSubstda"),KEY)

    def test_failure(self):
        for client in (self.client("untrusted"), self.client(ca="untrusted")):
            with self.assertRaises(Pending):
                client.reconcile(self.identifier)
        with self.assertRaises(Pending):
            self.client().request("GET","//example.invalid/")
        old = self.note
        self.addCleanup(setattr, type(self), "note", old)
        for payload in (old.replace(b"TESTE",b"OUTRO"), b"<NFSe/>"):
            type(self).note=payload
            with self.assertRaises(Pending):
                self.client().reconcile(self.identifier)

    def test_fields(self):
        self.assertTrue(self.identifier.endswith("00042"+"9".zfill(15)))
        root = xml.fromstring(self.raw)
        for k,v in dict(dhEmi=DATA["issue"]["issuedAt"],cNBS="000000000",tpRetISSQN="1",
                        CST="000",cClassTrib="000000",vServ="150.00").items():
            self.assertEqual(root.findtext(".//"+N+k),v)
        for bad in ({"series":"1"},{"issuedAt":"2026-11-01T01:00:00-03:00"},
                    {"retention":"2"},{"classification":""}):
            with self.assertRaises(ValueError):
                preview(DATA | {"issue":DATA["issue"]|bad},9)
        preview(DATA | {"provider":DATA["provider"]|{"simple":"3"},
                        "issue":DATA["issue"]|{"assessment":"1"}},9)
