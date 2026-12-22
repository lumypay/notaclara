"""SEFIN JSON over mTLS. The lab only dials loopback, never a public host."""
import http.client
import re
import ssl

import xmlsec
from lxml import etree as xml

from nacional import NS
from schemas import parse_document
from sefin import Pending, Sefin, unpack

KEY = r"[0-9]{50}"
ROUTES = {
    "POST": re.compile(rf"/nfse(?:/{KEY}/eventos)?"),
    "GET": re.compile(rf"/(?:dps/DPS[0-9]{{42}}|nfse/{KEY}(?:/eventos/(?:101101|105102)/1)?)"),
}
BASE = "/SefinNacional"
DS = "{http://www.w3.org/2000/09/xmldsig#}"
N = "{"+NS+"}"


class MutualTLS:
    def __init__(self, *, port, ca, certificate=None, key=None, vault=None, timeout=5):
        if not 1 <= port <= 65535 or not 0 < timeout <= 30:
            raise ValueError("invalid_endpoint")
        if vault is not None and (certificate is not None or key is not None):
            raise ValueError("ambiguous_credential")
        self.ca, self.vault = ca, vault
        if vault is None:
            self.ctx = self.context()
            self.ctx.load_cert_chain(certificate, key)
        self.port, self.timeout = port, timeout

    def context(self):
        ctx = ssl.create_default_context(cafile=self.ca)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def __call__(self, method, path, body):
        if (method not in ROUTES or not ROUTES[method].fullmatch(path)
                or (method == "GET") != (body is None)):
            raise ValueError("unsupported_operation")
        if self.vault is not None:
            context = self.context()
            self.vault.configure_tls(context)
        else:
            context = self.ctx
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=context, timeout=self.timeout)
        try:
            conn.request(method, BASE+path, body, {"Accept": "application/json",
                         "Content-Type": "application/json", "Connection": "close"})
            response = conn.getresponse()
            if response.headers.get_content_type() != "application/json":
                raise Pending()
            data = response.read(2_100_001)
            if len(data) > 2_100_000 or 300 <= response.status < 400:
                raise Pending()
            return response.status, data
        except http.client.HTTPException as exc:
            raise Pending() from exc
        finally:
            conn.close()


def signed_response(raw, kind, certificate):
    root = parse_document(raw, kind)
    info = root[0]
    signature = root.find(DS+"Signature")
    refs = signature.findall(DS+"SignedInfo/"+DS+"Reference")
    if (len(refs) != 1 or refs[0].get("URI") != "#"+info.get("Id")
            or len(root.xpath("//*[@Id=$value]", value=info.get("Id"))) != 1):
        raise Pending()
    xmlsec.tree.add_ids(root, ["Id"])
    ctx = xmlsec.SignatureContext()
    for method in (xmlsec.Transform.ENVELOPED, xmlsec.Transform.C14N, xmlsec.Transform.SHA256):
        ctx.enable_reference_transform(method)
    for method in (xmlsec.Transform.C14N, xmlsec.Transform.RSA_SHA256):
        ctx.enable_signature_transform(method)
    ctx.key = xmlsec.Key.from_memory(certificate, xmlsec.KeyFormat.CERT_PEM)
    ctx.verify(signature)
    return info


class RestrictedSefin(Sefin):
    """Strict adapter for local producer and locally pinned response signer."""
    def __init__(self, transport, signing_certificate):
        super().__init__(transport)
        self.signer = signing_certificate

    def submit(self, raw, pem, db):
        key, note = super().submit(raw, pem, db)
        sent = parse_document(raw, "DPS")[0]
        confirmed = parse_document(note, "NFSe")[0].find(N+"DPS/"+N+"infDPS")
        if (xml.tostring(sent,method="c14n",exclusive=True) !=
                xml.tostring(confirmed,method="c14n",exclusive=True)):
            raise Pending()
        return key, note

    def request(self, verb, path, payload=None):
        obj = super().request(verb, path, payload)
        try:
            if obj.get("tipoAmbiente") not in (2, "2"):
                raise Pending()
            if "/eventos" in path:
                info = signed_response(unpack(obj["eventoXmlGZipB64"]), "evento", self.signer)
                key = path.split("/")[2]
                code = "105102" if path.endswith("/105102/1") else "101101"
                request = info.find(N+"pedRegEvento/"+N+"infPedReg")
                event = request.find(N+"e"+code)
                if (event is None or request.findtext(N+"tpAmb") != "2"
                        or request.findtext(N+"chNFSe") != key
                        or request.get("Id") != "PRE"+key+code
                        or info.findtext(N+"nSeqEvento") != "1"
                        or info.get("Id") != "EVT"+key+code+"001"):
                    raise Pending()
                return dict(chaveAcesso=key, tipoEvento=code, registrado=True,
                            chSubstituta=event.findtext(N+"chSubstituta"))
            if path.startswith("/dps/"):
                if obj.get("idDps") != path.split("/")[-1]:
                    raise Pending()
                return obj
            info = signed_response(unpack(obj["nfseXmlGZipB64"]), "NFSe", self.signer)
            dps = info.find(N+"DPS/"+N+"infDPS")
            identifier = dps.get("Id")
            if (info.findtext(N+"cStat") != "100" or dps.findtext(N+"tpAmb") != "2" or obj.get("idDps", identifier) != identifier
                    or info.get("Id") != "NFS"+obj["chaveAcesso"]):
                raise Pending()
            if verb == "POST":
                sent = parse_document(unpack(payload["dpsXmlGZipB64"]), "DPS")
                if (identifier != sent[0].get("Id") or
                        xml.tostring(dps,method="c14n",exclusive=True) !=
                        xml.tostring(sent[0],method="c14n",exclusive=True)):
                    raise Pending()
            return {**obj, "idDps": identifier}
        except (KeyError, TypeError, AttributeError, ValueError, xml.Error, xmlsec.Error) as exc:
            raise Pending() from exc
