"""Cliente SEFIN com transporte injetado e conciliação por DPS."""
import base64
import gzip
import io
import json
import re
import zlib

from assinatura import verify_internal
from nacional import NS, xml


class Pending(Exception):
    """Resultado incerto. Consultar antes de qualquer decisão."""


class Rejected(Exception):
    pass


def pack(raw):
    return base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii")


def unpack(value):
    if not isinstance(value, str) or len(value) > 2_000_000:
        raise Pending()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(value, validate=True))) as f:
            raw = f.read(1_000_001)
    except (ValueError, OSError, EOFError, zlib.error) as exc:
        raise Pending() from exc
    if not raw or len(raw) > 1_000_000:
        raise Pending()
    return raw


def document(obj, key):
    raw = unpack(obj.get("nfseXmlGZipB64"))
    try:
        root = xml.fromstring(raw, xml.XMLParser(resolve_entities=False, no_network=True))
    except xml.XMLSyntaxError as exc:
        raise Pending() from exc
    if (root.tag != f"{{{NS}}}NFSe" or root.getroottree().docinfo.doctype
            or len(root.findall(f"{{{NS}}}infNFSe")) != 1
            or root.find(f"{{{NS}}}infNFSe").get("Id") != "NFS" + key):
        raise Pending()
    return key, raw


class Sefin:
    def __init__(self, transport):
        self.transport = transport

    def request(self, verb, path, payload=None):
        try:
            status, body = self.transport(verb, path, json.dumps(payload).encode() if payload else None)
            obj = json.loads(body)
        except (OSError, ValueError, TypeError) as exc:
            raise Pending() from exc
        if not isinstance(obj, dict):
            raise Pending()
        if verb == "POST" and status in (400, 422) and obj.get("erros"):
            raise Rejected(obj["erros"])
        if status not in (200, 201) or obj.get("erros"):
            raise Pending()
        return obj

    @staticmethod
    def key(obj, identifier):
        value = obj.get("chaveAcesso")
        if (obj.get("idDps", identifier) != identifier or not isinstance(value, str)
                or not re.fullmatch("[0-9]{50}", value)):
            raise Pending()
        return value

    def reconcile(self, identifier):
        if not re.fullmatch("DPS[0-9]{42}", identifier):
            raise ValueError("invalid_fixture_id")
        lookup = self.request("GET", "/dps/" + identifier)
        key = self.key(lookup, identifier)
        note = self.request("GET", "/nfse/" + key)
        if note.get("idDps", identifier) != identifier:
            raise Pending()
        if note.get("chaveAcesso", key) != key:
            raise Pending()
        return document(note, key)

    def submit(self, raw, pem, db):
        identifier = verify_internal(raw, pem)
        content = xml.tostring(xml.fromstring(raw)[0], method="c14n")
        if not hasattr(db, "schema"):
            db.execute("CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY, content BLOB, errors TEXT)")
        with db:
            inserted = db.execute("INSERT OR IGNORE INTO attempts VALUES (?,?,NULL)",
                                  (identifier, content)).rowcount
            if inserted and hasattr(db, "schema"):
                db.execute("INSERT INTO signed_dps VALUES (?,?)", (identifier, raw))
            if not inserted:
                previous, errors = db.execute("SELECT content,errors FROM attempts WHERE id=?",
                                       (identifier,)).fetchone()
                if previous != content:
                    raise ValueError("conflicting_dps")
                if errors:
                    raise Rejected(json.loads(errors))
        if not inserted:
            return self.reconcile(identifier)
        try:
            obj = self.request("POST", "/nfse", {"dpsXmlGZipB64": pack(raw)})
            return document(obj, self.key(obj, identifier))
        except Rejected as exc:
            with db:
                db.execute("UPDATE attempts SET errors=? WHERE id=?", (json.dumps(exc.args[0]), identifier))
            raise
        except Pending:
            return self.reconcile(identifier)
