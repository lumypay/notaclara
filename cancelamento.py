from tentativas import migrate, previous_id
"""Cancelamento sintético, sem transporte de rede."""
import datetime
import hmac
import json
import re
from uuid import UUID, uuid4

from assinatura import sign_root
from nacional import NS, SCHEMA, xml
from sefin import pack, Pending, Rejected

EVENT_SCHEMA = SCHEMA.with_name("pedRegEvento_v1.02.xsd")
REASONS = {"1": "TESTE Erro na emissao da nota", "2": "TESTE Servico nao prestado"}


def signed_event(key, cnpj, reason, instant, *, vault=None):
    if (not re.fullmatch("[0-9]{50}", key) or not re.fullmatch(r"([0-9])\1{13}", cnpj)
            or reason not in REASONS):
        raise ValueError("invalid_test_event")
    root = xml.Element(f"{{{NS}}}pedRegEvento", nsmap={None: NS}, versao="1.02")
    info = xml.SubElement(root, f"{{{NS}}}infPedReg", Id="PRE" + key + "101101")
    for name, value in [("tpAmb", "2"), ("verAplic", "lab1"), ("dhEvento", instant),
                        ("CNPJAutor", cnpj), ("chNFSe", key)]:
        xml.SubElement(info, f"{{{NS}}}{name}").text = value
    event = xml.SubElement(info, f"{{{NS}}}e101101")
    for name, value in [("xDesc", "Cancelamento de NFS-e"), ("cMotivo", reason),
                        ("xMotivo", REASONS[reason])]:
        xml.SubElement(event, f"{{{NS}}}{name}").text = value
    return sign_root(root, EVENT_SCHEMA, vault=vault)


def setup_cancel(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        migrate(db,"cancellations","""id TEXT PRIMARY KEY, provider TEXT, access TEXT, body TEXT,
                signed BLOB, event TEXT UNIQUE, attempted INTEGER DEFAULT 0,
                payload BLOB, delivered INTEGER DEFAULT 0""",("provider","access"))


def accept_cancel(db, token, headers, body):
    if not token or not hmac.compare_digest(headers.get("Authorization","").encode(),
                                             ("Bearer "+token).encode()):
        return 401, {}
    try:
        obj = json.loads(body)
        if type(obj) is not dict or set(obj) - {"previousId"} != {"reference", "tenantReference", "revision",
                                                  "providerReference", "reason", "cancellationId"}:
            return 422, {}
        prev = previous_id(obj)
        for name in ("cancellationId", "reference", "tenantReference", "providerReference"):
            if type(obj[name]) is not str or str(UUID(obj[name])) != obj[name]:
                return 422, {}
        if (type(obj["reason"]) is not str or obj["reason"] not in REASONS or
                type(obj["revision"]) is not int or not 1 <= obj["revision"] <= 2147483647):
            return 422, {}
    except ValueError:
        return 422, {}
    cid, provider = obj["cancellationId"], obj["providerReference"]
    if headers.get("Idempotency-Key") != cid:
        return 409, {}
    with db:
        db.execute("BEGIN IMMEDIATE")
        old = db.execute("SELECT body FROM cancellations WHERE id=?",
                         (cid,)).fetchone()
        if old:
            if json.loads(old[0]) != obj:
                return 409, {}
            return 200, {"reference":cid}
        row = db.execute("""SELECT data,payload FROM jobs WHERE ref=? AND account=?
                         AND revision=? AND provider=?""",
                         (obj["reference"],obj["tenantReference"],obj["revision"],provider)).fetchone()
        if not row or not row[1]:
            return 409, {}
        invoice = json.loads(row[1])
        match = re.fullmatch(r"https://example\.invalid/([0-9]{50})", invoice.get("documentUrl",""))
        if invoice["status"] != "issued" or not match:
            return 409, {}
        key = match[1]
        if db.execute("SELECT 1 FROM replacements WHERE original_key=? AND status!='rejected'",
                      (key,)).fetchone():
            return 409, {}
        prior = db.execute("""SELECT id,body,payload FROM cancellations
                              WHERE active=1 AND (access=? OR provider=?)""",(key,provider)).fetchone()
        if prior or prev:
            if not prior or prior[0] != prev or not prior[2]:
                return 409, {}
            last, event = json.loads(prior[1]), json.loads(prior[2])
            if (event.get("status") != "failed" or event.get("rejectionCode") != "CANCEL_TESTE"
                    or last["reason"] == obj["reason"] or last["providerReference"] != provider):
                return 409, {}
        instant = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-3)))
        raw, _ = signed_event(key, json.loads(row[0])["provider"]["cnpj"],
                              obj["reason"], instant.isoformat(timespec="seconds"),
                              vault=getattr(db,"vault",None))
        if prev:
            db.execute("UPDATE cancellations SET active=0 WHERE id=?", (prev,))
        db.execute("INSERT INTO cancellations(id,provider,access,body,signed,event) VALUES(?,?,?,?,?,?)",
                   (cid,provider,key,json.dumps(obj),raw,str(uuid4())))
    return 202, {"reference":cid}


def dispatch_cancel(db, sefin, secret, send, only=None):
    from fila import webhook_headers
    rows = db.execute("""SELECT id,access,body,signed,event,payload FROM cancellations
                         WHERE delivered=0 AND (? IS NULL OR event=?)""",(only,only)).fetchall()
    for cid, key, body, signed, event, payload in rows:
        if payload is None:
            obj = json.loads(body)
            msg = dict(eventId=event, requestId=obj["reference"], revision=obj["revision"],
                       providerReference=obj["providerReference"], cancellationId=cid)
            with db:
                first = db.execute("UPDATE cancellations SET attempted=1 WHERE id=? AND attempted=0",
                                   (cid,)).rowcount
            path = "/nfse/" + key + "/eventos"
            try:
                if first:
                    result = sefin.request("POST", path, {"pedidoRegistroEventoXmlGZipB64":pack(signed)})
                else:
                    result = sefin.request("GET", path + "/101101/1")
                if (result.get("chaveAcesso") != key or result.get("tipoEvento") != "101101"
                        or result.get("registrado") is not True):
                    continue
                msg["status"] = "cancelled"
            except Pending:
                continue
            except Rejected as exc:
                errors = exc.args[0]
                if not isinstance(errors,list) or not errors or not isinstance(errors[0],dict):
                    continue
                code = errors[0].get("Codigo")
                if not isinstance(code,str) or not re.fullmatch("[A-Z0-9_]{1,40}",code):
                    continue
                msg.update(status="failed", rejectionCode=code)
            payload = json.dumps(msg,separators=(",",":")).encode()
            with db:
                db.execute("UPDATE cancellations SET payload=? WHERE id=? AND payload IS NULL",
                           (payload,cid))
        try:
            status = send(webhook_headers(secret,payload),payload)
        except OSError:
            continue
        if 200 <= status < 300:
            with db:
                db.execute("UPDATE cancellations SET delivered=1 WHERE id=?", (cid,))
