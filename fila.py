from tentativas import migrate
from substituicao import setup_replacement, confirm_link
"""Adaptador de laboratório. O transporte e as fichas são injetados pelo teste."""
import hashlib
import hmac
import json
import time
import re
from uuid import UUID, uuid4

from assinatura import sign_fixture
from nacional import preview
from sefin import Pending, Rejected


def setup(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        setup_replacement(db)
        migrate(db,"jobs","""seq INTEGER PRIMARY KEY, ref TEXT NOT NULL, source TEXT NOT NULL,
                account TEXT, data TEXT, provider TEXT UNIQUE, event TEXT UNIQUE, payload BLOB,
                delivered INTEGER DEFAULT 0, revision INTEGER NOT NULL DEFAULT 1""",
                ("ref,revision","source,revision"))


def accept(db, token, headers, body):
    if not token or not hmac.compare_digest(headers.get("Authorization", "").encode(),
                                             ("Bearer " + token).encode()):
        return 401, {}
    try:
        obj = json.loads(body)
        if type(obj) is not dict:
            return 422, {}
        revision = obj.pop("revision", 1)
        if type(revision) is not int or not 1 <= revision <= 2147483647:
            return 422, {}
        if set(obj) != {"reference", "sourceReference", "tenantReference", "fiscal"}:
            return 422, {}
        ref, source, account = (obj[k] for k in ("reference", "sourceReference", "tenantReference"))
        if any(type(x) is not str or str(UUID(x)) != x for x in (ref, source, account)):
            return 422, {}
    except ValueError:
        return 422, {}
    key = ref if revision == 1 else f"{ref}:{revision}"
    if headers.get("Idempotency-Key") != key:
        return 409, {}
    with db:
        db.execute("BEGIN IMMEDIATE")
        data = obj["fiscal"]
        if type(data) is not dict or "schema" not in data:
            return 422, {}
        try:
            preview(data, 1)
        except ValueError:
            return 422, {}
        old = db.execute("""SELECT ref,source,account,provider,data FROM jobs
                         WHERE active=1 AND (ref=? OR source=?) AND revision=?""",
                         (ref, source, revision)).fetchone()
        if old:
            if old[:3] != (ref, source, account) or json.loads(old[4]) != data:
                return 409, {}
            return 200, {"reference": old[3]}
        if revision > 1:
            previous = db.execute("""SELECT payload,data FROM jobs WHERE active=1 AND ref=? AND source=?
                                    AND account=? AND revision=?""",
                                  (ref, source, account, revision - 1)).fetchone()
            if not previous or not previous[0]:
                return 409, {}
            event = json.loads(previous[0])
            prior = json.loads(previous[1])
            if (event["status"] != "failed" or event.get("rejectionCode") != "TESTE"
                    or data == prior or data["amountCents"] != prior["amountCents"]
                    or data["provider"]["cnpj"] != prior["provider"]["cnpj"]
                    or data["service"].get("versionId") != prior["service"].get("versionId")):
                return 409, {}
        provider = str(uuid4())
        db.execute("INSERT INTO jobs(ref,source,account,data,provider,event,revision) VALUES(?,?,?,?,?,?,?)",
                   (ref, source, account, json.dumps(data), provider, str(uuid4()), revision))
    return 202, {"reference": provider}


def dispatch(db, sefin, secret, send, url, only=None):
    """Consumidor único. Persistir os bytes do evento antes de entregar."""
    if not secret:
        raise ValueError("missing_secret")
    rows = db.execute("SELECT seq,ref,data,provider,event,payload,revision FROM jobs WHERE delivered=0 AND (? IS NULL OR event=?)", (only,only)).fetchall()
    for seq, ref, data, provider, event, raw, revision in rows:
        if raw is None:
            message = dict(requestId=ref, providerReference=provider, eventId=event, revision=revision)
            try:
                link = db.execute("SELECT id,original,original_key FROM replacements WHERE new_provider=?",
                                  (provider,)).fetchone()
                if link:
                    message.update(replacementId=link[0], providerReference=link[1],revision=revision-1,
                                   originalUrl=url(link[2]))
                key, document = sefin.submit(*sign_fixture(json.loads(data), seq, link[2] if link else None,
                                                         vault=getattr(db,"vault",None)), db)
                if link:
                    confirm_link(db,sefin,link[2],key)
                    message["newReference"] = provider
                message.update(status="issued", documentUrl=url(key))
            except Pending:
                continue
            except Rejected as exc:
                message.update(status="failed")
                errors = exc.args[0]
                if isinstance(errors, list) and errors and isinstance(errors[0], dict):
                    code = errors[0].get("Codigo")
                    if isinstance(code, str) and re.fullmatch("[A-Z0-9_]{1,40}", code):
                        message["rejectionCode"] = code
            raw = json.dumps(message, separators=(",", ":")).encode()
            with db:
                if message["status"] == "issued" and hasattr(db, "schema"):
                    db.execute("INSERT INTO invoices VALUES(?,?,?) ON CONFLICT(provider) DO NOTHING",
                               (key,provider,document))
                    if db.execute("SELECT access_key FROM invoices WHERE provider=?", (provider,)).fetchone() != (key,):
                        raise ValueError("inconsistent_invoice")
                if link:
                    success = message["status"] == "issued"
                    db.execute("UPDATE replacements SET new_key=?,status=? WHERE id=?",
                               (key if success else None,"confirmed" if success else "rejected",link[0]))
                db.execute("UPDATE jobs SET payload=? WHERE seq=?", (raw, seq))
        headers = webhook_headers(secret, raw)
        try:
            status = send(headers, raw)
        except OSError:
            continue
        if 200 <= status < 300:
            with db:
                db.execute("UPDATE jobs SET delivered=1 WHERE seq=?", (seq,))


def webhook_headers(secret, raw):
    if not secret:
        raise ValueError("missing_secret")
    timestamp = str(int(time.time()))
    signature = hmac.new(secret.encode(), timestamp.encode() + b"." + raw, hashlib.sha256)
    headers = {"Content-Type": "application/json", "x-notaclara-timestamp": timestamp,
               "x-notaclara-signature": signature.hexdigest()}
    return headers
