from tentativas import migrate, previous_id
"""Vínculo de substituição exclusivo do laboratório."""
import hmac
import json
import re
from uuid import UUID, uuid4

from nacional import preview
from sefin import Pending


def setup_replacement(db):
    migrate(db,"replacements","""id TEXT PRIMARY KEY, original TEXT, original_key TEXT,
            new_provider TEXT UNIQUE, new_key TEXT UNIQUE, body TEXT, status TEXT""",
            ("original","original_key"))


def accept_replacement(db, token, headers, body):
    if not token or not hmac.compare_digest(headers.get("Authorization", "").encode(),
                                             ("Bearer "+token).encode()):
        return 401, {}
    try:
        obj = json.loads(body)
        ids = {"replacementId","reference","tenantReference","originalReference"}
        if type(obj) is not dict or set(obj) - {"previousId"} != ids | {"originalUrl","reason","revision","fiscal"}:
            return 422, {}
        prev = previous_id(obj)
        if any(type(obj[k]) is not str or str(UUID(obj[k])) != obj[k] for k in ids):
            return 422, {}
        revision = obj["revision"]
        if (type(revision) is not int or not 1 <= revision < 2147483647 or obj["reason"] != "99"
                or not isinstance(obj["originalUrl"],str)):
            return 422, {}
        match = re.fullmatch(r"https://example\.invalid/([0-9]{50})",obj["originalUrl"])
        if not match:
            return 422, {}
        key = match[1]
        rid, original = obj["replacementId"], obj["originalReference"]
        if headers.get("Idempotency-Key") != rid:
            return 409, {}
        data = obj["fiscal"]
        if not isinstance(data,dict) or "schema" not in data:
            return 422, {}
        preview(data,1,key)
    except (ValueError,TypeError,KeyError):
        return 422, {}
    with db:
        db.execute("BEGIN IMMEDIATE")
        old = db.execute("SELECT body FROM replacements WHERE id=?", (rid,)).fetchone()
        if old:
            if json.loads(old[0]) != obj:
                return 409, {}
            return 200, {"reference":rid}
        row = db.execute("""SELECT source,data,payload FROM jobs WHERE ref=? AND account=?
                         AND revision=? AND provider=?""",
                         (obj["reference"],obj["tenantReference"],revision,original)).fetchone()
        if not row or not row[2]:
            return 409, {}
        invoice = json.loads(row[2])
        if invoice["status"] != "issued" or invoice.get("documentUrl") != obj["originalUrl"]:
            return 409, {}
        if db.execute("SELECT 1 FROM cancellations WHERE access=?", (key,)).fetchone():
            return 409, {}
        prior = json.loads(row[1])
        if data == prior:
            return 409, {}
        for field in ("buyer","description","competence"):
            prior["service"][field] = data["service"][field]
        if data != prior:
            return 409, {}
        active = db.execute("""SELECT r.id,r.status,j.payload,j.seq,r.original FROM replacements r
            JOIN jobs j ON j.provider=r.new_provider WHERE r.active=1
            AND (r.original=? OR r.original_key=?)""",(original,key)).fetchone()
        if active or prev:
            if (not active or active[0] != prev or active[1] != "rejected" or not active[2]
                    or active[4] != original or json.loads(active[2]).get("rejectionCode") != "SUBST_TESTE"):
                return 409, {}
            for (prior_body,) in db.execute("SELECT body FROM replacements WHERE original=?",(original,)):
                if json.loads(prior_body)["fiscal"] == data:
                    return 409, {}
            db.execute("UPDATE replacements SET active=0 WHERE id=?", (prev,))
            db.execute("UPDATE jobs SET active=0 WHERE seq=?", (active[3],))
        provider = str(uuid4())
        db.execute("INSERT INTO replacements VALUES(?,?,?,?,NULL,?,?,1)",
                   (rid,original,key,provider,json.dumps(obj),"pending"))
        db.execute("INSERT INTO jobs(ref,source,account,data,provider,event,revision) VALUES(?,?,?,?,?,?,?)",
                   (obj["reference"],row[0],obj["tenantReference"],json.dumps(data),
                    provider,str(uuid4()),revision+1))
    return 202, {"reference":rid}


def confirm_link(db, sefin, original, new):
    if original == new or db.execute(
        "SELECT 1 FROM replacements WHERE original_key=? OR new_key=?", (new,new)
    ).fetchone() or db.execute(
        "SELECT 1 FROM jobs WHERE json_extract(payload,'$.documentUrl')=?",
        ("https://example.invalid/"+new,)
    ).fetchone():
        raise Pending()
    event = sefin.request("GET", "/nfse/"+original+"/eventos/105102/1")
    if (event.get("tipoEvento") != "105102" or event.get("registrado") is not True
            or event.get("chaveAcesso") != original or event.get("chSubstituta") != new):
        raise Pending()
