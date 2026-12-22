"""Reconciliação local. Uma reserva por evento, inclusive após reinício."""
import hmac
import json
import time
from uuid import UUID, uuid4

from fila import dispatch
from cancelamento import dispatch_cancel


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS manual_checks(
        action TEXT PRIMARY KEY, kind TEXT NOT NULL, event TEXT NOT NULL,
        created_at REAL NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS reconciliation(
        kind TEXT, event TEXT, due REAL NOT NULL DEFAULT 0, runs INTEGER NOT NULL DEFAULT 0,
        lease TEXT, expires REAL NOT NULL DEFAULT 0, phase TEXT NOT NULL DEFAULT 'waiting',
        PRIMARY KEY(kind,event))""")
    db.execute("CREATE INDEX IF NOT EXISTS reconciliation_due ON reconciliation(due)")
    for table in ("jobs","cancellations"):
        db.execute(f"CREATE INDEX IF NOT EXISTS {table}_waiting ON {table}(event) WHERE delivered=0")


def recover(db, token, headers, raw):
    """Recupera o aceite e reabre apenas a entrega de um evento já persistido."""
    if not token or not hmac.compare_digest(headers.get("Authorization","").encode(),
                                             ("Bearer "+token).encode()):
        return 401, {}
    try:
        data = json.loads(raw)
    except ValueError:
        return 422, {}
    if type(data) is not dict:
        return 422, {}
    action = data.pop("actionId", None)
    if action is not None:
        try:
            if type(action) is not str or str(UUID(action)) != action:
                return 422, {}
        except ValueError:
            return 422, {}
    if set(data) != {
            "reference","tenantReference","revision","operation","operationId"}:
        return 422, {}
    rev = data["revision"]
    if (type(rev) is not int or not 1 <= rev <= 2147483647 or
            any(type(value) is not str or not 0 < len(value) <= 100
                for key,value in data.items() if key != "revision")):
        return 422, {}
    op, oid = data["operation"], data["operationId"]
    where = (data["reference"],data["tenantReference"],rev)
    with db:
        db.execute("BEGIN IMMEDIATE")
        table = "jobs"
        if op == "issue" and oid == data["reference"]:
            row = db.execute("""SELECT provider,event,delivered FROM jobs WHERE ref=? AND account=?
                AND revision=? AND active=1""",where).fetchone()
        elif op == "cancel":
            table = "cancellations"
            row = db.execute("""SELECT c.id,c.event,c.delivered FROM cancellations c
                JOIN jobs j ON j.provider=c.provider WHERE j.ref=? AND j.account=?
                AND j.revision=? AND c.id=? AND c.active=1""",where+(oid,)).fetchone()
        elif op == "replace":
            row = db.execute("""SELECT r.id,n.event,n.delivered FROM replacements r
                JOIN jobs j ON j.provider=r.original JOIN jobs n ON n.provider=r.new_provider
                WHERE j.ref=? AND j.account=? AND j.revision=? AND r.id=? AND r.active=1""",
                where+(oid,)).fetchone()
        else:
            return 422, {}
        if not row:
            return 404, {}
        ref,event,delivered = row
        if action:
            prior = db.execute("SELECT kind,event FROM manual_checks WHERE action=?",(action,)).fetchone()
            if prior:
                if prior != (table,event):
                    return 409, {}
                return 200, {"reference":ref}
            db.execute("INSERT INTO manual_checks VALUES(?,?,?,?)",(action,table,event,time.time()))
            # Antecipar apenas uma consulta ou entrega já agendada, respeitando a reserva ativa.
            db.execute("""UPDATE reconciliation SET due=0 WHERE kind=? AND event=?
                        AND runs>0 AND phase IN ('uncertain','delivery') AND expires<=?""",
                       (table,event,time.time()))
        if delivered:
            db.execute(f"UPDATE {table} SET delivered=0 WHERE event=? AND payload IS NOT NULL",(event,))
        return 200, {"reference":ref}


def run_due(db, sefin, secret, send, url, *, now=None, limit=16, base=2):
    if not secret:
        raise ValueError("missing_secret")
    clock = time.time if now is None else lambda: now
    with db:
        for table in ("jobs","cancellations"):
            db.execute(f"""INSERT OR IGNORE INTO reconciliation(kind,event)
                       SELECT ?,event FROM {table} WHERE delivered=0""",(table,))
    current = clock()
    due = db.execute("""SELECT kind,event,runs FROM reconciliation
        WHERE due<=? AND expires<=? ORDER BY due,kind,event LIMIT ?""",
        (current,current,limit)).fetchall()
    for table,event,runs in due:
        if table not in ("jobs","cancellations"):
            continue
        lease = str(uuid4())
        with db:
            claimed = db.execute("""UPDATE reconciliation SET lease=?,expires=? WHERE kind=? AND event=?
                AND due<=? AND expires<=?""",(lease,clock()+60,table,event,current,current)).rowcount
        if not claimed:
            continue
        error = False
        try:
            if table == "jobs":
                dispatch(db,sefin,secret,send,url,only=event)
            else:
                dispatch_cancel(db,sefin,secret,send,only=event)
        except Exception:
            # Não registrar XML, credenciais ou o corpo do erro.
            error = True
        with db:
            row = db.execute(f"SELECT delivered,payload IS NOT NULL FROM {table} WHERE event=?",
                             (event,)).fetchone()
            if not row or row[0]:
                db.execute("DELETE FROM reconciliation WHERE lease=?",(lease,))
            else:
                phase = "error" if error else ("delivery" if row[1] else "uncertain")
                delay = min(300,base * 2**min(runs,10))
                db.execute("""UPDATE reconciliation SET runs=runs+1,due=?,lease=NULL,expires=0,
                    phase=? WHERE lease=?""",(clock()+delay,phase,lease))
