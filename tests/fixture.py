import json
import os
import sqlite3
from uuid import uuid4

import fila
import cancelamento
import conciliacao
from assinatura import sign_fixture
from sefin import Sefin, Pending

account = os.environ["TEST_ACCOUNT"]
db = sqlite3.connect("/tmp/prior.sqlite")
fila.setup(db)
cancelamento.setup_cancel(db)
conciliacao.setup(db)
payload = json.load(open("/lab/example-v2.json"))
ref = str(uuid4())
body = dict(reference=ref,tenantReference=account,sourceReference=str(uuid4()),fiscal=payload)
headers = {"Authorization":"Bearer test","Idempotency-Key":ref}
assert fila.accept(db,"test",headers,json.dumps(body))[0] == 202
raw, cert = sign_fixture(payload,1)
try:
    Sefin(lambda *args:(503,"{}")).submit(raw,cert,db)
except Pending:
    pass
else:
    raise AssertionError("expected pending")
with db:
    db.execute("INSERT INTO reconciliation(kind,event,runs,due) SELECT 'jobs',event,2,1 FROM jobs")
db.close()
