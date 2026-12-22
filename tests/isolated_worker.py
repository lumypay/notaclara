"""Runs as the isolated worker in tests only."""
import os
from pathlib import Path
import sys
from uuid import uuid4

from a1 import Unavailable
from assinatura import sign_fixture,verify_internal
from cancelamento import signed_event,EVENT_SCHEMA
from custody import Custody
from test_a1 import DATA

path,account,cnpj,mode = sys.argv[1:]
assert os.geteuid()==65534
base = Path(path).parent
for file in ("master","config","store/"+account+".a1enc"):
    try:
        (base/file).read_bytes()
    except PermissionError:
        continue
    raise AssertionError("worker_can_read_secrets")


def denied(fn):
    try:
        fn()
    except Unavailable:
        return
    raise AssertionError("unexpected_access")


broker = Custody(path,0,account,cnpj)
denied(Custody(path,0,str(uuid4()),cnpj).ready)
denied(Custody(path,1,account,cnpj).ready)
denied(lambda: broker.request("export"))
if mode=="active":
    broker.ready()
    raw,pem = sign_fixture(DATA,7,vault=broker)
    verify_internal(raw,pem)
    event,cert = signed_event("1"*50,cnpj,"1","2026-12-02T10:16:00-03:00",vault=broker)
    assert pem==cert
    verify_internal(event,pem,EVENT_SCHEMA)
else:
    denied(broker.ready)
    denied(lambda: sign_fixture(DATA,7,vault=broker))
