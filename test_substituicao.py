import json
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock
from uuid import uuid4

from fila import setup, dispatch
from cancelamento import setup_cancel, accept_cancel
from nacional import NS, xml
from sefin import Sefin, pack, unpack
from substituicao import accept_replacement


class Replacement(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = tmp.name + "/db"
        self.connect()
        self.old = "5"*50
        self.new = "6"*50
        self.obj = {k:str(uuid4()) for k in ("replacementId","reference","tenantReference","originalReference")}
        self.obj.update(revision=1,reason="99",originalUrl=self.url(self.old),fiscal={
            "schema":1,"amountCents":12345,
            "provider":dict(city="3106200",cnpj="1"*14,simple="1",registration="00001",name="TESTE CLINICA"),
            "service":dict(description="TESTE ORIGINAL",versionId=str(uuid4()),
                           completed=True,reviewed=True,sameBeneficiary=True,
                           code="040101",competence="2026-12-01",
                           buyer=dict(name="TESTE TOMADOR",cpf="2"*11))})
        with self.db:
            self.db.execute("""INSERT INTO jobs(ref,source,account,data,provider,event,payload,revision,delivered)
                               VALUES(?,?,?,?,?,?,?,1,1)""",
                            (self.obj["reference"],str(uuid4()),self.obj["tenantReference"],
                             json.dumps(self.obj["fiscal"]),self.obj["originalReference"],str(uuid4()),
                             json.dumps(dict(status="issued",documentUrl=self.url(self.old)))))
        self.obj["fiscal"]["service"]["description"]="TESTE SUBSTITUTA"

    @staticmethod
    def url(key):
        return "https://example.invalid/"+key

    def connect(self):
        self.db=sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        setup(self.db)
        setup_cancel(self.db)

    def accept(self, **changes):
        data=self.obj | changes
        return accept_replacement(self.db,"test",{"Authorization":"Bearer test",
                                  "Idempotency-Key":data["replacementId"]},json.dumps(data))[0]

    def cancel(self):
        cid=str(uuid4())
        data=dict(cancellationId=cid,reason="2",revision=1,providerReference=self.obj["originalReference"],
                  tenantReference=self.obj["tenantReference"],reference=self.obj["reference"])
        return accept_cancel(self.db,"test",{"Authorization":"Bearer test","Idempotency-Key":cid},
                             json.dumps(data))[0]

    def test_cancel_first(self):
        self.assertEqual(self.cancel(),202)
        self.assertEqual(self.accept(),409)

    def test_replace_first(self):
        self.assertEqual(self.accept(tenantReference=str(uuid4())),409)
        self.assertEqual(self.accept(originalUrl=self.url(self.new)),409)
        self.assertEqual(self.accept(fiscal=self.obj["fiscal"] | {"amountCents":9}),409)
        self.assertEqual(self.accept(),202)
        self.assertEqual(self.cancel(),409)
        self.assertEqual(self.accept(replacementId=str(uuid4())),409)

    def test_rejected_attempt(self):
        self.assertEqual(self.accept(),202)
        first=self.obj["replacementId"]
        second=str(uuid4())
        self.assertEqual(self.accept(previousId=first,replacementId=second),409)
        transport=Mock(return_value=(400,'{"erros":[{"Codigo":"SUBST_TESTE"}]}'))
        dispatch(self.db,Sefin(transport),"test",Mock(return_value=200),self.url)
        self.assertEqual(self.accept(previousId=first,replacementId=second),409)
        self.obj["fiscal"]["service"]["description"]="TESTE CORRIGIDA"
        self.assertEqual(self.accept(previousId=first,replacementId=second),202)
        self.db.close()
        self.connect()
        self.assertEqual(self.accept(previousId=first,replacementId=second),200)
        self.assertEqual(self.accept(previousId=first,replacementId=str(uuid4())),409)
        self.assertEqual(self.db.execute("SELECT seq, active FROM jobs ORDER BY seq").fetchall(),
                         [(1,1),(2,0),(3,1)])
        self.assertEqual(transport.call_count,1)

    def test_restart(self):
        self.assertEqual(self.accept(),202)
        note=f'<NFSe xmlns="{NS}"><infNFSe Id="NFS{self.new}"/></NFSe>'.encode()
        reply=json.dumps(dict(chaveAcesso=self.new,nfseXmlGZipB64=pack(note)))
        event=json.dumps(dict(tipoEvento="105102",registrado=True,chaveAcesso=self.old,chSubstituta=self.new))
        transport=Mock(side_effect=[(201,reply),(404,"{}"),(200,reply),(200,reply),(200,event)])
        callback=Mock(side_effect=[503,200])
        for i in range(4):
            dispatch(self.db,Sefin(transport),"test",callback,self.url)
            if not i:
                callback.assert_not_called()
            self.db.close()
            self.connect()
            self.assertEqual(self.accept(),200)
        self.assertEqual([c.args[0] for c in transport.call_args_list],["POST","GET","GET","GET","GET"])
        raw=unpack(json.loads(transport.call_args_list[0].args[2])["dpsXmlGZipB64"])
        self.assertEqual(xml.fromstring(raw).findtext(f".//{{{NS}}}chSubstda"),self.old)
        self.assertEqual(callback.call_count,2)
        self.assertEqual(callback.call_args_list[0].args[1],callback.call_args_list[1].args[1])
        self.assertEqual(json.loads(callback.call_args.args[1])["documentUrl"],self.url(self.new))
