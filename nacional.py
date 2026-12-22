from schemas import schema
from pilot_profile import checked
import datetime
import re
"""Prévia exclusiva da fixture BH. Sem transporte ou assinatura."""
from pathlib import Path
from lxml import etree as xml

BASE = Path(__file__).resolve().parent
SCHEMA = BASE / "work/schema/1.02/DPS_v1.02.xsd"
NS = "http://www.sped.fazenda.gov.br/nfse"
CITY = "3106200"


def gate(kind, completed, reviewed, voided):
    if kind != "pj":
        return "manual"
    if voided is not False or completed is not True or reviewed is not True:
        return "blocked"
    return "preview"


def persisted(data):
    try:
        p, s = data["provider"], data["service"]
        buyer = s["buyer"]
        if (type(data["schema"]) is not int or data["schema"] not in (1, 2) or p["city"] != CITY or p["simple"] not in ("1", "3")
                or s["code"] != "040101" or s["sameBeneficiary"] is not True
                or gate("pj", s["completed"], s["reviewed"], False) != "preview"
                or type(data["amountCents"]) is not int or not 0 < data["amountCents"] <= 10**10
                or not re.fullmatch(r"([0-9])\1{13}", p["cnpj"])
                or not re.fullmatch(r"([0-9])\1{10}", buyer["cpf"])
                or (p["registration"] is not None and not re.fullmatch("0[0-9]{4,8}", p["registration"]))
                or not all(re.fullmatch("TESTE [A-Za-z ]{1,94}", x)
                           for x in (p["name"], buyer["name"], s["description"]))):
            raise ValueError("invalid_snapshot")
        date = datetime.date.fromisoformat(s["competence"])
        if date.isoformat() != s["competence"]:
            raise ValueError("invalid_date")
        if data["schema"] == 2:
            checked(data)
        elif "issue" in data:
            raise ValueError("unexpected_issue")
        return p, s, buyer
    except (KeyError, TypeError) as exc:
        raise ValueError("invalid_snapshot") from exc


def preview(data, number, original=None):
    if "schema" in data:
        p, s, buyer = persisted(data)
        return render(number, p, s, buyer, data["amountCents"], original, data.get("issue"))
    if (data["issuer"], data["recipient"], data["municipality"], data["competence"]) != (
            "test_clinic", "test_person", "test_city", "2026-12-01"):
        raise ValueError("outside_fixture")
    return render(number, {"cnpj": "0"*14, "simple": "1", "city": CITY},
                  {"competence": data["competence"], "code": "040101",
                   "description": "Consulta ficticia sem valor fiscal"},
                  {"cpf": "0"*11, "name": "TESTE SEM VALOR FISCAL"}, data["amount_cents"])


def render(number, p, s, buyer_data, amount, original=None, issue=None):
    if not 1 <= number < 10**15:
        raise ValueError("invalid_number")
    root = xml.Element(f"{{{NS}}}DPS", nsmap={None: NS}, versao="1.02")

    def add(parent, name, value=None, **attrs):
        node = xml.SubElement(parent, f"{{{NS}}}{name}", **attrs)
        node.text = value
        return node

    cnpj = p["cnpj"]
    series = issue["series"] if issue else "00001"
    info = add(root, "infDPS", Id=f"DPS{CITY}2{cnpj}{series}{number:015d}")
    for key, val in [
        ("tpAmb", "2"), ("dhEmi", issue["issuedAt"] if issue else s["competence"] + "T18:00:00-03:00"),
        ("verAplic", "lab1"), ("serie", series), ("nDPS", str(number)),
        ("dCompet", s["competence"]), ("tpEmit", "1"),
        ("finNFSe", "0"), ("cLocEmi", CITY)
    ]:
        add(info, key, val)
    if original is not None:
        group = add(info, "subst")
        add(group, "chSubstda", original)
        add(group, "cMotivo", "99")
        add(group, "xMotivo", "TESTE Correcao dos dados do servico")
    provider = add(info, "prest")
    add(provider, "CNPJ", cnpj)
    if p.get("registration") is not None:
        add(provider, "IM", p["registration"])
    if "name" in p:
        add(provider, "xNome", p["name"])
    regime = add(provider, "regTrib")
    add(regime, "opSimpNac", p["simple"])
    if issue and "assessment" in issue:
        add(regime, "regApTribSN", issue["assessment"])
    add(regime, "regEspTrib", issue["specialRegime"] if issue else "0")
    buyer = add(info, "toma")
    add(buyer, "CPF", buyer_data["cpf"])
    add(buyer, "xNome", buyer_data["name"])
    add(info, "indDest", "0")
    service = add(info, "serv")
    add(add(service, "locPrest"), "cLocPrestacao", CITY)
    codes = add(service, "cServ")
    add(codes, "cTribNac", s["code"])
    if issue:
        add(codes, "cTribMun", issue["municipalCode"])
        add(codes, "cNBS", issue["nbs"])
    add(codes, "xDescServ", s["description"])
    units, cents = divmod(amount, 100)
    values = add(info, "valores")
    add(add(values, "vServPrest"), "vServ", f"{units}.{cents:02d}")
    if issue:
        taxes = add(values, "trib")
        local = add(taxes, "tribMun")
        add(local, "tribISSQN", issue["iss"])
        add(local, "tpRetISSQN", issue["retention"])
        add(add(taxes, "totTrib"), "indTotTrib", issue["totalIndicator"])
        ibs = add(info, "IBSCBS")
        add(ibs, "indFinal", issue["finalConsumer"])
        add(ibs, "cIndOp", issue["operation"])
        group = add(add(ibs, "valores"), "trib")
        add(group, "CST", issue["cst"])
        add(group, "cClassTrib", issue["classification"])
    schema(SCHEMA).assertValid(root)
    return xml.tostring(root, encoding="UTF-8").decode()
