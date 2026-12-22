"""Explicit synthetic profile for the BH pilot. No tax rule is inferred."""
from datetime import datetime, timedelta
import re


def checked(snapshot):
    if (set(snapshot) != {"schema","provider","service","amountCents","issue"}
            or set(snapshot["provider"]) != {"city","cnpj","simple","registration","name"}
            or set(snapshot["service"]) - {"versionId"} != {"buyer","competence","description",
                                                        "completed","reviewed","sameBeneficiary","code"}
            or set(snapshot["service"]["buyer"]) != {"name","cpf"}):
        raise ValueError("unknown_fields")
    v = snapshot["issue"]
    fields = {
        "series": r"[0-9]{5}", "municipalCode": r"[0-9]{3}", "nbs": r"[0-9]{9}",
        "iss": r"1", "retention": r"1", "totalIndicator": r"0",
        "finalConsumer": r"[01]", "operation": r"[0-9]{6}", "cst": r"[0-9]{3}",
        "classification": r"[0-9]{6}", "specialRegime": r"0",
    }
    if snapshot["provider"]["simple"] == "3":
        fields["assessment"] = r"[123]"
    if type(v) is not dict or set(v) != set(fields) | {"issuedAt"}:
        raise ValueError("incomplete_profile")
    if any(not re.fullmatch(pattern, v[k]) for k, pattern in fields.items()):
        raise ValueError("bad_tax_field")
    instant = datetime.fromisoformat(v["issuedAt"])
    if (instant.isoformat(timespec="seconds") != v["issuedAt"]
            or instant.utcoffset() != timedelta(hours=-3)
            or instant.date().isoformat() < snapshot["service"]["competence"]):
        raise ValueError("invalid_issue_time")
    return v
