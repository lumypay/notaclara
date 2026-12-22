"""Account boundary for the four operations of the fiscal queue."""
import hmac
import json
from uuid import UUID

from fila import accept
from cancelamento import accept_cancel
from conciliacao import recover
from substituicao import accept_replacement

OPERATIONS = {"/requests": accept, "/cancellations": accept_cancel,
              "/replacements": accept_replacement, "/reconcile": recover}


class Gateway:
    def __init__(self, tenants, *, issuers=None):
        self.issuers = issuers
        if issuers is not None and (set(issuers) != set(tenants) or len(set(issuers.values())) != len(tenants)):
            raise ValueError("issuer_conflict")
        self.tenants = []
        seen = set()
        for account, (token, db) in tenants.items():
            if (str(UUID(account)) != account or db.account != account or
                    not isinstance(token, str) or len(token) < 32 or not token.isascii()
                    or token.strip() != token or token in seen):
                raise ValueError("invalid_tenant")
            seen.add(token)
            self.tenants.append((account, token, db))

    def post(self, path, headers, raw):
        if path not in OPERATIONS:
            return 404, {}
        if hasattr(headers, "get_all") and len(headers.get_all("Authorization", [])) != 1:
            return 401, {}
        credential = headers.get("Authorization", "").encode()
        match = None
        for account, token, db in self.tenants:
            if hmac.compare_digest(credential, ("Bearer " + token).encode()):
                match = account, token, db
        if match is None:
            return 401, {}
        if len(raw) > 262144:
            return 413, {}
        account, token, db = match
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            return 422, {}
        if type(obj) is not dict or obj.get("tenantReference") != account:
            return 403, {}
        if self.issuers is not None and path in ("/requests","/replacements"):
            try:
                fiscal = obj["fiscal"]
                if fiscal["schema"] != 2:
                    return 422, {}
                series = fiscal["issue"]["series"]
                if (fiscal["provider"]["cnpj"], series) != self.issuers[account]:
                    return 403, {}
            except (KeyError, TypeError):
                return 422, {}
        return OPERATIONS[path](db, token, headers, raw)
