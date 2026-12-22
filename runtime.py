"""Independent single-process lab API and worker. Only local connections."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import time

from a1 import Unavailable
from custody import Custody
from conciliacao import run_due
from gateway import Gateway
from postgres import Postgres, DatabaseError
from restricted import RestrictedSefin


def callback(port):
    def send(headers, raw):
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.request("POST", "/events", raw, headers)
            return conn.getresponse().status
        finally:
            conn.close()
    return send


class Tenant:
    def __init__(self, db, client, secret, send):
        if len(secret) < 32:
            raise ValueError("weak_callback_secret")
        self.db, self.client, self.secret, self.send = db, client, secret, send

    def tick(self):
        run_due(self.db, self.client, self.secret, self.send,
                lambda key: "https://example.invalid/"+key, limit=4)


def api(gateway, port):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.connection.settimeout(5)
            size = self.headers.get("Content-Length", "")
            if (not size.isdigit() or len(size)>6 or len(self.headers.get_all("Content-Length",[]))!=1
                    or self.headers.get("Transfer-Encoding") or int(size)>262144):
                code, obj = 413, {}
            elif self.headers.get_content_type() != "application/json":
                code, obj = 415, {}
            else:
                try:
                    body = self.rfile.read(int(size))
                    if len(body)!=int(size):
                        code, obj = 400, {}
                    else:
                        code, obj = gateway.post(self.path, self.headers, body)
                except (OSError, DatabaseError, Unavailable):
                    code, obj = 503, {}
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return HTTPServer(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("settings",type=Path)
    parser.add_argument("--provision",action="store_true")
    args = parser.parse_args()
    if set(os.listdir("/sys/class/net")) != {"lo"} or args.settings.stat().st_mode & 0o077:
        raise SystemExit("requires isolated network and private settings")
    config = json.loads(args.settings.read_text())
    credentials, workers, issuers = {}, [], {}
    with ExitStack() as stack:
        for spec in config["tenants"]:
            account = spec["account"]
            if account in credentials:
                raise ValueError("duplicate_account")
            db = stack.enter_context(closing(Postgres(spec["dsn"],account,provision=args.provision)))
            issuers[account] = (spec["cnpj"],spec["series"])
            credentials[account] = spec["token"],db
            if ({"masterFile","vaultDirectory"} & set(config) or "tls" in spec
                    or spec["custodyUid"]==os.geteuid() or os.geteuid()==0):
                raise SystemExit("isolated_worker_required")
            db.vault = Custody(spec["custodySocket"],spec["custodyUid"],account,spec["cnpj"])
            db.vault.ready()
            client = RestrictedSefin(db.vault,Path(spec["signer"]).read_bytes())
            workers.append(Tenant(db,client,spec["webhookSecret"],callback(spec["callbackPort"])))
        gateway = Gateway(credentials,issuers=issuers)
        if not workers or len({w.secret for w in workers}) != len(workers):
            raise ValueError("invalid_webhook_keys")
        if args.provision:
            return
        server = stack.enter_context(api(gateway,config["port"]))
        server.timeout = 0.25
        due = 0
        while True:
            server.handle_request()
            if time.monotonic() >= due:
                for worker in workers:
                    worker.tick()
                due = time.monotonic()+1


if __name__ == "__main__":
    main()
