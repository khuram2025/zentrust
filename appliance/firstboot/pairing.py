"""Single-use TLS setup service. Read one claim from the VM console process."""

import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
import time


def validate(doc, subnet):
    if not isinstance(doc, dict):
        raise ValueError("Invalid settings.")
    source = ip.IPv4Address(doc["client"])
    if source not in ip.IPv4Network(subnet):
        raise ValueError("Connect from the management network.")
    password = doc["password"]
    if not isinstance(password, str) or not 12 <= len(password) <= 128 or not password.isprintable() or password != password.strip():
        raise ValueError("Use 12–128 characters without leading or trailing spaces.")
    if any(type(doc[k]) is not bool for k in ("ssh", "mfa")):
        raise ValueError("Check the security options.")
    if not re.fullmatch("[a-f0-9]{32}|", doc["activation"]):
        raise ValueError("Enter a 32-character registration code or leave it blank.")
    if doc["deployment"] not in ("standalone", "prepare-ha"):
        raise ValueError("Choose a deployment mode.")
    if doc["deployment"] == "prepare-ha" and doc["activation"]:
        raise ValueError("Register the pair after HA commissioning.")
    hosts = [str(source) + "/32"]
    extra = doc["allow"].strip()
    if extra:
        for item in extra.split(","):
            try:
                net = ip.IPv4Network(item.strip())
            except ValueError:
                raise ValueError("Enter individual addresses or aligned private subnets, separated by commas.") from None
            if net.prefixlen < 24 or not any(net.subnet_of(ip.IPv4Network(r)) for r in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
                raise ValueError("Use private management networks between /24 and /32.")
            if str(net) not in hosts:
                hosts.append(str(net))
    if len(hosts) > 9:
        raise ValueError("Add up to eight extra addresses or subnets.")
    return hosts


class Pairing(HTTPServer):
    def get_request(self):
        sock, remote = self.socket.accept()
        sock.settimeout(5)
        try:
            if ip.IPv4Address(remote[0]) not in self.lan:
                raise ConnectionRefusedError()
            return self.context.wrap_socket(sock, server_side=True), remote
        except Exception:
            sock.close()
            raise

    def handle_error(self, request, client_address):
        pass  # No request data or setup credentials in logs.


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data, html=False):
        content = data if html else json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        if self.path == "/" and self.headers.get("Host") == self.server.host:
            self.reply(200, self.server.html, True)
        else:
            self.reply(404, {})

    def do_POST(self):
        srv = self.server
        client = self.client_address[0]
        if (self.headers.get("Host") != srv.host or self.headers.get("Origin") != "https://" + srv.host
                or self.headers.get("Content-Type") != "application/json" or "Transfer-Encoding" in self.headers):
            return self.reply(403, {})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                return self.reply(400, {})
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict) or time.monotonic() >= srv.end:
                return self.reply(403, {})
        except (ValueError, RecursionError):
            return self.reply(400, {})
        if self.path == "/pair" and srv.code:
            code = str(data.get("code", "")).replace("-", "").strip().upper()
            if not code.isascii() or not hmac.compare_digest(code, srv.code):
                srv.attempts -= 1
                return self.reply(403, {"error": "Check the current code on the VM console."})
            srv.code = None
            srv.peer = client
            srv.session = secrets.token_hex(32)
            return self.reply(200, {"session":srv.session, "client":client, **srv.info})
        if (self.path != "/finish" or client != srv.peer or
                not hmac.compare_digest(self.headers.get("X-Setup","").encode(), srv.session.encode())):
            return self.reply(403, {"error":"Pair again from the VM console."})
        data["client"] = client
        try:
            validate(data, str(srv.lan))
        except ValueError as exc:
            return self.reply(400, {"error":str(exc)})
        except (TypeError, KeyError, AttributeError):
            return self.reply(400, {"error":"Check all fields."})
        srv.done = True
        print(json.dumps(data), flush=True)
        result = sys.stdin.readline(4096)
        self.reply(200 if result else 500, json.loads(result) if result else {"error":"Return to the console and resume setup."})


def serve():
    import pwd
    import signal
    signal.alarm(930)
    init = json.loads(sys.stdin.readline())
    with Pairing((init["addr"], 9444), Handler) as srv:
        srv.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.context.minimum_version = ssl.TLSVersion.TLSv1_2
        srv.context.load_cert_chain(init["crt"], init["key"])
        srv.html = Path(__file__).with_name("setup.html").read_bytes()
        srv.info = init["info"]
        srv.host = init["addr"] + ":9444"
        srv.lan = ip.IPv4Network(init["subnet"])
        srv.code, srv.attempts = init["code"], 6
        srv.peer, srv.session = None, ""
        srv.timeout = 1
        srv.done = False
        srv.end = time.monotonic() + 900
        user = pwd.getpwnam("nobody")
        os.chdir("/")
        os.setgroups([])
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
        print("ready", flush=True)
        while not srv.done and srv.attempts and time.monotonic() < srv.end:
            srv.handle_request()


if __name__ == "__main__":
    serve()
