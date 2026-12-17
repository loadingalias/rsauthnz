"""HTTPS host for the opt-in Keycloak test. All application data travels on private pipes."""

import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from html.parser import HTMLParser
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPCookieProcessor, HTTPSHandler, ProxyHandler, Request, build_opener


IMAGE = "quay.io/keycloak/keycloak@sha256:8671e6d0c04be1cbad611282a4f01180c548af08a2b028686b00245e90c24406"
ORIGIN = "https://127.0.0.1:8443"
ISSUER = ORIGIN + "/realms/example"
LIMIT = 128 * 1024
DOCKER = ["sudo", "-n", "docker"]


class Callback(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # The request line contains a one-use code.

    def do_GET(self):
        target = urlsplit(self.path)
        if self.headers["Host"] != self.server.authority or target.path != "/native":
            self.send_error(400)
            return
        self.server.query = target.query.encode()
        self.send_response(204)
        self.end_headers()


class Form(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.action = None
        self.fields = {}
        self.names = set()
        self.feed(page.decode())

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.action = attrs.get("action")
        if tag in ("input", "button") and "name" in attrs:
            name = attrs["name"]
            self.names.add(name)
            if (attrs.get("type") or "").lower() == "hidden":
                self.fields[name] = attrs.get("value", "")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def client(context, browser=False):
    cookies = [HTTPCookieProcessor()] if browser else []
    opener = build_opener(HTTPSHandler(context=context), ProxyHandler({}), NoRedirect(), *cookies)
    if browser:
        # Keycloak also routes a JSON device authorization request at the verification path.
        opener.addheaders.append(("Accept", "text/html"))
    return opener


def fetch(opener, url, data=None):
    if not url.startswith(ORIGIN + "/"):
        raise ValueError("unexpected provider origin")
    try:
        response = opener.open(Request(url, data=data), timeout=15)
    except HTTPError as error:
        response = error
    with response:
        body = response.read(LIMIT + 1)
        if len(body) > LIMIT or response.length:
            raise ValueError("invalid provider response size")
        return response.status, response.headers.get("Location"), body


def loopback_query(listener, target):
    with closing(HTTPConnection(listener.authority, timeout=5)) as connection:
        connection.request("GET", target.path + "?" + target.query)
        listener.handle_request()
        if connection.getresponse().status != 204:
            raise ValueError("loopback callback failed")
        return listener.query


def authorize(context, listener, url, redirect, password, code=None):
    browser = client(context, browser=True)
    data = None
    signed_in = False
    for step in range(1, 13):
        status, location, page = fetch(browser, url, data)
        if status in (302, 303):
            url = urljoin(url, location)
            if redirect and url.partition("?")[0] == redirect:
                target = urlsplit(url)
                if redirect.startswith("http://"):
                    return loopback_query(listener, target)
                return target.query.encode()
            data = None
            continue
        if status != 200:
            raise ValueError(f"provider returned HTTP {status} at browser step {step}")
        form = Form(page)
        if not form.action:
            if code and signed_in:
                return b""  # The token endpoint must still confirm the approval.
            raise ValueError(f"missing provider form at browser step {step}")
        url = urljoin(url, form.action)
        if url == redirect:
            return urlencode(form.fields).encode()
        if "device_user_code" in form.names and code:
            form.fields["device_user_code"] = code
        elif "password" in form.names and not signed_in:
            form.fields.update(username="alice", password=password)
            signed_in = True
        elif "accept" in form.names and signed_in:
            form.fields["accept"] = "Yes"
        else:
            raise ValueError(f"unexpected provider form at browser step {step}")
        data = urlencode(form.fields).encode()
    raise ValueError("too many browser steps")


def serve(context, listener, loopback, directory, password, secret):
    backend = client(context)
    config = {"custody": str(directory), "loopback": loopback, "registration": secret}
    for _ in range(64):
        line = sys.stdin.buffer.readline(128)
        if not line:
            return
        op, address_size, body_size = line.decode().split()
        sizes = int(address_size), int(body_size)
        if not all(0 <= size <= LIMIT for size in sizes):
            raise ValueError("invalid host message size")
        url = sys.stdin.buffer.read(sizes[0]).decode()
        body = sys.stdin.buffer.read(sizes[1])
        status = 200
        if op in config:
            reply = config[op].encode()
        elif op in ("GET", "POST"):
            status, _, reply = fetch(backend, url, body if op == "POST" else None)
        elif op in ("web", "native"):
            start = json.loads(body)["address"] if op == "web" else body.decode()
            reply = authorize(context, listener, start, url, password)
        elif op == "verify":
            reply = authorize(context, listener, url, None, password, body.decode())
        else:
            raise ValueError("unexpected host operation")
        sys.stdout.buffer.write(f"{status} {len(reply)}\n".encode() + reply)
        sys.stdout.buffer.flush()
    raise ValueError("too many host requests")


def run(root, listener):
    listener.authority = f"127.0.0.1:{listener.server_port}"
    listener.timeout = 5
    loopback = "http://" + listener.authority + "/native"
    password = secrets.token_urlsafe(32)
    secret = secrets.token_urlsafe(32)
    directory = root / "custody"
    directory.mkdir(mode=0o700)
    realm = {
        "realm": "example", "enabled": True, "sslRequired": "all",
        "users": [{"username": "alice", "enabled": True, "emailVerified": True,
                   "firstName": "Test", "lastName": "User", "email": "alice@example.invalid",
                   "credentials": [{"type": "password", "value": password, "temporary": False}]}],
        "clients": [
            {"clientId": "native", "publicClient": True, "standardFlowEnabled": True,
             "redirectUris": [loopback, "https://app.example/native"],
             "attributes": {"pkce.code.challenge.method": "S256", "oauth2.device.authorization.grant.enabled": "true"}},
            {"clientId": "web", "secret": secret, "publicClient": False, "standardFlowEnabled": True,
             "redirectUris": ["https://app.example/provider/callback/a", "https://app.example/provider/callback/b"]},
        ],
    }
    (root / "realm.json").write_text(json.dumps(realm))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")],
                   check=True, stderr=subprocess.DEVNULL)
    context = ssl.create_default_context(cafile=str(root / "cert.pem"))
    volumes = []
    for source, dest in [("cert.pem", "cert.pem"), ("key.pem", "key.pem"), ("realm.json", "data/import/example-realm.json")]:
        # The private temporary directory encloses the three read-only mounts.
        (root / source).chmod(0o644)
        volumes.extend(["-v", f"{root / source}:/opt/keycloak/{dest}:ro"])
    name = f"rsauthnz-keycloak-{os.getpid()}"
    try:
        subprocess.run([*DOCKER, "run", "--detach", "--name", name, "--log-driver=none",
                        "-p", "127.0.0.1:8443:8443", *volumes, IMAGE,
                        "start-dev", "--hostname=" + ORIGIN, "--http-enabled=false", "--import-realm",
                        "--https-certificate-file=/opt/keycloak/cert.pem", "--https-certificate-key-file=/opt/keycloak/key.pem"],
                       stdout=subprocess.DEVNULL, check=True, timeout=240)
        backend = client(context)
        for _ in range(120):
            try:
                if fetch(backend, ISSUER + "/.well-known/openid-configuration")[0] == 200:
                    break
            except (URLError, ConnectionError):
                pass
            time.sleep(1)
        else:
            raise TimeoutError("provider startup")
        serve(context, listener, loopback, directory, password, secret)
    finally:
        subprocess.run([*DOCKER, "rm", "-f", name], stdout=subprocess.DEVNULL, check=True, timeout=30)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Callback) as server:
        run(Path(tmp), server)
