"""HTTPS host for the opt-in Keycloak test. All application data travels on private pipes."""

import base64
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from html.parser import HTMLParser
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPCookieProcessor, HTTPSHandler, ProxyHandler, Request, build_opener


IMAGE = "quay.io/keycloak/keycloak@sha256:8671e6d0c04be1cbad611282a4f01180c548af08a2b028686b00245e90c24406"
ORIGIN = "https://127.0.0.1:8443"
ISSUER = ORIGIN + "/realms/example"
LIMIT = 128 * 1024
DESKTOP = sys.platform == "darwin"
DOCKER = ["docker"] if DESKTOP or os.geteuid() == 0 else ["sudo", "-n", "docker"]
SITE = "https://localhost:9443"
CALLBACK = SITE + "/provider/callback/keycloak"
BACKCHANNEL = "/provider/backchannel-logout/keycloak"
EMAIL = "alice@example.invalid"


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


class Logout(BaseHTTPRequestHandler):
    """Forward only the complete, unmodified form from the configured HTTPS listener."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if (self.path != BACKCHANNEL or not 0 < size <= LIMIT
                or self.headers.get_content_type() != "application/x-www-form-urlencoded"):
            self.send_error(400)
            return
        self.connection.settimeout(10)
        form = self.rfile.read(size)
        if len(form) != size:
            self.send_error(400)
            return
        self.server.form = form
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


def authorize(browser, listener, url, redirect, password, code=None):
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


def logout(browser, receiver):
    # End the SSO session at the provider so that Keycloak issues its own signed logout.
    url = ISSUER + "/protocol/openid-connect/logout"
    status, _, page = fetch(browser, url)
    confirm = Form(page)
    if status != 200 or not confirm.action or "session_code" not in confirm.fields:
        raise ValueError("missing Keycloak logout confirmation")
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(fetch, browser, urljoin(url, confirm.action), urlencode(confirm.fields).encode())
        receiver.handle_request()
        status, _, _ = pending.result()
    if status not in (200, 302, 303) or not receiver.form:
        raise ValueError("missing signed back-channel logout")
    return receiver.form


def check_email(reply):
    # Verify the fixture precondition only. The Rust client verifies the original ID token.
    payload = json.loads(reply)["id_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    if claims.get("email") != EMAIL or claims.get("email_verified") is not True:
        raise ValueError("the provider must assert the matching verified email")


def serve(context, listener, receiver, loopback, directory, password, secret):
    browser = None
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
            if status == 200 and op == "POST" and parse_qs(body).get(b"redirect_uri") == [CALLBACK.encode()]:
                check_email(reply)
        elif op in ("web", "native"):
            start = json.loads(body)["address"] if op == "web" else body.decode()
            browser = client(context, browser=True)
            reply = authorize(browser, listener, start, url, password)
        elif op == "logout" and browser:
            reply = logout(browser, receiver)
        elif op == "verify":
            reply = authorize(client(context, browser=True), listener, url, None, password, body.decode())
        else:
            raise ValueError("unexpected host operation")
        sys.stdout.buffer.write(f"{status} {len(reply)}\n".encode() + reply)
        sys.stdout.buffer.flush()
    raise ValueError("too many host requests")


def run(root, listener, receiver):
    target = "host.docker.internal" if DESKTOP else "127.0.0.1"
    destination = f"https://{target}:{receiver.server_port}{BACKCHANNEL}"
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
                   "firstName": "Test", "lastName": "User", "email": EMAIL,
                   "credentials": [{"type": "password", "value": password, "temporary": False}]}],
        "clients": [
            {"clientId": "native", "publicClient": True, "standardFlowEnabled": True,
             "redirectUris": [loopback, "https://app.example/native"],
             "attributes": {"pkce.code.challenge.method": "S256", "oauth2.device.authorization.grant.enabled": "true"}},
            {"clientId": "web", "secret": secret, "publicClient": False, "standardFlowEnabled": True,
             "redirectUris": ["https://app.example/provider/callback/a", "https://app.example/provider/callback/b", CALLBACK],
             "frontchannelLogout": False, "attributes": {"backchannel.logout.url": destination,
                                                          "backchannel.logout.session.required": "true"}},
        ],
    }
    (root / "realm.json").write_text(json.dumps(realm))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:host.docker.internal",
                    "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")],
                   check=True, stderr=subprocess.DEVNULL)
    context = ssl.create_default_context(cafile=str(root / "cert.pem"))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert.pem", root / "key.pem")
    receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
    receiver.timeout = 20
    receiver.form = None
    volumes = []
    for source, dest in [("cert.pem", "cert.pem"), ("key.pem", "key.pem"), ("realm.json", "data/import/example-realm.json")]:
        # The private temporary directory encloses the three read-only mounts.
        (root / source).chmod(0o644)
        volumes.extend(["-v", f"{root / source}:/opt/keycloak/{dest}:ro"])
    name = f"rsauthnz-keycloak-{os.getpid()}"
    # Docker Desktop routes the host name to the Mac. On Linux both ends use the host loopback.
    network = ["-p", "127.0.0.1:8443:8443"] if DESKTOP else ["--network=host"]
    bind = [] if DESKTOP else ["--http-host=127.0.0.1"]
    try:
        subprocess.run([*DOCKER, "run", "--detach", "--name", name, "--log-driver=none",
                        *network, *volumes, IMAGE,
                        "start-dev", *bind, "--hostname=" + ORIGIN, "--http-enabled=false", "--import-realm",
                        "--truststore-paths=/opt/keycloak/cert.pem",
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
        serve(context, listener, receiver, loopback, directory, password, secret)
    finally:
        subprocess.run([*DOCKER, "rm", "-f", name], stdout=subprocess.DEVNULL, check=True, timeout=30)


if __name__ == "__main__":
    with (tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Callback) as server,
          HTTPServer(("127.0.0.1", 0), Logout) as receiver):
        run(Path(tmp), server, receiver)
