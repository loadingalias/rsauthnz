"""Run the OpenID Foundation relying party plans. Only the Rust client evaluates the tokens."""

import json
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from html.parser import HTMLParser
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[2]
SERVER = "localhost.emobix.co.uk"
BASE = f"https://{SERVER}:8443"
MAX_BODY = 128 * 1024
MAX_LOG = 8 * 1024 * 1024
# The two Foundation images are release-v5.3.5. The database is MongoDB 8.0.40.
REGISTRY = "registry.gitlab.com/openid/conformance-suite"
IMAGES = {
    "mongodb": "mongo@sha256:409c6c0c62512e19f2b24460e17d5114ed147d555ef4b782d72c902cb816c81c",
    "server": REGISTRY + "@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961",
    "nginx": REGISTRY + "/nginx@sha256:fd5ae05bf2a8f246f600b16a198dd670051bbad44f0b59d903da6e294e02707d",
}
# The API rejects a setting that the plan fixes, even if both values agree.
# Basic and Form Post fix client authentication and response mode. The other three require both.
STATIC_CLIENT = dict(client_registration="static_client", request_type="plain_http_request")
QUERY_CLIENT = dict(STATIC_CLIENT, client_auth_type="client_secret_basic", response_mode="default")
# The seven FAPI 2.0 RP certification names. The security profile plan fixes an unsigned request and a plain response.
FAPI = dict(fapi_profile="plain_fapi", fapi_client_type="oidc", authorization_request_type="simple",
            grant_management="disabled")
SIGNED = dict(FAPI, fapi_request_method="signed_non_repudiation", fapi_response_mode="jarm")
PLANS = [
    ("oidcc-client-basic-certification-test-plan", 14, "query", STATIC_CLIENT),
    ("oidcc-client-config-certification-test-plan", 6, "query", QUERY_CLIENT),
    ("oidcc-client-formpost-basic-certification-test-plan", 14, "form_post", STATIC_CLIENT),
    ("oidcc-client-rp-initiated-logout-rp-basic", 3, "query", QUERY_CLIENT),
    ("oidcc-client-back-channel-logout-rp-basic", 8, "query", QUERY_CLIENT),
    *(("fapi2-security-profile-final-client-test-plan", 23 if binding == "dpop" else 21, "query",
       dict(FAPI, client_auth_type=auth, sender_constrain=binding))
      for auth in ("private_key_jwt", "mtls") for binding in ("dpop", "mtls")),
    ("fapi2-message-signing-final-client-test-plan", 29, "query",
     dict(SIGNED, client_auth_type="private_key_jwt", sender_constrain="dpop")),
]
# The client sends its signed request to the PAR endpoint, or in the address.
FEDERATION = dict(server_metadata="discovery", client_registration="automatic")
FEDERATION_PLANS = [("openid-federation-entity-joined-to-test-federation-rp-test-plan", 10, request, FEDERATION)
                    for request in ("pushed", "address")]


def report(*fields):
    print(*fields, file=sys.stderr, flush=True)


def docker(*args, data=None):
    return subprocess.run(["sudo", "-n", "docker", *args], input=data, capture_output=True,
                          check=True, timeout=180).stdout.decode().strip()


def start(stack, directory):
    network = "oidf-" + secrets.token_hex(6)
    docker("network", "create", "--internal", network)
    stack.callback(docker, "network", "rm", network)
    gateway = docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
    cert, key = directory / "cert.pem", directory / "key.pem"
    site, site_key = directory / "site.pem", directory / "site-key.pem"
    # The Rust TLS client has no RSA and accepts no CA certificate as the server's own.
    for out, private, kind, extra in ((cert, key, "rsa:2048", ()),
                                      (site, site_key, "ed25519", ("-addext", "basicConstraints=critical,CA:FALSE"))):
        subprocess.run(["openssl", "req", "-newkey", kind, "-nodes", "-x509", "-days", "1", "-subj", f"/CN={SERVER}",
                        "-addext", f"subjectAltName=DNS:{SERVER},DNS:client.example", *extra,
                        "-keyout", private, "-out", out], check=True, capture_output=True, timeout=15)
    options = {
        "mongodb": [],
        "server": ["--add-host", f"client.example:{gateway}", "-e", "SPRING_PROFILES_ACTIVE=dev",
                   "-e", f"BASE_URL={BASE}", "-e", f"BASE_MTLS_URL=https://{SERVER}:8444",
                   "-e", "MONGODB_HOST=mongodb",
                   # Suite 5.3.5 otherwise requests compatibility level 6.0 when the server starts.
                   "-e", "JAVA_EXTRA_ARGS=-Dopenid.mongodb.targetFeatureCompatibilityVersion=8.0",
                   "-e", "OIDC_GOOGLE_CLIENTID=google-client", "-e", "OIDC_GOOGLE_SECRET=unused",
                   "-e", "OIDC_GITLAB_CLIENTID=gitlab-client", "-e", "OIDC_GITLAB_SECRET=unused"],
        "nginx": ["--network-alias", SERVER, "-v", f"{site}:/etc/ssl/certs/nginx-selfsigned.crt:ro",
                  "-v", f"{site_key}:/etc/ssl/private/nginx-selfsigned.key:ro"],
    }
    containers = {}
    for role, image in IMAGES.items():
        report("Starting", role, image)
        name = f"{network}-{role}"
        docker("run", "--detach", "--network", network, "--network-alias", role, "--log-driver", "none",
               "--name", name, *options[role], image)
        stack.callback(docker, "rm", "-f", "--volumes", name)
        containers[role] = name
    address = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                     containers["nginx"])
    context = ssl.create_default_context(cafile=str(site))

    def fetch(method, url, data=None, authorization=b"", limit=MAX_BODY, dpop=b""):
        if not url.startswith(BASE + "/"):
            raise ValueError("provider origin")
        headers = {"Accept": "text/html" if "/authorize?" in url else "application/json"}
        if data is not None:
            headers["Content-Type"] = ("application/json" if url.startswith(BASE + "/api/")
                                       else "application/x-www-form-urlencoded")
        if authorization:
            headers["Authorization"] = authorization
        if dpop:
            headers["DPoP"] = dpop
        with closing(HTTPSConnection(SERVER, 8443, context=context, timeout=20)) as conn:
            sock = socket.create_connection((address, 8443), timeout=20)
            conn.sock = context.wrap_socket(sock, server_hostname=SERVER)
            conn.request(method, url[len(BASE):], body=data, headers=headers)
            with conn.getresponse() as response:
                body = response.read(limit + 1)
                if len(body) > limit or response.length:
                    raise ValueError("provider response size")
                return response.status, response.getheader("Location"), body, response.getheader("DPoP-Nonce", "")

    last = None
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            status = fetch("GET", BASE + "/api/plan?length=1")[0]
        except ssl.SSLCertVerificationError as error:
            report("Suite certificate check failed", error.verify_code)
            raise
        except OSError as error:
            status = type(error).__name__
        if status != last:
            report("Suite readiness", status)
            last = status
        if status == 200:
            break
        states = docker("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", *containers.values())
        for role, state in zip(containers, states.splitlines(), strict=True):
            if state != "running 0":
                report("Suite container", role, state)
                raise RuntimeError("suite container stopped")
        time.sleep(1)
    else:
        raise TimeoutError("suite startup")
    listener = stack.enter_context(HTTPServer((gateway, 0), Site))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    listener.socket = tls.wrap_socket(listener.socket, server_side=True)
    # The suite reads the Entity Configuration while a request of the client waits.
    Thread(target=listener.serve_forever, daemon=True).start()
    stack.callback(listener.shutdown)
    der = ssl.PEM_cert_to_DER_cert(site.read_text())
    return fetch, listener, containers["mongodb"], address.encode() + b"\n" + der


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/.well-known/openid-federation":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/entity-statement+jwt")
        self.send_header("Content-Length", str(len(self.server.entity)))
        self.end_headers()
        self.wfile.write(self.server.entity)

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        if self.path != "/backchannel" or not 0 < size <= MAX_BODY:
            self.send_error(400)
            return
        self.server.inbox.put(self.rfile.read(size), timeout=2)
        code = self.server.outbox.get(timeout=15)
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Length", "0")
        self.end_headers()


class Form(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.action = None
        self.fields = []
        self.feed(page.decode())

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "form":
            self.action = attrs.get("action")
        if tag == "input" and attrs.get("type", "").lower() == "hidden":
            self.fields.append((attrs["name"], attrs.get("value", "")))


def callback(fetch, address, redirect, mode):
    status, location, body, _ = fetch("GET", address)
    if mode == "query" and status in (302, 303) and location and location.startswith(redirect + "?"):
        return 200, urlsplit(location).query.encode()
    if mode == "form_post" and status == 200:
        form = Form(body)
        if form.action == redirect:
            return 200, urlencode(form.fields).encode()
    return 400, b""


def check_return(database, uri, state, location):
    if not location or location.partition("?")[0] != uri or "#" in location:
        return 0
    # Run the shipped browser module in the JavaScript runtime of the database image.
    # Only browser effects come from the host. The module checks the returned state.
    program = """
        const {query, state, source} = JSON.parse(require('fs').readFileSync(0, 'utf8'));
        let moved = false, removed = false, cleared = false;
        require('vm').runInNewContext(source, {
            URLSearchParams: require('url').URLSearchParams,
            location: {pathname: '/provider/logged-out', search: query, replace: url => moved = url === '/'},
            sessionStorage: {getItem: k => k === 'rsauthnz.logout' ? state : null,
                             removeItem: k => removed = k === 'rsauthnz.logout'},
            history: {replaceState: (_, title, path) => cleared = path === '/provider/logged-out'},
            document: {body: {}}
        });
        print(cleared && moved && removed ? 200 : cleared && !moved && !removed ? 400 : 0);
    """
    data = dict(query=urlsplit(location).query, state=state,
                source=(ROOT / "rsauthnz-http/browser/logout.js").read_text())
    return int(docker("exec", "-i", database, "mongosh", "--nodb", "--norc", "--quiet",
                      "--eval", program, data=json.dumps(data).encode()))


def request():
    header = sys.stdin.buffer.readline(128)
    if not header:
        raise EOFError
    op, *sizes = header.decode().split()
    parts = []
    for size in sizes:
        length = int(size)
        if not 0 <= length <= MAX_BODY:
            raise ValueError("request size")
        part = sys.stdin.buffer.read(length)
        if len(part) != length:
            raise EOFError
        parts.append(part)
    url, auth, body, dpop = parts
    return op, url.decode(), auth, body, dpop


def reply(status, data=b"", nonce=""):
    sys.stdout.buffer.write(f"{status} {len(data)} {len(nonce)}\n".encode() + data + nonce.encode())
    sys.stdout.buffer.flush()


def logout(fetch, listener, database, url, body):
    client, uri, state, hint = body.decode().split("\n")
    form = urlencode(dict(client_id=client, post_logout_redirect_uri=uri, state=state, id_token_hint=hint))
    listener.inbox, listener.outbox = Queue(1), Queue(1)
    with ThreadPoolExecutor(1) as worker:
        browser = worker.submit(fetch, "POST", url, form.encode())
        try:
            token = listener.inbox.get(timeout=16)
        except Empty:
            return 0, b""
        reply(200, token)
        op, code, _, _, _ = request()
        if op != "deliver" or code not in ("200", "400", "500"):
            raise ValueError("back-channel reply")
        listener.outbox.put(int(code), timeout=2)
        status, location, _, _ = browser.result()
    if status not in (302, 303):
        return 0, b""
    try:
        return check_return(database, uri, state, location), b""
    except (ValueError, subprocess.SubprocessError):
        report("Logout script execution failed")
        return 0, b""


def exercise(fetch, listener, database, client, issuer, module, mode, profile):
    origin = f"https://client.example:{listener.server_port}"
    registration = "\n".join((module, issuer, origin, mode, client.get("client_secret", ""), *profile))
    reply(200, registration.encode())
    for _ in range(32):
        op, url, auth, body, dpop = request()
        if op == "next":
            return body.decode()
        if op == "authorize":
            reply(*callback(fetch, url, client["redirect_uri"], mode))
        elif op == "logout":
            reply(*logout(fetch, listener, database, url, body))
        elif op == "entity":
            listener.entity = body
            reply(200)
        elif op in ("GET", "POST"):
            status, _, data, nonce = fetch(op, url, body if op == "POST" else None, auth, dpop=dpop)
            if url == issuer + "/token" and status == 200:
                # The federation plan omits two members that RFC 6749, section 5.1, requires.
                data = json.dumps(dict(json.loads(data), access_token="unused", token_type="Bearer")).encode()
            reply(status, data, nonce)
        else:
            raise ValueError("unknown operation")
    raise ValueError("too many client requests")


def api(fetch, route, *, post=None, **params):
    query = "?" + urlencode(params) if params else ""
    method = "GET" if post is None else "POST"
    status, _, data, _ = fetch(method, BASE + "/api/" + route + query, post, limit=MAX_LOG)
    if status not in (200, 201):
        report("Suite API", method, route.split("/")[0], status)
        raise ValueError("suite API")
    return json.loads(data)


def wait(fetch, test_id, states, seconds):
    for _ in range(seconds * 4):
        info = api(fetch, "info/" + test_id)
        if info["status"] in states or info["status"] in ("FINISHED", "INTERRUPTED"):
            return info
        time.sleep(0.25)
    return info


# A FAPI 2.0 happy path ends at the protected resource. Each fault names the refusal that detects it.
FAPI_REFUSALS = {
    "discovery-issuer-mismatch": {"Discovered"},
    "invalid-iss": {"IdToken(Issuer)"},
    "invalid-missing-iss": {"IdToken(Issuer)", "IdToken(Claims)"},
    "invalid-aud": {"IdToken(Audience)"},
    "invalid-missing-aud": {"IdToken(Audience)", "IdToken(Claims)"},
    "invalid-secondary-aud": {"AuthorizedParty"},
    "invalid-null-alg": {"IdToken(Algorithm)", "IdToken(Malformed)"},
    "invalid-alternate-alg": {"IdToken(Algorithm)"},
    "invalid-expired-exp": {"IdToken(Expired)"},
    "invalid-missing-exp": {"IdToken(Expired)", "IdToken(Claims)"},
    "invalid-nonce": {"Nonce"},
    "invalid-missing-nonce": {"Nonce"},
    "invalid-authorization-response-iss": {"Mixup"},
    "remove-authorization-response-iss": {"Mixup"},
    "ensure-authorization-response-with-invalid-state-fails": {"State"},
    "ensure-authorization-response-with-invalid-missing-state-fails": {"State"},
    "ensure-jarm-without-iss-fails": {"Response(Issuer)", "Response(Claims)"},
    "ensure-jarm-with-invalid-iss-fails": {"Response(Issuer)"},
    "ensure-jarm-without-aud-fails": {"Response(Audience)", "Response(Claims)"},
    "ensure-jarm-with-invalid-aud-fails": {"Response(Audience)"},
    "ensure-jarm-without-exp-fails": {"Response(Expired)", "Response(Claims)"},
    "ensure-jarm-with-expired-exp-fails": {"Response(Expired)"},
    "ensure-jarm-with-invalid-sig-fails": {"Response(Signature)"},
    "ensure-jarm-signature-is-not-none": {"Response(Algorithm)", "Response(Malformed)"},
}


# At its token endpoint, suite 5.3.5 compares the audience of the client assertion with the entity ID of the client
# (OpenIDFederationClientTest.java:388). The client sends the ID of the provider, the only audience that OpenID
# Federation 1.0, section 12.1.1.2, permits in the pushed request.
SUITE_DEFECT = ("openid-federation-client", ["ValidateClientAssertionClaims"])


# Negative tests can finish after silence. Check the client's decision independently.
def expected(plan, module):
    if plan.startswith("openid-federation"):
        if module.startswith("invalid-") and not module.endswith("-id-token"):
            return {"Federation"}
        return {"invalid-iss-in-id-token": {"IdToken(Issuer)"},
                "invalid-aud-in-id-token": {"IdToken(Audience)"}}.get(module, {"signed-in"})
    if plan.startswith("fapi2"):
        return FAPI_REFUSALS.get(module, {"api-200"})
    if module.startswith("rp-backchannel-rpinitlogout-"):
        return {"logout-400-200"}
    if module.startswith("rp-init-logout-"):
        return {"logout-200-400"}
    if module.startswith("rp-"):
        return {"logout-200-200"}
    return {
        "discovery-openid-config": {"discovered"},
        "discovery-jwks-uri-keys": {"discovered"},
        "discovery-issuer-mismatch": {"Discovered"},
        "invalid-iss": {"IdToken(Issuer)"},
        "invalid-aud": {"IdToken(Audience)"},
        "missing-iat": {"Claims"},
        "missing-sub": {"Claims"},
        "invalid-sig-rs256": {"IdToken(Signature)"},
        "idtoken-sig-none": {"IdToken(Algorithm)", "IdToken(Malformed)"},
        "nonce-invalid": {"Nonce"},
        "userinfo-invalid-sub": {"Claims"},
        "kid-absent-multiple-jwks": {"UnknownKey", "signed-in"},
    }.get(module, {"signed-in"})


def run_module(fetch, listener, database, plan, entry, config, mode, profile):
    name = entry["testModule"]
    prefix = re.match("((oidcc|fapi2-security-profile-final)-client-test|openid-federation-client)-?", name)
    if not prefix or not re.fullmatch("[-a-z0-9_]*", name):
        raise ValueError("unexpected module")
    module = name[prefix.end():]
    params = {"plan": plan["id"], "test": name}
    if "variant" in entry:
        params["variant"] = json.dumps(entry["variant"])
    test_id = api(fetch, "runner", post=b"", **params)["id"]
    info = wait(fetch, test_id, {"CONFIGURED", "WAITING"}, 30)
    if info["status"] == "CONFIGURED":
        api(fetch, "runner/" + test_id, post=b"")
        info = wait(fetch, test_id, {"WAITING"}, 15)
    outcome = "not-started"
    if info["status"] == "WAITING":
        issuer = BASE + "/test/a/" + config["alias"] + ("" if "federation" in config else "/")
        outcome = exercise(fetch, listener, database, config["client"], issuer, module, mode, profile)
        info = wait(fetch, test_id, set(), 10)
    logs = api(fetch, "log/" + test_id)
    # Project each event onto suite condition names and verdicts. Even free text can contain credentials.
    events = []
    for event in logs:
        src = event.get("src") or ""
        result = event.get("result") or ""
        if re.fullmatch(r"[-.a-zA-Z0-9_$]{1,192}", src) and re.fullmatch("[A-Z_]{1,24}", result):
            events.append([src, result])
    status, result = info["status"], info["result"]
    failures = [src for src, verdict in events if verdict == "FAILURE"]
    defect = (prefix[1], failures) == SUITE_DEFECT
    checked = bool(events) and (defect or not failures) and status == "FINISHED" and outcome in expected(name, module)
    ok = checked and (defect or result in ("PASSED", "WARNING"))
    # The suite skips the optional unsigned ID token case when the client refuses the token.
    optional_skip = checked and module == "idtoken-sig-none" and result == "SKIPPED"
    report(name, status, result, outcome, *failures[:4])
    return dict(test=name, id=test_id, status=status, result=result, client=outcome, ok=ok,
                optional_skip=optional_skip, suite_defect=defect, events=events)


def signing_key(kid):
    der = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                          "-outform", "DER"], check=True, capture_output=True, timeout=15).stdout
    # In the SEC 1 form, `d` follows the version, and the form ends in `x` and `y`.
    _, _, end = der.partition(b"\x02\x01\x01\x04\x20")
    d, x, y = (urlsafe_b64encode(part).rstrip(b"=").decode() for part in (end[:32], end[-64:-32], end[-32:]))
    return dict(kty="EC", crv="P-256", alg="ES256", use="sig", kid=kid, x=x, y=y, d=d)


def run_plans(plans, fetch, listener, database, site):
    # The client gives its public key set and its TLS certificate, and it takes the address and certificate of nginx.
    op, _, _, keys, _ = request()
    if op != "client":
        raise ValueError("expected the client keys")
    jwks, _, der = keys.partition(b"\n")
    reply(200, site)
    if request()[0] != "next":
        raise ValueError("expected initial request")
    origin = f"https://client.example:{listener.server_port}"
    redirect = origin + "/provider/callback/oidf"
    records = ROOT / "target/sanitizers/oidf" / secrets.token_hex(6)
    records.mkdir(parents=True)
    passed = True
    for name, count, mode, variant in plans:
        alias = "client" + secrets.token_hex(6)
        extra = {}
        if variant is FEDERATION:
            anchor, entity, server = (dict(keys=[signing_key(kid)]) for kid in ("anchor", "entity", "server"))
            # The suite does not start without an encryption key. The client uses none.
            server["keys"].append(dict(signing_key("encryption"), use="enc", alg="ECDH-ES"))
            pins = {member: value for member, value in anchor["keys"][0].items() if member != "d"}
            root = f"{BASE}/test/a/{alias}/trust-anchor"
            profile, record, mode = (mode, root, json.dumps(dict(keys=[pins])), root), f"{name}-{mode}", "query"
            client = dict(redirect_uri=redirect)
            extra = dict(federation=dict(entity_identifier=origin, op_ec_jwks=entity, op_server_jwks=server),
                         federation_trust_anchor=dict(trust_anchor_jwks=anchor))
        elif "fapi_profile" in variant:
            auth, binding = variant["client_auth_type"], variant["sender_constrain"]
            # A certificate-bound token reaches the resource only at the mutual TLS address.
            base = f"https://{SERVER}:8444/test-mtls/a/{alias}/" if binding == "mtls" else f"{BASE}/test/a/{alias}/"
            profile = (auth, binding, variant.get("fapi_request_method", "unsigned"),
                       variant.get("fapi_response_mode", "plain_response"), base + "open-banking/v1.1/accounts")
            client = dict(client_id="rsauthnz", scope="openid", redirect_uri=redirect,
                          jwks=json.loads(jwks), certificate=ssl.DER_cert_to_PEM_cert(der))
            record = f"{name}-{auth}-{binding}"
        else:
            profile, record = (), name
            client = dict(client_id="rsauthnz", client_secret=secrets.token_urlsafe(32), redirect_uri=redirect,
                          token_endpoint_auth_method="client_secret_basic", id_token_signed_response_alg="RS256")
            if "logout" in name:
                client.update(backchannel_logout_uri=origin + "/backchannel",
                              post_logout_redirect_uri=origin + "/provider/logged-out")
        config = dict(client=client, alias=alias, publish="none", description="OpenID Connect RP",
                      waitTimeoutSeconds=4, **extra)
        report("Plan", record)
        plan = api(fetch, "plan", post=json.dumps(config).encode(), planName=name, variant=json.dumps(variant))
        modules = plan["modules"]
        names = {entry["testModule"] for entry in modules}
        if not len(names) == len(modules) == count:
            report("Expected modules", count, "received", len(modules), "unique", len(names))
            passed = False
        if len(modules) > 32:
            raise ValueError("module count")
        with (records / (record + ".jsonl")).open("x") as output:
            print(json.dumps(dict(suite="5.3.5", images=IMAGES, plan=name, id=plan["id"], variant=variant)),
                  file=output)
            for entry in modules:
                result = run_module(fetch, listener, database, plan, entry, config, mode, profile)
                print(json.dumps(result), file=output, flush=True)
                passed &= result["ok"] or result["optional_skip"]
    return passed


def main():
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        passed = run_plans(FEDERATION_PLANS if sys.argv[1:] == ["federation"] else PLANS, *start(stack, directory))
    report("Suite teardown complete")
    reply(204)
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        # Exception messages and tracebacks from transports can include a credential.
        trace = error.__traceback__
        while trace.tb_next and trace.tb_next.tb_frame.f_code.co_filename == __file__:
            trace = trace.tb_next
        report("Suite host failed", type(error).__name__, trace.tb_lineno)
        if isinstance(error, subprocess.CalledProcessError):
            report("Tool status", error.returncode, "operation", error.cmd[3] if error.cmd[0] == "sudo" else error.cmd[0])
        sys.exit(1)
