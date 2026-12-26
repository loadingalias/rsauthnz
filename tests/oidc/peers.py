"""Join a federation of lighthouse: sign in at simplesamlphp-module-oidc, and check the site with the Foundation suite.

Only the Rust client evaluates the tokens."""

import json
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from base64 import urlsafe_b64decode
from contextlib import ExitStack
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urljoin
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).parent))
from foundation import (FEDERATION, IMAGES, MAX_BODY, SERVER, Form, callback, certificate, connect,  # noqa: E402
                        docker, reply, report, request, run_plan, serve, suite)

# lighthouse 0.24.1, and the image that simplesamlphp-module-oidc 6.6.2 names for its container.
LIGHTHOUSE = "oidfed/lighthouse@sha256:657da1cf35c030e6e76b4464e5af884a9d70a3916b35566c573db50a24c16437"
SIMPLESAMLPHP = "cirrusid/simplesamlphp@sha256:9ae050473c68ce13c5451839cb64257eaa17be3a4d2c9a3f87996bbe0cebb0aa"
MODULE = "simplesamlphp/simplesamlphp-module-oidc:6.6.2"
ANCHOR, SUPERIOR, PROVIDER = "https://anchor.example", "https://intermediate.example", "https://op.example"
STATEMENT = "/.well-known/openid-federation"
SSP = "/var/simplesamlphp"


def claims(statement):
    payload = statement.split(b".")[1]
    return json.loads(urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))


def start(stack, directory, network, gateway, cert, key, root):
    context = ssl.create_default_context(cafile=str(root))
    addresses, resolve = {"client.example": gateway}, socket.getaddrinfo
    socket.getaddrinfo = lambda host, *rest, **more: resolve(addresses.get(host, host), *rest, **more)

    class Stop(HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None if args[-1].startswith("https://client.example:") else super().redirect_request(*args)

    browser = build_opener(HTTPSHandler(context=context), HTTPCookieProcessor(), Stop())

    def fetch(method, url, data=None, authorization=b""):
        headers = {"Accept": "*/*"}
        if authorization:
            headers["Authorization"] = authorization.decode()
        if data is not None:
            headers["Content-Type"] = "application/json" if "/api/" in url else "application/x-www-form-urlencoded"
        try:
            response = browser.open(Request(url, data, headers, method=method), timeout=20)
        except HTTPError as error:
            response = error
        with response:
            return response.status, response.headers["Location"], response.read(MAX_BODY), ""

    def run(entity, image, options, command):
        name = entity.removeprefix("https://")
        container = f"{network}-{name.split('.')[0]}"
        report("Starting", name)
        docker("run", "--detach", "--network", network, "--network-alias", name, "--name", container,
               "--add-host", f"client.example:{gateway}", *options, image, "-c", command)
        stack.callback(docker, "rm", "-f", "--volumes", container)
        addresses[name] = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
        for _ in range(40):
            try:
                state, _, statement, _ = fetch("GET", entity + STATEMENT)
                if state == 200:
                    return statement
            except OSError as error:
                state = error
            time.sleep(0.5)
        report(name, state)
        subprocess.run(["sudo", "-n", "docker", "logs", "--tail", "30", container], stdout=sys.stderr, timeout=20)
        raise TimeoutError("peer startup")

    def mount(target, content):
        path = directory / secrets.token_hex(6)
        path.write_text(content)
        return "-v", f"{path}:{target}:ro"

    def lighthouse(entity, superiors):
        config = dict(entity_id=entity,
                      server=dict(port=443, tls=dict(enabled=True, cert="/tls/cert.pem", key="/tls/key.pem")),
                      signing=dict(alg="ES256", kms="filesystem", pk_backend="db", auto_generate_keys=True,
                                   filesystem=dict(key_dir="/data/keys")),
                      storage=dict(driver="sqlite", data_dir="/data"), api=dict(admin=dict(enabled=True)),
                      federation_data=dict(authority_hints=superiors),
                      endpoints={name: dict(path="/" + name) for name in ("fetch", "list", "resolve")})
        options = ("-v", f"{cert}:/tls/cert.pem:ro", "-v", f"{key}:/tls/key.pem:ro",
                   "-v", f"{root}:/usr/local/share/ca-certificates/root.crt:ro",
                   *mount("/config.yaml", json.dumps(config)), "--entrypoint", "sh")
        return run(entity, LIGHTHOUSE, options, "mkdir -p /data/keys && /lhmigrate config2db -c /config.yaml "
                                                "--db-dir /data && exec /entrypoint.sh")

    def enroll(superior, statement, kind):
        subject = claims(statement)
        body = dict(entity_id=subject["sub"], status="active", jwks=subject["jwks"], registered_entity_types=[kind])
        status, _, _, _ = fetch("POST", superior + "/api/v1/admin/subordinates", json.dumps(body).encode())
        if status != 201:
            raise ValueError("enrollment")

    anchor = lighthouse(ANCHOR, [])
    enroll(ANCHOR, lighthouse(SUPERIOR, [ANCHOR]), "federation_entity")
    pins = json.dumps(claims(anchor)["jwks"])
    report("Building", MODULE)
    # Composer refuses this version for an advisory about a provider with several clients. This provider has one.
    image = docker("build", "-q", "-", data=f"""FROM {SIMPLESAMLPHP}
RUN cd $SSP_DIR && composer config --json audit.ignore '["PKSA-p19q-17bd-5sg9"]' && \\
    COMPOSER_REQUIRE={MODULE} /opt/simplesaml/module-setup.sh
""".encode())
    signer = r"\Lcobucci\JWT\Signer\Ecdsa\Sha256::class"
    options = [
        "-e", "APACHE_CERT_NAME=peers", "-v", f"{cert}:/etc/ssl/certs/peers.pem:ro",
        "-v", f"{key}:/etc/ssl/private/peers.key:ro", "-v", f"{root}:/etc/ssl/certs/ca-certificates.crt:ro",
        *mount("/etc/apache2/sites-enabled/ssp-override.cf", """RewriteEngine On
RewriteRule ^/.well-known/(openid-[a-z]+)$ /simplesaml/module.php/oidc/.well-known/$1 [PT]
RewriteCond %{HTTP:Authorization} .+
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
"""),
        *mount(SSP + "/config/config-override.php", f"""<?php
$config['module.enable'] = ['exampleauth' => true, 'oidc' => true, 'core' => true, 'admin' => true];
$config['database.dsn'] = 'sqlite:{SSP}/data/peers.sq3';
$config['secretsalt'] = '{secrets.token_hex(16)}';
"""),
        *mount(SSP + "/config/authsources.php", """<?php
$config = ['people' => ['exampleauth:UserPass', 'users' => ['alice:alice' => ['uid' => ['alice']]]]];
"""),
        *mount(SSP + "/config/module_oidc.php", f"""<?php
use SimpleSAML\\Module\\oidc\\ModuleConfig;
$config = [
    ModuleConfig::OPTION_AUTH_SOURCE => 'people',
    ModuleConfig::OPTION_AUTH_USER_IDENTIFIER_ATTRIBUTE => 'uid',
    ModuleConfig::OPTION_TOKEN_AUTHORIZATION_CODE_TTL => 'PT10M',
    ModuleConfig::OPTION_TOKEN_REFRESH_TOKEN_TTL => 'P1M',
    ModuleConfig::OPTION_TOKEN_ACCESS_TOKEN_TTL => 'PT1H',
    ModuleConfig::OPTION_TOKEN_SIGNER => {signer},
    ModuleConfig::OPTION_FEDERATION_ENABLED => true,
    ModuleConfig::OPTION_FEDERATION_TOKEN_SIGNER => {signer},
    ModuleConfig::OPTION_FEDERATION_TRUST_ANCHORS => ['{ANCHOR}' => '{pins}'],
    ModuleConfig::OPTION_FEDERATION_AUTHORITY_HINTS => ['{SUPERIOR}'],
];
"""),
        "--entrypoint", "sh"]
    for name in ("oidc_module", "oidc_module_federation"):
        public, private = directory / f"{name}.pub", directory / f"{name}.key"
        subprocess.run(["openssl", "genpkey", "-quiet", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", private, "-outpubkey", public], check=True, timeout=15)
        for path in (public, private):
            path.chmod(0o644)
        options += ["-v", f"{public}:{SSP}/cert/{name}.crt:ro", "-v", f"{private}:{SSP}/cert/{name}.key:ro"]
    provider = run(PROVIDER, image, options, f"su www-data -s /bin/sh -c 'php {SSP}/modules/oidc/bin/install.php' && "
                                             "exec apache2-foreground")
    enroll(SUPERIOR, provider, "openid_provider")

    def visit(method, url):
        """The person signs in one time. The cookie of the provider serves the next visit."""
        status, location, body, _ = fetch(method, url)
        form = Form(body) if status == 200 else None
        if form and form.action is not None:
            person = [*form.fields, ("username", "alice"), ("password", "alice")]
            return fetch("POST", urljoin(url, form.action), urlencode(person).encode())
        return status, location, body, ""

    return fetch, visit, enroll, pins


def main():
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        directory.chmod(0o755)
        network, gateway = connect(stack, "peers")
        root, root_key = certificate(directory, "root", "-addext", "keyUsage=critical,keyCertSign")
        peers = (entity.removeprefix("https://") for entity in (ANCHOR, SUPERIOR, PROVIDER))
        cert, key = certificate(directory, "peers", "-CA", root, "-CAkey", root_key,
                                "-addext", "subjectAltName=DNS:" + ",DNS:".join(("client.example", SERVER, *peers)),
                                "-addext", "basicConstraints=critical,CA:FALSE")
        fetch, visit, enroll, pins = start(stack, directory, network, gateway, cert, key, root)
        listener = serve(stack, gateway, cert, key)
        origin = f"https://client.example:{listener.server_port}"
        for operation, answer in (("client", "\n"),
                                  ("next", "\n".join(("peers", PROVIDER, origin, "query", "", "address",
                                                      ANCHOR, pins, SUPERIOR)))):
            if request()[0] != operation:
                raise ValueError("expected " + operation)
            reply(200, answer.encode())
        while True:
            op, url, auth, body, _ = request()
            if op == "next":
                break
            if op == "entity":
                listener.entity = body
                enroll(SUPERIOR, body, "openid_relying_party")
                reply(200)
            elif op == "authorize":
                reply(*callback(visit, url, origin + "/provider/callback/oidf", "query"))
            else:
                status, _, data, _ = fetch(op, url, body if op == "POST" else None, auth)
                reply(status, data)
        report("Peers", body.decode())
        passed = body == b"signed-in"
        if passed:
            # The suite follows the same superiors to the Entity Configuration that the provider accepted.
            plan = "openid-federation-deployed-entity-test-plan"
            site = dict(entity_identifier=origin, de_trust_anchor=ANCHOR, de_trust_anchor_jwks=json.loads(pins))
            _, _, fetch = suite(stack, network, gateway, IMAGES["server"], cert, key, root)
            passed = run_plan(fetch, plan, plan, 5, FEDERATION, dict(alias="site", publish="none", federation=site))
    reply(204)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
