#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Sign this demo in to a fresh iya-sts and confirm two Shared Signals events.

Starts the latest main branch of iya-sts in memory mode, with persistence and
clustering off and no request workers, unless IYA_STS_URL is already set.
Registers the demo by running the install script,
`node scripts/configure-iya-sts.ts`, inside the demo image, signs in through the
demo, emits a credential-change and a session-revoked event, and requires the
demo's /live-status to show both. The second one also ends the local session.

The trust chain goes in the way a user's does. The script copies this
checkout to a scratch build context (without .git, node_modules, dist or
demo/generated), points its demo/saml.json at this iya-sts and this demo, and
builds the image. The install script runs in that image and writes the listener
CA trust chain to the file idpCa names, in the context's demo/generated, with
the service provider's key pair and the IdP metadata. Only then is the demo
image built again, and it carries the chain from build time; the script checks
the image's copy equals the saved one and that nothing else from demo/generated
is in the image. The install run mounts the configuration file, so a written ssf client
path or pep section is in the context before the image is built again.
The demo container gets no CA mount. It mounts the key, the certificate
and the IdP metadata, one file each, and, when the install script wrote
them, the receiver's TLS client key and certificate and the PEP key.
idpCa is never rewritten. `--pep` (or LIVE_PEP=1) checks both protected
pages in central mode and again in local mode, and a policy change that
arrives on the event.
This script reads the saved chain for its own HTTPS client.

The unit suite stays `docker build --target test`. This file is the live half.
It uses the host's Python and Docker. The demo runs in a container. Configuring
the client is Node, `node scripts/configure-iya-sts.ts`, inside the demo image,
not node or npm on the host. It imports the library sources. Do not bind
port 3000, 8081, or 18481-18495.

IYA_STS_URL, when set, uses an iya-sts that is already running and does not
stop it. This script never removes iya-sts-live-main, iya-sts-live-probe, or a
container whose name starts with sts. Otherwise it uses IYA_STS_IMAGE, or
clones main (or builds IYA_STS_SRC), and removes only the container it started.
The demo container it removes is saml2-sp-nodejs-live-demo.

`--pep` (or LIVE_PEP=1) runs the install script with `--pep central`, checks both
protected pages for the test user and for a second user whose attr1 is not abc123,
then starts the demo again in local mode and requires a policy change to arrive
through the pep-policies-changed event. The configuration file is mounted while
the install script runs, so the pep section and the receiver's TLS client paths
are what the next image build copies. The PEP key and the TLS client key stay
out of the image and are mounted one file each.
"""

import base64
import email.message
import http.client
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from pep_demo import ATTRIBUTE_PROTECTED, PEP_KEY, TEST_ATTRIBUTE, TEST_ATTRIBUTE_VALUE, orders_policy

ROOT = Path(__file__).resolve().parents[1]
STS_REPO = "https://github.com/rcbj/iya-sts.git"
CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
CREDENTIAL_CHANGE = CAEP + "credential-change"
SESSION_REVOKED = CAEP + "session-revoked"
FORBIDDEN_PORTS = {3000, 8081, *range(18481, 18496)}
PROTECTED_CONTAINERS = {"iya-sts-live-main", "iya-sts-live-probe"}

PROFILE = {
    "repo": "saml2-sp-nodejs",
    "login_path": "/login",
    "status_path": "/live-status",
    "configure": ["node", "scripts/configure-iya-sts.ts"],
    "config_file": "demo/saml.json",
    "password_env": "SAML_DEMO_USER_PASSWORD",
    "test_user": "saml-demo-user",
}


class LoopbackCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Send a Secure cookie to loopback HTTP. Browsers do this for localhost."""

    def _loopback(self, request):
        host = (request.host or "").split(":")[0].strip("[]")
        return host in ("localhost", "127.0.0.1", "::1")

    def set_ok_secure(self, cookie, request):
        if cookie.secure and self._loopback(request):
            return True
        return http.cookiejar.DefaultCookiePolicy.set_ok_secure(self, cookie, request)

    def return_ok_secure(self, cookie, request):
        if cookie.secure and self._loopback(request):
            return True
        return http.cookiejar.DefaultCookiePolicy.return_ok_secure(self, cookie, request)


class _CookieResponse:
    def __init__(self, headers):
        self._headers = email.message.Message()
        for name, value in headers:
            self._headers[name] = value

    def info(self):
        return self._headers


class FormFinder(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        found = {key.lower(): value for key, value in attrs}
        if tag == "form":
            self._form = {
                "action": found.get("action") or "",
                "method": (found.get("method") or "get").lower(),
                "fields": [],
            }
        elif tag == "input" and self._form is not None and found.get("name"):
            self._form["fields"].append((found["name"], found.get("value") or ""))

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class Client:
    def __init__(self, ca_file):
        self.jar = http.cookiejar.CookieJar(policy=LoopbackCookiePolicy())
        self.ssl = ssl.create_default_context(cafile=str(ca_file))
        self.ssl.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(self, method, url, body=None, headers=None, timeout=60):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise RuntimeError(f"refusing {url}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        target = urllib.request.Request(url, headers=headers or {}, method=method)
        self.jar.add_cookie_header(target)
        sent = {key.lower(): value for key, value in (headers or {}).items()}
        cookie = target.get_header("Cookie")
        if cookie and "cookie" not in sent:
            sent["cookie"] = cookie
        if body is not None and "content-length" not in sent:
            sent["content-length"] = str(len(body))
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(parts.hostname, port, context=self.ssl, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=sent)
            response = conn.getresponse()
            payload = response.read()
            header_pairs = response.getheaders()
        finally:
            conn.close()
        self.jar.extract_cookies(_CookieResponse(header_pairs), target)
        return response.status, header_pairs, payload


def header_map(pairs):
    found = {}
    for name, value in pairs:
        found.setdefault(name.lower(), []).append(value)
    return found


def one_header(pairs, name):
    values = header_map(pairs).get(name.lower()) or []
    return values[-1] if values else ""


def resolve_url(base, location):
    return urllib.parse.urljoin(base, location)


def origin_of(url):
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def path_of(url):
    return urllib.parse.urlsplit(url).path or "/"


def query_of(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)


def run(command, **kwargs):
    printable = []
    for part in command:
        if any(char.isspace() for char in part):
            printable.append(json.dumps(part))
        else:
            printable.append(part)
    print("+ " + " ".join(printable), flush=True)
    completed = subprocess.run(command, check=False, text=True, **kwargs)
    if completed.returncode != 0:
        if completed.stdout:
            print(completed.stdout, flush=True)
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, flush=True)
        raise RuntimeError(f"{command[0]} exited {completed.returncode}")
    return completed


def docker(*args, **kwargs):
    return run(["docker", *args], **kwargs)


def docker_rm(name):
    if not name:
        return
    if name in PROTECTED_CONTAINERS or name.startswith("sts"):
        raise RuntimeError(f"refusing to remove {name}")
    subprocess.run(["docker", "rm", "-f", name], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_port(port, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 2):
                return
        except OSError:
            time.sleep(1)
    raise RuntimeError(f"127.0.0.1:{port} did not accept a connection")


def wait_ready(origin, timeout):
    """Wait for discovery to answer. Readiness only: nothing is trusted from it."""
    parts = urllib.parse.urlsplit(origin)
    context = ssl._create_unverified_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=context, timeout=10)
        try:
            conn.request("GET", "/.well-known/openid-configuration")
            response = conn.getresponse()
            response.read()
            if response.status == 200:
                return
            last = f"answered {response.status}"
        except OSError as err:
            last = str(err)
        finally:
            conn.close()
        time.sleep(2)
    raise RuntimeError(f"{origin} discovery did not answer 200: {last}")


def copy_context(dest):
    """This checkout as a build context, without demo/generated or local clutter."""
    clutter = {".git", "node_modules", "dist", "_site", "_site_api", "_site_src"}

    def ignore(directory, names):
        skipped = {name for name in names if name in clutter}
        if Path(directory).resolve() == (ROOT / "demo").resolve() and "generated" in names:
            skipped.add("generated")
        return skipped

    shutil.copytree(ROOT, dest, ignore=ignore)


def rewrite_config(source, dest, sts_origin, demo_origin):
    """Point the copied saml.json at this demo and this transmitter. idpCa is left alone.

    configure-iya-sts.ts rewrites the entityID and assertion consumer URL it
    registers, and it fetches IdP metadata. It does not write ssf.transmitter.
    wantAssertionsEncrypted is left as the shipped file has it.
    """
    raw = json.loads(source.read_text(encoding="utf-8"))
    ssf = raw.get("ssf")
    if not isinstance(ssf, dict):
        ssf = {}
    ssf["transmitter"] = sts_origin.rstrip("/")
    ssf["pollIntervalMs"] = 1000
    raw["ssf"] = ssf
    demo = demo_origin.rstrip("/")
    for key in ("entityId", "acsUrl"):
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            continue
        parts = urllib.parse.urlsplit(value)
        if (parts.hostname or "") not in ("localhost", "127.0.0.1", "::1"):
            continue
        raw[key] = demo + (parts.path or "/")
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")


def json_body(payload):
    try:
        parsed = json.loads(payload.decode() if payload else "{}")
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def autopost_form(payload):
    parser = FormFinder()
    try:
        parser.feed(payload.decode("utf-8", "replace"))
    except Exception:
        return None
    for form in parser.forms:
        names = {name for name, _value in form["fields"]}
        if names.intersection({"SAMLResponse", "wresult"}) and form["method"] == "post":
            return form
    return None


class Driver:
    def __init__(self, client, sts_origin, demo_origin, username, password):
        self.client = client
        self.sts_origin = sts_origin.rstrip("/")
        self.demo_origin = demo_origin.rstrip("/")
        self.username = username
        self.password = password

    def sts(self, url):
        return origin_of(url).rstrip("/") == self.sts_origin

    def get(self, url):
        # No trace line: a status or URL that follows the password POST is, to a static
        # checker, derived from the password, and nothing derived from it is logged.
        return self.client.request("GET", url, headers={"accept": "text/html,application/json"})

    def post_json(self, url, body, csrf):
        raw = json.dumps(body).encode()
        return self.client.request("POST", url, body=raw, headers={
            "accept": "application/json",
            "content-type": "application/json",
            "origin": self.sts_origin,
            "x-csrf-token": csrf,
        })

    def open_view(self, shell_url, api_url):
        status, headers, payload = self.get(shell_url)
        if status in (301, 302, 303, 307, 308):
            return {"redirect": resolve_url(shell_url, one_header(headers, "location"))}
        view_status, _headers, view_payload = self.client.request("GET", api_url, headers={"accept": "application/json"})
        parsed = json_body(view_payload) or {}
        if view_status in (301, 302, 303, 307, 308):
            return {"redirect": resolve_url(api_url, one_header(_headers, "location"))}
        if not parsed.get("csrf"):
            snippet = (view_payload or payload or b"")[:400].decode("utf-8", "replace")
            raise RuntimeError(f"{api_url} answered {view_status} without a csrf token: {snippet}")
        return {"view": parsed.get("view") or {}, "csrf": parsed["csrf"], "json": parsed}

    def act(self, url):
        """One sign-in step. Returns the next absolute URL, or None when the demo has the browser."""
        status, headers, payload = self.get(url)
        if status in (301, 302, 303, 307, 308):
            return resolve_url(url, one_header(headers, "location"))
        path = path_of(url)
        query = query_of(url)
        if self.sts(url) and path.startswith("/authn/login"):
            pending = (query.get("authn") or [""])[0]
            opened = self.open_view(url, f"{self.sts_origin}/authn-api/pending/{urllib.parse.quote(pending)}")
            if opened.get("redirect"):
                return opened["redirect"]
            posted, post_headers, post_body = self.post_json(
                f"{self.sts_origin}/authn-api/pending/{urllib.parse.quote(pending)}/password",
                {"username": self.username, "password": self.password},
                opened["csrf"],
            )
            return self.after_act(url, posted, post_headers, post_body)
        if self.sts(url) and path.startswith("/oauth2/consent"):
            pending = (query.get("consent") or [""])[0]
            opened = self.open_view(url, f"{self.sts_origin}/authn-api/consent/{urllib.parse.quote(pending)}")
            if opened.get("redirect"):
                return opened["redirect"]
            posted, post_headers, post_body = self.post_json(
                f"{self.sts_origin}/authn-api/consent/{urllib.parse.quote(pending)}",
                {"action": "allow"},
                opened["csrf"],
            )
            return self.after_act(url, posted, post_headers, post_body)
        if self.sts(url) and (path.startswith("/authn/mfa-setup") or path.startswith("/authn/post-login")):
            return self.skip_step(url, path)
        if self.sts(url) and path.startswith("/gnap/approve/"):
            return self.approve_gnap(url)
        form = autopost_form(payload) if status == 200 else None
        if form:
            action = resolve_url(url, form["action"])
            encoded = urllib.parse.urlencode(form["fields"]).encode()
            posted, post_headers, _post_body = self.client.request("POST", action, body=encoded, headers={
                "content-type": "application/x-www-form-urlencoded",
                "origin": origin_of(url),
            })
            if posted in (301, 302, 303, 307, 308):
                return resolve_url(action, one_header(post_headers, "location"))
            if origin_of(action).rstrip("/") == self.demo_origin:
                return None
            raise RuntimeError(f"the auto-posted form stayed at {action} ({posted})")
        if origin_of(url).rstrip("/") == self.demo_origin and status < 400:
            return None
        snippet = payload[:500].decode("utf-8", "replace")
        raise RuntimeError(f"the sign-in stopped at {status} {url}: {snippet}")

    def after_act(self, url, status, headers, payload):
        parsed = json_body(payload) or {}
        if status in (301, 302, 303, 307, 308):
            return resolve_url(url, one_header(headers, "location"))
        if parsed.get("location"):
            nxt = parsed.get("next")
            step = parsed.get("step")
            location = resolve_url(self.sts_origin + "/", parsed["location"])
            if nxt == "mfa" and step == "enrol":
                return self.skip_step(location, path_of(location))
            return location
        if parsed.get("ok") is False:
            raise RuntimeError(f"the sign-in act was refused: {json.dumps(parsed)[:500]}")
        snippet = payload[:500].decode("utf-8", "replace")
        raise RuntimeError(f"the sign-in act answered {status} without a location: {snippet}")

    def skip_step(self, url, path):
        query = query_of(url)
        pending = (query.get("mfa") or query.get("authn") or [""])[0]
        if not pending:
            parts = [part for part in path.split("/") if part]
            pending = parts[-1] if parts else ""
        page = "post-login" if path.startswith("/authn/post-login") else "setup"
        operation = "post-login/skip" if page == "post-login" else "skip"
        opened = self.open_view(url, f"{self.sts_origin}/authn-api/mfa/{urllib.parse.quote(pending)}?page={page}")
        if opened.get("redirect"):
            return opened["redirect"]
        view = opened["view"]
        optional = page == "post-login" or (isinstance(view.get("setup"), dict) and view["setup"].get("optional"))
        if not optional:
            raise RuntimeError(f"a required step is in the way at {url}")
        posted, post_headers, post_body = self.post_json(
            f"{self.sts_origin}/authn-api/mfa/{urllib.parse.quote(pending)}/{operation}",
            {},
            opened["csrf"],
        )
        return self.after_act(url, posted, post_headers, post_body)

    def approve_gnap(self, url):
        approval_id = path_of(url).rstrip("/").split("/")[-1]
        opened = self.open_view(url, f"{self.sts_origin}/gnap-api/approve/{urllib.parse.quote(approval_id)}")
        if opened.get("redirect"):
            return opened["redirect"]
        view = opened["view"]
        rights = []
        for token in view.get("tokens") or []:
            for right in token.get("rights") or []:
                if right.get("field"):
                    rights.append(right["field"])
        body = {"action": "allow", "right": rights}
        if view.get("subject"):
            body["subject"] = "yes"
        posted, post_headers, post_body = self.post_json(
            f"{self.sts_origin}/gnap-api/approve/{urllib.parse.quote(approval_id)}",
            body,
            opened["csrf"],
        )
        return self.after_act(url, posted, post_headers, post_body)

    def sign_in(self):
        url = self.demo_origin + PROFILE["login_path"]
        for _hop in range(24):
            nxt = self.act(url)
            if not nxt:
                return
            url = nxt
        raise RuntimeError(f"the sign-in did not finish; last URL {url}")

    def status(self):
        status, _headers, payload = self.client.request(
            "GET", self.demo_origin + PROFILE["status_path"], headers={"accept": "application/json"}
        )
        parsed = json_body(payload)
        if status != 200 or not isinstance(parsed, dict):
            raise RuntimeError(f"/live-status answered {status}: {payload[:300]!r}")
        return parsed


def mint_admin(client, sts_origin, secret):
    raw = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "scope": "admin:read admin:write",
        "resource": sts_origin + "/admin-api",
    }).encode()
    token = base64.b64encode(f"sts-api-client:{secret}".encode()).decode()
    status, _headers, payload = client.request("POST", sts_origin + "/oauth2/token", body=raw, headers={
        "content-type": "application/x-www-form-urlencoded",
        "authorization": f"Basic {token}",
        "accept": "application/json",
    })
    parsed = json_body(payload) or {}
    if status != 200 or not isinstance(parsed.get("access_token"), str):
        raise RuntimeError(f"the admin token request answered {status}: {json.dumps(parsed)[:300]}")
    return parsed["access_token"]


def admin_json(client, sts_origin, token, method, path, body=None):
    headers = {"accept": "application/json", "authorization": f"Bearer {token}"}
    raw = None
    if body is not None:
        raw = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    status, _headers, payload = client.request(method, sts_origin + path, body=raw, headers=headers)
    parsed = json_body(payload)
    if parsed is None:
        raise RuntimeError(f"{method} {path} answered {status} with non-JSON: {payload[:300]!r}")
    return status, parsed


def session_id_for(client, sts_origin, token, username):
    deadline = time.time() + 20
    while time.time() < deadline:
        _status, parsed = admin_json(client, sts_origin, token, "GET", "/admin-api/caep")
        sessions = parsed.get("sessions") or []
        for row in sessions:
            if str(row.get("username") or "") == username and str(row.get("state") or "") != "revoked":
                found = row.get("sessionId")
                if found:
                    return str(found)
        time.sleep(1)
    raise RuntimeError(f"no CAEP session for {username}: {json.dumps(sessions)[:500]}")


def emit(client, sts_origin, token, session_id, event_type):
    status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/caep/emit", {
        "session_id": session_id,
        "type": event_type,
        "initiating_entity": "admin",
    })
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"emitting {event_type} answered {status}: {json.dumps(parsed)[:500]}")
    message = str(parsed.get("message") or "")
    if "Nothing was sent" in message:
        raise RuntimeError(f"emitting {event_type} reached no stream: {message}")
    print(f"emitted {event_type}: {message or json.dumps(parsed)[:200]}", flush=True)


def wait_for(driver, predicate, what):
    deadline = time.time() + 30
    last = None
    while time.time() < deadline:
        last = driver.status()
        if predicate(last):
            return last
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {what}: {json.dumps(last)[:600]}")


def prepare_sts(sts_port, secret, name=None):
    given = os.environ.get("IYA_STS_URL", "").rstrip("/")
    if given:
        print(f"using {given}", flush=True)
        return given, None
    if sts_port in FORBIDDEN_PORTS:
        raise SystemExit(f"refusing to bind port {sts_port}")
    image = os.environ.get("IYA_STS_IMAGE", "")
    source = os.environ.get("IYA_STS_SRC", "")
    cloned = None
    if not image:
        if not source:
            cloned = tempfile.mkdtemp(prefix="iya-sts-main-")
            run(["git", "clone", "--depth", "1", "--branch", "main", STS_REPO, cloned])
            run(["git", "-C", cloned, "submodule", "update", "--init", "--recursive"])
            source = cloned
        image = "iya-sts-live:main"
        docker("build", "-t", image, source)
    name = name or "iya-sts-live-" + PROFILE["repo"]
    docker_rm(name)
    env = os.environ.copy()
    env["STS_ADMIN_API_CLIENT_SECRET"] = secret
    docker(
        "run", "-d", "--name", name,
        "-p", f"127.0.0.1:{sts_port}:{sts_port}",
        "-e", f"STS_PORT={sts_port}",
        "-e", "STS_PERSISTENCE_MODE=memory",
        "-e", "STS_CLUSTER_MODE=off",
        "-e", "STS_WORKERS_REQUEST_COUNT=0",
        "-e", "STS_WORKERS_SURFACE_COUNT=0",
        "-e", "STS_ADMIN_API_CLIENT_SECRET",
        "-e", "STS_LOG_LEVEL=info",
        image,
        env=env,
    )
    return f"https://127.0.0.1:{sts_port}", name


def configure_demo(image, generated, sts_origin, demo_origin, demo_port, username, pep=False, config=None):
    """Run the install script inside the demo image. It writes idpCa's chain, the key pair and the
    IdP metadata into the build context's demo/generated. The configuration file is mounted too, so
    a written ssf client path or pep section survives the container. Secrets go through the
    environment as -e NAME, never on the command line. The host does not run node or npm.

    pep is False, True (central) or "local" or "central"."""
    env = os.environ.copy()
    env.pop("IYA_STS_URL", None)
    mounts = ["-v", f"{generated}:/app/demo/generated"]
    if config is not None:
        mounts += ["-v", f"{config}:/app/{PROFILE['config_file']}"]
    mode = "central" if pep is True else pep
    docker(
        "run", "--rm",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--network", "host",
        *mounts,
        "-e", "ADMIN_API_CLIENT_SECRET",
        "-e", "STS_ADMIN_API_CLIENT_SECRET",
        "-e", PROFILE["password_env"],
        "-e", f"PORT={demo_port}",
        "-e", f"PUBLIC_URL={demo_origin}",
        "-w", "/app",
        image,
        *PROFILE["configure"],
        "--config", "/app/" + PROFILE["config_file"],
        "--idp", sts_origin,
        "--public-url", demo_origin,
        "--test-user", username,
        *(["--pep", mode] if mode else []),
        env=env,
    )


# The embedded PEP (--pep). Names, the key path and the policy are the install script's.
PEP_LOCAL_CONFIG = "saml.pep-local.json"
DENIED_USER = "saml-demo-denied"
DENIED_VALUE = "not-abc123"
ORDERS_XML = ROOT / "packages" / "saml2-sp-nodejs" / "test" / "authzen" / "demo-orders.xml"


def own_policy_name(client, sts_origin, token, application):
    """The name of the demo application's own policy, from its page."""
    status, page = admin_json(client, sts_origin, token, "GET",
                              "/admin-api/applications?application=" + urllib.parse.quote(application, safe=""))
    fga = ((page.get("page") or {}).get("fga") or {}) if status == 200 else {}
    name = (fga.get("policy") or {}).get("name") or fga.get("reference")
    if not name:
        raise RuntimeError(f"the application's page names no policy of its own: {json.dumps(fga)[:400]}")
    return name


def stored_policy(client, sts_origin, token, name):
    """The XACML iya-sts stored for a policy (its editor view's document)."""
    status, parsed = admin_json(client, sts_origin, token, "GET", "/admin-api/xacml/editor?policy=" + urllib.parse.quote(name))
    if status != 200:
        raise RuntimeError(f"the editor view of the application's policy answered {status}")
    found = []

    def walk(value):
        if isinstance(value, dict):
            for key, inner in value.items():
                if key in ("document", "xml") and isinstance(inner, str) and "<" in inner:
                    found.append(inner)
                walk(inner)
        elif isinstance(value, list):
            for inner in value:
                walk(inner)

    walk(parsed)
    if not found:
        raise RuntimeError(f"the editor view of the application's policy carries no document; its members: {sorted(parsed)[:40]}")
    return found[0]


def check_policy_document(client, sts_origin, token, application, write):
    """The checked-in demo-orders.xml must be what iya-sts stored for orders_policy()."""
    stored = stored_policy(client, sts_origin, token, own_policy_name(client, sts_origin, token, application))
    if write:
        ORDERS_XML.write_text(stored.rstrip("\n") + "\n", encoding="utf-8")
        print("wrote packages/saml2-sp-nodejs/test/authzen/demo-orders.xml from what iya-sts stored", flush=True)
        return "written"
    held = ORDERS_XML.read_text(encoding="utf-8") if ORDERS_XML.exists() else ""
    if held.strip() != stored.strip():
        raise RuntimeError("packages/saml2-sp-nodejs/test/authzen/demo-orders.xml is not what iya-sts stored for orders_policy() (run with --write-xml)")
    return "matches"


def _no_secrets(parsed):
    return {key: value for key, value in parsed.items() if "password" not in key.lower() and "secret" not in key.lower()}


def make_denied_user(client, sts_origin, token, password):
    """The second test user, after the install script defined attr1: attr1=not-abc123."""
    _status, found = admin_json(client, sts_origin, token, "GET", "/admin-api/users?user=" + urllib.parse.quote(DENIED_USER))
    if found.get("known") is True:
        status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/users/set-password",
                                    {"user": DENIED_USER, "password": password, "passwordConfirm": password})
    else:
        attributes = {"cn": "SAML Demo Denied", "givenName": "SAML", "sn": "Denied", "displayName": "SAML Demo Denied",
                      "mail": f"{DENIED_USER}@saml-demo.test"}
        status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/users/create", {
            "username": DENIED_USER, "invent": False, "credential": "password",
            "password": password, "passwordConfirm": password, "attributes": attributes,
        })
    if status != 200 or not parsed.get("ok"):
        raise RuntimeError(f"creating {DENIED_USER} answered {status}: {json.dumps(_no_secrets(parsed))[:300]}")
    status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/users/set-attribute",
                                {"user": DENIED_USER, "attribute": TEST_ATTRIBUTE, "value": DENIED_VALUE})
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"giving {DENIED_USER} {TEST_ATTRIBUTE}={DENIED_VALUE} answered {status}: {json.dumps(parsed)[:300]}")
    print(f"created {DENIED_USER} with {TEST_ATTRIBUTE}={DENIED_VALUE}", flush=True)


def flip_policy(client, sts_origin, token, application):
    """The demo application's own policy (the install script's) now denies read too."""
    name = own_policy_name(client, sts_origin, token, application)
    status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/xacml/import-alfa",
                                {"name": name, "alfa": orders_policy("samlspdemolocked", "deny")})
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"rewriting the application's policy answered {status}: {json.dumps(parsed)[:400]}")
    print("the application's own policy now denies read on an order", flush=True)


def local_copy(config, dest):
    """The install script wrote a central pep section; a copy says local."""
    raw = json.loads(config.read_text(encoding="utf-8"))
    if not isinstance(raw.get("pep"), dict) or raw["pep"].get("mode") != "central":
        raise RuntimeError(f"the install script did not write a central pep section: {json.dumps(raw.get('pep'))}")
    raw["pep"] = dict(raw["pep"], mode="local")
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    return raw["entityId"]


def order(driver, method):
    status, _headers, payload = driver.client.request(method, driver.demo_origin + "/orders/42",
                                                      body=b"" if method == "POST" else None, headers={"accept": "text/html"})
    print(f"{method} {status} demo /orders/42", flush=True)
    return status, payload


def attribute_protected(driver):
    status, _headers, payload = driver.client.request("GET", driver.demo_origin + "/" + ATTRIBUTE_PROTECTED, headers={"accept": "text/html"})
    print(f"GET {status} demo /{ATTRIBUTE_PROTECTED}", flush=True)
    return status, payload


def denied_checks(sts_origin, demo_origin, ca_file, password, mode):
    """The second user, in a browser of their own: /attribute-protected 403, /orders/42 200, then sign out."""
    driver = Driver(Client(ca_file), sts_origin, demo_origin, DENIED_USER, password)
    driver.sign_in()
    attribute_status, attribute_body = attribute_protected(driver)
    read_status, read_body = order(driver, "GET")
    if attribute_status != 403 or b"Not allowed" not in attribute_body or read_status != 200:
        why = (attribute_body if attribute_status != 403 else read_body)[:400].decode("utf-8", "replace")
        raise RuntimeError(f"{mode}: for {DENIED_USER}, GET /{ATTRIBUTE_PROTECTED} answered {attribute_status} and GET /orders/42 {read_status}: {why}")
    status, _headers, _payload = driver.client.request("POST", demo_origin + "/logout", body=b"", headers={"accept": "text/html"})
    print(f"POST {status} demo /logout", flush=True)
    if status != 303:
        raise RuntimeError(f"{mode}: signing {DENIED_USER} out answered {status}")
    return {"user": DENIED_USER, "attr1": DENIED_VALUE, "attributeProtected": attribute_status, "readOrder": read_status, "signedOut": True}


def pep_checks(driver, mode, denied=None):
    """GET is read (Permit, 200) and POST is write (Deny, 403). GET /attribute-protected
    is 200 for the test user (attr1=abc123) and, with `denied`, 403 for that user."""
    deadline = time.time() + 60
    state = {}
    while time.time() < deadline:
        state = driver.status().get("pep") or {}
        if state.get("registered") and (mode == "central" or state.get("holdsPolicy")):
            break
        time.sleep(1)
    else:
        raise RuntimeError(f"the {mode} PEP did not get ready: {json.dumps(state)[:600]}")
    if state.get("mode") != mode:
        raise RuntimeError(f"the demo's PEP is {state.get('mode')}, not {mode}")
    read_status, read_body = order(driver, "GET")
    write_status, write_body = order(driver, "POST")
    if read_status != 200 or write_status != 403:
        why = (read_body if read_status != 200 else write_body)[:400].decode("utf-8", "replace")
        raise RuntimeError(f"{mode}: GET /orders/42 answered {read_status}, POST {write_status}: {why}")
    attribute_status, attribute_body = attribute_protected(driver)
    if attribute_status != 200 or b"<h1>Allowed</h1>" not in attribute_body:
        why = attribute_body[:400].decode("utf-8", "replace")
        raise RuntimeError(f"{mode}: GET /{ATTRIBUTE_PROTECTED} answered {attribute_status} for the test user ({TEST_ATTRIBUTE}={TEST_ATTRIBUTE_VALUE}): {why}")
    checks = {"mode": state.get("mode"), "registered": True, "readIs200": True, "writeIs403": True,
              "attributeProtected": {"allowed": {"user": driver.username, "attr1": TEST_ATTRIBUTE_VALUE, "status": attribute_status}}}
    if denied:
        result = denied()
        checks["attributeProtected"]["denied"] = {"user": result["user"], "attr1": result["attr1"], "status": result["attributeProtected"]}
        checks["deniedUser"] = result
    if mode == "local":
        checks["policyCount"] = state.get("policyCount")
    return checks


def flip_check(driver, client, sts_origin, token, application):
    """local: the application's policy moves to deny read, and the PEP hears of it through the event."""
    before = driver.status().get("pep") or {}
    flipped_at = time.time()
    flip_policy(client, sts_origin, token, application)
    limit = float(os.environ.get("PEP_FLIP_TIMEOUT") or 30)
    status = None
    while time.time() - flipped_at < limit:
        status, _body = order(driver, "GET")
        if status == 403:
            break
        time.sleep(1)
    after = driver.status().get("pep") or {}
    result = {
        "readIs403AfterFlip": status == 403,
        "seconds": round(time.time() - flipped_at, 1),
        "eventReceived": (after.get("eventsReceived") or 0) > (before.get("eventsReceived") or 0),
        "syncTokenMoved": bool(after.get("syncToken")) and after.get("syncToken") != before.get("syncToken"),
    }
    result["via"] = "event" if result["eventReceived"] and result["readIs403AfterFlip"] and result["seconds"] < 300 else "poll"
    if status != 403 or result["via"] != "event":
        raise RuntimeError(f"local: after the flip {json.dumps(result)}; pep {json.dumps(after)[:600]}")
    return result


def wait_until_readable(path, label, seconds=None):
    """Poll until path is a non-empty file. SSF_CLIENT_WAIT_SECONDS overrides the bound; 0 checks once."""
    if seconds is None:
        seconds = float(os.environ.get("SSF_CLIENT_WAIT_SECONDS", "30"))
    target = Path(path)
    deadline = time.monotonic() + max(float(seconds), 0)
    while True:
        try:
            if target.is_file() and target.stat().st_size > 0:
                return
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{label} was not a readable file ({target})")
        time.sleep(0.2)


def wait_for_ssf_client_files(config):
    """The realm writes the receiver's TLS client certificate after the application exists."""
    raw = json.loads(Path(config).read_text(encoding="utf-8"))
    if raw.get("signals") is False:
        return
    ssf = raw.get("ssf") if isinstance(raw.get("ssf"), dict) else {}
    base = Path(config).parent
    for member in ("clientKey", "clientCertificate"):
        value = ssf.get(member)
        if not isinstance(value, str) or not value:
            continue
        text = value[5:] if value.startswith("file:") else value
        if "-----BEGIN" in text or text.startswith("env:"):
            continue
        path = Path(text) if Path(text).is_absolute() else (base / text)
        wait_until_readable(path, f"ssf.{member}")


def runtime_mounts(config):
    """The key, the certificate, the IdP metadata, and, when the install script wrote them, the
    receiver's TLS client key and the PEP key. One file each, read-only. None of them is in the image.
    The receiver files are waited for: the realm writes them after the application exists."""
    wait_for_ssf_client_files(config)
    raw = json.loads(config.read_text(encoding="utf-8"))
    pairs = []
    for key in ("privateKey", "certificate", "idpMetadata"):
        relative = raw[key]
        pairs.append((config.parent / relative, f"/app/demo/{relative}"))
    generated = config.parent / "generated"
    for name in ("ssf-client.key", "ssf-client.crt"):
        path = generated / name
        if path.exists():
            pairs.append((path, f"/app/demo/generated/{name}"))
    pep_key = config.parent / PEP_KEY
    if isinstance(raw.get("pep"), dict) and pep_key.exists():
        pairs.append((pep_key, "/app/demo/" + PEP_KEY))
    return pairs


def start_demo(image, demo_name, demo_port, demo_origin, mounts, env=None):
    """A fresh demo container. `mounts` are (host path, container path), read-only. The image's
    command is the demo server; nothing is appended. A path in env (SAML_CONFIG) is not a secret."""
    docker_rm(demo_name)
    args = ["run", "-d", "--name", demo_name, "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}"]
    for source, target in mounts:
        args += ["-v", f"{source}:{target}:ro"]
    args += ["-e", f"PORT={demo_port}", "-e", f"PUBLIC_URL={demo_origin}"]
    for name, value in (env or {}).items():
        args += ["-e", f"{name}={value}"]
    docker(*args, image)
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", demo_port, timeout=3)
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status == 200 and body == b"ok":
                return
        except OSError:
            pass
        time.sleep(1)
    logs = subprocess.run(["docker", "logs", demo_name], check=False, text=True, capture_output=True)
    if logs.stdout:
        print(logs.stdout, flush=True)
    if logs.stderr:
        print(logs.stderr, file=sys.stderr, flush=True)
    raise RuntimeError("the demo /healthz did not answer ok")


def main():
    pep = "--pep" in sys.argv[1:] or os.environ.get("LIVE_PEP", "") in ("1", "true", "yes")
    write_xml = "--write-xml" in sys.argv[1:]
    sts_port = int(os.environ.get("LIVE_STS_PORT") or 18554)
    demo_port = int(os.environ.get("LIVE_DEMO_PORT") or 18654)
    sts_given = bool(os.environ.get("IYA_STS_URL", "").strip())
    bound = [demo_port] if sts_given else [sts_port, demo_port]
    if any(port in FORBIDDEN_PORTS for port in bound) or len(set(bound)) != len(bound):
        raise SystemExit("LIVE_STS_PORT and LIVE_DEMO_PORT must differ and must not bind 3000, 8081, or 18481-18495")
    secret = os.environ.get("ADMIN_API_CLIENT_SECRET") or os.environ.get("STS_ADMIN_API_CLIENT_SECRET") or secrets.token_urlsafe(24)
    password = os.environ.get(PROFILE["password_env"]) or secrets.token_urlsafe(18)
    denied_password = secrets.token_urlsafe(18)
    username = PROFILE["test_user"]
    # Secrets reach docker as -e NAME from this environment, never on a printed command line.
    os.environ["ADMIN_API_CLIENT_SECRET"] = secret
    os.environ["STS_ADMIN_API_CLIENT_SECRET"] = secret
    os.environ[PROFILE["password_env"]] = password
    sts_origin, sts_name = prepare_sts(sts_port, secret)
    demo_origin = f"http://127.0.0.1:{demo_port}"
    demo_name = PROFILE["repo"] + "-live-demo"
    image = PROFILE["repo"] + "-live:demo"
    work = Path(tempfile.mkdtemp(prefix=PROFILE["repo"] + "-live-"))
    try:
        wait_port(urllib.parse.urlsplit(sts_origin).port or 443, 120)
        wait_ready(sts_origin, 90)
        context = work / "context"
        copy_context(context)
        config = context / PROFILE["config_file"]
        rewrite_config(config, config, sts_origin, demo_origin)
        idp_ca = json.loads(config.read_text(encoding="utf-8")).get("idpCa")
        chain_file = config.parent / idp_ca
        generated = config.parent / "generated"
        generated.mkdir(parents=True, exist_ok=True)
        # The install script runs in the image, before the chain exists.
        docker("build", "-t", image, str(context))
        configure_demo(image, generated, sts_origin, demo_origin, demo_port, username, pep=pep, config=config)
        if "BEGIN CERTIFICATE" not in (chain_file.read_text(encoding="utf-8") if chain_file.exists() else ""):
            raise RuntimeError(f"the install script did not write idpCa's file {idp_ca}")
        pep_result = {}
        if pep:
            if not (config.parent / PEP_KEY).exists():
                raise RuntimeError("the install script did not make the PEP's key")
            application = local_copy(config, config.parent / PEP_LOCAL_CONFIG)
            pep_result = {"application": application, "name": json.loads(config.read_text(encoding="utf-8"))["pep"]["name"]}
        # The demo image, built after the install script, carries the chain and, with --pep, the local copy.
        docker("build", "-t", image, str(context))
        baked = docker(
            "run", "--rm", "--entrypoint", "cat", image, f"/app/demo/{idp_ca}",
            capture_output=True,
        ).stdout
        chain_in_image = baked == chain_file.read_text(encoding="utf-8")
        if not chain_in_image:
            raise RuntimeError(f"the demo image's /app/demo/{idp_ca} is not the chain the install script saved")
        leaked = docker(
            "run", "--rm", "--entrypoint", "ls", image, "-A", "/app/demo/generated",
            capture_output=True,
        ).stdout.split()
        if leaked != [Path(idp_ca).name]:
            raise RuntimeError(f"the demo image's demo/generated holds {leaked}, not only {Path(idp_ca).name}")
        print(f"the demo image carries {idp_ca} from build time, and nothing else from demo/generated", flush=True)
        mounts = runtime_mounts(config)
        start_demo(image, demo_name, demo_port, demo_origin, mounts)
        client = Client(chain_file)
        if pep:
            setup_token = mint_admin(client, sts_origin, secret)
            make_denied_user(client, sts_origin, setup_token, denied_password)
            pep_result["policyDocument"] = check_policy_document(client, sts_origin, setup_token, pep_result["application"], write_xml)
        driver = Driver(client, sts_origin, demo_origin, username, password)
        driver.sign_in()
        signed_in = wait_for(
            driver,
            lambda row: row.get("signedIn") is True and "polling" in str(row.get("receiver") or ""),
            "a signed-in demo polling its stream",
        )
        print(f"signed in as {signed_in.get('subject')}; {signed_in.get('receiver')}", flush=True)
        if pep:
            pep_result["central"] = pep_checks(driver, "central", lambda: denied_checks(sts_origin, demo_origin, chain_file, denied_password, "central"))
        token = mint_admin(client, sts_origin, secret)
        session_id = session_id_for(client, sts_origin, token, username)
        emit(client, sts_origin, token, session_id, "credential-change")
        wait_for(
            driver,
            lambda row: row.get("signedIn") is True and any(
                item.get("type") == CREDENTIAL_CHANGE for item in row.get("events") or []
            ),
            "credential-change while still signed in",
        )
        emit(client, sts_origin, token, session_id, "session-revoked")
        finished = wait_for(
            driver,
            lambda row: row.get("signedIn") is False and any(
                item.get("type") == SESSION_REVOKED for item in row.get("events") or []
            ),
            "session-revoked to end the local session",
        )
        result = {
            "ok": True,
            "subject": signed_in.get("subject"),
            "idpCaInImage": chain_in_image,
            "trustChain": f"demo/{idp_ca}, baked into the demo image",
            "events": finished.get("events"),
        }
        if pep:
            # The receiver acknowledges a SET on its next poll. Replacing the container before
            # that leaves session-revoked unacknowledged, and the local run would receive it again.
            # Three of the demo's poll intervals (pollIntervalMs 3000) let the acknowledgement go out.
            time.sleep(9)
            start_demo(image, demo_name, demo_port, demo_origin, mounts, env={"SAML_CONFIG": "/app/demo/" + PEP_LOCAL_CONFIG})
            local_driver = Driver(Client(chain_file), sts_origin, demo_origin, username, password)
            local_driver.sign_in()
            wait_for(local_driver, lambda row: row.get("signedIn") is True and "polling" in str(row.get("receiver") or ""),
                     "a signed-in local-mode demo polling its stream")
            local = pep_checks(local_driver, "local", lambda: denied_checks(sts_origin, demo_origin, chain_file, denied_password, "local"))
            token = mint_admin(client, sts_origin, secret)
            local["policyChange"] = flip_check(local_driver, client, sts_origin, token, pep_result["application"])
            pep_result["local"] = local
            result["pep"] = pep_result
        print(json.dumps(result, indent=2))
    finally:
        if sys.exc_info()[0] is not None and demo_name:
            logs = subprocess.run(["docker", "logs", demo_name], check=False, text=True, capture_output=True)
            if logs.stdout:
                print(logs.stdout, flush=True)
            if logs.stderr:
                print(logs.stderr, file=sys.stderr, flush=True)
        docker_rm(demo_name)
        if sts_name:
            docker_rm(sts_name)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
