#!/usr/bin/env python3
"""P — deploy/vpn/panel-push.py: the blind uploader of the Path A project files.

Three kinds of probes, as in the other modules:

1. STATIC PINS — the key formula equals the generator (composegen.py) for
   the active set and for the fixture corpus; the id rule equals the id rule
   of the manifest; the visibility table (a manifest visible, a driver config
   and a credential invisible); the timeouts 10 s / 60 s; the standard
   library only; Python 3.9 syntax.
2. BEHAVIOURAL, on a double of the panel API — a local TLS server of the
   standard library (``http.server`` + ``ssl``) behind a test root of trust
   generated with the openssl CLI at run time: no real panel, no real
   address (the name ``panel.example`` is resolved to the loopback of the
   double by ``--resolve`` — the probe of ``--resolve`` itself). The request
   codecs (one request per call, every key of the call in the body, Bearer,
   Content-Type, the visibility of every key, the ``:configure`` path, the
   Host header and the SNI of the name); the refusals (FORMAT without a
   request; usage; an unreadable file or token; a 422 with its ``detail`` /
   ``code``; a redirect that is not followed; a proxy variable that is not
   honoured; a trust root that is not the panel's); the timeouts (a stalled
   handshake, a delayed answer); the output (verdicts only, no value bytes,
   the version line); the self-check (a value echoed by the response, a
   value echoed by a ``detail``, the token echoed) — ``FATAL leak`` and
   nothing else on the output.
3. MUTATION SELF-TESTS — a broken copy of the real tool (the anchor must
   exist in the source, or the mutation is not a mutation) run against the
   same doubles: the length printed, the output printed before the
   self-check, the self-check off, the response body not scanned, the JSON
   strings of the response not scanned, the token
   not scanned, redirects followed, the proxy honoured, Bearer downgraded,
   a credential made visible, two requests, the ``:deploy`` path, the format
   check off, the UTF-8 check off, ``--resolve`` ignored, the system roots,
   the read-timeout line removed, the key formula drifted.

Honesty contract: the double speaks the contract that was measured on the
real panel (one ``:configure`` call with a full ``files`` body answers the
configuration version); whether the real panel accepts the ``visibility``
field of a file entry is proven by the stand (★S-M20-P2), not here. Without
the openssl CLI the TLS probes report NOT PROVEN with the reason.
"""

import ast
import importlib.util
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import http.server

from _harness import (Harness, LIBRARY_REASON, REPO_ROOT, PYTHON, VPNLIB_PARENT, DEPLOY_PROFILES,
                      FIXTURES, load_vpnlib, one_line, read, temp_dir)

MODULE = "p_panel_push"
PUSH = "deploy/vpn/panel-push.py"
PANEL_HOST = "panel.example"       # reserved TLD: never resolves, the double answers through --resolve
NODE = "11111111-2222-3333-4444-555555555555"
PROJECT = "g9s-devbox-stand"
TOKEN = "test-token-" + "7f3a9c51e2d84b06"   # synthetic, never a real credential
FIX_PROFILES = os.path.join(FIXTURES, "a2", "profiles")
EXIT = {"ok": 0, "error": 1, "usage": 2, "format": 3, "api": 4, "leak": 5}
VERDICT_RE = re.compile(r"^(?:PUSHED \S+|version \d+|FATAL .+)$")
SYNTHETIC = {
    "manifest": "schema: 1\nprofile:\n  id: corp1\ndescription: \"synthetic manifest of the probe\"\n",
    "driver-config": "client\ndev tap\nremote vpn.corp1.example 1194 udp\n<ca>\nTESTCA\n</ca>\n",
    "auth": "test-user-7f3a\nTestPassword-9c51\n",
}
ALLOWED_NETWORKS = ("127.0.0.0/8", "0.0.0.0/32", "100.100.0.0/16", "192.0.2.0/24", "198.51.100.0/24")


def load_push():
    spec = importlib.util.spec_from_file_location("g9s_panel_push_p", os.path.join(REPO_ROOT, PUSH))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -----------------------------------------------------------------------
# The double of the panel API: TLS server of the standard library
# -----------------------------------------------------------------------

def run_openssl(args, cwd):
    proc = subprocess.run(["openssl"] + args, cwd=cwd, capture_output=True, text=True, timeout=120)
    return proc.returncode == 0, one_line(proc.stderr)[-200:]


def make_authority(directory, name):
    """``(ca.crt path, None)`` of a throw-away test root of trust, or
    ``(None, reason)`` when the openssl CLI is missing or fails."""
    if shutil.which("openssl") is None:
        return None, "environment: the openssl CLI is not found; the test root and certificate cannot be generated"
    # A root shaped like a real one: Python 3.13+ verifies strictly by default
    # (VERIFY_X509_STRICT) and refuses a CA without the key usage extension —
    # found on the node, where the image's Python is 3.13.
    ok, why = run_openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key",
                           "-out", name + ".crt", "-days", "2", "-subj", "/CN=" + name,
                           "-addext", "basicConstraints=critical,CA:TRUE",
                           "-addext", "keyUsage=critical,keyCertSign,cRLSign"], directory)
    if not ok:
        return None, "environment: openssl req failed: %s" % why
    return os.path.join(directory, name + ".crt"), None


def make_certificate(directory, ca_name, common_name):
    """``(cert, key, None)`` of a certificate for ``common_name`` signed by the
    test authority ``ca_name`` of ``directory`` (SAN = the name)."""
    ok, why = run_openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key",
                           "-out", "server.csr", "-subj", "/CN=" + common_name], directory)
    if not ok:
        return None, None, "environment: openssl req failed: %s" % why
    ext = os.path.join(directory, "san.ext")
    with open(ext, "w", encoding="utf-8") as handle:
        handle.write("subjectAltName=DNS:%s\n" % common_name)
    ok, why = run_openssl(["x509", "-req", "-in", "server.csr", "-CA", ca_name + ".crt", "-CAkey",
                           ca_name + ".key", "-CAcreateserial", "-out", "server.crt", "-days", "2",
                           "-extfile", "san.ext"], directory)
    if not ok:
        return None, None, "environment: openssl x509 failed: %s" % why
    return os.path.join(directory, "server.crt"), os.path.join(directory, "server.key"), None


class Double:
    """A TLS server on the loopback that stands in for the panel: every
    request is recorded (method, path, headers, parsed body, the SNI the
    client sent); the answer comes from ``respond(request) -> (status,
    bytes)`` after an optional ``delay``."""

    def __init__(self, cert, key):
        self.requests = []
        self.sni = []
        self.delay = 0.0
        self.version = 1
        self.status = 200
        self.detail = None
        self.code = None
        self.raw_body = None          # bytes answered verbatim instead of the JSON answer
        self.redirect = None          # a Location for a 302
        self.echo = None              # "value" | "token" | "detail": what the answer carries
        double = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8"))
                except ValueError:
                    body = None
                request = {"method": self.command, "path": self.path,
                           "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body, "raw": raw}
                double.requests.append(request)
                try:
                    if double.delay:
                        time.sleep(double.delay)
                    if double.redirect:
                        self.send_response(302)
                        self.send_header("Location", double.redirect)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    status, payload = double.answer(request)
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except (OSError, ssl.SSLError):
                    pass    # the client gave up (a timeout probe): nothing to answer

            do_GET = do_POST

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.set_servername_callback(lambda sock, name, ctx: double.sni.append(name))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def answer(self, request):
        if self.raw_body is not None:
            return self.status, self.raw_body
        document = {"version": self.version, "warnings": [], "compose_uncovered_services": []}
        if self.detail is not None:
            document["detail"] = self.detail
        if self.code is not None:
            document["code"] = self.code
        if self.echo == "value":
            files = ((request.get("body") or {}).get("files") or {})
            document["echo"] = " ".join(entry["value"] for entry in files.values())
        elif self.echo == "token":
            document["echo"] = request["headers"].get("authorization", "")
        elif self.echo == "detail":
            files = ((request.get("body") or {}).get("files") or {})
            self.status = 422
            self.code = "required_missing"
            document["detail"] = "the value of a key was refused: " + " ".join(entry["value"] for entry in files.values())
            document["code"] = "required_missing"
        elif self.echo:
            document["echo"] = "unrelated"
        return self.status, json.dumps(document).encode("utf-8")

    @property
    def port(self):
        return self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Decoy:
    """A plain HTTP server on the loopback that counts every connection:
    a proxy variable pointing here must not make the tool connect."""

    def __init__(self):
        self.hits = []
        decoy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _hit(self):
                decoy.hits.append(self.command + " " + self.path)
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = do_CONNECT = _hit

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Staller:
    """Accepts TCP connections on the loopback and never says a word: a
    TLS handshake against it can only time out."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.held = []
        self.running = True
        staller = self

        def accept():
            while staller.running:
                try:
                    conn, _addr = staller.sock.accept()
                except OSError:
                    return
                staller.held.append(conn)

        self.thread = threading.Thread(target=accept, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.sock.getsockname()[1]

    def close(self):
        self.running = False
        for conn in self.held:
            try:
                conn.close()
            except OSError:
                pass
        self.sock.close()


# -----------------------------------------------------------------------
# Running the tool
# -----------------------------------------------------------------------

def clean_env(extra=None):
    """The environment of a run without any proxy variable (set explicitly
    by the proxy probe)."""
    env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(extra or {})
    return env


def run_push(script, args, env=None, timeout=60):
    return subprocess.run([PYTHON, "-B", script, "push"] + args, cwd=REPO_ROOT, env=env or clean_env(),
                          capture_output=True, text=True, timeout=timeout)


def lines_of(proc):
    return [line for line in proc.stdout.splitlines()]


def verdicts_only(proc):
    return all(VERDICT_RE.match(line) for line in lines_of(proc))


def files_args(directory, kinds=("manifest", "driver-config", "auth"), pid="corp1", content=None):
    """``(args, {kind: path})``: one synthetic file per kind in ``directory``
    and the options that name them."""
    content = content or SYNTHETIC
    args, paths = [], {}
    for kind in kinds:
        path = os.path.join(directory, "%s-%s" % (pid, kind))
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content[kind])
        os.chmod(path, 0o600)
        paths[kind] = path
        args += ["--" + kind, "%s=%s" % (pid, path)]
    return args, paths


# -----------------------------------------------------------------------
# 1. Static pins
# -----------------------------------------------------------------------

def imported_stdlib_names(source):
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


def test_static(h):
    source = read(os.path.join(REPO_ROOT, PUSH))
    label = "py%d%d-syntax-panel-push" % sys.version_info[:2]
    try:
        compile(source, PUSH, "exec")
        h.ok(label)
    except SyntaxError as exc:
        h.fail(label, str(exc))
    names = imported_stdlib_names(source)
    # vpnlib is the project's own package; its check_auth_format is standard-library only.
    h.check("panel-push-stdlib-only",
            names <= {"argparse", "http", "ipaddress", "json", "os", "re", "socket", "ssl", "sys", "urllib", "vpnlib"},
            "%s" % sorted(names))
    module = load_push()
    h.equal("timeouts-pinned", (module.CONNECT_TIMEOUT, module.READ_TIMEOUT), (10, 60))
    h.equal("exit-codes-pinned", (module.EXIT_OK, module.EXIT_ERROR, module.EXIT_USAGE, module.EXIT_FORMAT,
                                  module.EXIT_API, module.EXIT_LEAK), (0, 1, 2, 3, 4, 5))
    h.equal("visibility-table", module.KIND_VISIBILITY,
            {"manifest": "visible", "driver-config": "invisible", "auth": "invisible"})
    h.equal("id-rule", module.ID_RE.pattern, r"^[a-z][a-z0-9-]{1,31}$")
    h.check("driver-keys-do-not-start-with-the-manifest-prefix",
            not any(module.key_name(kind, "x").startswith("vpn-manifest-") for kind in ("driver-config", "auth")))
    if load_vpnlib() is None:
        h.not_proven("key-formula-equals-generator", LIBRARY_REASON % "vpnlib")
        return
    from vpnlib import composegen, manifest
    h.equal("id-rule-equals-manifest", module.ID_RE.pattern, manifest.ID_RE.pattern)
    problems = []
    for directory in (DEPLOY_PROFILES, FIX_PROFILES):
        for profile in manifest.load_and_validate(manifest.profile_paths_in(directory)):
            pairs = [(module.key_name("manifest", profile.id), composegen.manifest_file_key(profile))]
            if profile.config is not None:
                pairs.append((module.key_name("driver-config", profile.id), composegen.driver_config_key(profile)))
            for slot in profile.credentials:
                pairs.append((module.key_name("auth", profile.id), composegen.credential_key(profile, slot)))
            problems += ["%s != %s" % pair for pair in pairs if pair[0] != pair[1]]
    h.check("key-formula-equals-generator", not problems, "; ".join(problems[:4]))
    active = manifest.load_and_validate(manifest.profile_paths_in(DEPLOY_PROFILES))
    nameable = set()
    for profile in active:
        nameable.add(module.key_name("manifest", profile.id))
        if profile.config is not None:
            nameable.add(module.key_name("driver-config", profile.id))
        for slot in profile.credentials:
            nameable.add(module.key_name("auth", profile.id))
    h.check("every-declared-key-is-nameable", nameable == set(composegen.panel_file_keys(active)),
            "%s" % sorted(nameable ^ set(composegen.panel_file_keys(active))))
    # Public hygiene of the product file: no address outside the reserved
    # ranges, no real-looking domain (the example of the docstring is .example).
    import ipaddress
    bad = [literal for literal in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", source)
           if not any(ipaddress.ip_address(literal) in ipaddress.ip_network(net) for net in ALLOWED_NETWORKS)]
    domain = re.search(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|dev|internal|local)\b", source)
    h.check("panel-push-hygiene", not bad and domain is None, "%s %s" % (bad, domain))


# -----------------------------------------------------------------------
# 2. Behaviour on the double of the panel API
# -----------------------------------------------------------------------

def test_behaviour(h):
    directory = temp_dir()
    script = os.path.join(REPO_ROOT, PUSH)
    ca, why = make_authority(directory, "p3v-test-root")
    if ca is None:
        h.not_proven("panel-push-tls-double", why)
        shutil.rmtree(directory, ignore_errors=True)
        return
    other_ca, _why = make_authority(directory, "p3v-other-root")
    cert, key, why = make_certificate(directory, "p3v-test-root", PANEL_HOST)
    if cert is None:
        h.not_proven("panel-push-tls-double", why)
        shutil.rmtree(directory, ignore_errors=True)
        return
    double = Double(cert, key)
    decoy = Decoy()
    token_file = os.path.join(directory, "token")
    with open(token_file, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(TOKEN + "\n")
    os.chmod(token_file, 0o600)
    file_args, paths = files_args(directory)
    url = "https://%s:%d" % (PANEL_HOST, double.port)
    resolve = "%s:%d:127.0.0.1" % (PANEL_HOST, double.port)
    common = ["--panel-url", url, "--cacert", ca, "--token-file", token_file,
              "--node", NODE, "--project", PROJECT, "--resolve", resolve]

    def request_count():
        return len(double.requests)

    def reset_answer():
        double.status, double.code, double.detail, double.raw_body, double.redirect, double.delay = (
            200, None, None, None, None, 0.0)

    try:
        # --- the codecs of one clean call
        before = request_count()
        proc = run_push(script, common + file_args)
        h.check("push-exit-ok", proc.returncode == 0 and proc.stderr == "",
                "rc=%s stdout=%r stderr=%r" % (proc.returncode, proc.stdout, proc.stderr[-200:]))
        h.check("push-one-request", request_count() - before == 1, "%d requests" % (request_count() - before))
        request = double.requests[-1]
        h.check("codec-method-path", request["method"] == "POST"
                and request["path"] == "/admin/nodes/%s/projects/%s:configure" % (NODE, PROJECT),
                "%s %s" % (request["method"], request["path"]))
        h.check("codec-bearer", request["headers"].get("authorization") == "Bearer " + TOKEN,
                "%r" % request["headers"].get("authorization"))
        h.check("token-not-in-argv", TOKEN not in " ".join(common + file_args))
        h.check("codec-content-type", request["headers"].get("content-type") == "application/json",
                "%r" % request["headers"].get("content-type"))
        h.equal("codec-body", request["body"], {"files": {
            "vpn-manifest-corp1": {"value": SYNTHETIC["manifest"], "visibility": "visible"},
            "vpn-driver-corp1-config": {"value": SYNTHETIC["driver-config"], "visibility": "invisible"},
            "vpn-cred-corp1-auth": {"value": SYNTHETIC["auth"], "visibility": "invisible"}}})
        h.check("codec-host-header", request["headers"].get("host") == "%s:%d" % (PANEL_HOST, double.port),
                "%r" % request["headers"].get("host"))
        h.check("codec-sni-is-the-name", double.sni[-1:] == [PANEL_HOST], "%r" % double.sni[-1:])
        h.check("resolve-pins-the-address", request_count() - before == 1,
                "panel.example resolves nowhere: the request reached the double only through --resolve")
        h.equal("output-lines", lines_of(proc),
                ["PUSHED vpn-manifest-corp1", "PUSHED vpn-driver-corp1-config", "PUSHED vpn-cred-corp1-auth",
                 "version 1"])
        h.check("output-no-secret", TOKEN not in proc.stdout + proc.stderr
                and not any(text in proc.stdout + proc.stderr for text in SYNTHETIC.values()))
        h.check("output-verdicts-only", verdicts_only(proc), proc.stdout)
        # A different version is printed as the number the panel answers.
        double.version = 7
        proc = run_push(script, common + ["--manifest", "corp1=" + paths["manifest"]])
        h.check("output-version-follows-the-panel", proc.returncode == 0 and lines_of(proc) == ["PUSHED vpn-manifest-corp1", "version 7"], proc.stdout)
        double.version = 1
        # Every declared key of the active set in one request (all kinds, both profiles).
        if load_vpnlib() is not None:
            from vpnlib import composegen, manifest
            active = manifest.load_and_validate(manifest.profile_paths_in(DEPLOY_PROFILES))
            every, _paths = files_args(directory, pid="corp1")
            extra, _paths = files_args(directory, kinds=("manifest", "auth"), pid="corp2")
            before = request_count()
            proc = run_push(script, common + every + extra)
            body = (double.requests[-1].get("body") or {}).get("files") if request_count() > before else None
            h.check("one-request-carries-every-key-of-the-set", proc.returncode == 0 and request_count() - before == 1
                    and body is not None and set(body) == set(composegen.panel_file_keys(active)),
                    "rc=%s keys=%s" % (proc.returncode, sorted(body or {})))
        # --- TLS by the named root of trust only
        def swap(option, value):
            """``common`` with the value of ``option`` replaced."""
            index = common.index(option)
            return common[:index + 1] + [value] + common[index + 2:]

        before = request_count()
        proc = run_push(script, swap("--cacert", other_ca) + file_args)
        h.check("tls-other-root-refused", proc.returncode == 1 and len(lines_of(proc)) == 1
                and lines_of(proc)[0].startswith("FATAL error") and "PUSHED" not in proc.stdout,
                "rc=%s stdout=%r" % (proc.returncode, proc.stdout))
        h.check("tls-other-root-no-request", request_count() == before)
        empty_ca = os.path.join(directory, "empty-ca.pem")
        with open(empty_ca, "wb") as handle:
            handle.write(b"")
        proc = run_push(script, swap("--cacert", empty_ca) + file_args)
        h.check("tls-no-fallback-to-system-roots", proc.returncode == 1 and "PUSHED" not in proc.stdout
                and verdicts_only(proc), "rc=%s stdout=%r" % (proc.returncode, proc.stdout))
        # --- the proxy variables of the shell are not honoured
        proxy = "http://127.0.0.1:%d" % decoy.port
        env = clean_env({"HTTPS_PROXY": proxy, "https_proxy": proxy, "HTTP_PROXY": proxy, "http_proxy": proxy, "ALL_PROXY": proxy})
        before, decoy_before = request_count(), len(decoy.hits)
        proc = subprocess.run([PYTHON, "-B", script, "push"] + common + file_args, cwd=REPO_ROOT, env=env,
                              capture_output=True, text=True, timeout=60)
        h.check("no-proxy", proc.returncode == 0 and request_count() - before == 1 and len(decoy.hits) == decoy_before,
                "rc=%s decoy=%r" % (proc.returncode, decoy.hits))
        # --- refusals of the panel
        double.redirect = "https://elsewhere.example/"
        before = request_count()
        proc = run_push(script, common + file_args)
        h.check("redirect-not-followed", proc.returncode == 4 and lines_of(proc) == ["FATAL API 302"]
                and request_count() - before == 1, "rc=%s stdout=%r requests=%d" % (proc.returncode, proc.stdout, request_count() - before))
        reset_answer()
        double.status, double.code, double.detail = 422, "required_missing", "keys without a value: vpn-manifest-corp2"
        proc = run_push(script, common + file_args)
        h.check("api-refused-422-named", proc.returncode == 4
                and lines_of(proc) == ["FATAL API 422: required_missing: keys without a value: vpn-manifest-corp2"], proc.stdout)
        reset_answer()
        double.status, double.raw_body = 500, b"<html>boom</html>"
        proc = run_push(script, common + file_args)
        h.check("api-refused-500-without-json", proc.returncode == 4 and lines_of(proc) == ["FATAL API 500"], proc.stdout)
        reset_answer()
        double.raw_body = b'{"warnings": []}'
        proc = run_push(script, common + file_args)
        h.check("response-without-version-is-an-error", proc.returncode == 1 and len(lines_of(proc)) == 1
                and lines_of(proc)[0].startswith("FATAL error the panel answered HTTP 200 without a configuration version"), proc.stdout)
        reset_answer()
        double.echo = "unrelated"
        # the unrelated echo is not a leak: the control of the leak probes below
        with open(os.path.join(directory, "unrelated"), "w", encoding="utf-8") as handle:
            handle.write("nothing-of-the-call\n")
        proc = run_push(script, common + file_args)
        h.check("output-still-verdicts-after-refusals", verdicts_only(proc), proc.stdout)
        double.echo = None
        # --- FORMAT: nothing is sent
        for name, kind, data, reason in (
                ("auth-one-line", "auth", b"only-one-line\n", "auth: not exactly two non-empty lines"),
                ("auth-three-lines", "auth", b"a\nb\nc\n", "auth: not exactly two non-empty lines"),
                ("auth-cr-in-line", "auth", b"a\r\nb\n", "auth: not exactly two non-empty lines"),
                ("not-utf8", "manifest", b"user\n\xff\xfe\n", "not UTF-8"),
                ("empty", "driver-config", b"", "empty"),
                ("nul-byte", "manifest", b"schema: 1\n\x00\n", "contains a NUL byte")):
            path = os.path.join(directory, "bad-" + name)
            with open(path, "wb") as handle:
                handle.write(data)
            before = request_count()
            proc = run_push(script, common + ["--" + kind, "corp1=" + path])
            h.check("format-" + name, proc.returncode == 3 and request_count() == before and proc.stderr == ""
                    and len(lines_of(proc)) == 1 and lines_of(proc)[0] == "FATAL FORMAT %s: %s" % (key_of(kind), reason)
                    and (not data.strip() or data.strip().decode("utf-8", "replace") not in proc.stdout),
                    "rc=%s stdout=%r" % (proc.returncode, proc.stdout))
        # The format check is not a content check: a manifest that is not YAML travels as it is
        # (the containers validate the set — A-6 (3)).
        plain = os.path.join(directory, "plain")
        with open(plain, "w", encoding="utf-8") as handle:
            handle.write("just text, not a manifest\n")
        proc = run_push(script, common + ["--manifest", "corp1=" + plain])
        h.check("format-is-not-a-content-check", proc.returncode == 0 and lines_of(proc) == ["PUSHED vpn-manifest-corp1", "version 1"], proc.stdout)
        # --- usage and input errors: nothing is sent
        before = request_count()
        for name, args in (
                ("no-file", common),
                ("http-url", swap("--panel-url", "http://%s:%d" % (PANEL_HOST, double.port)) + file_args),
                ("url-with-path", swap("--panel-url", url + "/admin") + file_args),
                ("bad-id", common + ["--auth", "Bad=" + paths["auth"]]),
                ("item-without-path", common + ["--auth", "corp1="]),
                ("duplicate-key", common + ["--auth", "corp1=" + paths["auth"], "--auth", "corp1=" + paths["auth"]]),
                ("resolve-other-host", swap("--resolve", "other.example:%d:127.0.0.1" % double.port) + file_args),
                ("resolve-other-port", swap("--resolve", "%s:1:127.0.0.1" % PANEL_HOST) + file_args),
                ("resolve-not-an-address", swap("--resolve", "%s:%d:panel.example" % (PANEL_HOST, double.port)) + file_args),
                ("node-with-slash", swap("--node", "a/b") + file_args),
                ("missing-required", common[:2])):
            proc = subprocess.run([PYTHON, "-B", script, "push"] + args, cwd=REPO_ROOT, env=clean_env(),
                                  capture_output=True, text=True, timeout=60)
            h.check("usage-" + name, proc.returncode == 2 and proc.stdout == "" and "usage:" in proc.stderr,
                    "rc=%s stdout=%r" % (proc.returncode, proc.stdout))
        proc = subprocess.run([PYTHON, "-B", script], cwd=REPO_ROOT, env=clean_env(), capture_output=True, text=True, timeout=60)
        h.check("usage-no-subcommand", proc.returncode == 2 and proc.stdout == "" and "usage:" in proc.stderr,
                "rc=%s" % proc.returncode)
        h.check("usage-sent-nothing", request_count() == before)
        before = request_count()
        for name, args in (
                ("token-missing", swap("--token-file", os.path.join(directory, "nope")) + file_args),
                ("token-empty", swap("--token-file", empty_ca) + file_args),
                ("source-missing", common + ["--auth", "corp1=" + os.path.join(directory, "nope-auth")]),
                ("cacert-missing", swap("--cacert", os.path.join(directory, "nope-ca")) + file_args)):
            proc = run_push(script, args)
            h.check("error-" + name, proc.returncode == 1 and proc.stderr == "" and len(lines_of(proc)) == 1
                    and lines_of(proc)[0].startswith("FATAL error"), "rc=%s stdout=%r" % (proc.returncode, proc.stdout))
        h.check("error-sent-nothing", request_count() == before)
        # --- the self-check: a value in the response, in a detail, the token echoed
        for name, echo in (("value", "value"), ("token", "token"), ("detail", "detail")):
            double.echo = echo
            proc = run_push(script, common + file_args)
            h.check("leak-" + name + "-in-the-response", proc.returncode == 5 and proc.stdout == "FATAL leak\n"
                    and proc.stderr == "" and TOKEN not in proc.stdout
                    and not any(text in proc.stdout for text in SYNTHETIC.values()),
                    "rc=%s stdout=%r" % (proc.returncode, proc.stdout))
        double.echo = None
        reset_answer()
        # A run with one credential file only: the echo of that value is a leak as well
        # (the scan is per value of the call).
        double.echo = "value"
        proc = run_push(script, common + ["--auth", "corp1=" + paths["auth"]])
        h.check("leak-single-credential", proc.returncode == 5 and proc.stdout == "FATAL leak\n", proc.stdout)
        double.echo = None
    finally:
        double.close()
        decoy.close()
        shutil.rmtree(directory, ignore_errors=True)


def key_of(kind):
    return {"manifest": "vpn-manifest-corp1", "driver-config": "vpn-driver-corp1-config",
            "auth": "vpn-cred-corp1-auth"}[kind]


# -----------------------------------------------------------------------
# 3. The timeouts on short copies, then the mutation self-tests
# -----------------------------------------------------------------------

def mutated_copy(directory, name, replacements):
    """A copy of the real tool with every ``old`` replaced by ``new`` (the
    first occurrence); a missing anchor is not a mutation but an error. The
    copy finds vpnlib through PYTHONPATH: its own location is a temp dir."""
    text = read(os.path.join(REPO_ROOT, PUSH))
    for old, new in replacements:
        if old not in text:
            raise ValueError("mutation anchor not found in %s: %r" % (PUSH, old))
        text = text.replace(old, new, 1)
    path = os.path.join(directory, "panel-push-%s.py" % name)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


def load_path(path):
    spec = importlib.util.spec_from_file_location("g9s_panel_push_copy", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_copy(script, args, env=None, timeout=60):
    return subprocess.run([PYTHON, "-B", script, "push"] + args, cwd=REPO_ROOT,
                          env=clean_env({"PYTHONPATH": VPNLIB_PARENT}) if env is None else env,
                          capture_output=True, text=True, timeout=timeout)


def test_timeouts_and_mutations(h):
    directory = temp_dir()
    ca, why = make_authority(directory, "p3v-mut-root")
    if ca is None:
        h.not_proven("panel-push-mutations", why)
        shutil.rmtree(directory, ignore_errors=True)
        return
    cert, key, why = make_certificate(directory, "p3v-mut-root", PANEL_HOST)
    if cert is None:
        h.not_proven("panel-push-mutations", why)
        shutil.rmtree(directory, ignore_errors=True)
        return
    double = Double(cert, key)
    decoy = Decoy()
    script = os.path.join(REPO_ROOT, PUSH)
    token_file = os.path.join(directory, "token")
    with open(token_file, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(TOKEN + "\n")
    file_args, paths = files_args(directory)
    common = ["--panel-url", "https://%s:%d" % (PANEL_HOST, double.port), "--cacert", ca, "--token-file", token_file,
              "--node", NODE, "--project", PROJECT, "--resolve", "%s:%d:127.0.0.1" % (PANEL_HOST, double.port)]

    def copy(name, *pairs):
        return mutated_copy(directory, name, pairs)

    def request_after(script_path, args):
        """The request a run added to the double (None when it added none)."""
        before = len(double.requests)
        run_copy(script_path, args)
        return double.requests[before] if len(double.requests) > before else None

    def leaked(proc):
        return proc.returncode == 5 and proc.stdout == "FATAL leak\n"

    try:
        control = run_push(script, common + file_args)
        h.check("mutation-control-the-real-tool-passes", control.returncode == 0 and verdicts_only(control)
                and lines_of(control)[-1] == "version 1", control.stdout)
        # --- the timeouts: a copy with a short constant against a slow double
        double.delay = 1.5
        started = time.monotonic()
        slow = run_copy(copy("short-read", ("READ_TIMEOUT = 60", "READ_TIMEOUT = 0.5")), common + file_args)
        elapsed = time.monotonic() - started
        h.check("read-timeout-applies", slow.returncode == 1 and len(lines_of(slow)) == 1
                and "timed out" in slow.stdout and elapsed < 1.4,
                "rc=%s elapsed=%.1f stdout=%r" % (slow.returncode, elapsed, slow.stdout))
        eager_read = run_copy(copy("no-read-timeout", ("READ_TIMEOUT = 60", "READ_TIMEOUT = 0.5"),
                                   ("        self.sock.settimeout(READ_TIMEOUT)\n", "")), common + file_args)
        h.mutation("read-timeout-line-removed", lambda: eager_read.returncode == 0 and "PUSHED" in eager_read.stdout)
        double.delay = 0.0
        h.mutation("read-timeout-constant",
                   lambda: load_path(copy("read-3600", ("READ_TIMEOUT = 60", "READ_TIMEOUT = 3600"))).READ_TIMEOUT != 60)
        staller = Staller()
        stalling = ["--panel-url", "https://%s:%d" % (PANEL_HOST, staller.port), "--cacert", ca,
                    "--token-file", token_file, "--node", NODE, "--project", PROJECT,
                    "--resolve", "%s:%d:127.0.0.1" % (PANEL_HOST, staller.port)] + file_args
        started = time.monotonic()
        stalled = run_copy(copy("short-connect", ("CONNECT_TIMEOUT = 10", "CONNECT_TIMEOUT = 0.5")), stalling)
        elapsed = time.monotonic() - started
        staller.close()
        h.check("connect-timeout-applies", stalled.returncode == 1 and len(lines_of(stalled)) == 1
                and "timed out" in stalled.stdout and elapsed < 3,
                "rc=%s elapsed=%.1f stdout=%r" % (stalled.returncode, elapsed, stalled.stdout))
        h.mutation("connect-timeout-constant",
                   lambda: load_path(copy("connect-3600", ("CONNECT_TIMEOUT = 10", "CONNECT_TIMEOUT = 3600"))).CONNECT_TIMEOUT != 10)
        # --- the output and the self-check
        h.mutation("length-printed", lambda: not verdicts_only(run_copy(
            copy("length", ('report.say("PUSHED " + key)',
                            'report.say("PUSHED %s (%d bytes)" % (key, len(_data)))')), common + file_args)))
        double.echo = "value"
        h.mutation("printed-before-the-self-check", lambda: not leaked(run_copy(
            copy("eager", ("        self.lines.append(line)\n", "        self.lines.append(line); print(line)\n")),
            common + file_args)))
        h.mutation("self-check-off", lambda: not leaked(run_copy(
            copy("no-leak-check", ("        if self.leak():\n", "        if False:\n")), common + file_args)))
        h.mutation("response-body-not-scanned", lambda: not leaked(run_copy(
            copy("no-response-scan",
                 ('blobs = ["\\n".join(self.lines).encode("utf-8", "replace"), self.response]\n'
                  '        blobs += [text.encode("utf-8", "replace") for text in self.response_strings]\n',
                  'blobs = ["\\n".join(self.lines).encode("utf-8", "replace")]\n')),
            common + file_args)))
        # The raw bytes of a JSON answer carry a value with its line breaks escaped:
        # without the scan of the decoded strings the echo is not seen.
        h.mutation("json-strings-not-scanned", lambda: not leaked(run_copy(
            copy("no-json-scan", ('        blobs += [text.encode("utf-8", "replace") for text in self.response_strings]\n', "")),
            common + file_args)))
        double.echo = "token"
        h.mutation("token-not-scanned", lambda: not leaked(run_copy(
            copy("no-token-scan", ("    report.secrets.append(token)\n", "")), common + file_args)))
        double.echo = None
        h.mutation("version-line-deformed", lambda: not verdicts_only(run_copy(
            copy("version-text", ('report.say("version %d" % version)', 'report.say("version: %d units" % version)')),
            common + file_args)))
        # --- the request codecs
        def header_after(script_path, name):
            return ((request_after(script_path, common + file_args) or {}).get("headers") or {}).get(name)

        def body_after(script_path):
            return (request_after(script_path, common + file_args) or {}).get("body") or {}

        h.mutation("bearer-downgraded", lambda: header_after(copy(
            "basic", ('"Authorization": "Bearer " + token.decode("ascii")',
                      '"Authorization": "Basic " + token.decode("ascii")')), "authorization") != "Bearer " + TOKEN)
        h.mutation("content-type-dropped", lambda: header_after(copy(
            "no-json", ('"Content-Type": "application/json"', '"Content-Type": "text/plain"')), "content-type")
            != "application/json")

        def requests_of(script_path):
            before = len(double.requests)
            run_copy(script_path, common + file_args)
            return len(double.requests) - before

        h.mutation("request-sent-twice", lambda: requests_of(copy(
            "twice", ("    status, payload, problem = send(args, target, body, token)\n",
                      "    send(args, target, body, token)\n    status, payload, problem = send(args, target, body, token)\n"))) != 1)
        h.mutation("deploy-path", lambda: ((request_after(copy(
            "deploy", ('CONFIGURE_PATH = "/admin/nodes/%s/projects/%s:configure"',
                       'CONFIGURE_PATH = "/admin/nodes/%s/projects/%s:deploy"')), common + file_args) or {}).get("path"))
            != "/admin/nodes/%s/projects/%s:configure" % (NODE, PROJECT))
        h.mutation("credential-made-visible", lambda: body_after(copy(
            "visible", ('KIND_VISIBILITY = {"manifest": "visible", "driver-config": "invisible", "auth": "invisible"}',
                        'KIND_VISIBILITY = {"manifest": "visible", "driver-config": "invisible", "auth": "visible"}')))
            .get("files", {}).get("vpn-cred-corp1-auth", {}).get("visibility") != "invisible")
        h.mutation("envs-group-sent", lambda: "envs" in body_after(copy(
            "envs", ('body = json.dumps({"files": {key: {"value": data.decode("utf-8"), "visibility": visibility}',
                          'body = json.dumps({"envs": {}, "files": {key: {"value": data.decode("utf-8"), "visibility": visibility}'))))
        # --- the transport
        double.redirect = "https://elsewhere.example/"
        followed = run_copy(copy("redirects", ("urllib.request.ProxyHandler({}), _NoRedirect(), _HTTPSHandler(context=context)",
                                             "urllib.request.ProxyHandler({}), _HTTPSHandler(context=context)")), common + file_args)
        h.mutation("redirects-followed", lambda: not (followed.returncode == 4 and followed.stdout == "FATAL API 302\n"))
        double.redirect = None
        proxy = "http://127.0.0.1:%d" % decoy.port
        env = clean_env({"PYTHONPATH": VPNLIB_PARENT, "HTTPS_PROXY": proxy, "https_proxy": proxy,
                         "HTTP_PROXY": proxy, "http_proxy": proxy, "ALL_PROXY": proxy})
        decoy_before = len(decoy.hits)
        proxied = run_copy(copy("proxy", ("urllib.request.ProxyHandler({})", "urllib.request.ProxyHandler()")),
                           common + file_args, env=env)
        h.mutation("proxy-honoured", lambda: len(decoy.hits) != decoy_before or proxied.returncode != 0)
        h.mutation("system-roots", lambda: run_copy(copy(
            "system-roots", ("ssl.create_default_context(cafile=args.cacert)", "ssl.create_default_context()")),
            common + file_args).returncode != 0)
        h.mutation("resolve-ignored", lambda: run_copy(copy(
            "no-resolve", ("    if args.resolve:\n        pin_resolution(args.resolve)\n", "")), common + file_args).returncode != 0)
        # --- the format check and the key formula
        bad_auth = os.path.join(directory, "bad-auth")
        with open(bad_auth, "w", encoding="utf-8") as handle:
            handle.write("only-one-line\n")
        before = len(double.requests)
        unchecked = run_copy(copy("no-auth-check", ('    if kind == "auth" and not vpnlib.check_auth_format(data):\n', "    if False:\n")),
                             common + ["--auth", "corp1=" + bad_auth])
        h.mutation("auth-format-check-off", lambda: unchecked.returncode != 3 or len(double.requests) != before)
        bad_utf8 = os.path.join(directory, "bad-utf8")
        with open(bad_utf8, "wb") as handle:
            handle.write(b"user\n\xff\xfe\n")
        h.mutation("utf8-check-off", lambda: run_copy(copy(
            "no-utf8-check", ('    try:\n        data.decode("utf-8")\n    except UnicodeDecodeError:\n        return "not UTF-8"\n', "")),
            common + ["--manifest", "corp1=" + bad_utf8]).returncode != 3)
        h.mutation("key-formula-drifted", lambda: load_path(copy(
            "key-drift", ('"vpn-driver-%s-config" % pid', '"vpn-driver-%s.conf" % pid'))).key_name("driver-config", "corp1")
            != "vpn-driver-corp1-config")
    finally:
        double.close()
        decoy.close()
        shutil.rmtree(directory, ignore_errors=True)


def main():
    h = Harness(MODULE)
    test_static(h)
    test_behaviour(h)
    test_timeouts_and_mutations(h)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
