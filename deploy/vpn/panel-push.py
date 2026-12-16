#!/usr/bin/env python3
"""Blind upload of the Path A project files (manifests, driver configs,
credential files) from the operator workstation to the panel.

    panel-push.py push --panel-url https://<park>.panel.example --cacert <root.crt> \\
        --token-file <path> --node <node-id> --project <name> [--resolve <host:port:addr>] \\
        (--manifest <id>=<path> | --driver-config <id>=<path> | --auth <id>=<path>)...

push reads the bytes of every named file, checks the format (``auth``:
vpnlib.check_auth_format, exactly two non-empty lines; every file: strict
UTF-8, not empty, no NUL byte) and sends ONE request,
``POST /admin/nodes/<node>/projects/<project>:configure``, whose body names
every file of the call: ``{"files": {"<key>": {"value": "<text>",
"visibility": ...}}}``. The key is computed from the id and the kind — the
same names deploy/vpn/profiles.py declares in the template
(image/vpn/vpnlib/composegen.py; a copy of the formula lives here because
this tool runs where PyYAML is not installed, and tests/p3v pins the two
equal): ``--manifest`` writes ``vpn-manifest-<id>`` (visible: a manifest
holds no secret), ``--driver-config`` writes ``vpn-driver-<id>-config`` and
``--auth`` writes ``vpn-cred-<id>-auth`` (both invisible). The visibility
sent is the one the template declares: a credential never becomes visible
through this tool even if a template edit declared its key visible.

The token is read from its file and sent as ``Authorization: Bearer
<token>``; it never appears in argv. TLS verifies the panel against the
root of trust named by --cacert — the system roots are not consulted.
``--resolve host:port:addr`` connects the host of the URL (which may be
absent from the public DNS) to the given IPv4 address, while the
certificate is still verified against the name. No proxy is used (the
proxy variables of the shell are ignored), no redirect is followed;
connect timeout 10 s, read timeout 60 s.

What is printed: only ``PUSHED <key>`` per file and ``version <n>`` (the
configuration version the panel answers), or ``FATAL <code>`` — with an
HTTP status and the ``detail``/``code`` fields when the panel refused. The
length and the content of a value are never printed. Everything the process
meant to write is buffered in memory until the self-check is over: the
buffer, the body of the response and the strings of its JSON (a JSON answer
carries a value with its line breaks escaped) are compared with the bytes of
every value and of the token (exact, like the log-scan of a one-time code);
one hit — ``FATAL leak`` and nothing of the buffer is printed. The paths are
named by the operator; the values they point to never enter the context of
the agent that runs the tool. The primary load is the agent's; the repeated
load after "remove from the node" is the operator's (the panel form or this
tool). The stand uses the same tool: the node and the project are parameters.

Exit codes: 0 — pushed; 1 — error (an unreadable file or token, the trust
root, the transport, a response without a version); 2 — usage; 3 — FORMAT
(a file is not of its format; nothing is sent); 4 — the panel refused (an
HTTP status outside 2xx, a redirect included); 5 — leak.
"""

import argparse
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO_ROOT, "image", "vpn"))
sys.dont_write_bytecode = True

try:
    import vpnlib
except ImportError as exc:  # a broken checkout: check_auth_format is standard-library only
    sys.stderr.write("panel-push.py: startup error: cannot import vpnlib (%s)\n" % exc)
    sys.exit(1)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_FORMAT = 3
EXIT_API = 4
EXIT_LEAK = 5

CONNECT_TIMEOUT = 10
READ_TIMEOUT = 60

# The id rule of the manifest (vpnlib.manifest.ID_RE), written here: this
# tool must not import the YAML stack.
ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# kind of file -> the visibility its key is declared with in the template.
KIND_VISIBILITY = {"manifest": "visible", "driver-config": "invisible", "auth": "invisible"}
KIND_OPTIONS = {"--manifest": "manifest", "--driver-config": "driver-config", "--auth": "auth"}
CONFIGURE_PATH = "/admin/nodes/%s/projects/%s:configure"
MAX_DETAIL = 300


def key_name(kind, pid):
    """The panel file key of a file: the formula of composegen.py
    (manifest_file_key / driver_config_key / credential_key), pinned equal
    by tests/p3v/test_p_panel_push.py."""
    if kind == "manifest":
        return "vpn-manifest-" + pid
    if kind == "driver-config":
        return "vpn-driver-%s-config" % pid
    return "vpn-cred-%s-auth" % pid


def one_line(text):
    return " ".join(str(text).split())


class Report:
    """The output of one run. Nothing reaches stdout before the self-check
    is over: a line that carries a value would otherwise be printed before
    the leak is known."""

    def __init__(self):
        self.lines = []
        self.secrets = []
        self.response = b""
        self.response_strings = []

    def say(self, line):
        self.lines.append(line)

    def leak(self):
        """True when the buffered output or the response holds the bytes of
        a value or of the token. The response is scanned twice: as the bytes
        that arrived (a non-JSON answer) and as the strings of its JSON (a
        JSON answer carries a value with its line breaks escaped, so the
        bytes of the value do not appear in it verbatim)."""
        blobs = ["\n".join(self.lines).encode("utf-8", "replace"), self.response]
        blobs += [text.encode("utf-8", "replace") for text in self.response_strings]
        return any(secret and secret in blob for secret in self.secrets for blob in blobs)

    def flush(self, code):
        if self.leak():
            sys.stdout.write("FATAL leak\n")
            return EXIT_LEAK
        sys.stdout.write("".join(line + "\n" for line in self.lines))
        return code


def strings_of(node):
    """Every string of a parsed JSON document (keys and values, at any depth)."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from strings_of(value)
    elif isinstance(node, list):
        for item in node:
            yield from strings_of(item)


def parse_item(kind, item):
    """``(id, path)`` of one ``<id>=<path>`` argument; ValueError names the
    defect without the path."""
    pid, separator, path = item.partition("=")
    if not separator or not ID_RE.match(pid):
        raise ValueError("the id must match ^[a-z][a-z0-9-]{1,31}$, written <id>=<path>")
    if not path:
        raise ValueError("%s %s: the path is empty" % (kind, pid))
    return pid, path


def parse_resolve(value, host, port):
    """``(host, port, address)`` of ``--resolve``: the host and the port
    must be those of the URL, the address an IPv4 literal; ValueError
    otherwise."""
    parts = value.split(":")
    if len(parts) != 3 or not all(parts):
        raise ValueError("--resolve must be <host:port:addr>")
    resolve_host, resolve_port, address = parts[0].lower(), parts[1], parts[2]
    if not resolve_port.isdigit() or not 1 <= int(resolve_port) <= 65535:
        raise ValueError("--resolve: the port %r is not a TCP port" % parts[1])
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("--resolve: %r is not an IPv4 address" % address)
    if resolve_host != host or int(resolve_port) != port:
        raise ValueError("--resolve names %s:%s, but the panel URL is %s:%d"
                         % (resolve_host, resolve_port, host, port))
    return resolve_host, int(resolve_port), address


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Blind upload of the Path A project files of the VPN variants "
                    "to the panel; prints verdicts only, never a value.")
    sub = parser.add_subparsers(dest="command", metavar="push")
    sub.required = True
    p = sub.add_parser("push", help="read the files, check their format, send one configure request")
    p.add_argument("--panel-url", required=True, metavar="HTTPS-URL",
                   help="the base URL of the panel (https only, no path)")
    p.add_argument("--cacert", required=True, metavar="FILE",
                   help="the root of trust of the panel (PEM); the system roots are not used")
    p.add_argument("--token-file", required=True, metavar="FILE",
                   help="the admin token, read blind (one line)")
    p.add_argument("--node", required=True, metavar="ID", help="the node id")
    p.add_argument("--project", required=True, metavar="NAME", help="the project name")
    p.add_argument("--resolve", default=None, metavar="HOST:PORT:ADDR",
                   help="connect the host of the URL to the IPv4 address ADDR (a park name "
                        "absent from the public DNS); the certificate is verified against the name")
    for option, kind in KIND_OPTIONS.items():
        p.add_argument(option, action="append", default=[], metavar="ID=PATH",
                       help="%s file of the profile <id>: the path is read blind and sent as %s"
                            % (kind, key_name(kind, "<id>")))
    args = parser.parse_args(argv)

    url = urllib.parse.urlsplit(args.panel_url)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or url.path not in ("", "/")):
        parser.error("--panel-url must be an https URL of the panel root without a path, "
                     "user information, query or fragment")
    args.host = url.hostname.lower()
    args.port = url.port or 443
    args.panel_netloc = url.netloc.lower()
    for name in ("node", "project"):
        if not NAME_RE.match(getattr(args, name)):
            parser.error("--%s %r: letters, digits, dot, underscore and dash only" % (name, getattr(args, name)))
    if args.resolve:
        try:
            args.resolve = parse_resolve(args.resolve, args.host, args.port)
        except ValueError as exc:
            parser.error(str(exc))
    files = []
    for option, kind in KIND_OPTIONS.items():
        for item in getattr(args, kind.replace("-", "_")):
            try:
                pid, path = parse_item(kind, item)
            except ValueError as exc:
                parser.error("%s %s: %s" % (option, item.split("=", 1)[0], exc))
            files.append((kind, pid, path))
    keys = [key_name(kind, pid) for kind, pid, _path in files]
    if not files:
        parser.error("name at least one file: --manifest, --driver-config or --auth")
    if len(set(keys)) != len(keys):
        parser.error("a key is named twice: %s" % ", ".join(sorted({k for k in keys if keys.count(k) > 1})))
    args.files = files
    return args


def read_token(path):
    """``(token bytes, None)`` or ``(None, reason)``: one non-empty line."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(65536)
    except OSError as exc:
        return None, "cannot read the token file (%s)" % (exc.strerror or exc)
    try:
        token = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None, "the token file is not UTF-8"
    if not token:
        return None, "the token file is empty"
    if len(token.splitlines()) != 1 or any(ch.isspace() for ch in token) or not token.isascii():
        return None, "the token must be one ASCII line without whitespace"
    return token.encode("ascii"), None


def read_file(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(), None
    except OSError as exc:
        return None, "cannot read %s (%s)" % (path, exc.strerror or exc)


def format_problem(kind, data):
    """None when the bytes can travel as the value of a panel file, else a
    short reason — never a byte of the content."""
    if not data:
        return "empty"
    if b"\x00" in data:
        return "contains a NUL byte"
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return "not UTF-8"
    if kind == "auth" and not vpnlib.check_auth_format(data):
        return "auth: not exactly two non-empty lines"
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is a refusal of the configured endpoint, not a route to
    another one: the request is not repeated elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Connection(http.client.HTTPSConnection):
    """The connect timeout covers the TCP connection and the TLS handshake;
    the reads of the response get their own, longer timeout."""

    def connect(self):
        super().connect()
        self.sock.settimeout(READ_TIMEOUT)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_Connection, req, context=self._context)


def pin_resolution(resolve):
    """Every resolution of ``host:port`` of this process answers the given
    address (the name itself stays in the Host header and in SNI, so the
    certificate is verified against the name); other names resolve as
    before."""
    host, port, address = resolve
    original = socket.getaddrinfo

    def getaddrinfo(name, service, *args, **kwargs):
        if isinstance(name, str) and name.lower() == host and int(service or 0) == port:
            return original(address, service, *args, **kwargs)
        return original(name, service, *args, **kwargs)

    socket.getaddrinfo = getaddrinfo


def send(args, target, body, token):
    """``(status, payload bytes, None)`` of the one request, or
    ``(None, None, reason)`` when it did not complete."""
    try:
        context = ssl.create_default_context(cafile=args.cacert)
    except (OSError, ssl.SSLError, ValueError) as exc:
        return None, None, "cannot load the trust root %s (%s)" % (args.cacert, exc.strerror or exc.__class__.__name__)
    if args.resolve:
        pin_resolution(args.resolve)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(), _HTTPSHandler(context=context))
    request = urllib.request.Request(
        target, data=body, method="POST",
        headers={"Authorization": "Bearer " + token.decode("ascii"), "Content-Type": "application/json"})
    try:
        with opener.open(request, timeout=CONNECT_TIMEOUT) as response:
            return response.status, response.read(), None
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), None
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", exc)
        return None, None, "the panel did not answer (%s)" % (
            one_line(reason) if isinstance(reason, OSError) else reason.__class__.__name__)


def detail_text(answer):
    """The ``detail``/``code`` fields of a refusal, one line, no values of
    the call (the self-check scans the result like every other line)."""
    if not isinstance(answer, dict):
        return ""
    code = answer.get("code")
    detail = answer.get("detail")
    parts = []
    if isinstance(code, str) and code:
        parts.append(code)
    if isinstance(detail, str) and detail:
        parts.append(one_line(detail))
    elif detail:
        parts.append(one_line(json.dumps(detail)))
    text = ": ".join(parts)
    return text[:MAX_DETAIL]


def push(args, report):
    """The whole run; the verdict lines go to ``report``."""
    token, problem = read_token(args.token_file)
    if problem:
        report.say("FATAL error " + problem)
        return EXIT_ERROR
    report.secrets.append(token)
    files = []
    for kind, pid, path in args.files:
        data, problem = read_file(path)
        if problem:
            report.say("FATAL error " + problem)
            return EXIT_ERROR
        problem = format_problem(kind, data)
        if problem:
            report.say("FATAL FORMAT %s: %s" % (key_name(kind, pid), problem))
            return EXIT_FORMAT
        files.append((key_name(kind, pid), data, KIND_VISIBILITY[kind]))
        report.secrets.append(data)
    body = json.dumps({"files": {key: {"value": data.decode("utf-8"), "visibility": visibility}
                                 for key, data, visibility in files}}).encode("utf-8")
    target = "https://%s%s" % (args.panel_netloc, CONFIGURE_PATH % (args.node, args.project))
    status, payload, problem = send(args, target, body, token)
    report.response = payload or b""
    if problem:
        report.say("FATAL error " + problem)
        return EXIT_ERROR
    try:
        answer = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        answer = None
    report.response_strings = list(strings_of(answer))
    if status is not None and 200 <= status < 300:
        version = answer.get("version") if isinstance(answer, dict) else None
        if isinstance(version, bool) or not isinstance(version, int):
            report.say("FATAL error the panel answered HTTP %d without a configuration version" % status)
            return EXIT_ERROR
        for key, _data, _visibility in files:
            report.say("PUSHED " + key)
        report.say("version %d" % version)
        return EXIT_OK
    detail = detail_text(answer)
    report.say("FATAL API %s%s" % (status, ": " + detail if detail else ""))
    return EXIT_API


def main(argv=None):
    args = parse_args(argv)
    report = Report()
    try:
        return report.flush(push(args, report))
    except Exception as exc:  # an unexpected failure is still only a verdict, never a traceback with content
        sys.stdout.write("FATAL error unexpected %s\n" % exc.__class__.__name__)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
