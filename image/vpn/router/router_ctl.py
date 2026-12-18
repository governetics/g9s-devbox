#!/usr/bin/env python3
"""Control process of the policy router: the single control point (stage A-2).

Amendment A-7 to D-004: the terminal in ``devbox`` talks to this process, the
process carries the commands to the supervisor of each sidecar and aggregates
their state. It takes no decision about any connection and never repeats a
command: the state of a profile is decided by the sidecar's supervisor, the
verdict by the client. The embedded API of mihomo is neither opened nor used.

Protocol ``g9s-vpn control v1`` (61-control-plane.md, section 2 — the single
source the client and the supervisors are checked against as well): HTTP/1.1
+ JSON on the standard library, prefix ``/g9s/vpn/v1/``, the version in the
path and ``"protocol": 1`` in every response; an unknown version or path is
``404``. ``Connection: close`` after every response. A body is read by
``Content-Length`` only, up to ``MAX_BODY`` bytes (``413`` above); the socket
read timeout is ``HANDLER_TIMEOUT`` seconds.

    GET  /g9s/vpn/v1/status                       aggregate over the set
    GET  /g9s/vpn/v1/profiles/<id>                one profile; 404 unknown-profile
    POST /g9s/vpn/v1/profiles/<id>/connect        the supervisor's status and body
    POST /g9s/vpn/v1/profiles/<id>/stop           (passed through); 502
    GET  /g9s/vpn/v1/profiles/<id>/logs?lines=N   sidecar-unreachable when the
    GET  /g9s/vpn/v1/logs?lines=N                 sidecar does not answer

Timeouts to a sidecar: ``status`` ``STATUS_TIMEOUT`` s, ``connect`` / ``stop``
/ ``logs`` ``COMMAND_TIMEOUT`` s; an unreachable sidecar is
``state: "unreachable"`` in a status and ``502 sidecar-unreachable`` in a
command. A profile of the aggregate carries ``connect_timeout`` as its
supervisor reports it (the client's window after a connect), an unreachable
one carries no such field. A pair of method and path the protocol does not
name is ``404 unknown-path``.

Privileges (section 3): the process starts as root, reads its only input
``/run/g9s-mihomo/ctl-targets.json`` (written by ``router_boot.py`` from the
validated set; nonsecret), then ``setgroups([])``, ``setgid(65534)``,
``setuid(65534)``, and only then opens the listener on ``<router_ip>:CTL_PORT``
(above 1024: no NET_BIND_SERVICE needed). The kernel drops the effective
capabilities on that transition; the start line of the log and ``ctl_uid`` of
``status`` carry the values read back from ``/proc/self/status``, and a
privilege that survived is a refusal. An unreadable input or a listener that
cannot be bound is a named FATAL line and exit 1: the nanny of the entrypoint
restarts the process every 5 s, the ``control`` probe of the healthcheck turns
the service unhealthy.

Clients are accepted only from ``transit_subnet``: the nft table drops every
other source on ``CTL_PORT`` before this process sees it; the check here is
the application half of the same rule (scenario: a container attached to the
transit network by mistake).

The one-time code (A-7 (4), RB-A2-01): the body of ``connect`` is parsed as
JSON exactly far enough to lift the field ``code`` into the redaction context
of its profile; the context lives until the next accepted attempt of that
profile (``202`` of the supervisor) or the restart of the process, is never
written and never reaches a response. Every line of the own log passes
``redact`` before it is written (stderr, and a ring buffer of ``LOG_LINES``
lines for ``logs``); a hit raises the router's ``otp_in_logs`` flag of the
profile, which ``status`` reports OR-ed with the sidecar's flag.

Own state (contexts, flags, the buffer) is guarded by one lock (RB-A2-06); the
threads of the HTTP server only read the targets and call the locked methods.

Standard library only — ``vpnlib`` is not imported (no PyYAML, no jsonschema).
``CTL_PORT`` equals ``vpnlib.manifest.CONTROL_PORT`` (a pin test compares
them); an input file of another port is refused. Nothing is read from stdin;
the only output of the process is its stderr log.
"""

import collections
import http.client
import ipaddress
import json
import os
import re
import socket
import socketserver
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CTL_PORT = 9900
TARGETS_PATH = "/run/g9s-mihomo/ctl-targets.json"
PROC_STATUS_PATH = "/proc/self/status"
NOBODY = 65534
PREFIX = "/g9s/vpn/v1/"
PROTOCOL = 1
MAX_BODY = 8192
# Read and discarded above MAX_BODY so that the 413 answer reaches a client
# that has already sent its body (a close with unread data resets the
# connection on the client's side instead); the rest is left unread.
MAX_DRAIN = 65536
MAX_RESPONSE = 1 << 20
MAX_TARGETS_BYTES = 65536
LOG_LINES = 500
DEFAULT_LOG_LINES = 100
STATUS_TIMEOUT = 2.0
# One second longer than the supervisor's handler waits for its main loop
# (COMMAND_WAIT = 5 s there): its ``503 command-pending`` must reach the
# client before the router gives up, or a command that is only queued
# would be reported as an unreachable sidecar.
COMMAND_TIMEOUT = 6.0
HANDLER_TIMEOUT = 10
REDACTED = "[redacted: one-time code detected in the output]"
LOG_PREFIX = "router-ctl: "
# A profile id as it may appear in a path segment: a local bound of what can
# be looked up in the targets file — no separator, no space, no control
# character. It is deliberately looser than the rule of the manifest
# validator (``^[a-z][a-z0-9-]{1,31}$``): an id outside that rule never
# reaches this file, and this process does not validate the set a second time.
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Module aliases: the tests point them at doubles like the path constants.
setgroups = os.setgroups
setgid = os.setgid
setuid = os.setuid
geteuid = os.geteuid
getegid = os.getegid


class CtlError(Exception):
    """A named refusal of the start: ``name`` is the stable token the
    operator greps for, ``detail`` says what was found."""

    def __init__(self, name, detail):
        super().__init__("%s: %s" % (name, detail))
        self.name = name
        self.detail = str(detail)


class Unreachable(Exception):
    """The sidecar did not answer: refused, reset, or no answer in time."""

    def __init__(self, detail):
        super().__init__(detail)
        self.detail = str(detail)


def emit(line):
    """One line to stderr — before the redaction state exists (start, FATAL)."""
    sys.stderr.write(LOG_PREFIX + line + "\n")
    sys.stderr.flush()


def error_body(code, message):
    return {"error": {"code": code, "message": message}}


def redact(line, secret):
    """``(text, hit)``: the marker when ``secret`` is not empty and occurs in
    ``line`` — an exact match, no normalisation (the code is a short string
    without spaces) — the line itself otherwise."""
    if secret and secret in line:
        return REDACTED, True
    return line, False


class State:
    """Own state of the control process under one lock (RB-A2-06): the
    redaction context per profile, the router's ``otp_in_logs`` flag per
    profile and the ring buffer of the log."""

    def __init__(self, profile_ids, capacity=LOG_LINES):
        self.lock = threading.Lock()
        self.contexts = {}
        self.flags = {profile_id: False for profile_id in profile_ids}
        self.buffer = collections.deque(maxlen=capacity)

    def set_context(self, profile_id, secret):
        """The code of an accepted attempt: the context of the profile from
        now on; the router's flag counts from this attempt only."""
        with self.lock:
            self.contexts[profile_id] = secret
            self.flags[profile_id] = False

    def _edit(self, line):
        hits = []
        for profile_id, secret in self.contexts.items():
            text, hit = redact(line, secret)
            if hit:
                hits.append(profile_id)
                line = REDACTED
        return line, hits

    def log(self, line):
        """Write one line of the own log: every active context is applied
        first, then the edited line — with the prefix it carries in the
        container's log — goes to the buffer and to stderr; returns the
        profiles whose code the line carried."""
        with self.lock:
            text, hits = self._edit(line)
            text = LOG_PREFIX + text
            self.buffer.append(text)
            for profile_id in hits:
                self.flags[profile_id] = True
            sys.stderr.write(text + "\n")
            sys.stderr.flush()
            return hits

    def otp_in_logs(self, profile_id):
        with self.lock:
            return self.flags.get(profile_id, False)

    def lines(self, count):
        """The last ``count`` edited lines of the log."""
        with self.lock:
            return list(self.buffer)[-count:]


# --------------------------------------------------------------------------
# Input, privileges, identity
# --------------------------------------------------------------------------

def load_targets(path):
    """The only input of the process (schema of 64-work-packages-a2.md 4.5):
    ``{"schema": 1, "router_ip", "transit_subnet", "ctl_port", "profiles":
    [{"id", "address", "otp"}]}`` — read by the root stage. Every field is
    checked here: the file is written by the same image's boot, anything
    else is a generation mix or a broken delivery, never a default."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_TARGETS_BYTES + 1)
    except OSError as exc:
        raise CtlError("targets", "cannot read %s: %s" % (path, exc.strerror or exc.errno))
    if len(raw) > MAX_TARGETS_BYTES:
        raise CtlError("targets", "%s is larger than %d bytes" % (path, MAX_TARGETS_BYTES))
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CtlError("targets", "%s is not JSON: %s" % (path, exc))
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise CtlError("targets", "%s: schema must be 1" % path)
    try:
        router_ip = str(ipaddress.IPv4Address(data.get("router_ip")))
        transit = ipaddress.ip_network(str(data.get("transit_subnet")), strict=False)
    except (ValueError, TypeError) as exc:
        raise CtlError("targets", "%s: router_ip / transit_subnet must be IPv4: %s" % (path, exc))
    if transit.version != 4:
        raise CtlError("targets", "%s: transit_subnet must be IPv4" % path)
    if data.get("ctl_port") != CTL_PORT:
        raise CtlError("targets", "%s: ctl_port %r, this image listens on %d (a set of another generation)"
                       % (path, data.get("ctl_port"), CTL_PORT))
    profiles = []
    for item in data.get("profiles") if isinstance(data.get("profiles"), list) else []:
        if not isinstance(item, dict):
            raise CtlError("targets", "%s: every profile is an object" % path)
        profile_id, address, otp = item.get("id"), item.get("address"), item.get("otp")
        if not isinstance(profile_id, str) or not ID_RE.match(profile_id):
            raise CtlError("targets", "%s: profile id %r" % (path, profile_id))
        try:
            address = str(ipaddress.IPv4Address(address))
        except (ValueError, TypeError):
            raise CtlError("targets", "%s: profile %s address %r is not IPv4" % (path, profile_id, address))
        if not isinstance(otp, bool):
            raise CtlError("targets", "%s: profile %s otp must be true or false" % (path, profile_id))
        profiles.append({"id": profile_id, "address": address, "otp": otp})
    ids = [profile["id"] for profile in profiles]
    if not ids:
        raise CtlError("targets", "%s: no profile" % path)
    if len(set(ids)) != len(ids):
        raise CtlError("targets", "%s: a profile is listed twice" % path)
    profiles.sort(key=lambda profile: profile["id"])
    return {"router_ip": router_ip, "transit": transit, "profiles": profiles}


def drop_privileges():
    """Section 3 of the design: the supplementary groups, then the gid, then
    the uid — in this order, each step needs the privilege the previous one
    still had. The readback refuses an identity that did not change."""
    setgroups([])
    setgid(NOBODY)
    setuid(NOBODY)
    if geteuid() != NOBODY or getegid() != NOBODY:
        raise CtlError("privileges", "euid/egid are %d/%d after the drop, needed %d/%d"
                       % (geteuid(), getegid(), NOBODY, NOBODY))


def proc_identity(path=PROC_STATUS_PATH):
    """``(uid, gid, cap_eff)`` of this process as the kernel reports it in
    ``/proc/self/status``: the effective uid/gid and ``CapEff``. Where the
    file does not exist (not Linux) the ids come from the process itself and
    ``cap_eff`` is None — the start line says so; the real readback is a
    probe of the stand."""
    uid, gid, cap_eff = geteuid(), getegid(), None
    try:
        with open(path, "r", encoding="ascii") as handle:
            text = handle.read()
    except OSError:
        return uid, gid, None
    for line in text.splitlines():
        fields = line.replace(":", "").split()
        try:
            if fields[:1] == ["Uid"] and len(fields) >= 3:
                uid = int(fields[2])
            elif fields[:1] == ["Gid"] and len(fields) >= 3:
                gid = int(fields[2])
            elif fields[:1] == ["CapEff"] and len(fields) >= 2:
                cap_eff = fields[1].lower()
        except ValueError:
            continue
    return uid, gid, cap_eff


def startup_line(identity, router_ip, count):
    """The start line of the log (read back by the stand probe S-M20-C4)."""
    uid, gid, cap_eff = identity
    return "uid=%d gid=%d cap_eff=%s listen=%s:%d profiles=%d" % (
        uid, gid, cap_eff or "unavailable", router_ip, CTL_PORT, count)


def check_identity(identity):
    """After the drop: uid/gid 65534 and, where the kernel reports them, no
    effective capability — the control process holds none by design."""
    uid, gid, cap_eff = identity
    if uid != NOBODY or gid != NOBODY:
        raise CtlError("privileges", "/proc/self/status reports uid/gid %d/%d, needed %d/%d"
                       % (uid, gid, NOBODY, NOBODY))
    if cap_eff is not None and cap_eff.strip("0"):
        raise CtlError("privileges", "CapEff is %s after the drop; the control process must hold no effective capability" % cap_eff)


# --------------------------------------------------------------------------
# The sidecars
# --------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx of a sidecar is an answer to pass on, never a place to go."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# No proxy from the environment: a proxy configured in a shell would see the
# one-time code (scenario: http_proxy of the operator's terminal).
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _describe(exc):
    reason = getattr(exc, "reason", None)
    if isinstance(reason, OSError):
        return reason.strerror or str(reason)
    return str(exc) or type(exc).__name__


def sidecar(address, method, path, body=None, timeout=STATUS_TIMEOUT, port=CTL_PORT):
    """``(status, body bytes, content type)`` of the supervisor's answer —
    every status is an answer, the decision belongs to the supervisor;
    ``Unreachable`` when the connection fails, is refused, is reset or no
    answer arrives within ``timeout`` seconds."""
    request = urllib.request.Request("http://%s:%d%s" % (address, port, path), data=body, method=method)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            return response.status, response.read(MAX_RESPONSE), response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        try:
            payload = exc.read(MAX_RESPONSE)
            content_type = exc.headers.get("Content-Type", "") if exc.headers else ""
        except (OSError, http.client.HTTPException) as inner:
            raise Unreachable(_describe(inner)) from inner
        return exc.code, payload, content_type
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        raise Unreachable(_describe(exc)) from exc


def extract_code(body):
    """The field ``code`` of a ``connect`` body — parsed exactly that far
    (RB-A2-01): a non-empty string of a JSON object, else None. Nothing else
    is judged here: a body this function cannot read is the supervisor's to
    refuse, and it is passed on unchanged."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    code = data.get("code")
    return code if isinstance(code, str) and code else None


def peer_allowed(address, transit):
    """The application half of the nft rule: the client's address lies in
    the transit subnet."""
    try:
        return ipaddress.ip_address(address) in transit
    except ValueError:
        return False


def _finish(element, log_state, **fields):
    """``otp_in_logs`` of the element = the router's flag OR the sidecar's."""
    sidecar_flag = fields.pop("otp_in_logs", False)
    element.update(fields)
    element["otp_in_logs"] = bool(log_state.otp_in_logs(element["id"]) or sidecar_flag)
    return element


TERM_SHAPE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


def _session_term(session):
    """The session term of the sidecar's status, passed on only in the proper
    shape (B-011): a dict with ``expires_at`` (``YYYY-MM-DDTHH:MM:SSZ``) and
    ``duration_s`` (an integer >= 0, not a bool). An absent field (an old
    sidecar) and a malformed one are ``None`` — the field is optional in both
    directions."""
    if not isinstance(session, dict):
        return None
    expires_at, duration_s = session.get("expires_at"), session.get("duration_s")
    if not isinstance(expires_at, str) or not TERM_SHAPE.match(expires_at) \
            or isinstance(duration_s, bool) or not isinstance(duration_s, int) or duration_s < 0:
        return None
    return {"expires_at": expires_at, "duration_s": duration_s}


def profile_status(profile, state, port=CTL_PORT, timeout=STATUS_TIMEOUT):
    """One element of the aggregate: the supervisor's status of the profile,
    or ``state: "unreachable"`` with the reason ``sidecar-unreachable`` and
    the detail of the failure (no answer within ``timeout`` s included)."""
    base = {"id": profile["id"], "otp": profile["otp"]}
    try:
        status, payload, _content_type = sidecar(profile["address"], "GET", PREFIX + "status", timeout=timeout, port=port)
    except Unreachable as exc:
        state.log("sidecar unreachable: profile=%s op=status %s" % (profile["id"], exc.detail))
        return _finish(base, state, state="unreachable", reason="sidecar-unreachable", detail=exc.detail)
    view, detail = None, None
    if status != 200:
        detail = "HTTP %d from the sidecar" % status
    else:
        try:
            view = json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            detail = "malformed status"
        if detail is None and (not isinstance(view, dict) or not isinstance(view.get("state"), str)):
            detail, view = "malformed status", None
    if detail is not None:
        state.log("status unavailable: profile=%s %s" % (profile["id"], detail))
        return _finish(base, state, state="unreachable", reason="sidecar-unreachable", detail=detail)
    return _finish(base, state,
                   state=view["state"], reason=view.get("reason"), canary=view.get("canary"), since=view.get("since"),
                   # The window of the manifest as the supervisor reports it
                   # (the client waits that long after a connect): passed on
                   # unchanged, the supervisor owns the number.
                   connect_timeout=view.get("connect_timeout"),
                   attempts=view.get("attempts"), driver=view.get("driver"),
                   session=_session_term(view.get("session")),
                   otp_in_logs=bool(view.get("otp_in_logs")))


def aggregate(targets, state, ctl_uid, port=CTL_PORT, timeout=STATUS_TIMEOUT):
    """``status`` of the router: every profile of the targets, in id order,
    each asked once — in parallel, so that the answer does not grow with the
    number of sidecars that are down."""
    profiles = targets["profiles"]
    if len(profiles) == 1:
        elements = [profile_status(profiles[0], state, port, timeout)]
    else:
        with ThreadPoolExecutor(max_workers=min(len(profiles), 8)) as pool:
            elements = list(pool.map(lambda profile: profile_status(profile, state, port, timeout), profiles))
    return {"protocol": PROTOCOL, "component": "router", "ctl_uid": ctl_uid, "profiles": elements}


def log_count(query):
    """``lines=N`` of the logs routes: 1..LOG_LINES, DEFAULT_LOG_LINES by
    default or for a value that is not a positive integer."""
    for pair in query.split("&"):
        name, _, value = pair.partition("=")
        if name == "lines":
            try:
                count = int(value)
            except ValueError:
                break
            return min(count, LOG_LINES) if count > 0 else DEFAULT_LOG_LINES
    return DEFAULT_LOG_LINES


# --------------------------------------------------------------------------
# The listener
# --------------------------------------------------------------------------

class CtlServer(ThreadingHTTPServer):
    """The listener of the control point: daemon threads (the standard
    class), and the targets and the state of the process for its handlers."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, targets, state, identity):
        self.targets = targets
        self.state = state
        self.identity = identity
        super().__init__(address, Handler)

    def server_bind(self):
        # HTTPServer.server_bind resolves the address back to a name (a
        # lookup through the router's own DNS path): the name is the address.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = port


def open_listener(targets, state, identity):
    """The listener, opened after the drop of privileges (design section 3)."""
    try:
        return CtlServer((targets["router_ip"], CTL_PORT), targets, state, identity)
    except OSError as exc:
        raise CtlError("listen", "cannot listen on %s:%d: %s" % (targets["router_ip"], CTL_PORT, exc.strerror or exc))


class Handler(BaseHTTPRequestHandler):
    """One request of the protocol; every answer closes the connection."""

    protocol_version = "HTTP/1.1"
    server_version = "g9svpn-ctl"
    sys_version = ""
    timeout = HANDLER_TIMEOUT

    def log_message(self, format, *args):  # noqa: A002 — the name is the stdlib's
        # Whitespace collapsed: a request line carries what the client sent.
        self.server.state.log("http: " + " ".join((format % args).split()))

    def log_request(self, code="-", size="-"):
        self.log_message('"%s" %s %s from=%s', self.requestline, code, size, self.client_address[0])

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

    def do_PUT(self):
        self.handle_request("PUT")

    def do_DELETE(self):
        self.handle_request("DELETE")

    def do_PATCH(self):
        self.handle_request("PATCH")

    def do_HEAD(self):
        self.handle_request("HEAD")

    def do_OPTIONS(self):
        self.handle_request("OPTIONS")

    def handle_request(self, method):
        try:
            self.route(method)
        except (OSError, http.client.HTTPException) as exc:
            # The client went away or timed out: nothing is left to answer.
            self.close_connection = True
            try:
                self.server.state.log("client: %s: %s" % (type(exc).__name__, exc))
            except OSError:
                pass
        except Exception as exc:  # never a silent failure of a handler
            self.close_connection = True
            try:
                self.server.state.log("internal error: %s: %s" % (type(exc).__name__, exc))
                self.reply_json(500, error_body("internal", "internal error"))
            except OSError:
                pass

    def route(self, method):
        targets, state = self.server.targets, self.server.state
        client = self.client_address[0]
        if not peer_allowed(client, targets["transit"]):
            state.log("refused: client %s is outside the transit subnet %s" % (client, targets["transit"]))
            self.reply_json(403, error_body("client-not-allowed", "the client address is outside the transit subnet"))
            return
        path, _, query = self.path.partition("?")
        version, _, rest = path[len("/g9s/vpn/"):].partition("/") if path.startswith("/g9s/vpn/") else ("", "", "")
        segments = [segment for segment in rest.split("/") if segment]
        if version != "v1":
            code = "unknown-path" if not version else "unknown-version"
            self.reply_json(404, error_body(code, "the protocol g9s-vpn control v1 has no route %s %s" % (method, path)))
            return
        count = log_count(query)
        if method == "GET" and segments == ["status"]:
            self.reply_json(200, aggregate(targets, state, self.server.identity[0]))
            return
        if method == "GET" and segments == ["logs"]:
            self.reply_json(200, {"protocol": PROTOCOL, "lines": state.lines(count)})
            return
        if len(segments) >= 2 and segments[0] == "profiles":
            profile = self.profile(segments[1])
            if profile is None:
                return
            tail = segments[2:]
            if method == "GET" and not tail:
                self.reply_json(200, dict(profile_status(profile, state), protocol=PROTOCOL))
                return
            if method == "POST" and tail == ["connect"]:
                self.forward_connect(profile)
                return
            if method == "POST" and tail == ["stop"]:
                self.forward(profile, "stop", b"")
                return
            if method == "GET" and tail == ["logs"]:
                self.forward_logs(profile, count)
                return
        self.reply_json(404, error_body("unknown-path", "the protocol has no route %s %s" % (method, path)))

    def profile(self, profile_id):
        """The profile of the targets, or None after ``404 unknown-profile``."""
        found = [profile for profile in self.server.targets["profiles"] if profile["id"] == profile_id]
        if not found:
            self.reply_json(404, error_body("unknown-profile", "no profile %s in this set" % profile_id))
            return None
        return found[0]

    def read_body(self):
        """``(body or None, failure or None)``: the body by Content-Length,
        at most MAX_BODY bytes; ``failure`` is ``(status, code, message)``
        for a body the protocol does not carry."""
        if self.headers.get("Transfer-Encoding"):
            return None, (400, "bad-request", "a body comes with Content-Length, not Transfer-Encoding")
        length_text = self.headers.get("Content-Length")
        if length_text is None:
            return b"", None
        try:
            length = int(length_text)
        except ValueError:
            return None, (400, "bad-request", "Content-Length is not an integer")
        if length < 0:
            return None, (400, "bad-request", "Content-Length is negative")
        if length > MAX_BODY:
            self.drain(length)
            return None, (413, "payload-too-large", "the body exceeds %d bytes" % MAX_BODY)
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            return None, (400, "bad-request", "the body ended before Content-Length bytes")
        return body, None

    def drain(self, length):
        """Read and discard up to MAX_DRAIN bytes of an oversize body, so
        that the refusal is not cut off by the close (a close with unread
        data resets the connection on the client's side); the rest is left
        unread, and a failure here changes nothing — the refusal is sent."""
        remaining = min(length, MAX_DRAIN)
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 8192))
                if not chunk:
                    return
                remaining -= len(chunk)
        except (OSError, http.client.HTTPException):
            return

    def forward_connect(self, profile):
        body, failure = self.read_body()
        if failure is not None:
            self.reply_error(*failure)
            return
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            self.reply_error(400, "bad-request", "Content-Type must be application/json")
            return
        self.forward(profile, "connect", body, code=extract_code(body))

    def forward(self, profile, operation, body, code=None):
        """A command to the supervisor of the profile: its status and body
        are passed on as they are (the decision is the supervisor's), 502
        when the sidecar does not answer. The body is never logged; a
        ``connect`` the supervisor accepted (202) makes ``code`` the
        redaction context of the profile."""
        state = self.server.state
        try:
            status, payload, content_type = sidecar(profile["address"], "POST", PREFIX + operation, body,
                                                    timeout=COMMAND_TIMEOUT)
        except Unreachable as exc:
            state.log("sidecar unreachable: profile=%s op=%s %s" % (profile["id"], operation, exc.detail))
            self.reply_json(502, error_body("sidecar-unreachable",
                                            "the sidecar of profile %s does not answer: %s" % (profile["id"], exc.detail)))
            return
        if operation == "connect":
            if status == 202 and code is not None:
                state.set_context(profile["id"], code)
                state.log("attempt accepted: profile=%s (redaction context replaced)" % profile["id"])
            else:
                state.log("connect not accepted: profile=%s HTTP %d (the redaction context is kept)" % (profile["id"], status))
        else:
            state.log("%s: profile=%s HTTP %d" % (operation, profile["id"], status))
        self.reply_raw(status, payload, content_type)

    def forward_logs(self, profile, count):
        """The supervisor's log of the profile (edited there) for ``logs``;
        anything but its 200 is 502 sidecar-unreachable."""
        state = self.server.state
        payload, content_type, detail = b"", "application/json", None
        try:
            status, payload, content_type = sidecar(profile["address"], "GET", PREFIX + "logs?lines=%d" % count,
                                                    timeout=COMMAND_TIMEOUT)
        except Unreachable as exc:
            detail = exc.detail
        else:
            if status != 200:
                detail = "HTTP %d from the sidecar" % status
        if detail is not None:
            state.log("logs unavailable: profile=%s %s" % (profile["id"], detail))
            self.reply_json(502, error_body("sidecar-unreachable",
                                            "the log of profile %s is not available: %s" % (profile["id"], detail)))
            return
        self.reply_raw(200, payload, content_type)

    def reply_error(self, status, code, message):
        self.reply_json(status, error_body(code, message))

    def reply_json(self, status, document):
        self.reply_raw(status, json.dumps(document).encode("utf-8"), "application/json")

    def reply_raw(self, status, payload, content_type):
        """The answer with ``Connection: close``: one request per connection."""
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type or "application/json")
        self.send_header("Content-Length", str(len(payload or b"")))
        self.send_header("Connection", "close")
        self.end_headers()
        # HEAD gets the headers of the answer (Content-Length included) and no
        # body, as HTTP/1.1 requires. The protocol has no HEAD route — it ends
        # in the one 404 like every unknown verb — but a strict client would
        # wait there for a body that must not come (found by the code review,
        # 2026-12-17).
        if payload and self.command != "HEAD":
            self.wfile.write(payload)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main():
    """The process: one input read as root, the drop of privileges, the
    readback, the listener; then the requests until a signal ends it."""
    try:
        devnull = os.open(os.devnull, os.O_RDONLY)
        os.dup2(devnull, 0)
        os.dup2(2, 1)
        os.close(devnull)
    except OSError as exc:
        emit("start: stdin/stdout cannot be redirected: %s" % (exc.strerror or exc))
    try:
        targets = load_targets(TARGETS_PATH)  # the root stage: the only read
        drop_privileges()
        identity = proc_identity(PROC_STATUS_PATH)
        check_identity(identity)
        state = State([profile["id"] for profile in targets["profiles"]])
        server = open_listener(targets, state, identity)
    except CtlError as exc:
        emit("FATAL %s: %s" % (exc.name, exc.detail))
        return 1
    except OSError as exc:
        emit("FATAL start: %s: %s" % (type(exc).__name__, exc.strerror or exc))
        return 1
    state.log(startup_line(identity, targets["router_ip"], len(targets["profiles"])))
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
