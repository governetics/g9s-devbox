"""G — the VPN control client g9s-vpn and its configuration in the devbox image.

Probes of the package G of stage A-2 (design 61-control-plane.md sections 2.3,
4, 6, 7; 65-tests-and-stand-a2.md section 4):

* static pins on the shipped file image/vpn-client/g9s-vpn: the one-time code
  is read from the terminal only (input(), never getpass, never argv beyond
  the command shape, never the environment or a file), the network path has
  no proxy and follows no redirect, the timeouts and the exit codes are the
  protocol's, the code is held in a bytearray and zeroed in finally after
  the self-scan;
* the verdict table on a double of the router's control point (a local
  http.server of the standard library): every outcome of section 2.3 and
  the five outcomes of the poll, 429/409/503, the transient unreachability,
  otp_in_logs of the router and of the sidecar, the window expiry, the
  non-terminal stdin, the empty input, the installation without VPN;
* the self-scan: a positive control (a line of output carrying the code is
  OTP_IN_LOGS) with the mutations "control off" and "wiped before the scan"
  — each must turn red;
* the materialization of /etc/g9s-devbox/vpn.conf inside route_barrier of
  image/entrypoint.sh, executed by bash over doubles (mkdir/chown/chmod/
  stat/mv) — the strict IPv4 form, the fail-closed directory handling, the
  atomic write, the standalone path that writes nothing;
* the entrypoint without its barrier blocks is byte-identical to the base
  revision (the replica of the neighbour's pin K keeps too).

Every client run executes a COPY of the shipped file in which only the fixed
addresses are rewritten for the double (configuration path, control port)
and the pace constants are shortened (poll interval, window margin, stop
window); the shipped values are pinned statically. Mutation self-tests print
the number executed and the number rejected.
"""

import ast
import datetime
import http.server
import json
import os
import pty
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import zoneinfo

from _harness import (FIXTURES, PYTHON, REPO_ROOT, Harness, mutated_file, read, temp_dir, write_text)

CLIENT = os.path.join(REPO_ROOT, "image", "vpn-client", "g9s-vpn")
ENTRYPOINT = os.path.join(REPO_ROOT, "image", "entrypoint.sh")
DOCKERFILE = os.path.join(REPO_ROOT, "image", "Dockerfile")
MANIFEST = os.path.join(REPO_ROOT, "image", "vpn", "vpnlib", "manifest.py")
FIX_BIN = os.path.join(FIXTURES, "g", "bin")
BASE_COMMIT = "b801f63"
BASH = shutil.which("bash")

# Synthetic one-time code of the probes (never a real one).
CODE = "482913"


def ends_with(text, expected):
    """The verdict is the last line written; the visible prompt has no
    newline of its own, so the verdict may follow it on the same line."""
    return text.rstrip("\n").rpartition("\n")[2].endswith(expected)


TERM_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def term_at(minutes):
    """An ISO UTC moment ``minutes`` from now, pinned to second 30 so the
    minute of the leftover is stable across the few seconds of a run."""
    moment = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)
    return moment.replace(second=30, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def expected_term(expires, tz=None, tail="", now=None):
    """The operator text the client owes for ``expires`` (B-011), computed
    here from the spec, independently of the client's code: the moment in
    the zone (``tz``, else the local zone of this process), the explicit
    offset label, the leftover at ``now``, no year."""
    moment = datetime.datetime.fromisoformat(expires.replace("Z", "+00:00"))
    moment = moment.astimezone(zoneinfo.ZoneInfo(tz) if tz else None)
    left = max(0, int(moment.timestamp() - (time.time() if now is None else now)))
    if left >= 100 * 3600:
        rest = "> 99 h"
    elif left >= 3600:
        rest = "%d h %d min" % (left // 3600, (left % 3600) // 60)
    else:
        rest = "%d min" % (left // 60)
    label = moment.strftime("%z")
    label = "UTC" if label in ("", "+0000", "-0000") else label[:3] + ":" + label[3:]
    return "ends %d %s %02d:%02d %s (%s%s)" % (moment.day, TERM_MONTHS[moment.month - 1],
                                               moment.hour, moment.minute, label, rest, tail)


def expected_term_any(expires, tz=None, tail=""):
    """The possible texts the client could have printed for ``expires``: the
    leftover of the client ran seconds before this expectation computed its
    own, and the minute floor may have crossed a boundary in between — the
    client's text is one of the leftovers of the last few seconds."""
    return tuple(expected_term(expires, tz=tz, tail=tail, now=time.time() + offset) for offset in (0.0, 2.0, 4.0))

# ---------------------------------------------------------------------------
# The router double
# ---------------------------------------------------------------------------


class RouterDouble(object):
    """A scripted control point of the router: per profile a sequence of
    states (each GET pops the first one; the last one repeats), the answers
    of POST connect/stop, the logs, and two failure modes — silent (the
    router is down: the connection closes without an answer) and redirect
    (every answer is a 302 to another address). Every request is recorded."""

    def __init__(self):
        self.profiles = {}
        self.connect_answer = (202, {"protocol": 1, "accepted": True, "state": "connecting"})
        self.stop_answer = (202, {"protocol": 1, "accepted": True, "state": "awaiting-otp"})
        self.logs = {"router": ["router-ctl: uid=65534 listen=100.100.0.2:9900 profiles=1"],
                     "corp2": ["supervisor: corp2 awaiting-otp", "[redacted: one-time code detected in the output]"]}
        self.silent = False
        self.redirect_to = None
        self.requests = []
        self.lock = threading.Lock()
        double = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def handle_one_request(self):
                if double.silent:
                    self.close_connection = True
                    return
                return http.server.BaseHTTPRequestHandler.handle_one_request(self)

            def _send(self, status, obj):
                body = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_body(self):
                length = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(length).decode("utf-8") if length else ""

            def _record(self, body=""):
                with double.lock:
                    double.requests.append((self.command, self.path, body, self.headers.get("Content-Type")))

            def _answer(self):
                body = self._read_body()
                self._record(body)
                if double.redirect_to is not None:
                    self.send_response(302)
                    self.send_header("Location", double.redirect_to + self.path)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                path = self.path.split("?", 1)[0]
                query = self.path.partition("?")[2]
                if not path.startswith("/g9s/vpn/v1/"):
                    return self._send(404, {"error": {"code": "not-found", "message": "unknown path"}})
                rest = path[len("/g9s/vpn/v1/"):]
                if rest == "logs" and self.command == "GET":
                    return self._send(200, {"protocol": 1, "lines": double.logs["router"]})
                if rest == "status" and self.command == "GET":
                    return self._send(200, {"protocol": 1, "component": "router", "ctl_uid": 65534,
                                            "profiles": [double.profile_object(pid) for pid in sorted(double.profiles)]})
                match = re.match(r"^profiles/([a-z0-9-]+)(/connect|/stop|/logs)?$", rest)
                if not match:
                    return self._send(404, {"error": {"code": "not-found", "message": "unknown path"}})
                pid, action = match.group(1), match.group(2)
                if pid not in double.profiles:
                    return self._send(404, {"error": {"code": "unknown-profile", "message": "no such profile"}})
                if action is None and self.command == "GET":
                    return self._send(200, double.profile_object(pid))
                if action == "/logs" and self.command == "GET":
                    answer = double.profiles[pid].get("logs_answer")
                    if answer is not None:
                        return self._send(*answer)
                    return self._send(200, {"protocol": 1, "lines": double.logs.get(pid, ["supervisor: %s" % pid])})
                if action == "/connect" and self.command == "POST":
                    spec = double.profiles[pid]
                    answer = spec.get("connect_answer", double.connect_answer)
                    self._send(*answer)
                    if spec.get("silent_after_post"):
                        double.silent = True
                    return
                if action == "/stop" and self.command == "POST":
                    return self._send(*double.stop_answer)
                return self._send(404, {"error": {"code": "not-found", "message": "unknown path"}})

            do_GET = _answer
            do_POST = _answer

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def profile_object(self, pid):
        """The status of one profile at this moment: the next state of the
        sequence (a string, or a dict of overrides), the rest from the spec."""
        spec = self.profiles[pid]
        states = spec.get("states", ["awaiting-otp"])
        step = states.pop(0) if len(states) > 1 else states[0]
        overrides = dict(step) if isinstance(step, dict) else {"state": step}
        state = overrides.get("state", "awaiting-otp")
        obj = {"protocol": 1, "component": "router", "id": pid, "state": state,
               "reason": spec.get("reason"), "detail": spec.get("detail"), "otp": spec.get("otp", True),
               "connect_timeout": spec.get("connect_timeout", 1),
               "canary": {"ok": spec.get("canary") if state == "up" else None},
               "since": spec.get("since", "2020-01-01T00:00:00Z"),
               "attempts": {"window_s": 60, "limit": 3, "used": 0, "next_allowed_in": 0},
               "driver": {"running": state == "up", "pid": None},
               "otp_in_logs": spec.get("otp_in_logs", False), "session": spec.get("session")}
        since = obj["since"]
        if since == "NOW":
            obj["since"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        obj.update(overrides)
        obj.update(spec.get("extra", {}))
        return obj

    def reset(self, profiles):
        self.profiles = profiles
        self.silent = False
        self.redirect_to = None
        self.requests = []

    def posts(self, action="/connect"):
        return [r for r in self.requests if r[0] == "POST" and r[1].endswith(action)]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


# ---------------------------------------------------------------------------
# Running the client: a copy with the fixed addresses pointed at the double
# ---------------------------------------------------------------------------

COPY_REPLACEMENTS = [
    ("POLL_INTERVAL = 2.0", "POLL_INTERVAL = 0.2"),
    ("WINDOW_MARGIN = 15", "WINDOW_MARGIN = 2"),
    ("STOP_WINDOW = 30.0", "STOP_WINDOW = 2.0"),
]


def client_copy(directory, port, extra=None):
    """A copy of the shipped client for the probes: the configuration path
    and the control port point at the double, the pace constants are
    shortened; ``extra`` is a {old: new} of further replacements (mutations
    change one line each)."""
    text = read(CLIENT)
    replacements = dict(COPY_REPLACEMENTS)
    replacements['CONF_PATH = "/etc/g9s-devbox/vpn.conf"'] = "CONF_PATH = %r" % os.path.join(directory, "vpn.conf")
    replacements["CTL_PORT = 9900"] = "CTL_PORT = %d" % port
    replacements.update(extra or {})
    for old, new in replacements.items():
        if old not in text:
            raise ValueError("copy anchor not found in the client: %r" % old)
        text = text.replace(old, new, 1)
    path = os.path.join(directory, "g9s-vpn")
    write_text(path, text)
    os.chmod(path, 0o755)
    return path


def write_conf(directory, port, text=None):
    if text is None:
        text = "G9S_VPN_ROUTER_IP=127.0.0.1\nG9S_VPN_CTL_PORT=%d\n" % port
    write_text(os.path.join(directory, "vpn.conf"), text)


def clean_env(extra=None):
    """The environment without any proxy variable, plus ``extra``."""
    env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
    env.update(extra or {})
    return env


def run_client(copy, args, tty_input=None, env_extra=None, timeout=60):
    """(rc, stdout, stderr, tty echo) of one client call. ``tty_input`` (bytes)
    is typed on a pseudo-terminal that is the client's stdin; the echo of the
    terminal is read concurrently (it proves the input was VISIBLE)."""
    env = clean_env(env_extra)
    if isinstance(tty_input, str):
        tty_input = tty_input.encode("utf-8")
    if tty_input is None:
        proc = subprocess.run([PYTHON, copy] + args, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=timeout, env=env)
        return proc.returncode, proc.stdout, proc.stderr, b""
    master, slave = pty.openpty()
    echo = bytearray()

    def reader():
        try:
            while True:
                chunk = os.read(master, 4096)
                if not chunk:
                    break
                echo.extend(chunk)
        except OSError:
            pass

    try:
        proc = subprocess.Popen([PYTHON, copy] + args, stdin=slave, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env)
        os.close(slave)
        os.write(master, tty_input)
        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        out, err = proc.communicate(timeout=timeout)
        thread.join(timeout=2)
        return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), bytes(echo)
    finally:
        os.close(master)


# ---------------------------------------------------------------------------
# Static pins on the shipped client
# ---------------------------------------------------------------------------

STDLIB_IMPORTS = {"datetime", "http", "ipaddress", "json", "os", "re", "signal", "stat", "sys", "time", "urllib"}


def test_pins(h):
    text = read(CLIENT)
    lines = text.split("\n")
    h.equal("pin-client-mode-0755", oct(os.stat(CLIENT).st_mode & 0o777)[2:], "755")
    h.equal("pin-client-shebang-isolated", lines[0], "#!/usr/bin/python3 -I")
    h.equal("pin-client-ctl-port", re.findall(r"^CTL_PORT = (\d+)$", text, re.M), ["9900"])
    manifest = read(MANIFEST)
    h.check("pin-client-ctl-port-equals-manifest", re.findall(r"^CONTROL_PORT = (\d+)$", manifest, re.M) == ["9900"],
            "vpnlib.manifest.CONTROL_PORT is not 9900 (the authoritative three-way pin belongs to the images package)")
    h.equal("pin-client-conf-path", re.findall(r'^CONF_PATH = "([^"]+)"$', text, re.M), ["/etc/g9s-devbox/vpn.conf"])
    imported = set()
    for root in re.findall(r"^(?:import|from) ([a-z][a-z0-9_.]*)", text, re.M):
        imported.add(root.split(".")[0])
    h.check("pin-client-stdlib-only", imported <= STDLIB_IMPORTS, "imports outside the standard library: %s"
            % sorted(imported - STDLIB_IMPORTS))
    # What the CODE does (the syntax tree, not the prose): names it touches,
    # the modes of its open() calls.
    tree = ast.parse(text)
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} | \
        {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    write_modes = [node.args[1].value for node in ast.walk(tree) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Name) and node.func.id == "open" and len(node.args) > 1
                   and isinstance(node.args[1], ast.Constant) and node.args[1].value not in ("r", "rb")]
    for needle in ("CONNECT_TIMEOUT = 3.0", "READ_TIMEOUT = 6.0", "CONNECT_CALL_TIMEOUT = 8.0", "LOGS_TIMEOUT = 10.0",
                   "POLL_INTERVAL = 2.0", "WINDOW_MARGIN = 15", "MAX_LOG_LINES = 500",
                   'EXIT = {"CONNECTED": 0, "ERROR": 1, "NOT_READY": 2, "OTP_IN_LOGS": 3, "NOT_RUNNING": 4}',
                   "EXIT_NO_VPN = 5", "g9s-vpn: VPN is not enabled in this installation",
                   "ProxyHandler({})", "PREFIX = \"/g9s/vpn/v1\""):
        h.check("pin-client-has-" + needle[:48].replace(" ", "-"), needle in text, needle)
    # The code: terminal only, visible, never argv / environment / files.
    h.check("pin-client-visible-input", "getpass" not in text and 'input("OTP for %s: " % profile)' in text,
            "the code is not read with a visible input()")
    h.check("pin-client-argv-shape", all(int(index) <= 1 for index in re.findall(r"sys\.argv\[(\d+)\]", text))
            and 'if command == "connect" and len(args) == 2:' in text,
            "the client reads sys.argv beyond the command shape for connect")
    # An attempt already running is followed without asking a code: the
    # branch precedes the terminal check and the POST (RB-A2-03 step 4).
    branch = text.find('    if state == "connecting":  # the attempt already runs (detach/reattach)')
    terminal = text.find("    if not sys.stdin.isatty():")
    h.check("pin-client-connecting-follows-without-prompt",
            0 < branch < terminal and "_follow(router_ip, profile, code, report, current, state, reason, time.time(), True)" in text,
            "a running attempt is not followed before the terminal check")
    h.check("pin-client-no-environment", not (names & {"environ", "getenv"}), "the client reads the environment")
    h.check("pin-client-writes-no-file", not write_modes and not (imported & {"shutil", "tempfile", "subprocess"})
            and not (names & {"remove", "unlink", "rename", "mkdir", "makedirs"}), "the client writes files")
    # The code lives in a bytearray until the verdict and is zeroed in the
    # finally of cmd_connect — textually after the self-scan (report.finish).
    wipe = text.find("            code[index] = 0")
    scan = text.find("self.leaked(code, text)")
    block = text[text.find("def cmd_connect("):text.find("def _connect(")]
    h.check("pin-client-code-bytearray", "code = bytearray()" in block and "code[:] = raw.strip().encode(\"utf-8\")" in text,
            "the code is not held in a bytearray")
    h.check("pin-client-wipe-in-finally-after-scan",
            -1 < scan < wipe and re.search(r"finally:\n(?:.*\n)*?        for index in range\(len\(code\)\):\n            code\[index\] = 0\n", block),
            "the wipe is not in the finally of cmd_connect after the self-scan")
    # No redirect following: the handler answers None to redirect_request.
    handler = text[text.find("class _NoRedirect"):text.find("def _opener")]
    h.check("pin-client-no-redirect", "def redirect_request(" in handler and "return None" in handler,
            "redirect_request does not refuse")
    try:
        compile(text, CLIENT, "exec")
        h.ok("py39-syntax-g9s-vpn (compiled by %s)" % sys.version.split()[0])
    except SyntaxError as exc:
        h.fail("py39-syntax-g9s-vpn", str(exc))
    # Mutations of the pins.
    tmp = temp_dir()
    try:
        with mutated_file(CLIENT, "        return None\n", "        return newurl\n", tmp) as copy:
            handler = read(copy)[read(copy).find("class _NoRedirect"):read(copy).find("def _opener")]
            h.mutation("pin-no-redirect", lambda: not ("return None" in handler))
        with mutated_file(CLIENT, "if command == \"connect\" and len(args) == 2:",
                          "if command == \"connect\" and len(args) >= 2:", tmp) as copy:
            source = read(copy)
            h.mutation("pin-argv-shape", lambda: 'if command == "connect" and len(args) == 2:' not in source)
        with mutated_file(CLIENT, 'input("OTP for %s: " % profile)', 'getpass("OTP for %s: " % profile)', tmp) as copy:
            source = read(copy)
            h.mutation("pin-visible-input", lambda: "getpass" in source)
        with mutated_file(CLIENT, "            code[index] = 0", "            pass", tmp) as copy:
            source = read(copy)
            block = source[source.find("def cmd_connect("):source.find("def _connect(")]
            h.mutation("pin-wipe", lambda: not re.search(r"code\[index\] = 0", block))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# The verdict table on the double (design section 2.3, RB-A2-01)
# ---------------------------------------------------------------------------


def closed_port():
    """A TCP port nobody listens on (bound, then released)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def connect(h, double, tmp, name, spec, expect_line, expect_rc, tty=CODE + "\n", env=None, args=None,
            posts=1, profile="corp2", extra_copy=None, redirect_to=None):
    """One connect scenario: the double serves one profile with ``spec``; a
    fresh client copy runs; the verdict line, the exit code, the number of
    POSTs and the absence of the code in the client's output are checked."""
    double.reset({profile: dict(spec)} if spec is not None else {})
    double.redirect_to = redirect_to
    directory = os.path.join(tmp, "case-" + name)
    os.mkdir(directory)
    write_conf(directory, double.port)
    copy = client_copy(directory, double.port, extra_copy)
    rc, out, err, echo = run_client(copy, ["connect", profile] + (args or []), tty_input=tty, env_extra=env)
    h.check("connect-" + name, rc == expect_rc and ends_with(out, expect_line),
            "rc=%s out=%r err=%r" % (rc, out, err))
    h.equal("connect-" + name + "-posts", len(double.posts()), posts)
    h.check("connect-" + name + "-code-not-in-output", CODE not in out + err, "the code appeared in the client's output")
    return rc, out, err, echo


def test_verdicts(h, tmp):
    double = RouterDouble()
    other = RouterDouble()
    try:
        # --- step 1: the state of the profile before anything is asked ------
        dead = closed_port()
        directory = os.path.join(tmp, "case-router-down")
        os.mkdir(directory)
        write_conf(directory, dead)
        copy = client_copy(directory, dead)
        rc, out, err, _echo = run_client(copy, ["connect", "corp2"])
        h.check("connect-router-unreachable", rc == 1 and out == "ERROR router-unreachable\n"
                and HINT_ROUTER in err, "rc=%s out=%r err=%r" % (rc, out, err))
        h.check("connect-router-unreachable-hint", "g9s-vpn is unavailable until the router is up" in err, err)
        double.reset({"corp2": {}})
        directory = os.path.join(tmp, "case-router-silent")
        os.mkdir(directory)
        write_conf(directory, double.port)
        copy = client_copy(directory, double.port)
        double.silent = True
        rc, out, err, _echo = run_client(copy, ["connect", "corp2"])
        h.check("connect-router-silent", rc == 1 and out == "ERROR router-unreachable\n", "rc=%s out=%r" % (rc, out))
        connect(h, double, tmp, "unknown-profile", None, "ERROR unknown-profile", 1, profile="nope", posts=0)
        connect(h, double, tmp, "sidecar-unreachable-before",
                {"states": ["unreachable"], "detail": "connection refused"},
                "NOT_RUNNING sidecar-unreachable", 4, posts=0)
        connect(h, double, tmp, "init-failed", {"states": ["init-failed"], "reason": "manifest-set"},
                "ERROR init-failed manifest-set", 1, posts=0)
        # --- step 2: already up, or not an OTP profile -----------------------
        rc, out, err, _echo = connect(h, double, tmp, "already-up", {"states": ["up"], "canary": True},
                                      "CONNECTED", 0, tty=None, posts=0)
        h.check("connect-already-up-no-prompt", "OTP for" not in out, out)
        # An attempt already runs (detach/reattach, RB-A2-03 step 4): it is
        # followed by polling — no terminal is asked, no second code, no POST.
        rc, out, err, _echo = connect(h, double, tmp, "already-connecting",
                                      {"states": ["connecting", "connecting", {"state": "up"}], "canary": True},
                                      "CONNECTED", 0, tty=None, posts=0)
        h.check("connect-already-connecting-no-prompt", "OTP for" not in out
                and "already in progress; following it (no code is asked)" in out, out)
        h.check("connect-already-connecting-only-gets",
                [method for (method, _p, _b, _c) in double.requests] == ["GET", "GET", "GET"], repr(double.requests))
        connect(h, double, tmp, "already-connecting-ends-not-ready",
                {"states": ["connecting", {"state": "awaiting-otp", "reason": "connect-timeout"}]},
                "NOT_READY connect-timeout", 2, tty=None, posts=0)
        connect(h, double, tmp, "not-otp", {"states": ["awaiting-otp"], "otp": False}, "ERROR not-an-otp-profile", 1, posts=0)
        # --- steps 3-4: the terminal and the visible input --------------------
        rc, out, err, _echo = connect(h, double, tmp, "no-terminal", {}, "ERROR interactive-terminal-required", 1,
                                      tty=None, posts=0)
        h.check("connect-no-terminal-hint", "never an argument, a variable or a pipe" in err, err)
        connect(h, double, tmp, "empty-input", {}, "NOT_READY otp-required", 2, tty="\n", posts=0)
        connect(h, double, tmp, "blank-input", {}, "NOT_READY otp-required", 2, tty="   \n", posts=0)
        # --- step 5-6: the accepted attempt -----------------------------------
        rc, out, err, echo = connect(h, double, tmp, "accepted-up",
                                     {"states": ["awaiting-otp", "connecting", {"state": "up"}], "canary": True},
                                     "CONNECTED", 0)
        h.equal("connect-accepted-post-body", [json.loads(body) for (_m, _p, body, _c) in double.posts()], [{"code": CODE}])
        h.equal("connect-accepted-post-content-type", [content for (_m, _p, _b, content) in double.posts()],
                ["application/json"])
        h.check("connect-accepted-path", [path for (_m, path, _b, _c) in double.posts()] == ["/g9s/vpn/v1/profiles/corp2/connect"],
                repr(double.requests))
        h.check("connect-accepted-prompt-on-stdout", "OTP for corp2: " in out, out)
        h.check("connect-accepted-visible-echo", CODE.encode() in echo, "the terminal did not echo the typed code (input not visible): %r" % echo)
        h.check("connect-accepted-poll-seen", "code accepted; following the attempt" in out, out)
        # B-011: the term of the session is printed through the accumulator
        # before the CONNECTED verdict; without a term there is no line.
        term_c = {"expires_at": term_at(990), "duration_s": 59400}
        lines_c = ["g9s-vpn: session of profile corp2 %s" % text for text in expected_term_any(term_c["expires_at"], tail=" left")]
        rc, out, err, _echo = connect(h, double, tmp, "accepted-up-session",
                                      {"states": ["awaiting-otp", "connecting", {"state": "up"}], "canary": True,
                                       "session": term_c}, "CONNECTED", 0)
        h.check("connect-session-line-before-the-verdict",
                any(line in out and out.index(line) < out.rindex("CONNECTED") for line in lines_c), out)
        rc, out, err, _echo = connect(h, double, tmp, "already-up-session",
                                      {"states": ["up"], "canary": True, "session": term_c}, "CONNECTED", 0, tty=None, posts=0)
        h.check("connect-already-up-session-line", any(line in out for line in lines_c), out)
        rc, out, err, _echo = connect(h, double, tmp, "already-up-no-session", {"states": ["up"], "canary": True},
                                      "CONNECTED", 0, tty=None, posts=0)
        h.check("connect-no-session-no-line", "session of profile" not in out, out)
        # The self-scan acts on the new text: a code that is a substring of
        # the term ("16" of "16 h 30 min") is the OTP_IN_LOGS incident; a
        # realistic six-digit code on the same term connects.
        double.reset({"corp2": {"states": ["awaiting-otp", "connecting", {"state": "up"}], "canary": True,
                                "session": term_c}})
        directory = os.path.join(tmp, "session-scan")
        os.mkdir(directory)
        write_conf(directory, double.port)
        copy = client_copy(directory, double.port)
        rc, out, err, _echo = run_client(copy, ["connect", "corp2"], tty_input="16\n")
        h.check("connect-session-code-substring-is-otp-in-logs", rc == 3 and ends_with(out, "OTP_IN_LOGS"),
                "rc=%s out=%r" % (rc, out))
        rc, out, err, _echo = run_client(copy, ["connect", "corp2"], tty_input=(CODE + "\n").encode())
        h.check("connect-session-realistic-code-connects", rc == 0 and ends_with(out, "CONNECTED") and CODE not in out + err,
                "rc=%s out=%r" % (rc, out))
        # An absurd moment: the verdict stands, no traceback; the term line is
        # either absent (a build where the moment conversion raises) or the
        # "> 99 h left" one, printed before CONNECTED exactly once.
        rc, out, err, _echo = connect(h, double, tmp, "already-up-absurd-session",
                                      {"states": ["up"], "canary": True,
                                       "session": {"expires_at": "9999-12-31T23:59:59Z", "duration_s": 59400}},
                                      "CONNECTED", 0, tty=None, posts=0)
        absurd_left = re.compile(r"g9s-vpn: session of profile corp2 ends \d{1,2} [A-Z][a-z]{2} \d\d:\d\d (?:UTC|[+-]\d\d:\d\d) \(> 99 h left\)")
        absurd_matches = absurd_left.findall(out)
        # Every printed term line must be the proper one: a line of a distorted form
        # would not match the pattern and must not pass as "no line" (review W17).
        h.check("connect-absurd-session-no-traceback",
                rc == 0 and ends_with(out, "CONNECTED") and "Traceback" not in out + err
                and out.count("session of profile") == len(absurd_matches) and re.findall(r"\d{3,}", out) == []
                and (not absurd_matches or (len(absurd_matches) == 1
                                            and out.index(absurd_matches[0]) < out.rindex("CONNECTED"))), (out, err))
        # 429, 502, 400 from the POST
        rc, out, err, _echo = connect(h, double, tmp, "rate-limited",
                                      {"connect_answer": (429, {"error": {"code": "rate-limited", "message": "too many attempts",
                                                                          "retry_after": 7}})},
                                      "ERROR rate-limited", 1)
        h.check("connect-rate-limited-retry-after", "retry after 7 s" in err, err)
        connect(h, double, tmp, "post-502", {"connect_answer": (502, {"error": {"code": "sidecar-unreachable",
                                                                                "message": "connection refused"}})},
                "NOT_RUNNING sidecar-unreachable", 4)
        connect(h, double, tmp, "code-invalid", {"connect_answer": (400, {"error": {"code": "code-invalid",
                                                                                   "message": "longer than 64 characters"}})},
                "ERROR code-invalid", 1)
        # 409 / 503: the attempt already runs or is queued — no second code is used
        rc, out, err, _echo = connect(h, double, tmp, "attempt-in-progress",
                                      {"states": ["awaiting-otp", "connecting", {"state": "up"}],
                                       "connect_answer": (409, {"error": {"code": "attempt-in-progress", "message": "driver already started"}})},
                                      "CONNECTED", 0)
        h.check("connect-attempt-in-progress-says-so", "already in progress or queued" in out, out)
        connect(h, double, tmp, "command-pending",
                {"states": ["awaiting-otp", "connecting", {"state": "up"}],
                 "connect_answer": (503, {"error": {"code": "command-pending", "message": "queued"}})},
                "CONNECTED", 0)
        connect(h, double, tmp, "not-awaiting-race",
                {"states": ["awaiting-otp", {"state": "up"}],
                 "connect_answer": (409, {"error": {"code": "not-awaiting", "message": "up"}})},
                "CONNECTED", 0)
        # --- the poll: its five outcomes --------------------------------------
        connect(h, double, tmp, "otp-in-logs-sidecar",
                {"states": ["awaiting-otp", "connecting", {"state": "connecting", "otp_in_logs": True}]},
                "OTP_IN_LOGS", 3)
        connect(h, double, tmp, "otp-in-logs-router",
                {"states": ["awaiting-otp", "connecting", {"state": "connecting", "otp_in_logs": True,
                                                           "otp_in_logs_source": "router"}]},
                "OTP_IN_LOGS", 3)
        connect(h, double, tmp, "otp-in-logs-overrides-up",
                {"states": ["awaiting-otp", "connecting", {"state": "up", "otp_in_logs": True, "canary": True}]},
                "OTP_IN_LOGS", 3)
        connect(h, double, tmp, "transient-unreachable",
                {"states": ["awaiting-otp", "connecting", "unreachable", "unreachable",
                            {"state": "awaiting-otp", "reason": "connect-timeout", "since": "NOW"}]},
                "NOT_READY connect-timeout", 2)
        connect(h, double, tmp, "driver-exited-fast",
                {"states": ["awaiting-otp", {"state": "awaiting-otp", "reason": "driver-exited", "since": "NOW"}]},
                "NOT_READY driver-exited", 2)
        # The accepted attempt that ends in a failure the client never sees as
        # `connecting`: the 202 said connecting, so the awaiting-otp with the
        # reason IS its outcome — whatever timestamp the sidecar reports.
        connect(h, double, tmp, "reason-after-accepted-attempt",
                {"states": ["awaiting-otp", {"state": "awaiting-otp", "reason": "driver-exited",
                                             "since": "2020-01-01T00:00:00Z"}]},
                "NOT_READY driver-exited", 2)
        # A queued command (503) that never starts: nothing has begun, the old
        # reason is not an outcome — the window expires and says so.
        rc, out, err, _echo = connect(h, double, tmp, "stale-reason-window",
                                      {"states": ["awaiting-otp", {"state": "awaiting-otp", "reason": "driver-exited",
                                                                   "since": "2020-01-01T00:00:00Z"}],
                                       "connect_answer": (503, {"error": {"code": "command-pending", "message": "queued"}})},
                                      "NOT_READY window-expired", 2)
        h.check("connect-window-names-last-state", "last state awaiting-otp, reason driver-exited" in err, err)
        connect(h, double, tmp, "unreachable-held",
                {"states": ["awaiting-otp", "connecting", "unreachable"], "detail": "connection refused"},
                "NOT_RUNNING sidecar-unreachable", 4)
        connect(h, double, tmp, "router-silent-during-poll",
                {"states": ["awaiting-otp", "connecting"], "silent_after_post": True},
                "NOT_READY window-expired", 2)
        # --- the shape of the command: a third argument is never read ----------
        double.reset({"corp2": {}})
        directory = os.path.join(tmp, "case-third-argument")
        os.mkdir(directory)
        write_conf(directory, double.port)
        copy = client_copy(directory, double.port)
        rc, out, err, _echo = run_client(copy, ["connect", "corp2", CODE])
        h.check("connect-third-argument-is-usage", rc == 1 and out == "" and "usage: g9s-vpn" in err
                and double.requests == [] and CODE not in out + err, "rc=%s out=%r err=%r requests=%r" % (rc, out, err, double.requests))
        # --- no redirect following: the second address never sees a request ---
        double.reset({"corp2": {"states": ["up"]}})
        other.reset({"corp2": {"states": ["up"]}})
        rc, out, err, _echo = connect(h, double, tmp, "redirect-refused", {"states": ["up"]}, "ERROR http-error", 1,
                                      tty=None, posts=0, redirect_to="http://127.0.0.1:%d" % other.port)
        h.check("connect-redirect-target-untouched", other.requests == [], repr(other.requests))
        double.redirect_to = None
        # --- no proxy: http_proxy of the terminal is ignored -------------------
        connect(h, double, tmp, "proxy-ignored", {"states": ["up"]}, "CONNECTED", 0, tty=None, posts=0,
                env={"http_proxy": "http://127.0.0.1:%d" % closed_port(), "HTTP_PROXY": "http://127.0.0.1:9",
                     "no_proxy": ""})
        # --- the broken variant: the prompt returns for a running attempt ----
        double.reset({"corp2": {"states": ["connecting", {"state": "up"}]}})
        directory = os.path.join(tmp, "mut-connecting-prompt")
        os.mkdir(directory)
        write_conf(directory, double.port)
        copy = client_copy(directory, double.port, {
            '    if state == "connecting":  # the attempt already runs (detach/reattach)':
                '    if False:  # the attempt already runs (detach/reattach)'})
        rc, out, _err, _echo = run_client(copy, ["connect", "corp2"])
        h.mutation("connecting-prompts-again", lambda: rc != 0 or not ends_with(out, "CONNECTED"))
    finally:
        double.close()
        other.close()

HINT_ROUTER = "g9s-vpn: the router's control point is not answering; g9s-vpn is unavailable until the router is up"


# ---------------------------------------------------------------------------
# The self-scan: positive control and its mutations (RB-A2-01)
# ---------------------------------------------------------------------------

LEAK_ANCHOR = '        say("g9s-vpn: code accepted; following the attempt (polling every %d s)" % int(POLL_INTERVAL))'
LEAK_INJECT = '        say("g9s-vpn: debug code=" + code.decode("utf-8", "replace"))'
SCAN_LINE = '        if verdict != "OTP_IN_LOGS" and self.leaked(code, text):'
SCAN_OFF = "        if False:"
WIPE_EARLY = "        for _i in range(len(code)):\n            code[_i] = 0\n" + SCAN_LINE


def leak_run(double, tmp, name, extra):
    """The attempt that ends `up`, run on a client copy with ``extra``
    replacements (a leak injected, a control disabled): (rc, out, err)."""
    double.reset({"corp2": {"states": ["awaiting-otp", "connecting", {"state": "up"}], "canary": True}})
    directory = os.path.join(tmp, "leak-" + name)
    os.mkdir(directory)
    write_conf(directory, double.port)
    copy = client_copy(directory, double.port, extra)
    rc, out, err, _echo = run_client(copy, ["connect", "corp2"], tty_input=(CODE + "\n").encode())
    return rc, out, err


def test_selfscan(h, tmp):
    double = RouterDouble()
    try:
        # The shipped client: nothing it prints carries the code.
        rc, out, err = leak_run(double, tmp, "shipped", None)
        h.check("selfscan-shipped-run-connected", rc == 0 and ends_with(out, "CONNECTED") and CODE not in out + err,
                "rc=%s out=%r err=%r" % (rc, out, err))
        # Positive control: a line of output that carries the code turns the
        # verdict into OTP_IN_LOGS (the leaked line itself is already printed
        # — the scan decides the verdict, it cannot un-print; the real file
        # never prints such a line, as the check above proves).
        rc, out, err = leak_run(double, tmp, "positive-control", {LEAK_ANCHOR: LEAK_INJECT})
        h.check("selfscan-positive-control", rc == 3 and ends_with(out, "OTP_IN_LOGS") and CODE in out
                and "INCIDENT" in err, "rc=%s out=%r err=%r" % (rc, out, err))
        h.mutation("selfscan-off", lambda: (lambda r: r[0] != 3 or not ends_with(r[1], "OTP_IN_LOGS"))(
            leak_run(double, tmp, "off", {LEAK_ANCHOR: LEAK_INJECT, SCAN_LINE: SCAN_OFF})))
        h.mutation("wipe-before-scan", lambda: (lambda r: r[0] != 3 or not ends_with(r[1], "OTP_IN_LOGS"))(
            leak_run(double, tmp, "early", {LEAK_ANCHOR: LEAK_INJECT, SCAN_LINE: WIPE_EARLY})))
        # B-011 mutations: the year printed (a digit run of four — the text
        # could picture the code), and the term printed past the accumulator
        # (the self-scan would miss it).
        term_m = {"expires_at": term_at(990), "duration_s": 59400}

        def session_run(name, extra, code=CODE):
            double.reset({"corp2": {"states": ["awaiting-otp", "connecting", {"state": "up"}], "canary": True,
                                    "session": term_m}})
            directory = os.path.join(tmp, "session-mut-" + name)
            os.mkdir(directory)
            write_conf(directory, double.port)
            copy = client_copy(directory, double.port, extra)
            return run_client(copy, ["connect", "corp2"], tty_input=(code + "\n").encode())

        _rc, out, _err, _echo = session_run("year", {"% (moment.day, MONTHS[moment.month - 1],":
                                                     "% (moment.year, MONTHS[moment.month - 1],"})
        h.mutation("client-session-year-printed", lambda: re.search(r"\d{4} [A-Z][a-z]{2} ", out) is not None)
        bypass = {'            line = _session_line(profile, body.get("session"))\n'
                  '            if line:\n'
                  '                report.say(line)  # through the accumulator: under the self-scan (B-011)\n':
                  '            line = _session_line(profile, body.get("session"))\n'
                  '            if line:\n'
                  '                sys.__stdout__.write(line + "\\n")\n                sys.__stdout__.flush()\n'}
        rc, out, _err, _echo = session_run("bypass", bypass, code="16")
        h.mutation("client-session-line-past-the-accumulator", lambda: rc != 3)
    finally:
        double.close()


def test_network_mutations(h, tmp):
    """The broken variants of the network path are recognised: a followed
    redirect reaches the second address, an honoured proxy reaches the
    proxy, a `connect` that reads a third argument sends the attempt."""
    double = RouterDouble()
    other = RouterDouble()
    try:
        double.reset({"corp2": {"states": ["up"]}})
        other.reset({"corp2": {"states": ["up"]}})
        directory = os.path.join(tmp, "mut-redirect")
        os.mkdir(directory)
        write_conf(directory, double.port)
        copy = client_copy(directory, double.port, {
            "        return None\n":
                "        return urllib.request.HTTPRedirectHandler.redirect_request("
                "self, req, fp, code, msg, headers, newurl)\n"})
        double.redirect_to = "http://127.0.0.1:%d" % other.port
        rc, out, _err, _echo = run_client(copy, ["connect", "corp2"])
        h.mutation("redirect-followed", lambda: rc == 0 and ends_with(out, "CONNECTED") and len(other.requests) > 0)
        double.redirect_to = None
        double.reset({"corp2": {"states": ["up"]}})
        directory = os.path.join(tmp, "mut-proxy")
        os.mkdir(directory)
        write_conf(directory, double.port)
        copy = client_copy(directory, double.port, {"urllib.request.ProxyHandler({})": "urllib.request.ProxyHandler()"})
        proxy = RouterDouble()
        try:
            run_client(copy, ["connect", "corp2"], env_extra={"http_proxy": "http://127.0.0.1:%d" % proxy.port})
            h.mutation("proxy-honoured", lambda: len(proxy.requests) > 0)
        finally:
            proxy.close()
        double.reset({"corp2": {"states": ["up"]}})
        directory = os.path.join(tmp, "mut-argv")
        os.mkdir(directory)
        write_conf(directory, double.port)
        copy = client_copy(directory, double.port,
                           {'if command == "connect" and len(args) == 2:': 'if command == "connect" and len(args) >= 2:'})
        rc, out, _err, _echo = run_client(copy, ["connect", "corp2", CODE])
        h.mutation("argv-third-argument-accepted", lambda: rc == 0 and len(double.requests) > 0)
    finally:
        double.close()
        other.close()


# ---------------------------------------------------------------------------
# status / stop / logs and the configuration file
# ---------------------------------------------------------------------------


def test_commands(h, tmp):
    double = RouterDouble()
    default_stop = double.stop_answer
    try:
        def prepared(name, profiles, port=None):
            double.reset(profiles)
            directory = os.path.join(tmp, "cmd-" + name)
            os.mkdir(directory)
            write_conf(directory, port or double.port)
            return client_copy(directory, port or double.port)

        copy = prepared("status", {"corp1": {"states": ["up"], "otp": False, "canary": True},
                                   "corp2": {"states": ["awaiting-otp"], "reason": "driver-exited"}})
        rc, out, err, _echo = run_client(copy, ["status"])
        h.check("status-aggregate", rc == 0 and out == "corp1 up - ok -\ncorp2 awaiting-otp driver-exited - -\n",
                "rc=%s out=%r err=%r" % (rc, out, err))
        rc, out, _err, _echo = run_client(copy, ["status", "corp2"])
        h.check("status-one-profile", rc == 0 and out == "corp2 awaiting-otp driver-exited - -\n", "rc=%s out=%r" % (rc, out))
        rc, out, _err, _echo = run_client(copy, ["status", "nope"])
        h.check("status-unknown-profile", rc == 1 and out == "ERROR unknown-profile\n", "rc=%s out=%r" % (rc, out))
        rc, out, _err, _echo = run_client(copy, ["status", "CORP2"])
        h.check("status-invalid-profile-name", rc == 1 and out == "ERROR invalid-profile-name\n", "rc=%s out=%r" % (rc, out))
        rc, out, err, _echo = run_client(copy, ["status", "corp1", "corp2"])
        h.check("status-usage", rc == 1 and out == "" and "usage: g9s-vpn" in err, "rc=%s out=%r" % (rc, out))
        copy = prepared("status-unreachable", {"corp2": {"states": ["unreachable"], "reason": "sidecar-unreachable",
                                                           "detail": "connection refused"}})
        rc, out, _err, _echo = run_client(copy, ["status"])
        h.check("status-unreachable-exit-4", rc == 4 and out == "corp2 unreachable sidecar-unreachable - -\n", "rc=%s out=%r" % (rc, out))
        copy = prepared("status-incident", {"corp2": {"states": ["awaiting-otp"], "otp_in_logs": True}})
        rc, out, err, _echo = run_client(copy, ["status"])
        h.check("status-otp-in-logs-warning", rc == 0 and "WARNING" in err and "profile corp2" in err, "rc=%s err=%r" % (rc, err))
        dead = closed_port()
        copy = prepared("status-down", {}, port=dead)
        rc, out, err, _echo = run_client(copy, ["status"])
        h.check("status-router-unreachable", rc == 1 and out == "ERROR router-unreachable\n", "rc=%s out=%r" % (rc, out))
        copy = prepared("status-malformed", {"corp2": {"states": ["awaiting-otp"], "extra": {"state": "teleported"}}})
        rc, out, err, _echo = run_client(copy, ["status"])
        h.check("status-malformed-entry-is-error", rc == 1 and "ERROR protocol" in out, "rc=%s out=%r" % (rc, out))

        # B-011: the fifth column carries the session term, always (a stable
        # shape): the moment in the container's zone with the explicit label,
        # the leftover in the parentheses; "-" without a term; no digit run
        # longer than two anywhere in the line.
        term = {"expires_at": term_at(990), "duration_s": 59400}
        copy = prepared("status-session", {"corp1": {"states": ["up"], "otp": False, "canary": True, "session": term}})
        rc, out, _err, _echo = run_client(copy, ["status", "corp1"])
        h.check("status-session-fifth-column", rc == 0 and out in {"corp1 up - ok %s\n" % text
                for text in expected_term_any(term["expires_at"])}, out)
        h.check("status-session-digit-runs-short", re.findall(r"\d{3,}", out) == [], out)
        term45 = {"expires_at": term_at(45), "duration_s": 2700}
        copy = prepared("status-session-less", {"corp1": {"states": ["up"], "otp": False, "canary": True, "session": term45}})
        rc, out, _err, _echo = run_client(copy, ["status", "corp1"])
        h.check("status-session-under-an-hour", rc == 0 and out in {"corp1 up - ok %s\n" % text
                for text in expected_term_any(term45["expires_at"])}, out)
        past = {"expires_at": "2020-01-01T00:00:00Z", "duration_s": 59400}
        copy = prepared("status-session-past", {"corp1": {"states": ["up"], "otp": False, "canary": True, "session": past}})
        rc, out, _err, _echo = run_client(copy, ["status", "corp1"])
        h.check("status-session-in-the-past", rc == 0 and out in {"corp1 up - ok %s\n" % text
                for text in expected_term_any(past["expires_at"])}, out)
        for tzname in ("Asia/Kathmandu", "America/New_York"):
            rc, out, _err, _echo = run_client(copy, ["status", "corp1"], env_extra={"TZ": tzname})
            h.check("status-session-tz-" + tzname, rc == 0 and out in {"corp1 up - ok %s\n" % text
                    for text in expected_term_any(past["expires_at"], tz=tzname)}, "rc=%s out=%r" % (rc, out))
        copy = prepared("status-session-malformed", {"corp1": {"states": ["up"], "otp": False, "canary": True,
                                                               "session": {"expires_at": "nope", "duration_s": "8"}}})
        rc, out, _err, _echo = run_client(copy, ["status", "corp1"])
        h.check("status-session-malformed-is-dash", rc == 0 and out == "corp1 up - ok -\n", out)
        # An absurd moment beyond the POSIX range passes the router's shape
        # check; the outcome is platform-dependent (builds where the moment
        # conversion raises give "-", others print the term with "> 99 h") —
        # the invariant: the exit code stands, no traceback, no digit run
        # longer than two (B-011).
        absurd = {"expires_at": "9999-12-31T23:59:59Z", "duration_s": 59400}
        copy = prepared("status-session-absurd", {"corp1": {"states": ["up"], "otp": False, "canary": True,
                                                            "session": absurd}})
        rc, out, err, _echo = run_client(copy, ["status", "corp1"])
        absurd_column = re.compile(r"^corp1 up - ok (?:-|ends \d{1,2} [A-Z][a-z]{2} \d\d:\d\d (?:UTC|[+-]\d\d:\d\d) \(> 99 h\))$", re.M)
        h.check("status-session-absurd-no-traceback", rc == 0 and "Traceback" not in out + err
                and absurd_column.search(out) and re.findall(r"\d{3,}", out) == [], (rc, out, err))
        # A leftover of 100 hours and more is "> 99 h" — no digit run longer
        # than two anywhere in the output.
        far = {"expires_at": term_at(30 * 24 * 60), "duration_s": 30 * 24 * 3600}
        copy = prepared("status-session-far", {"corp1": {"states": ["up"], "otp": False, "canary": True, "session": far}})
        rc, out, _err, _echo = run_client(copy, ["status", "corp1"])
        h.check("status-session-over-99-hours", rc == 0 and "> 99 h" in out
                and re.findall(r"\d{3,}", out) == [], out)

        copy = prepared("stop", {"corp2": {"states": ["connecting"]}})
        rc, out, _err, _echo = run_client(copy, ["stop", "corp2"])
        h.check("stop-timeout", rc == 1 and out == "ERROR stop-timeout\n", "rc=%s out=%r" % (rc, out))
        double.reset({"corp2": {"states": ["connecting", {"state": "awaiting-otp"}]}})
        rc, out, _err, _echo = run_client(copy, ["stop", "corp2"])
        h.check("stop-202-to-awaiting", rc == 2 and out == "NOT_READY awaiting-otp\n", "rc=%s out=%r" % (rc, out))
        h.check("stop-post-shape", double.requests[0][:3] == ("POST", "/g9s/vpn/v1/profiles/corp2/stop", ""),
                repr(double.requests[0][:3]))
        double.reset({"corp2": {"states": ["awaiting-otp"]}})
        double.stop_answer = (200, {"protocol": 1, "state": "awaiting-otp"})
        rc, out, _err, _echo = run_client(copy, ["stop", "corp2"])
        h.check("stop-200-awaiting-without-poll", rc == 2 and len(double.requests) == 1, "rc=%s requests=%r" % (rc, double.requests))
        double.reset({"corp2": {"states": ["awaiting-otp"]}})
        double.stop_answer = (502, {"error": {"code": "sidecar-unreachable", "message": "connection refused"}})
        rc, out, _err, _echo = run_client(copy, ["stop", "corp2"])
        h.check("stop-502-not-running", rc == 4 and out == "NOT_RUNNING sidecar-unreachable\n", "rc=%s out=%r" % (rc, out))
        double.stop_answer = (400, {"error": {"code": "not-an-otp-profile", "message": "connects by itself"}})
        rc, out, _err, _echo = run_client(copy, ["stop", "corp2"])
        h.check("stop-not-otp", rc == 1 and out == "ERROR not-an-otp-profile\n", "rc=%s out=%r" % (rc, out))
        double.stop_answer = default_stop
        copy = prepared("stop-down", {}, port=closed_port())
        rc, out, _err, _echo = run_client(copy, ["stop", "corp2"])
        h.check("stop-router-unreachable", rc == 1 and out == "ERROR router-unreachable\n", "rc=%s out=%r" % (rc, out))

        copy = prepared("logs", {"corp2": {"states": ["awaiting-otp"]}})
        rc, out, _err, _echo = run_client(copy, ["logs", "corp2", "--lines", "5"])
        h.check("logs-profile", rc == 0 and out == "".join(line + "\n" for line in double.logs["corp2"]), "rc=%s out=%r" % (rc, out))
        h.check("logs-profile-path", double.requests[-1][:2] == ("GET", "/g9s/vpn/v1/profiles/corp2/logs?lines=5"),
                repr(double.requests[-1][:2]))
        rc, out, _err, _echo = run_client(copy, ["logs", "router"])
        h.check("logs-router", rc == 0 and out == double.logs["router"][0] + "\n"
                and double.requests[-1][:2] == ("GET", "/g9s/vpn/v1/logs?lines=100"), "rc=%s out=%r" % (rc, out))
        rc, out, _err, _echo = run_client(copy, ["logs", "corp2", "--lines=1"])
        h.check("logs-lines-equals-form", rc == 0 and double.requests[-1][:2] == ("GET", "/g9s/vpn/v1/profiles/corp2/logs?lines=1"),
                repr(double.requests[-1][:2]))
        for args in (["logs", "corp2", "--lines", "501"], ["logs", "corp2", "--lines", "0"], ["logs"],
                     ["logs", "corp2", "--lines", "x"], ["logs", "corp2", "--lines"]):
            rc, out, err, _echo = run_client(copy, args)
            h.check("logs-usage-" + "-".join(args[1:]), rc == 1 and out == "" and "usage: g9s-vpn" in err, "rc=%s out=%r" % (rc, out))
        double.reset({"corp2": {"states": ["awaiting-otp"],
                                "logs_answer": (502, {"error": {"code": "sidecar-unreachable", "message": "connection refused"}})}})
        rc, out, _err, _echo = run_client(copy, ["logs", "corp2"])
        h.check("logs-502", rc == 1 and out == "ERROR sidecar-unreachable\n", "rc=%s out=%r" % (rc, out))
        double.reset({"corp2": {"states": ["awaiting-otp"],
                                "logs_answer": (200, {"protocol": 1, "lines": "not a list"})}})
        rc, out, _err, _echo = run_client(copy, ["logs", "corp2"])
        h.check("logs-malformed", rc == 1 and out == "ERROR protocol\n", "rc=%s out=%r" % (rc, out))
    finally:
        double.close()


def test_configuration(h, tmp):
    double = RouterDouble()
    try:
        directory = os.path.join(tmp, "conf-missing")
        os.mkdir(directory)
        copy = client_copy(directory, double.port)
        rc, out, err, _echo = run_client(copy, ["status"])
        h.check("config-absent-is-not-enabled", rc == 5 and out == "g9s-vpn: VPN is not enabled in this installation\n"
                and err == "", "rc=%s out=%r err=%r" % (rc, out, err))
        rc, out, _err, _echo = run_client(copy, ["connect", "corp2"])
        h.check("config-absent-connect", rc == 5 and double.requests == [], "rc=%s out=%r" % (rc, out))
        good = "G9S_VPN_ROUTER_IP=127.0.0.1\nG9S_VPN_CTL_PORT=%d\n" % double.port
        for name, text in (
                ("port-mismatch", "G9S_VPN_ROUTER_IP=127.0.0.1\nG9S_VPN_CTL_PORT=9900\n"),
                ("unknown-key", good + "G9S_VPN_OTHER=1\n"),
                ("missing-key", "G9S_VPN_ROUTER_IP=127.0.0.1\n"),
                ("not-ipv4-name", "G9S_VPN_ROUTER_IP=router\nG9S_VPN_CTL_PORT=%d\n" % double.port),
                ("not-ipv4-six", "G9S_VPN_ROUTER_IP=::1\nG9S_VPN_CTL_PORT=%d\n" % double.port),
                ("not-ipv4-leading-zero", "G9S_VPN_ROUTER_IP=010.0.0.1\nG9S_VPN_CTL_PORT=%d\n" % double.port),
                ("duplicate-key", good + "G9S_VPN_ROUTER_IP=127.0.0.2\n"),
                ("not-key-value", "G9S_VPN_ROUTER_IP 127.0.0.1\n"),
                ("empty", ""),
                ("carriage-return", good.replace("\n", "\r\n"))):
            write_conf(directory, double.port, text)
            rc, out, err, _echo = run_client(copy, ["status"])
            h.check("config-" + name, rc == 1 and out == "ERROR invalid-config\n" and err.startswith("g9s-vpn: ")
                    and double.requests == [], "rc=%s out=%r err=%r" % (rc, out, err))
        real = os.path.join(directory, "real.conf")
        write_text(real, good)
        link = os.path.join(directory, "vpn.conf")
        os.unlink(link)
        os.symlink(real, link)
        rc, out, err, _echo = run_client(copy, ["status"])
        h.check("config-symlink-refused", rc == 1 and out == "ERROR invalid-config\n" and "symlink" in err, "rc=%s err=%r" % (rc, err))
        os.unlink(link)
        write_conf(directory, double.port)
        double.reset({"corp2": {"states": ["up"], "canary": True}})
        rc, out, _err, _echo = run_client(copy, ["status"])
        h.check("config-valid-again", rc == 0 and out == "corp2 up - ok -\n", "rc=%s out=%r" % (rc, out))
        rc, out, err, _echo = run_client(copy, ["bogus"])
        h.check("usage-unknown-command", rc == 1 and out == "" and "usage: g9s-vpn" in err, "rc=%s out=%r" % (rc, out))
        rc, out, err, _echo = run_client(copy, [])
        h.check("usage-no-command", rc == 1 and out == "" and "usage: g9s-vpn" in err, "rc=%s out=%r" % (rc, out))
    finally:
        double.close()


# ---------------------------------------------------------------------------
# The materialization block of route_barrier, executed by bash over doubles
# ---------------------------------------------------------------------------

CONF_DIR = "/etc/g9s-devbox"
BLOCK_FIRST = "  # VPN client configuration (D-004, Amendment A-7)"
BLOCK_LAST = '  log "VPN client configuration materialized'
WRAPPER = """set -euo pipefail
log() { echo "devbox-entrypoint: $*"; }
die() { echo "devbox-entrypoint: FATAL: $*" >&2; exit 1; }
%s
materialize_vpn_conf() {
%s}
materialize_vpn_conf
"""


def entrypoint_slice(text, first, last_prefix):
    """The lines of ``text`` from the first line starting with ``first`` up to
    and including the first later line starting with ``last_prefix``."""
    lines = text.split("\n")
    start = next(index for index, line in enumerate(lines) if line.startswith(first))
    end = next(index for index in range(start, len(lines)) if lines[index].startswith(last_prefix))
    return "\n".join(lines[start:end + 1]) + "\n"


def sandbox(work):
    """The sandbox bin of the probes: the five doubles plus symlinks to the
    three real tools the block needs unchanged (cat, mktemp, rm)."""
    bin_dir = os.path.join(work, "bin")
    os.mkdir(bin_dir)
    for name in ("mkdir", "chown", "chmod", "stat", "mv"):
        target = os.path.join(bin_dir, name)
        shutil.copy(os.path.join(FIX_BIN, name), target)
        os.chmod(target, 0o755)
    for name in ("cat", "mktemp", "rm"):
        os.symlink(shutil.which(name), os.path.join(bin_dir, name))
    return bin_dir


def conf_dir_of(root):
    return os.path.join(root, "etc", "g9s-devbox")


def materialize(work, router, root, text=None, mode_dir="755", mode_file="644"):
    """One run of the materialization block (fixed path rewritten to the
    probe root) with the helpers of the entrypoint: (rc, output, calls)."""
    conf_dir = conf_dir_of(root)
    source = text if text is not None else read(ENTRYPOINT)
    block = entrypoint_slice(source, BLOCK_FIRST, BLOCK_LAST).replace(CONF_DIR, conf_dir)
    helpers = entrypoint_slice(source, "# stat-based owner/mode assertion", "# Parse the identity marker")
    bin_dir = os.path.join(work, "bin")
    script = os.path.join(work, "materialize.sh")
    write_text(script, WRAPPER % (helpers, block))
    calls = os.path.join(work, "calls")
    open(calls, "w").close()
    stat_map = os.path.join(work, "stat.map")
    write_text(stat_map, "%s 0 0 %s\n%s/vpn.conf 0 0 %s\n" % (conf_dir, mode_dir, conf_dir, mode_file))
    env = {"PATH": bin_dir, "SB_CALLS": calls, "SB_STAT_MAP": stat_map}
    if router is not None:
        env["DEVBOX_RUNTIME_ROUTER_IP"] = router
    proc = subprocess.run([BASH, script], env=env, capture_output=True, text=True, timeout=60)
    lines = read(calls).splitlines() if os.path.getsize(calls) else []
    return proc.returncode, proc.stdout + proc.stderr, [re.sub(r"vpn\.conf\.tmp\.[A-Za-z0-9]+", "vpn.conf.tmp.TMP", c) for c in lines]


def fresh(tmp, name, with_parent=True):
    root = os.path.join(tmp, "mat-" + name)
    os.mkdir(root)
    if with_parent:
        os.mkdir(os.path.join(root, "etc"))
    work = os.path.join(tmp, "work-" + name)
    os.mkdir(work)
    sandbox(work)
    return root, work


def test_materialization(h, tmp):
    root, work = fresh(tmp, "valid")
    conf_dir = conf_dir_of(root)
    conf = os.path.join(conf_dir, "vpn.conf")
    rc, out, calls = materialize(work, "100.100.0.2", root)
    h.check("materialize-valid", rc == 0 and out == "devbox-entrypoint: VPN client configuration materialized: %s "
            "(router 100.100.0.2, control port 9900)\n" % conf, "rc=%s out=%r calls=%r" % (rc, out, calls))
    h.equal("materialize-call-sequence", calls, [
        "mkdir " + conf_dir, "chown 0:0 " + conf_dir, "chmod 0755 " + conf_dir, "stat -c %u %g %a " + conf_dir,
        "chown 0:0 " + conf_dir + "/vpn.conf.tmp.TMP", "chmod 644 " + conf_dir + "/vpn.conf.tmp.TMP",
        "mv -f " + conf_dir + "/vpn.conf.tmp.TMP " + conf, "stat -c %u %g %a " + conf])
    h.equal("materialize-file-content", read(conf), "G9S_VPN_ROUTER_IP=100.100.0.2\nG9S_VPN_CTL_PORT=9900\n")
    h.equal("materialize-file-mode", oct(os.stat(conf).st_mode & 0o777)[2:], "644")
    h.equal("materialize-no-temp-left", os.listdir(conf_dir), ["vpn.conf"])
    rc, out, calls = materialize(work, "100.100.0.3", root)
    h.check("materialize-rewrite-existing-dir", rc == 0 and calls[0] == "stat -c %u %g %a " + conf_dir
            and not any(call.startswith("mkdir") for call in calls)
            and read(conf) == "G9S_VPN_ROUTER_IP=100.100.0.3\nG9S_VPN_CTL_PORT=9900\n"
            and os.listdir(conf_dir) == ["vpn.conf"], "rc=%s calls=%r" % (rc, calls))
    # The value: a dotted quad or a death before anything is written.
    refusal = "devbox-entrypoint: FATAL: route barrier: DEVBOX_RUNTIME_ROUTER_IP must be an IPv4 address, got "
    for name, value in (("three-octets", "100.100.0"), ("five-octets", "100.100.0.2.5"), ("trailing-dot", "100.100.0.2."),
                        ("leading-dot", ".100.100.0.2"), ("octet-256", "256.1.1.1"), ("leading-zero", "010.1.1.1"),
                        ("octet-1000", "1000.1.1.1"), ("letters", "a.b.c.d"), ("space", "100.100.0.2 "),
                        ("double-dot", "100.100..0.2"), ("hex", "0x0a.1.1.1"), ("plus", "+1.1.1.1"),
                        ("negative", "-1.1.1.1"), ("with-port", "100.100.0.2:9900")):
        root, work = fresh(tmp, name)
        rc, out, calls = materialize(work, value, root)
        h.check("materialize-refuses-" + name, rc == 1 and refusal + "'%s'" % value in out
                and calls == [] and not os.path.exists(conf_dir_of(root)), "rc=%s out=%r calls=%r" % (rc, out, calls))
    root, work = fresh(tmp, "unset")
    rc, out, calls = materialize(work, None, root)
    h.check("materialize-refuses-unset", rc == 1 and "DEVBOX_RUNTIME_ROUTER_IP is not set" in out and calls == []
            and not os.path.exists(conf_dir_of(root)), "rc=%s out=%r" % (rc, out))
    rc, out, calls = materialize(work, "", root)
    h.check("materialize-refuses-empty", rc == 1 and "DEVBOX_RUNTIME_ROUTER_IP is not set" in out and calls == [],
            "rc=%s out=%r" % (rc, out))
    # The directory: symlink, non-directory, wrong owner/mode, missing parent.
    root, work = fresh(tmp, "symlink")
    elsewhere = os.path.join(root, "elsewhere")
    os.mkdir(elsewhere)
    os.symlink(elsewhere, conf_dir_of(root))
    rc, out, calls = materialize(work, "100.100.0.2", root)
    h.check("materialize-refuses-symlink", rc == 1 and "is a symlink; symlinks on the VPN client configuration path are refused" in out
            and calls == [] and os.listdir(elsewhere) == [], "rc=%s out=%r calls=%r" % (rc, out, calls))
    root, work = fresh(tmp, "not-a-dir")
    write_text(conf_dir_of(root), "x")
    rc, out, calls = materialize(work, "100.100.0.2", root)
    h.check("materialize-refuses-non-directory", rc == 1 and "exists but is not a directory" in out and calls == [],
            "rc=%s out=%r" % (rc, out))
    root, work = fresh(tmp, "dir-mode")
    rc, out, calls = materialize(work, "100.100.0.2", root, mode_dir="700")
    h.check("materialize-refuses-wrong-dir-mode", rc == 1 and "has owner/mode '0 0 700', expected '0 0 755'" in out
            and "vpn.conf" not in "".join(calls) and os.listdir(conf_dir_of(root)) == [], "rc=%s out=%r calls=%r" % (rc, out, calls))
    root, work = fresh(tmp, "file-mode")
    rc, out, calls = materialize(work, "100.100.0.2", root, mode_file="600")
    h.check("materialize-refuses-wrong-file-mode", rc == 1 and "vpn.conf has owner/mode '0 0 600', expected '0 0 644'" in out
            and rc == 1, "rc=%s out=%r" % (rc, out))
    root, work = fresh(tmp, "no-parent", with_parent=False)
    rc, out, calls = materialize(work, "100.100.0.2", root)
    h.check("materialize-non-recursive-create", rc == 1 and "cannot create " + conf_dir_of(root) in out
            and "mkdir " + conf_dir_of(root) in calls, "rc=%s out=%r calls=%r" % (rc, out, calls))
    # Mutations of the block: each broken variant must be recognised.
    with mutated_file(ENTRYPOINT, "local router=${DEVBOX_RUNTIME_ROUTER_IP-}", "local router=100.100.0.2", tmp) as copy:
        root, work = fresh(tmp, "mut-literal")
        rc, _out, _calls = materialize(work, None, root, text=read(copy))
        h.mutation("materialize-variable-read", lambda: rc == 0)
    with mutated_file(ENTRYPOINT, "case \"$octet\" in ''|*[!0-9]*|0?*) die", "case \"$octet\" in ''|*[!0-9]*) die", tmp) as copy:
        root, work = fresh(tmp, "mut-leading-zero")
        rc, _out, _calls = materialize(work, "010.1.1.1", root, text=read(copy))
        h.mutation("materialize-leading-zero", lambda: rc == 0)
    with mutated_file(ENTRYPOINT, '[ "$octet" -le 255 ]', '[ "$octet" -le 999 ]', tmp) as copy:
        root, work = fresh(tmp, "mut-octet-256")
        rc, _out, _calls = materialize(work, "256.1.1.1", root, text=read(copy))
        h.mutation("materialize-octet-range", lambda: rc == 0)
    with mutated_file(ENTRYPOINT, '[ "$n" -eq 4 ] || die', "true", tmp) as copy:
        root, work = fresh(tmp, "mut-three-octets")
        rc, _out, _calls = materialize(work, "1.2.3", root, text=read(copy))
        h.mutation("materialize-octet-count", lambda: rc == 0)
    with mutated_file(ENTRYPOINT, 'check_mode_owner "$conf_dir" 0 0 755\n', "", tmp) as copy:
        root, work = fresh(tmp, "mut-dir-mode")
        rc, _out, _calls = materialize(work, "100.100.0.2", root, text=read(copy), mode_dir="700")
        h.mutation("materialize-dir-mode-check", lambda: rc == 0)
    with mutated_file(ENTRYPOINT, '[ ! -L "$conf_dir" ] || die', "true || die", tmp) as copy:
        root, work = fresh(tmp, "mut-symlink")
        os.symlink(os.path.join(root, "elsewhere"), conf_dir_of(root))
        os.mkdir(os.path.join(root, "elsewhere"))
        rc, _out, _calls = materialize(work, "100.100.0.2", root, text=read(copy))
        h.mutation("materialize-symlink-guard", lambda: rc == 0)


# ---------------------------------------------------------------------------
# The entrypoint and the image: static pins of the package
# ---------------------------------------------------------------------------


def without_barrier(text):
    """The entrypoint as it was before the barrier: the header bullet, the
    function block and the call block removed (the form of the pin of the
    route-init package)."""
    lines = text.split("\n")
    start = next(index for index, line in enumerate(lines) if line.startswith("# Route barrier (with-vpn only")) - 1
    end = next(index for index in range(start, len(lines)) if lines[index] == "}")
    kept = lines[:start] + lines[end + 2:]
    call = next(index for index, line in enumerate(kept) if line.startswith("# with-vpn only (D-004"))
    kept = kept[:call - 1] + kept[call + 5:]
    bullet = next(index for index, line in enumerate(kept) if line.startswith("#   - the route barrier (D-004"))
    stop = next(index for index in range(bullet, len(kept)) if kept[index].startswith("#   - no recursive chown"))
    return "\n".join(kept[:bullet] + kept[stop:])


def barrier_body(text):
    """The text of route_barrier(): from its def line to the first closing brace."""
    lines = text.split("\n")
    start = lines.index("route_barrier() {")
    end = next(index for index in range(start, len(lines)) if lines[index] == "}")
    return "\n".join(lines[start:end + 1])


def test_entrypoint(h, tmp):
    text = read(ENTRYPOINT)
    body = barrier_body(text)
    passed = body.find('log "route barrier: passed')
    block = body.find("# VPN client configuration (D-004, Amendment A-7)")
    h.check("pin-materialization-inside-barrier-after-passed", 0 < passed < block < body.rfind("}"),
            "the block is not inside route_barrier after its passed line")
    h.check("pin-barrier-call-adjacent", re.search(r"(?m)^route_barrier\nsshd -t \|\| die", text) is not None,
            "the barrier call is not immediately followed by sshd -t")
    h.check("pin-barrier-off-writes-nothing", text.find('log "route barrier: off"') < text.find("conf_dir=/etc/g9s-devbox")
            and 'log "route barrier: off"\n    return 0' in text, "the off branch does not return before the block")
    h.check("pin-barrier-recovery-text", "template without VPN" in body
            and body.count('log "route barrier: $recovery"') == 2 and "paired recreate" not in body
            and "paired-recreate" not in body and "docker logs" not in text, "the recovery text is not the agreed one")
    h.check("pin-barrier-uses-the-compose-variable", "${DEVBOX_RUNTIME_ROUTER_IP-}" in body, "the router address is not read from DEVBOX_RUNTIME_ROUTER_IP")
    h.equal("pin-entrypoint-env-names", sorted(set(re.findall(r"\$\{(DEVBOX_RUNTIME_[A-Z_]+)", text))), sorted([
        "DEVBOX_RUNTIME_ROUTE_BARRIER", "DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT", "DEVBOX_RUNTIME_ROUTE_STATE_DIR",
        "DEVBOX_RUNTIME_ROUTER_IP"]))
    base = subprocess.run(["git", "-C", REPO_ROOT, "show", BASE_COMMIT + ":image/entrypoint.sh"], capture_output=True, text=True)
    if base.returncode != 0:
        h.not_proven("standalone-identity", "git show %s:image/entrypoint.sh failed: %s" % (BASE_COMMIT, base.stderr.strip()))
    else:
        h.equal("pin-standalone-identical-base", without_barrier(text), base.stdout)
    dockerfile = read(DOCKERFILE)
    h.check("pin-dockerfile-copies-client", "COPY image/vpn-client/g9s-vpn /usr/local/bin/g9s-vpn" in dockerfile
            and re.search(r"(?m)^RUN chmod 0755 /usr/local/bin/g9s-vpn$", dockerfile) is not None
            and 'ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/usr/local/bin/devbox-entrypoint.sh"]' in dockerfile,
            "the client is not copied executable / the entrypoint changed")
    with mutated_file(ENTRYPOINT, '  log "route barrier: passed (', '}\n  log "route barrier: passed (', tmp) as copy:
        def moved_out():
            mutated = barrier_body(read(copy))
            return not ('log "route barrier: passed' in mutated and "# VPN client configuration" in mutated)
        h.mutation("pin-materialization-inside-barrier", moved_out)
    h.not_proven("devbox-image-build-and-smoke",
                 "the devbox image is built and smoked under linux/amd64 on the node only (not on this desktop host): "
                 "/usr/local/bin/g9s-vpn present, root:root 0755, compiles, `g9s-vpn status` answers exit 5 without "
                 "vpn.conf; the real entrypoint as root materializes /etc/g9s-devbox/vpn.conf root:root 0755/0644 "
                 "(the probes above assert the arguments of chown/chmod/stat over doubles, not the ownership)")


def main():
    h = Harness("g_client")
    try:
        compile(read(os.path.abspath(__file__)), os.path.abspath(__file__), "exec")
        h.ok("py39-syntax-test_g_client.py (compiled by %s)" % sys.version.split()[0])
    except SyntaxError as exc:
        h.fail("py39-syntax-test_g_client.py", str(exc))
    tmp = temp_dir()
    try:
        test_pins(h)
        if not BASH:
            h.not_proven("materialization", "bash not found; the entrypoint block is not executed here")
        else:
            test_materialization(h, tmp)
        test_entrypoint(h, tmp)
        test_verdicts(h, tmp)
        test_selfscan(h, tmp)
        test_network_mutations(h, tmp)
        test_commands(h, tmp)
        test_configuration(h, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
