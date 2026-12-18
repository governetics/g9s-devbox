#!/usr/bin/env python3
"""Sidecar supervisor (PID 1 under ``tini -g``): the adapter's safety devices
and its control endpoint.

Design: 40-controlplane.md section 5 (stage A) as replaced by
61-control-plane.md and 66-review-deltas-a2.md (stage A-2: RB-A2-01,
RB-A2-05, RB-A2-06); Amendment A-1: the sidecar takes no routing decision —
every rule lives in the router. What this process does:

init — the whole manifest set of the container (exactly one source per
profile: the panel files of Path A or the read-only directory mount of the
standalone delivery; two sources of one profile are ``manifest-set``;
validated as a set before anything starts — a rejected set or a missing own
profile is ``init-failed``/``manifest-set``, the own profile descriptor is
compared with ``G9S_PROFILE_DESCRIPTOR``, V140), the driver's files (the
bind of ``standalone``, or — Path A — materialised from the panel files at
every driver start, a missing file being ``init-failed``), kill-switch RB-4
with a structural readback plus the control endpoint's rule (B-A2-03),
``resolv.conf`` from ``dns.servers`` and ``/etc/hosts`` from ``endpoint.host``
and ``hosts`` (both written in place: Docker bind-mounts them, a rename
would be ``EBUSY``), the ``/32`` pinhole to the endpoint through the egress
gateway, the reason of the previous exit read from ``last-exit.json``
(RB-A2-01), then:

* ``otp: true`` — no driver. The profile waits in ``awaiting-otp`` for the
  router's ``connect`` (Amendment A-7 (3)); nothing contacts the server;
* otherwise — the driver at once, as in stage A, with inherited stdio.

control endpoint — ``ThreadingHTTPServer`` on ``<listener.address>:9900``
accepting the router only (the address check repeats the kernel rule). The
handler threads validate the request (JSON, size, the code's shape, the
profile) and queue the command; the **main loop** — the owner of ``Core`` —
executes commands one at a time, the rate limit and the state transition
being one step (RB-A2-06): parallel ``connect``+``connect`` and
``connect``+``stop`` give exactly one attempt. The handler waits for the
result up to 5 s, then answers ``503 command-pending``.

loop — exactly three states ``awaiting-otp -> connecting -> up`` and back,
``/run/g9s-vpn/state.json`` written atomically on every change. ``Core`` is
the pure transition logic (events and time in, actions out — tested without
a network); the runtime below performs the actions:

* ``connect`` with a code (OTP profile): the driver on the supervisor's
  PTY (``pty_driver.py``) — the code is written only after the adapter's
  prompt; a request for input before it is ``unexpected-prompt``, no prompt
  in time is ``prompt-timeout`` — both end the attempt with the code never
  sent and the supervisor staying up; a driver that exits on its own is
  ``driver-exited`` back in ``awaiting-otp``, also without an exit;
* ``connecting`` without the device: the first confirmed connect is bounded
  by ``timings.connect_timeout`` where no human is waited for (a profile
  without OTP from the start; an OTP profile after its command) — on
  expiry the reason is ``connect-timeout``, the driver is stopped, the
  reason is saved in ``/var/lib/g9s-vpn/last-exit.json`` and the
  supervisor exits non-zero (Amendment A-6 (7));
* ``connecting`` with the device present: every ``canary_interval`` the
  manifest's routes are re-applied and read back (RB-5; a difference keeps
  the front down with ``routes-unexpected``), then a canary **through the
  tunnel** (name resolved through the profile's DNS only) opens the way;
* ``up``: the front's configuration is rendered and tested, the front is
  started and its listener checked; every ``canary_interval`` a canary
  **through the front** (SOCKS5 CONNECT, domain address type) runs, and
  ``canary_retries`` consecutive failures stop it (sessions are torn) and
  the state returns to ``connecting`` with ``canary-failed``;
* ``disconnect`` or a vanished device stops the front (and, for an OTP
  profile, the driver); a driver exit of a profile without OTP stops
  everything and exits non-zero (the container restart policy re-inits).

The code's path (Amendment A-7 (4)): a ``bytearray`` held for one attempt,
every line of the supervisor's journal and of the driver's output passes
``redact`` against it (a hit is replaced by a marker and raises
``otp_in_logs`` until the next attempt), and it is zeroed after the
outcome. The supervisor never writes anything else to the driver's
terminal.
"""

import collections
import datetime
import errno
import hashlib
import http.server
import ipaddress
import json
import os
import queue
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.realpath(__file__))
for entry in (HERE, os.path.dirname(HERE)):  # sidecar modules, then vpnlib (image and repo layout)
    if entry not in sys.path:
        sys.path.insert(0, entry)

import adapters  # noqa: E402
import killswitch  # noqa: E402
import linuxnet  # noqa: E402
import pty_driver  # noqa: E402
from vpnlib import dnsprobe  # noqa: E402

SCHEMA = 1
STATES = ("awaiting-otp", "connecting", "up")
POLL_SECONDS = 1.0
FRONT_LISTEN_TIMEOUT = 5.0  # the listener comes up in well under a second
FRONT_STOP_TIMEOUT = 3.0  # the compose stop grace period is 10 s: front and driver fit in it

# The control endpoint (design 61-control-plane.md sections 1-2, 64-work-packages-a2.md 4.1):
# the port is a constant in three places — the router's control process, this
# supervisor and the client — pinned equal to vpnlib.manifest.CONTROL_PORT by
# the tests; the host publishes no port.
CTL_PORT = 9900
PROTOCOL = 1
PREFIX = "/g9s/vpn/v1/"
_PATH_RE = re.compile(r"^/g9s/vpn/v(\d+)/(.*)$")  # the version is an integer in the path
MAX_BODY = 8192
SOCKET_TIMEOUT = 10
COMMAND_WAIT = 5.0  # a handler waits this long for the main loop, then answers 503
CODE_MAX_LEN = 64
LOG_LINES = 500  # the ring buffer behind ``logs``
LOG_DEFAULT = 100
LOG_MAX = 500
# Attempts per profile (B-A2-09): at most 3 accepted ``connect`` in 60 s and
# at least 5 s between two attempts — the supervisor is the only counter
# (the counters are memory: a container restart resets them).
ATTEMPT_WINDOW = 60
ATTEMPT_LIMIT = 3
ATTEMPT_GAP = 5
REDACTION_MARK = b"[redacted: one-time code detected in the output]"

Action = collections.namedtuple("Action", "kind detail", defaults=(None,))


class Core:
    """Pure transition logic of the supervisor (no I/O). ``now`` is a float
    wall-clock second injected by the runtime; ``detail`` carries what the
    event is about (a hook event, a round-trip time, a failure text)."""

    def __init__(self, otp, canary_interval, canary_retries, tun, connect_timeout=0):
        self.otp = bool(otp)
        self.interval = max(1, int(canary_interval))
        # Consecutive front-canary failures that tear the front down (at
        # least one: zero retries means no second chance).
        self.threshold = max(1, int(canary_retries))
        self.tun = tun
        # Seconds the first confirmed connect may take once the driver runs
        # without a human in the loop (``timings.connect_timeout``): a
        # profile without OTP from its start, an OTP profile after its
        # command; zero disables the bound.
        self.connect_timeout = max(0, int(connect_timeout or 0))
        self.connect_deadline = None
        self.state = None
        self.since = None
        self.tunnel_ready = False
        self.front_up = False
        self.failures = 0
        self.reason = None
        self.next_probe = None
        self.canary = {"ok": None, "at": None, "rtt_ms": None, "via": None}
        self.exit_code = None
        self.notes = []
        # The session term the driver reported for the live session (B-011):
        # {"expires_at", "duration_s"} or None — set by ``session-term``,
        # cleared at the start of an attempt and at every end of a session.
        self.session = None

    # ---- outputs ---------------------------------------------------------

    def view(self):
        return {"state": self.state, "since": _iso(self.since), "tun": self.tun,
                "canary": dict(self.canary), "reason": self.reason,
                "session": dict(self.session) if isinstance(self.session, dict) else None}

    def _out(self, *actions, dirty=True):
        out = [Action(a, None) if isinstance(a, str) else a for a in actions]
        if dirty:
            out.append(Action("write-state"))
        if self.exit_code is not None:
            out.append(Action("exit", self.exit_code))
        return out

    def _enter(self, state, now, reason=None):
        self.state = state
        self.since = now
        self.reason = reason
        assert state in STATES

    def _record_canary(self, ok, now, detail, via):
        rtt = None
        if ok and isinstance(detail, (int, float)):
            rtt = detail
        self.canary = {"ok": bool(ok), "at": _iso(now), "rtt_ms": rtt, "via": via}

    # ---- input -----------------------------------------------------------

    def start(self, now, reason=None):
        """After init. ``reason`` is the reason of the previous exit read
        from ``last-exit.json`` (RB-A2-01): shown in the state until the
        next attempt clears it."""
        self._enter("awaiting-otp" if self.otp else "connecting", now, reason)
        self.next_probe = now + self.interval
        self._arm_connect_deadline(now)
        return self._out()

    def _arm_connect_deadline(self, now):
        """The connect bound runs only where no human is waited for: in
        ``connecting``. An OTP profile reaches ``connecting`` only through
        its command; in ``awaiting-otp`` the operator may take any time."""
        if self.connect_timeout and self.state == "connecting":
            self.connect_deadline = now + self.connect_timeout
        else:
            self.connect_deadline = None

    def _connect_expired(self, now):
        if self.connect_deadline is None or self.tunnel_ready or self.state != "connecting":
            return []
        if now < self.connect_deadline:
            return []
        self.connect_deadline = None
        self.reason = "connect-timeout"
        self.notes.append("no confirmed connect within %d s: the driver is stopped" % self.connect_timeout)
        self.exit_code = 1
        return self._out("stop-driver")

    # ---- commands of the control endpoint (RB-A2-06) ----------------------

    def command(self, name, now, accept=True):
        """``(verdict, actions)`` of a command taken from the queue by the
        main loop. ``accept=False`` only tells the verdict (no change) —
        the runtime asks first, checks the rate limit, then commits; both
        steps run in one thread, so the limit and the transition are one
        step. Verdicts: ``accepted`` (an attempt starts, or the driver is
        stopped), ``stopped`` (``stop`` with no driver — idempotent),
        ``not-awaiting`` (``connect`` while ``up``), ``attempt-in-progress``
        (``connect`` while ``connecting``), ``not-an-otp-profile`` (B-A2-08)."""
        if not self.otp:
            return "not-an-otp-profile", []
        if self.state is None or self.exit_code is not None:  # the supervisor is going down
            return "unavailable", []
        if name == "connect":
            if self.state == "up":
                return "not-awaiting", []
            if self.state == "connecting":
                return "attempt-in-progress", []
            if accept:
                self._enter("connecting", now)
                self.next_probe = now + self.interval
                self._arm_connect_deadline(now)
                self.session = None  # a new attempt: the old term is gone (B-011)
                return "accepted", self._out("start-driver")
            return "accepted", []
        if name == "stop":
            if self.state == "awaiting-otp":
                return "stopped", self._out(dirty=False)
            if accept:
                actions = self._stop_driver_actions()
                self.front_up = False
                self.tunnel_ready = False
                self.failures = 0
                self.session = None  # the session ends with the driver (B-011)
                self._enter("awaiting-otp", now, "stopped")
                self.next_probe = now + self.interval
                self.connect_deadline = None
                return "accepted", self._out(*actions)
            return "accepted", []
        self.notes.append("unknown command %r ignored" % name)
        return "unknown", []

    def _stop_driver_actions(self):
        actions = []
        if self.front_up:
            actions.append("stop-front")
        actions.append("stop-driver")
        return actions

    # ---- time ------------------------------------------------------------

    def tick(self, now):
        if self.state is None or self.exit_code is not None:
            return []
        expired = self._connect_expired(now)
        if expired:
            return expired
        if now < self.next_probe:
            return []
        self.next_probe = now + self.interval
        if self.state == "connecting" and self.tunnel_ready:
            return self._out("check-routes", dirty=False)
        if self.state == "up":
            return self._out("canary-front", dirty=False)
        return []

    def event(self, name, now, detail=None):
        if self.state is None or self.exit_code is not None:
            return []
        handler = getattr(self, "_on_" + name.replace("-", "_"), None)
        if handler is None:
            self.notes.append("unknown event %r ignored" % name)
            return self._out(dirty=False)
        return handler(now, detail)

    # ---- events ----------------------------------------------------------

    def _on_pre_init(self, now, detail):
        self.notes.append("driver pre-init")
        return self._out(dirty=False)

    def _on_connect(self, now, detail):
        event = detail if isinstance(detail, dict) else {}
        if event.get("tun") and event["tun"] != self.tun:
            # traffic on another device is dropped by the kill-switch; the
            # manifest and the driver disagree, which is a setup error
            self.reason = "tun-mismatch"
            self.notes.append("connect on %r, manifest says %r" % (event["tun"], self.tun))
            return self._out()
        actions = []
        if self.front_up:
            actions.append("stop-front")  # a re-connect re-verifies everything
            self.front_up = False
        self.tunnel_ready = True
        self.failures = 0
        self.connect_deadline = None  # the connect is confirmed
        self._enter("connecting", now)
        # The first verification is queued right here; the periodic one comes
        # an interval later. With ``next_probe = now`` the tick of the same
        # loop iteration queued a second "check-routes" — two verification
        # chains ran and the front was started twice (found on the stand:
        # two listener processes, the orphaned one serving).
        self.next_probe = now + self.interval
        actions += ["apply-link", "check-routes"]
        return self._out(*actions)

    def _disconnect(self, now, reason, stop_driver=False):
        actions = []
        if self.front_up:
            actions.append("stop-front")
        if stop_driver:
            actions.append("stop-driver")
        changed = self.front_up or self.tunnel_ready
        self.front_up = False
        self.tunnel_ready = False
        self.failures = 0
        self.session = None  # the session is gone with the tunnel (B-011)
        self._enter("awaiting-otp" if self.otp else "connecting", now, reason)
        self.next_probe = now + self.interval
        self._arm_connect_deadline(now)  # a reconnect without OTP is bounded too
        return self._out(*actions, dirty=changed or bool(actions))

    def _on_disconnect(self, now, detail):
        # An OTP profile gets no autonomous reconnect: the driver is stopped
        # (Amendment A-7 (3)); a profile without OTP reconnects by itself. The
        # hook of a driver that has just left on the supervisor's own decision
        # (a stop, the connect timeout, an expired session) reports its device
        # going down after the attempt has already ended: that late event
        # changes nothing, and the reason of the attempt stays (found on the
        # stand, 2026-12-16: ``connect-timeout`` and ``driver-exited`` were
        # overwritten with ``driver-disconnected`` in the status and in the
        # verdict of the client).
        if self.otp and (self.state == "awaiting-otp" or self.exit_code is not None):
            return self._out(dirty=False)
        return self._disconnect(now, "driver-disconnected", stop_driver=self.otp)

    def _on_device_gone(self, now, detail):
        if not self.tunnel_ready and not self.front_up:
            return self._out(dirty=False)
        return self._disconnect(now, "device-gone", stop_driver=self.otp)

    def _on_driver_exited(self, now, detail):
        actions = []
        if self.front_up:
            actions.append("stop-front")
        self.front_up = False
        self.tunnel_ready = False
        self.session = None  # an expired session ends here too (B-011)
        if self.otp:
            # A refused code or an expired session: the profile waits again,
            # the supervisor stays up (RB-A2-01: the client sees the reason).
            if self.state == "awaiting-otp":
                return self._out(dirty=False)  # the exit of a driver that was stopped: not an event
            self._enter("awaiting-otp", now, "driver-exited")
            self.notes.append("driver exited with code %s: awaiting a new command" % (detail if detail is not None else 1))
            return self._out(*actions)
        self.reason = "driver-exited"
        self.exit_code = int(detail) if detail else 1
        return self._out(*actions)

    def _on_unexpected_prompt(self, now, detail):
        return self._prompt_refusal(now, "unexpected-prompt", detail)

    def _on_prompt_timeout(self, now, detail):
        return self._prompt_refusal(now, "prompt-timeout", detail)

    def _on_session_term(self, now, detail):
        """The driver's line about the session expiry (B-011): accepted only
        while an attempt is live — ``connecting`` or ``up`` (the line arrives
        right after the hook ``connect``, so ``up`` may not have come yet);
        in the other states it is a late line of an ended attempt and changes
        nothing. Only the proper shape is kept."""
        if self.state not in ("connecting", "up"):
            return self._out(dirty=False)
        if not isinstance(detail, dict) or not isinstance(detail.get("expires_at"), str) \
                or isinstance(detail.get("duration_s"), bool) \
                or not isinstance(detail.get("duration_s"), int) or detail["duration_s"] < 0:
            return self._out(dirty=False)
        self.session = {"expires_at": detail["expires_at"], "duration_s": detail["duration_s"]}
        return self._out()

    def _prompt_refusal(self, now, reason, detail):
        """The driver asked for something else before the prompt, or the
        prompt did not come: the attempt ends with the code never sent
        (RB-A2-05) — the driver is stopped, the profile waits again, the
        supervisor stays up. Only an attempt in progress can end this way
        (a late event of a stopped attempt is ignored)."""
        if self.state != "connecting":
            return self._out(dirty=False)
        actions = []
        if self.front_up:
            actions.append("stop-front")
        self.front_up = False
        self.tunnel_ready = False
        self.session = None  # no session was ever established (B-011)
        self._enter("awaiting-otp", now, reason)
        self.next_probe = now + self.interval
        self.connect_deadline = None
        self.notes.append("%s (%s): the driver is stopped, the code was not sent" % (reason, detail or "no label"))
        return self._out(*actions + ["stop-driver"])

    def _on_routes_ok(self, now, detail):
        if self.state != "connecting" or not self.tunnel_ready:
            return self._out(dirty=False)
        changed = self.reason == "routes-unexpected"
        if changed:
            self.reason = None
        return self._out("canary-tunnel", dirty=changed)

    def _on_routes_unexpected(self, now, detail):
        if self.state != "connecting" or not self.tunnel_ready:
            return self._out(dirty=False)
        if self.reason != "routes-unexpected":
            self.notes.append("routes unexpected: %s" % detail)
        self.reason = "routes-unexpected"
        self.next_probe = now + self.interval  # re-checked at the next interval
        return self._out()

    def _on_canary_tunnel_ok(self, now, detail):
        if self.state != "connecting" or not self.tunnel_ready:
            return self._out(dirty=False)
        self._record_canary(True, now, detail, "tunnel")
        if self.reason == "canary-failed":
            self.reason = None
        return self._out("start-front")  # the canary record changed: write the state

    def _on_canary_tunnel_fail(self, now, detail):
        if self.state != "connecting" or not self.tunnel_ready:
            return self._out(dirty=False)
        self._record_canary(False, now, None, "tunnel")
        if self.reason != "canary-failed":
            self.notes.append("tunnel canary failed: %s" % detail)
        self.reason = "canary-failed"
        self.next_probe = now + self.interval  # retried at the next interval
        return self._out()

    def _on_listener_ok(self, now, detail):
        if self.state != "connecting" or not self.tunnel_ready:
            return self._out(dirty=False)
        self.front_up = True
        self.failures = 0
        self._enter("up", now)
        self.next_probe = now + self.interval
        return self._out()

    def _on_listener_fail(self, now, detail):
        if self.state != "connecting":
            return self._out(dirty=False)
        self.front_up = False
        self.reason = str(detail) if detail else "front-listener-failed"
        self.next_probe = now + self.interval
        self.notes.append("front not up: %s" % self.reason)
        return self._out()

    def _on_front_exited(self, now, detail):
        if self.state != "up":
            return self._out(dirty=False)
        self.front_up = False
        self.failures = 0
        self._enter("connecting", now, "front-exited")
        self.next_probe = now + self.interval
        self.notes.append("front exited: %s" % detail)
        return self._out("stop-front")

    def _on_canary_front_ok(self, now, detail):
        if self.state != "up":
            return self._out(dirty=False)
        self._record_canary(True, now, detail, "front")
        self.failures = 0
        return self._out()  # the canary record changed: write the state

    def _on_canary_front_fail(self, now, detail):
        if self.state != "up":
            return self._out(dirty=False)
        self._record_canary(False, now, None, "front")
        self.failures += 1
        if self.failures < self.threshold:
            self.notes.append("front canary failed (%d/%d): %s" % (self.failures, self.threshold, detail))
            return self._out()
        self.front_up = False
        self.failures = 0
        self._enter("connecting", now, "canary-failed")
        self.next_probe = now + self.interval
        self.notes.append("front stopped after %d canary failures: %s" % (self.threshold, detail))
        return self._out("stop-front")


def _iso(seconds):
    if seconds is None:
        return None
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- probes (standard library only; the DNS codec is vpnlib.dnsprobe) -------

class ProbeError(Exception):
    """A probe could not be performed; the message never carries secrets."""


def _is_ipv4(text):
    try:
        socket.inet_pton(socket.AF_INET, text)
        return True
    except (OSError, ValueError):
        return False


def _dns_message(exc):
    """The supervisor's own refusal names for the reasons of the codec."""
    if exc.reason == "not-ascii":
        return "dns: the canary name is not ASCII"
    if exc.reason == "short":
        return "dns: short reply"
    if exc.reason == "malformed":
        return "dns: malformed name"
    return "dns: %s" % exc  # id-mismatch, not-response, truncated


def _dns_query(server, name, timeout, port=53):
    """One A query to ``server`` (the profile's DNS, UDP 53) through the
    shared codec ``vpnlib.dnsprobe``: the first A address or ``ProbeError``.
    Nothing else is consulted — no system resolver, no fallback."""
    try:
        rcode, addresses = dnsprobe.query(server, name, port=port, timeout=timeout)
    except dnsprobe.DnsError as exc:
        raise ProbeError(_dns_message(exc))
    except OSError as exc:
        raise ProbeError("dns %s: %s" % (server, type(exc).__name__))
    if rcode:
        raise ProbeError("dns: rcode %d" % rcode)
    if not addresses:
        raise ProbeError("dns: no A record for the canary name")
    return addresses[0]


def canary_address(profile, timeout):
    """``(address, detail)`` of the canary host: a literal as is; otherwise
    the manifest's ``hosts`` pin; otherwise the profile's DNS servers in
    order (reached through the tunnel by the routing table)."""
    host = profile.canary_host
    if _is_ipv4(host):
        return host, "literal"
    if host in profile.hosts:
        return profile.hosts[host], "hosts-pin"
    last = "no DNS server"
    for server in profile.dns_servers:
        try:
            return _dns_query(server, host, timeout), "dns"
        except ProbeError as exc:
            last = str(exc)
    raise ProbeError(last)


def _http_status(sock, path, host, expect):
    request = "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)
    sock.sendall(request.encode("ascii"))
    data = b""
    while b"\r\n" not in data and len(data) < 1024:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    parts = data.split(b"\r\n", 1)[0].split(b" ")
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProbeError("http: no status line")
    code = int(parts[1])
    if code != int(expect):
        raise ProbeError("http: status %d, expected %d" % (code, expect))


def _http_check(sock, profile, address):
    if profile.canary_http_path is None or profile.canary_http_expect is None:
        return
    _http_status(sock, profile.canary_http_path, profile.canary_name or address, profile.canary_http_expect)


def canary_through_tunnel(profile, timeout):
    """``(ok, rtt_ms | failure text)``: TCP connect to the canary through
    the tunnel (the routing table decides), optional HTTP GET."""
    started = time.monotonic()
    try:
        address, _how = canary_address(profile, timeout)
        sock = socket.create_connection((address, profile.canary_port), timeout=timeout)
        try:
            _http_check(sock, profile, address)
        finally:
            sock.close()
    except (ProbeError, OSError) as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
    return True, int((time.monotonic() - started) * 1000)


def _recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ProbeError("socks: connection closed")
        data += chunk
    return data


def socks5_connect(sock, host, name, port):
    """SOCKS5 CONNECT without authentication; the domain address type when a
    name is given (the front resolves it), IPv4 otherwise."""
    sock.sendall(b"\x05\x01\x00")
    greeting = _recv_exact(sock, 2)
    if greeting != b"\x05\x00":
        raise ProbeError("socks: greeting %r" % greeting)
    if name:
        encoded = name.encode("idna")
        request = b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded
    else:
        request = b"\x05\x01\x00\x01" + socket.inet_aton(host)
    sock.sendall(request + struct.pack("!H", port))
    reply = _recv_exact(sock, 4)
    if reply[1] != 0:
        raise ProbeError("socks: reply %d" % reply[1])
    atyp = reply[3]
    if atyp == 1:
        _recv_exact(sock, 4)
    elif atyp == 3:
        _recv_exact(sock, _recv_exact(sock, 1)[0])
    elif atyp == 4:
        _recv_exact(sock, 16)
    else:
        raise ProbeError("socks: address type %d" % atyp)
    _recv_exact(sock, 2)


def canary_through_front(profile, timeout):
    """``(ok, rtt_ms | failure text)``: SOCKS5 CONNECT to the front's
    listener for the canary, optional HTTP GET through the tunnel it opens."""
    started = time.monotonic()
    try:
        sock = socket.create_connection((profile.listener_address, profile.listener_port), timeout=timeout)
        try:
            socks5_connect(sock, profile.canary_host, profile.canary_name, profile.canary_port)
            _http_check(sock, profile, profile.canary_host)
        finally:
            sock.close()
    except (ProbeError, OSError) as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
    return True, int((time.monotonic() - started) * 1000)


# ---- runtime -------------------------------------------------------------------

HOSTS_BEGIN = "# BEGIN g9s-vpn (managed by the sidecar supervisor)"
HOSTS_END = "# END g9s-vpn"
PANEL_SOURCE = "/etc/g9s/files/vpn-manifest-%s"
LOCAL_SOURCE = "/etc/g9s/vpn/profiles/%s.yaml"
PANEL_DIR = "/etc/g9s/files"
LOCAL_DIR = "/etc/g9s/vpn/profiles"
PANEL_PREFIX = "vpn-manifest-"
# The driver's files of Path A (design 63-path-a-delivery.md section 1, B-A2-12):
# the names never start with the manifest prefix.
DRIVER_CONFIG_KEY = "/etc/g9s/files/vpn-driver-%s-config"
CREDENTIAL_KEY = "/etc/g9s/files/vpn-cred-%s-%s"


def _atomic_write(path, text, mode):
    """A file of the tmpfs work directory: tmp in the same directory, rename."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _write_in_place(path, text):
    """A file Docker manages (``/etc/resolv.conf``, ``/etc/hosts`` are bind
    mounts in the container): written through the existing descriptor, never
    by rename — a rename over a mount point is ``EBUSY``. Regular file only,
    never through a symlink; the data is on the file before the call returns.
    Any failure raises ``OSError`` (the caller dies loudly)."""
    flags = os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
        data = text.encode("utf-8")
        offset = 0
        while offset < len(data):
            offset += os.write(fd, data[offset:])
        os.fsync(fd)
    finally:
        os.close(fd)


def write_managed(path, text, mode=0o644):
    """In place when the file is there (a Docker-managed file; a symlink is
    "there" too and is refused by the in-place writer, never followed);
    otherwise a new file, written atomically."""
    if os.path.lexists(path):
        _write_in_place(path, text)
    else:
        _atomic_write(path, text, mode)


class InitFailure(Exception):
    """The container cannot start: ``reason`` is the code written to the state
    file (``manifest-set``, ``descriptor-drift``, ``driver-config-missing``,
    ...), ``message`` the detail for the log."""

    def __init__(self, reason, message):
        super().__init__("%s: %s" % (reason, message))
        self.reason = reason
        self.message = message


def _listdir_or_absent(listdir, directory):
    """The names of ``directory``; an absent directory (a source not mounted
    in this delivery — ``ENOENT``) is an empty listing. Any other failure
    (``EACCES``, ``EIO``, ...) means the set cannot be verified: it is never
    read as "no profiles here"."""
    try:
        return listdir(directory)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise InitFailure("manifest-set", "cannot list %s: %s" % (directory, exc.strerror or exc))


def _present(stat, path):
    """``os.stat`` through ``stat``: True when ``path`` exists, False when it
    does not (``ENOENT``); any other error is a set that cannot be verified."""
    try:
        stat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise InitFailure("manifest-set", "cannot stat %s: %s" % (path, exc.strerror or exc))


def collect_manifests(profile_id, stat=os.stat, listdir=os.listdir,
                      panel_dir=PANEL_DIR, local_dir=LOCAL_DIR):
    """``{id: (source, path)}`` of the whole active set as this container sees
    it: every profile file of the local mount and every panel file. Exactly
    one delivery exists in a compose variant — the panel files (Path A) or
    the directory bind (standalone) — so two sources of one profile is
    ``manifest-set`` (Amendment A-6 (4): no precedence, no merge). Only an
    absent directory is an empty source; every other error of listing or
    stat fails the init with ``manifest-set`` — a set that cannot be read
    completely is never validated as if it were complete. A profile present
    in neither source is ``manifest-set`` (V170)."""
    ids = {profile_id}
    for directory, prefix, suffix in ((local_dir, "", ".yaml"), (panel_dir, PANEL_PREFIX, "")):
        for name in _listdir_or_absent(listdir, directory):
            if name.startswith("."):
                continue
            if prefix and name.startswith(prefix):
                ids.add(name[len(prefix):])
            elif suffix and name.endswith(suffix):
                ids.add(name[:-len(suffix)])
    sources = {}
    for pid in sorted(ids):
        panel = os.path.join(panel_dir, PANEL_PREFIX + pid)
        local = os.path.join(local_dir, pid + ".yaml")
        in_panel, in_local = _present(stat, panel), _present(stat, local)
        if in_panel and in_local:
            raise InitFailure("manifest-set", "manifest of %s is in two sources: %s and %s" % (pid, panel, local))
        if in_panel:
            sources[pid] = ("panel", panel)
        elif in_local:
            sources[pid] = ("local", local)
        else:
            raise InitFailure("manifest-set", "V170 manifest of %s is in neither source" % pid)
    return sources


def load_set(sources, profile_id, vpnlib, warnings=None):
    """Validates the whole set with ``vpnlib.load_and_validate`` and returns
    the profiles sorted by id. Every violation — a rejected set, a validator
    that cannot run, or the container's own profile missing from the set —
    is ``manifest-set``; nothing is started on it. There is no set descriptor
    in a sidecar: a profile added later changes only its own sidecar, the
    networks and the router (D-004 (в)), and the set is not re-validated
    after the start — a new tunnel is validated at its own start."""
    paths = [path for _source, path in sources.values()]
    try:
        profiles = vpnlib.load_and_validate(paths, warnings=warnings)
    except vpnlib.ManifestError as exc:
        raise InitFailure("manifest-set", "the set is rejected: %s" % exc)
    except vpnlib.ManifestSetupError as exc:
        raise InitFailure("manifest-set", "the validator could not run: %s" % exc.message)
    if profile_id not in [profile.id for profile in profiles]:
        raise InitFailure("manifest-set", "profile %s is not in the set %s" % (profile_id, [p.id for p in profiles]))
    return profiles


def _tail(text, limit=300):
    return " ".join(text.split())[-limit:]


# ---- the driver's files in Path A (B-A2-13) -----------------------------------

def panel_files(profile, panel_dir=PANEL_DIR):
    """``[(name in the driver directory, path of the panel file)]`` of the
    profile's driver files: the config under its own name, every credential
    slot under the name the manifest gives it."""
    files = []
    if profile.config is not None:
        files.append((profile.config, DRIVER_CONFIG_KEY % profile.id))
    for slot, name in profile.credentials.items():
        files.append((name, CREDENTIAL_KEY % (profile.id, slot)))
    return [(target, os.path.join(panel_dir, os.path.basename(source))) for target, source in files]


def check_driver_files(profile, panel_dir=PANEL_DIR, stat=os.stat):
    """Path A init: every driver file of the panel is present and not empty
    — otherwise ``InitFailure`` (``driver-config-missing`` or
    ``credentials-missing``): an erased or never uploaded value is a visible
    refusal before anything starts (A-8 (4), RB-A2-02). An empty file is a
    missing value: the panel writes what the operator entered."""
    missing = None
    for name, path in panel_files(profile, panel_dir):
        try:
            empty = stat(path).st_size == 0
        except FileNotFoundError:
            empty = True
        except OSError as exc:
            raise InitFailure("driver-config-missing" if name == profile.config else "credentials-missing",
                              "cannot read %s: %s" % (path, exc.strerror or exc))
        if empty:
            if name == profile.config:
                return "driver-config-missing", "the panel file %s is missing or empty" % path
            missing = ("credentials-missing", "the panel file %s is missing or empty" % path)
    if missing is not None:
        return missing
    return None


def materialize_driver_dir(profile, target, panel_dir=PANEL_DIR):
    """Path A (B-A2-13): ``target`` is rebuilt from the panel files — the
    directory ``0700``, every file a byte copy under its manifest name with
    mode ``0600`` (the bytes are never interpreted here). Called at every
    driver start, so a value written into the live container is read at the
    next start. ``InitFailure`` names the first missing or empty file."""
    problem = check_driver_files(profile, panel_dir)
    if problem is not None:
        raise InitFailure(*problem)
    if os.path.lexists(target):
        shutil.rmtree(target)  # the directory of the previous start: ours alone
    os.makedirs(target, mode=0o700)
    os.chmod(target, 0o700)
    for name, source in panel_files(profile, panel_dir):
        with open(source, "rb") as handle:
            data = handle.read()
        _write_bytes(os.path.join(target, name), data, 0o600)
    return target


def _write_bytes(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        os.fchmod(fd, mode)
        offset = 0
        while offset < len(data):
            offset += os.write(fd, data[offset:])
    finally:
        os.close(fd)


# ---- attempts, the code, the previous exit ------------------------------------

class RateLimiter:
    """Attempts of one profile (B-A2-09): at most ``limit`` accepted
    ``connect`` per ``window`` seconds and at least ``gap`` seconds between
    two — the scenario is a double send and a code brute force that locks
    the account at the gateway. Memory only: a container restart resets it.
    ``now`` is injected; ``check`` and ``record`` are two calls because the
    main loop checks before the transition and records after it."""

    def __init__(self, window=ATTEMPT_WINDOW, limit=ATTEMPT_LIMIT, gap=ATTEMPT_GAP):
        self.window, self.limit, self.gap = float(window), int(limit), float(gap)
        self.marks = collections.deque()

    def check(self, now):
        """``(ok, seconds until it would be allowed)``; the seconds are 0
        when allowed, at least 1 otherwise (``retry_after``)."""
        self._forget(now)
        retry_after = 0.0
        if self.marks and now - self.marks[-1] < self.gap:
            retry_after = self.gap - (now - self.marks[-1])
        if len(self.marks) >= self.limit:
            retry_after = max(retry_after, self.window - (now - self.marks[0]))
        return not retry_after, (max(1, int(retry_after + 0.999)) if retry_after else 0)

    def record(self, now):
        self._forget(now)
        self.marks.append(now)

    def view(self, now):
        """The ``attempts`` object of the state and of ``status``."""
        ok, retry_after = self.check(now)
        return {"window_s": int(self.window), "limit": self.limit, "used": len(self.marks),
                "next_allowed_in": 0 if ok else retry_after}

    def _forget(self, now):
        while self.marks and now - self.marks[0] >= self.window:
            self.marks.popleft()


def redact(line, secret):
    """``(line, leaked)`` of one journal line against the one-time code
    (design 61-control-plane.md section 6): when ``secret`` is not empty and
    occurs in ``line`` (an exact ``bytes`` find — the code is a short string
    without spaces), the line is replaced by the marker and ``leaked`` is
    True; otherwise the line is returned unchanged. Works on ``bytes`` and
    on ``str`` alike (the secret is converted to the line's type)."""
    if not secret:
        return line, False
    if isinstance(line, str):
        needle = bytes(secret).decode("utf-8", "replace")
        return (REDACTION_MARK.decode("ascii"), True) if needle in line else (line, False)
    needle = bytes(secret)
    return (REDACTION_MARK, True) if needle in line else (line, False)


def read_last_exit(path):
    """``(reason, at)`` written by the previous run of this container
    (RB-A2-01), or ``None`` when there is none; a file that is not the
    document of schema 1 is removed and reported as ``("invalid", None)``
    — never read as a reason."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return ("invalid", None)
    if not isinstance(document, dict) or document.get("schema") != 1 \
            or not isinstance(document.get("reason"), str) or not document["reason"]:
        return ("invalid", None)
    return document["reason"], document.get("at")


def write_last_exit(path, reason, now):
    """The reason of this exit in the container layer (``/var/lib`` survives
    a restart, not a recreation — a recreated container starts clean)."""
    _atomic_write(path, json.dumps({"schema": 1, "reason": reason, "at": _iso(now)}, sort_keys=True) + "\n", 0o644)


def remove_last_exit(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def peer_allowed(address, subnet):
    """The control endpoint accepts the router only (B-A2-03): the client's
    address must be inside the proxy subnet of the profile — the kernel rule
    says the same; this is the second check, in the application."""
    try:
        return ipaddress.ip_address(address) in subnet
    except ValueError:
        return False


# ---- the runtime ----------------------------------------------------------------

class Command:
    """One command of the control endpoint on its way through the queue:
    ``verb`` is ``connect`` (with the code as ``str``, for one attempt) or
    ``stop``; the main loop sets ``result`` — ``(http status, body)`` —
    and the handler waits for it."""

    def __init__(self, verb, code=None):
        self.verb = verb
        self.code = code
        self.event = threading.Event()
        self.result = None

    def reply(self, result):
        self.result = result
        self.event.set()

    def wait(self, timeout):
        return self.event.wait(timeout)


def _error_body(code, message, retry_after=None):
    error = {"code": code, "message": message}
    if retry_after is not None:
        error["retry_after"] = int(retry_after)
    return {"error": error}


COMMAND_PENDING = (503, _error_body("command-pending", "the command is queued; the result is read from status"))


class Runtime:
    """Performs the actions of ``Core`` on the container and owns the
    control endpoint's queue: the main loop (``loop``) is the only thread
    that touches ``Core``; the handler threads only submit ``Command``s."""

    def __init__(self, paths=None, run=subprocess.run, clock=None):
        self.paths = dict(paths or adapters.default_paths())
        self.run = run
        self.clock = clock or time.time
        self.profile = None
        self.profile_id = None
        self.source = None
        self.sha = None
        self.delivery = None  # "bind" (standalone) or "panel" (Path A)
        self.adapter = None
        self.core = None
        self.proc = None
        self.front = None
        self.last_event_key = None
        self.last_connect = None
        self.pending_connect = None
        self.commands = queue.Queue()
        self.wake = threading.Event()
        self.limiter = RateLimiter()
        self.code = None  # the bytearray of the current attempt, None outside attempts
        self.otp_in_logs = False
        self.ring = collections.deque(maxlen=LOG_LINES)
        self.pty = None
        self.driver_stopped_by_us = False
        self.last_exit = None
        self.server = None
        self.executed_on = None  # the thread that executed the last command (the main loop only)

    # ---- journal ------------------------------------------------------------

    def log(self, message, source="supervisor"):
        """One journal line: redacted against the code of the current attempt
        (a hit raises ``otp_in_logs`` until the next attempt), kept in the
        ring buffer behind ``logs`` and written to stderr."""
        line, leaked = redact(message, self.code if self.code else b"")
        if leaked:
            self.otp_in_logs = True
        text = "%s[%s]: %s" % (source, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), line)
        self.ring.append(text)
        sys.stderr.write(text + "\n")
        sys.stderr.flush()

    def driver_line(self, line):
        self.log(line.decode("utf-8", "replace"), source="driver")

    def die(self, reason, detail="", code=1):
        """Stops the container before or during init: ``reason`` is the code
        the state file carries, ``detail`` the line for the log."""
        self.log("FATAL %s%s" % (reason, (": " + detail) if detail else ""))
        if self.profile_id is not None:
            self.write_state(override_state="init-failed" if self.core is None or self.core.state is None else None,
                             override_reason=reason)
        raise SystemExit(code)

    # ---- init ---------------------------------------------------------------

    def load_manifest(self):
        env = os.environ
        profile_id = env.get("G9S_PROFILE")
        if not profile_id:
            self.die("profile-env", "G9S_PROFILE is not set")
        self.profile_id = profile_id
        try:
            import vpnlib
        except ImportError as exc:
            self.die("vpnlib", "vpnlib is not importable: %s" % exc)
        # The whole set is validated before anything starts (D-004 (ж)): the
        # manifests of every profile are mounted read-only in this container —
        # the panel files (Path A) or one directory bind (standalone); two
        # sources of one profile are refused. A sidecar carries no set
        # descriptor on purpose.
        try:
            sources = collect_manifests(profile_id)
            profiles = load_set(sources, profile_id, vpnlib)
        except InitFailure as exc:
            self.die(exc.reason, exc.message)
        by_id = {profile.id: profile for profile in profiles}
        for pid in sorted(by_id):
            source, path = sources[pid]
            with open(path, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            self.log("manifest-source: %s=%s sha256=%s" % (pid, source, digest[:12]))
        profile = by_id[profile_id]
        self.source, path = sources[profile_id]
        with open(path, "rb") as handle:
            self.sha = hashlib.sha256(handle.read()).hexdigest()
        expected = env.get("G9S_PROFILE_DESCRIPTOR")
        if expected is None:
            self.die("descriptor-drift", "G9S_PROFILE_DESCRIPTOR is not set")
        if vpnlib.descriptor(profile) != expected:
            self.die("descriptor-drift", "V140: profile descriptor %s, compose has %s (regenerate the compose files)"
                     % (vpnlib.descriptor(profile), expected))
        front_port = env.get("G9S_FRONT_PORT")
        if front_port and int(front_port) != profile.listener_port:
            self.die("front-port-mismatch", "G9S_FRONT_PORT %s, manifest %d" % (front_port, profile.listener_port))
        self.profile = profile
        self.core = Core(profile.otp, profile.canary_interval, profile.canary_retries, profile.tun,
                         profile.connect_timeout)
        # The reason of the previous exit survives the restart in the container
        # layer (RB-A2-01): read once, then removed — the next attempt is clean.
        self.last_exit = read_last_exit(self.paths["last_exit"])
        if self.last_exit is not None:
            remove_last_exit(self.paths["last_exit"])
            if self.last_exit[0] == "invalid":
                self.log("WARN last-exit.json was not a schema-1 document: removed, no reason carried over")
                self.last_exit = None
            else:
                self.log("previous exit: %s at %s (shown in status until the next attempt)" % self.last_exit)
        # The driver's files: the read-only bind of the standalone delivery, or
        # the panel files of Path A (B-A2-13) — checked at init so that a
        # missing or erased value is ``init-failed`` on the project line at
        # once, materialised at every driver start.
        if os.path.isdir(self.paths["driver_dir"]):
            self.delivery = "bind"
        else:
            self.delivery = "panel"
            problem = check_driver_files(profile, self.paths["panel_dir"])
            if problem is not None:
                self.die(*problem)
            self.log("driver files: Path A (materialised from the panel files at every driver start)")

    def init_network(self):
        profile = self.profile
        table = linuxnet.parse_addr_show(linuxnet.addr_show(self.run))
        proxy_if = linuxnet.iface_of_addr(profile.listener_address, table)
        if proxy_if is None:
            self.die("proxy-address-missing", "%s is on no interface" % profile.listener_address)
        egress_if = linuxnet.iface_in_subnet(profile.egress_subnet, table)
        if egress_if is None:
            self.die("egress-address-missing", "no address inside %s" % profile.egress_subnet)
        self.log("interfaces: proxy=%s egress=%s" % (proxy_if, egress_if))
        try:
            detail = killswitch.apply(killswitch.render(profile, proxy_if, egress_if, CTL_PORT), self.run)
        except RuntimeError as exc:
            self.die("kill-switch", str(exc))
        self.log("kill-switch loaded: %s" % detail)
        try:
            write_managed(self.paths["resolv_conf"],
                          "".join("nameserver %s\n" % server for server in profile.dns_servers), 0o644)
            self.write_hosts()
        except OSError as exc:
            self.die("managed-file", "%s: %s" % (exc.filename or self.paths["resolv_conf"], exc.strerror))
        gateway, device = linuxnet.default_route(self.run)
        if device != egress_if:
            self.log("WARN the default route is on %s, not on the egress interface %s" % (device, egress_if))
        if profile.endpoint is not None:
            try:
                linuxnet.ip_route_replace(self.run, linuxnet.pinhole_command(profile, gateway, egress_if))
            except RuntimeError as exc:
                self.die("pinhole-route", str(exc))
            self.log("pinhole: %s/32 via %s dev %s" % (profile.endpoint.addr, gateway, egress_if))

    def write_hosts(self):
        path = self.paths["hosts"]
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except FileNotFoundError:
            text = "127.0.0.1 localhost\n"
        pattern = re.compile(re.escape(HOSTS_BEGIN) + r".*?" + re.escape(HOSTS_END) + r"\n?", re.S)
        text = pattern.sub("", text).rstrip("\n") + "\n"
        lines = [HOSTS_BEGIN]
        if self.profile.endpoint is not None:
            lines.append("%s %s" % (self.profile.endpoint.addr, self.profile.endpoint.host))
        for name, address in self.profile.hosts.items():
            lines.append("%s %s" % (address, name))
        lines.append(HOSTS_END)
        write_managed(path, text + "\n".join(lines) + "\n", 0o644)

    # ---- state and driver ---------------------------------------------------

    def driver_view(self):
        running = self.proc is not None and self.proc.poll() is None
        return {"running": running, "pid": self.proc.pid if running else None}

    def status(self):
        """The ``status`` object of the protocol (61-control-plane.md 2.1):
        non-secret facts only — the code is in no field."""
        view = self.core.view()
        return {
            "protocol": PROTOCOL, "component": "sidecar", "profile": self.profile.id,
            "state": view["state"], "since": view["since"], "tun": view["tun"], "reason": view["reason"],
            "otp": bool(self.profile.otp), "connect_timeout": self.profile.connect_timeout,
            "canary": view["canary"], "attempts": self.limiter.view(self.clock()),
            "driver": self.driver_view(), "otp_in_logs": self.otp_in_logs,
            "session": view["session"],
        }

    def write_state(self, override_state=None, override_reason=None):
        if self.core is not None:
            view = self.core.view()
        else:  # init failed before the profile was known
            view = {"state": None, "since": None, "tun": None, "reason": None,
                    "canary": {"ok": None, "at": None, "rtt_ms": None, "via": None}, "session": None}
        document = {
            "schema": SCHEMA,
            "profile": self.profile.id if self.profile is not None else self.profile_id,
            "state": override_state or view["state"],
            "since": view["since"],
            "tun": view["tun"] or (self.profile.tun if self.profile is not None else None),
            "driver": self.driver_view(),
            "manifest_source": self.source,
            "manifest_sha256": self.sha,
            "canary": view["canary"],
            "reason": override_reason or view["reason"],
            "otp": bool(self.profile.otp) if self.profile is not None else None,
            "attempts": self.limiter.view(self.clock()),
            "otp_in_logs": self.otp_in_logs,
            "session": view["session"],
        }
        try:
            _atomic_write(self.paths["state"], json.dumps(document, sort_keys=True) + "\n", 0o644)
        except OSError as exc:
            self.log("WARN state file not written: %s" % exc)

    def write_last_exit(self):
        """Before an exit with a reason (RB-A2-01). The container layer must
        take the file; if it does not, the loss is loud in the journal."""
        if self.core is None or self.core.exit_code is None or not self.core.reason:
            return
        try:
            write_last_exit(self.paths["last_exit"], self.core.reason, self.clock())
        except OSError as exc:
            self.log("WARN last-exit.json not written (%s): the reason %s will not survive a restart"
                     % (exc, self.core.reason))

    def begin_attempt(self, code):
        """The code of an accepted ``connect``: held as a ``bytearray`` until
        the outcome of the attempt, during which every journal line is
        redacted against it; the leak flag lives until the next attempt."""
        self.code = bytearray(code.encode("ascii"))
        self.otp_in_logs = False

    def wipe_code(self):
        if self.code is not None:
            for index in range(len(self.code)):
                self.code[index] = 0
            self.code = None

    def start_driver(self):
        profile = self.profile
        os.makedirs(self.paths["work"], mode=0o700, exist_ok=True)  # a tmpfs mount in compose
        if self.delivery == "panel":
            try:
                self.paths["driver_dir"] = materialize_driver_dir(profile, self.paths["materialized_dir"],
                                                                  self.paths["panel_dir"])
            except InitFailure as exc:
                self.die(exc.reason, exc.message)
            except OSError as exc:
                self.die("driver-materialize", "%s: %s" % (exc.filename or self.paths["materialized_dir"], exc.strerror))
            self.log("driver files materialised into %s: %s" % (
                self.paths["driver_dir"], ", ".join(name for name, _p in panel_files(profile, self.paths["panel_dir"]))))
        try:
            adapter_class = adapters.get(profile.kind)
            self.adapter = adapter_class()
            self.adapter.prepare(profile, self.paths)
        except (adapters.AdapterError, OSError) as exc:
            self.die("driver-prepare", str(exc))
        argv = self.adapter.argv(profile, self.paths)
        self.log("driver argv: %s" % " ".join(argv))
        env = dict(os.environ, **self.adapter.env(profile))
        self.driver_stopped_by_us = False
        try:
            if profile.otp:
                # The driver's terminal belongs to the supervisor: the code is
                # written only after the adapter's prompt (pty_driver.py).
                self.pty = pty_driver.PtyDriver(self.adapter, self.code, self.driver_line, self.log,
                                                profile.connect_timeout)
                self.proc = self.pty.start(argv, env)
            else:
                self.proc = subprocess.Popen(argv, env=env)
        except OSError as exc:
            self.die("driver-start", str(exc))
        self.log("driver started: pid %d%s" % (self.proc.pid, " (on the supervisor's terminal)" if profile.otp else ""))

    def stop_driver(self, reason=None):
        """Ends the driver of this attempt: asked to terminate (killed when it
        ignores the term), its terminal closed, the code zeroed."""
        self.driver_stopped_by_us = True
        if self.pty is not None:
            driver, self.pty = self.pty, None
            driver.stop()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=FRONT_STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if reason:
            self.log("driver stopped (%s)" % reason)
        self.wipe_code()

    # ---- the loop -----------------------------------------------------------

    def loop(self):
        while True:
            now = self.clock()
            actions = []
            actions += self.run_commands(now)
            actions += self.poll_terminal(now)
            if self.proc is not None and self.proc.poll() is not None and self.core.exit_code is None \
                    and not self.driver_stopped_by_us:
                self.log("driver exited with code %s" % self.proc.returncode)
                actions += self.core.event(
                    "driver-exited", now,
                    self.proc.returncode if self.proc.returncode is not None else 1)  # 0 is a code too
            actions += self.poll_hook(now)
            if self.proc is not None and self.core.tunnel_ready and not linuxnet.device_exists(self.run, self.profile.tun):
                self.log("device %s is gone" % self.profile.tun)
                actions += self.core.event("device-gone", now)
            if self.front is not None and self.front.poll() is not None and self.core.front_up:
                actions += self.core.event("front-exited", now, "code %s" % self.front.returncode)
            actions += self.core.tick(now)
            if not self.perform(actions):
                return
            self.wake.wait(POLL_SECONDS)
            self.wake.clear()

    def submit(self, command, wait=COMMAND_WAIT):
        """The handler's side of the queue (RB-A2-06): the command goes to
        the main loop, which owns ``Core``; the result is awaited up to
        ``wait`` seconds, then ``503 command-pending`` — the client learns
        the outcome by polling ``status``."""
        self.commands.put(command)
        self.wake.set()
        if not command.wait(wait):
            return COMMAND_PENDING
        return command.result

    def run_commands(self, now):
        """The main loop's side of the queue: every pending command, one at
        a time — the rate limit and the state transition are one step here."""
        actions = []
        while True:
            try:
                command = self.commands.get_nowait()
            except queue.Empty:
                break
            self.executed_on = threading.current_thread().name
            try:
                actions += self.execute(command, now)
            except Exception as exc:  # the handler must get an answer, and the failure is in the journal
                self.log("WARN command %s failed: %s: %s" % (command.verb, type(exc).__name__, exc))
                command.reply((500, _error_body("internal", type(exc).__name__)))
        return actions

    def execute(self, command, now):
        """``actions`` of one command; ``command.reply`` carries its answer.
        The verdict is asked first (no change), the limit checked, then the
        transition committed — all on the main loop's thread."""
        name = command.verb
        verdict, _actions = self.core.command(name, now, accept=False)
        if verdict == "accepted" and name == "connect":
            allowed, retry_after = self.limiter.check(now)
            if not allowed:
                command.reply((429, _error_body("rate-limited",
                                                "at most %d attempts per %d s, %d s apart (B-A2-09)"
                                                % (self.limiter.limit, int(self.limiter.window), int(self.limiter.gap)),
                                                retry_after)))
                return []
        if verdict == "accepted":
            verdict, actions = self.core.command(name, now)
            if name == "connect":
                self.limiter.record(now)
                self.begin_attempt(command.code)
            command.reply((202, {"protocol": PROTOCOL, "accepted": True, "state": self.core.state}))
            return actions
        if verdict == "stopped":
            command.reply((200, {"protocol": PROTOCOL, "state": self.core.state}))
        elif verdict == "not-awaiting":
            command.reply((409, _error_body("not-awaiting", "the profile is up")))
        elif verdict == "attempt-in-progress":
            command.reply((409, _error_body("attempt-in-progress", "the driver of this attempt is already running")))
        elif verdict == "not-an-otp-profile":
            command.reply((400, _error_body("not-an-otp-profile", "connect and stop are defined for otp profiles only")))
        elif verdict == "unavailable":
            command.reply(COMMAND_PENDING)
        else:
            command.reply((400, _error_body("bad-request", "unknown command %r" % name)))
        return []

    def poll_terminal(self, now):
        """Events the reader thread of the driver's terminal put up: the
        outcomes of the prompt (the attempt ends with the code never sent,
        RB-A2-05) and the session term of the driver's line (B-011) — the
        queue carries more than the outcomes of the prompt, and this runs in
        every state of the main loop, not only while the code is awaited."""
        if self.pty is None:
            return []
        actions = []
        while True:
            try:
                name, detail = self.pty.events.get_nowait()
            except queue.Empty:
                break
            self.log("driver terminal: %s (%s)" % (name, detail))
            actions += self.core.event(name, now, detail)
        return actions

    def poll_hook(self, now):
        if self.pending_connect is not None and linuxnet.device_exists(self.run, self.profile.tun):
            event, self.pending_connect = self.pending_connect, None
            self.last_connect = event
            self.log("driver connect on %s (device now present)" % event.get("tun"))
            return self.core.event("connect", now, event)
        try:
            with open(self.paths["driver_json"], "r", encoding="utf-8") as handle:
                event = json.load(handle)
        except (OSError, ValueError):
            return []
        key = (event.get("event"), event.get("at"), event.get("pid"))
        if key == self.last_event_key:
            return []
        self.last_event_key = key
        name = event.get("event")
        if name == "connect":
            if not linuxnet.device_exists(self.run, self.profile.tun):
                if self.pending_connect is None:
                    self.log("connect event recorded, device not present yet: waiting")
                self.pending_connect = event
                return []
            self.last_connect = event
            self.log("driver connect on %s" % event.get("tun"))
            return self.core.event("connect", now, event)
        if name in ("disconnect", "pre-init"):
            if name == "disconnect":
                self.pending_connect = None
            self.log("driver %s" % name)
            return self.core.event(name, now, event)
        self.log("driver event %r ignored" % name)
        return []

    def perform(self, actions):
        """Performs the actions; ``False`` once the supervisor must exit.
        Events raised while performing are performed in turn (the chain
        routes -> canary -> front is at most four deep)."""
        more = []
        for action in actions:
            if action.kind == "write-state":
                self.write_state()
            elif action.kind == "start-driver":
                self.start_driver()
            elif action.kind == "apply-link":
                self.apply_link()
            elif action.kind == "check-routes":
                more += self.check_routes(time.time())
            elif action.kind == "canary-tunnel":
                ok, detail = canary_through_tunnel(self.profile, self.profile.canary_timeout)
                more += self.core.event("canary-tunnel-ok" if ok else "canary-tunnel-fail", time.time(), detail)
            elif action.kind == "start-front":
                ok, detail = self.start_front()
                more += self.core.event("listener-ok" if ok else "listener-fail", time.time(), detail)
            elif action.kind == "canary-front":
                ok, detail = canary_through_front(self.profile, self.profile.canary_timeout)
                more += self.core.event("canary-front-ok" if ok else "canary-front-fail", time.time(), detail)
            elif action.kind == "stop-front":
                self.stop_front()
            elif action.kind == "stop-driver":
                if self.proc is not None and self.proc.poll() is None:
                    self.log("driver asked to terminate (%s)" % self.core.reason)
                self.stop_driver()
            elif action.kind == "exit":
                self.log("exiting with code %s (%s)" % (action.detail, self.core.reason))
                self.write_last_exit()
                self.write_state()
                return False
        if self.pty is not None and self.proc is not None and self.proc.poll() is not None:
            self.stop_driver()  # the driver left its terminal: close it, zero the code of the attempt
        for note in self.core.notes:
            self.log(note)
        self.core.notes = []
        if more:
            return self.perform(more)
        return True

    def apply_link(self):
        for command in self.adapter.link_setup(self.profile, self.last_connect or {}):
            if command[0] == "link-up":
                args = ["ip", "link", "set", "dev", command[1], "up"]
            elif command[0] == "addr":
                args = ["ip", "addr", "replace", command[1], "dev", command[2]]
            else:
                continue
            result = self.run(args, capture_output=True, text=True)
            if result.returncode != 0:
                self.log("WARN link step failed: %s: %s" % (" ".join(args), _tail(result.stderr)))

    def check_routes(self, now):
        profile, run, tun = self.profile, self.run, self.profile.tun
        gateway = self.adapter.gateway_from_event(self.last_connect or {}, profile)
        problems = []
        for args in linuxnet.route_commands(profile, tun, gateway):
            try:
                linuxnet.ip_route_replace(run, args)
            except RuntimeError as exc:
                problems.append(str(exc))
        actual = linuxnet.routes_through(run, tun)
        expected = linuxnet.expected_routes(profile)
        if actual != expected:
            problems.append("through %s: actual %s, expected %s" % (tun, sorted(actual), sorted(expected)))
        defaults = linuxnet.parse_defaults(linuxnet.default_routes(run))
        if profile.tunnel_all_allowed:
            if not defaults or any(device != tun for _gateway, device in defaults):
                problems.append("default routes: %s, all must be via %s" % (defaults, tun))
        elif not any(device != tun for _gateway, device in defaults):
            problems.append("no default route outside the tunnel")
        if problems:
            return self.core.event("routes-unexpected", now, "; ".join(problems))
        return self.core.event("routes-ok", now)

    def listener_open(self):
        try:
            sock = socket.create_connection((self.profile.listener_address, self.profile.listener_port), timeout=1)
        except OSError:
            return False
        sock.close()
        return True

    def start_front(self):
        profile, front_dir = self.profile, self.paths["front_dir"]
        if self.front is not None and self.front.poll() is None:
            # One listener, never two: a second start would leave the first
            # process orphaned and serving (found on the stand).
            self.log("WARN front already running (pid %d): not started again" % self.front.pid)
            return False, "front-already-running"
        try:
            from vpnlib import frontconf
        except ImportError as exc:
            return False, "frontconf import: %s" % exc
        try:
            _atomic_write(os.path.join(front_dir, frontconf.CONFIG_NAME), frontconf.render(profile), 0o644)
            result = self.run(["mihomo", "-t", "-d", front_dir], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, "front-config-test: %s" % type(exc).__name__
        if result.returncode != 0:
            return False, "front-config-test: %s" % _tail(result.stdout + result.stderr)
        try:
            self.front = subprocess.Popen(["mihomo", "-d", front_dir])
        except OSError as exc:
            return False, "front-start: %s" % exc
        deadline = time.monotonic() + FRONT_LISTEN_TIMEOUT
        while time.monotonic() < deadline:
            if self.front.poll() is not None:
                code = self.front.returncode
                self.front = None
                return False, "front-exited: code %s" % code
            if self.listener_open():
                self.log("front listening on %s:%d" % (profile.listener_address, profile.listener_port))
                return True, None
            time.sleep(0.2)
        self.stop_front()
        return False, "front-listener-timeout"

    def stop_front(self):
        if self.front is None:
            return
        front, self.front = self.front, None
        if front.poll() is None:
            front.terminate()
            try:
                front.wait(timeout=FRONT_STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                front.kill()
                front.wait()
        self.log("front stopped")

    # ---- the control endpoint -------------------------------------------------

    def start_ctl(self, port=CTL_PORT):
        """The endpoint comes up after init: before it, nothing answers
        (the router sees ``unreachable``). A listener that cannot be opened
        is fatal — without it the router has no control plane to this profile.
        ``port`` is the constant everywhere but in the tests."""
        address = (self.profile.listener_address, port)
        try:
            self.server = ControlServer(address, self)
        except OSError as exc:
            self.die("control-endpoint", "cannot listen on %s:%d: %s" % (address[0], address[1], exc))
        threading.Thread(target=self.server.serve_forever, name="control-endpoint", daemon=True).start()
        self.log("control endpoint listening on %s:%d" % address)
        return self.server.server_address[1]

    def stop_ctl(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def cleanup(self):
        self.stop_ctl()
        self.stop_front()
        self.stop_driver()
        pass_path = os.path.join(self.paths["work"], "pass")
        try:
            os.unlink(pass_path)
        except OSError:
            pass


class ControlServer(http.server.ThreadingHTTPServer):
    """The supervisor's control endpoint (61-control-plane.md section 1):
    bound to the listener address at ``CTL_PORT``; one daemon thread per
    connection; the handlers only validate and queue (RB-A2-06)."""

    daemon_threads = True

    def __init__(self, address, runtime):
        self.runtime = runtime
        super().__init__(address, ControlHandler)


class _HttpError(Exception):
    def __init__(self, status, code, message, retry_after=None):
        super().__init__(code)
        self.status, self.code, self.message, self.retry_after = status, code, message, retry_after


class ControlHandler(http.server.BaseHTTPRequestHandler):
    """``g9s-vpn control v1`` on the sidecar: ``GET status``, ``POST
    connect``, ``POST stop``, ``GET logs`` under ``/g9s/vpn/v1/``; JSON in
    UTF-8; a body of at most ``MAX_BODY`` bytes; every answer closes the
    connection. Error bodies are ``{"error": {"code", "message"[,
    "retry_after"]}}``; the code of an attempt is never in any answer."""

    protocol_version = "HTTP/1.1"
    server_version = "g9s-vpn-sidecar/" + str(PROTOCOL)
    sys_version = ""
    timeout = SOCKET_TIMEOUT

    def log_message(self, format, *args):  # the supervisor's journal is the log; refusals are explicit answers
        pass

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    # ---- routing ------------------------------------------------------------

    def _dispatch(self, method):
        self.close_connection = True
        runtime = self.server.runtime
        try:
            if runtime.profile is None or not peer_allowed(self.client_address[0], runtime.profile.proxy_network):
                raise _HttpError(403, "peer-rejected", "the control endpoint accepts the router only")
            path = urllib.parse.urlsplit(self.path)
            match = _PATH_RE.match(path.path)
            if not match or match.group(1) != str(PROTOCOL) or not match.group(2):
                raise _HttpError(404, "not-found", "unknown protocol version or path")
            rest = match.group(2)
            if method + " " + rest == "GET status":
                self._answer(200, runtime.status())
            elif method + " " + rest == "GET logs":
                self._answer(200, {"protocol": PROTOCOL, "lines": self._lines(runtime, path.query)})
            elif method + " " + rest == "POST connect":
                self._answer(*self._command(runtime, "connect"))
            elif method + " " + rest == "POST stop":
                self._answer(*self._command(runtime, "stop"))
            else:
                raise _HttpError(404, "not-found", "unknown endpoint")
        except _HttpError as exc:
            self._answer(exc.status, _error_body(exc.code, exc.message, exc.retry_after))
        except (BrokenPipeError, ConnectionResetError):
            pass  # the peer is gone; nothing to answer
        except Exception as exc:
            runtime.log("WARN control endpoint: %s: %s" % (type(exc).__name__, exc))
            try:
                self._answer(500, _error_body("internal", type(exc).__name__))
            except OSError:
                pass

    def _lines(self, runtime, query):
        values = urllib.parse.parse_qs(query).get("lines", [str(LOG_DEFAULT)])
        try:
            count = int(values[-1])
        except ValueError:
            raise _HttpError(400, "bad-request", "lines must be an integer")
        if count < 1 or count > LOG_MAX:
            raise _HttpError(400, "bad-request", "lines must be between 1 and %d" % LOG_MAX)
        lines = list(runtime.ring)
        return lines[-count:]

    def _body(self):
        lengths = self.headers.get("Content-Length")
        try:
            length = int(lengths) if lengths is not None else 0
        except ValueError:
            raise _HttpError(400, "bad-request", "Content-Length is not a number")
        if length > MAX_BODY:
            raise _HttpError(413, "body-too-large", "at most %d bytes" % MAX_BODY)
        data = self.rfile.read(length) if length > 0 else b""
        if len(data) < length:
            raise _HttpError(400, "bad-request", "the body is shorter than Content-Length")
        return data

    def _json(self, data):
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise _HttpError(400, "bad-request", "the body is not JSON")
        if not isinstance(document, dict):
            raise _HttpError(400, "bad-request", "the body is not a JSON object")
        return document

    def _command(self, runtime, name):
        if not runtime.profile.otp:
            raise _HttpError(400, "not-an-otp-profile", "connect and stop are defined for otp profiles only")
        if name == "connect":
            document = self._json(self._body())
            code = document.get("code")
            if not isinstance(code, str) or not code.strip():
                raise _HttpError(400, "otp-required", "connect needs a non-empty code")
            if len(code) > CODE_MAX_LEN or any(not 32 <= ord(char) <= 126 for char in code):
                raise _HttpError(400, "code-invalid",
                                 "the code is longer than %d characters or not printable ASCII" % CODE_MAX_LEN)
            command = Command("connect", code)
        else:
            command = Command("stop")
        return runtime.submit(command)

    def _answer(self, status, body):
        data = json.dumps(body, sort_keys=True).encode("utf-8") + b"\n"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)


def _on_signal(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    runtime = Runtime()
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    try:
        runtime.load_manifest()
        runtime.init_network()
        if not runtime.profile.otp:
            runtime.start_driver()  # an OTP profile starts its driver on the command only
        reason = runtime.last_exit[0] if runtime.last_exit is not None else None
        if not runtime.perform(runtime.core.start(time.time(), reason)):
            return 1
        runtime.start_ctl()
        runtime.loop()
    finally:
        runtime.cleanup()
    return runtime.core.exit_code if runtime.core.exit_code is not None else 1


if __name__ == "__main__":
    sys.exit(main())
