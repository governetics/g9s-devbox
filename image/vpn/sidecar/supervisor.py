#!/usr/bin/env python3
"""Sidecar supervisor (PID 1 under ``tini -g``): the adapter's safety devices.

Design: 40-controlplane.md section 5 and 00b-review-deltas.md RB-7; Amendment
A-1: the sidecar takes no routing decision — every rule lives in the router.
What this process does:

init — the whole manifest set of the container (every profile file of the
read-only directory mount plus the panel files, the panel source winning;
validated as a set before anything starts — a rejected set or a missing own
profile is ``init-failed``/``manifest-set``; the own profile descriptor is
compared with ``G9S_PROFILE_DESCRIPTOR``, V140), kill-switch RB-4 with a
structural readback, ``resolv.conf`` from ``dns.servers`` and ``/etc/hosts``
from ``endpoint.host`` and ``hosts`` (both written in place: Docker
bind-mounts them, a rename would be ``EBUSY``), the ``/32`` pinhole to the
endpoint through the egress gateway, derived driver files in the tmpfs work
dir, echo off on fd 0 for ``otp: true`` (restored on exit), then the driver
with inherited stdio.

loop — exactly three states ``awaiting-otp -> connecting -> up`` and back,
``/run/g9s-vpn/state.json`` written atomically on every change. ``Core`` is
the pure transition logic (events and time in, actions out — tested without
a network); the runtime below performs the actions:

* ``connecting`` without the device: the first confirmed connect is bounded
  by ``timings.connect_timeout`` where no human is waited for (a profile
  without OTP; never in ``awaiting-otp``) — on expiry the reason is
  ``connect-timeout``, the driver is stopped and the supervisor exits
  non-zero;
* ``connecting`` with the device present: every ``canary_interval`` the
  manifest's routes are re-applied and read back (RB-5; a difference keeps
  the front down with ``routes-unexpected``), then a canary **through the
  tunnel** (name resolved through the profile's DNS only) opens the way;
* ``up``: the front's configuration is rendered and tested, the front is
  started and its listener checked; every ``canary_interval`` a canary
  **through the front** (SOCKS5 CONNECT, domain address type) runs, and
  ``canary_retries`` consecutive failures stop it (sessions are torn) and
  the state returns to ``connecting`` with ``canary-failed``;
* ``disconnect`` or a vanished device stops the front; a driver exit stops
  everything and exits non-zero (the container restart policy re-inits).

The supervisor never writes to the driver's stdin.
"""

import collections
import datetime
import errno
import hashlib
import json
import os
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import time

HERE = os.path.dirname(os.path.realpath(__file__))
for entry in (HERE, os.path.dirname(HERE)):  # sidecar modules, then vpnlib (image and repo layout)
    if entry not in sys.path:
        sys.path.insert(0, entry)

import adapters  # noqa: E402
import killswitch  # noqa: E402
import linuxnet  # noqa: E402
from vpnlib import dnsprobe  # noqa: E402

SCHEMA = 1
STATES = ("awaiting-otp", "connecting", "up")
POLL_SECONDS = 1.0
FRONT_LISTEN_TIMEOUT = 5.0  # the listener comes up in well under a second
FRONT_STOP_TIMEOUT = 3.0  # the compose stop grace period is 10 s: front and driver fit in it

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
        # without a human in the loop (``timings.connect_timeout``); zero
        # disables the bound.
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

    # ---- outputs ---------------------------------------------------------

    def view(self):
        return {"state": self.state, "since": _iso(self.since), "tun": self.tun,
                "canary": dict(self.canary), "reason": self.reason}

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

    def start(self, now):
        self._enter("awaiting-otp" if self.otp else "connecting", now)
        self.next_probe = now + self.interval
        self._arm_connect_deadline(now)
        return self._out()

    def _arm_connect_deadline(self, now):
        """The connect bound runs only where no human is waited for: a
        profile without OTP, in ``connecting`` before the first confirmed
        connect. In ``awaiting-otp`` the operator may take any time."""
        if self.connect_timeout and not self.otp and self.state == "connecting":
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
        self.next_probe = now  # routes and canary at once
        actions += ["apply-link", "check-routes"]
        return self._out(*actions)

    def _disconnect(self, now, reason):
        actions = []
        if self.front_up:
            actions.append("stop-front")
        changed = self.front_up or self.tunnel_ready
        self.front_up = False
        self.tunnel_ready = False
        self.failures = 0
        self._enter("awaiting-otp" if self.otp else "connecting", now, reason)
        self.next_probe = now + self.interval
        self._arm_connect_deadline(now)  # a reconnect without OTP is bounded too
        return self._out(*actions, dirty=changed or bool(actions))

    def _on_disconnect(self, now, detail):
        return self._disconnect(now, "driver-disconnected")

    def _on_device_gone(self, now, detail):
        if not self.tunnel_ready and not self.front_up:
            return self._out(dirty=False)
        return self._disconnect(now, "device-gone")

    def _on_device_present(self, now, detail):
        return self._out(dirty=False)  # the connect event is the trigger

    def _on_driver_exited(self, now, detail):
        actions = []
        if self.front_up:
            actions.append("stop-front")
        self.front_up = False
        self.tunnel_ready = False
        self.reason = "driver-exited"
        self.exit_code = int(detail) if detail else 1
        return self._out(*actions)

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
    file (``manifest-set``, ``descriptor-drift``, ...), ``message`` the
    detail for the log."""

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
    it: every profile file of the local mount and every panel file, the
    panel source winning over the local one for the same profile, without a
    merge. Only an absent directory is an empty source; every other error of
    listing or stat fails the init with ``manifest-set`` — a set that cannot
    be read completely is never validated as if it were complete. A profile
    present in neither source is ``manifest-set`` (V170)."""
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
        if _present(stat, panel):
            sources[pid] = ("panel", panel)
        elif _present(stat, local):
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


class Runtime:
    """Performs the actions of ``Core`` on the container."""

    def __init__(self, paths=None, run=subprocess.run):
        self.paths = paths or adapters.default_paths()
        self.run = run
        self.profile = None
        self.profile_id = None
        self.source = None
        self.sha = None
        self.adapter = None
        self.core = None
        self.proc = None
        self.front = None
        self.last_event_key = None
        self.last_connect = None
        self.pending_connect = None
        self.saved_termios = None

    def log(self, message):
        sys.stderr.write("supervisor[%s]: %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), message))
        sys.stderr.flush()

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
        # manifests of every profile are mounted read-only in this container
        # (one directory bind, the panel source winning over the local one for
        # the same profile). A sidecar carries no set descriptor on purpose.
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
            detail = killswitch.apply(killswitch.render(profile, proxy_if, egress_if), self.run)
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

    def echo_off(self):
        try:
            if os.isatty(0):
                attrs = termios.tcgetattr(0)
                self.saved_termios = list(attrs)
                quiet = list(attrs)
                quiet[3] = quiet[3] & ~termios.ECHO
                termios.tcsetattr(0, termios.TCSANOW, quiet)
                self.log("echo off on fd 0 (otp profile)")
        except termios.error as exc:
            self.log("WARN echo off failed: %s" % exc)

    def echo_restore(self):
        if self.saved_termios is not None:
            try:
                termios.tcsetattr(0, termios.TCSANOW, self.saved_termios)
            except termios.error:
                pass
            self.saved_termios = None

    # ---- state and driver ---------------------------------------------------

    def write_state(self, override_state=None, override_reason=None):
        if self.core is not None:
            view = self.core.view()
        else:  # init failed before the profile was known
            view = {"state": None, "since": None, "tun": None, "reason": None,
                    "canary": {"ok": None, "at": None, "rtt_ms": None, "via": None}}
        document = {
            "schema": SCHEMA,
            "profile": self.profile.id if self.profile is not None else self.profile_id,
            "state": override_state or view["state"],
            "since": view["since"],
            "tun": view["tun"] or (self.profile.tun if self.profile is not None else None),
            "driver_pid": self.proc.pid if self.proc is not None else None,
            "manifest_source": self.source,
            "manifest_sha256": self.sha,
            "canary": view["canary"],
            "reason": override_reason or view["reason"],
        }
        try:
            _atomic_write(self.paths["state"], json.dumps(document, sort_keys=True) + "\n", 0o644)
        except OSError as exc:
            self.log("WARN state file not written: %s" % exc)

    def start_driver(self):
        profile = self.profile
        os.makedirs(self.paths["work"], mode=0o700, exist_ok=True)  # a tmpfs mount in compose
        try:
            adapter_class = adapters.get(profile.kind)
            self.adapter = adapter_class()
            self.adapter.prepare(profile, self.paths)
        except (adapters.AdapterError, OSError) as exc:
            self.die("driver-prepare", str(exc))
        if profile.otp:
            self.echo_off()
        argv = self.adapter.argv(profile, self.paths)
        self.log("driver argv: %s" % " ".join(argv))
        try:
            self.proc = subprocess.Popen(argv, env=dict(os.environ, **self.adapter.env(profile)))
        except OSError as exc:
            self.die("driver-start", str(exc))
        self.log("driver started: pid %d" % self.proc.pid)

    # ---- the loop -----------------------------------------------------------

    def loop(self):
        while True:
            now = time.time()
            actions = []
            if self.proc.poll() is not None and self.core.exit_code is None:
                self.log("driver exited with code %s" % self.proc.returncode)
                actions += self.core.event("driver-exited", now, self.proc.returncode or 1)
            actions += self.poll_hook(now)
            if self.core.tunnel_ready and not linuxnet.device_exists(self.run, self.profile.tun):
                self.log("device %s is gone" % self.profile.tun)
                actions += self.core.event("device-gone", now)
            if self.front is not None and self.front.poll() is not None and self.core.front_up:
                actions += self.core.event("front-exited", now, "code %s" % self.front.returncode)
            actions += self.core.tick(now)
            if not self.perform(actions):
                return
            time.sleep(POLL_SECONDS)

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
                    self.proc.terminate()
                    self.log("driver asked to terminate (%s)" % self.core.reason)
            elif action.kind == "exit":
                self.log("exiting with code %s (%s)" % (action.detail, self.core.reason))
                self.write_state()
                return False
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
        gateway = self.adapter.gateway_from_event(self.last_connect or {})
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

    def cleanup(self):
        self.stop_front()
        self.echo_restore()
        pass_path = os.path.join(self.paths["work"], "pass")
        try:
            os.unlink(pass_path)
        except OSError:
            pass
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=FRONT_STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def _on_signal(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    runtime = Runtime()
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    try:
        runtime.load_manifest()
        runtime.init_network()
        runtime.start_driver()
        if not runtime.perform(runtime.core.start(time.time())):
            return 1
        runtime.loop()
    finally:
        runtime.cleanup()
    return runtime.core.exit_code if runtime.core.exit_code is not None else 1


if __name__ == "__main__":
    sys.exit(main())
