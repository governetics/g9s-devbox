#!/usr/bin/env python3
"""Dummy VPN driver for the stand: a TUN device with local responders.

Design B11 and 40-controlplane.md section 7 (``dummy``): the profile's DNS
addresses and the canary address are assigned to the dummy device; a DNS
responder (UDP 53) answers the canary name with the canary address and
nothing else; an HTTP responder answers on the canary address and port. The
driver records the same ``connect``/``disconnect`` events as a real driver
(the cpyvpn dialect of ``hook.py``), so the supervisor cannot tell the
difference: same kill-switch, routes, canary and front.

``g9s-dummy-ctl connect|disconnect|status`` drives it over a unix socket;
``disconnect`` takes the addresses off the device — a route loss the
supervisor must notice (RB-4 probe S-M18-01b). The device is created with
``/dev/net/tun`` (Linux only); the responders and the control socket also
run without a device, which is how they are proven off-Linux.

With ``otp: true`` (B-A2-16) the driver plays the one-time-password driver
of the stand (design 61-control-plane.md section 5): started by the
supervisor's ``connect`` on its terminal, it asks for the code with the
prompt text of the pinned driver, reads it from its stdin and only then
connects. What happens around the prompt is set by the stand through
``g9s-dummy-ctl`` in the mode file of the work directory (the driver is not
running while the profile waits, so a socket would not do):

* ``mode accept|reject|stall|echo`` — after the code is read: connect; exit
  non-zero (a refused code); connect nothing and wait to be stopped (the
  connect timeout); print the code and connect (the positive control of
  the log scan);
* ``prompt-delay <s>`` — the prompt comes after ``s`` seconds;
* ``pre-prompt <text>`` — a request for input before the prompt (``<text>``
  must end like one — ``:`` or ``: `` — so the supervisor recognises it);
* ``flush-input on|off`` — the input queue is flushed right before the
  prompt (a driver that drops stale input);
* ``expire <s>`` — after ``s`` seconds of being connected the driver exits
  (an expired session);
* ``session-hours <h>`` — the duration of the session the driver reports
  after the code and the connect event, the way the real one does (B-011,
  default 8.0); ``null`` disables the line, and so does ``0``.

The reserved wrong code of the stand is ``000000`` (B-A2-16): ``accept``
refuses it the way the gateway refuses a wrong code (exit non-zero).
"""

import datetime
import fcntl
import json
import os
import signal
import socket
import struct
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
import hook  # noqa: E402  (same directory tree; stdlib only)

IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
TUNSETIFF = 0x400454CA  # _IOW('T', 202, int)

WRONG_CODE = "000000"
OTP_PROMPT = "Your input: "
MODES = ("accept", "reject", "stall", "echo")
DEFAULT_MODE = {"mode": "accept", "prompt_delay": 0.0, "pre_prompt": None, "flush_input": False, "expire": 0.0,
                "session_hours": 8.0}


def log(message):
    sys.stderr.write("g9s-dummy: %s\n" % message)
    sys.stderr.flush()


# ---- responders -------------------------------------------------------------

def _dns_name(packet, offset):
    labels = []
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return ".".join(labels), offset + 1
        if length & 0xC0:
            return ".".join(labels), offset + 2  # a pointer: name complete
        labels.append(packet[offset + 1:offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    return ".".join(labels), offset


SERVE_TICK = 0.05  # seconds: how often the thread of a responder looks at its stop flag (on Linux
                   # ``shutdown`` wakes it at once; the tick matters where it does not)


class DnsResponder:
    """UDP 53: the canary name -> the canary address (A); anything else ->
    NOERROR with no answer; malformed packets are dropped and counted."""

    def __init__(self, bind_host, bind_port, name, address):
        self.bind_host, self.bind_port = bind_host, bind_port
        self.qname, self.address = name, address
        self.sock = None
        self.queries = 0
        self.answered = 0
        self._thread = None
        self._stopped = False

    def answer(self, packet):
        if len(packet) < 12:
            return None
        query_id, flags, qdcount = struct.unpack("!HHH", packet[:6])
        if not flags & 0x0100 or qdcount != 1:
            return None
        name, offset = _dns_name(packet, 12)
        if offset + 4 > len(packet):
            return None
        qtype, qclass = struct.unpack("!HH", packet[offset:offset + 4])
        self.queries += 1
        match = self.qname is not None and name.lower() == self.qname.lower() and qtype in (1, 255)
        answer = b""
        if match:
            self.answered += 1
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton(self.address)
        header = struct.pack("!HHHHHH", query_id, 0x8180, 1, 1 if match else 0, 0, 0)
        return header + packet[12:offset + 4] + answer

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.bind_host, self.bind_port))
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        # A bounded wait and a stop flag: on Linux a ``close`` from another
        # thread does not wake a ``recvfrom`` that is already waiting.
        sock = self.sock
        sock.settimeout(SERVE_TICK)
        while not self._stopped:
            try:
                packet, client = sock.recvfrom(4096)
            except socket.timeout:
                continue  # the periodic look at the stop flag
            except OSError:
                return  # closed
            reply = self.answer(packet)
            if reply is not None and not self._stopped:
                try:
                    sock.sendto(reply, client)
                except OSError:
                    pass

    def stop(self):
        """Stops answering at once; the thread leaves its wait at the next
        tick, and the descriptor is released when it does."""
        self._stopped = True
        sock, self.sock = self.sock, None
        if sock is not None:
            sock.close()
        if self._thread is not None:
            self._thread.join(timeout=SERVE_TICK * 6)


class HttpResponder:
    """TCP: any request gets ``HTTP/1.1 200 OK`` with a two-byte body."""

    def __init__(self, bind_host, bind_port, status=200):
        self.bind_host, self.bind_port, self.status = bind_host, bind_port, status
        self.sock = None
        self.requests = 0
        self._thread = None
        self._stopped = False

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.bind_host, self.bind_port))
        self.sock.listen(16)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        sock = self.sock
        sock.settimeout(SERVE_TICK)
        while not self._stopped:
            try:
                conn, _peer = sock.accept()
            except socket.timeout:
                continue  # the periodic look at the stop flag
            except OSError:
                return  # closed or shut down
            self.requests += 1
            try:
                conn.settimeout(2)
                conn.recv(4096)
                body = b"ok"
                conn.sendall(b"HTTP/1.1 %d OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                             b"Connection: close\r\n\r\n%s" % (self.status, len(body), body))
            except OSError:
                pass
            finally:
                conn.close()

    def stop(self):
        """The listener is taken down for the kernel at once and its thread
        leaves ``accept`` — ``shutdown`` does both. On Linux a ``close`` alone
        leaves the socket open while the other thread's ``accept`` holds it:
        found on the node, where the dummy kept answering after a
        disconnect."""
        self._stopped = True
        sock, self.sock = self.sock, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        if self._thread is not None:
            self._thread.join(timeout=SERVE_TICK * 6)


# ---- the device and the driver ---------------------------------------------

class TunDevice:
    """A TUN device: it exists while this fd is open."""

    def __init__(self, name):
        if not sys.platform.startswith("linux"):
            raise RuntimeError("the dummy TUN device needs Linux (/dev/net/tun)")
        self.fd = os.open("/dev/net/tun", os.O_RDWR)
        request = bytearray(40)
        struct.pack_into("16s", request, 0, name.encode("ascii"))
        struct.pack_into("<H", request, 16, IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(self.fd, TUNSETIFF, request)
        self.ifname = bytes(request[:16]).split(b"\0")[0].decode("ascii")

    def close(self):
        os.close(self.fd)


def _ip(*args, tolerant=False):
    import subprocess
    result = subprocess.run(["ip"] + list(args), capture_output=True, text=True)
    if result.returncode != 0:
        message = "ip %s: %s" % (" ".join(args), result.stderr.strip())
        if tolerant:
            log("ignoring: " + message)
        else:
            raise RuntimeError(message)


def read_mode(path):
    """The stand's settings from the mode file, defaults for whatever is
    not set; a file that is not the expected document is reported and
    ignored (the defaults), never guessed."""
    mode = dict(DEFAULT_MODE)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError:
        return mode
    except (OSError, ValueError) as exc:
        log("mode file unreadable (%s): defaults" % type(exc).__name__)
        return mode
    if not isinstance(document, dict):
        log("mode file is not an object: defaults")
        return mode
    if document.get("mode") in MODES:
        mode["mode"] = document["mode"]
    for key in ("prompt_delay", "expire"):
        value = document.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            mode[key] = float(value)
    pre_prompt = document.get("pre_prompt")
    if isinstance(pre_prompt, str):
        mode["pre_prompt"] = pre_prompt or None
    if isinstance(document.get("flush_input"), bool):
        mode["flush_input"] = document["flush_input"]
    if "session_hours" in document:
        value = document["session_hours"]
        if value is None:
            mode["session_hours"] = None
        elif isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            mode["session_hours"] = float(value)
    return mode


def report_session_term(driver):
    """The expiry line of the stand's driver, the way the pinned real one
    prints it (B-011): on stdout, after the code and the hook ``connect``
    event; the moment from the driver's own clock plus the duration of the
    mode (``session_hours``; ``null`` or ``0`` gives no line)."""
    hours = driver.mode.get("session_hours")
    if not hours:
        return
    moment = datetime.datetime.now() + datetime.timedelta(hours=hours)
    sys.stdout.write("Session will expire around %s. Duration is %.1f hour(s).\n"
                     % (moment.strftime("%Y-%m-%d %H:%M:%S"), hours))
    sys.stdout.flush()


def _flush_input():
    """Drops what is already waiting on the terminal's input (the stand's
    ``flush-input``): a no-op when stdin is not a terminal."""
    try:
        import termios
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
            return True
    except (ImportError, OSError, ValueError):
        pass
    return False


class DummyDriver:
    """``connect``/``disconnect`` around the responders; ``with_tun`` false
    keeps the device out (the off-Linux proof of responders and control)."""

    def __init__(self, launch, bind_host, dns_port, http_port, with_tun=True):
        self.launch = launch
        self.tun = launch["tun"]
        self.with_tun = with_tun
        self.bind_host = bind_host
        self.dns_port = dns_port
        self.http_port = http_port
        self.device = None
        self.responders = []
        self.connected = False
        self.dns = []
        self.http = None
        self._lock = threading.Lock()
        self.ctl = None
        self.mode = dict(DEFAULT_MODE)
        self.code_read = None  # the code the stand typed, for the stand's own report only
        hook.EVENT_PATH = launch["driver_json"]
        hook.LOG_PATH = launch["hook_log"]

    def _event(self, reason):
        env = {
            "reason": reason,
            "TUNDEV": self.tun,
            "VPNPID": str(os.getpid()),
            "INTERNAL_IP4_ADDRESS": self.launch["canary_host"],
            "INTERNAL_IP4_NETMASK": "255.255.255.255",
            "INTERNAL_IP4_DNS": " ".join(self.launch["dns_servers"]),
        }
        hook.write_event(hook.normalise(env, []))

    def start(self):
        if self.with_tun:
            self.device = TunDevice(self.tun)
            log("device %s created" % self.device.ifname)
        self.ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if os.path.exists(self.launch["ctl"]):
            os.unlink(self.launch["ctl"])
        self.ctl.bind(self.launch["ctl"])
        os.chmod(self.launch["ctl"], 0o600)
        self.ctl.listen(4)
        threading.Thread(target=self._serve_ctl, daemon=True).start()
        if self.launch.get("auto_connect", True):
            self.connect()

    # ---- the one-time code (otp: true) --------------------------------------

    def otp_flow(self, stop):
        """The prompt sequence of the stand; returns ``"connect"``, ``"stall"``
        or ``"exit"``. Nothing is written to the terminal but the prompt and
        the stand's echo — the code itself is only ever read."""
        mode = self.mode = read_mode(self.launch.get("mode_file", ""))
        if mode["pre_prompt"]:
            # Printed the way a driver asks: the last line stays open (no
            # newline) so it is the unfinished tail the supervisor inspects.
            text = mode["pre_prompt"].rstrip("\r\n")
            log("pre-prompt next; waiting for an answer that must not come")
            sys.stdout.write(text)
            sys.stdout.flush()
            sys.stdin.readline()  # the supervisor stops the driver here: the code is never sent
        if mode["prompt_delay"] > 0:
            log("prompt in %g s" % mode["prompt_delay"])
            stop.wait(mode["prompt_delay"])
        if mode["flush_input"] and _flush_input():
            log("input flushed before the prompt")
        # The journal line comes before the prompt: both go to the same
        # terminal, and text after the prompt would hide its unfinished tail
        # from the supervisor (the prompt must be the last thing written).
        log("prompt next; waiting for the code")
        sys.stdout.write(OTP_PROMPT)
        sys.stdout.flush()
        line = sys.stdin.readline()
        if not line:
            log("terminal closed before the code")
            return "exit"
        self.code_read = line.rstrip("\r\n")
        if self.code_read == WRONG_CODE or mode["mode"] == "reject":
            log("code refused (%s): exiting" % ("the reserved wrong code" if self.code_read == WRONG_CODE else "mode reject"))
            return "exit"
        if mode["mode"] == "echo":
            print("echo: the code was %s" % self.code_read)  # the positive control of the log scan
        if mode["mode"] == "stall":
            log("mode stall: the code is read, nothing connects")
            return "stall"
        return "connect"

    # ---- connect / disconnect -------------------------------------------------

    def connect(self):
        with self._lock:
            if self.connected:
                return "OK already-connected"
            if self.with_tun:
                _ip("link", "set", "dev", self.tun, "up")
            for server in self.launch["dns_servers"]:
                if self.with_tun:
                    _ip("addr", "replace", server + "/32", "dev", self.tun)
                responder = DnsResponder(server if self.with_tun else self.bind_host,
                                         self.dns_port, self.launch.get("canary_name"), self.launch["canary_host"])
                responder.start()
                self.responders.append(responder)
                self.dns.append(responder)
            if self.with_tun:
                _ip("addr", "replace", self.launch["canary_host"] + "/32", "dev", self.tun)
            self.http = HttpResponder(self.launch["canary_host"] if self.with_tun else self.bind_host,
                                      self.http_port)
            self.http.start()
            self.responders.append(self.http)
            self.connected = True
            self._event("connect")
            log("connected")
            return "OK connected"

    def disconnect(self):
        with self._lock:
            if not self.connected:
                return "OK already-disconnected"
            self._event("disconnect")
            for responder in self.responders:
                responder.stop()
            self.responders = []
            self.dns = []
            self.http = None
            if self.with_tun:
                for address in [self.launch["canary_host"]] + list(self.launch["dns_servers"]):
                    _ip("addr", "del", address + "/32", "dev", self.tun, tolerant=True)
                _ip("link", "set", "dev", self.tun, "down", tolerant=True)
            self.connected = False
            log("disconnected")
            return "OK disconnected"

    def status(self):
        return "OK %s" % ("connected" if self.connected else "disconnected")

    def expire(self):
        """An expired session: the driver leaves. No ``disconnect`` event goes ahead of
        its exit — a disconnect is the event of a tunnel that dropped under a driver
        that stays; a driver that ends reports nothing, and the supervisor names the
        exit ``driver-exited`` (found on the stand, 2026-12-16: with the event first
        the expired session was recorded as ``driver-disconnected``). The responders
        and the device end with the process."""
        with self._lock:
            self.connected = False

    def shutdown(self):
        if self.connected:
            self.disconnect()
        if self.ctl is not None:
            self.ctl.close()
        if self.device is not None:
            self.device.close()

    def _serve_ctl(self):
        while True:
            try:
                conn, _ = self.ctl.accept()
            except OSError:
                return
            try:
                conn.settimeout(2)
                command = conn.recv(64).decode("ascii", "replace").strip().lower()
                if command == "connect":
                    reply = self.connect()
                elif command == "disconnect":
                    reply = self.disconnect()
                elif command == "status":
                    reply = self.status()
                else:
                    reply = "ERR unknown-command"
                conn.sendall((reply + "\n").encode("ascii"))
            except Exception as exc:
                try:
                    conn.sendall(("ERR %s\n" % type(exc).__name__).encode("ascii"))
                except OSError:
                    pass
            finally:
                conn.close()


def main(argv):
    if len(argv) != 3 or argv[1] != "--launch":
        sys.stderr.write("usage: dummy_driver.py --launch <launch.json>\n")
        return 2
    with open(argv[2], "r", encoding="utf-8") as handle:
        launch = json.load(handle)
    bind = launch.get("bind") or {}
    # ``with_tun`` false and ``bind`` are the seams of the off-Linux proof (the
    # adapter never writes them): responders and control on loopback, no device.
    driver = DummyDriver(launch, bind.get("host", "0.0.0.0"), int(bind.get("dns_port", 53)),
                         int(bind.get("http_port", launch["canary_port"])), with_tun=launch.get("with_tun", True))
    stop = threading.Event()

    def interrupted(*_):
        raise KeyboardInterrupt  # breaks a blocking read of the terminal: the supervisor's SIGTERM

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        driver.start()
        if launch.get("otp", False) and not launch.get("auto_connect", False):
            outcome = driver.otp_flow(stop)
            if outcome == "exit":
                return 1
            if outcome == "stall":
                stop.wait()
                return 0
            driver.connect()
            report_session_term(driver)
            expire = driver.mode["expire"]
            if expire > 0:
                log("session expires in %g s" % expire)
                stop.wait(expire)
                driver.expire()
                log("session expired: exiting")
                return 0
        stop.wait()
    except KeyboardInterrupt:
        pass
    finally:
        driver.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
