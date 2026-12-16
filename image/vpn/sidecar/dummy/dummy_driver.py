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
"""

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
        while True:
            try:
                packet, client = self.sock.recvfrom(4096)
            except OSError:
                return  # closed
            reply = self.answer(packet)
            if reply is not None:
                try:
                    self.sock.sendto(reply, client)
                except OSError:
                    pass

    def stop(self):
        if self.sock is not None:
            self.sock.close()


class HttpResponder:
    """TCP: any request gets ``HTTP/1.1 200 OK`` with a two-byte body."""

    def __init__(self, bind_host, bind_port, status=200):
        self.bind_host, self.bind_port, self.status = bind_host, bind_port, status
        self.sock = None
        self.requests = 0
        self._thread = None

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.bind_host, self.bind_port))
        self.sock.listen(16)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _peer = self.sock.accept()
            except OSError:
                return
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
        if self.sock is not None:
            self.sock.close()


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
    driver = DummyDriver(launch, "0.0.0.0", 53, int(launch["canary_port"]))
    driver.start()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    if driver.connected:
        driver.disconnect()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))