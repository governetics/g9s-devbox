#!/usr/bin/env python3
"""C — route-init, its state records and the devbox route barrier.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS — the golden nft batch of the SSH return path, the ip
   sequence, the Dockerfile/entrypoint shape of the image, the barrier's
   call site (exactly one call, immediately before sshd -t) and the
   standalone identity of the entrypoint (the base commit's file equals the
   new one with the two barrier blocks removed).
2. MUTATION SELF-TESTS — every pure decision and reader goes red on a
   deliberately broken copy (of the module, of the golden, of the barrier
   text); the summary prints executed and rejected counts.
3. BEHAVIORAL — the scenario table, strict readers of both ends of the
   wire (the module reader and the barrier's inline reader must agree on
   every fixture), the DNS query builder/parser against a local UDP
   responder, and the whole enable/disable state machine executed by the
   real module over doubles of ip(8)/nft(8) (a fake namespace as files;
   L-001: the doubles are an explicit sandbox PATH, never an assumption
   about system directories). The barrier function body is extracted and
   run by bash with doubles of ip, readlink, sleep and a python3 wrapper
   that only repoints the DNS server of the inline probe.

Real ip/nft in a Linux netns (enable x2, disable, stale/unknown on the
kernel) is NOT PROVEN here: it needs Linux, root and NET_ADMIN (the stand
run of the design); elsewhere it is reported with that reason.
"""

import ast
import contextlib
import importlib.util
import ipaddress
import io
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading

from _harness import (Harness, REPO_ROOT, TESTS_DIR, FIXTURES, PYTHON, VPNLIB_PARENT, read, read_bytes, write_text,
                      write_bytes, temp_dir, mutated_file)

MODULE = "c_routeinit"
ENTRYPOINT = os.path.join(REPO_ROOT, "image", "entrypoint.sh")
RI_DIR = os.path.join(REPO_ROOT, "image", "vpn", "route-init")
ROUTE_INIT = os.path.join(RI_DIR, "route_init.py")
DNSPROBE = os.path.join(VPNLIB_PARENT, "vpnlib", "dnsprobe.py")
RI_ENTRYPOINT = os.path.join(RI_DIR, "entrypoint.sh")
RI_DOCKERFILE = os.path.join(RI_DIR, "Dockerfile")
FIX = os.path.join(FIXTURES, "c")
FIX_BIN = os.path.join(FIX, "bin")
FIX_READINESS = os.path.join(FIX, "readiness")
FIX_ORIGINAL = os.path.join(FIX, "original")
FIX_LINUX = os.path.join(FIX, "linux")  # real listings of nftables 1.1.3 / iproute2 6.15.0
BASE_COMMIT = "b801f63"
BASH = shutil.which("bash") or "/bin/bash"

ROUTER = "100.100.0.2"
GATEWAY = "172.18.0.1"
ORIG_DEFAULT = "default via 172.18.0.1 dev eth0"
ROUTER_DEFAULT = "default via %s dev eth1" % ROUTER
NETNS_A = "net:[4026531840]"
NETNS_B = "net:[4026532632]"
FAKE_IP = "198.18.0.5"
PUBLIC_IP = "203.0.113.9"
PROBE_NAME = "g9s-route-probe.invalid"
SENTINEL = "ssh-ed25519 SENTINELKEY"

GOLDEN_NFT = """destroy table inet g9s_ssh_return
table inet g9s_ssh_return {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname "eth0" tcp dport 22 ct state new ct mark set 0x5348
  }
  chain output {
    type route hook output priority mangle; policy accept;
    ct mark 0x5348 meta mark set ct mark
  }
}
"""


def load_module(path, name="route_init"):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- synthetic DNS -----------------------------------------------------------

def dns_name_bytes(name):
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + b"\x00"


def make_response(qid, name, addresses=(), rcode=0, question=True, compression=True):
    """A test-built response (independent of the module's parser): the
    question echoed, A records with a compression pointer to the question
    name (or the full name when ``compression`` is False)."""
    flags = 0x8180 | rcode
    parts = [struct.pack("!HHHHHH", qid, flags, 1 if question else 0, len(addresses), 0, 0)]
    if question:
        parts.append(dns_name_bytes(name) + struct.pack("!HH", 1, 1))
    for address in addresses:
        parts.append(b"\xc0\x0c" if compression else dns_name_bytes(name))
        parts.append(struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton(address))
    return b"".join(parts)


def pointer_answer(qid, answer_name, address=FAKE_IP):
    """A response whose answer name is the given raw bytes (compression
    pointers of the K5 corpus); the question is the probe name, so the
    answer name starts at offset 41."""
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    question = dns_name_bytes(PROBE_NAME) + struct.pack("!HH", 1, 1)
    record = struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton(address)
    return header + question + answer_name + record


class Responder:
    """A UDP DNS responder on 127.0.0.1:<ephemeral>; ``mode`` decides the
    answer: fake (one fake-range A record), nonfake (a documentation
    address), mixed, multi, nxdomain (rcode 3), garbage (two bytes), silent
    (no answer at all)."""

    def __init__(self, mode="fake"):
        self.mode = mode
        self.canned = None  # callable(qid, request) -> bytes or None: a fixed answer per corpus item
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.queries = []
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                data, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.queries.append(data)
            qid = struct.unpack("!H", data[:2])[0] if len(data) >= 2 else 0
            if self.canned is not None:
                answer = self.canned(qid, data)
                if answer is None:
                    continue
                try:
                    self.sock.sendto(answer, peer)
                except OSError:
                    pass
                continue
            if self.mode == "silent":
                continue
            if self.mode == "garbage":
                answer = b"\x00\x01"
            elif self.mode == "nxdomain":
                answer = make_response(qid, PROBE_NAME, (), rcode=3)
            elif self.mode == "multi":
                answer = make_response(qid, PROBE_NAME, (FAKE_IP, "198.18.0.9"))
            elif self.mode == "mixed":
                answer = make_response(qid, PROBE_NAME, (FAKE_IP, PUBLIC_IP))
            else:
                answer = make_response(qid, PROBE_NAME, (PUBLIC_IP if self.mode == "nonfake" else FAKE_IP,))
            try:
                self.sock.sendto(answer, peer)
            except OSError:
                pass

    def close(self):
        self.running = False
        self.thread.join(timeout=2)
        self.sock.close()


# ---- fake namespace: files + explicit sandbox PATH --------------------------

PYTHON3_DOUBLE = """#!%(python)s
# Test double of python3 for the route-barrier probes: runs the inline
# fragment of the entrypoint with the real interpreter; only the DNS
# fragment is touched — its fixed server line is repointed at the local
# responder of the probe (SB_DNS_PORT). Calls are logged to SB_CALLS.
import os, sys
source = sys.stdin.read()
dns = "g9s-barrier-dns" in source
if dns:
    marker = 'SERVER, PORT = "127.0.0.11", 53'
    if marker not in source:
        sys.stderr.write("python3 double: the fixed server line is gone\\n")
        sys.exit(96)
    source = source.replace(marker, 'SERVER, PORT = "127.0.0.1", %%s' %% os.environ["SB_DNS_PORT"])
with open(os.environ["SB_CALLS"], "a") as handle:
    handle.write("python3 %%s\\n" %% ("dns" if dns else "json"))
index = sys.argv.index("-")
sys.argv = ["-"] + sys.argv[index + 1:]
exec(compile(source, "<barrier-fragment>", "exec"), {"__name__": "__main__"})
"""


class FakeNet:
    """A fake network namespace kept as files, plus a sandbox directory that
    is the ONLY PATH of the code under test: the four doubles (copied from
    the fixtures), a python3 wrapper for the barrier and plain symlinks to
    mktemp and rm, which the barrier uses. Nothing is assumed about the
    layout of the system directories."""

    def __init__(self, root, netns=NETNS_A):
        self.root = root
        self.net = os.path.join(root, "net")
        self.state = os.path.join(root, "state")
        self.bin = os.path.join(root, "bin")
        os.makedirs(root, exist_ok=True)
        for path in (self.net, self.state, self.bin):
            os.mkdir(path)
        for name in ("ip", "nft", "readlink", "sleep"):
            target = os.path.join(self.bin, name)
            shutil.copy(os.path.join(FIX_BIN, name), target)
            os.chmod(target, 0o755)
        for name in ("mktemp", "rm"):
            os.symlink(shutil.which(name), os.path.join(self.bin, name))
        target = os.path.join(self.bin, "python3")
        write_text(target, PYTHON3_DOUBLE % {"python": PYTHON})
        os.chmod(target, 0o755)
        self.calls = os.path.join(root, "calls")
        self.link = os.path.join(root, "ns")
        self.set_netns(netns)
        self.put("default4", ORIG_DEFAULT + "\n")
        self.put("rules", BASE_RULES)
        self.put("table5348", "")
        self.put("transit", "eth1\n")
        self.put("router_ip", ROUTER + "\n")

    def set_netns(self, identity):
        if os.path.lexists(self.link):
            os.unlink(self.link)
        os.symlink(identity, self.link)

    def path(self, name):
        return os.path.join(self.net, name)

    def put(self, name, text):
        write_text(self.path(name), text)

    def get(self, name):
        path = self.path(name)
        return read(path) if os.path.exists(path) else None

    def drop(self, name):
        if os.path.lexists(self.path(name)):
            os.unlink(self.path(name))

    def state_path(self, name):
        return os.path.join(self.state, name)

    def mode(self, name):
        return oct(os.stat(self.state_path(name)).st_mode & 0o777)[2:]

    def env(self, extra=None):
        env = {"PATH": self.bin, "SB_NET": self.net, "SB_CALLS": self.calls, "SB_SNAP": FIX_LINUX,
               "HOME": self.root}
        env.update(extra or {})
        return env

    def calls_text(self):
        return read(self.calls) if os.path.exists(self.calls) else ""

    def ip_calls(self):
        return [line for line in self.calls_text().splitlines() if line.startswith("ip ")]


BASE_RULES = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n"
RULE_100 = "100:\tfrom all fwmark 0x5348 lookup 5348"


class InProcess:
    """Routes the module's subprocesses to the doubles for an in-process
    call (PATH, SB_NET, optional failure controls); restores on exit."""

    def __init__(self, net, fail_nft=False, mutate_nft=False):
        self.net, self.fail_nft, self.mutate_nft = net, fail_nft, mutate_nft
        self.saved = None

    def __enter__(self):
        self.saved = {key: os.environ.get(key) for key in
                      ("PATH", "SB_NET", "SB_CALLS", "SB_SNAP", "SB_FAIL_NFT", "SB_MUTATE_NFT")}
        os.environ["PATH"] = self.net.bin
        os.environ["SB_NET"] = self.net.net
        os.environ["SB_CALLS"] = self.net.calls
        os.environ["SB_SNAP"] = FIX_LINUX
        os.environ["SB_FAIL_NFT"] = "1" if self.fail_nft else ""
        os.environ["SB_MUTATE_NFT"] = "1" if self.mutate_nft else ""
        return self

    def __exit__(self, *_exc):
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        return False


def configure(ri, net, responder):
    """The two addresses of the module that are fixed in the image (the
    netns link, the embedded resolver) point at the fake for a probe."""
    ri.NETNS_LINK = net.link
    ri.DNS_SERVER = "127.0.0.1"
    ri.DNS_PORT = responder.port


def refusal(ri, code, fn, *args):
    """(True, exc) when fn raises RouteInitError with ``code``."""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fn(*args)
    except ri.RouteInitError as exc:
        return exc.code == code, exc
    return False, None


def quiet(fn, *args):
    """(rc, stdout) of a command call whose progress line is not probe output."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        rc = fn(*args)
    return rc, buffer.getvalue()


def report_json(fn, *args):
    """(rc, parsed stdout JSON) of a status/readback command."""
    rc, output = quiet(fn, *args)
    return rc, json.loads(output)


# ---- scenario decision (pure) -----------------------------------------------

def test_scenario(h, ri, tmp):
    current = ri.parse_default(ORIG_DEFAULT + "\n")
    router_default = ri.parse_default(ROUTER_DEFAULT + "\n")
    third = ri.parse_default("default via 192.0.2.254 dev eth0\n")
    original = {"netns": NETNS_A, "gateway": GATEWAY, "dev": "eth0", "default": ORIG_DEFAULT}
    other_netns_original = dict(original, netns=NETNS_B)
    cases = [
        ("no-records", NETNS_A, current, None, None, ("fresh", True, True, None)),
        ("stale-readiness-only", NETNS_A, current, None, {"netns": NETNS_B, "state": "enabled"},
         ("fresh", True, True, None)),
        ("new-lifecycle-both-records-other-netns", NETNS_A, current, other_netns_original,
         {"netns": NETNS_B, "state": "enabled"}, ("fresh", True, True, None)),
        ("reapply-readiness-enabled", NETNS_A, router_default, original,
         {"netns": NETNS_A, "state": "enabled"}, ("reapply", False, True, None)),
        ("reapply-even-when-default-was-reverted", NETNS_A, current, original,
         {"netns": NETNS_A, "state": "enabled"}, ("reapply", False, True, None)),
        ("resume-no-readiness-untouched", NETNS_A, current, original, None, ("resume", False, True, None)),
        ("resume-no-readiness-switched", NETNS_A, router_default, original, None, ("resume", False, False, "eth1")),
        ("resume-failed-untouched", NETNS_A, current, original, {"netns": NETNS_A, "state": "failed"},
         ("resume", False, True, None)),
        ("resume-failed-switched", NETNS_A, router_default, original, {"netns": NETNS_A, "state": "failed"},
         ("resume", False, False, "eth1")),
        ("resume-disabled-untouched", NETNS_A, current, original, {"netns": NETNS_A, "state": "disabled"},
         ("resume", False, True, None)),
        ("resume-readiness-of-other-netns", NETNS_A, current, original, {"netns": NETNS_B, "state": "failed"},
         ("resume", False, True, None)),
    ]
    for name, netns, cur, orig, ready, expected in cases:
        plan = ri.decide_scenario(netns, cur, orig, ready, ROUTER)
        h.equal("scenario-" + name, (plan["action"], plan["record_original"], plan["switch_default"],
                                     plan["transit_dev"]), expected)
    negatives = [
        ("readiness-without-original", NETNS_A, current, None, {"netns": NETNS_A, "state": "enabled"}),
        ("readiness-here-original-elsewhere", NETNS_A, current, other_netns_original,
         {"netns": NETNS_A, "state": "enabled"}),
        ("default-neither-original-nor-router", NETNS_A, third, original, None),
        ("default-neither-with-failed-readiness", NETNS_A, third, original, {"netns": NETNS_A, "state": "failed"}),
    ]
    for name, netns, cur, orig, ready in negatives:
        ok, exc = refusal(ri, "unknown-state", ri.decide_scenario, netns, cur, orig, ready, ROUTER)
        h.check("scenario-refuses-" + name, ok, "code %r" % (getattr(exc, "code", None),))

    def table_holds(module):
        for name, netns, cur, orig, ready, expected in cases:
            plan = module.decide_scenario(netns, cur, orig, ready, ROUTER)
            if (plan["action"], plan["record_original"], plan["switch_default"], plan["transit_dev"]) != expected:
                return False
        return True

    for name, old, new in (
            ("new-lifecycle-condition", 'if original["netns"] != netns:', 'if original["netns"] == netns:'),
            ("reapply-never-records", 'return plan("reapply", False, True,', 'return plan("reapply", True, True,'),
            ("reapply-recognises-enabled", 'readiness["state"] == "enabled":', 'readiness["state"] != "enabled":'),
            ("switched-skips-default-switch", 'return plan("resume", False, False, transit=current_default["dev"],',
             'return plan("resume", False, True, transit=current_default["dev"],')):
        with mutated_file(ROUTE_INIT, old, new, tmp) as copy:
            mutant = load_module(copy, "route_init_mut_" + name.replace("-", "_"))
            h.mutation("scenario-" + name, lambda m=mutant: not table_holds(m))


# ---- strict readers of both ends of the wire ---------------------------------

def barrier_fragment(marker):
    """The inline python of the barrier between its marker line and the
    here-document terminator."""
    lines = read(ENTRYPOINT).splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith(marker))
    end = next(index for index in range(start, len(lines)) if lines[index] == "PY")
    return "\n".join(lines[start:end]) + "\n"


def run_python(source, args=(), env=None):
    return subprocess.run([PYTHON, "-I", "-"] + list(args), input=source, capture_output=True,
                          text=True, timeout=60, env=env)


VALID_READINESS = {"enabled.json": "enabled", "failed.json": "failed", "disabled.json": "disabled"}
INVALID_READINESS = sorted(name for name in os.listdir(FIX_READINESS) if name not in VALID_READINESS)
INVALID_ORIGINAL = sorted(name for name in os.listdir(FIX_ORIGINAL) if name != "valid.json")


def test_readers(h, ri, tmp):
    for name, state in sorted(VALID_READINESS.items()):
        record = ri.load_readiness(os.path.join(FIX_READINESS, name))
        h.check("reader-accepts-" + name, record is not None and record["state"] == state, repr(record)[:200])
    for name in INVALID_READINESS:
        ok, exc = refusal(ri, "state-invalid", ri.load_readiness, os.path.join(FIX_READINESS, name))
        h.check("reader-refuses-" + name, ok, "code %r" % (getattr(exc, "code", None),))
    h.check("reader-absent-is-none", ri.load_readiness(os.path.join(FIX_READINESS, "absent.json")) is None, "not None")
    original = ri.load_original(os.path.join(FIX_ORIGINAL, "valid.json"))
    h.equal("reader-accepts-original", original["default"], ORIG_DEFAULT)
    for name in INVALID_ORIGINAL:
        ok, exc = refusal(ri, "state-invalid", ri.load_original, os.path.join(FIX_ORIGINAL, name))
        h.check("reader-refuses-original-" + name, ok, "code %r" % (getattr(exc, "code", None),))
    # the barrier's inline reader agrees on every fixture
    source = barrier_fragment("# g9s-barrier-json:")
    for name, state in sorted(VALID_READINESS.items()):
        proc = run_python(source, [os.path.join(FIX_READINESS, name)])
        fields = dict(line.split("=", 1) for line in proc.stdout.splitlines())
        h.check("barrier-reader-accepts-" + name,
                proc.returncode == 0 and fields.get("state") == state and fields.get("router_ip") == ROUTER
                and fields.get("orig_gateway") == GATEWAY and fields.get("orig_dev") == "eth0"
                and len(fields.get("nft_sha256", "")) == (64 if state == "enabled" else 0),
                "rc=%s out=%r err=%r" % (proc.returncode, proc.stdout, proc.stderr))
    for name in INVALID_READINESS:
        proc = run_python(source, [os.path.join(FIX_READINESS, name)])
        h.check("barrier-reader-refuses-" + name,
                proc.returncode == 1 and proc.stderr.startswith("readiness:"),
                "rc=%s err=%r" % (proc.returncode, proc.stderr))
    proc = run_python(source, [os.path.join(FIX_READINESS, "absent.json")])
    h.check("barrier-reader-refuses-absent", proc.returncode == 1 and "unreadable" in proc.stderr, proc.stderr)
    link = os.path.join(tmp, "symlink.json")
    os.symlink(os.path.join(FIX_READINESS, "enabled.json"), link)
    proc = run_python(source, [link])
    h.check("barrier-reader-refuses-symlink", proc.returncode == 1 and "symlink" in proc.stderr, proc.stderr)
    ok, _exc = refusal(ri, "state-invalid", ri.load_readiness, link)
    h.check("reader-refuses-symlink", ok, "a symlink was followed")
    # mutations of the module reader: the broken copy must be caught by the probes above
    for name, old, new, fixture in (
            ("reader-extra-key-check", "    if set(data) != keys:", "    if False:", "invalid-extra-key.json"),
            ("reader-state-dictionary", 'if data["state"] not in STATES or not isinstance(data["state"], str):',
             "if False:", "invalid-state.json"),
            ("reader-enabled-needs-complete-readback", 'if data["state"] == "enabled":', "if False:",
             "invalid-enabled-incomplete.json"),
            ("reader-schema", 'if type(data.get("schema")) is not int or data["schema"] != SCHEMA:', "if False:",
             "invalid-schema-2.json"),
            ("reader-failed-needs-reason", 'if data["state"] == "failed" and not reason:', "if False:",
             "invalid-failed-without-reason.json")):
        with mutated_file(ROUTE_INIT, old, new, tmp) as copy:
            mutant = load_module(copy, "route_init_mut_" + name.replace("-", "_"))
            h.mutation(name, lambda m=mutant, f=fixture: m.load_readiness(os.path.join(FIX_READINESS, f)) is not None)
    with mutated_file(ROUTE_INIT, 'if data["default"] != expected:', "if False:", tmp) as copy:
        mutant = load_module(copy, "route_init_mut_default")
        h.mutation("reader-original-default-line", lambda: mutant.load_original(
            os.path.join(FIX_ORIGINAL, "invalid-default-mismatch.json")) is not None)


# ---- generated commands (golden) --------------------------------------------

def test_commands(h, ri, tmp):
    batch = ri.ssh_return_batch("inet g9s_ssh_return", "eth0", "0x5348")
    h.equal("golden-nft-ssh-return", batch, GOLDEN_NFT)
    h.equal("golden-ip-rule-and-table", ri.ssh_return_ip_commands(GATEWAY, "eth0"), [
        ["ip", "rule", "add", "pref", "100", "fwmark", "0x5348/0xffffffff", "lookup", "5348"],
        ["ip", "route", "replace", "default", "via", GATEWAY, "dev", "eth0", "table", "5348"]])
    h.equal("golden-default-via-router", ri.default_route_command(ROUTER, "eth1"),
            ["ip", "route", "replace", "default", "via", ROUTER, "dev", "eth1"])
    h.equal("golden-restore-default", ri.restore_default_command({"gateway": GATEWAY, "dev": "eth0"}),
            ["ip", "route", "replace", "default", "via", GATEWAY, "dev", "eth0"])
    probe = ri.probe_commands()
    h.check("golden-probe-same-batch-form",
            probe["nft_batch"].startswith("destroy table inet g9s_probe\ntable inet g9s_probe {")
            and "ct mark set 0x5349" in probe["nft_batch"] and "meta mark set ct mark" in probe["nft_batch"]
            and 'iifname "g9sprobe0"' in probe["nft_batch"], probe["nft_batch"])
    h.equal("golden-probe-rule", probe["rule_add"],
            ["ip", "rule", "add", "pref", "5349", "fwmark", "0x5349/0xffffffff", "lookup", "main"])
    h.equal("golden-probe-cleanup", [probe["rule_del"], probe["nft_destroy"]],
            [["ip", "rule", "del", "pref", "5349"], ["nft", "destroy", "table", "inet", "g9s_probe"]])
    h.equal("golden-probe-table-name", ri.PROBE_TABLE, "inet g9s_probe")
    h.check("golden-probe-mark-differs", ri.PROBE_MARK_TEXT != ri.MARK_TEXT and ri.PROBE_PREF != ri.RULE_PREF)

    def still_golden(text):
        return text == GOLDEN_NFT

    h.mutation("golden-without-ct-mark-set",
               lambda: not still_golden(GOLDEN_NFT.replace("ct state new ct mark set 0x5348", "ct state new")))
    h.mutation("golden-without-destroy",
               lambda: not still_golden(GOLDEN_NFT.replace("destroy table inet g9s_ssh_return\n", "")))
    with mutated_file(ROUTE_INIT,
                      '"    iifname \\"%(dev)s\\" tcp dport %(port)d ct state new ct mark set %(mark)s\\n"',
                      '"    iifname \\"%(dev)s\\" tcp dport %(port)d ct state new\\n"', tmp) as copy:
        mutant = load_module(copy, "route_init_mut_batch")
        h.mutation("renderer-drops-ct-mark-set", lambda: not still_golden(
            mutant.ssh_return_batch("inet g9s_ssh_return", "eth0", "0x5348")))
    with mutated_file(ROUTE_INIT, '"lookup", str(TABLE)]', '"lookup", "main"]', tmp) as copy:
        mutant = load_module(copy, "route_init_mut_lookup")
        h.mutation("renderer-wrong-lookup-table", lambda: mutant.ssh_return_ip_commands(GATEWAY, "eth0")
                   != ri.ssh_return_ip_commands(GATEWAY, "eth0"))
    with mutated_file(ROUTE_INIT, "SSH_PORT = 22", "SSH_PORT = 2222", tmp) as copy:
        mutant = load_module(copy, "route_init_mut_port")
        h.mutation("renderer-changes-the-ssh-port", lambda: not still_golden(
            mutant.ssh_return_batch("inet g9s_ssh_return", "eth0", "0x5348")))

    # parse_default: one exact line, nothing else
    h.equal("parse-default-exact", ri.parse_default("default via 172.18.0.1 dev eth0\n"),
            {"gateway": GATEWAY, "dev": "eth0", "default": ORIG_DEFAULT})
    h.equal("parse-default-squeezes-whitespace",
            ri.parse_default("default  via   172.18.0.1 dev eth0  \n")["default"], ORIG_DEFAULT)
    for name, text in (("none", ""), ("two", ORIG_DEFAULT + "\ndefault via 192.0.2.254 dev eth1\n"),
                       ("no-via", "default dev eth0 scope link\n"),
                       ("metric", "default via 172.18.0.1 dev eth0 metric 100\n"),
                       ("bad-gateway", "default via 172.18.0 dev eth0\n"),
                       ("bad-dev", "default via 172.18.0.1 dev eth 0\n")):
        ok, exc = refusal(ri, "default-ambiguous", ri.parse_default, text)
        h.check("parse-default-refuses-" + name, ok, "code %r" % (getattr(exc, "code", None),))
    for name, env, code in (("missing", {}, "router-ip-missing"),
                            ("empty", {"G9S_ROUTER_IP": " "}, "router-ip-missing"),
                            ("not-ipv4", {"G9S_ROUTER_IP": "router"}, "router-ip-invalid"),
                            ("ipv6", {"G9S_ROUTER_IP": "fd00::2"}, "router-ip-invalid")):
        ok, exc = refusal(ri, code, ri.router_ip_from_env, env)
        h.check("router-ip-" + name, ok, "code %r" % (getattr(exc, "code", None),))
    h.equal("router-ip-valid", ri.router_ip_from_env({"G9S_ROUTER_IP": " " + ROUTER + "\n"}), ROUTER)


# ---- the shared DNS codec (FR-12) and its cross test with the barrier ----------

def load_dnsprobe():
    if VPNLIB_PARENT not in sys.path:
        sys.path.insert(0, VPNLIB_PARENT)
    return importlib.import_module("vpnlib.dnsprobe")


@contextlib.contextmanager
def injected(mutant):
    """Serves ``mutant`` as ``vpnlib.dnsprobe`` to every module loaded
    inside the block; restores the real module afterwards."""
    vpnlib = importlib.import_module("vpnlib")
    saved_module = sys.modules.get("vpnlib.dnsprobe")
    saved_attr = getattr(vpnlib, "dnsprobe", None)
    sys.modules["vpnlib.dnsprobe"] = mutant
    setattr(vpnlib, "dnsprobe", mutant)
    try:
        yield
    finally:
        if saved_module is None:
            sys.modules.pop("vpnlib.dnsprobe", None)
        else:
            sys.modules["vpnlib.dnsprobe"] = saved_module
        if saved_attr is None:
            if hasattr(vpnlib, "dnsprobe"):
                delattr(vpnlib, "dnsprobe")
        else:
            setattr(vpnlib, "dnsprobe", saved_attr)


DNS_SERVER_LINE = 'SERVER, PORT = "127.0.0.11", 53'


def module_outcome(dp, packet, qid):
    """The codec's verdict in the terms of the barrier fragment: an answer
    is accepted only with rcode 0 and at least one A record."""
    try:
        rcode, addresses = dp.parse_response(packet, qid)
    except dp.DnsError as exc:
        return ("error", str(exc))
    if rcode:
        return ("error", "rcode %d" % rcode)
    if not addresses:
        return ("error", "no addresses")
    return ("ok", list(addresses))


def fragment_outcome(source, responder):
    proc = run_python(source.replace(DNS_SERVER_LINE, 'SERVER, PORT = "127.0.0.1", %d' % responder.port))
    if proc.returncode == 0:
        return ("ok", proc.stdout.split())
    return ("error", proc.stderr.strip())


def test_dnsprobe_module(h, ri, tmp):
    dp = load_dnsprobe()
    h.equal("dnsprobe-reasons", tuple(dp.REASONS),
            ("not-ascii", "short", "id-mismatch", "not-response", "truncated", "malformed"))
    h.check("dnsprobe-error-is-valueerror", issubclass(dp.DnsError, ValueError))
    qid = b"\x12\x34"
    h.equal("dnsprobe-query-bytes", dp.build_query("a.example", qid).hex(),
            (b"\x12\x34\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0) + b"\x01a\x07example\x00\x00\x01\x00\x01").hex())
    h.equal("dnsprobe-trailing-dot-dropped", dp.build_query("a.example.", qid), dp.build_query("a.example", qid))
    h.equal("dnsprobe-probe-name-query", dp.build_query(PROBE_NAME, qid),
            struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + dns_name_bytes(PROBE_NAME) + struct.pack("!HH", 1, 1))
    for name, label in (("не-ascii.invalid", "dnsprobe-refuses-non-ascii"), ("a" * 64 + ".invalid", "dnsprobe-refuses-long-label")):
        exc = h.raises(label, dp.DnsError, dp.build_query, name, qid)
        h.check(label + "-reason", exc is not None and exc.reason == "not-ascii", repr(exc))
    # parser: answers and the named refusals
    h.equal("dns-parse-fake-ip", dp.parse_response(make_response(0x1234, PROBE_NAME, (FAKE_IP,)), b"\x12\x34"), (0, [FAKE_IP]))
    h.equal("dns-parse-uncompressed-name", dp.parse_response(make_response(0x1234, PROBE_NAME, (FAKE_IP,), compression=False), b"\x12\x34"), (0, [FAKE_IP]))
    h.equal("dns-parse-multiple", dp.parse_response(make_response(0x1234, PROBE_NAME, (FAKE_IP, PUBLIC_IP)), b"\x12\x34"), (0, [FAKE_IP, PUBLIC_IP]))
    h.equal("dns-parse-nxdomain-is-a-code", dp.parse_response(make_response(0x1234, PROBE_NAME, (), rcode=3), b"\x12\x34"), (3, []))
    h.equal("dns-parse-no-answer-is-a-code", dp.parse_response(make_response(0x1234, PROBE_NAME, ()), b"\x12\x34"), (0, []))
    for name, packet, reason, message in (
            ("short", b"\x12\x34\x80", "short", "short response"),
            ("foreign-id", make_response(0x1235, PROBE_NAME, (FAKE_IP,)), "id-mismatch", "transaction id mismatch"),
            ("query-not-response", dp.build_query(PROBE_NAME, qid), "not-response", "not a response"),
            ("truncated", make_response(0x1234, PROBE_NAME, (FAKE_IP,))[:2] + struct.pack("!H", 0x8180 | 0x0200)
             + make_response(0x1234, PROBE_NAME, (FAKE_IP,))[4:], "truncated", "truncated response"),
            ("truncated-name", b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00", "malformed", "truncated name"),
            ("truncated-record", make_response(0x1234, PROBE_NAME, (FAKE_IP,))[:-2], "malformed", "truncated rdata"),
            ("pointer-to-own-question", b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01",
             "malformed", "forward compression pointer"),
            ("pointer-self-loop", pointer_answer(0x1234, b"\xc0\x29"), "malformed", "forward compression pointer"),
            ("pointer-beyond", pointer_answer(0x1234, b"\xc0\xff"), "malformed", "forward compression pointer"),
            ("pointer-forward", pointer_answer(0x1234, b"\xc0\x30"), "malformed", "forward compression pointer"),
            ("pointer-truncated", pointer_answer(0x1234, b"\xc0")[:-14], "malformed", "bad compression pointer"),
            ("label-reserved", pointer_answer(0x1234, b"\x40\x01"), "malformed", "reserved label type")):
        exc = h.raises("dns-parse-refuses-" + name, dp.DnsError, dp.parse_response, packet, qid)
        h.check("dns-parse-refusal-" + name, exc is not None and exc.reason == reason and str(exc) == message, repr(exc))
    # the UDP round trip
    fake = Responder("fake")
    try:
        h.equal("dns-query-fake-ip", dp.query("127.0.0.1", PROBE_NAME, fake.port), (0, [FAKE_IP]))
        h.equal("dns-query-one-attempt", len(fake.queries), 1)
        fake.mode = "multi"
        h.equal("dns-query-multi", dp.query("127.0.0.1", PROBE_NAME, fake.port), (0, [FAKE_IP, "198.18.0.9"]))
        fake.mode = "nxdomain"
        h.equal("dns-query-nxdomain", dp.query("127.0.0.1", PROBE_NAME, fake.port), (3, []))
        fake.mode = "garbage"
        exc = h.raises("dns-query-garbage", dp.DnsError, dp.query, "127.0.0.1", PROBE_NAME, fake.port)
        h.check("dns-query-garbage-reason", exc is not None and exc.reason in ("short", "malformed"), repr(exc))
        fake.canned = lambda q, data: None  # silent
        before = len(fake.queries)
        exc = h.raises("dns-query-timeout-is-oserror", OSError, dp.query, "127.0.0.1", PROBE_NAME, fake.port, 0.2, 2)
        h.check("dns-query-timeout-type-preserved", type(exc).__name__ == "timeout", repr(exc))
        h.equal("dns-query-retries-once", len(fake.queries) - before, 2)
    finally:
        fake.close()
    # the route-init consumer: same refusal name, same detail shape, same range check
    fake = Responder("fake")
    try:
        h.equal("dns-probe-fake-ip", ri.dns_probe("127.0.0.1", PROBE_NAME, fake.port), [FAKE_IP])
        fake.mode = "nxdomain"
        ok, exc = refusal(ri, "dns-probe", ri.dns_probe, "127.0.0.1", PROBE_NAME, fake.port)
        h.check("dns-probe-nxdomain", ok and "rcode 3" in (exc.detail if exc else ""), "exc=%r" % (exc,))
        fake.mode = "garbage"
        ok, _exc = refusal(ri, "dns-probe", ri.dns_probe, "127.0.0.1", PROBE_NAME, fake.port)
        h.check("dns-probe-garbage", ok, "garbage was accepted")
        fake.canned = lambda q, data: None
        before = len(fake.queries)
        ok, exc = refusal(ri, "dns-probe", ri.dns_probe, "127.0.0.1", PROBE_NAME, fake.port, 0.2, 1)
        h.check("dns-probe-silent-server", ok and "timed out" in (exc.detail if exc else ""), "exc=%r" % (exc,))
        h.equal("dns-probe-silent-one-attempt", len(fake.queries) - before, 1)
    finally:
        fake.close()
    h.check("route-init-has-no-local-codec", "HHHHHH" not in read(ROUTE_INIT) and "_skip_name" not in read(ROUTE_INIT)
            and "recvfrom" not in read(ROUTE_INIT) and "load_dnsprobe" in read(ROUTE_INIT))
    # regression on the common cause: the old header unpack (four fields out of twelve bytes)
    valid = make_response(0x1234, PROBE_NAME, (FAKE_IP,))
    with mutated_file(DNSPROBE, 'qdcount, ancount = struct.unpack("!HH", data[4:8])',
                      'qdcount, ancount = struct.unpack("!HHHH", data[:12])', tmp) as copy:
        mutant = load_module(copy, "dnsprobe_mut_header")

        def detected():
            try:
                return module_outcome(mutant, valid, b"\x12\x34")[0] != "ok"
            except Exception:  # the broken copy fails in another way: still detected
                return True
        h.mutation("dnsprobe-old-header-unpack", detected)
    # the consumer really calls the module: a copy whose parser finds nothing makes the probe find nothing
    with mutated_file(DNSPROBE, "return flags & 0x000F, addresses", "return 0, []", tmp) as copy:
        mutant = load_module(copy, "dnsprobe_mut_empty")
        fake = Responder("fake")
        try:
            with injected(mutant):
                consumer = load_module(ROUTE_INIT, "route_init_x")
                h.mutation("route-init-calls-the-module", lambda: consumer.dns_probe("127.0.0.1", PROBE_NAME, fake.port) == [])
        finally:
            fake.close()
    # cross test: one corpus, the module and the barrier's inline fragment agree
    source = barrier_fragment("# g9s-barrier-dns:")
    h.check("barrier-dns-probe-addresses-embedded-resolver", DNS_SERVER_LINE in source, "the fixed server line is gone")
    corpus = [
        ("valid-a", lambda q: make_response(q, PROBE_NAME, (FAKE_IP,)), "ok", [FAKE_IP]),
        ("several-a", lambda q: make_response(q, PROBE_NAME, (FAKE_IP, "198.18.0.9")), "ok", [FAKE_IP, "198.18.0.9"]),
        ("uncompressed-name", lambda q: make_response(q, PROBE_NAME, (FAKE_IP,), compression=False), "ok", [FAKE_IP]),
        ("foreign-question", lambda q: make_response(q, "other.invalid", (FAKE_IP,)), "ok", [FAKE_IP]),
        ("no-answer", lambda q: make_response(q, PROBE_NAME, ()), "error", None),
        ("nxdomain", lambda q: make_response(q, PROBE_NAME, (), rcode=3), "error", "rcode"),
        ("short", lambda q: b"\x00\x01", "error", None),
        ("truncated-record", lambda q: make_response(q, PROBE_NAME, (FAKE_IP,))[:-2], "error", None),
        ("pointer-self-loop", lambda q: pointer_answer(q, b"\xc0\x29"), "error", "forward compression pointer"),
        ("pointer-beyond-datagram", lambda q: pointer_answer(q, b"\xc0\xff"), "error", "forward compression pointer"),
        ("pointer-forward", lambda q: pointer_answer(q, b"\xc0\x30"), "error", "forward compression pointer"),
        ("label-reserved-type", lambda q: pointer_answer(q, b"\x40\x01"), "error", "reserved label type"),
    ]
    for name, build, kind, needle in corpus:
        responder = Responder("fake")
        responder.canned = lambda q, data, build=build: build(q)
        try:
            request_qid = b"\xab\xcd"
            mine = module_outcome(dp, build(0xABCD), request_qid)
            theirs = fragment_outcome(source, responder)
        finally:
            responder.close()
        h.check("dns-cross-" + name, mine[0] == theirs[0] == kind
                and (mine[1] == theirs[1] if kind == "ok" else (needle is None or needle in mine[1] and needle in theirs[1])),
                "module=%r fragment=%r" % (mine, theirs))
    # Both copies refuse a response with TC set, with the same text: a truncated
    # answer is not a complete proof of the effective upstream. (The barrier
    # fragment used to accept it when a whole A record was in it; aligned by
    # the manager after the shared codec was introduced.)
    truncated = lambda q: make_response(q, PROBE_NAME, (FAKE_IP,))[:2] + struct.pack("!H", 0x8180 | 0x0200) \
        + make_response(q, PROBE_NAME, (FAKE_IP,))[4:]  # noqa: E731
    responder = Responder("fake")
    responder.canned = lambda q, data: truncated(q)
    try:
        mine = module_outcome(dp, truncated(0xABCD), b"\xab\xcd")
        theirs = fragment_outcome(source, responder)
    finally:
        responder.close()
    h.check("dns-cross-truncated-equal", mine[0] == theirs[0] == "error"
            and "truncated response" in mine[1] and "truncated response" in theirs[1],
            "the two copies diverge on a truncated response: module=%r fragment=%r" % (mine, theirs))
    # K5 regression on the fragment: its old pointer handling (a pointer is just
    # two bytes, nothing is followed or checked) must go red on the self-loop case
    lax_old = ("            if offset + 1 >= len(data) or jumps >= 16:\n"
               "                raise ValueError(\"bad compression pointer\")\n"
               "            if end is None:\n"
               "                end = offset + 2\n"
               "            target = ((length & 0x3F) << 8) | data[offset + 1]\n"
               "            if target >= offset:\n"
               "                raise ValueError(\"forward compression pointer\")\n"
               "            offset = target\n"
               "            jumps += 1\n"
               "            continue")
    with mutated_file(ENTRYPOINT, lax_old, "            return offset + 2", tmp) as copy:
        lines = read(copy).splitlines()
        start = next(index for index, line in enumerate(lines) if line.startswith("# g9s-barrier-dns:"))
        end = next(index for index in range(start, len(lines)) if lines[index] == "PY")
        lax_source = "\n".join(lines[start:end]) + "\n"
        responder = Responder("fake")
        responder.canned = lambda q, data: pointer_answer(q, b"\xc0\x29")
        try:
            h.mutation("barrier-dns-pointer-checks", lambda: fragment_outcome(lax_source, responder)[0] == "ok")
        finally:
            responder.close()


def test_dns(h, ri, tmp):
    """The barrier's inline probe against a live responder (kept from the
    package's own probes: the fragment is the second copy of the codec)."""
    source = barrier_fragment("# g9s-barrier-dns:")
    for mode, accepted in (("fake", True), ("multi", True), ("nonfake", False), ("mixed", False),
                           ("nxdomain", False), ("garbage", False)):
        responder = Responder(mode)
        try:
            proc = run_python(source.replace(DNS_SERVER_LINE, 'SERVER, PORT = "127.0.0.1", %d' % responder.port))
            if accepted:
                h.check("barrier-dns-accepts-" + mode, proc.returncode == 0 and FAKE_IP in proc.stdout,
                        "rc=%s out=%r err=%r" % (proc.returncode, proc.stdout, proc.stderr))
            else:
                h.check("barrier-dns-refuses-" + mode,
                        proc.returncode == 1 and proc.stderr.startswith("dns probe:"),
                        "rc=%s out=%r" % (proc.returncode, proc.stdout))
        finally:
            responder.close()
    with mutated_file(ENTRYPOINT,
                      "if not addresses or not all(ipaddress.ip_address(address) in RANGE for address in addresses):",
                      "if not addresses:", tmp) as copy:
        lines = read(copy).splitlines()
        start = next(index for index, line in enumerate(lines) if line.startswith("# g9s-barrier-dns:"))
        end = next(index for index in range(start, len(lines)) if lines[index] == "PY")
        mutant = "\n".join(lines[start:end]) + "\n"
        responder = Responder("nonfake")
        try:
            proc = run_python(mutant.replace(DNS_SERVER_LINE, 'SERVER, PORT = "127.0.0.1", %d' % responder.port))
            h.mutation("barrier-dns-range-check", lambda: proc.returncode == 0 and PUBLIC_IP in proc.stdout)
        finally:
            responder.close()


# ---- the state machine, executed by the real module over the doubles -------

def fresh_namespace(net, netns=NETNS_A, default=ORIG_DEFAULT):
    """A never-enabled fake namespace with no state records at all."""
    net.set_netns(netns)
    net.put("default4", default + "\n")
    net.drop("default6")
    net.put("rules", BASE_RULES)
    net.put("table5348", "")
    net.drop("nft_table")
    net.drop("nft_probe")
    net.put("transit", "eth1\n")
    net.drop("ov_route_get")
    net.drop("ov_route_get_mark")
    for name in os.listdir(net.state):
        os.unlink(os.path.join(net.state, name))


def test_state_machine(h, ri, tmp):
    responder = Responder("fake")
    net = FakeNet(os.path.join(tmp, "sm"))
    configure(ri, net, responder)
    original_path = net.state_path("original-default.json")
    readiness_path = net.state_path("readiness.json")
    enable = lambda *a, **k: quiet(ri.cmd_enable, *a, **k)[0]  # noqa: E731
    disable = lambda *a, **k: quiet(ri.cmd_disable, *a, **k)[0]  # noqa: E731
    try:
        with InProcess(net):
            fresh_namespace(net)
            h.equal("enable-fresh-rc", enable(net.state, ROUTER), 0)
            original = json.loads(read(original_path))
            readiness = json.loads(read(readiness_path))
            h.check("enable-fresh-original", original["netns"] == NETNS_A and original["default"] == ORIG_DEFAULT
                    and original["saved_by"] == ri.VERSION, repr(original))
            h.equal("enable-fresh-modes", (net.mode("original-default.json"), net.mode("readiness.json")), ("600", "644"))
            h.check("enable-fresh-readiness", readiness["state"] == "enabled" and readiness["netns"] == NETNS_A
                    and readiness["transit_dev"] == "eth1" and readiness["router_ip"] == ROUTER
                    and all(value is True for value in readiness["readback"].values())
                    and len(readiness["ssh_return"]["nft_sha256"]) == 64 and readiness["reason"] is None
                    and readiness["orig"] == {"gateway": GATEWAY, "dev": "eth0"}
                    and readiness["dns_probe"] == {"name": PROBE_NAME, "range": "198.18.0.0/15"}, repr(readiness)[:400])
            h.equal("enable-fresh-default", net.get("default4").strip(), ROUTER_DEFAULT)
            h.check("enable-fresh-rule-and-table", RULE_100 in net.get("rules").splitlines()
                    and net.get("table5348").strip() == ORIG_DEFAULT, repr(net.get("rules")))
            h.check("enable-fresh-nft-table", (net.get("nft_table") or "").count("ct mark set 0x5348") == 1
                    and 'iifname "eth0" tcp dport 22' in (net.get("nft_table") or ""), repr(net.get("nft_table")))
            h.check("enable-probe-left-nothing", net.get("nft_probe") is None and "5349:" not in net.get("rules"),
                    "probe table or probe rule left behind")
            h.equal("enable-fresh-no-tmp-files", sorted(os.listdir(net.state)), ["original-default.json", "readiness.json"])
            h.check("enable-ssh-rule-before-default-switch", net.calls_text().index("nft -f -") < net.calls_text().index(
                "ip route replace default via %s dev eth1" % ROUTER), net.calls_text())
            first_original = read(original_path)
            # repeat enable: the original record is never rewritten
            h.equal("enable-repeat-rc", enable(net.state, ROUTER), 0)
            h.check("enable-repeat-original-bytes", read(original_path) == first_original, "original rewritten by a repeat enable")
            h.check("enable-repeat-single-rule", net.get("rules").splitlines().count(RULE_100) == 1, repr(net.get("rules")))
            h.equal("status-after-enable", report_json(ri.cmd_status, net.state)[0], 0)
            h.equal("readback-after-enable", report_json(ri.cmd_readback, net.state)[0], 0)
            # disable: exactly the recorded default back, nothing else
            h.equal("disable-rc", disable(net.state), 0)
            h.equal("disable-restored-default", net.get("default4").strip(), ORIG_DEFAULT)
            h.check("disable-removed", "100:" not in net.get("rules") and net.get("table5348").strip() == ""
                    and net.get("nft_table") is None, "remains: %r %r" % (net.get("rules"), net.get("nft_table")))
            disabled = json.loads(read(readiness_path))
            h.check("disable-readiness", disabled["state"] == "disabled" and disabled["readback"]["dns"] is None
                    and disabled["reason"] is None and disabled["netns"] == NETNS_A, repr(disabled)[:300])
            h.equal("disable-repeat-rc", disable(net.state), 0)
            # re-enable in the same netns after a disable: resume, original kept
            h.equal("reenable-rc", enable(net.state, ROUTER), 0)
            h.check("reenable-original-bytes", read(original_path) == first_original)
            # new lifecycle (another netns): the original record is rewritten
            fresh_namespace(net, NETNS_B)
            h.equal("enable-new-lifecycle-rc", enable(net.state, ROUTER), 0)
            h.check("enable-new-lifecycle-original", json.loads(read(original_path))["netns"] == NETNS_B
                    and read(original_path) != first_original)
            # a stale readiness never drives a disable: nothing changes
            net.set_netns(NETNS_A)
            before = (read(original_path), read(readiness_path), net.get("default4"), net.get("rules"))
            ok, exc = refusal(ri, "stale-readiness", ri.cmd_disable, net.state)
            h.check("disable-stale-refused", ok, "code %r" % (getattr(exc, "code", None),))
            h.check("disable-stale-nothing-changed", (read(original_path), read(readiness_path), net.get("default4"),
                                                      net.get("rules")) == before)
            rc, report = report_json(ri.cmd_status, net.state)
            h.check("status-stale", rc == 1 and report["reason"] == "stale-readiness", repr(report))
            rc, report = report_json(ri.cmd_readback, net.state)
            h.check("readback-stale", rc == 1 and report["reason"] == "stale-readiness", repr(report))
            # disable with a readiness but no original record: mismatch, nothing changes
            net.set_netns(NETNS_B)
            os.unlink(original_path)
            ok, exc = refusal(ri, "original-mismatch", ri.cmd_disable, net.state)
            h.check("disable-without-original-refused", ok, "code %r" % (getattr(exc, "code", None),))
            h.check("disable-without-original-keeps-route", net.get("default4").strip() == ROUTER_DEFAULT)
            # status with no record at all
            fresh_namespace(net, NETNS_B)
            rc, report = report_json(ri.cmd_status, net.state)
            h.check("status-unknown", rc == 1 and report["reason"] == "unknown-state", repr(report))
            # half-applied, untouched: record present, readiness lost, default still the original
            enable(net.state, ROUTER)
            os.unlink(readiness_path)
            net.put("default4", ORIG_DEFAULT + "\n")
            net.put("rules", BASE_RULES)
            net.put("table5348", "")
            net.drop("nft_table")
            half_original = read(original_path)
            h.equal("enable-half-untouched-rc", enable(net.state, ROUTER), 0)
            h.check("enable-half-untouched-original-kept", read(original_path) == half_original)
            h.check("enable-half-untouched-applied", RULE_100 in net.get("rules").splitlines()
                    and net.get("default4").strip() == ROUTER_DEFAULT)
            # half-applied, switched: the default already points at the router -> no second switch
            os.unlink(readiness_path)
            open(net.calls, "w").close()
            h.equal("enable-half-switched-rc", enable(net.state, ROUTER), 0)
            h.check("enable-half-switched-no-default-replace",
                    "ip route replace default via %s dev eth1" % ROUTER not in net.calls_text(), net.calls_text())
            # unknown default: refusal, nothing written
            fresh_namespace(net, NETNS_B)
            enable(net.state, ROUTER)
            os.unlink(readiness_path)
            net.put("default4", "default via 192.0.2.254 dev eth0\n")
            ok, exc = refusal(ri, "unknown-state", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-unknown-refused", ok, "code %r" % (getattr(exc, "code", None),))
            h.equal("enable-unknown-nothing-written", sorted(os.listdir(net.state)), ["original-default.json"])
            h.equal("enable-unknown-route-untouched", net.get("default4").strip(), "default via 192.0.2.254 dev eth0")
    finally:
        responder.close()


def test_failures(h, ri, tmp):
    """Every refusal path: the named code, what was left behind, and the
    ``failed`` readiness that makes it visible to the barrier at once."""
    responder = Responder("fake")
    net = FakeNet(os.path.join(tmp, "fail"))
    configure(ri, net, responder)
    original_path = net.state_path("original-default.json")
    readiness_path = net.state_path("readiness.json")
    enable = lambda *a, **k: quiet(ri.cmd_enable, *a, **k)[0]  # noqa: E731
    try:
        with InProcess(net):
            # transit == device of the original default: refused after the SSH rule, before the default
            fresh_namespace(net)
            net.put("transit", "eth0\n")
            ok, exc = refusal(ri, "transit-unreachable", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-transit-unreachable", ok, "code %r" % (getattr(exc, "code", None),))
            failed = json.loads(read(readiness_path))
            h.check("enable-transit-unreachable-visible", failed["state"] == "failed"
                    and failed["reason"].startswith("transit-unreachable") and failed["transit_dev"] == "eth0"
                    and failed["ssh_return"]["nft_sha256"] == "" and failed["enabled_at"] is None
                    and all(value is False for value in failed["readback"].values()), repr(failed)[:300])
            h.equal("enable-transit-unreachable-default-untouched", net.get("default4").strip(), ORIG_DEFAULT)
            h.check("enable-transit-unreachable-ssh-rule-installed", RULE_100 in net.get("rules").splitlines())
            h.check("enable-transit-unreachable-original-recorded", os.path.exists(original_path))
            # recovery in the same netns: resume from the untouched default
            net.put("transit", "eth1\n")
            h.equal("enable-recovered-rc", enable(net.state, ROUTER), 0)
            h.check("enable-recovered-readiness", json.loads(read(readiness_path))["state"] == "enabled")
            # an IPv6 default is a policy bypass: named code, failed readiness
            fresh_namespace(net)
            net.put("default6", "default via fe80::1 dev eth0\n")
            ok, exc = refusal(ri, "ipv6-default-present", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-ipv6-default-present", ok, "code %r" % (getattr(exc, "code", None),))
            failed = json.loads(read(readiness_path))
            h.check("enable-ipv6-visible", failed["state"] == "failed"
                    and failed["reason"].startswith("ipv6-default-present")
                    and failed["readback"]["ipv6"] is False and failed["readback"]["default"] is True, repr(failed)[:300])
            net.drop("default6")
            h.equal("enable-after-ipv6-removed-rc", enable(net.state, ROUTER), 0)
            # the nft table not as installed: readback-nft (the default already switched)
            fresh_namespace(net)
        with InProcess(net, mutate_nft=True):
            ok, exc = refusal(ri, "readback-nft", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-readback-nft", ok, "code %r" % (getattr(exc, "code", None),))
            failed = json.loads(read(readiness_path))
            h.check("enable-readback-nft-visible", failed["state"] == "failed"
                    and failed["reason"].startswith("readback-nft") and failed["readback"]["nft"] is False
                    and failed["readback"]["default"] is True, repr(failed)[:300])
        with InProcess(net, fail_nft=True):
            # capability probe: nothing touched, nothing written
            fresh_namespace(net)
            rules_before = net.get("rules")
            ok, exc = refusal(ri, "capability-probe", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-capability-probe", ok, "code %r" % (getattr(exc, "code", None),))
            h.equal("enable-capability-probe-nothing-written", os.listdir(net.state), [])
            h.equal("enable-capability-probe-rules-untouched", net.get("rules"), rules_before)
            h.check("enable-capability-probe-no-table", net.get("nft_table") is None and net.get("nft_probe") is None)
        with InProcess(net):
            # ambiguous default: no route guess, nothing written
            fresh_namespace(net)
            net.put("default4", ORIG_DEFAULT + "\ndefault via 192.0.2.254 dev eth1\n")
            ok, exc = refusal(ri, "default-ambiguous", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-default-ambiguous", ok, "code %r" % (getattr(exc, "code", None),))
            h.equal("enable-default-ambiguous-nothing-written", os.listdir(net.state), [])
            net.put("default4", "")
            ok, _exc = refusal(ri, "default-ambiguous", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-default-none", ok)
            # a foreign rule at pref 100 is never deleted
            fresh_namespace(net)
            net.put("rules", BASE_RULES + "100:\tfrom all lookup 55\n")
            ok, exc = refusal(ri, "rule-conflict", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-rule-conflict", ok, "code %r" % (getattr(exc, "code", None),))
            h.check("enable-rule-conflict-foreign-kept", "100:\tfrom all lookup 55" in net.get("rules").splitlines()
                    and net.get("default4").strip() == ORIG_DEFAULT, repr(net.get("rules")))
            h.check("enable-rule-conflict-visible",
                    json.loads(read(readiness_path))["reason"].startswith("rule-conflict"))
            # a corrupt readiness is refused before anything, even for a fresh netns
            fresh_namespace(net, NETNS_B)
            write_bytes(readiness_path, read_bytes(os.path.join(FIX_READINESS, "invalid-extra-key.json")))
            ok, exc = refusal(ri, "state-invalid", ri.cmd_enable, net.state, ROUTER)
            h.check("enable-corrupt-readiness-refused", ok, "code %r" % (getattr(exc, "code", None),))
            h.equal("enable-corrupt-readiness-nothing-written", sorted(os.listdir(net.state)), ["readiness.json"])
            h.equal("enable-corrupt-readiness-route-untouched", net.get("default4").strip(), ORIG_DEFAULT)
            # state dir missing / not a directory
            ok, _exc = refusal(ri, "state-dir-missing", ri.cmd_enable, os.path.join(tmp, "absent"), ROUTER)
            h.check("enable-state-dir-missing", ok)
            not_a_dir = os.path.join(tmp, "not-a-dir")
            write_text(not_a_dir, "x")
            ok, _exc = refusal(ri, "state-dir-invalid", ri.cmd_disable, not_a_dir)
            h.check("disable-state-dir-invalid", ok)
            ok, _exc = refusal(ri, "state-dir-invalid", ri.cmd_disable, net.link)
            h.check("disable-state-dir-symlink-refused", ok)
            # CLI: usage, missing router address, missing state dir
            h.equal("cli-usage", ri.main([]), 2)
            h.equal("cli-unknown-command", ri.main(["frobnicate"]), 2)
            h.equal("cli-bad-option", ri.main(["enable", "--state-dir"]), 2)
            buffer = io.StringIO()
            with contextlib.redirect_stderr(buffer):
                rc = ri.main(["enable", "--state-dir", os.path.join(tmp, "absent")])
            h.check("cli-router-ip-missing", rc == 1 and "FATAL: router-ip-missing" in buffer.getvalue(),
                    buffer.getvalue())
            os.environ["G9S_ROUTER_IP"] = ROUTER
            try:
                buffer = io.StringIO()
                with contextlib.redirect_stderr(buffer):
                    rc = ri.main(["enable", "--state-dir", os.path.join(tmp, "absent")])
            finally:
                os.environ.pop("G9S_ROUTER_IP", None)
            h.check("cli-state-dir-missing", rc == 1 and "FATAL: state-dir-missing" in buffer.getvalue(),
                    buffer.getvalue())
    finally:
        responder.close()


# ---- the barrier, executed by bash over doubles ------------------------------

WRAPPER = """set -euo pipefail
log() { echo "devbox-entrypoint: $*"; }
die() { echo "devbox-entrypoint: FATAL: $*" >&2; exit 1; }
source "$1"
route_barrier
"""


def barrier_function_text():
    lines = read(ENTRYPOINT).splitlines()
    start = lines.index("route_barrier() {")
    end = next(index for index in range(start, len(lines)) if lines[index] == "}")
    return "\n".join(lines[start:end + 1]) + "\n"


def run_barrier(net, env_extra=None, timeout=120):
    """(rc, stdout+stderr text, ip calls) of one barrier run."""
    function = os.path.join(net.root, "route_barrier.sh")
    write_text(function, barrier_function_text())
    wrapper = os.path.join(net.root, "run_barrier.sh")
    write_text(wrapper, WRAPPER)
    open(net.calls, "w").close()
    for name in os.listdir(net.state):  # the "appeared" marker of a previous run
        if name.endswith(".appeared"):
            os.unlink(os.path.join(net.state, name))
    proc = subprocess.run([BASH, wrapper, function], env=net.env(env_extra), capture_output=True,
                          text=True, timeout=timeout)
    return proc.returncode, proc.stdout + proc.stderr, net.ip_calls()


def enabled_netns(net):
    """The fake namespace in the state route-init leaves after enable."""
    net.put("default4", ROUTER_DEFAULT + "\n")
    net.drop("default6")
    net.put("rules", BASE_RULES + RULE_100 + "\n")
    net.put("table5348", ORIG_DEFAULT + "\n")
    net.drop("ov_route_get")
    net.drop("ov_route_get_mark")


def test_barrier(h, tmp):
    responder = Responder("fake")
    net = FakeNet(os.path.join(tmp, "barrier"))
    on = {"DEVBOX_RUNTIME_ROUTE_BARRIER": "1", "DEVBOX_RUNTIME_ROUTE_STATE_DIR": net.state,
          "SB_NETNS": NETNS_A, "SB_DNS_PORT": str(responder.port), "DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT": "180",
          "DEVBOX_RUNTIME_AUTHORIZED_KEYS": SENTINEL}
    try:
        for name, value in (("unset", None), ("zero", "0"), ("word", "yes")):
            env = {"DEVBOX_RUNTIME_AUTHORIZED_KEYS": SENTINEL}
            if value is not None:
                env["DEVBOX_RUNTIME_ROUTE_BARRIER"] = value
            rc, out, calls = run_barrier(net, env)
            h.check("barrier-off-" + name, rc == 0 and out == "devbox-entrypoint: route barrier: off\n"
                    and net.calls_text() == "", "rc=%s out=%r calls=%r" % (rc, out, net.calls_text()))
        shutil.copy(os.path.join(FIX_READINESS, "enabled.json"), net.state_path("readiness.json"))
        enabled_netns(net)
        rc, out, calls = run_barrier(net, on)
        h.check("barrier-pass", rc == 0 and "route barrier: passed" in out and "dns %s" % FAKE_IP in out
                and "nft table attested by route-init sha256 0123456789ab" in out and "SENTINELKEY" not in out,
                "rc=%s out=%r" % (rc, out))
        h.equal("barrier-pass-ip-sequence", calls, [
            "ip -4 route show default", "ip -6 route show default", "ip rule show",
            "ip route get 192.0.2.1", "ip route get 192.0.2.1 mark 0x5348"])
        h.equal("barrier-pass-tool-sequence", net.calls_text().splitlines(), [
            "python3 json", "readlink /proc/self/ns/net", "ip -4 route show default", "ip -6 route show default",
            "ip rule show", "ip route get 192.0.2.1", "ip route get 192.0.2.1 mark 0x5348", "python3 dns"])
        net.put("default4", "  default   via %s  dev eth1  \n" % ROUTER)
        rc, out, _calls = run_barrier(net, on)
        h.check("barrier-pass-whitespace-tolerated", rc == 0 and "route barrier: passed" in out,
                "rc=%s out=%r" % (rc, out))
        enabled_netns(net)
        readiness_path = net.state_path("readiness.json")
        record = json.loads(read(os.path.join(FIX_READINESS, "enabled.json")))
        record["netns"] = NETNS_B
        fresh_other = os.path.join(tmp, "enabled-other-netns.json")
        write_text(fresh_other, json.dumps(record, indent=1, sort_keys=True) + "\n")
        fresh_here = os.path.join(FIX_READINESS, "enabled.json")
        short = {"DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT": "1"}
        hint = "deploy/vpn/paired-recreate.sh"
        slept = lambda: any(line.startswith("sleep ") for line in net.calls_text().splitlines())  # noqa: E731
        # absent: polled to the timeout; the death names the last observed state
        os.unlink(readiness_path)
        rc, out, calls = run_barrier(net, dict(on, **short))
        h.check("barrier-timeout-absent", rc == 1 and "timed out after 1s" in out and "last observed: absent" in out
                and hint in out and "SENTINELKEY" not in out, "rc=%s out=%r" % (rc, out))
        h.check("barrier-timeout-polled", slept() and calls == [], net.calls_text())
        rc, out, _calls = run_barrier(net, dict(on, DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT="abc"))
        h.check("barrier-timeout-not-numeric", rc == 1 and "must be an integer" in out, "rc=%s out=%r" % (rc, out))
        # stale (the previous namespace's record): the normal initial state of a paired
        # recreate — polled like a missing record, passes when the fresh record appears
        shutil.copy(fresh_here, readiness_path)
        stale_on = dict(on, SB_NETNS=NETNS_B)
        rc, out, calls = run_barrier(net, dict(stale_on, **short))
        h.check("barrier-stale-polled-to-timeout", rc == 1 and "timed out after 1s" in out
                and "last observed: stale" in out and hint in out and "SENTINELKEY" not in out,
                "rc=%s out=%r" % (rc, out))
        h.check("barrier-stale-no-readback-while-polling", slept() and calls == [], net.calls_text())
        appear_other = {"SB_APPEAR_SRC": fresh_other, "SB_APPEAR_DST": readiness_path}
        rc, out, calls = run_barrier(net, dict(stale_on, **appear_other))
        h.check("barrier-stale-then-fresh-passes", rc == 0 and "route barrier: passed" in out
                and "SENTINELKEY" not in out, "rc=%s out=%r" % (rc, out))
        h.check("barrier-stale-then-fresh-polled-once", slept() and calls == [
            "ip -4 route show default", "ip -6 route show default", "ip rule show",
            "ip route get 192.0.2.1", "ip route get 192.0.2.1 mark 0x5348"], net.calls_text())
        # failed in THIS namespace: final at once, with the recorded reason
        shutil.copy(os.path.join(FIX_READINESS, "failed.json"), readiness_path)
        enabled_netns(net)
        rc, out, calls = run_barrier(net, on)
        h.check("barrier-failed-here-is-final", rc == 1 and "route-init failed in this netns" in out
                and "transit-unreachable" in out and hint in out and "SENTINELKEY" not in out,
                "rc=%s out=%r" % (rc, out))
        h.check("barrier-failed-here-waits-for-nothing", not slept() and calls == [], net.calls_text())
        # failed in ANOTHER namespace: not final, polled like stale
        rc, out, _calls = run_barrier(net, dict(stale_on, **short))
        h.check("barrier-failed-elsewhere-polled", rc == 1 and "last observed: stale" in out
                and "failed in this netns" not in out, "rc=%s out=%r" % (rc, out))
        rc, out, _calls = run_barrier(net, dict(stale_on, **appear_other))
        h.check("barrier-failed-elsewhere-then-fresh-passes", rc == 0 and "route barrier: passed" in out,
                "rc=%s out=%r" % (rc, out))
        # disabled in THIS namespace: polled to the timeout, passes when the fresh record appears
        shutil.copy(os.path.join(FIX_READINESS, "disabled.json"), readiness_path)
        rc, out, _calls = run_barrier(net, dict(on, **short))
        h.check("barrier-disabled-polled-to-timeout", rc == 1 and "last observed: disabled" in out
                and hint in out and "SENTINELKEY" not in out, "rc=%s out=%r" % (rc, out))
        rc, out, _calls = run_barrier(net, dict(on, SB_APPEAR_SRC=fresh_here, SB_APPEAR_DST=readiness_path))
        h.check("barrier-disabled-then-fresh-passes", rc == 0 and "route barrier: passed" in out,
                "rc=%s out=%r" % (rc, out))
        # a record that does not parse is a refusal, never a wait
        shutil.copy(fresh_here, readiness_path)
        for fixture, needle in (("invalid-schema-2.json", "schema"), ("invalid-extra-key.json", "key set"),
                                ("invalid-state.json", "outside the dictionary"), ("not-json.json", "not JSON")):
            shutil.copy(os.path.join(FIX_READINESS, fixture), net.state_path("readiness.json"))
            rc, out, _calls = run_barrier(net, on)
            h.check("barrier-rejects-" + fixture, rc == 1 and "readiness record rejected" in out and needle in out,
                    "rc=%s out=%r" % (rc, out))
        link = net.state_path("readiness.json")
        os.unlink(link)
        os.symlink(os.path.join(FIX_READINESS, "enabled.json"), link)
        rc, out, _calls = run_barrier(net, on)
        h.check("barrier-rejects-symlink", rc == 1 and "symlink" in out, "rc=%s out=%r" % (rc, out))
        os.unlink(link)
        shutil.copy(os.path.join(FIX_READINESS, "enabled.json"), link)
        # every mismatching readback
        mismatches = [
            ("default-wrong", {"default4": ORIG_DEFAULT + "\n"}, "default route is"),
            ("default-two-lines", {"default4": ROUTER_DEFAULT + "\n" + ORIG_DEFAULT + "\n"}, "default route is"),
            ("ipv6-present", {"default6": "default via fe80::1 dev eth0 \n"}, "IPv6 default route is present"),
            ("rule-missing", {"rules": BASE_RULES}, "fwmark rule 100"),
            ("rule-wrong-mark", {"rules": BASE_RULES + "100:\tfrom all fwmark 0x1234 lookup 5348\n"}, "fwmark rule 100"),
            ("rule-other-pref", {"rules": BASE_RULES + "101:\tfrom all fwmark 0x5348 lookup 5348\n"}, "fwmark rule 100"),
            ("unmarked-wrong", {"ov_route_get": "192.0.2.1 via %s dev eth0 uid 0\n" % GATEWAY},
             "unmarked route to 192.0.2.1 does not leave via"),
            ("marked-wrong", {"ov_route_get_mark": "192.0.2.1 via %s dev eth1 mark 0x5348 uid 0\n" % ROUTER},
             "marked route to 192.0.2.1 does not return via"),
        ]
        for name, changes, needle in mismatches:
            enabled_netns(net)
            for key, value in changes.items():
                net.put(key, value)
            rc, out, _calls = run_barrier(net, on)
            h.check("barrier-readback-" + name, rc == 1 and needle in out and "FATAL: route barrier:" in out
                    and "SENTINELKEY" not in out, "rc=%s out=%r" % (rc, out))
        for mode in ("nonfake", "nxdomain", "garbage"):
            responder.mode = mode
            enabled_netns(net)
            rc, out, _calls = run_barrier(net, on)
            h.check("barrier-dns-" + mode, rc == 1 and "DNS probe failed" in out, "rc=%s out=%r" % (rc, out))
        responder.mode = "fake"
    finally:
        responder.close()
    body = barrier_function_text().split("# g9s-barrier-json:")[0]
    h.check("barrier-body-uses-only-bash-and-six-tools",
            not re.search(r"\b(grep|sed|awk|cat|jq|cut|tr|sort|wc|basename|dirname|xargs)\b", body),
            "an extra tool is used before the python steps")


# ---- textual pins -------------------------------------------------------------

def barrier_call_positions(text):
    return [match.start() for match in re.finditer(r"^route_barrier$", text, re.M)]


def call_before_sshd(text):
    positions = barrier_call_positions(text)
    return len(positions) == 1 and positions[0] < text.index("sshd -t || die")


def without_barrier(text):
    """The entrypoint as it was before the barrier: the header bullet, the
    function block and the call block removed."""
    lines = text.split("\n")
    start = next(index for index, line in enumerate(lines) if line.startswith("# Route barrier (with-vpn only")) - 1
    end = next(index for index in range(start, len(lines)) if lines[index] == "}")
    kept = lines[:start] + lines[end + 2:]
    call = next(index for index, line in enumerate(kept) if line.startswith("# with-vpn only (D-004"))
    kept = kept[:call - 1] + kept[call + 5:]
    bullet = next(index for index, line in enumerate(kept) if line.startswith("#   - the route barrier (D-004"))
    stop = next(index for index in range(bullet, len(kept)) if kept[index].startswith("#   - no recursive chown"))
    kept = kept[:bullet] + kept[stop:]
    return "\n".join(kept)


def test_pins(h, tmp):
    text = read(ENTRYPOINT)
    h.equal("pin-barrier-call-count", len(barrier_call_positions(text)), 1)
    h.check("pin-barrier-call-before-sshd-t", call_before_sshd(text))
    after = text[barrier_call_positions(text)[0] + len("route_barrier"):].lstrip("\n")
    h.check("pin-barrier-call-immediately-before-sshd-t", after.startswith("sshd -t || die"), after[:40])
    h.check("pin-barrier-defined-once-in-helpers", text.count("\nroute_barrier() {\n") == 1
            and text.index("\nroute_barrier() {\n") < text.index("# Phase 2 — state machine"))
    h.check("pin-barrier-off-is-one-line", text.count('log "route barrier: off"') == 1)
    names = sorted(set(re.findall(r"\$\{(DEVBOX_RUNTIME_[A-Z_]+)", text)))
    h.equal("pin-entrypoint-env-names", names, sorted([
        "DEVBOX_RUNTIME_ROUTE_BARRIER", "DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT", "DEVBOX_RUNTIME_ROUTE_STATE_DIR"]))
    h.check("pin-entrypoint-uid-gid-keys-unresolved-by-name",
            not re.search(r"\$\{DEVBOX_RUNTIME_(UID|GID|AUTHORIZED_KEYS)", text), "the input loop was rewritten")
    h.check("pin-barrier-default-state-dir",
            "${DEVBOX_RUNTIME_ROUTE_STATE_DIR-/var/lib/devbox/services/vpn/route-init}" in text)
    body = barrier_function_text()
    h.check("pin-barrier-recovery-hint", "deploy/vpn/paired-recreate.sh" in body
            and body.count('log "route barrier: $recovery"') == 2)
    h.check("pin-barrier-probe-name-and-server", "g9s-route-probe.invalid" in body
            and 'SERVER, PORT = "127.0.0.11", 53' in body and "198.18.0.0/15" in body)
    proc = subprocess.run([BASH, "-n", ENTRYPOINT], capture_output=True, text=True)
    h.check("pin-bash-n-entrypoint", proc.returncode == 0, proc.stderr)
    with mutated_file(ENTRYPOINT, "\nroute_barrier\nsshd -t || die", "\nsshd -t || die", tmp) as copy:
        h.mutation("barrier-call-removed", lambda: not call_before_sshd(read(copy)))
    with mutated_file(ENTRYPOINT, '\nroute_barrier\nsshd -t || die "sshd -t failed (config/host keys rejected)"',
                      '\nsshd -t || die "sshd -t failed (config/host keys rejected)"\nroute_barrier', tmp) as copy:
        h.mutation("barrier-call-after-sshd-t", lambda: not call_before_sshd(read(copy)))
    with mutated_file(ENTRYPOINT, "\nroute_barrier\nsshd -t || die",
                      "\nroute_barrier\nroute_barrier\nsshd -t || die", tmp) as copy:
        h.mutation("barrier-call-duplicated", lambda: not call_before_sshd(read(copy)))
    with mutated_file(ENTRYPOINT, 'if [ "$enabled" != "1" ]; then', 'if [ "$enabled" = "1" ]; then', tmp) as copy:
        lines = read(copy).splitlines()
        start = lines.index("route_barrier() {")
        end = next(index for index in range(start, len(lines)) if lines[index] == "}")
        function = os.path.join(tmp, "mut_off.sh")
        write_text(function, "\n".join(lines[start:end + 1]) + "\n")
        net = FakeNet(os.path.join(tmp, "mut-off"))
        proc = subprocess.run([BASH, "-c", WRAPPER, "t", function], capture_output=True, text=True, timeout=60,
                              env=net.env({"DEVBOX_RUNTIME_ROUTE_STATE_DIR": net.state,
                                           "DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT": "1"}))
        h.mutation("barrier-off-branch", lambda: "route barrier: off" not in proc.stdout)

    def mutant_barrier(old, new, name, fixture, env_extra):
        """(rc, output) of the barrier with one branching deliberately broken."""
        with mutated_file(ENTRYPOINT, old, new, tmp) as copy:
            lines = read(copy).splitlines()
            start = lines.index("route_barrier() {")
            end = next(index for index in range(start, len(lines)) if lines[index] == "}")
            function = os.path.join(tmp, "mut_%s.sh" % name)
            write_text(function, "\n".join(lines[start:end + 1]) + "\n")
            net = FakeNet(os.path.join(tmp, "mut-" + name))
            shutil.copy(os.path.join(FIX_READINESS, fixture), net.state_path("readiness.json"))
            enabled_netns(net)
            responder = Responder("fake")
            try:
                proc = subprocess.run([BASH, "-c", WRAPPER, "t", function], capture_output=True, text=True,
                                      timeout=60, env=net.env(dict({"DEVBOX_RUNTIME_ROUTE_BARRIER": "1",
                                                                    "DEVBOX_RUNTIME_ROUTE_STATE_DIR": net.state,
                                                                    "DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT": "1",
                                                                    "SB_DNS_PORT": str(responder.port)}, **env_extra)))
            finally:
                responder.close()
            return proc.returncode, proc.stdout + proc.stderr

    rc, out = mutant_barrier('if [ "$b_state" = "enabled" ] && [ "$netns" = "$b_netns" ]; then',
                             'if [ "$b_state" = "enabled" ]; then', "ready-ignores-netns", "enabled.json",
                             {"SB_NETNS": NETNS_B})
    h.mutation("barrier-ready-requires-this-netns", lambda: rc == 0 and "route barrier: passed" in out)
    rc, out = mutant_barrier('if [ "$b_state" = "failed" ]; then', "if false; then", "failed-not-final",
                             "failed.json", {"SB_NETNS": NETNS_A})
    h.mutation("barrier-failed-here-is-final", lambda: rc == 1 and "failed in this netns" not in out
               and "timed out" in out)
    rc, out = mutant_barrier("    last=$b_state", "    last=absent", "last-state-not-tracked", "disabled.json",
                             {"SB_NETNS": NETNS_A})
    h.mutation("barrier-names-last-observed-state", lambda: rc == 1 and "last observed: disabled" not in out)
    rc, out = mutant_barrier("    last=stale", "    last=absent", "stale-not-named", "enabled.json",
                             {"SB_NETNS": NETNS_B})
    h.mutation("barrier-names-stale-state", lambda: rc == 1 and "last observed: stale" not in out)
    # standalone identity: the base commit's file == the new one without the two blocks
    base = subprocess.run(["git", "-C", REPO_ROOT, "show", BASE_COMMIT + ":image/entrypoint.sh"],
                          capture_output=True, text=True)
    if base.returncode != 0:
        h.not_proven("standalone-identity", "git show %s:image/entrypoint.sh failed: %s"
                     % (BASE_COMMIT, base.stderr.strip()))
    else:
        h.equal("pin-standalone-identical-base", without_barrier(text), base.stdout)
    # the image of the one-shot
    dockerfile = read(RI_DOCKERFILE)
    for needle in ("ARG BASE_IMAGE=g9s-devbox-vpn-base:local", "FROM ${BASE_IMAGE}",
                   "COPY image/vpn/route-init/route_init.py /usr/local/lib/g9svpn/route_init.py",
                   "COPY image/vpn/route-init/entrypoint.sh /usr/local/bin/route-init-entrypoint.sh",
                   'ENTRYPOINT ["tini", "-g", "--", "/usr/local/bin/route-init-entrypoint.sh"]'):
        h.check("pin-dockerfile-has-" + needle.replace(" ", "-").replace('"', "").replace("/", "-")[:60],
                needle in dockerfile, needle)
    h.check("pin-dockerfile-adds-no-package", not re.search(r"\b(apk|apt-get|pip|curl|wget)\b", dockerfile),
            "a package tool is used")
    h.equal("pin-dockerfile-copy-sources", sorted(set(re.findall(r"^COPY (\S+)", dockerfile, re.M))),
            ["image/vpn/route-init/entrypoint.sh", "image/vpn/route-init/route_init.py"])
    entry = read(RI_ENTRYPOINT)
    h.check("pin-route-init-entrypoint", entry.startswith("#!/bin/sh\n") and "set -eu" in entry
            and 'exec python3 -I /usr/local/lib/g9svpn/route_init.py "$@"' in entry, entry)
    proc = subprocess.run(["sh", "-n", RI_ENTRYPOINT], capture_output=True, text=True)
    h.check("pin-sh-n-route-init-entrypoint", proc.returncode == 0, proc.stderr)
    h.equal("pin-route-init-dir", sorted(os.listdir(RI_DIR)), ["Dockerfile", "entrypoint.sh", "route_init.py"])
    module_text = read(ROUTE_INIT)
    h.equal("pin-route-init-env-names", sorted(set(re.findall(r"environ\.get\(\"([A-Z0-9_]+)\"", module_text))),
            ["G9S_ROUTER_IP"])
    h.check("pin-route-init-stdlib-only", not re.search(r"^(import|from) (yaml|jsonschema|vpnlib)", module_text, re.M),
            "a third-party import in the image one-shot")
    for needle in ("g9s-route-probe.invalid", "198.18.0.0/15", "127.0.0.11", "0x5348", "lookup 5348", "192.0.2.1",
                   "destroy table %(t)s", "ct mark set", "meta mark set ct mark", "/state",
                   "original-default.json", "readiness.json", "transit-unreachable", "default-ambiguous",
                   "capability-probe", "unknown-state", "stale-readiness", "original-mismatch", "ipv6-default-present"):
        h.check("pin-route-init-has-" + needle.replace(" ", "-"), needle in module_text, needle)
    for path in (ROUTE_INIT, os.path.abspath(__file__)):
        try:
            ast.parse(read(path), filename=path)
            h.ok("py39-syntax-" + os.path.basename(path))
        except SyntaxError as exc:
            h.fail("py39-syntax-" + os.path.basename(path), str(exc))


# ---- real listings (FR-2, FR-3): values, not spellings -----------------------

LINUX_FILES = ["CAPTURE.txt", "capture.sh", "ip-6-route-show-default.txt", "ip-route-get-gateway.txt",
               "ip-route-get-mark-empty-table.txt", "ip-route-get-mark.txt", "ip-route-get.txt",
               "ip-route-show-default.txt", "ip-route-show-table-5348.txt", "ip-route-show.txt",
               "ip-rule-probe.txt", "ip-rule.txt", "nft-j-list-table-probe.json",
               "nft-j-list-table-ssh-return-mark-reset.json", "nft-j-list-table-ssh-return.json",
               "nft-j-list-tables-none.json", "nft-j-list-tables-probe.json", "nft-j-list-tables-ssh.json",
               "nft-list-table-probe.txt", "nft-list-table-ssh-return-mark-reset.txt", "nft-list-table-ssh-return.txt"]


def snapshot(name):
    return read(os.path.join(FIX_LINUX, name))


def substituted(name, *pairs):
    text = snapshot(name)
    for old, new in pairs:
        text = text.replace(old, new)
    return text


def test_linux_fixtures(h, ri, tmp):
    h.equal("pin-linux-fixture-files", sorted(os.listdir(FIX_LINUX)), LINUX_FILES)
    text, listing = snapshot("nft-list-table-ssh-return.txt"), snapshot("nft-j-list-table-ssh-return.json")
    capture = snapshot("CAPTURE.txt")
    h.check("linux-capture-versions", "nftables v1.1.3" in capture and "iproute2-6.15.0" in capture, capture)
    h.check("linux-nft-text-pads-the-mark", "ct mark set 0x00005348" in text
            and "ct mark 0x00005348 meta mark set ct mark" in text, text)
    h.check("linux-nft-json-carries-the-value", '"value": 21320' in listing and '"right": 21320' in listing,
            listing[:300])
    h.equal("linux-nft-normalizes-spelling", ri.normalize_nft_text("ct mark set 0x00005348 x 0x5348"),
            "ct mark set 21320 x 21320")
    h.check("linux-semantics-accepts-the-real-listing", ri.nft_ssh_return_semantics(listing, text, "eth0"))
    h.equal("linux-semantics-accepts-the-real-listing-without-difference",
            ri.nft_ssh_return_check(listing, text, "eth0"), (True, None))
    captured = json.loads(listing)["nftables"][1:]
    h.check("linux-expected-table-is-the-captured-one",
            ri.expected_ssh_return_table("eth0") == ri._canonical(
                [{kind: value} for item in captured for kind, value in item.items()]),
            "the expected structure drifted from the captured listing")
    h.check("linux-semantics-accepts-unpadded-text",
            ri.nft_ssh_return_semantics(listing, text.replace("0x00005348", "0x5348"), "eth0"))
    h.check("linux-semantics-ignores-handles",
            ri.nft_ssh_return_semantics(listing.replace('"handle": 2', '"handle": 77').replace('"handle": 3', '"handle": 78'),
                                        text, "eth0"))
    reordered = {"nftables": captured[:3] + [captured[4], captured[3]]}
    with_extra_chain = {"nftables": captured + [{"chain": {"family": "inet", "table": "g9s_ssh_return",
                                                            "name": "forward", "handle": 9}}]}
    for name, json_text, text_text, dev in (
            ("other-value", listing.replace("21320", "21321"), text.replace("0x00005348", "0x00005349"), "eth0"),
            ("other-device", listing.replace('"right": "eth0"', '"right": "eth1"'),
             text.replace('iifname "eth0"', 'iifname "eth1"'), "eth0"),
            ("text-only", "", text, "eth0"), ("json-only", listing, "", "eth0"),
            ("not-json", "nope", text, "eth0"),
            ("extra-chain", json.dumps(with_extra_chain), text, "eth0"),
            ("rule-moved-first", json.dumps(reordered), text, "eth0")):
        ok, difference = ri.nft_ssh_return_check(json_text, text_text, dev)
        h.check("linux-semantics-refuses-" + name, not ok and difference, "ok=%r difference=%r" % (ok, difference))
    # K1: the reviewer's counterexample — a later rule in `output` resets the mark (both listings)
    reset_text, reset_json = snapshot("nft-list-table-ssh-return-mark-reset.txt"), snapshot("nft-j-list-table-ssh-return-mark-reset.json")
    h.check("linux-k1-fixture-carries-the-reset-rule", "meta mark set 0" in reset_text
            and '"value": 0' in reset_json and reset_json.count('"rule"') == 3,
            "the counterexample is not what K1 described")
    for name, json_text, text_text in (("both", reset_json, reset_text), ("json-only", reset_json, text),
                                       ("text-only", listing, reset_text)):
        ok, difference = ri.nft_ssh_return_check(json_text, text_text, "eth0")
        h.check("linux-k1-mark-reset-refused-" + name, not ok and difference, "ok=%r difference=%r" % (ok, difference))
    h.equal("linux-k1-difference-names-the-extra-object", ri.nft_ssh_return_check(reset_json, reset_text, "eth0")[1],
            "6 objects in the table, expected 5")
    h.equal("linux-tables-nested-shape", sorted(ri.nft_listed_tables(snapshot("nft-j-list-tables-ssh.json"))),
            [("inet", "g9s_ssh_return")])
    h.equal("linux-tables-none", ri.nft_listed_tables(snapshot("nft-j-list-tables-none.json")), set())
    h.equal("linux-tables-probe", sorted(ri.nft_listed_tables(snapshot("nft-j-list-tables-probe.json"))),
            [("inet", "g9s_probe")])
    meta = '{"metainfo": {"version": "1.1.3", "release_name": "x", "json_schema_version": 1}}'
    h.equal("linux-tables-minimal-valid",
            ri.nft_listed_tables('{"nftables": [%s, {"table": {"family": "inet", "name": "x", "handle": 4}}]}' % meta),
            {("inet", "x")})
    for name, shape in (("flat-array", '[{"family": "inet", "name": "g9s_ssh_return"}]'),
                        ("table-not-object", '{"nftables": [{"table": 5}]}'), ("garbage", "nope"),
                        ("unknown-object", '{"nftables": [{"metainfo": {}}, {"unexpected": {}}]}'),
                        ("table-null", '{"nftables": [{"table": null}]}'), ("item-not-object", '{"nftables": [5]}'),
                        ("table-missing-name", '{"nftables": [{"table": {"family": "inet"}}]}'),
                        ("metainfo-unrecognised", '{"nftables": [{"metainfo": {"version": "1.1.3"}}]}'),
                        ("metainfo-schema-not-int", '{"nftables": [{"metainfo": {"json_schema_version": "1"}}]}'),
                        ("handle-not-int", '{"nftables": [{"table": {"family": "inet", "name": "x", "handle": "2"}}]}'),
                        ("two-keys", '{"nftables": [{"table": {"family": "inet", "name": "x"}, "extra": 1}]}'),
                        ("chain-in-table-list",
                         '{"nftables": [%s, {"chain": {"family": "inet", "table": "x", "name": "c"}}]}' % meta),
                        ("table-list-is-object", '{"nftables": {"table": {}}}')):
        ok, exc = refusal(ri, "nft-failed", ri.nft_listed_tables, shape)
        h.check("linux-tables-refuses-" + name, ok, "code %r" % (getattr(exc, "code", None),))
    ok, difference = ri.nft_ssh_return_check('{"nftables": [{"unexpected": {}}]}', text, "eth0")
    h.check("linux-listing-refuses-unknown-object", not ok and "unexpected" in (difference or ""), "ok=%r difference=%r" % (ok, difference))
    # the old forms as mutations of the code: the real listings and the counterexamples must go red on them
    old_anywhere = (
        "    difference = structure_difference(actual, expected_ssh_return_table(dev))\n"
        "    if difference is None and text_difference is not None:\n"
        "        difference = text_difference\n"
        "    return difference is None, difference")
    with mutated_file(ROUTE_INIT, old_anywhere,
                      '    return ("ct mark %d meta mark set ct mark" % MARK) in normalize_nft_text(listing_text), None',
                      tmp) as copy:
        mutant = load_module(copy, "route_init_mut_anywhere")
        h.mutation("linux-k1-fragments-anywhere",
                   lambda: mutant.nft_ssh_return_semantics(reset_json, reset_text, "eth0"))
    with mutated_file(ROUTE_INIT, "    if len(actual) != len(expected):\n        return",
                      "    if False:\n        return", tmp) as copy:
        mutant = load_module(copy, "route_init_mut_len")
        h.mutation("linux-k1-length-check", lambda: mutant.nft_ssh_return_check(reset_json, text, "eth0")[0])
    lax_old = ('        if kind == "metainfo":\n'
               '            if not isinstance(value, dict) or type(value.get("json_schema_version")) is not int:\n'
               '                raise RouteInitError("nft-failed", "unrecognised metainfo: %s" % one_line(value)[:200])\n'
               '            continue')
    with mutated_file(ROUTE_INIT, lax_old, '        if kind != "table" or not isinstance(value, dict):\n            continue',
                      tmp) as copy:
        mutant = load_module(copy, "route_init_mut_lax")
        h.mutation("linux-table-list-skips-unknown-items",
                   lambda: mutant.nft_listed_tables('{"nftables": [{"table": null}]}') == set()
                   and mutant.nft_listed_tables('{"nftables": [{"metainfo": {}}, {"unexpected": {}}]}') == set())
    with mutated_file(ROUTE_INIT,
                      'expected_text = normalize_nft_text(ssh_return_batch(NFT_TABLE, dev, MARK_TEXT).split("\\n", 1)[1])',
                      'expected_text = ssh_return_batch(NFT_TABLE, dev, MARK_TEXT).split("\\n", 1)[1]', tmp) as copy:
        mutant = load_module(copy, "route_init_mut_text")
        h.mutation("linux-unpadded-text-substring",
                   lambda: not mutant.nft_ssh_return_semantics(listing, text, "eth0"))
    with mutated_file(ROUTE_INIT, '{"mangle": {"key": {"ct": {"key": "mark"}}, "value": MARK}}]}},',
                      '{"mangle": {"key": {"ct": {"key": "mark"}}, "value": MARK + 1}}]}},', tmp) as copy:
        mutant = load_module(copy, "route_init_mut_value")
        h.mutation("linux-value-compared-as-text", lambda: not mutant.nft_ssh_return_semantics(listing, text, "eth0"))
    with mutated_file(ROUTE_INIT, 'items = data.get("nftables") if isinstance(data, dict) else None',
                      'items = data if isinstance(data, list) else []', tmp) as copy:
        mutant = load_module(copy, "route_init_mut_flat")
        h.mutation("linux-flat-table-list", lambda: ("inet", "g9s_ssh_return")
                   not in mutant.nft_listed_tables(snapshot("nft-j-list-tables-ssh.json")))
    # the doubles print the captured forms, with the addresses of the fake namespace
    net = FakeNet(os.path.join(tmp, "snap"))

    def double(name, args, stdin=None, extra=None):
        return subprocess.run([os.path.join(net.bin, name)] + list(args), env=net.env(extra), input=stdin,
                              capture_output=True, text=True, timeout=30)

    proc = double("ip", ["-4", "route", "show", "default"])
    h.equal("double-ip-default-line", proc.stdout, substituted("ip-route-show-default.txt", ("172.17.0.1", GATEWAY)))
    double("ip", ["rule", "add", "pref", "100", "fwmark", "0x5348/0xffffffff", "lookup", "5348"])
    proc = double("ip", ["rule", "show"])
    h.equal("double-ip-rule-lines", proc.stdout, snapshot("ip-rule.txt"))
    proc = double("ip", ["route", "get", "192.0.2.1"])
    h.equal("double-ip-route-get", proc.stdout,
            substituted("ip-route-get.txt", ("172.17.0.1", GATEWAY), ("172.17.0.2", "172.18.0.3")))
    double("ip", ["route", "replace", "default", "via", GATEWAY, "dev", "eth0", "table", "5348"])
    proc = double("ip", ["route", "get", "192.0.2.1", "mark", "0x5348"])
    h.equal("double-ip-route-get-mark", proc.stdout,
            substituted("ip-route-get-mark.txt", ("172.17.0.1", GATEWAY), ("172.17.0.2", "172.18.0.3")))
    net.put("transit", "eth0\n")
    net.put("router_ip", GATEWAY + "\n")
    proc = double("ip", ["route", "get", GATEWAY])
    h.equal("double-ip-route-get-gateway", proc.stdout,
            substituted("ip-route-get-gateway.txt", ("172.17.0.1", GATEWAY), ("172.17.0.2", "172.18.0.3")))
    proc = double("nft", ["-j", "list", "tables"])
    h.equal("double-nft-tables-none", proc.stdout, snapshot("nft-j-list-tables-none.json"))
    batch = ri.ssh_return_batch("inet g9s_ssh_return", "eth0", "0x5348")
    double("nft", ["-f", "-"], stdin=batch)
    proc = double("nft", ["list", "table", "inet", "g9s_ssh_return"])
    h.equal("double-nft-list-table", proc.stdout, text)
    proc = double("nft", ["-j", "list", "table", "inet", "g9s_ssh_return"])
    h.equal("double-nft-list-table-json", proc.stdout, listing)
    proc = double("nft", ["-j", "list", "tables"])
    h.equal("double-nft-tables-ssh", proc.stdout, snapshot("nft-j-list-tables-ssh.json"))
    proc = double("nft", ["list", "table", "inet", "g9s_ssh_return"], extra={"SB_MUTATE_NFT": "1"})
    h.equal("double-nft-list-table-mutated", proc.stdout, text.replace("0x00005348", "0x00005349"))
    double("nft", ["destroy", "table", "inet", "g9s_ssh_return"])
    proc = double("nft", ["list", "table", "inet", "g9s_ssh_return"])
    h.check("double-nft-list-absent-refuses", proc.returncode == 1 and "No such file or directory" in proc.stderr,
            "rc=%s err=%r" % (proc.returncode, proc.stderr))


# ---- public hygiene ----------------------------------------------------------

ALLOWED_NETWORKS = [ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24",
    "203.0.113.0/24", "198.18.0.0/15", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4")]
IP_TOKEN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PUBLIC_TLD_NAME = re.compile(
    r"\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\."
    r"(?:com|net|org|io|ru|dev|cloud|me|co|de|uk|su|info|biz)\b")


def hygiene_findings(paths):
    """Addresses outside documentation/reserved ranges and names under a
    public top-level domain (the repository is public)."""
    findings = []
    for path in paths:
        text = read(path)
        for match in IP_TOKEN.finditer(text):
            try:
                address = ipaddress.ip_address(match.group(0))
            except ValueError:
                continue
            if not any(address in network for network in ALLOWED_NETWORKS):
                findings.append((path, "address outside documentation and reserved ranges: %s" % address))
        for match in PUBLIC_TLD_NAME.finditer(text):
            findings.append((path, "host name under a public top-level domain: %s" % match.group(0)))
    return findings


def package_files():
    """The shipped files of the package (the test module itself carries the
    negative examples of this probe and is not scanned)."""
    paths = [ROUTE_INIT, RI_ENTRYPOINT, RI_DOCKERFILE]
    for directory, _dirs, names in os.walk(FIX):
        paths += [os.path.join(directory, name) for name in names]
    return paths


def test_hygiene(h, tmp):
    h.equal("hygiene-package-files", hygiene_findings(package_files()), [])
    copy = os.path.join(tmp, "hygiene")
    shutil.copytree(FIX, copy)
    public_address, real_name = "8.8." + "8.8", "vpn.real." + "example.net"
    target = os.path.join(copy, "bin", "readlink")
    write_text(target, read(target) + "# %s\n" % public_address)
    h.mutation("hygiene-public-address",
               lambda: any(public_address in f[1] for f in hygiene_findings([target])))
    target = os.path.join(copy, "bin", "sleep")
    write_text(target, "# %s\n" % real_name)
    h.mutation("hygiene-real-looking-name",
               lambda: any(real_name in f[1] for f in hygiene_findings([target])))
    h.check("hygiene-probe-name-is-reserved", PROBE_NAME.endswith(".invalid")
            and "g9s-route-probe.invalid" in read(ROUTE_INIT))


def test_not_proven(h):
    if platform.system() == "Linux":
        h.not_proven("linux-netns-enable-disable",
                     "the kernel run is a throwaway netns of the stand (docker run --cap-add NET_ADMIN), never "
                     "the test process's own namespace; uid here %s" % (os.geteuid() if hasattr(os, "geteuid") else "?"))
    else:
        h.not_proven("linux-netns-enable-disable",
                     "real ip/nft in a netns with NET_ADMIN (enable x2, disable, stale/unknown against the kernel) "
                     "need Linux, root and nftables; this host is %s (stand run of the design, G4 / S-M15-02)"
                     % platform.system())


def main():
    h = Harness(MODULE)
    tmp = temp_dir()
    try:
        ri = load_module(ROUTE_INIT)
        test_scenario(h, ri, tmp)
        test_readers(h, ri, tmp)
        test_commands(h, ri, tmp)
        test_linux_fixtures(h, ri, tmp)
        test_dnsprobe_module(h, ri, tmp)
        test_dns(h, ri, tmp)
        test_state_machine(h, ri, tmp)
        test_failures(h, ri, tmp)
        test_barrier(h, tmp)
        test_pins(h, tmp)
        test_hygiene(h, tmp)
        test_not_proven(h)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
