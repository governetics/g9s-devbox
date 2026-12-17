#!/usr/bin/env python3
"""route-init: default route, SSH return path and readiness record of the
devbox network namespace, kept by a permanent service (D-004 (b), (c), (e);
Amendment A-5). Python 3.9+; standard library plus the one library module
``vpnlib.dnsprobe`` (the DNS codec of the probes, imported by explicit path
because of ``python3 -I``).

Runs inside the netns of ``devbox`` (``network_mode: service: devbox``) as
root with ``NET_ADMIN`` and without TUN. Commands:

    keep      the service (the compose ``command: ["keep"]`` of the container,
              restart policy unless-stopped): START -> WAIT_ROUTER -> ENABLE
              -> KEEP, a pure automaton (``Keeper``) driven by a thin system
              layer (``KeeperRuntime``):
                START       state directory, capability probe, the directory
                            tightened to 0700 when root owns it, netns
                            identity to memory; a refusal is FATAL(1) and
                            the readiness record is not touched
                WAIT_ROUTER every 2 s the router readiness probe (the embedded
                            resolver answers the probe name from the fake
                            range); no timeout and no ``failed`` record — the
                            devbox barrier bounds the wait itself; the line
                            ``waiting for the router`` at most every 30 s
                ENABLE     the scenario and the steps of ``enable``, unchanged
                KEEP       every 2 s the orphan check, every 30 s the six-check
                            readback: a disagreement runs ``enable`` again
                            (idempotent), a second one in a row records
                            ``failed`` and exits 1
              The owner of the namespace (devbox) may be restarted or
              recreated: this process then stays behind in the old namespace
              with nothing but ``lo`` left. The keeper notices within 2 s
              (WAIT_ROUTER and KEEP), logs ``orphaned`` and exits 3, so the
              restart policy rejoins the current namespace; the readiness
              record is left as it is (the new barrier polls it as stale).
    enable    capability probe -> scenario decision -> original-default record
              (once per netns) -> SSH return path (one atomic nft batch, then
              the fwmark rule and table 5348, idempotent) -> the reverse-path
              filter of the original device read (``require_inbound_ssh``; strict
              would drop inbound SSH once the default leaves through the router
              — the compose variant gives the device the loose check) -> default
              via the router ->
              six-check readback -> readiness ``enabled``
              Without records the current default is the original one — unless
              it already points at the router: then the original was lost
              (the records removed under a running keeper; measured on the
              stand, 2026-12-17: the keeper took the routed default for the
              original, rebuilt the SSH return table for the wrong device —
              the operator's terminal was closed — and refused for good).
              ``original-lost`` refuses before anything is recorded or touched.
              The way back is the paired recreate of the owner and the keeper
              (the recreate of the panel; the paired procedure of standalone)
              or the records restored. A plain restart of the owner alone is
              not relied on: the keeper is restarted by its policy every
              second or two, and an attempt that falls on the moment the owner
              is down fails at the engine ("cannot join network namespace of a
              non running container"), after which the engine restarts the
              keeper no more and the owner dies at its barrier (measured on
              the stand, 2026-12-17: three runs out of four returned).
    disable   only by matching netns identity and matching original record:
              restores exactly the recorded default, removes the return path,
              readiness -> ``disabled``
    status    readiness plus a live readback, no change; exit 1 on disagreement.
              Also the healthcheck of the service: ready is an ``enabled``
              record of THIS netns whose six checks hold now; an orphaned
              namespace is refused as ``orphaned`` (exit 1, never ``ok``)
    readback  the six checks as JSON (evidence of the paired procedure)

``enable``, ``disable``, ``status`` and ``readback`` are single-run commands
of the host shell and the stand (``docker compose run --rm --no-deps
route-init <command>``); ``keep`` normally never returns. Exit codes: 0 — a
single-run command succeeded; 1 — a named refusal (``route-init: FATAL:
<code>: <detail>``); 2 — usage; 3 — the keeper is orphaned.

Every refusal is a named code on stderr and a non-zero exit; nothing is
guessed: an ambiguous default, an unknown or stale state stops the command
before any change. Codes: state-dir-missing, state-dir-invalid,
capability-probe, default-ambiguous, transit-unreachable, original-lost,
rp-filter-unknown, rp-filter-strict, unknown-state, stale-readiness,
original-mismatch, state-invalid, state-write,
ssh-rule-failed, rule-conflict, default-route-failed, disable-failed,
ipv6-default-present, readback-<check>, readback-state, nft-failed,
router-ip-missing, router-ip-invalid, netns-identity, netns-links, orphaned,
tool-unavailable. A refusal from step 4 on (the original record exists) is
also written to readiness.json as ``failed`` with the code, so the barrier
sees it at once; the keeper does the same for a readback that disagrees twice
in a row.

State files are versioned JSON written atomically (tmp in the same directory
+ rename): ``original-default.json`` is 0600 and is written once per netns,
``readiness.json`` is 0644 and is read by the devbox entrypoint barrier, which
trusts only the routing half it can read itself plus the nft sha256 recorded
here (the devbox image has no NET_ADMIN). Both readers are strict: unknown
schema, extra key, state outside the dictionary -> refusal.

Test seam: ``--state-dir DIR`` changes only where the state lives; in the
image the bind mount is always /state.
"""

import collections
import datetime
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time

VERSION = "route-init/1"
SCHEMA = 1
STATE_DIR = "/state"
ORIGINAL_NAME = "original-default.json"
READINESS_NAME = "readiness.json"

MARK = 0x5348
MARK_TEXT = "0x5348"
RULE_PREF = 100
TABLE = 5348
NFT_TABLE = "inet g9s_ssh_return"
PROBE_TABLE = "inet g9s_probe"
PROBE_MARK_TEXT = "0x5349"
PROBE_PREF = 5349
PROBE_IIF = "g9sprobe0"  # never exists: the probe rule cannot match traffic

DNS_SERVER = "127.0.0.11"
DNS_PORT = 53
NETNS_LINK = "/proc/self/ns/net"
DNS_NAME = "g9s-route-probe.invalid"
FAKE_RANGE = "198.18.0.0/15"
PROBE_TARGET = "192.0.2.1"
SSH_PORT = 22

# The keeper (command ``keep``). The periods are module constants on purpose:
# the probes shorten them through this seam; no environment variable of
# production reaches the automaton.
ROUTER_POLL = 2.0          # s between the router readiness probes of WAIT_ROUTER
KEEP_POLL = 2.0            # s between the orphan checks of WAIT_ROUTER and KEEP
WATCH_INTERVAL = 30.0      # s between the six-check readbacks of KEEP
WAIT_LOG_INTERVAL = 30.0   # s between the "waiting for the router" lines
NET_CLASS_DIR = "/sys/class/net"
IPV4_CONF_DIR = "/proc/sys/net/ipv4/conf"
RP_FILTER_OFF, RP_FILTER_STRICT, RP_FILTER_LOOSE = "0", "1", "2"
ORPHAN_EXIT = 3
ORPHAN_DETAIL = "the owner replaced its network namespace (links: lo only)"
ORPHAN_LINE = ("route-init: orphaned: %s; exiting so the restart policy rejoins the current namespace"
               % ORPHAN_DETAIL)
WAITING_LINE = "route-init: waiting for the router"

Action = collections.namedtuple("Action", "kind detail", defaults=(None,))

STATES = ("enabled", "disabled", "failed")
READBACK_KEYS = ("default", "ipv6", "fwmark", "marked_route", "nft", "dns")
ORIGINAL_KEYS = frozenset(("schema", "netns", "gateway", "dev", "default", "saved_at", "saved_by"))
ORIG_KEYS = frozenset(("gateway", "dev"))
SSH_RETURN_KEYS = frozenset(("mark", "table", "nft_table", "nft_sha256"))
DNS_PROBE_KEYS = frozenset(("name", "range"))
READINESS_KEYS = frozenset(("schema", "state", "netns", "router_ip", "transit_dev", "orig",
                            "ssh_return", "dns_probe", "readback", "reason", "enabled_at", "version"))

NETNS_RE = re.compile(r"^net:\[\d+\]$")
DEV_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
DEFAULT_RE = re.compile(r"^default via (\d{1,3}(?:\.\d{1,3}){3}) dev ([A-Za-z0-9_.-]{1,15})$")
RULE_RE = re.compile(r"^100:.*fwmark 0x5348.*lookup 5348")
PREF_RE = re.compile(r"^100:")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
FAKE_NETWORK = ipaddress.ip_network(FAKE_RANGE)


class RouteInitError(Exception):
    """A named refusal: ``code`` is one of the codes of the module docstring,
    ``detail`` is the measured fact that caused it."""

    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code = code
        self.detail = detail


def one_line(text):
    return " ".join(str(text).split())


def is_ipv4(text):
    try:
        return ipaddress.ip_address(text).version == 4
    except ValueError:
        return False


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(argv, stdin=None):
    """Run a command, return ``(rc, stdout, stderr)`` as text; never raises on
    a non-zero exit (the caller decides), only when the tool is missing."""
    try:
        proc = subprocess.run(argv, input=stdin, capture_output=True, text=True)
    except OSError as exc:
        raise RouteInitError("tool-unavailable", "%s: %s" % (argv[0], exc))
    return proc.returncode, proc.stdout, proc.stderr


def netns_identity(link=None):
    """The identity of this network namespace as the kernel names it."""
    if link is None:
        link = NETNS_LINK
    try:
        value = os.readlink(link)
    except OSError as exc:
        raise RouteInitError("netns-identity", "cannot read %s: %s" % (link, exc))
    if not NETNS_RE.match(value):
        raise RouteInitError("netns-identity", "unexpected identity %r" % value)
    return value


def normalize(text):
    return " ".join(text.split())


def parse_default(output):
    """Exactly one ``default via <gw> dev <dev>`` line and nothing else; zero,
    two or any other shape is ``default-ambiguous`` (no route guess)."""
    lines = [normalize(line) for line in output.splitlines() if line.strip()]
    if len(lines) != 1:
        raise RouteInitError("default-ambiguous",
                             "%d default route line(s), expected exactly 1" % len(lines))
    match = DEFAULT_RE.match(lines[0])
    if not match or not is_ipv4(match.group(1)):
        raise RouteInitError("default-ambiguous", "unparsed default line %r" % lines[0])
    return {"gateway": match.group(1), "dev": match.group(2), "default": lines[0]}


def router_ip_from_env(environ):
    value = environ.get("G9S_ROUTER_IP", "").strip()
    if not value:
        raise RouteInitError("router-ip-missing", "G9S_ROUTER_IP is not set")
    if not is_ipv4(value):
        raise RouteInitError("router-ip-invalid", "G9S_ROUTER_IP=%r is not an IPv4 address" % value)
    return value


def decide_scenario(netns, current_default, original, readiness, router_ip):
    """Pure decision of what ``enable`` has to do, from measured facts only.

    ``original``/``readiness`` are parsed records or None (absent). Returns a
    plan ``{"action", "record_original", "switch_default", "transit_dev",
    "basis"}``:

      fresh    no record for this netns: the current default is the original
               (record it, overwrite a record of another netns), full path —
               never when that default already points at the router: the
               original was lost, ``original-lost`` (the same code for a
               record that names the router as the original gateway, written
               by the code before 2026-12-17)
      reapply  record + readiness ``enabled`` for this netns: steps 4-7 only,
               the original record is never rewritten (the default already
               points at the router)
      resume   record for this netns, readiness absent / of another netns /
               ``failed`` / ``disabled``: the current default tells how far
               the previous run got — equal to the original: full path minus
               the record; equal to the router: the default switch is skipped
               and its device is the transit device

    Any other combination is ``unknown-state``.
    """
    def plan(action, record, switch, transit=None, basis=""):
        return {"action": action, "record_original": record, "switch_default": switch,
                "transit_dev": transit, "basis": basis}

    if original is not None and original["netns"] == netns and original["gateway"] == router_ip:
        raise RouteInitError("original-lost",
                             "the original-default record of this namespace names the router %s as the original "
                             "gateway (a record written without the real original): nothing is recorded and nothing "
                             "is touched; restore the record, or recreate the owner and the keeper together "
                             "(the paired procedure)" % router_ip)
    if original is None:
        if readiness is not None and readiness["netns"] == netns:
            raise RouteInitError("unknown-state",
                                 "readiness is for this netns but there is no original-default record")
        if current_default["gateway"] == router_ip:
            # The records are gone and the default already leaves through the router: the
            # original default cannot be known here. Taking the current one for it (the code
            # before 2026-12-17) recorded the router as the original gateway and rebuilt the
            # SSH return table for the transit device — the operator's terminal was closed
            # while devbox kept running (the stand, 2026-12-17: the records removed under a
            # running keeper). Nothing is guessed: the refusal comes before any record and
            # any change.
            raise RouteInitError("original-lost",
                                 "no original-default record for this namespace, and the default already points at "
                                 "the router (%s): the original default cannot be known here — nothing is recorded "
                                 "and nothing is touched; restore the record, or recreate the owner and the "
                                 "keeper together (devbox and route-init; the paired procedure)" % current_default["default"])
        return plan("fresh", True, True,
                    basis="no original-default record for this netns; the current default is the original")
    if original["netns"] != netns:
        if readiness is not None and readiness["netns"] == netns:
            raise RouteInitError("unknown-state", "readiness is for this netns but the original-default "
                                 "record is for %s" % original["netns"])
        return plan("fresh", True, True,
                    basis="new lifecycle: the original-default record is for %s" % original["netns"])
    if readiness is not None and readiness["netns"] == netns and readiness["state"] == "enabled":
        return plan("reapply", False, True,
                    basis="repeat enable: readiness is enabled for this netns, the original record is kept")
    if current_default["default"] == original["default"]:
        return plan("resume", False, True,
                    basis="half-applied: the default still equals the recorded original"
                    + ("" if readiness is None else " (readiness %s)" % readiness["state"]))
    if current_default["gateway"] == router_ip:
        return plan("resume", False, False, transit=current_default["dev"],
                    basis="half-applied: the default already points at the router")
    raise RouteInitError("unknown-state", "default is %r, neither the recorded original %r nor the router %s"
                         % (current_default["default"], original["default"], router_ip))


# ---- command generation (pure) --------------------------------------------

def nft_argv(*words):
    """``nft`` command line with the table family and name as separate
    words (``inet g9s_ssh_return`` is one token in the records only)."""
    argv = ["nft"]
    for word in words:
        argv.extend(word.split())
    return argv


def ssh_return_batch(table, dev, mark_text):
    """One atomic nft batch: destroy the table if it exists, then create it.
    Incoming NEW SSH on ``dev`` marks the conntrack entry; the replies of
    sshd (OUTPUT) copy the conntrack mark into the packet mark. The design
    text of the real table is the golden of the test."""
    return (
        "destroy table %(t)s\n"
        "table %(t)s {\n"
        "  chain prerouting {\n"
        "    type filter hook prerouting priority mangle; policy accept;\n"
        "    iifname \"%(dev)s\" tcp dport %(port)d ct state new ct mark set %(mark)s\n"
        "  }\n"
        "  chain output {\n"
        "    type route hook output priority mangle; policy accept;\n"
        "    ct mark %(mark)s meta mark set ct mark\n"
        "  }\n"
        "}\n"
    ) % {"t": table, "dev": dev, "port": SSH_PORT, "mark": mark_text}


def ssh_return_ip_commands(gateway, dev):
    """The routing half of the return path, in order: the rule (pref 100,
    full mask) and the marked table with exactly the recorded original."""
    return [
        ["ip", "rule", "add", "pref", str(RULE_PREF), "fwmark", MARK_TEXT + "/0xffffffff", "lookup", str(TABLE)],
        ["ip", "route", "replace", "default", "via", gateway, "dev", dev, "table", str(TABLE)],
    ]


def default_route_command(router_ip, transit):
    return ["ip", "route", "replace", "default", "via", router_ip, "dev", transit]


def restore_default_command(original):
    return ["ip", "route", "replace", "default", "via", original["gateway"], "dev", original["dev"]]


def probe_commands():
    """The capability probe uses the very batch form and expressions the
    real table relies on (destroy + create in one file, ct mark set, meta
    mark set ct mark) and a probe rule pref, so that an unsupported form is
    refused before anything is touched."""
    return {
        "nft_batch": ssh_return_batch(PROBE_TABLE, PROBE_IIF, PROBE_MARK_TEXT),
        "rule_add": ["ip", "rule", "add", "pref", str(PROBE_PREF), "fwmark",
                     PROBE_MARK_TEXT + "/0xffffffff", "lookup", "main"],
        "rule_del": ["ip", "rule", "del", "pref", str(PROBE_PREF)],
        "nft_destroy": nft_argv("destroy", "table", PROBE_TABLE),
    }


# ---- DNS probe: the shared codec vpnlib.dnsprobe (FR-12) --------------------

def load_dnsprobe():
    """``vpnlib.dnsprobe`` by explicit path: the service runs under
    ``python3 -I``, which ignores PYTHONPATH, so the library directory is
    found from this file's own location — the image (the library sits next
    to it) or the repository (the parent of this package directory)."""
    import importlib
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (here, os.path.join(here, os.pardir)):
        if os.path.isfile(os.path.join(candidate, "vpnlib", "dnsprobe.py")):
            if candidate not in sys.path:
                sys.path.insert(0, candidate)
            break
    try:
        return importlib.import_module("vpnlib.dnsprobe")
    except ImportError as exc:
        raise RouteInitError("tool-unavailable", "vpnlib.dnsprobe is not importable: %s" % exc)


def dns_probe(server, name, port=DNS_PORT, timeout=2.0, attempts=2):
    """The A records of ``name`` from ``server`` (UDP): the shared codec
    asks and parses; a timeout, a lost packet or an unusable answer is
    retried once, then ``dns-probe``. A non-zero rcode is ``dns-probe`` too.
    The address is the embedded resolver of this netns, never a literal
    from resolv.conf: what is proven is the effective upstream, not the
    file."""
    try:
        rcode, addresses = load_dnsprobe().query(server, name, port=port, timeout=timeout,
                                                 attempts=attempts)
    except (OSError, ValueError) as exc:  # the socket's OSError; DnsError is a ValueError
        raise RouteInitError("dns-probe", "%s @ %s:%d: %s" % (name, server, port, exc))
    if rcode:
        raise RouteInitError("dns-probe", "%s @ %s:%d: rcode %d" % (name, server, port, rcode))
    return addresses


def router_ready(timeout=2.0, attempts=2):
    """``(ready, detail)`` of the router readiness probe of the keeper: the
    embedded resolver of this netns answers the probe name with fake-range
    addresses — the DNS module of the router is up and the transit path to
    it works (the same codec and the same range as the ``dns`` check of the
    readback). Not ready is a state to wait for, never a refusal: the detail
    names what the last probe saw."""
    try:
        addresses = dns_probe(DNS_SERVER, DNS_NAME, DNS_PORT, timeout=timeout, attempts=attempts)
    except RouteInitError as exc:
        return False, exc.detail
    if not addresses:
        return False, "no A record"
    if not all(ipaddress.ip_address(address) in FAKE_NETWORK for address in addresses):
        return False, "answer outside %s: %s" % (FAKE_RANGE, ",".join(addresses))
    return True, ",".join(addresses)


# ---- state files: atomic write and strict readers ---------------------------

def state_path(state_dir, name):
    return os.path.join(state_dir, name)


def write_json_atomic(path, data, mode):
    """tmp in the same directory (mode set before any content lands),
    fsync, rename over the destination; the tmp file is removed on failure."""
    directory = os.path.dirname(path) or "."
    try:
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    except OSError as exc:
        raise RouteInitError("state-write", "cannot create a temporary file in %s: %s" % (directory, exc))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=1, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise RouteInitError("state-write", "cannot write %s: %s" % (path, exc))
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _state_invalid(what, detail):
    return RouteInitError("state-invalid", "%s: %s" % (what, one_line(detail)))


def _read_state(path, keys, what):
    """JSON object with exactly ``keys``, or None when absent."""
    if os.path.islink(path):
        raise _state_invalid(what, "%s is a symlink; symlinks on the state tree are refused" % path)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise _state_invalid(what, "cannot read %s: %s" % (path, exc))
    if not isinstance(data, dict):
        raise _state_invalid(what, "not a JSON object")
    if set(data) != keys:
        raise _state_invalid(what, "key set differs: missing %s, unknown %s"
                             % (sorted(keys - set(data)), sorted(set(data) - keys)))
    if type(data.get("schema")) is not int or data["schema"] != SCHEMA:
        raise _state_invalid(what, "schema %r is not supported %d" % (data.get("schema"), SCHEMA))
    return data


def _check_gateway_dev(data, what):
    if not isinstance(data["gateway"], str) or not is_ipv4(data["gateway"]):
        raise _state_invalid(what, "gateway %r is not an IPv4 address" % (data.get("gateway"),))
    if not isinstance(data["dev"], str) or not DEV_RE.match(data["dev"]):
        raise _state_invalid(what, "dev %r is not a device name" % (data.get("dev"),))


def load_original(path):
    """The original-default record, or None when absent. Strict: the recorded
    default line must be exactly ``default via <gateway> dev <dev>``."""
    data = _read_state(path, ORIGINAL_KEYS, "original-default")
    if data is None:
        return None
    if not isinstance(data["netns"], str) or not NETNS_RE.match(data["netns"]):
        raise _state_invalid("original-default", "netns %r" % (data.get("netns"),))
    _check_gateway_dev(data, "original-default")
    expected = "default via %s dev %s" % (data["gateway"], data["dev"])
    if data["default"] != expected:
        raise _state_invalid("original-default", "default %r is not %r" % (data.get("default"), expected))
    for key in ("saved_at", "saved_by"):
        if not isinstance(data[key], str) or not data[key]:
            raise _state_invalid("original-default", "%s must be a non-empty string" % key)
    return data


def load_readiness(path):
    """The readiness record, or None when absent. Strict: the same dictionary
    the devbox barrier accepts (both readers must agree on every input)."""
    data = _read_state(path, READINESS_KEYS, "readiness")
    if data is None:
        return None
    if data["state"] not in STATES or not isinstance(data["state"], str):
        raise _state_invalid("readiness", "state %r outside %s" % (data.get("state"), list(STATES)))
    if not isinstance(data["netns"], str) or not NETNS_RE.match(data["netns"]):
        raise _state_invalid("readiness", "netns %r" % (data.get("netns"),))
    if not isinstance(data["router_ip"], str) or not is_ipv4(data["router_ip"]):
        raise _state_invalid("readiness", "router_ip %r" % (data.get("router_ip"),))
    transit = data["transit_dev"]
    if transit is not None and not (isinstance(transit, str) and DEV_RE.match(transit)):
        raise _state_invalid("readiness", "transit_dev %r" % (transit,))
    orig = data["orig"]
    if not isinstance(orig, dict) or set(orig) != ORIG_KEYS:
        raise _state_invalid("readiness", "orig keys %r" % (sorted(orig) if isinstance(orig, dict) else orig,))
    _check_gateway_dev(orig, "readiness.orig")
    ssh_return = data["ssh_return"]
    if not isinstance(ssh_return, dict) or set(ssh_return) != SSH_RETURN_KEYS:
        raise _state_invalid("readiness", "ssh_return keys %r" % (sorted(ssh_return) if isinstance(ssh_return, dict) else ssh_return,))
    if ssh_return["mark"] != MARK_TEXT or type(ssh_return["table"]) is not int or ssh_return["table"] != TABLE:
        raise _state_invalid("readiness", "ssh_return mark/table %r" % ([ssh_return.get("mark"), ssh_return.get("table")],))
    if ssh_return["nft_table"] != NFT_TABLE:
        raise _state_invalid("readiness", "ssh_return nft_table %r" % (ssh_return.get("nft_table"),))
    # "" = not measured (a refusal before the table was listed); an enabled
    # record always carries the 64-hex digest of the JSON listing.
    if not isinstance(ssh_return["nft_sha256"], str) or \
            not (ssh_return["nft_sha256"] == "" or SHA256_RE.match(ssh_return["nft_sha256"])):
        raise _state_invalid("readiness", "ssh_return nft_sha256 %r" % (ssh_return.get("nft_sha256"),))
    dns_probe_rec = data["dns_probe"]
    if not isinstance(dns_probe_rec, dict) or set(dns_probe_rec) != DNS_PROBE_KEYS:
        raise _state_invalid("readiness", "dns_probe keys %r" % (sorted(dns_probe_rec) if isinstance(dns_probe_rec, dict) else dns_probe_rec,))
    if dns_probe_rec["name"] != DNS_NAME or dns_probe_rec["range"] != FAKE_RANGE:
        raise _state_invalid("readiness", "dns_probe %r" % ([dns_probe_rec.get("name"), dns_probe_rec.get("range")],))
    readback = data["readback"]
    if not isinstance(readback, dict) or set(readback) != set(READBACK_KEYS):
        raise _state_invalid("readiness", "readback keys %r" % (sorted(readback) if isinstance(readback, dict) else readback,))
    for key in READBACK_KEYS:
        if readback[key] is not None and type(readback[key]) is not bool:
            raise _state_invalid("readiness", "readback.%s %r is not a boolean" % (key, readback[key]))
    reason = data["reason"]
    if reason is not None and not (isinstance(reason, str) and reason):
        raise _state_invalid("readiness", "reason %r" % (reason,))
    if data["state"] == "enabled":
        if any(readback[key] is not True for key in READBACK_KEYS):
            raise _state_invalid("readiness", "state enabled with readback %r" % (readback,))
        if transit is None or reason is not None or ssh_return["nft_sha256"] == "":
            raise _state_invalid("readiness", "state enabled with transit_dev %r, reason %r, nft_sha256 %r"
                                 % (transit, reason, ssh_return["nft_sha256"]))
    if data["state"] == "failed" and not reason:
        raise _state_invalid("readiness", "state failed without a reason")
    if data["enabled_at"] is not None and not isinstance(data["enabled_at"], str):
        raise _state_invalid("readiness", "enabled_at %r" % (data["enabled_at"],))
    if not isinstance(data["version"], str) or not data["version"]:
        raise _state_invalid("readiness", "version %r" % (data.get("version"),))
    return data


# ---- system steps ----------------------------------------------------------

def check_state_dir(state_dir):
    if os.path.islink(state_dir):
        raise RouteInitError("state-dir-invalid", "%s is a symlink; symlinks on the state tree are refused" % state_dir)
    if os.path.exists(state_dir) and not os.path.isdir(state_dir):
        raise RouteInitError("state-dir-invalid", "%s is not a directory" % state_dir)
    if not os.path.isdir(state_dir):
        raise RouteInitError("state-dir-missing", "%s is not a directory (the bind mount is missing)" % state_dir)


def tighten_state_dir(state_dir, root=(0, 0)):
    """The state directory becomes 0700 when ``root`` owns it: in the panel
    delivery there is no host-prep, the engine creates the directory 0755,
    and the user of the container must not list it (host-prep creates it
    0700 already). A directory of another owner is left alone — the owner
    decides. Returns True when the mode was changed."""
    try:
        status = os.stat(state_dir)
    except OSError as exc:
        raise RouteInitError("state-dir-invalid", "cannot stat %s: %s" % (state_dir, exc))
    if (status.st_uid, status.st_gid) != tuple(root):
        return False
    if status.st_mode & 0o777 == 0o700:
        return False
    try:
        os.chmod(state_dir, 0o700)
    except OSError as exc:
        raise RouteInitError("state-dir-invalid", "cannot chmod %s to 0700: %s" % (state_dir, exc))
    return True


def net_links(directory=None):
    """The interfaces of this network namespace as sysfs lists them (a read
    of sysfs: no privilege, no process)."""
    path = NET_CLASS_DIR if directory is None else directory
    try:
        return sorted(os.listdir(path))
    except OSError as exc:
        raise RouteInitError("netns-links", "cannot list %s: %s" % (path, exc))


def orphaned(links=None):
    """True iff nothing but ``lo`` is left in the namespace — the measured
    sign that the owner (devbox) replaced its network namespace and this
    process stayed behind in the old one. The identity of the namespace of
    this process never changes (no setns): comparing it would never fire."""
    names = net_links() if links is None else links
    return [name for name in names if name != "lo"] == []


def current_default():
    rc, out, err = run(["ip", "-4", "route", "show", "default"])
    if rc != 0:
        raise RouteInitError("default-ambiguous", "ip -4 route show default: %s" % one_line(err))
    return parse_default(out)


HEX_LITERAL = re.compile(r"\b0x[0-9a-fA-F]+\b")


def normalize_nft_text(text):
    """nft prints a 32-bit mark as ``0x00005348`` while the batch says
    ``0x5348``: every hex literal becomes its integer, whitespace is
    squeezed — values are compared, not spellings."""
    return " ".join(HEX_LITERAL.sub(lambda match: str(int(match.group(0), 16)), text).split())


NFT_FAMILY, NFT_NAME = "inet", "g9s_ssh_return"
NFT_PRIO_MANGLE = -150  # "mangle" of the inet family, as nft prints it in JSON


def _nft_objects(out, what, kinds=("chain", "rule")):
    """The objects of an ``nft -j`` listing: strictly ``{"nftables": [...]}``
    where every item is an object with exactly one recognised key —
    ``metainfo`` (a dict with an integer ``json_schema_version``) or
    ``table`` (a dict with string ``family`` and ``name``, optional integer
    ``handle``); the other kinds (chain, rule, …) are admitted as objects
    with that single key and a dict value. Anything else — an unknown key,
    null, a non-object, another field type — is ``nft-failed``: never an
    empty answer, which would read as "nothing to clean up"."""
    try:
        data = json.loads(out)
    except ValueError as exc:
        raise RouteInitError("nft-failed", "unparsed %s: %s" % (what, one_line(exc)))
    items = data.get("nftables") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise RouteInitError("nft-failed", "unexpected %s shape: %s" % (what, one_line(out)[:200]))
    objects = []
    for item in items:
        if not isinstance(item, dict) or len(item) != 1:
            raise RouteInitError("nft-failed", "unexpected %s item: %s" % (what, one_line(item)[:200]))
        kind, value = next(iter(item.items()))
        if kind == "metainfo":
            if not isinstance(value, dict) or type(value.get("json_schema_version")) is not int:
                raise RouteInitError("nft-failed", "unrecognised metainfo: %s" % one_line(value)[:200])
            continue
        if kind == "table":
            if not isinstance(value, dict) or not isinstance(value.get("family"), str) \
                    or not isinstance(value.get("name"), str) \
                    or ("handle" in value and type(value["handle"]) is not int):
                raise RouteInitError("nft-failed", "unexpected table entry: %s" % one_line(value)[:200])
        elif kind not in kinds:
            raise RouteInitError("nft-failed", "unexpected %s object %r: %s" % (what, kind, one_line(value)[:200]))
        if not isinstance(value, dict):
            raise RouteInitError("nft-failed", "unexpected %s object %r: not an object" % (what, kind))
        objects.append((kind, value))
    return objects


def nft_listed_tables(out):
    """``{(family, name)}`` from ``nft -j list tables``, whose real shape is
    ``{"nftables": [{"metainfo": {...}}, {"table": {"family": ..., "name": ...}}]}``
    (captured listing: tests/fixtures/p3v/c/linux); anything else is
    ``nft-failed``."""
    return {(value["family"], value["name"]) for kind, value in _nft_objects(out, "table list", ("table",))
            if kind == "table"}


def nft_table_present(table):
    """True iff the table is listed by ``nft -j list tables``."""
    family, name = table.split(" ", 1)
    rc, out, err = run(nft_argv("-j", "list", "tables"))
    if rc != 0:
        raise RouteInitError("nft-failed", "nft -j list tables: %s" % one_line(err))
    return (family, name) in nft_listed_tables(out)


def _int_value(value):
    """An nft JSON value as an integer: a number, or a decimal/hex string."""
    if type(value) is int:
        return value
    if isinstance(value, str):
        stripped = value.strip()
        try:
            return int(stripped, 16) if stripped.lower().startswith("0x") else int(stripped)
        except ValueError:
            return None
    return None


def _canonical(value):
    """An nft JSON object without its ``handle`` fields and with every
    number that stands for a value in its integer form (handles are
    allocation details: a re-created table gets new ones)."""
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items() if key != "handle"}
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    number = _int_value(value) if isinstance(value, (int, str)) else None
    return number if number is not None and not isinstance(value, bool) else value


def expected_ssh_return_table(dev):
    """The whole table route-init installs, in the JSON form nftables prints
    it (captured listing): the table, its two chains and exactly one rule
    per chain — nothing else may touch the mark."""
    return _canonical([
        {"table": {"family": NFT_FAMILY, "name": NFT_NAME}},
        {"chain": {"family": NFT_FAMILY, "table": NFT_NAME, "name": "prerouting", "type": "filter",
                   "hook": "prerouting", "prio": NFT_PRIO_MANGLE, "policy": "accept"}},
        {"chain": {"family": NFT_FAMILY, "table": NFT_NAME, "name": "output", "type": "route",
                   "hook": "output", "prio": NFT_PRIO_MANGLE, "policy": "accept"}},
        {"rule": {"family": NFT_FAMILY, "table": NFT_NAME, "chain": "prerouting", "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": dev}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": SSH_PORT}},
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}},
            {"mangle": {"key": {"ct": {"key": "mark"}}, "value": MARK}}]}},
        {"rule": {"family": NFT_FAMILY, "table": NFT_NAME, "chain": "output", "expr": [
            {"match": {"op": "==", "left": {"ct": {"key": "mark"}}, "right": MARK}},
            {"mangle": {"key": {"meta": {"key": "mark"}}, "value": {"ct": {"key": "mark"}}}}]}},
    ])


def _object_kind(obj):
    """``table``, ``chain`` or ``rule`` of a listing object in words."""
    return next(iter(obj)) if isinstance(obj, dict) and len(obj) == 1 else type(obj).__name__


def structure_difference(actual, expected):
    """None when both object lists are equal (order included: a later rule
    may undo an earlier one), else the first difference in words."""
    if len(actual) != len(expected):
        return "%d objects in the table, expected %d" % (len(actual), len(expected))
    for index, (left, right) in enumerate(zip(actual, expected)):
        if left != right:
            return "object %d (%s) differs from the installed table" % (index + 1, _object_kind(left))
    return None


def nft_ssh_return_check(listing_json, listing_text, dev):
    """``(ok, difference)``: the table read back equals the table installed,
    in BOTH representations. JSON: the whole object list (handle fields
    aside) equals ``expected_ssh_return_table`` — exactly one rule in
    ``prerouting`` marking the incoming NEW SSH connection and one in
    ``output`` copying the conntrack mark, no other mark-changing
    expression anywhere (a later ``meta mark set 0`` is a difference).
    Text: the listing, numerically normalised (nft prints ``0x00005348``
    where the batch says ``0x5348``) and whitespace-squeezed, equals the
    installed batch without its ``destroy`` line."""
    expected_text = normalize_nft_text(ssh_return_batch(NFT_TABLE, dev, MARK_TEXT).split("\n", 1)[1])
    text_difference = None if normalize_nft_text(listing_text) == expected_text \
        else "text listing differs from the installed batch"
    try:
        actual = _canonical([{"table": value} if kind == "table" else {kind: value}
                             for kind, value in _nft_objects(listing_json, "table listing")])
    except RouteInitError as exc:
        return False, exc.detail
    difference = structure_difference(actual, expected_ssh_return_table(dev))
    if difference is None and text_difference is not None:
        difference = text_difference
    return difference is None, difference


def nft_ssh_return_semantics(listing_json, listing_text, dev):
    """True iff the table read back is exactly the installed SSH return table."""
    return nft_ssh_return_check(listing_json, listing_text, dev)[0]


def probe_capabilities():
    """Create and remove a probe nft table (the very batch form and
    expressions the real table relies on) and a probe rule pref. Any
    failure is ``capability-probe``; the cleanup runs regardless, so the
    refusal leaves behind nothing that it can remove."""
    commands = probe_commands()
    failure = None
    rc, _out, err = run(["nft", "-f", "-"], commands["nft_batch"])
    if rc != 0:
        failure = "nft -f (destroy + create, ct mark set): %s" % one_line(err)
    if failure is None:
        rc, _out, err = run(commands["rule_add"])
        if rc != 0:
            failure = "ip rule add probe pref: %s" % one_line(err)
    rc, _out, err = run(commands["rule_del"])
    if failure is None and rc != 0:
        failure = "ip rule del probe pref: %s" % one_line(err)
    if failure is None:
        rc, rules, err = run(["ip", "rule", "show"])
        if rc != 0:
            failure = "ip rule show: %s" % one_line(err)
        elif any(line.startswith("%d:" % PROBE_PREF) for line in rules.splitlines()):
            failure = "probe rule pref %d still present after delete" % PROBE_PREF
    rc, _out, err = run(commands["nft_destroy"])
    if failure is None and rc != 0:
        failure = "nft destroy probe table: %s" % one_line(err)
    if failure is None and nft_table_present(PROBE_TABLE):
        failure = "probe table %s still listed after destroy" % PROBE_TABLE
    if failure is not None:
        raise RouteInitError("capability-probe", failure)


def rule_100_present():
    """True iff our rule sits at pref 100. A rule at that pref that is not
    ours is ``rule-conflict`` (nothing of a stranger is ever deleted)."""
    rc, rules, err = run(["ip", "rule", "show"])
    if rc != 0:
        raise RouteInitError("ssh-rule-failed", "ip rule show: %s" % one_line(err))
    lines = [line for line in rules.splitlines() if PREF_RE.match(line)]
    foreign = [line for line in lines if not RULE_RE.match(line)]
    if foreign:
        raise RouteInitError("rule-conflict", "rule at pref %d was not created here: %s"
                             % (RULE_PREF, one_line(foreign[0])))
    return bool(lines)


def remove_rule_100():
    if not rule_100_present():
        return
    rc, _out, err = run(["ip", "rule", "del", "pref", str(RULE_PREF)])
    if rc != 0:
        raise RouteInitError("ssh-rule-failed", "ip rule del pref %d: %s" % (RULE_PREF, one_line(err)))
    if rule_100_present():
        raise RouteInitError("ssh-rule-failed", "rule at pref %d still present after delete" % RULE_PREF)


def install_ssh_return(original):
    """Step 4, before the default changes: the nft batch (atomic replace),
    then the rule and the marked table with exactly the recorded original."""
    rc, _out, err = run(["nft", "-f", "-"], ssh_return_batch(NFT_TABLE, original["dev"], MARK_TEXT))
    if rc != 0:
        raise RouteInitError("ssh-rule-failed", "nft -f %s: %s" % (NFT_TABLE, one_line(err)))
    remove_rule_100()
    for argv in ssh_return_ip_commands(original["gateway"], original["dev"]):
        rc, _out, err = run(argv)
        if rc != 0:
            raise RouteInitError("ssh-rule-failed", "%s: %s" % (" ".join(argv), one_line(err)))


def remove_ssh_return(original):
    """The inverse of install_ssh_return, in the inverse order; every step
    is idempotent (a failed enable may have stopped before any of them)."""
    remove_rule_100()
    for argv, code in ((["ip", "route", "flush", "table", str(TABLE)], "disable-failed"),
                       (nft_argv("destroy", "table", NFT_TABLE), "disable-failed"),
                       (restore_default_command(original), "default-route-failed")):
        rc, _out, err = run(argv)
        if rc != 0:
            raise RouteInitError(code, "%s: %s" % (" ".join(argv), one_line(err)))
    if nft_table_present(NFT_TABLE):
        raise RouteInitError("disable-failed", "table %s still listed after destroy" % NFT_TABLE)


def reverse_path_filter(dev):
    """The check the kernel makes on every packet arriving on ``dev``
    (``net.ipv4.conf.*.rp_filter``): the stricter of the values of ``all``
    and of the device: 0 off, 1 strict, 2 loose. Strict drops a packet whose
    way back to its source leaves through another device; once the default
    route points at the router that is every SSH packet that arrives on the
    original device from beyond its subnet, marked replies or not (measured
    on the stand, 2026-12-16: the terminal of the operator closed, on-link
    sessions intact). A value that cannot be read or is none of the three is
    ``rp-filter-unknown``: never "not strict"."""
    values = []
    for name in ("all", dev):
        path = os.path.join(IPV4_CONF_DIR, name, "rp_filter")
        try:
            with open(path, "r", encoding="ascii") as handle:
                value = handle.read().strip()
        except OSError as exc:
            raise RouteInitError("rp-filter-unknown", "%s: %s" % (path, one_line(str(exc))))
        if value not in (RP_FILTER_OFF, RP_FILTER_STRICT, RP_FILTER_LOOSE):
            raise RouteInitError("rp-filter-unknown", "%s is %r, not 0, 1 or 2" % (path, one_line(value)))
        values.append(int(value))
    return max(values)


def require_inbound_ssh(dev):
    """The inbound half of the SSH return path, read before the default
    changes: the reverse-path filter of the original device must not be
    strict, or the kernel drops the operator's terminal at the moment the
    default route leaves through the router. route-init only reads it —
    /proc/sys is read-only inside the container (the stand, 2026-12-16: the
    write was refused with EROFS). The with-vpn variants of the compose model
    give the namespace of devbox ``net.ipv4.conf.default.rp_filter=2``: the
    engine applies it before the first device exists, so every device is
    born with the loose check. Strict is ``rp-filter-strict`` and the default
    is not touched; nothing here writes."""
    if reverse_path_filter(dev) == int(RP_FILTER_STRICT):
        raise RouteInitError("rp-filter-strict",
                             "net.ipv4.conf.*.rp_filter is 1 (strict) for %s: inbound SSH arriving there from "
                             "beyond its subnet is dropped while the default route leaves through another device; "
                             "the with-vpn variants of the compose model set net.ipv4.conf.default.rp_filter=2 "
                             "on devbox (a device must be born with it: /proc/sys is read-only here)" % dev)


def transit_dev_for(router_ip):
    """The device towards the router: measured by the kernel, never assumed
    to be an ethN."""
    rc, out, err = run(["ip", "route", "get", router_ip])
    if rc != 0:
        raise RouteInitError("transit-unreachable", "ip route get %s: %s" % (router_ip, one_line(err)))
    match = re.search(r"\bdev (\S+)", out)
    if not match or not DEV_RE.match(match.group(1)):
        raise RouteInitError("transit-unreachable", "unparsed %r" % one_line(out))
    return match.group(1)


def readback(router_ip, transit, original):
    """The six checks of the design, changing nothing: ``checks`` (bool per
    check), ``details`` (the measured value), ``nft_sha256`` (sha256 of the
    JSON listing, "" when the table cannot be listed)."""
    checks, details = {}, {}
    gateway, dev = original["gateway"], original["dev"]
    rc, out, err = run(["ip", "-4", "route", "show", "default"])
    checks["default"] = rc == 0 and normalize(out) == "default via %s dev %s" % (router_ip, transit)
    details["default"] = normalize(out) or one_line(err)
    rc, out, err = run(["ip", "-6", "route", "show", "default"])
    checks["ipv6"] = rc == 0 and not out.strip()
    details["ipv6"] = (normalize(out) or one_line(err)) or "none"
    try:
        rule_ok = rule_100_present()
    except RouteInitError as exc:
        rule_ok, details["rule"] = False, exc.detail
    rc, table, err = run(["ip", "route", "show", "table", str(TABLE)])
    table_ok = rc == 0 and normalize(table) == original["default"]
    checks["fwmark"] = rule_ok and table_ok
    details["fwmark"] = "rule %s; table %d: %s" % (
        "present" if rule_ok else "missing", TABLE,
        (normalize(table) or "empty") if rc == 0 else one_line(err))
    rc, out, err = run(["ip", "route", "get", PROBE_TARGET])
    unmarked = rc == 0 and "via %s dev %s" % (router_ip, transit) in normalize(out)
    details["unmarked"] = normalize(out) or one_line(err)
    rc, out, err = run(["ip", "route", "get", PROBE_TARGET, "mark", MARK_TEXT])
    marked = rc == 0 and "via %s dev %s" % (gateway, dev) in normalize(out)
    details["marked"] = normalize(out) or one_line(err)
    checks["marked_route"] = unmarked and marked
    rc, text, err = run(nft_argv("list", "table", NFT_TABLE))
    rc_json, listing, err_json = run(nft_argv("-j", "list", "table", NFT_TABLE))
    ok, difference = nft_ssh_return_check(listing, text, dev) if rc == 0 and rc_json == 0 \
        else (False, "listing failed: %s" % one_line(err or err_json))
    checks["nft"] = ok
    details["nft"] = "table as installed" if ok else "table not as installed: %s" % one_line(difference or "")
    digest = hashlib.sha256(listing.encode("utf-8")).hexdigest() if rc_json == 0 else ""
    try:
        addresses = dns_probe(DNS_SERVER, DNS_NAME, DNS_PORT)
        details["dns"] = ",".join(addresses) or "no A record"
    except RouteInitError as exc:
        addresses, details["dns"] = [], exc.detail
    checks["dns"] = bool(addresses) and all(ipaddress.ip_address(address) in FAKE_NETWORK
                                            for address in addresses)
    return {"checks": checks, "details": details, "nft_sha256": digest}


def disable_readback(original):
    """What disable must leave behind: the recorded default, no pref-100
    rule, an empty table 5348, no nft table. DNS is not asserted (None): the
    resolver stays pointed at the router until the variant transition."""
    checks, details = {}, {}
    rc, out, err = run(["ip", "-4", "route", "show", "default"])
    checks["default"] = rc == 0 and normalize(out) == original["default"]
    details["default"] = normalize(out) or one_line(err)
    rc, out, err = run(["ip", "-6", "route", "show", "default"])
    checks["ipv6"] = rc == 0 and not out.strip()
    details["ipv6"] = (normalize(out) or one_line(err)) or "none"
    try:
        checks["fwmark"] = not rule_100_present()
        details["fwmark"] = "rule absent"
    except RouteInitError as exc:
        checks["fwmark"], details["fwmark"] = False, exc.detail
    rc, table, err = run(["ip", "route", "show", "table", str(TABLE)])
    checks["marked_route"] = rc == 0 and not table.strip()
    details["marked_route"] = (normalize(table) or "empty") if rc == 0 else one_line(err)
    checks["nft"] = not nft_table_present(NFT_TABLE)
    details["nft"] = "table absent" if checks["nft"] else "table %s still listed" % NFT_TABLE
    checks["dns"] = None
    details["dns"] = "not asserted (resolver stays on the router until the variant transition)"
    return {"checks": checks, "details": details, "nft_sha256": ""}


# ---- records ---------------------------------------------------------------

def readiness_record(state, netns, router_ip, transit, original, readback_result, reason, enabled_at):
    digest = readback_result["nft_sha256"]
    return {
        "schema": SCHEMA,
        "state": state,
        "netns": netns,
        "router_ip": router_ip,
        "transit_dev": transit,
        "orig": {"gateway": original["gateway"], "dev": original["dev"]},
        "ssh_return": {"mark": MARK_TEXT, "table": TABLE, "nft_table": NFT_TABLE,
                       "nft_sha256": digest if re.match(r"^[0-9a-f]{64}$", digest or "") else ""},
        "dns_probe": {"name": DNS_NAME, "range": FAKE_RANGE},
        "readback": {key: readback_result["checks"][key] for key in READBACK_KEYS},
        "reason": reason,
        "enabled_at": enabled_at,
        "version": VERSION,
    }


def failed_checks(readback_result):
    """Keys measured False; None (not asserted, e.g. DNS after a disable)
    is not a failure."""
    return [key for key in READBACK_KEYS
            if readback_result["checks"][key] is False]


def record_failure(state_dir, netns, router_ip, transit, original, exc, readback_result=None):
    """Best effort: make a refusal visible to the devbox barrier at once
    (state ``failed`` + the code) instead of only through a timeout. A
    failing write is reported and never masks the original error."""
    empty = {"checks": {key: False for key in READBACK_KEYS}, "nft_sha256": ""}
    record = readiness_record("failed", netns, router_ip, transit, original,
                              readback_result or empty,
                              "%s: %s" % (exc.code, one_line(exc.detail)) if exc.detail else exc.code, None)
    try:
        write_json_atomic(state_path(state_dir, READINESS_NAME), record, 0o644)
    except (OSError, RouteInitError) as write_exc:
        sys.stderr.write("route-init: cannot record the failure in %s: %s\n"
                         % (READINESS_NAME, one_line(write_exc)))


# ---- commands --------------------------------------------------------------

def cmd_enable(state_dir, router_ip):
    check_state_dir(state_dir)
    probe_capabilities()
    netns = netns_identity()
    original_path = state_path(state_dir, ORIGINAL_NAME)
    readiness_path = state_path(state_dir, READINESS_NAME)
    original = load_original(original_path)
    readiness = load_readiness(readiness_path)
    current = current_default()
    plan = decide_scenario(netns, current, original, readiness, router_ip)
    if plan["record_original"]:
        original = {"schema": SCHEMA, "netns": netns, "gateway": current["gateway"], "dev": current["dev"],
                    "default": current["default"], "saved_at": now_iso(), "saved_by": VERSION}
        write_json_atomic(original_path, original, 0o600)
    transit = plan["transit_dev"]
    try:
        install_ssh_return(original)  # step 4, before the default changes
        if transit is None:
            transit = transit_dev_for(router_ip)  # step 5
        if transit == original["dev"]:
            raise RouteInitError("transit-unreachable",
                                 "the router %s is reached through %s, the device of the original default: "
                                 "no separate transit path" % (router_ip, transit))
        require_inbound_ssh(original["dev"])  # step 5b: inbound SSH must survive the default
        if plan["switch_default"]:
            argv = default_route_command(router_ip, transit)
            rc, _out, err = run(argv)
            if rc != 0:
                raise RouteInitError("default-route-failed", "%s: %s" % (" ".join(argv), one_line(err)))
        result = readback(router_ip, transit, original)  # step 6
    except RouteInitError as exc:
        record_failure(state_dir, netns, router_ip, transit, original, exc)
        raise
    failed = failed_checks(result)
    if failed:
        code = "ipv6-default-present" if "ipv6" in failed else "readback-" + failed[0]
        exc = RouteInitError(code, "; ".join("%s: %s" % (key, result["details"].get(key, ""))
                                             for key in failed))
        record_failure(state_dir, netns, router_ip, transit, original, exc, result)
        raise exc
    write_json_atomic(readiness_path, readiness_record("enabled", netns, router_ip, transit, original,
                                                       result, None, now_iso()), 0o644)
    print("route-init: enabled: netns=%s router=%s transit=%s original='%s' nft_sha256=%s "
          "plan=%s (%s) readback=%s"
          % (netns, router_ip, transit, original["default"], result["nft_sha256"][:12], plan["action"],
             plan["basis"], ",".join(READBACK_KEYS)), flush=True)  # stdout is a pipe in the service: never buffered
    return 0


def load_for_current_netns(state_dir):
    """Readiness + original records of THIS netns for disable/status/readback,
    or the named refusal (nothing known / stale / mismatch)."""
    check_state_dir(state_dir)
    netns = netns_identity()
    readiness = load_readiness(state_path(state_dir, READINESS_NAME))
    if readiness is None:
        raise RouteInitError("unknown-state", "no readiness record: nothing is known about this netns")
    if readiness["netns"] != netns:
        raise RouteInitError("stale-readiness", "readiness is for %s, this netns is %s"
                             % (readiness["netns"], netns))
    original = load_original(state_path(state_dir, ORIGINAL_NAME))
    if original is None or original["netns"] != netns \
            or original["gateway"] != readiness["orig"]["gateway"] or original["dev"] != readiness["orig"]["dev"]:
        raise RouteInitError("original-mismatch", "the original-default record is missing, of another netns "
                             "or not the one readiness was built on (gateway %r, dev %r)"
                             % (readiness["orig"]["gateway"], readiness["orig"]["dev"]))
    return netns, readiness, original


def cmd_disable(state_dir):
    netns, readiness, original = load_for_current_netns(state_dir)
    if readiness["state"] in ("enabled", "failed"):
        remove_ssh_return(original)  # a failed enable may have stopped after any step
    result = disable_readback(original)
    failed = failed_checks(result)
    reason = None
    if failed:
        reason = "readback-" + failed[0] + ": " + "; ".join(
            "%s: %s" % (key, result["details"].get(key, "")) for key in failed)
    record = readiness_record("failed" if failed else "disabled", netns, readiness["router_ip"],
                              readiness["transit_dev"], original, result, reason, None)
    write_json_atomic(state_path(state_dir, READINESS_NAME), record, 0o644)
    if failed:
        raise RouteInitError("readback-" + failed[0], "disable left %s" % "; ".join(
            "%s: %s" % (key, result["details"].get(key, "")) for key in failed))
    print("route-init: disabled: netns=%s default='%s' (rule %d, table %d and %s removed)"
          % (netns, original["default"], RULE_PREF, TABLE, NFT_TABLE), flush=True)
    return 0


def evaluate_readiness(readiness, original):
    """The six checks of an enabled readiness of this netns, changing nothing:
    ``(result, hash_match, failed)`` — ``failed`` names the disagreeing keys,
    the listing hash of the nft half (which the barrier trusts) last."""
    result = readback(readiness["router_ip"], readiness["transit_dev"], original)
    hash_match = result["nft_sha256"] == readiness["ssh_return"]["nft_sha256"]
    return result, hash_match, failed_checks(result) + ([] if hash_match else ["nft_sha256"])


def _live_report(command, netns, readiness, original):
    result, hash_match, failed = evaluate_readiness(readiness, original)
    report = {"command": command, "netns": netns, "state": readiness["state"],
              "router_ip": readiness["router_ip"], "transit_dev": readiness["transit_dev"],
              "checks": dict(result["checks"], nft_sha256_match=hash_match),
              "details": result["details"], "nft_sha256": result["nft_sha256"],
              "ok": not failed, "failed": failed}
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0 if not failed else 1


def cmd_status(state_dir):
    try:
        netns, readiness, original = load_for_current_netns(state_dir)
        if readiness["state"] != "enabled":
            print(json.dumps({"command": "status", "netns": netns, "state": readiness["state"],
                              "reason": readiness["reason"], "ok": False,
                              "failed": ["state"]}, sort_keys=True))
            return 1
        orphan = orphaned()  # the healthcheck of a keeper left behind in the old namespace
    except RouteInitError as exc:  # an unreadable /sys/class/net is a refusal, never "not orphaned"
        print(json.dumps({"command": "status", "ok": False, "reason": exc.code, "detail": exc.detail},
                         sort_keys=True))
        return 1
    if orphan:
        print(json.dumps({"command": "status", "netns": netns, "state": readiness["state"],
                          "reason": "orphaned", "detail": ORPHAN_DETAIL, "ok": False,
                          "failed": ["orphaned"]}, sort_keys=True))
        return 1
    return _live_report("status", netns, readiness, original)


def cmd_readback(state_dir):
    try:
        netns, readiness, original = load_for_current_netns(state_dir)
        if readiness["state"] != "enabled":
            raise RouteInitError("readback-state", "readiness state is %r, not enabled" % readiness["state"])
    except RouteInitError as exc:
        print(json.dumps({"command": "readback", "ok": False, "reason": exc.code, "detail": exc.detail},
                         sort_keys=True))
        return 1
    return _live_report("readback", netns, readiness, original)


# ---- keeper: the permanent service (command ``keep``) -----------------------

KEEPER_STATES = ("start", "wait-router", "enable", "keep")


def watch_failure(failed, result, readiness):
    """The refusal of a periodic readback that disagrees: the same codes as a
    failed enable (the IPv6 default is a policy bypass of its own); the
    listing hash of the nft half is its ``nft`` check."""
    code = "ipv6-default-present" if "ipv6" in failed else "readback-" + (
        "nft" if failed[0] == "nft_sha256" else failed[0])
    parts = [("nft_sha256: listing hash %s, readiness recorded %s"
              % (result["nft_sha256"][:12], readiness["ssh_return"]["nft_sha256"][:12]))
             if key == "nft_sha256" else "%s: %s" % (key, result["details"].get(key, ""))
             for key in failed]
    return RouteInitError(code, "; ".join(parts))


def watch_result(state_dir):
    """The periodic readback of the keeper: ``(records, exc)``. ``records`` is
    ``(netns, readiness, original)`` whenever the state of this netns could be
    read (also when checks disagree), else None. ``exc`` is None when the six
    checks and the listing hash agree with the enabled readiness, else the
    named refusal — including the one raised by the strict readers when the
    records are not what this netns enabled."""
    try:
        netns, readiness, original = load_for_current_netns(state_dir)
        if readiness["state"] != "enabled":
            raise RouteInitError("readback-state", "readiness state is %r, not enabled" % readiness["state"])
    except RouteInitError as exc:
        return None, exc
    result, _hash_match, failed = evaluate_readiness(readiness, original)
    return (netns, readiness, original), watch_failure(failed, result, readiness) if failed else None


class Keeper:
    """Pure transition logic of ``keep`` (no I/O): ``start`` -> ``wait-router``
    -> ``enable`` -> ``keep``. ``now`` is a wall-clock second injected by the
    runtime; an event carries what the runtime measured (``detail``); the
    returned actions name what the runtime does next, ``exit`` last. The
    periods are constructor arguments (the probes shorten them); nothing is
    read from the environment here."""

    def __init__(self, router_poll=ROUTER_POLL, keep_poll=KEEP_POLL, watch_interval=WATCH_INTERVAL,
                 wait_log_interval=WAIT_LOG_INTERVAL):
        self.router_poll = float(router_poll)
        self.keep_poll = float(keep_poll)
        self.watch_interval = float(watch_interval)
        self.wait_log_interval = float(wait_log_interval)
        self.state = None
        self.netns = None
        self.exit_code = None
        self.failure = None  # the RouteInitError that ends the service with code 1
        self.divergences = 0  # readbacks in a row that disagreed with readiness
        self.last_probe = None
        self.next_poll = self.next_router_probe = self.next_wait_log = self.next_watch = None

    def view(self):
        return {"state": self.state, "netns": self.netns, "divergences": self.divergences,
                "exit_code": self.exit_code}

    def _out(self, *actions):
        out = [Action(action) if isinstance(action, str) else action for action in actions]
        if self.exit_code is not None:
            out.append(Action("exit", self.exit_code))
        return out

    def next_wake(self):
        """The earliest deadline of the current state, or None when nothing
        is scheduled (start and enable are driven by the actions the runtime
        is busy with)."""
        if self.state == "wait-router":
            deadlines = (self.next_poll, self.next_router_probe)
        elif self.state == "keep":
            deadlines = (self.next_poll, self.next_watch)
        else:
            deadlines = ()
        return min(deadlines) if deadlines else None

    def start(self, now):
        self.state = "start"
        return self._out("check-state-dir", "probe-capabilities", "tighten-state-dir", "read-netns")

    def event(self, name, now, detail=None):
        if self.state is None or self.exit_code is not None:
            return []
        handler = getattr(self, "_on_" + name.replace("-", "_"), None)
        if handler is None:
            return []
        return handler(now, detail)

    def tick(self, now):
        """What is due at ``now``: the orphan check first (WAIT_ROUTER and
        KEEP, every ``keep_poll``), then the periodic work of the state."""
        if self.state is None or self.exit_code is not None:
            return []
        actions = []
        if self.state in ("wait-router", "keep") and now >= self.next_poll:
            self.next_poll = now + self.keep_poll
            actions.append(Action("check-orphan"))
        if self.state == "wait-router" and now >= self.next_router_probe:
            self.next_router_probe = now + self.router_poll
            actions.append(Action("probe-router"))
        if self.state == "keep" and now >= self.next_watch:
            self.next_watch = now + self.watch_interval
            actions.append(Action("watch"))
        return actions

    def _on_start_failed(self, now, detail):
        self.failure = detail  # before any record: readiness stays untouched
        self.exit_code = 1
        return self._out()

    def _on_start_ok(self, now, detail):
        self.netns = detail
        self.state = "wait-router"
        self.next_poll = now + self.keep_poll
        self.next_router_probe = now + self.router_poll
        self.next_wait_log = now + self.wait_log_interval
        return self._out(Action("log", WAITING_LINE), "check-orphan", "probe-router")

    def _on_orphaned(self, now, detail=None):
        self.exit_code = ORPHAN_EXIT  # the readiness record is left as it is
        return self._out(Action("log", ORPHAN_LINE))

    def _on_router_ready(self, now, detail):
        self.state = "enable"
        return self._out("enable")

    def _on_router_not_ready(self, now, detail):
        """Still waiting: no refusal, no record — the devbox barrier bounds
        the wait; the line is repeated at most every ``wait_log_interval``."""
        self.last_probe = detail
        if now < self.next_wait_log:
            return []
        self.next_wait_log = now + self.wait_log_interval
        return [Action("log", "%s (last probe: %s)" % (WAITING_LINE, one_line(detail)))]

    def _on_enabled(self, now, detail):
        self.state = "keep"
        self.next_poll = now + self.keep_poll
        self.next_watch = now + self.watch_interval
        return self._out(Action("log", "route-init: keeping the namespace: readback every %ds"
                                % int(self.watch_interval)))

    def _on_enable_failed(self, now, detail):
        self.failure = detail  # cmd_enable already recorded ``failed``
        self.exit_code = 1
        return self._out()

    def _on_watch_ok(self, now, detail):
        self.divergences = 0
        return []

    def _on_watch_diverged(self, now, detail):
        self.divergences += 1
        if self.divergences >= 2:
            self.failure = detail  # recorded as ``failed`` by the runtime, then FATAL(1)
            self.exit_code = 1
            return self._out("record-failed")
        self.state = "enable"  # enable is idempotent: reapply or resume
        return self._out(Action("log", "route-init: readback disagrees (%s: %s): running enable again"
                                % (detail.code, one_line(detail.detail))), "enable")


class KeeperRuntime:
    """The system layer of ``keep``: performs the actions of ``Keeper`` on the
    namespace. Every measurement goes through ``run()`` (the probes answer
    through the doubles); the journal is stderr; a refusal never raised
    through ``perform`` is reported by the exit action."""

    def __init__(self, state_dir, router_ip, keeper=None, clock=time.time, sleep=time.sleep, log=None):
        self.state_dir = state_dir
        self.router_ip = router_ip
        self.keeper = keeper if keeper is not None else Keeper(
            ROUTER_POLL, KEEP_POLL, WATCH_INTERVAL, WAIT_LOG_INTERVAL)
        self.clock = clock
        self.sleep = sleep
        self.log = log or self._log
        self.watch_records = None  # (netns, readiness, original) of the last periodic readback
        self.exit_code = None

    @staticmethod
    def _log(message):
        sys.stderr.write(message + "\n")
        sys.stderr.flush()

    def loop(self):
        self.perform(self.keeper.start(self.clock()))
        while self.exit_code is None:
            now = self.clock()
            wake = self.keeper.next_wake()
            self.sleep(max(0.0, wake - now) if wake is not None else self.keeper.keep_poll)
            self.perform(self.keeper.tick(self.clock()))
        return self.exit_code

    def _start_step(self, now, step, *args):
        try:
            step(*args)
        except RouteInitError as exc:
            return self.keeper.event("start-failed", now, exc)
        return []

    def _tighten(self):
        if tighten_state_dir(self.state_dir):
            self.log("route-init: state directory set to 0700")

    def _record_watch_failure(self):
        """A readback that disagreed twice in a row: readiness ``failed`` with
        the code, so the barrier of the next devbox start sees it at once.
        When the records themselves could not be read there is nothing to
        write against: the FATAL line of the exit names the cause."""
        if self.watch_records is None:
            return
        netns, readiness, original = self.watch_records
        record_failure(self.state_dir, netns, readiness["router_ip"], readiness["transit_dev"],
                       original, self.keeper.failure)

    def perform(self, actions):
        """Performs the actions in order; the events an action raises are
        performed in turn (start -> wait -> enable -> keep -> exit is at most
        five deep). Returns False once the service has exited."""
        more = []
        for action in actions:
            now = self.clock()
            if action.kind == "log":
                self.log(action.detail)
            elif action.kind == "check-state-dir":
                more += self._start_step(now, check_state_dir, self.state_dir)
            elif action.kind == "probe-capabilities":
                more += self._start_step(now, probe_capabilities)
            elif action.kind == "tighten-state-dir":
                more += self._start_step(now, self._tighten)
            elif action.kind == "read-netns":
                try:
                    identity = netns_identity()
                except RouteInitError as exc:
                    more += self.keeper.event("start-failed", now, exc)
                else:
                    more += self.keeper.event("start-ok", now, identity)
            elif action.kind == "check-orphan":
                if orphaned():
                    more += self.keeper.event("orphaned", now)
            elif action.kind == "probe-router":
                ready, detail = router_ready()
                more += self.keeper.event("router-ready" if ready else "router-not-ready", now, detail)
            elif action.kind == "enable":
                # An enable the keeper asks for in a namespace that has lost
                # its links is the orphaning, not a divergence. Found on the
                # stand (2026-12-16): after a restart of the owner the periodic
                # readback of the watch ran before the two-second orphan check,
                # enabled in the old namespace, failed on a gateway that is gone
                # there and recorded ``failed`` under the number of the
                # namespace the owner had just taken again — the barrier of the
                # owner died once more before the keeper rejoined.
                if orphaned():
                    more += self.keeper.event("orphaned", now)
                else:
                    try:
                        cmd_enable(self.state_dir, self.router_ip)
                    except RouteInitError as exc:
                        more += self.keeper.event("enable-failed", now, exc)
                    else:
                        more += self.keeper.event("enabled", now)
            elif action.kind == "watch":
                self.watch_records, exc = watch_result(self.state_dir)
                more += self.keeper.event("watch-ok" if exc is None else "watch-diverged", now, exc)
            elif action.kind == "record-failed":
                self._record_watch_failure()
            elif action.kind == "exit":
                self.exit_code = action.detail
                if self.keeper.failure is not None:
                    self.log(fatal_line(self.keeper.failure))
                return False
            else:  # an action nobody performs is a programming error, never a silent skip
                raise RouteInitError("keeper-action", "unknown action %r" % action.kind)
        if more:
            return self.perform(more)
        return True


def cmd_keep(state_dir, router_ip):
    """The service: ends with 3 when the namespace was replaced, with 1 on a
    refusal; normally it never returns."""
    return KeeperRuntime(state_dir, router_ip).loop()


# ---- entry point -----------------------------------------------------------

USAGE = "usage: route_init.py {keep|enable|disable|status|readback} [--state-dir DIR]"
COMMANDS = ("keep", "enable", "disable", "status", "readback")


def fatal_line(exc):
    """The one-line report of a named refusal (stderr of every command)."""
    if exc.detail:
        return "route-init: FATAL: %s: %s" % (exc.code, one_line(exc.detail))
    return "route-init: FATAL: %s" % exc.code


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command, state_dir, index = None, STATE_DIR, 0
    while index < len(argv):
        if argv[index] == "--state-dir" and index + 1 < len(argv) and not argv[index + 1].startswith("-"):
            state_dir, index = argv[index + 1], index + 2
        elif command is None and not argv[index].startswith("-"):
            command, index = argv[index], index + 1
        else:
            sys.stderr.write(USAGE + "\n")
            return 2
    if command not in COMMANDS:
        sys.stderr.write(USAGE + "\n")
        return 2
    try:
        if command in ("keep", "enable"):
            router_ip = router_ip_from_env(os.environ)
            return cmd_keep(state_dir, router_ip) if command == "keep" else cmd_enable(state_dir, router_ip)
        if command == "disable":
            return cmd_disable(state_dir)
        if command == "status":
            return cmd_status(state_dir)
        return cmd_readback(state_dir)
    except RouteInitError as exc:
        sys.stderr.write(fatal_line(exc) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
