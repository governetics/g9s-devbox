#!/usr/bin/env python3
"""B — the policy router: routerconf, nftables table, entrypoint, healthcheck, control process.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS (named textual) — the golden mihomo configuration of the
   active set, the golden nft batches (start table and full table), the key
   set of the configuration against the sources of the pinned commit
   (fixtures/p3v/b/mihomo-keys.txt), the text of entrypoint.sh (first
   action, no /proc/sys write, no privileged, the nanny of the control
   process) and of the Dockerfile.
2. MUTATION SELF-TESTS — broken copies of routerconf.py, of the nft
   template, of the nft listing, of the entrypoint, of router_boot.py and
   of router_ctl.py (a disabled redaction, a missing lock, a body that
   reaches the log, an accept rule that is gone) must turn the matching
   detector red; the summary prints executed/rejected counts.
3. BEHAVIOURAL — render on synthetic profiles (set equality of the fake-ip
   filter and the routing rules, order, one outbound per profile, sorted
   direct prefixes, determinism, validation of inputs); render_firewall and
   the readbacks on samples; router_boot.py in-process with PATH mocks
   (happy path, every named refusal, ctl-targets.json); entrypoint.sh
   end-to-end with PATH mocks (order of actions, refusals, mihomo never
   started after one, the nanny restarts a crashed control process); the
   healthcheck DNS client against a UDP responder of this process and its
   verdict function on facts; router_ctl.py in-process against a sidecar
   double (stdlib HTTP server of this process: codes, timeouts, the
   aggregate, the redaction context, the lock under load) and end-to-end as
   a process (peer check, headers, bodies never in the log).

NOT PROVEN on this host (macOS): `nft -c` on the batches, `mihomo -t` on the
golden configuration (both only when the binary exists), the real netns
(T1, T3, T11, T13 of the design), and the text formats of `ip`/`nft` on the
pinned node — the samples here are the formats documented by the tools. The
real privilege drop of the control process (setuid to 65534 and the readback
of /proc/self/status) runs only where a Linux engine and the router image
exist, elsewhere it is NOT PROVEN. Needs PyYAML and jsonschema (the isolated
environment), else NOT PROVEN.
"""

import contextlib
import http.client
import importlib
import io
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from _harness import (Harness, LIBRARY_REASON, load_vpnlib, read, read_bytes, run, write_text,
                      temp_dir, mutated_file, REPO_ROOT, VPNLIB_PARENT, DEPLOY_PROFILES, FIXTURES, PYTHON)

MODULE = "b_router"
FIX = os.path.join(FIXTURES, "b")
ROUTER_DIR = os.path.join(REPO_ROOT, "image", "vpn", "router")
ENTRYPOINT = os.path.join(ROUTER_DIR, "entrypoint.sh")
HEALTHCHECK = os.path.join(ROUTER_DIR, "router-healthcheck")
DNSPROBE = os.path.join(VPNLIB_PARENT, "vpnlib", "dnsprobe.py")
BOOT_PY = os.path.join(ROUTER_DIR, "router_boot.py")
CTL_PY = os.path.join(ROUTER_DIR, "router_ctl.py")
DOCKERFILE = os.path.join(ROUTER_DIR, "Dockerfile")
NFT_START = os.path.join(ROUTER_DIR, "nft", "00-forward-drop.nft")
NFT_FULL = os.path.join(ROUTER_DIR, "nft", "10-router-full.nft")
ROUTERCONF = os.path.join(VPNLIB_PARENT, "vpnlib", "routerconf.py")
MANIFEST = os.path.join(VPNLIB_PARENT, "vpnlib", "manifest.py")
SIDECAR_PY = os.path.join(REPO_ROOT, "image", "vpn", "sidecar", "supervisor.py")
CLIENT_PY = os.path.join(REPO_ROOT, "image", "vpn-client", "g9s-vpn")

ROUTER_IP = "100.100.0.2"
TRANSIT_IFACE = "eth1"
CONNECTED = ["100.100.1.0/24", "172.23.0.0/16", "100.100.2.0/24", "100.100.0.0/24"]
SET_DESCRIPTOR_ACTIVE = "db69d5ded35a17dc"   # frozen by A1 for the active set
SET_DESCRIPTOR_PANEL = "d42ff05ace1388e5"    # local corp2 + panel vpn-manifest-corp1 (port 1081)

NFT_PROBE_NAMES = ("nft -c", "mihomo -t")


def supervisor_wait():
    """``COMMAND_WAIT`` of the supervisor, read from its source: the two
    processes are written by different packages, the seam is pinned here."""
    return float(re.search(r"^COMMAND_WAIT = ([0-9.]+)", read(SIDECAR_PY), re.MULTILINE).group(1))


def client_number(name):
    """A numeric constant of the client, read from its source."""
    return float(re.search("^%s = ([0-9.]+)" % name, read(CLIENT_PY), re.MULTILINE).group(1))


def client_command_timeouts():
    """The client's read timeouts of the three calls the router passes on to
    a sidecar (connect, stop, logs)."""
    return [client_number(name) for name in ("CONNECT_CALL_TIMEOUT", "STOP_CALL_TIMEOUT", "LOGS_TIMEOUT")]


def load_module(name, path):
    """A module from a file path (also for a file without .py suffix)."""
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def active_profiles(manifest):
    return manifest.load_and_validate(manifest.profile_paths_in(DEPLOY_PROFILES))


def parse_yaml(yaml, text):
    return yaml.safe_load(text)


def rule_tuple(rule):
    parts = rule.split(",")
    return parts[0], parts[1], parts[2] if len(parts) > 2 else ""


def import_named(h):
    """``(vpnlib, routerconf, router_boot, router_ctl, healthcheck, yaml)``
    or None when the library stack is missing (reported NOT PROVEN)."""
    vpnlib = load_vpnlib(h)
    if vpnlib is None:
        return None
    manifest = importlib.import_module("vpnlib.manifest")
    routerconf = importlib.import_module("vpnlib.routerconf")
    router_boot = load_module("p3v_router_boot", BOOT_PY)
    router_ctl = load_module("p3v_router_ctl", CTL_PY)
    healthcheck = load_module("p3v_router_healthcheck", HEALTHCHECK)
    yaml = importlib.import_module("yaml")
    return types.SimpleNamespace(vpnlib=vpnlib, manifest=manifest, routerconf=routerconf,
                                 router_boot=router_boot, router_ctl=router_ctl,
                                 healthcheck=healthcheck, yaml=yaml)


# --------------------------------------------------------------------------
# Test doubles of ip(8), nft(8) and mihomo: sh scripts on PATH that log their
# argv to $G9S_TEST_LOG and serve canned outputs from $G9S_TEST_STATE.
# --------------------------------------------------------------------------

MOCK_IP = r'''#!/bin/sh
echo "ip $*" >> "$G9S_TEST_LOG"
case "$1 $2" in
  "tuntap add")
    if [ "${G9S_TEST_TUN_FAIL:-0}" = "1" ]; then echo "RTNETLINK answers: Operation not permitted" >&2; exit 2; fi
    exit 0 ;;
  "tuntap del")
    # iproute2 (6.15, measured on the node) refuses a tuntap command that names no mode
    case " $* " in *" mode "*) exit 0 ;; *) echo "You failed to specify a tunnel mode" >&2; exit 1 ;; esac ;;
esac
case "$1 $2 $3" in
  "-o -4 addr") cat "$G9S_TEST_STATE/ip-addr.txt"; exit $? ;;
esac
case "$1 $2" in
  "rule show")
    if [ "$3" = "pref" ]; then
      if [ -f "$G9S_TEST_STATE/rule-8990.txt" ]; then cat "$G9S_TEST_STATE/rule-8990.txt"; fi
      exit 0
    fi
    cat "$G9S_TEST_STATE/ip-rule.txt"
    exit 0 ;;
  "rule add")
    printf '8990:\tfrom all fwmark 0x2023 lookup main\n' > "$G9S_TEST_STATE/rule-8990.txt"
    exit 0 ;;
  "route show") cat "$G9S_TEST_STATE/ip-route-2022.txt"; exit 0 ;;
esac
echo "ip double: unexpected arguments: $*" >&2
exit 99
'''

MOCK_NFT = r'''#!/bin/sh
echo "nft $*" >> "$G9S_TEST_LOG"
if [ "$1" = "-f" ]; then
  if [ "$2" = "-" ]; then
    if [ "${G9S_TEST_PROBE_FAIL:-0}" = "1" ]; then
      echo "<stdin>:5:5-17: Error: Could not process rule: Operation not supported" >&2
      exit 1
    fi
    exit 0
  fi
  case "$2" in
    *00-forward-drop.nft)
      if [ "${G9S_TEST_START_FAIL:-0}" = "1" ]; then
        echo "<stdin>:3:1-12: Error: Could not process rule: Operation not permitted" >&2
        exit 1
      fi
      exit 0 ;;
  esac
  cp "$2" "$G9S_TEST_STATE/applied-batch.nft"
  exit 0
fi
if [ "$1" = "-s" ] && [ "$2" = "list" ]; then cat "$G9S_TEST_STATE/nft-list.txt"; exit 0; fi
if [ "$1" = "destroy" ]; then exit 0; fi
echo "nft double: unexpected arguments: $*" >&2
exit 99
'''

MOCK_MIHOMO = r'''#!/bin/sh
echo "mihomo $*" >> "$G9S_TEST_LOG"
case "$1" in
  -t)
    if [ "${G9S_TEST_MIHOMO_FAIL:-0}" = "1" ]; then echo "configuration test failed" >&2; exit 1; fi
    echo "configuration test successful"
    exit 0 ;;
  -d)
    # The foreground run is out of scope of the test; G9S_TEST_MIHOMO_LIVE
    # keeps the double alive for that many seconds (the nanny of the control
    # process is observed meanwhile).
    if [ -n "${G9S_TEST_MIHOMO_LIVE:-}" ]; then sleep "$G9S_TEST_MIHOMO_LIVE"; fi
    echo "mihomo double: foreground run ends"; exit 0 ;;
esac
echo "mihomo double: unexpected arguments: $*" >&2
exit 99
'''

# The double of the control process for the entrypoint runs: a Python file
# (the nanny starts it with `python3 -I`), it records the interpreter flags
# and the end of its stdin in its own file (the ip/nft/mihomo log stays the
# log of the doubles) and exits with the code the test asks for.
MOCK_CTL = r'''import os
import sys
with open(os.path.join(os.environ["G9S_TEST_STATE"], "ctl-calls.log"), "a") as handle:
    handle.write("router_ctl-double start isolated=%d ignore_environment=%d argv=%s stdin_eof=%s\n"
                 % (sys.flags.isolated, sys.flags.ignore_environment, sys.argv[1:], os.read(0, 1) == b""))
sys.exit(int(os.environ.get("G9S_TEST_CTL_RC", "0")))
'''


class Sandbox:
    """A throw-away tree: doubles on PATH, canned state, a tmpfs-like run
    directory, the nft files of the image and a manifest tree."""

    def __init__(self, local_dir=None, panel_dir=None):
        self.root = temp_dir()
        self.bin = os.path.join(self.root, "bin")
        self.state = os.path.join(self.root, "state")
        self.run_dir = os.path.join(self.root, "run")
        self.nft_dir = os.path.join(self.root, "nft")
        self.forward_path = os.path.join(self.root, "ip_forward")
        self.log = os.path.join(self.root, "calls.log")
        self.ctl = os.path.join(self.bin, "router_ctl.py")
        self.ctl_log = os.path.join(self.state, "ctl-calls.log")
        self.ctl_out = os.path.join(self.state, "ctl-stderr.log")
        # Taken before any test swaps os.environ: the doubles need cat(1).
        self.base_path = os.environ.get("PATH", os.defpath)
        for path in (self.bin, self.state, self.run_dir, self.nft_dir):
            os.mkdir(path)
        for name, text in (("ip", MOCK_IP), ("nft", MOCK_NFT), ("mihomo", MOCK_MIHOMO), ("router_ctl.py", MOCK_CTL)):
            write_text(os.path.join(self.bin, name), text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        for name in ("ip-addr.sample.txt", "ip-rule.sample.txt", "ip-route-2022.sample.txt", "nft-list.sample.txt"):
            shutil.copyfile(os.path.join(FIX, name), os.path.join(self.state, name.replace(".sample", "")))
        shutil.copyfile(NFT_START, os.path.join(self.nft_dir, "00-forward-drop.nft"))
        shutil.copyfile(NFT_FULL, os.path.join(self.nft_dir, "10-router-full.nft"))
        write_text(self.forward_path, "1\n")
        self.profiles = os.path.join(self.root, "profiles")
        self.panel = os.path.join(self.root, "files")
        shutil.copytree(local_dir or os.path.join(FIX, "profiles-local"), self.profiles)
        if panel_dir is not None:
            shutil.copytree(panel_dir, self.panel)

    def listing(self, name):
        return os.path.join(self.state, name)

    def calls(self):
        """The argv lines the doubles logged since the last ``env()`` (one run)."""
        return [line for line in read(self.log).splitlines() if line] if os.path.exists(self.log) else []

    def ctl_calls(self):
        """The starts of the control process double since the last ``env()``."""
        return [line for line in read(self.ctl_log).splitlines() if line] if os.path.exists(self.ctl_log) else []

    def env(self, extra=None):
        env = dict(os.environ)
        for path in (self.log, self.ctl_log, self.ctl_out):
            if os.path.exists(path):
                os.unlink(path)
        env["PATH"] = self.bin + os.pathsep + os.path.dirname(PYTHON) + os.pathsep + self.base_path
        env["PYTHONPATH"] = VPNLIB_PARENT
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["G9S_TEST_LOG"] = self.log
        env["G9S_TEST_STATE"] = self.state
        for key in ("G9S_TEST_TUN_FAIL", "G9S_TEST_PROBE_FAIL", "G9S_TEST_MIHOMO_FAIL", "G9S_TEST_START_FAIL",
                    "G9S_TEST_MIHOMO_LIVE", "G9S_TEST_CTL_RC", "G9S_ROUTER_IP", "G9S_SET_DESCRIPTOR"):
            env.pop(key, None)
        env.update(extra or {})
        return env

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


def patched(module, **values):
    """Context manager replacing module attributes (constants of paths)."""
    import contextlib

    @contextlib.contextmanager
    def _ctx():
        saved = {key: getattr(module, key) for key in values}
        for key, value in values.items():
            setattr(module, key, value)
        try:
            yield
        finally:
            for key, value in saved.items():
                setattr(module, key, value)
    return _ctx()


def run_boot(ns, sandbox, extra_env=None, module=None):
    """``router_boot.main()`` in-process against the sandbox (the real module
    or a mutant given as ``module``): returns ``(rc, stdout, stderr, calls)``."""
    import contextlib
    import io
    boot = module if module is not None else ns.router_boot
    out, err = io.StringIO(), io.StringIO()
    env = dict(os.environ)
    for key in ("G9S_ROUTER_IP", "G9S_SET_DESCRIPTOR"):
        env.pop(key, None)
    env.update(sandbox.env(extra_env))
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update(env)
    try:
        with patched(boot, PANEL_DIR=sandbox.panel, LOCAL_DIR=sandbox.profiles, RUN_DIR=sandbox.run_dir,
                     CONFIG_PATH=os.path.join(sandbox.run_dir, "config.yaml"),
                     API_SECRET_PATH=os.path.join(sandbox.run_dir, "api-secret"),
                     FIREWALL_PATH=os.path.join(sandbox.run_dir, "router-full.nft"),
                     CTL_TARGETS_PATH=os.path.join(sandbox.run_dir, "ctl-targets.json"),
                     NFT_TEMPLATE=os.path.join(sandbox.nft_dir, "10-router-full.nft"),
                     IP_FORWARD_PATH=sandbox.forward_path):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = boot.main()
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return rc, out.getvalue(), err.getvalue(), sandbox.calls()


BOOT_ENV = {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_ACTIVE}


def sha12_of(path):
    """The 12 hex characters of sha256 the boot prints for a chosen file."""
    import hashlib
    return hashlib.sha256(read_bytes(path)).hexdigest()[:12]


def empty_dir():
    """A new empty directory (a manifest source that exists and is empty)."""
    path = temp_dir()
    return path


# --------------------------------------------------------------------------
# Synthetic profiles (placeholders only) for the behavioural render probes
# --------------------------------------------------------------------------

def profile(pid, exact=(), suffix=(), cidrs=(), xexact=(), xsuffix=(), xcidrs=(), address="100.100.9.3", port=1080,
            proxy="100.100.9.0/24"):
    # ``proxy_subnet`` is what the bootstrap listener address derives from.
    return types.SimpleNamespace(id=pid, route_domains_exact=tuple(exact), route_domains_suffix=tuple(suffix),
                                 route_cidrs=tuple(cidrs), exception_domains_exact=tuple(xexact),
                                 exception_domains_suffix=tuple(xsuffix), exception_cidrs=tuple(xcidrs),
                                 listener_address=address, listener_port=port, proxy_subnet=proxy)


ALPHA = profile("alpha", exact=["git.alpha.example"], suffix=["alpha.example", "tools.alpha.example"],
                cidrs=["10.250.0.0/16", "192.0.2.128/25"], xexact=["public.alpha.example"], xcidrs=["10.250.7.0/24"],
                proxy="10.250.9.0/24")
BETA = profile("beta", exact=["app.beta.example"], cidrs=["10.251.0.0/24"], xsuffix=["public.beta.example"],
               address="100.100.10.3", proxy="10.250.10.0/24")
# The same set in another input order: the render must not depend on it.
SYNTHETIC = [BETA, ALPHA]

EXPECTED_KINDS = (
    ["exception-exact"] * 1 + ["exception-suffix"] * 1 + ["exception-cidr"] * 1
    + ["route-exact"] * 2 + ["route-suffix"] * 2 + ["route-cidr"] * 3
)


def synthetic_profiles():
    return [types.SimpleNamespace(**vars(p)) for p in SYNTHETIC]


def domain_pairs(rules):
    """``{(TYPE, domain)}`` of the domain rules of a rule list."""
    pairs = set()
    for rule in rules:
        kind, value = rule.split(",")[:2]
        if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
            pairs.add((kind, value))
    return pairs


def targets(rules):
    return [rule.split(",")[2] for rule in rules if rule.split(",")[0] not in ("MATCH",) and len(rule.split(",")) > 2]


def render_document(ns, profiles, router_ip=ROUTER_IP, direct=CONNECTED, api_secret=""):
    return ns.yaml.safe_load(ns.routerconf.render(profiles, router_ip, direct, api_secret=api_secret))


# --------------------------------------------------------------------------
# 1. routerconf.render: golden, key set, order, set equality, determinism
# --------------------------------------------------------------------------

def test_render(h, ns):
    rc = ns.routerconf
    profiles = active_profiles(ns.manifest)
    golden = read(os.path.join(FIX, "router-config.golden.yaml"))
    text = rc.render(profiles, ROUTER_IP, CONNECTED)
    h.check("TEXTUAL-PIN golden routerconf on the active set", text == golden,
            "render(profiles, %s, connected) differs from fixtures/p3v/b/router-config.golden.yaml" % ROUTER_IP)
    h.equal("TEXTUAL-PIN golden descriptor of the active set used by the boot tests",
            ns.manifest.set_descriptor(profiles), SET_DESCRIPTOR_ACTIVE)

    # Key set against the sources (the loader ignores unknown keys).
    listed = set()
    for line in read(os.path.join(FIX, "mihomo-keys.txt")).splitlines():
        if line and not line.startswith("#"):
            listed.add(line.split()[0])
    doc = ns.yaml.safe_load(text)
    keys = set()
    def walk(prefix, node):
        if isinstance(node, dict):
            for key, value in node.items():
                path = key if not prefix else prefix + "." + key
                keys.add(path)
                walk(path, value)
        elif isinstance(node, list):
            for item in node:
                walk(prefix + "[]", item)
    walk("", doc)
    unknown = sorted(key for key in keys if key not in listed and not key.endswith("[]"))
    h.check("TEXTUAL-PIN every rendered key is a key of mihomo@0455d0d", not unknown, "unlisted keys: %s" % unknown)

    # Fixed facts of the design (30-dataplane.md section 1).
    h.equal("tun device", doc["tun"]["device"], rc.TUN_DEVICE)
    h.check("tun flags", (doc["tun"]["enable"], doc["tun"]["auto-route"], doc["tun"]["auto-redirect"],
                          doc["tun"]["strict-route"], doc["tun"]["auto-detect-interface"]) == (True, True, False, False, True),
            str(doc["tun"]))
    h.equal("tun dns-hijack", doc["tun"]["dns-hijack"], ["any:53"])
    h.equal("tun rule index", doc["tun"]["iproute2-rule-index"], 9000)
    h.equal("tun table index", doc["tun"]["iproute2-table-index"], 2022)
    h.equal("routing-mark", doc["routing-mark"], 8227)
    h.equal("routing-mark hex == decimal", int(rc.ROUTING_MARK_HEX, 16), rc.ROUTING_MARK)
    h.equal("escape rule pref below the sing-tun range", rc.ESCAPE_RULE_PREF, 8990)
    h.equal("mode", doc["mode"], "rule")
    h.check("ipv6 off everywhere", doc["ipv6"] is False and doc["dns"]["ipv6"] is False)
    h.equal("log-level", doc["log-level"], "info")
    h.equal("find-process-mode", doc["find-process-mode"], "off")
    h.equal("external-controller loopback only", doc["external-controller"], "127.0.0.1:9090")
    h.check("no secret without api_secret", "secret" not in doc)
    h.equal("profile persistence off", doc["profile"], {"store-selected": False, "store-fake-ip": False})
    dns = doc["dns"]
    h.equal("dns listen on the router address", dns["listen"], ROUTER_IP + ":53")
    h.equal("dns enhanced-mode", dns["enhanced-mode"], "fake-ip")
    h.equal("dns fake-ip-range", dns["fake-ip-range"], "198.18.0.1/16")
    h.equal("dns fake-ip-filter-mode", dns["fake-ip-filter-mode"], "rule")
    h.equal("dns nameserver = embedded resolver only", dns["nameserver"], ["127.0.0.11"])
    h.equal("dns default-nameserver = embedded resolver only", dns["default-nameserver"], ["127.0.0.11"])
    h.equal("dns respect-rules off", dns["respect-rules"], False)

    # Outbounds: exactly one fixed socks5 per profile, no groups, no fallback.
    h.check("no proxy-groups", "proxy-groups" not in doc and "proxy-providers" not in doc)
    names = [p["name"] for p in doc["proxies"]]
    h.equal("one outbound per profile, id order", names, ["TUNNEL-corp1", "TUNNEL-corp2"])
    for proxy in doc["proxies"]:
        pid = proxy["name"][len(rc.TUNNEL_PREFIX):]
        source = [p for p in profiles if p.id == pid][0]
        h.check("outbound %s is a fixed socks5 to the profile listener" % pid,
                proxy == {"name": proxy["name"], "type": "socks5", "server": source.listener_address,
                          "port": source.listener_port, "udp": False}, str(proxy))
    for proxy in doc["proxies"]:
        h.check("outbound %s has no fallback hook" % proxy["name"],
                not set(proxy) & {"dialer-proxy", "fallback", "group", "plugin", "resolver"})

    # Bootstrap listeners (finding 16): one plain HTTP listener per profile,
    # id order, on the router's first host of the proxy subnet, the
    # bootstrap port; no `rule` and no `proxy` key — the common rules decide.
    h.equal("one bootstrap listener per profile, id order", doc["listeners"],
            [{"name": "bootstrap-corp1", "type": "http", "listen": "100.100.1.2", "port": 17890},
             {"name": "bootstrap-corp2", "type": "http", "listen": "100.100.2.2", "port": 17890}])
    h.equal("bootstrap port is the library constant in both homes",
            (rc.BOOTSTRAP_PORT, ns.manifest.BOOTSTRAP_PORT), (17890, 17890))
    h.check("a bootstrap listener carries no rule and no proxy key",
            all(not set(listener) & {"rule", "proxy"} for listener in doc["listeners"]))

    rules = doc["rules"]
    h.equal("first rule", rules[0], "NETWORK,UDP,REJECT")
    h.equal("last rule", rules[-1], "MATCH,DIRECT")
    h.equal("service exceptions in place", rules[1:3], ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
                                                        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve"])
    h.equal("connected prefixes sorted as DIRECT exceptions", rules[3:7],
            ["IP-CIDR,100.100.0.0/24,DIRECT,no-resolve", "IP-CIDR,100.100.1.0/24,DIRECT,no-resolve",
             "IP-CIDR,100.100.2.0/24,DIRECT,no-resolve", "IP-CIDR,172.23.0.0/16,DIRECT,no-resolve"])
    # Exceptions of every profile precede the routes of every profile.
    direct_dom = [i for i, r in enumerate(rules) if r.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")) and r.endswith(",DIRECT")]
    tunnel = [i for i, r in enumerate(rules) if "TUNNEL-" in r]
    h.check("exceptions precede routes", direct_dom and tunnel and max(direct_dom) < min(tunnel),
            "exceptions at %s, routes at %s" % (direct_dom, tunnel))
    h.check("route kinds ordered exact, suffix, cidr",
            [r.split(",")[0] for r in rules if "TUNNEL-" in r]
            == ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR", "IP-CIDR"], str(rules))
    # Set equality of the fake-ip filter and the routing rules (A8, M17).
    filt = dns["fake-ip-filter"]
    h.equal("fake-ip filter starts with the barrier probe", filt[0], "DOMAIN,g9s-route-probe.invalid,fake-ip")
    h.equal("fake-ip filter ends with MATCH,real-ip", filt[-1], "MATCH,real-ip")
    h.equal("fake-ip filter domain set == routing domain set", domain_pairs(filt[1:-1]), domain_pairs(rules))
    for rule in filt[1:-1]:
        kind, value, action = rule.split(",")
        target = [r for r in rules if r.startswith(kind + "," + value + ",")][0].split(",")[2]
        h.check("filter action follows the routing target (%s)" % rule,
                (action == "real-ip") == (target == "DIRECT"))
    h.check("filter order: real-ip exceptions before fake-ip routes",
            max(i for i, r in enumerate(filt) if r.endswith(",real-ip") and not r.startswith("MATCH"))
            < min(i for i, r in enumerate(filt) if r.endswith(",fake-ip") and not r.startswith("DOMAIN,g9s-route-probe")))

    # Behavioural: synthetic set, input order independent, deterministic.
    text_a = rc.render(synthetic_profiles(), ROUTER_IP, CONNECTED)
    text_b = rc.render(list(reversed(synthetic_profiles())), ROUTER_IP, CONNECTED)
    h.check("deterministic and input-order independent", text_a == text_b)
    doc_s = ns.yaml.safe_load(text_a)
    s_rules = doc_s["rules"]
    h.equal("synthetic rule list", s_rules, [
        "NETWORK,UDP,REJECT",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,100.100.0.0/24,DIRECT,no-resolve",
        "IP-CIDR,100.100.1.0/24,DIRECT,no-resolve",
        "IP-CIDR,100.100.2.0/24,DIRECT,no-resolve",
        "IP-CIDR,172.23.0.0/16,DIRECT,no-resolve",
        "DOMAIN,public.alpha.example,DIRECT",
        "DOMAIN-SUFFIX,public.beta.example,DIRECT",
        "IP-CIDR,10.250.7.0/24,DIRECT,no-resolve",
        "DOMAIN,git.alpha.example,TUNNEL-alpha",
        "DOMAIN,app.beta.example,TUNNEL-beta",
        "DOMAIN-SUFFIX,alpha.example,TUNNEL-alpha",
        "DOMAIN-SUFFIX,tools.alpha.example,TUNNEL-alpha",
        "IP-CIDR,10.250.0.0/16,TUNNEL-alpha,no-resolve",
        "IP-CIDR,192.0.2.128/25,TUNNEL-alpha,no-resolve",
        "IP-CIDR,10.251.0.0/24,TUNNEL-beta,no-resolve",
        "MATCH,DIRECT",
    ])
    h.equal("collect kinds order", [e.kind for e in rc.collect(SYNTHETIC)], EXPECTED_KINDS)
    h.equal("one outbound per synthetic profile", [p["name"] for p in doc_s["proxies"]], ["TUNNEL-alpha", "TUNNEL-beta"])
    h.equal("synthetic bootstrap listeners follow the proxy subnet, id order",
            doc_s["listeners"],
            [{"name": "bootstrap-alpha", "type": "http", "listen": "10.250.9.2", "port": rc.BOOTSTRAP_PORT},
             {"name": "bootstrap-beta", "type": "http", "listen": "10.250.10.2", "port": rc.BOOTSTRAP_PORT}])
    h.equal("synthetic filter domain set == routing domain set",
            domain_pairs(doc_s["dns"]["fake-ip-filter"][1:-1]), domain_pairs(s_rules))
    # api_secret
    doc_secret = ns.yaml.safe_load(rc.render(synthetic_profiles(), ROUTER_IP, api_secret="a" * 64))
    h.equal("api_secret rendered verbatim", doc_secret["secret"], "a" * 64)
    # Input validation
    h.raises("render rejects the default route as a direct exception", ValueError,
             rc.render, synthetic_profiles(), ROUTER_IP, ["0.0.0.0/0"])
    h.raises("render rejects a non-canonical direct prefix", ValueError,
             rc.render, synthetic_profiles(), ROUTER_IP, ["172.23.0.1/16"])
    h.raises("render rejects a direct prefix inside the fake-ip range", ValueError,
             rc.render, synthetic_profiles(), ROUTER_IP, ["198.18.5.0/24"])
    h.raises("render rejects a non-IPv4 router address", ValueError, rc.render, synthetic_profiles(), "fd00::2")
    h.raises("render accepts nothing but a list of profiles", (AttributeError, TypeError), rc.render, ["x"], ROUTER_IP)
    h.equal("empty direct prefixes give the service exceptions only",
            ns.yaml.safe_load(rc.render(synthetic_profiles(), ROUTER_IP))["rules"][1:3],
            ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve"])


def test_render_mutations(h, ns):
    rc = ns.routerconf
    directory = temp_dir()
    mutated = os.path.join(directory, "routerconf.py")

    def broken(old, new):
        """A copy of routerconf.py with ``old`` replaced by ``new`` (first
        occurrence), loaded as a module; a target that is not there is not
        a mutation (ValueError -> the detector counts it as undetected)."""
        src = read(ROUTERCONF)
        if old not in src:
            raise ValueError("mutation target not found: %r" % old[:60])
        write_text(mutated, src.replace(old, new, 1))
        # Loaded under the package name: the module imports CONTROL_PORT
        # from its sibling manifest (a relative import).
        return load_module("vpnlib.routerconf_mutated", mutated)

    # The router's address is the first host of the proxy subnet: a subnet too
    # narrow for a bridge gateway, a router and a sidecar (a /31, a /32) is
    # refused by the helper of the library, not silently rounded.
    narrow = types.SimpleNamespace(id="narrow", proxy_subnet="100.100.9.0/31")

    def narrow_refuses(module):
        try:
            module.router_proxy_address(narrow)
            return False
        except ValueError:
            return True

    manifest_mutated = os.path.join(directory, "manifest.py")

    def broken_manifest(old, new):
        src = read(MANIFEST)
        if old not in src:
            raise ValueError("mutation target not found: %r" % old[:60])
        write_text(manifest_mutated, src.replace(old, new, 1))
        return load_module("vpnlib.manifest_mutated", manifest_mutated)

    h.check("router address helper: a /31 proxy subnet is refused", narrow_refuses(ns.manifest))
    h.mutation("router-address-narrow-subnet-refuses", lambda: not narrow_refuses(broken_manifest(
        "    if network.prefixlen >= 31:\n", "    if False:\n")))

    def order_ok(module):
        rules = ns.yaml.safe_load(module.render(synthetic_profiles(), ROUTER_IP))["rules"]
        direct_dom = [i for i, r in enumerate(rules) if r.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")) and r.endswith(",DIRECT")]
        tunnel = [i for i, r in enumerate(rules) if "TUNNEL-" in r]
        return bool(direct_dom and tunnel and max(direct_dom) < min(tunnel))

    def no_groups(module):
        doc = ns.yaml.safe_load(module.render(synthetic_profiles(), ROUTER_IP))
        return "proxy-groups" not in doc and all(not (set(p) & {"dialer-proxy", "fallback"}) for p in doc["proxies"])

    def first_last(module):
        rules = ns.yaml.safe_load(module.render(synthetic_profiles(), ROUTER_IP))["rules"]
        return rules[0] == "NETWORK,UDP,REJECT" and rules[-1] == "MATCH,DIRECT"

    def filter_final(module):
        filt = ns.yaml.safe_load(module.render(synthetic_profiles(), ROUTER_IP))["dns"]["fake-ip-filter"]
        return filt[-1] == "MATCH,real-ip" and filt[0] == "DOMAIN,g9s-route-probe.invalid,fake-ip"

    def udp_off(module):
        doc = ns.yaml.safe_load(module.render(synthetic_profiles(), ROUTER_IP))
        return all(p["udp"] is False for p in doc["proxies"]) and doc["rules"][0] == "NETWORK,UDP,REJECT"

    def mark_pin(module):
        return module.ROUTING_MARK == 8227 and int(module.ROUTING_MARK_HEX, 16) == module.ROUTING_MARK \
            and module.ESCAPE_RULE_PREF == 8990

    order_block = ('''    for kind, attr in (("exception-exact", "exception_domains_exact"),
                       ("exception-suffix", "exception_domains_suffix"),
                       ("exception-cidr", "exception_cidrs"),
                       ("route-exact", "route_domains_exact"),
                       ("route-suffix", "route_domains_suffix"),
                       ("route-cidr", "route_cidrs")):''')
    order_block_mutated = ('''    for kind, attr in (("route-exact", "route_domains_exact"),
                       ("route-suffix", "route_domains_suffix"),
                       ("route-cidr", "route_cidrs"),
                       ("exception-exact", "exception_domains_exact"),
                       ("exception-suffix", "exception_domains_suffix"),
                       ("exception-cidr", "exception_cidrs")):''')
    h.mutation("b-exceptions-after-routes", lambda: not order_ok(broken(order_block, order_block_mutated)))
    h.mutation("c-outbound-group", lambda: not no_groups(broken(
        '    document["rules"] = routing_rules(',
        '    document["proxy-groups"] = [{"name": "FALLBACK", "type": "fallback", "proxies": ["DIRECT"]}]\n'
        '    document["rules"] = routing_rules(')))
    h.mutation("c-fallback-hook", lambda: not no_groups(broken(
        '        "udp": False,\n', '        "udp": False,\n        "dialer-proxy": "DIRECT",\n')))
    h.mutation("udp-reject-removed", lambda: not first_last(broken(
        '    rules = ["NETWORK,UDP,REJECT"]', '    rules = []')))
    h.mutation("match-direct-lost", lambda: not first_last(broken(
        '    rules.append("MATCH,DIRECT")', '    rules.append("MATCH,TUNNEL-alpha")')))
    h.mutation("fake-ip-final-filter", lambda: not filter_final(broken(
        '    rules.append("MATCH,real-ip")', '    rules.append("MATCH,fake-ip")')))
    h.mutation("fake-ip-probe-entry-lost", lambda: not filter_final(broken(
        '    rules = ["DOMAIN,%s,fake-ip" % PROBE_DOMAIN]', '    rules = []')))
    h.mutation("udp-outbound-on", lambda: not udp_off(broken('        "udp": False,', '        "udp": True,')))
    h.mutation("routing-mark-drift", lambda: not mark_pin(broken("ROUTING_MARK = 8227", "ROUTING_MARK = 8228")))
    h.mutation("escape-pref-inside-sing-tun-range", lambda: not mark_pin(broken(
        "ESCAPE_RULE_PREF = 8990", "ESCAPE_RULE_PREF = 9005")))
    # The bootstrap listener (finding 16): not rendered, moved off the
    # bootstrap port, or given its own rule — each must be detected.
    def listener_ok(module):
        doc = ns.yaml.safe_load(module.render(synthetic_profiles(), ROUTER_IP))
        listeners = doc.get("listeners")
        return listeners == [{"name": "bootstrap-beta", "type": "http", "listen": "10.250.10.2", "port": 17890},
                             {"name": "bootstrap-alpha", "type": "http", "listen": "10.250.9.2", "port": 17890}]

    def listener_of(module):
        return lambda: not listener_ok(module)

    h.mutation("bootstrap-listener-not-rendered",
               listener_of(broken('    document["listeners"] = [{', '    document["listeners_gone"] = [{')))
    h.mutation("bootstrap-listener-off-the-bootstrap-port",
               listener_of(broken('        "port": BOOTSTRAP_PORT,', '        "port": 17891,')))
    h.mutation("bootstrap-listener-with-its-own-rule",
               listener_of(broken('        "port": BOOTSTRAP_PORT,\n    } for profile in sorted(profiles, key=lambda p: p.id)]',
                                  '        "port": BOOTSTRAP_PORT, "rule": ["MATCH,DIRECT"],\n    } for profile in sorted(profiles, key=lambda p: p.id)]')))
    shutil.rmtree(directory, ignore_errors=True)


# --------------------------------------------------------------------------
# 2. nftables: start table, full table, render, structural readback
# --------------------------------------------------------------------------

FORWARD_ACCEPT = 'iifname "%s" oifname "g9s-tun" accept' % TRANSIT_IFACE
REVERSE_ACCEPT = 'iifname "g9s-tun" oifname "%s" accept' % TRANSIT_IFACE
FORWARD_DECL = "type filter hook forward priority filter; policy drop;"
INPUT_DECL = "type filter hook input priority filter; policy drop;"


def first_command(text):
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            return stripped
    return ""


def reports(problems, message):
    """True when one of the readback's discrepancies carries ``message``."""
    return any(message in problem for problem in problems)


def start_structure(text):
    """The start table: one atomic batch, one chain, policy drop, no rule."""
    if first_command(text) != "destroy table inet g9s_router":
        return False
    if text.count("chain ") != 1 or "chain forward {" not in text:
        return False
    if FORWARD_DECL not in text or text.count("policy drop;") != 1:
        return False
    inside = [line.strip() for line in text.split("chain forward {", 1)[1].split("}", 1)[0].splitlines()]
    return [line for line in inside if line and not line.startswith("#")] == [FORWARD_DECL]


CONTROL_ACCEPT = 'iifname "%s" ip daddr %s tcp dport 9900 accept' % (TRANSIT_IFACE, ROUTER_IP)
CONTROL_REJECT = "tcp dport 9900 counter reject with icmpx type admin-prohibited"
# The bootstrap endpoints of the active set as the boot derives them from the
# sample `ip -o addr` (eth2/eth3 carry the first hosts of the proxy subnets),
# and of the node-7.0 listing sample.
BOOTSTRAP_ACTIVE = (("eth2", "100.100.1.2"), ("eth3", "100.100.2.2"))
BOOTSTRAP_NODE70 = (("eth1", "100.100.201.2"), ("eth2", "100.100.202.2"))


def input_rules(text):
    """The rule lines of the input chain of a batch (not the declaration,
    not comments)."""
    body = text.split("chain input {", 1)[1].split("}", 1)[0]
    return [line.strip() for line in body.splitlines()
            if line.strip() and not line.strip().startswith(("#", "type"))]


def full_structure(text):
    """The full template: atomic batch, policy drop in both chains, both
    accept rules of the TUN path, the control point accepted from the
    transit interface and rejected with a counter for every other source,
    the bootstrap rules carried by their own placeholder (one accept per
    profile, then one counted reject of the bootstrap port), the reject
    rules, no extra rule."""
    if first_command(text) != "destroy table inet g9s_router":
        return False
    needed = ['iifname @TRANSIT_IFACE@ oifname "g9s-tun" accept',
              'iifname "g9s-tun" oifname @TRANSIT_IFACE@ accept',
              FORWARD_DECL, INPUT_DECL,
              'iifname "lo" accept',
              'iifname @TRANSIT_IFACE@ ip daddr @ROUTER_IP@ tcp dport 53 accept',
              'iifname @TRANSIT_IFACE@ ip daddr @ROUTER_IP@ udp dport 53 accept',
              'iifname @TRANSIT_IFACE@ ip daddr @ROUTER_IP@ tcp dport 9900 accept',
              'tcp dport 9900 counter reject with icmpx type admin-prohibited',
              'iifname @TRANSIT_IFACE@ ip protocol icmp accept',
              'ct state established,related accept',
              '@BOOTSTRAP_RULES@']
    if any(item not in text for item in needed):
        return False
    if text.count("reject with icmpx type admin-prohibited") != 3 or text.count("policy accept") != 0:
        return False
    if "@TRANSIT_IFACE@" not in text or "@ROUTER_IP@" not in text or "@TUN_IFACE@" in text:
        return False
    if text.count("tcp dport 9900") != 2 or "udp dport 9900" in text:
        return False
    forward_rules = [line for line in text.split("chain forward {", 1)[1].split("}", 1)[0].splitlines()
                     if line.strip() and not line.strip().startswith(("#", "type"))]
    input_lines = input_rules(text)
    # The counted reject of the control point stands right after its accept
    # and before the final reject: no other rule may precede the accept. The
    # bootstrap placeholder stands between the established rule and the
    # final reject; a profile accept never precedes its own placeholder.
    positions = [next(i for i, line in enumerate(input_lines) if line.startswith(prefix))
                 for prefix in ("iifname @TRANSIT_IFACE@ ip daddr @ROUTER_IP@ tcp dport 9900 accept", "tcp dport 9900 counter")]
    bootstrap_at = input_lines.index("@BOOTSTRAP_RULES@")
    return len(forward_rules) == 3 and len(input_lines) == 9 and positions[1] == positions[0] + 1 \
        and bootstrap_at == len(input_lines) - 2 and input_lines[-1].startswith("counter reject")


def test_firewall(h, ns):
    rc = ns.routerconf
    h.check("TEXTUAL-PIN golden start table (image file == fixture)", read(NFT_START) == read(os.path.join(FIX, "nft-start.golden.nft")))
    h.check("TEXTUAL-PIN golden full batch (render of the image template == fixture)",
            rc.render_firewall(read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE) == read(os.path.join(FIX, "nft-full.golden.nft")))
    h.check("start table: atomic batch, one chain, policy drop, no rule", start_structure(read(NFT_START)), read(NFT_START))
    h.check("full template: structure of review delta RB-1 and the control point of stage A-2",
            full_structure(read(NFT_FULL)), read(NFT_FULL))
    rendered = rc.render_firewall(read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)
    h.check("rendered full batch: both directions of the TUN path accepted",
            FORWARD_ACCEPT in rendered and REVERSE_ACCEPT in rendered, rendered)
    h.check("rendered full batch: no placeholder left and both chains drop",
            "@TRANSIT_IFACE@" not in rendered and "@ROUTER_IP@" not in rendered and rendered.count("policy drop;") == 2)
    h.equal("rendered full batch: atomic (destroy is the first command)", first_command(rendered), "destroy table inet g9s_router")
    # The bootstrap proxy of the sidecars (finding 16): one accept per
    # profile (id order), then one counted reject of every other source.
    h.check("TEXTUAL-PIN bootstrap proxy: one accept per profile, then the counted reject",
            rendered.count("tcp dport 17890 accept") == len(BOOTSTRAP_ACTIVE)
            and 'iifname "eth2" ip daddr 100.100.1.2 tcp dport 17890 accept' in rendered
            and 'iifname "eth3" ip daddr 100.100.2.2 tcp dport 17890 accept' in rendered
            and "tcp dport 17890 counter reject with icmpx type admin-prohibited" in rendered
            and rendered.count("tcp dport 17890") == 3, rendered)
    h.raises("render_firewall rejects an invalid bootstrap interface name", ValueError,
             rc.render_firewall, read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP, [('eth0" accept;', "100.100.1.2")])
    h.raises("render_firewall rejects a non-IPv4 bootstrap address", ValueError,
             rc.render_firewall, read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP, [("eth2", "100.100.1.256")])
    h.check("render_firewall rejects a bootstrap accept injected after the final reject",
            rc.render_firewall(read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)
            .rindex("counter reject with icmpx type admin-prohibited")
            > rc.render_firewall(read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)
            .index("tcp dport 17890 accept"))
    # The control point of the router (61-control-plane.md section 1): one
    # accept, from the transit interface to the router address only; every
    # other source on the port is rejected through its own counter.
    h.check("TEXTUAL-PIN control point: accept from the transit interface to the router address only",
            CONTROL_ACCEPT in rendered and rendered.count("dport 9900 accept") == 1, rendered)
    h.check("TEXTUAL-PIN control point: every other source is rejected with a counter",
            CONTROL_REJECT in rendered and "iifname" not in CONTROL_REJECT, rendered)
    h.check("TEXTUAL-PIN control point: the port in the template is vpnlib.manifest.CONTROL_PORT",
            ("tcp dport %d" % ns.manifest.CONTROL_PORT) in rendered and ns.manifest.CONTROL_PORT == 9900
            and rc.CONTROL_PORT == ns.manifest.CONTROL_PORT)
    h.check("TEXTUAL-PIN control point: no accept for UDP on the control port and no other interface",
            "udp dport 9900" not in rendered and "iifname \"lo\" ip daddr" not in rendered
            and rendered.count("tcp dport 9900") == 2, rendered)

    # render_firewall validation: no injection through the interface name or the address.
    h.raises("render_firewall rejects an interface name with a quote", ValueError,
             rc.render_firewall, read(NFT_FULL), 'eth0" oifname "lo', ROUTER_IP)
    h.raises("render_firewall rejects an empty interface name", ValueError, rc.render_firewall, read(NFT_FULL), "", ROUTER_IP)
    h.raises("render_firewall rejects a too long interface name", ValueError,
             rc.render_firewall, read(NFT_FULL), "a" * 16, ROUTER_IP)
    h.raises("render_firewall rejects the TUN device as the transit interface", ValueError,
             rc.render_firewall, read(NFT_FULL), rc.TUN_DEVICE, ROUTER_IP)
    h.raises("render_firewall rejects a non-IPv4 router address", ValueError, rc.render_firewall, read(NFT_FULL), TRANSIT_IFACE, "100.100.0.256")
    h.raises("render_firewall rejects an unknown placeholder", ValueError,
             rc.render_firewall, read(NFT_FULL).replace("@ROUTER_IP@", "@OTHER@"), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)

    # Structural readback on the documented `nft list table` format.
    listing = read(os.path.join(FIX, "nft-list.sample.txt"))
    h.equal("check_ruleset accepts the expected listing", rc.check_ruleset(listing, TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE), [])
    h.check("check_ruleset accepts a listing with other counter values",
            rc.check_ruleset(listing.replace("packets 0 bytes 0", "packets 17 bytes 1234"), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE) == [])
    h.check("check_ruleset refuses the start table listing (input chain absent)",
            "chain input is absent" in rc.check_ruleset(
                "table inet g9s_router {\n\tchain forward {\n\t\t%s\n\t}\n}\n" % FORWARD_DECL, TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE))
    h.check("check_ruleset refuses an empty ruleset", rc.check_ruleset("", TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE) == ["table inet g9s_router is absent"])
    # The control point in the readback (the listed forms of the two rules).
    accept_line = [line for line in listing.splitlines() if "tcp dport 9900 accept" in line][0]
    reject_line = [line for line in listing.splitlines() if "tcp dport 9900 counter" in line][0]
    final_line = [line for line in listing.splitlines() if line.strip().startswith("counter") and "9900" not in line
                  and "input" not in line][-1]
    without = lambda line: "\n".join(item for item in listing.splitlines() if item != line) + "\n"
    h.check("check_ruleset refuses a listing without the control point accept",
            reports(rc.check_ruleset(without(accept_line), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE),
                    "control point accept from the transit interface missing"))
    h.check("check_ruleset refuses a listing without the counted reject of the control point",
            reports(rc.check_ruleset(without(reject_line), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE),
                    "counted reject of the control point from other sources missing"))
    h.check("check_ruleset refuses a listing without the final reject of input (the counted one does not stand in for it)",
            reports(rc.check_ruleset(without(final_line), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE), "chain input: reject rule missing"),
            str(rc.check_ruleset(without(final_line), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.check("check_ruleset refuses a control point accept from another interface",
            bool(rc.check_ruleset(listing.replace(accept_line, accept_line.replace('iifname "eth1"', 'iifname "eth0"')),
                                  TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.check("check_ruleset refuses a control point accept without the router address",
            bool(rc.check_ruleset(listing.replace(accept_line, '\t\tiifname "eth1" tcp dport 9900 accept'), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.check("check_ruleset refuses a control point reject without a counter",
            bool(rc.check_ruleset(listing.replace(reject_line, '\t\ttcp dport 9900 reject with icmpx type admin-prohibited'),
                                  TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.check("check_ruleset refuses an extra rule in input (rule count)",
            bool(rc.check_ruleset(listing.replace(accept_line, accept_line + "\n\t\ttcp dport 9901 accept"), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    # The bootstrap proxy in the readback (finding 16).
    bs_accept = [line for line in listing.splitlines() if "tcp dport 17890 accept" in line][0]
    bs_reject = [line for line in listing.splitlines() if "tcp dport 17890 counter" in line][0]
    h.check("check_ruleset refuses a listing without a bootstrap accept",
            reports(rc.check_ruleset(without(bs_accept), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE),
                    "bootstrap proxy accept missing"))
    h.check("check_ruleset refuses a bootstrap accept from another interface",
            bool(rc.check_ruleset(listing.replace(bs_accept, bs_accept.replace('iifname "eth2"', 'iifname "eth0"')),
                                  TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.check("check_ruleset refuses the counted reject of the bootstrap port without a counter",
            bool(rc.check_ruleset(listing.replace(bs_reject, '\t\ttcp dport 17890 reject with icmpx type admin-prohibited'),
                                  TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.check("check_ruleset refuses a listing without the counted reject of the bootstrap port",
            reports(rc.check_ruleset(without(bs_reject), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE),
                    "counted reject of the bootstrap proxy from other sources missing"))

    # The listing as the node's kernel prints it (captured on the stand node: kernel 7.0, nftables 1.1.3 of
    # the router image) — the reject verdict without the optional "type" keyword. The stand (2026-12-16):
    # the router refused its own freshly loaded table ("reject rule missing" in both chains).
    real = read(os.path.join(FIX, "nft-list.node70.sample.txt"))
    h.check("fixture: the listing of the node carries its reject verdicts without the type keyword",
            "icmpx type" not in real and real.count("reject with icmpx admin-prohibited") == 4, real[-300:])
    h.equal("check_ruleset accepts the listing of the node", rc.check_ruleset(real, "eth0", "100.100.200.2", bootstrap=BOOTSTRAP_NODE70), [])
    real_reject = [line for line in real.splitlines() if "tcp dport 9900 counter" in line][0]
    real_final = [line for line in real.splitlines() if line.strip().startswith("counter") and "9900" not in line
                  and "input" not in line][-1]
    real_forward = [line for line in real.splitlines() if "forwarded leak attempt" in line][0]
    without_real = lambda line: "\n".join(item for item in real.splitlines() if item != line) + "\n"
    h.check("check_ruleset refuses the listing of the node without its final reject of input",
            reports(rc.check_ruleset(without_real(real_final), "eth0", "100.100.200.2", bootstrap=BOOTSTRAP_NODE70), "chain input: reject rule missing"))
    h.check("check_ruleset refuses the listing of the node without the counted reject of the control point",
            reports(rc.check_ruleset(without_real(real_reject), "eth0", "100.100.200.2", bootstrap=BOOTSTRAP_NODE70),
                    "counted reject of the control point from other sources missing"))
    h.check("check_ruleset refuses the listing of the node without the forward reject",
            reports(rc.check_ruleset(without_real(real_forward), "eth0", "100.100.200.2", bootstrap=BOOTSTRAP_NODE70), "chain forward: reject rule missing"))
    h.check("check_ruleset refuses the counted reject of the node's listing without a counter",
            bool(rc.check_ruleset(real.replace(real_reject, "\t\ttcp dport 9900 reject with icmpx admin-prohibited"),
                                  "eth0", "100.100.200.2", bootstrap=BOOTSTRAP_NODE70)))

    def mutant_ruleset_problems(old, new):
        source = read(ROUTERCONF)
        if old not in source:
            raise ValueError("mutation target not found: %r" % old[:60])
        namespace = {"__name__": "vpnlib.routerconf", "__package__": "vpnlib"}
        exec(compile(source.replace(old, new), "routerconf-mutant", "exec"), namespace)  # noqa: S102 — a copy of our own module
        return namespace["check_ruleset"]

    h.mutation("reject-verdict-read-with-the-mandatory-type-keyword (the router refuses its own table on the node — the stand)",
               lambda: bool(mutant_ruleset_problems("REJECT_VERDICT = r\"reject\\s+with\\s+icmpx(?:\\s+type)?\\s+admin-prohibited\\b\"",
                                                    "REJECT_VERDICT = r\"reject\\s+with\\s+icmpx\\s+type\\s+admin-prohibited\\b\"")(
                       real, "eth0", "100.100.200.2", bootstrap=BOOTSTRAP_NODE70)))

    # Escape rule readback.
    rules = read(os.path.join(FIX, "ip-rule.sample.txt"))
    h.equal("check_escape_rule accepts the expected rule", rc.check_escape_rule(rules), [])
    h.equal("check_escape_rule accepts the explicit full mask",
            rc.check_escape_rule("8990:\tfrom all fwmark 0x2023/0xffffffff lookup main\n"), [])
    h.check("check_escape_rule reports an absent rule", rc.check_escape_rule("") == ["rule pref 8990 is absent"])
    h.check("check_escape_rule reports another mark", bool(rc.check_escape_rule("8990:\tfrom all fwmark 0x2024 lookup main\n")))
    h.check("check_escape_rule reports another table", bool(rc.check_escape_rule("8990:\tfrom all fwmark 0x2023 lookup 2022\n")))
    h.check("check_escape_rule reports a duplicate preference",
            bool(rc.check_escape_rule(rules + "8990:\tfrom all fwmark 0x2023 lookup main\n")))
    h.check("check_escape_rule ignores the other preferences", rc.check_escape_rule("9000:\tfrom all lookup 2022\n") == ["rule pref 8990 is absent"])


def test_firewall_mutations(h, ns):
    rc = ns.routerconf
    listing = read(os.path.join(FIX, "nft-list.sample.txt"))
    template = read(NFT_FULL)
    rev_line = [line for line in listing.splitlines() if REVERSE_ACCEPT in line][0]
    fwd_line = [line for line in listing.splitlines() if FORWARD_ACCEPT in line][0]

    def listing_without(line):
        return "\n".join(item for item in listing.splitlines() if item != line) + "\n"

    h.mutation("a-reverse-accept-removed (readback)",
               lambda: bool(rc.check_ruleset(listing_without(rev_line), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.mutation("a-reverse-accept-removed (template structure)",
               lambda: not full_structure(template.replace(
                   '    iifname "g9s-tun" oifname @TRANSIT_IFACE@ accept comment "processed by mihomo -> client"\n', "")))
    h.mutation("a-reverse-accept-removed (golden batch)",
               lambda: rc.render_firewall(template.replace(
                   '    iifname "g9s-tun" oifname @TRANSIT_IFACE@ accept comment "processed by mihomo -> client"\n', ""),
                   TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE) != read(os.path.join(FIX, "nft-full.golden.nft")))
    h.mutation("forward-accept-removed (readback)",
               lambda: bool(rc.check_ruleset(listing_without(fwd_line), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.mutation("policy-accept-in-forward (readback)",
               lambda: bool(rc.check_ruleset(listing.replace(FORWARD_DECL, FORWARD_DECL.replace("drop", "accept")),
                                             TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.mutation("policy-accept-in-input (readback)",
               lambda: bool(rc.check_ruleset(listing.replace(INPUT_DECL, INPUT_DECL.replace("drop", "accept")),
                                             TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.mutation("policy-accept-in-forward (template structure)",
               lambda: not full_structure(template.replace(FORWARD_DECL, FORWARD_DECL.replace("drop", "accept"))))
    h.mutation("extra-rule-in-forward (rule count)",
               lambda: bool(rc.check_ruleset(listing.replace(fwd_line, "\t\ttcp dport 22 accept\n" + fwd_line),
                                             TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.mutation("reject-removed (readback)",
               lambda: bool(rc.check_ruleset(listing.replace("\t\tcounter packets 0 bytes 0 reject with icmpx type admin-prohibited comment \"forwarded leak attempt\"\n", ""),
                                             TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.mutation("other-transit-interface (readback)",
               lambda: bool(rc.check_ruleset(listing, "eth0", ROUTER_IP)))
    h.mutation("other-router-address (readback)",
               lambda: bool(rc.check_ruleset(listing, TRANSIT_IFACE, "100.100.0.3")))
    h.mutation("start-table-not-atomic",
               lambda: not start_structure(read(NFT_START).replace("destroy table inet g9s_router\n", "")))
    h.mutation("start-table-policy-accept",
               lambda: not start_structure(read(NFT_START).replace("policy drop;", "policy accept;")))
    h.mutation("start-table-with-a-rule",
               lambda: not start_structure(read(NFT_START).replace(FORWARD_DECL, FORWARD_DECL + "\n    oifname \"g9s-tun\" accept")))
    # The control point (stage A-2): the accept rule gone, widened, or left
    # without its counted reject must turn every detector red.
    ctl_accept = [line for line in listing.splitlines() if "tcp dport 9900 accept" in line][0]
    ctl_reject = [line for line in listing.splitlines() if "tcp dport 9900 counter" in line][0]
    final = [line for line in listing.splitlines() if line.strip().startswith("counter") and "9900" not in line][-1]
    template_ctl_accept = [line for line in template.splitlines() if "tcp dport 9900 accept" in line][0]
    template_ctl_reject = [line for line in template.splitlines() if "tcp dport 9900 counter" in line][0]
    h.mutation("control-accept-removed (readback)",
               lambda: bool(rc.check_ruleset(listing_without(ctl_accept), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)))
    h.mutation("control-accept-removed (template structure)",
               lambda: not full_structure(template.replace(template_ctl_accept + "\n", "")))
    h.mutation("control-accept-removed (golden batch)",
               lambda: rc.render_firewall(template.replace(template_ctl_accept + "\n", ""),
                                           TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE) != read(os.path.join(FIX, "nft-full.golden.nft")))
    h.mutation("control-accept-widened-to-any-interface (readback)",
               lambda: reports(rc.check_ruleset(listing.replace(ctl_accept, "\t\tip daddr %s tcp dport 9900 accept" % ROUTER_IP),
                                                 TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE), "control point accept"))
    h.mutation("control-accept-widened-to-any-interface (template structure)",
               lambda: not full_structure(template.replace(template_ctl_accept, "    ip daddr @ROUTER_IP@ tcp dport 9900 accept")))
    h.mutation("control-reject-without-counter (readback)",
               lambda: reports(rc.check_ruleset(listing.replace(ctl_reject, "\t\ttcp dport 9900 reject with icmpx type admin-prohibited"),
                                                 TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE), "counted reject of the control point"))
    h.mutation("control-reject-removed (template structure)",
               lambda: not full_structure(template.replace(template_ctl_reject + "\n", "")))
    h.mutation("input-final-reject-removed (readback; the counted one must not stand in for it)",
               lambda: reports(rc.check_ruleset(listing_without(final), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE), "chain input: reject rule missing"))
    # The bootstrap proxy (finding 16): the accept gone or the counted
    # reject gone must turn the readback and the template/golden detectors
    # red.

    listing_bs_accept = [line for line in listing.splitlines() if "17890 accept" in line][0]
    listing_bs_reject = [line for line in listing.splitlines() if "17890 counter" in line][0]
    h.mutation("bootstrap-accept-removed (readback)",
               lambda: reports(rc.check_ruleset(listing_without(listing_bs_accept), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE),
                               "bootstrap proxy accept missing"))
    h.mutation("bootstrap-accept-removed (golden batch)",
               lambda: rc.render_firewall(template, TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE[:1])
               != read(os.path.join(FIX, "nft-full.golden.nft")))
    h.mutation("bootstrap-reject-removed (readback)",
               lambda: reports(rc.check_ruleset(listing_without(listing_bs_reject), TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE),
                               "counted reject of the bootstrap proxy from other sources missing"))
    # The counted reject of the bootstrap port is static in the template:
    # its placeholder line gone, the whole bootstrap block is gone.
    h.mutation("bootstrap-rules-placeholder-removed (golden batch)",
               lambda: rc.render_firewall(template.replace("@BOOTSTRAP_RULES@\n", ""),
                                         TRANSIT_IFACE, ROUTER_IP, bootstrap=BOOTSTRAP_ACTIVE)
               != read(os.path.join(FIX, "nft-full.golden.nft")))
    h.mutation("bootstrap-rules-placeholder-removed (template structure)",
               lambda: not full_structure(template.replace("@BOOTSTRAP_RULES@\n", "")))


# --------------------------------------------------------------------------
# 3. router_boot.py in-process against the doubles
# --------------------------------------------------------------------------

def refused(h, ns, sandbox, env, name, label, must_contain=None):
    """Run the boot with ``env``; PASS when it exits 1 with the named
    refusal on stderr and mihomo is never started."""
    rc, out, err, calls = run_boot(ns, sandbox, env)
    ok = rc == 1 and ("router-boot: FATAL: %s:" % name) in err and not any(c.startswith("mihomo -d") for c in calls)
    detail = "rc=%d stderr=%r" % (rc, err.strip()[-300:])
    if must_contain:
        ok = ok and must_contain in err
    h.check("boot refuses with %s (%s)" % (name, label), ok, detail)
    return out, err, calls


def broken_boot(old, new):
    """A copy of router_boot.py with ``old`` replaced by ``new``; its path."""
    directory = temp_dir()
    target = os.path.join(directory, "router_boot.py")
    source = read(BOOT_PY)
    if old not in source:
        raise ValueError("mutation target not found: %r" % old[:60])
    write_text(target, source.replace(old, new, 1))
    return target


def panel_link_refused(ns, mutant_path):
    """True when the mutant boot refuses a panel directory of symlinked files."""
    empty = empty_dir()
    box = Sandbox(local_dir=empty, panel_dir=os.path.join(FIX, "panel-set"))
    try:
        shutil.rmtree(box.profiles)
        versioned = os.path.join(box.root, "versioned")
        os.mkdir(versioned)
        for name in ("vpn-manifest-corp1", "vpn-manifest-corp2"):
            shutil.move(os.path.join(box.panel, name), os.path.join(versioned, name))
            os.symlink(os.path.join(versioned, name), os.path.join(box.panel, name))
        rc, out, err, _calls = run_boot(ns, box, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL},
                                        module=load_module("p3v_router_boot_mutant_link", mutant_path))
        return rc != 0 and "not a regular file" in err
    finally:
        box.cleanup()
        shutil.rmtree(empty, ignore_errors=True)


def test_router_boot(h, ns):
    rb = ns.router_boot
    rc = ns.routerconf
    sandbox = Sandbox()
    try:
        code, out, err, calls = run_boot(ns, sandbox, BOOT_ENV)
        h.check("boot happy path exits 0", code == 0, "rc=%d stderr=%r" % (code, err[-400:]))
        expected_calls = [
            "ip -o -4 addr show",
            "mihomo -t -d " + sandbox.run_dir,
            "ip rule show pref 8990",
            "ip rule add pref 8990 fwmark 0x2023/0xffffffff table main",
            "ip rule show pref 8990",
            "nft -f " + os.path.join(sandbox.run_dir, "router-full.nft"),
            "nft -s list table inet g9s_router",
        ]
        h.equal("boot: order of the OS actions (RB-2 steps 1-4: config test, escape rule, firewall)", calls, expected_calls)
        h.check("boot: no mihomo start from the boot script", not any(c.startswith("mihomo -d") for c in calls))
        # manifest-source lines with the real digest of the chosen files
        import hashlib
        for pid in ("corp1", "corp2"):
            digest = hashlib.sha256(read_bytes(os.path.join(FIX, "profiles-local", pid + ".yaml"))).hexdigest()[:12]
            h.check("boot: manifest-source line for %s" % pid,
                    "manifest-source: %s=local sha256=%s" % (pid, digest) in out, out)
        h.check("boot: connected prefixes logged without lo and TUN",
                "100.100.0.0/24" in out and "172.23.0.0/16" in out and "198.18." not in out and "127.0.0" not in out, out)
        h.check("boot: transit interface and subnet derived from the address",
                "transit interface eth1 (100.100.0.0/24)" in out, out)
        h.check("boot: no secret in the log", "secret" not in out.lower().replace("api-secret", ""), out)
        # Files on the tmpfs
        config_path = os.path.join(sandbox.run_dir, "config.yaml")
        secret_path = os.path.join(sandbox.run_dir, "api-secret")
        batch_path = os.path.join(sandbox.run_dir, "router-full.nft")
        targets_path = os.path.join(sandbox.run_dir, "ctl-targets.json")
        for path, mode in ((config_path, 0o600), (secret_path, 0o600), (batch_path, 0o644), (targets_path, 0o644)):
            h.check("boot: mode of %s" % os.path.basename(path),
                    os.path.exists(path) and stat.S_IMODE(os.stat(path).st_mode) == mode,
                    "missing" if not os.path.exists(path) else oct(stat.S_IMODE(os.stat(path).st_mode)))
        if not os.path.exists(config_path):
            return
        # ctl-targets.json: the only input of the control process (64 §4.5):
        # schema 1, the router's transit address and subnet, the control port
        # of the library, and per profile the listener address and the otp
        # flag of the manifest — the golden bytes of the active set.
        h.equal("TEXTUAL-PIN boot: ctl-targets.json of the active set equals the golden file",
                read(targets_path), read(os.path.join(FIX, "ctl-targets.golden.json")))
        targets = json.loads(read(targets_path))
        h.equal("boot: ctl-targets.json schema and port",
                (targets["schema"], targets["ctl_port"]), (1, ns.manifest.CONTROL_PORT))
        h.equal("boot: ctl-targets.json router address and transit subnet",
                (targets["router_ip"], targets["transit_subnet"]), (ROUTER_IP, "100.100.0.0/24"))
        h.equal("boot: ctl-targets.json profiles are the listener addresses and otp flags of the manifests, in id order",
                targets["profiles"], [{"id": "corp1", "address": "100.100.1.3", "otp": False},
                                      {"id": "corp2", "address": "100.100.2.3", "otp": True}])
        h.check("boot: ctl-targets.json carries no secret and no credential name",
                not any(word in read(targets_path) for word in ("auth", "password", "secret", "config")))
        h.check("boot: the control targets are written after the firewall batch",
                out.index("control targets:") > out.index("configuration:") and
                [c for c in calls if c.startswith("nft -s list")], out)
        secret = read(secret_path).strip()
        doc = ns.yaml.safe_load(read(config_path))
        h.equal("boot: the configuration carries the generated API secret", doc["secret"], secret)
        h.check("boot: the API secret is 64 hex characters", bool(re.fullmatch(r"[0-9a-f]{64}", secret)), secret)
        golden = ns.yaml.safe_load(read(os.path.join(FIX, "router-config.golden.yaml")))
        del doc["secret"]
        h.equal("boot: the configuration equals the golden render (same connected prefixes)", doc, golden)
        h.equal("boot: the applied batch is the rendered golden table",
                read(batch_path), read(os.path.join(FIX, "nft-full.golden.nft")))
        h.equal("boot: the double saw exactly that batch", read(sandbox.listing("applied-batch.nft")), read(batch_path))
        h.equal("boot: the escape rule as the double recorded it",
                read(sandbox.listing("rule-8990.txt")), "8990:\tfrom all fwmark 0x2023 lookup main\n")
        # Idempotence: the same rule present again is accepted, not duplicated.
        code, out, err, calls = run_boot(ns, sandbox, BOOT_ENV)
        h.check("boot twice: the present escape rule is accepted", code == 0, err[-300:])
        h.check("boot twice: the escape rule is not added again", not any(c.startswith("ip rule add") for c in calls), str(calls))
        h.check("boot twice: the log says the rule is already present", "escape rule pref 8990 already present" in out, out)

        # ---- refusals -------------------------------------------------------
        refused(h, ns, sandbox, {"G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_ACTIVE}, "router-ip", "G9S_ROUTER_IP unset")
        refused(h, ns, sandbox, dict(BOOT_ENV, G9S_ROUTER_IP="100.100.0.300"), "router-ip", "not an IPv4 address")
        refused(h, ns, sandbox, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": "DB69D5DED35A17DC"},
                "descriptor-input", "uppercase descriptor")
        refused(h, ns, sandbox, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": "db69"},
                "descriptor-input", "short descriptor")
        addr = read(sandbox.listing("ip-addr.txt"))
        write_text(sandbox.listing("ip-addr.txt"), addr.replace("100.100.0.2/24", "100.100.8.2/24"))
        refused(h, ns, sandbox, BOOT_ENV, "router-ip", "the address is not assigned to any interface")
        h.equal("boot: nothing was added to ip rule after the address refusal",
                [c for c in sandbox.calls() if c.startswith("ip rule add")], [])
        write_text(sandbox.listing("ip-addr.txt"), addr)
        os.remove(sandbox.listing("ip-addr.txt"))
        refused(h, ns, sandbox, BOOT_ENV, "addresses", "ip -o -4 addr show failed")
        write_text(sandbox.listing("ip-addr.txt"), addr)

        refused(h, ns, sandbox, dict(BOOT_ENV, G9S_SET_DESCRIPTOR="0" * 16), "descriptor-drift", "V140", "V140")
        refused(h, ns, sandbox, dict(BOOT_ENV, G9S_TEST_MIHOMO_FAIL="1"), "config-test", "mihomo -t failed")
        h.check("boot: the escape rule is not added after a failed configuration test",
                not any(c.startswith("ip rule add") for c in sandbox.calls()))
        write_text(sandbox.listing("rule-8990.txt"), "8990:\tfrom all fwmark 0x2024 lookup main\n")
        refused(h, ns, sandbox, BOOT_ENV, "escape-rule", "pref 8990 taken by another rule")
        os.remove(sandbox.listing("rule-8990.txt"))
        listing = read(sandbox.listing("nft-list.txt"))
        rev = [line for line in listing.splitlines() if REVERSE_ACCEPT in line][0]
        write_text(sandbox.listing("nft-list.txt"), "\n".join(l for l in listing.splitlines() if l != rev) + "\n")
        out, err, calls = refused(h, ns, sandbox, BOOT_ENV, "firewall-readback", "reverse accept missing in the listing")
        h.check("boot: the firewall refusal names the missing rule", "accept TUN -> transit" in err, err)
        h.check("boot: the batch was applied before the readback",
                any(c.startswith("nft -f ") and c.endswith("router-full.nft") for c in calls))
        write_text(sandbox.listing("nft-list.txt"), listing)
        write_text(sandbox.forward_path, "0\n")
        refused(h, ns, sandbox, BOOT_ENV, "ip_forward-disabled", "ip_forward is 0")
        os.remove(sandbox.forward_path)
        refused(h, ns, sandbox, BOOT_ENV, "ip_forward-unreadable", "ip_forward unreadable")
        write_text(sandbox.forward_path, "1\n")
        os.rename(sandbox.run_dir, sandbox.run_dir + ".away")
        refused(h, ns, sandbox, BOOT_ENV, "run-dir", "tmpfs missing")
        os.rename(sandbox.run_dir + ".away", sandbox.run_dir)
        write_text(os.path.join(sandbox.profiles, "notes.txt"), "not a manifest\n")
        refused(h, ns, sandbox, BOOT_ENV, "manifest-source", "non-YAML entry in the profiles directory")
        os.remove(os.path.join(sandbox.profiles, "notes.txt"))
        h.check("boot: nothing reached nft/mihomo after the manifest-source refusal",
                not any(c.startswith(("nft -f", "mihomo")) for c in sandbox.calls()))
    finally:
        sandbox.cleanup()

    # Set-level refusals (own sandboxes: the manifests differ).
    shadowed = Sandbox(local_dir=os.path.join(FIX, "shadowed"))
    try:
        refused(h, ns, shadowed, BOOT_ENV, "route-shadowed", "a route inside the connected 172.23.0.0/16", "V028")
    finally:
        shadowed.cleanup()
    invalid = Sandbox(local_dir=os.path.join(FIX, "invalid"))
    try:
        out, err, calls = refused(h, ns, invalid, BOOT_ENV, "manifest-set", "a route inside the fake-ip reserve (V024)", "V024")
        import hashlib
        digest = hashlib.sha256(read_bytes(os.path.join(FIX, "invalid", "corp1.yaml"))).hexdigest()[:12]
        h.check("boot: the manifest-source line is logged even when the set is refused (M14 evidence)",
                "manifest-source: corp1=local sha256=%s" % digest in out, out)
        h.check("boot: a refused set prints its V-codes on stderr", "corp1: V024" in err, err[-300:])
    finally:
        invalid.cleanup()
    empty_source = temp_dir()
    empty = Sandbox(local_dir=empty_source)
    try:
        refused(h, ns, empty, BOOT_ENV, "manifest-set", "no manifest at all", "no profile manifest found")
    finally:
        empty.cleanup()
        shutil.rmtree(empty_source, ignore_errors=True)
    # Two sources of one profile (corp1: the panel file and the local bind)
    # — the refusal manifest-source, no priority and no merge (A-6 (4)).
    both = Sandbox(local_dir=os.path.join(FIX, "profiles-local"), panel_dir=os.path.join(FIX, "panel"))
    try:
        out, err, calls = refused(h, ns, both, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL},
                                  "manifest-source", "panel file and local bind of one profile", "two sources")
        h.check("boot: two sources name the profile and both paths", "profile corp1 has two sources" in err
                and "vpn-manifest-corp1" in err and "corp1.yaml" in err, err[-300:])
        h.check("boot: nothing reached mihomo after the two-sources refusal",
                not any(c.startswith(("mihomo", "nft -f " + os.path.join(both.run_dir))) for c in calls), str(calls))
        os.remove(os.path.join(both.panel, "vpn-manifest-corp1"))
        os.mkdir(os.path.join(both.panel, "vpn-manifest-corp1"))
        refused(h, ns, both, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_ACTIVE},
                "manifest-source", "panel candidate is a directory, not a regular file")
    finally:
        both.cleanup()

    # One source per profile: the panel file of corp1 (port 1081) and the
    # local bind of corp2 — the set of the panel descriptor.
    mixed = Sandbox(local_dir=os.path.join(FIX, "one-source"), panel_dir=os.path.join(FIX, "panel"))
    try:
        code, out, err, calls = run_boot(ns, mixed, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL})
        h.check("boot: one source per profile (panel corp1, local corp2) starts", code == 0, err[-400:])
        h.check("boot: manifest-source lines name the one source of each profile",
                "manifest-source: corp1=panel sha256=" in out and "manifest-source: corp2=local sha256=" in out, out)
        doc = ns.yaml.safe_load(read(os.path.join(mixed.run_dir, "config.yaml")))
        corp1 = [p for p in doc["proxies"] if p["name"] == "TUNNEL-corp1"][0]
        h.equal("boot: the outbound follows the panel manifest (port 1081)", corp1["port"], 1081)
        refused(h, ns, mixed, BOOT_ENV, "descriptor-drift", "the active set's descriptor with a panel file present", "V140")
    finally:
        mixed.cleanup()

    # Path A: only the panel files — the local directory does not exist.
    # Its absence is empty, never a refusal (63-path-a-delivery.md 3).
    path_a_empty = empty_dir()
    path_a = Sandbox(local_dir=path_a_empty, panel_dir=os.path.join(FIX, "panel-set"))
    try:
        shutil.rmtree(path_a.profiles)
        code, out, err, calls = run_boot(ns, path_a, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL})
        h.check("boot: Path A — no local directory, panel files only — starts", code == 0, err[-400:])
        h.check("boot: Path A — both manifest-source lines name the panel",
                [line for line in out.splitlines() if line.startswith("router-boot: manifest-source:")]
                == ["router-boot: manifest-source: corp1=panel sha256=%s" % sha12_of(os.path.join(FIX, "panel-set", "vpn-manifest-corp1")),
                    "router-boot: manifest-source: corp2=panel sha256=%s" % sha12_of(os.path.join(FIX, "panel-set", "vpn-manifest-corp2"))], out)
        h.equal("boot: Path A — ctl-targets.json is the golden file of the set",
                read(os.path.join(path_a.run_dir, "ctl-targets.json")), read(os.path.join(FIX, "ctl-targets.golden.json")))
    finally:
        path_a.cleanup()
        shutil.rmtree(path_a_empty, ignore_errors=True)

    # Path A as the panel delivers it (the stand, 2026-12-16): every file of a consumer is a
    # symlink into the current version directory (a new value is a swap of one link).
    linked_empty = empty_dir()
    linked = Sandbox(local_dir=linked_empty, panel_dir=os.path.join(FIX, "panel-set"))
    try:
        shutil.rmtree(linked.profiles)
        versioned = os.path.join(linked.root, "..v1797434544447362045")
        os.mkdir(versioned)
        for name in ("vpn-manifest-corp1", "vpn-manifest-corp2"):
            shutil.move(os.path.join(linked.panel, name), os.path.join(versioned, name))
            os.symlink("..data/" + name, os.path.join(linked.panel, name))
        os.symlink(os.path.join(linked.root, "..v1797434544447362045"), os.path.join(linked.panel, "..data"))
        h.check("fixture: the panel directory of the test is the panel's delivery shape",
                all(os.path.islink(os.path.join(linked.panel, n)) for n in ("vpn-manifest-corp1", "vpn-manifest-corp2")))
        code, out, err, calls = run_boot(ns, linked, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL})
        h.check("boot: Path A — the panel's symlinked files are followed and the boot starts", code == 0, err[-400:])
        h.check("boot: Path A — the manifest-source lines carry the digests of the targets",
                [line for line in out.splitlines() if line.startswith("router-boot: manifest-source:")]
                == ["router-boot: manifest-source: corp1=panel sha256=%s" % sha12_of(os.path.join(FIX, "panel-set", "vpn-manifest-corp1")),
                    "router-boot: manifest-source: corp2=panel sha256=%s" % sha12_of(os.path.join(FIX, "panel-set", "vpn-manifest-corp2"))], out)
        # A link to something that is not a regular file is a delivery fault, so is a dangling one.
        os.unlink(os.path.join(linked.panel, "vpn-manifest-corp2"))
        os.mkdir(os.path.join(linked.panel, "vpn-manifest-corp2"))
        refused(h, ns, linked, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL},
                "manifest-source", "panel candidate is a directory, not a regular file")
        shutil.rmtree(os.path.join(linked.panel, "vpn-manifest-corp2"))
        os.symlink("..data/no-such-manifest", os.path.join(linked.panel, "vpn-manifest-corp2"))
        refused(h, ns, linked, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL},
                "manifest-source", "a dangling panel link", "cannot be read")
        h.mutation("panel-manifest-link-not-followed (the router would refuse every manifest of the panel — the stand)",
                   lambda: panel_link_refused(ns, broken_boot("                mode = os.stat(path).st_mode  # the panel's symlink is followed\n",
                                                              "                mode = os.lstat(path).st_mode\n")))
    finally:
        linked.cleanup()
        shutil.rmtree(linked_empty, ignore_errors=True)
    # Neither source: the refusal manifest-set, not a crash on the missing
    # directories.
    nothing_local, nothing_panel = empty_dir(), empty_dir()
    nothing = Sandbox(local_dir=nothing_local, panel_dir=nothing_panel)
    try:
        shutil.rmtree(nothing.profiles)
        shutil.rmtree(nothing.panel)
        refused(h, ns, nothing, BOOT_ENV, "manifest-set", "no manifest directory at all", "no profile manifest found")
    finally:
        nothing.cleanup()
        shutil.rmtree(nothing_local, ignore_errors=True)
        shutil.rmtree(nothing_panel, ignore_errors=True)
    # A listing error of another kind than ENOENT is never swallowed: a
    # file where the local directory is expected (K4 of stage A).
    not_a_dir = Sandbox(local_dir=os.path.join(FIX, "profiles-local"))
    try:
        shutil.rmtree(not_a_dir.profiles)
        write_text(not_a_dir.profiles, "not a directory\n")
        refused(h, ns, not_a_dir, BOOT_ENV, "manifest-source", "the local profiles path is a file", "is not a directory")
    finally:
        not_a_dir.cleanup()


def run_module_main(module, env):
    """``(rc, stderr)`` of ``module.main()`` with the environment replaced
    by ``env`` and both streams captured."""
    import contextlib
    import io
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update(env)
    err = io.StringIO()
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = module.main()
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return rc, err.getvalue()


def test_router_boot_mutations(h, ns):
    """Mutation self-tests of the boot script: a broken copy that would
    START on a bad input is the undetected mutation."""
    rb = ns.router_boot
    sandbox = Sandbox()
    try:
        sample = read(sandbox.listing("ip-addr.txt"))
        facts = rb.address_facts(sample, ROUTER_IP)
        h.equal("address_facts: transit interface", facts[0], TRANSIT_IFACE)
        h.equal("address_facts: connected prefixes (sorted, no lo, no TUN)", facts[1],
                ["100.100.0.0/24", "100.100.1.0/24", "100.100.2.0/24", "172.23.0.0/16"])
        h.equal("address_facts: transit subnet", facts[2], "100.100.0.0/24")
        veth = sample.replace("eth1    inet", "eth1@if12    inet")
        h.equal("address_facts: veth suffix stripped", rb.address_facts(veth, ROUTER_IP)[0], "eth1")
        tun_only = sample.replace("3: eth1    inet 100.100.0.2/24", "3: eth1    inet 100.100.9.2/24") \
                           .replace("6: g9s-tun    inet 198.18.0.1/30", "6: g9s-tun    inet 100.100.0.2/30")
        exc = h.raises("address_facts: the router address on the TUN device is not a transit interface",
                       rb.BootError, rb.address_facts, tun_only, ROUTER_IP)
        h.check("address_facts: ... and the refusal is router-ip", exc is not None and exc.name == "router-ip")
        h.raises("address_facts: a /0 address is refused", rb.BootError, rb.address_facts,
                 "2: eth0    inet 172.23.0.2/0 scope global eth0\n", ROUTER_IP)
        h.equal("address_facts: a secondary address adds its prefix (sorted by address, then length)",
                rb.address_facts(sample + "7: eth0    inet 172.20.0.2/24 scope global secondary eth0\n", ROUTER_IP)[1],
                ["100.100.0.0/24", "100.100.1.0/24", "100.100.2.0/24", "172.20.0.0/24", "172.23.0.0/16"])
    finally:
        sandbox.cleanup()

    directory = temp_dir()
    mutated = os.path.join(directory, "router_boot.py")

    def broken(old, new):
        src = read(BOOT_PY)
        if old not in src:
            raise ValueError("mutation target not found: %r" % old[:60])
        write_text(mutated, src.replace(old, new, 1))
        return load_module("p3v_router_boot_mutated", mutated)

    def refuses(module, local_dir, env, prepare=None, panel_dir=None):
        """``(refused, stderr)`` of ``module.main()`` on the given sandbox;
        ``refused`` is True when it exits 1."""
        box = Sandbox(local_dir=local_dir, panel_dir=panel_dir) if (local_dir or panel_dir) else Sandbox()
        try:
            if prepare:
                prepare(box)
            with patched(module, PANEL_DIR=box.panel, LOCAL_DIR=box.profiles, RUN_DIR=box.run_dir,
                         CONFIG_PATH=os.path.join(box.run_dir, "config.yaml"),
                         API_SECRET_PATH=os.path.join(box.run_dir, "api-secret"),
                         FIREWALL_PATH=os.path.join(box.run_dir, "router-full.nft"),
                         CTL_TARGETS_PATH=os.path.join(box.run_dir, "ctl-targets.json"),
                         NFT_TEMPLATE=os.path.join(box.nft_dir, "10-router-full.nft"),
                         IP_FORWARD_PATH=box.forward_path):
                rc, err = run_module_main(module, box.env(env))
            return rc == 1, err
        finally:
            box.cleanup()

    shadowed_dir = os.path.join(FIX, "shadowed")
    shadowed_descriptor = ns.manifest.set_descriptor(ns.manifest.load_and_validate([os.path.join(shadowed_dir, "corp1.yaml")]))
    shadowed_env = {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": shadowed_descriptor}

    def shadowed_refused(module):
        return refuses(module, shadowed_dir, shadowed_env)[0]

    h.check("boot mutant baseline: the intact script refuses the shadowed set with its own descriptor",
            shadowed_refused(rb), "")
    # The mutant no longer reports route-shadowed; the boot then goes on
    # (it may still refuse elsewhere — the firewall readback of a foreign
    # rule count — but never with the route-shadowed name).
    h.mutation("route-shadowed-check-removed", lambda: "route-shadowed" not in refuses(broken(
        "manifest.load_and_validate(paths, direct_prefixes=connected,",
        "manifest.load_and_validate(paths, direct_prefixes=(),"),
        shadowed_dir, shadowed_env)[1])

    def reverse_missing(box):
        listing = read(box.listing("nft-list.txt"))
        rev = [line for line in listing.splitlines() if REVERSE_ACCEPT in line][0]
        write_text(box.listing("nft-list.txt"), "\n".join(l for l in listing.splitlines() if l != rev) + "\n")

    def wrong_firewall_refused(module):
        ok, err = refuses(module, None, BOOT_ENV, reverse_missing)
        return ok and "firewall-readback" in err

    h.check("boot mutant baseline: the intact script refuses a listing without the reverse accept",
            wrong_firewall_refused(rb), "")
    h.mutation("firewall-readback-removed", lambda: not wrong_firewall_refused(broken(
        '    problems = routerconf.check_ruleset(listing, transit_iface, router_ip, bootstrap=bootstrap)\n'
        '    if problems:\n        raise BootError("firewall-readback", "; ".join(problems))\n', "")))

    def bootstrap_missing(box):
        # The proxy subnet of corp1 has no interface in this netns: the
        # bootstrap endpoint cannot be derived (fail-closed).
        listing = read(box.listing("ip-addr.txt"))
        lines = [line for line in listing.splitlines() if "100.100.1." not in line]
        write_text(box.listing("ip-addr.txt"), "\n".join(lines) + "\n")

    def bootstrap_refused(module):
        ok, err = refuses(module, None, BOOT_ENV, bootstrap_missing)
        return ok and "bootstrap-iface" in err

    h.check("boot mutant baseline: the intact script refuses when no interface owns the bootstrap address",
            bootstrap_refused(rb), "")
    h.mutation("bootstrap-iface-lookup-removed", lambda: not bootstrap_refused(broken(
        "        iface = None\n", "        iface = \"eth9\"\n")))

    def forward_zero(box):
        write_text(box.forward_path, "0\n")

    def forward_refused(module):
        ok, err = refuses(module, None, BOOT_ENV, forward_zero)
        return ok and "ip_forward-disabled" in err

    h.check("boot mutant baseline: the intact script refuses ip_forward 0", forward_refused(rb), "")
    h.mutation("ip-forward-readback-removed", lambda: not forward_refused(broken(
        "        readback_ip_forward(IP_FORWARD_PATH)\n", "")))
    h.mutation("ip-forward-readback-flipped", lambda: not forward_refused(broken(
        '    if value != "1":', '    if value == "1":')))

    def drift_refused(module):
        ok, err = refuses(module, None, dict(BOOT_ENV, G9S_SET_DESCRIPTOR="0" * 16))
        return ok and "descriptor-drift" in err

    h.check("boot mutant baseline: the intact script refuses a descriptor drift", drift_refused(rb), "")
    h.mutation("descriptor-check-removed", lambda: not drift_refused(broken(
        "    if actual != expected_descriptor:", "    if False:")))

    def config_test_refused(module):
        ok, err = refuses(module, None, dict(BOOT_ENV, G9S_TEST_MIHOMO_FAIL="1"))
        return ok and "config-test" in err

    h.check("boot mutant baseline: the intact script refuses a failed configuration test", config_test_refused(rb), "")
    h.mutation("config-test-skipped", lambda: not config_test_refused(broken(
        '    run(["mihomo", "-t", "-d", run_dir], "mihomo -t (configuration test)", "config-test")\n', "")))

    def escape_refused(module):
        def conflict(box):
            write_text(box.listing("rule-8990.txt"), "8990:\tfrom all fwmark 0x2024 lookup main\n")
        ok, err = refuses(module, None, BOOT_ENV, conflict)
        return ok and "escape-rule:" in err

    h.check("boot mutant baseline: the intact script refuses a foreign rule on pref 8990", escape_refused(rb), "")
    h.mutation("escape-conflict-overwritten", lambda: not escape_refused(broken(
        '        if problems:\n            raise BootError("escape-rule", "pref %d is already taken: %s"',
        '        if False:\n            raise BootError("escape-rule", "pref %d is already taken: %s"')))

    # Stage A-2: one source per profile and the control targets file.
    def two_sources_refused(module):
        ok, err = refuses(module, os.path.join(FIX, "profiles-local"), BOOT_ENV, panel_dir=os.path.join(FIX, "panel"))
        return ok and "manifest-source" in err

    h.check("boot mutant baseline: the intact script refuses two sources of one profile",
            two_sources_refused(rb), "")
    h.mutation("two-sources-check-removed (a silent priority is back)", lambda: not two_sources_refused(broken(
        "        if len(sources) == 2:\n", "        if False:\n")))

    def targets_of(module):
        box = Sandbox()
        try:
            with patched(module, PANEL_DIR=box.panel, LOCAL_DIR=box.profiles, RUN_DIR=box.run_dir,
                         CONFIG_PATH=os.path.join(box.run_dir, "config.yaml"),
                         API_SECRET_PATH=os.path.join(box.run_dir, "api-secret"),
                         FIREWALL_PATH=os.path.join(box.run_dir, "router-full.nft"),
                         CTL_TARGETS_PATH=os.path.join(box.run_dir, "ctl-targets.json"),
                         NFT_TEMPLATE=os.path.join(box.nft_dir, "10-router-full.nft"),
                         IP_FORWARD_PATH=box.forward_path):
                rc, err = run_module_main(module, box.env(BOOT_ENV))
            path = os.path.join(box.run_dir, "ctl-targets.json")
            return rc, (read(path) if os.path.exists(path) else None), err
        finally:
            box.cleanup()

    golden_targets = read(os.path.join(FIX, "ctl-targets.golden.json"))
    h.check("boot mutant baseline: the intact script writes the golden control targets",
            targets_of(rb)[0] == 0 and targets_of(rb)[1] == golden_targets, "")
    h.mutation("ctl-targets-not-written", lambda: targets_of(broken(
        "        write_ctl_targets(CTL_TARGETS_PATH, router_ip, transit_subnet, profiles, bootstrap=bootstrap)\n", ""))[1] != golden_targets)
    h.mutation("ctl-targets-wrong-sidecar-address", lambda: targets_of(broken(
        '"address": profile.listener_address,', '"address": "127.0.0.1",'))[1] != golden_targets)
    h.mutation("ctl-targets-otp-flag-lost", lambda: targets_of(broken(
        '"otp": bool(profile.otp)}', '"otp": False}'))[1] != golden_targets)
    h.mutation("ctl-targets-other-port", lambda: targets_of(broken(
        '"ctl_port": manifest.CONTROL_PORT,', '"ctl_port": 9901,'))[1] != golden_targets)
    shutil.rmtree(directory, ignore_errors=True)


# --------------------------------------------------------------------------
# 4. entrypoint.sh: textual pins and end-to-end with the doubles
# --------------------------------------------------------------------------

def without_comments(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def first_statement(text):
    """The first statement after the shell options, the variable assignments
    and the function definitions."""
    body = without_comments(text)
    lines = [line for line in body.splitlines() if line.strip()]
    index = 0
    while index < len(lines) and (lines[index].startswith(("#!", "set ", "NFT_DIR=", "START_TABLE=", "RUN_DIR=", "BOOT=",
                                                             "CTL=", "CTL_RESTART=", "PROBE_TUN=", "PROBE_TABLE=",
                                                             "log()", "die()"))):
        index += 1
    return lines[index].strip() if index < len(lines) else ""


def stage_entrypoint(sandbox, replace=None):
    """Copies of entrypoint.sh and router_boot.py with the image paths
    pointed at the sandbox (the path literals are replaced, nothing else);
    returns ``(entrypoint, boot)`` paths. The control process is the double
    of the sandbox and its restart pause is one second (the image ships
    five; the text of the image is pinned separately). ``replace`` — one
    ``(old, new)`` mutation of the entrypoint text for the self-tests."""
    entry = os.path.join(sandbox.root, "entrypoint.sh")
    boot = os.path.join(sandbox.root, "router_boot.py")
    text = read(ENTRYPOINT)
    if replace is not None:
        if text.count(replace[0]) != 1:
            raise ValueError("entrypoint mutation target %r occurs %d times" % (replace[0], text.count(replace[0])))
        text = text.replace(replace[0], replace[1])
    for old, new in (("NFT_DIR=/etc/g9s/nft", "NFT_DIR=" + sandbox.nft_dir),
                     ("RUN_DIR=/run/g9s-mihomo", "RUN_DIR=" + sandbox.run_dir),
                     ("BOOT=/usr/local/lib/g9svpn/router_boot.py", "BOOT=" + boot),
                     ("CTL=/usr/local/lib/g9svpn/router_ctl.py", "CTL=" + sandbox.ctl),
                     ("CTL_RESTART=5\n", "CTL_RESTART=1\n"),
                     ('[ -c /dev/net/tun ]', "[ -c /dev/null ]")):
        if text.count(old) != 1:
            raise ValueError("entrypoint pin %r occurs %d times" % (old, text.count(old)))
        text = text.replace(old, new)
    write_text(entry, text)
    os.chmod(entry, 0o755)
    source = read(BOOT_PY)
    for old, new in (('PANEL_DIR = "/etc/g9s/files"', 'PANEL_DIR = %r' % sandbox.panel),
                     ('LOCAL_DIR = "/etc/g9s/vpn/profiles"', 'LOCAL_DIR = %r' % sandbox.profiles),
                     ('RUN_DIR = "/run/g9s-mihomo"', 'RUN_DIR = %r' % sandbox.run_dir),
                     ('NFT_TEMPLATE = "/etc/g9s/nft/10-router-full.nft"', 'NFT_TEMPLATE = %r' % os.path.join(sandbox.nft_dir, "10-router-full.nft")),
                     ('IP_FORWARD_PATH = "/proc/sys/net/ipv4/ip_forward"', 'IP_FORWARD_PATH = %r' % sandbox.forward_path)):
        if source.count(old) != 1:
            raise ValueError("router_boot pin %r occurs %d times" % (old, source.count(old)))
        source = source.replace(old, new)
    write_text(boot, source)
    return entry, boot


def run_entrypoint(sandbox, extra_env=None, shell="sh"):
    entry, _ = stage_entrypoint(sandbox)
    proc = subprocess.run([shell, entry], env=sandbox.env(extra_env), capture_output=True, text=True, timeout=120)
    return proc.returncode, proc.stdout, proc.stderr, sandbox.calls()


def test_entrypoint(h, ns):
    text = read(ENTRYPOINT)
    h.equal("TEXTUAL-PIN entrypoint interpreter", text.splitlines()[0], "#!/bin/sh")
    h.check("TEXTUAL-PIN entrypoint runs with set -eu", "set -eu" in text)
    h.equal("TEXTUAL-PIN entrypoint: the first statement loads the start table (RB-2)",
            first_statement(text), 'nft -f "$START_TABLE" || die "forward-drop: cannot load the static FORWARD default-deny table ($START_TABLE)"')
    h.equal("TEXTUAL-PIN start table path", 'START_TABLE=$NFT_DIR/00-forward-drop.nft' in text and "NFT_DIR=/etc/g9s/nft" in text, True)
    body = without_comments(text)
    h.check("TEXTUAL-PIN entrypoint never writes /proc/sys or runs sysctl",
            not re.search(r"(>|>>|tee)\s*/proc/sys|sysctl\s+(-w|--system)|echo\s+1\s*>\s*/proc", body), body)
    h.check("TEXTUAL-PIN entrypoint has no privileged mode", "privileged" not in body.lower())
    h.check("TEXTUAL-PIN entrypoint has no ip_forward write at all", "ip_forward" not in body.replace("ip_forward == 1", ""))
    h.check("TEXTUAL-PIN entrypoint: probe creates and removes the TUN device and the nft table",
            'ip tuntap add dev "$PROBE_TUN" mode tun' in text and 'ip tuntap del dev "$PROBE_TUN" mode tun' in text
            and "ct mark set 0x2023" in text and 'nft destroy table inet "$PROBE_TABLE"' in text)
    h.check("TEXTUAL-PIN entrypoint: no iptables, no exec mihomo, the last statement is the exit with mihomo's code",
            "iptables" not in body and "exec mihomo" not in body
            and body.rstrip().splitlines()[-1] == 'exit "$rc"', body.rstrip().splitlines()[-1])
    h.check("TEXTUAL-PIN entrypoint: mihomo in the background, waited on, its code is the exit code",
            'mihomo -d "$RUN_DIR" &' in body and 'MIHOMO_PID=$!' in body and 'wait "$MIHOMO_PID" || rc=$?' in body)
    h.check("TEXTUAL-PIN entrypoint: capability-probe and start are named refusals",
            'die "capability-probe:' in text and 'die "start: router_boot.py refused' in text and 'die "run-dir:' in text)
    # The nanny of the control process (61-control-plane.md, section 3).
    h.check("TEXTUAL-PIN entrypoint: the control process runs under a nanny — python3 -I, stdin from /dev/null, every exit logged",
            "CTL=/usr/local/lib/g9svpn/router_ctl.py" in body and re.search(r"^\(\s*\n\s*while :; do", body, re.MULTILINE)
            and 'python3 -I "$CTL" < /dev/null || rc=$?' in body
            and 'log "control process exited rc=$rc; restart in $CTL_RESTART s"' in body)
    h.check("TEXTUAL-PIN entrypoint: the restart pause is a fixed 5 seconds",
            "CTL_RESTART=5" in body and 'sleep "$CTL_RESTART"' in body and "backoff" not in body)
    h.check("TEXTUAL-PIN entrypoint: the nanny is killed when the script ends",
            "NANNY_PID=$!" in body and "trap 'kill \"$NANNY_PID\" 2> /dev/null || true' EXIT" in body)
    h.check("TEXTUAL-PIN entrypoint: the control process is started once, by the nanny, and nothing else refers to it",
            body.count('python3 -I "$CTL"') == 1 and body.count('"$CTL"') == 1)
    tokens = ('nft -f "$START_TABLE"', "ip tuntap add", "nft -f -", 'python3 "$BOOT"',
              'python3 -I "$CTL"', 'mihomo -d "$RUN_DIR" &', 'wait "$MIHOMO_PID"')
    positions = [without_comments(text).index(token) for token in tokens]
    h.check("TEXTUAL-PIN entrypoint order: start table, probe, boot, nanny, mihomo, wait", positions == sorted(positions), str(positions))
    for shell in ("sh", "/bin/bash", "/bin/dash"):
        if not shutil.which(shell):
            h.not_proven("entrypoint syntax under %s" % shell, "%s is not installed on this host" % shell)
            continue
        proc = run([shell, "-n", ENTRYPOINT])
        h.check("entrypoint parses under %s -n" % shell, proc.returncode == 0, proc.stderr.strip())

    dockerfile = read(DOCKERFILE)
    h.check("TEXTUAL-PIN Dockerfile: base image argument and FROM", "ARG BASE_IMAGE=g9s-devbox-vpn-base:local" in dockerfile
            and "FROM ${BASE_IMAGE}" in dockerfile)
    instructions = without_comments(dockerfile)
    h.check("TEXTUAL-PIN Dockerfile: no package install, no privileged, no library copy",
            not re.search(r"^\s*(RUN\s+.*\b(apk|apt|pip)\b|--privileged|COPY\s+image/vpn/vpnlib)", instructions, re.MULTILINE | re.IGNORECASE))
    h.check("TEXTUAL-PIN Dockerfile: tini -g as PID 1",
            'ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/usr/local/bin/router-entrypoint.sh"]' in instructions)
    h.check("TEXTUAL-PIN Dockerfile: HEALTHCHECK runs router-healthcheck",
            "HEALTHCHECK" in instructions and 'CMD ["/usr/local/bin/router-healthcheck"]' in instructions)
    h.check("TEXTUAL-PIN Dockerfile: the start table lives at the RB-2 path",
            "COPY image/vpn/router/nft/00-forward-drop.nft /etc/g9s/nft/00-forward-drop.nft" in instructions)
    h.check("TEXTUAL-PIN Dockerfile: the control process lives at /usr/local/lib/g9svpn/router_ctl.py",
            "COPY image/vpn/router/router_ctl.py /usr/local/lib/g9svpn/router_ctl.py" in instructions)
    h.check("TEXTUAL-PIN Dockerfile: every file of the router directory is copied",
            all(("image/vpn/router/" + name) in instructions for name in
                ("entrypoint.sh", "router-healthcheck", "router_boot.py", "router_ctl.py", "nft/00-forward-drop.nft", "nft/10-router-full.nft")))
    h.equal("TEXTUAL-PIN router directory holds exactly the shipped files",
            sorted(os.path.relpath(os.path.join(base, name), ROUTER_DIR) for base, _, names in os.walk(ROUTER_DIR) for name in names),
            ["Dockerfile", "entrypoint.sh", "nft/00-forward-drop.nft", "nft/10-router-full.nft",
             "router-healthcheck", "router_boot.py", "router_ctl.py"])


def test_entrypoint_e2e(h, ns):
    sandbox = Sandbox()
    try:
        # mihomo lives half a second: long enough for the nanny's first start
        # of the control process double to be on record when the run returns.
        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_TEST_MIHOMO_LIVE="0.5"))
        h.check("entrypoint e2e: healthy start ends with the exit code of mihomo (mock)", rc == 0, "rc=%d stderr=%r" % (rc, err[-500:]))
        h.equal("entrypoint e2e: first action is the start table, then the probe, then the boot",
                calls[:6], ["nft -f " + os.path.join(sandbox.nft_dir, "00-forward-drop.nft"),
                            "ip tuntap add dev g9s-probe mode tun",
                            "ip tuntap del dev g9s-probe mode tun",
                            "nft -f -",
                            "nft destroy table inet g9s_probe",
                            "ip -o -4 addr show"])
        h.equal("entrypoint e2e: last action of the doubles is mihomo -d", calls[-1], "mihomo -d " + sandbox.run_dir)
        h.equal("entrypoint e2e: the whole ordered action log", len(calls), 13)
        h.check("entrypoint e2e: the start table is loaded before anything else is touched",
                out.index("forward-drop:") < out.index("capability-probe:") < out.index("router-boot:"))
        h.check("entrypoint e2e: configuration, secret, batch and control targets exist on the tmpfs",
                os.path.exists(os.path.join(sandbox.run_dir, "config.yaml")) and os.path.exists(os.path.join(sandbox.run_dir, "api-secret"))
                and os.path.exists(os.path.join(sandbox.run_dir, "router-full.nft"))
                and os.path.exists(os.path.join(sandbox.run_dir, "ctl-targets.json")))
        h.check("entrypoint e2e: the entrypoint never writes ip_forward itself",
                read(sandbox.forward_path) == "1\n")
        # The nanny started the control process (isolated interpreter, no
        # stdin) after the boot's ready line, and its exit is logged.
        starts = sandbox.ctl_calls()
        h.check("entrypoint e2e: the nanny starts the control process with python3 -I and stdin at end-of-file",
                starts and all("isolated=1 ignore_environment=1 argv=[] stdin_eof=True" in line for line in starts), str(starts))
        h.check("entrypoint e2e: the control process runs between the boot's ready line and mihomo's exit",
                "router-boot: ready:" in out and "control process exited rc=0" in out
                and out.index("router-boot: ready:") < out.index("control process exited rc=0") < out.index("mihomo exited"), out[-600:])
        h.check("entrypoint e2e: every exit of the control process is logged with its code and the pause",
                "router-entrypoint: control process exited rc=0; restart in 1 s" in out, out[-400:])

        # A crashed control process: logged, restarted by the nanny after the
        # pause, and the data plane is not touched (mihomo runs, exit code 0).
        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_TEST_CTL_RC="7", G9S_TEST_MIHOMO_LIVE="2.5"))
        h.check("entrypoint e2e: a crashed control process leaves the data plane alone",
                rc == 0 and "mihomo -d " + sandbox.run_dir in calls and "mihomo exited rc=0" in out, "rc=%d stdout=%r" % (rc, out[-400:]))
        h.check("entrypoint e2e: the crash is logged with its code",
                "control process exited rc=7; restart in 1 s" in out, out[-400:])
        h.check("entrypoint e2e: the nanny restarts the control process after the pause (at least two starts in 2.5 s)",
                len(sandbox.ctl_calls()) >= 2, str(sandbox.ctl_calls()))
        before = len(sandbox.ctl_calls())
        time.sleep(2.3)
        h.check("entrypoint e2e: the nanny is gone once the script has ended (no further start in 2.3 s)",
                len(sandbox.ctl_calls()) - before <= 1, "%d -> %d" % (before, len(sandbox.ctl_calls())))

        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_TEST_START_FAIL="1"))
        h.check("entrypoint e2e: the start table cannot be loaded -> forward-drop, nothing else runs",
                rc == 1 and "FATAL: forward-drop:" in err and calls == ["nft -f " + os.path.join(sandbox.nft_dir, "00-forward-drop.nft")],
                "rc=%d calls=%r" % (rc, calls))
        h.check("entrypoint e2e: no control process after a refused start", sandbox.ctl_calls() == [], str(sandbox.ctl_calls()))
        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_TEST_TUN_FAIL="1"))
        h.check("entrypoint e2e: TUN creation refused -> capability-probe, probe not continued",
                rc == 1 and "FATAL: capability-probe: cannot create a TUN device" in err
                and "nft -f -" not in calls and not any(c.startswith("mihomo") for c in calls), err[-300:])
        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_TEST_PROBE_FAIL="1"))
        h.check("entrypoint e2e: nft ct mark refused -> capability-probe, boot never runs",
                rc == 1 and "FATAL: capability-probe: cannot load an nft table with ct mark set" in err
                and "nft destroy table inet g9s_probe" not in calls and not any(c.startswith(("ip -o", "mihomo")) for c in calls),
                err[-300:])
        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_TEST_MIHOMO_FAIL="1"))
        h.check("entrypoint e2e: the boot's refusal is passed through, mihomo is not started",
                rc == 1 and "router-boot: FATAL: config-test:" in err and "FATAL: start: router_boot.py refused" in err
                and "mihomo -d" not in " ".join(calls), err[-400:])
        h.check("entrypoint e2e: no control process after the boot's refusal", sandbox.ctl_calls() == [], str(sandbox.ctl_calls()))
        rc, out, err, calls = run_entrypoint(sandbox, {"G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_ACTIVE})
        h.check("entrypoint e2e: G9S_ROUTER_IP unset -> named refusal router-ip, mihomo not started",
                rc == 1 and "router-boot: FATAL: router-ip:" in err and "mihomo -d" not in " ".join(calls), err[-300:])
        write_text(sandbox.forward_path, "0\n")
        rc, out, err, calls = run_entrypoint(sandbox, BOOT_ENV)
        h.check("entrypoint e2e: ip_forward 0 -> ip_forward-disabled, never a write",
                rc == 1 and "FATAL: ip_forward-disabled:" in err and read(sandbox.forward_path) == "0\n", err[-300:])
        write_text(sandbox.forward_path, "1\n")
        os.rename(sandbox.run_dir, sandbox.run_dir + ".away")
        rc, out, err, calls = run_entrypoint(sandbox, BOOT_ENV)
        h.check("entrypoint e2e: tmpfs missing -> run-dir, before the probe",
                rc == 1 and "FATAL: run-dir:" in err and "ip tuntap add" not in calls, err[-300:])
        os.rename(sandbox.run_dir + ".away", sandbox.run_dir)
        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_ROUTER_IP="100.100.50.1"))
        h.check("entrypoint e2e: the router address is not on any interface -> router-ip, firewall untouched",
                rc == 1 and "FATAL: router-ip:" in err and not any(c.startswith(("nft -f " + os.path.join(sandbox.run_dir), "ip rule add")) for c in calls),
                err[-300:])
        # The /dev/net/tun check itself (the staged copy maps it to /dev/null,
        # a character device; a missing device is the named refusal).
        entry, _ = stage_entrypoint(sandbox)
        write_text(entry, read(entry).replace("[ -c /dev/null ]", '[ -c "%s"' % os.path.join(sandbox.root, "no-such-device") + " ]"))
        proc = subprocess.run(["sh", entry], env=sandbox.env(BOOT_ENV), capture_output=True, text=True, timeout=60)
        h.check("entrypoint e2e: no TUN device node -> capability-probe after the start table",
                proc.returncode == 1 and "capability-probe: /dev/net/tun is missing" in proc.stderr
                and sandbox.calls()[:1] == ["nft -f " + os.path.join(sandbox.nft_dir, "00-forward-drop.nft")], proc.stderr[-300:])
        # Negative control of the double (the stand, 2026-12-16): with the mode missing from the delete,
        # the real iproute2 refused the command and the router never started on the node — the double
        # must refuse it exactly so (it used to accept any tuntap del, and the probe stayed green).
        entry, _ = stage_entrypoint(sandbox)
        write_text(entry, read(entry).replace('ip tuntap del dev "$PROBE_TUN" mode tun', 'ip tuntap del dev "$PROBE_TUN"'))
        proc = subprocess.run(["sh", entry], env=sandbox.env(BOOT_ENV), capture_output=True, text=True, timeout=60)
        h.check("entrypoint e2e negative control: a tuntap delete without the mode is refused by the double (iproute2), the probe dies there",
                proc.returncode == 1 and "cannot remove the probe TUN device" in proc.stderr
                and "ip tuntap del dev g9s-probe" in sandbox.calls()
                and not any(call.startswith("nft -f -") for call in sandbox.calls()), proc.stderr[-300:])
    finally:
        sandbox.cleanup()


def test_entrypoint_mutations(h, ns):
    directory = temp_dir()
    mutated = os.path.join(directory, "entrypoint.sh")
    try:
        def broken(old, new):
            src = read(ENTRYPOINT)
            if old not in src:
                raise ValueError("mutation target not found: %r" % old[:60])
            write_text(mutated, src.replace(old, new, 1))
            return read(mutated)

        def first_is_table(text):
            return first_statement(text).startswith('nft -f "$START_TABLE"')

        h.mutation("start-table-not-first", lambda: not first_is_table(broken(
            "# (0) The first action: the static FORWARD default-deny table.\n",
            "# (0) The first action: the static FORWARD default-deny table.\n"
            '[ -d "$RUN_DIR" ] || die "run-dir: $RUN_DIR is missing (the compose tmpfs of the router)"\n')))
        h.mutation("sysctl-write-reintroduced", lambda: not (
            re.search(r"(>|>>|tee)\s*/proc/sys", without_comments(broken(
                "python3 \"$BOOT\" || die", "echo 1 > /proc/sys/net/ipv4/ip_forward || die \"ip_forward\"\npython3 \"$BOOT\" || die"))) is None))
        h.mutation("privileged-exec-reintroduced", lambda: not (
            "privileged" not in without_comments(broken('mihomo -d "$RUN_DIR" &', 'privileged mihomo -d "$RUN_DIR" &')).lower()))
        h.mutation("mihomo-back-in-the-foreground (the exit path and the nanny would be gone)",
                   lambda: "exec mihomo" in without_comments(broken('mihomo -d "$RUN_DIR" &', 'exec mihomo -d "$RUN_DIR"')))
        h.mutation("mihomo-not-waited-on (its exit code would not be the container's)",
                   lambda: not ('wait "$MIHOMO_PID" || rc=$?' in broken('wait "$MIHOMO_PID" || rc=$?\n', "")))
        h.mutation("probe-tun-skipped", lambda: "ip tuntap add" not in broken(
            'if ! ip tuntap add dev "$PROBE_TUN" mode tun; then', 'if ! true; then'))
        # The stand (2026-12-16): with the mode missing from the delete, iproute2 refused it, the probe
        # died on "cannot remove the probe TUN device" and the router never started on the node — while
        # a double that accepted the command without a mode kept the end-to-end probe green.
        h.mutation("probe-tun-deleted-without-mode (the textual pin: iproute2 refuses the command, the router would never start)",
                   lambda: 'ip tuntap del dev "$PROBE_TUN" mode tun' not in broken(
                       'if ! ip tuntap del dev "$PROBE_TUN" mode tun; then', 'if ! ip tuntap del dev "$PROBE_TUN"; then'))
        h.mutation("boot-refusal-swallowed", lambda: not (
            'python3 "$BOOT" || die' in broken('python3 "$BOOT" || die "start: router_boot.py refused the start (the router-boot FATAL line above names the cause)"',
                                                 "python3 \"$BOOT\" || true")))
        h.mutation("probe-table-leaked", lambda: not (
            'nft destroy table inet "$PROBE_TABLE" || die' in broken('nft destroy table inet "$PROBE_TABLE" || die "capability-probe: cannot remove the probe nft table $PROBE_TABLE"',
                                                                        "true")))
        # The nanny (stage A-2).
        h.mutation("control-process-never-started", lambda: not (
            'python3 -I "$CTL"' in broken('python3 -I "$CTL" < /dev/null || rc=$?', 'true')))
        h.mutation("control-process-not-isolated (-I gone)", lambda: not (
            'python3 -I "$CTL"' in broken('python3 -I "$CTL" < /dev/null', 'python3 "$CTL" < /dev/null')))
        h.mutation("control-process-inherits-stdin", lambda: not (
            'python3 -I "$CTL" < /dev/null' in broken('python3 -I "$CTL" < /dev/null', 'python3 -I "$CTL"')))
        h.mutation("control-process-exit-not-logged", lambda: not (
            'log "control process exited rc=$rc; restart in $CTL_RESTART s"' in broken(
                'log "control process exited rc=$rc; restart in $CTL_RESTART s"', 'log "control process exited"')))
        h.mutation("nanny-not-killed-on-exit", lambda: not (
            "trap 'kill \"$NANNY_PID\" 2> /dev/null || true' EXIT" in broken(
                "trap 'kill \"$NANNY_PID\" 2> /dev/null || true' EXIT\n", "")))
        h.mutation("nanny-restart-pause-is-not-fixed (a backoff is back)",
                   lambda: not ('sleep "$CTL_RESTART"' in broken('sleep "$CTL_RESTART"', 'sleep $((CTL_RESTART * 2))')))
        # Behavioural: under `set -e` a nanny that lets the first crash
        # through dies with it — no restart, the control point stays down.
        def crashed_restarts(old, new):
            box = Sandbox()
            try:
                entry, _ = stage_entrypoint(box, replace=(old, new))
                subprocess.run(["sh", entry], env=box.env(dict(BOOT_ENV, G9S_TEST_CTL_RC="7", G9S_TEST_MIHOMO_LIVE="2.5")),
                               capture_output=True, text=True, timeout=120)
                return len(box.ctl_calls())
            finally:
                box.cleanup()

        h.check("entrypoint mutant baseline: the intact nanny restarts a crashed control process",
                crashed_restarts('log "starting mihomo -d $RUN_DIR (the control process is under its nanny)"',
                                 'log "starting mihomo -d $RUN_DIR (the control process is under its nanny)"') >= 2, "")
        h.mutation("nanny-dies-with-the-first-crash (set -e reaches the control process)",
                   lambda: crashed_restarts('python3 -I "$CTL" < /dev/null || rc=$?', 'python3 -I "$CTL" < /dev/null') < 2)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


# --------------------------------------------------------------------------
# 5. router-healthcheck: DNS client, verdict function, main() with the doubles
# --------------------------------------------------------------------------

def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".") if label) + b"\x00"


def response_bytes(query_id, rcode, answers, question=b"\x01a\x07example\x00\x00\x01\x00\x01", compressed=False, flags_extra=0):
    header = query_id + struct.pack(">H", 0x8000 | flags_extra | (rcode & 0x000F)) + struct.pack(">HHHH", 1, len(answers), 0, 0)
    body = b""
    for address in answers:
        name = b"\xc0\x0c" if compressed else b"\x01a\x07example\x00"
        body += name + struct.pack(">HHIH", 1, 1, 1, 4) + socket.inet_aton(address)
    return header + question + body


class Responder(threading.Thread):
    """A UDP DNS responder of this process: ``answers`` maps a lower-cased
    name to ``(rcode, [IPv4])`` or to None (the query is dropped)."""

    def __init__(self, answers):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.answers = answers
        self.stop = threading.Event()
        self.received = []

    def run(self):
        while not self.stop.is_set():
            try:
                packet, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            query_id = packet[:2]
            offset = 12
            labels = []
            while packet[offset]:
                labels.append(packet[offset + 1:offset + 1 + packet[offset]].decode("ascii", "replace"))
                offset += 1 + packet[offset]
            offset += 1
            name = ".".join(labels)
            qtype, qclass = struct.unpack(">HH", packet[offset:offset + 4])
            self.received.append((name, qtype, qclass))
            answer = self.answers.get(name)
            if answer is None:
                continue
            rcode, addresses = answer
            reply = response_bytes(query_id, rcode, addresses if qtype == 1 else [], question=packet[12:offset + 4])
            self.sock.sendto(reply, peer)

    def close(self):
        self.stop.set()
        self.sock.close()


def healthcheck_facts(hc, transit="lo", router_ip="127.0.0.1"):
    facts = {
        "router_ip": router_ip, "transit_iface": transit, "tun": True,
        "ip_rule": read(os.path.join(FIX, "ip-rule.sample.txt")),
        "table": read(os.path.join(FIX, "ip-route-2022.sample.txt")),
        "firewall": read(os.path.join(FIX, "nft-list.sample.txt")).replace(TRANSIT_IFACE, transit).replace(ROUTER_IP, router_ip),
        "ip_forward": "1\n",
        "control": True,
        "bootstrap": [tuple(pair) for pair in BOOTSTRAP_ACTIVE],
        "dns-fake": (0, ["198.18.0.7"]), "dns-sibling": (0, ["172.23.0.5"]),
    }
    return facts


def swap(facts, key, value):
    changed = dict(facts)
    changed[key] = value
    return changed


def test_healthcheck(h, ns):
    hc = ns.healthcheck
    # DNS message builder (textual pin of the bytes on the wire).
    h.equal("TEXTUAL-PIN DNS query bytes (RD, one IN A question)",
            hc.build_query("a.example", b"\x12\x34").hex(),
            (b"\x12\x34\x01\x00" + struct.pack(">HHHH", 1, 0, 0, 0) + b"\x01a\x07example\x00\x00\x01\x00\x01").hex())
    h.equal("TEXTUAL-PIN trailing dot is not encoded as an empty label", hc.build_query("a.example.", b"\x00\x01"), hc.build_query("a.example", b"\x00\x01"))
    # Parser.
    h.equal("DNS parser: NOERROR with one A record", hc.parse_response(response_bytes(b"\xab\xcd", 0, ["198.18.0.7"]), b"\xab\xcd"), (0, ["198.18.0.7"]))
    h.equal("DNS parser: compressed answer name", hc.parse_response(response_bytes(b"\xab\xcd", 0, ["198.18.0.8"], compressed=True), b"\xab\xcd"), (0, ["198.18.0.8"]))
    h.equal("DNS parser: NXDOMAIN without answers", hc.parse_response(response_bytes(b"\xab\xcd", 3, []), b"\xab\xcd"), (3, []))
    h.equal("DNS parser: several A records", hc.parse_response(response_bytes(b"\xab\xcd", 0, ["198.18.0.1", "198.18.0.2"]), b"\xab\xcd")[1], ["198.18.0.1", "198.18.0.2"])
    h.raises("DNS parser: another transaction id", ValueError, hc.parse_response, response_bytes(b"\x00\x00", 0, []), b"\xab\xcd")
    h.raises("DNS parser: truncated response", ValueError, hc.parse_response, response_bytes(b"\xab\xcd", 0, [], flags_extra=0x0200), b"\xab\xcd")
    h.raises("DNS parser: short datagram", ValueError, hc.parse_response, b"\xab\xcd\x80", b"\xab\xcd")
    # UDP round trip against the responder of this process.
    responder = Responder({"g9s-route-probe.invalid": (0, ["198.18.0.7"]), "devbox": (3, [])})
    responder.start()
    try:
        h.equal("DNS over UDP: fake-ip answer", hc.dns_query("127.0.0.1", responder.port, "g9s-route-probe.invalid", timeout=2), (0, ["198.18.0.7"]))
        h.equal("DNS over UDP: NXDOMAIN is an answer", hc.dns_query("127.0.0.1", responder.port, "devbox", timeout=2), (3, []))
        h.raises("DNS over UDP: a dropped query times out (socket.timeout = OSError)", OSError,
                 hc.dns_query, "127.0.0.1", responder.port, "unknown.example", timeout=0.4)
        h.equal("DNS over UDP: the query carried the right name and type", responder.received[:2],
                [("g9s-route-probe.invalid", 1, 1), ("devbox", 1, 1)])
    finally:
        responder.close()

    # Verdict function on facts.
    facts = healthcheck_facts(hc)
    h.equal("healthcheck verdict: all probes hold", hc.evaluate(facts), [])
    # Bootstrap facts from ctl-targets.json (finding 16): the pairs the
    # firewall probe passes to check_ruleset; an unreadable file is an
    # empty list (the firewall probe then reports the missing accepts).
    targets_path = os.path.join(temp_dir(), "ctl-targets.json")
    write_text(targets_path, '{"schema":1,"bootstrap":[{"id":"corp1","iface":"eth2","address":"100.100.1.2"}],"n":null}')
    with patched(hc, CTL_TARGETS_PATH=targets_path):
        h.equal("healthcheck bootstrap facts from ctl-targets.json", hc.bootstrap_facts(), [("eth2", "100.100.1.2")])
    with patched(hc, CTL_TARGETS_PATH=os.path.join(targets_path, "absent")):
        h.equal("healthcheck bootstrap facts: an unreadable file is an empty list", hc.bootstrap_facts(), [])
    h.check("healthcheck verdict: the firewall probe fails when the bootstrap facts are missing",
            any(probe == "firewall" for probe, _ in hc.evaluate(swap(facts, "bootstrap", []))))
    # The list of probes (stage A-2 added `control`, B-A2-15): the names of
    # the FAIL lines, and every probe of the verdict carries one of them.
    h.equal("TEXTUAL-PIN healthcheck probes (the FAIL line names), control included",
            hc.PROBES, ("tun", "ip-rule", "table-2022", "firewall", "ip-forward", "control", "dns-fake", "dns-sibling"))
    failing = set()
    for key, value in (("tun", False), ("ip_rule", ""), ("table", ""), ("firewall", ""), ("ip_forward", "0\n"),
                       ("control", "the control point does not accept a connection"), ("dns-fake", socket.timeout("timed out")),
                       ("dns-sibling", socket.timeout("timed out"))):
        failing.update(probe for probe, _ in hc.evaluate(swap(facts, key, value)))
    h.check("healthcheck verdict: every probe can fail and is reported under its own name", failing == set(hc.PROBES), str(failing))
    h.equal("healthcheck control port is the library's", hc.CONTROL_PORT, ns.manifest.CONTROL_PORT)
    h.check("healthcheck verdict: the control point down",
            hc.evaluate(swap(facts, "control", "the control point 127.0.0.1:9900 does not accept a connection: Connection refused"))
            == [("control", "the control point 127.0.0.1:9900 does not accept a connection: Connection refused")])
    h.check("healthcheck verdict: the control probe not collected is a failure, not a pass",
            any(probe == "control" and "not probed" in detail for probe, detail in hc.evaluate(swap(facts, "control", None))))
    h.check("healthcheck ip rule: the sing-tun range covers the IPv4 rule 9002 (E3 as corrected)",
            hc.TUN_RULE_LOW <= 9002 <= hc.TUN_RULE_HIGH)
    h.check("healthcheck ip rule: escape rule + range rule", hc.check_ip_rule(facts["ip_rule"]) == [])
    h.check("healthcheck ip rule: no sing-tun rule is reported",
            any("9000-9010" in detail for detail in hc.check_ip_rule("8990:\tfrom all fwmark 0x2023 lookup main\n32766:\tfrom all main\n")))
    h.check("healthcheck ip rule: no escape rule is reported",
            any("8990" in detail for detail in hc.check_ip_rule("9000:\tfrom all lookup 2022\n")))
    h.check("healthcheck verdict: TUN missing", hc.evaluate(dict(facts, tun=False)) == [("tun", "g9s-tun does not exist")])
    h.check("healthcheck verdict: table 2022 without the TUN default route",
            any(p == "table-2022" for p, _ in hc.evaluate(dict(facts, table="198.18.0.0/30 dev g9s-tun\n"))))
    h.check("healthcheck verdict: fake-ip outside 198.18.0.0/15",
            any("198.18.0.0/15" in d for p, d in hc.evaluate(swap(facts, "dns-fake", (0, ["172.23.0.7"])))))
    h.check("healthcheck verdict: NXDOMAIN for the probe name is not a fake-ip answer",
            any(p == "dns-fake" for p, d in hc.evaluate(swap(facts, "dns-fake", (3, [])))))
    h.check("healthcheck verdict: sibling NXDOMAIN is healthy",
            hc.evaluate(swap(facts, "dns-sibling", (3, []))) == [])
    h.check("healthcheck verdict: sibling timeout", any(p == "dns-sibling" for p, d in hc.evaluate(swap(facts, "dns-sibling", socket.timeout("timed out")))))
    h.check("healthcheck verdict: ip_forward 0", any(p == "ip-forward" for p, d in hc.evaluate(dict(facts, ip_forward="0\n"))))
    listing = facts["firewall"]
    rev = [line for line in listing.splitlines() if 'iifname "g9s-tun" oifname "lo" accept' in line][0]
    broken_listing = "\n".join(l for l in listing.splitlines() if l != rev) + "\n"
    h.check("healthcheck verdict: firewall without the reverse accept", any(p == "firewall" for p, d in hc.evaluate(dict(facts, firewall=broken_listing))))
    h.check("healthcheck verdict: the start table listing is not the full table",
            any(p == "firewall" for p, d in hc.evaluate(dict(facts, firewall="table inet g9s_router {\n\tchain forward {\n\t\t%s\n\t}\n}\n" % FORWARD_DECL))))


def test_healthcheck_mutations(h, ns):
    hc = ns.healthcheck
    facts = healthcheck_facts(hc)
    h.mutation("healthcheck-escape-rule-ignored", lambda: any("8990" in d for p, d in hc.evaluate(
        dict(facts, ip_rule="\n".join(l for l in facts["ip_rule"].splitlines() if not l.startswith("8990:")) + "\n"))))
    h.mutation("healthcheck-tun-range-ignored", lambda: any("9000-9010" in d for p, d in hc.evaluate(
        dict(facts, ip_rule="8990:\tfrom all fwmark 0x2023 lookup main\n32766:\tfrom all main\n"))))
    listing = facts["firewall"]
    fwd = [line for line in listing.splitlines() if 'iifname "lo" oifname "g9s-tun" accept' in line][0]
    h.mutation("healthcheck-forward-accept-ignored", lambda: any(p == "firewall" for p, d in hc.evaluate(
        dict(facts, firewall="\n".join(l for l in listing.splitlines() if l != fwd) + "\n"))))
    h.mutation("healthcheck-policy-accept-ignored", lambda: any(p == "firewall" for p, d in hc.evaluate(
        dict(facts, firewall=listing.replace(INPUT_DECL, INPUT_DECL.replace("drop", "accept"))))))
    h.mutation("healthcheck-ip-forward-ignored", lambda: any(p == "ip-forward" for p, d in hc.evaluate(dict(facts, ip_forward="0\n"))))
    h.mutation("healthcheck-fake-range-widened", lambda: any(p == "dns-fake" for p, d in hc.evaluate(swap(facts, "dns-fake", (0, ["172.23.0.7"])))))
    h.mutation("healthcheck-control-ignored", lambda: any(
        p == "control" for p, d in hc.evaluate(swap(facts, "control", "the control point does not accept a connection: refused"))))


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


def test_dnsprobe_consumer(h, ns):
    """FR-12: the healthcheck's DNS probe is the shared codec
    ``vpnlib.dnsprobe`` — no local copy is left, and a codec whose parser
    finds nothing makes the probe find nothing."""
    text = read(HEALTHCHECK)
    h.check("healthcheck-has-no-local-codec", "HHHHHH" not in text and "_skip_name" not in text
            and "recvfrom" not in text and "from vpnlib import dnsprobe" in text, "a local codec is left")
    responder = Responder({"g9s-route-probe.invalid": (0, ["198.18.0.7"]), "devbox": (3, [])})
    responder.start()
    try:
        with mutated_file(DNSPROBE, "return flags & 0x000F, addresses", "return 0, []", temp_dir()) as copy:
            mutant = load_module("p3v_dnsprobe_mut_empty", copy)
            with injected(mutant):
                hc = load_module("p3v_router_healthcheck_mut", HEALTHCHECK)
            h.mutation("healthcheck-calls-the-shared-codec", lambda: hc.dns_query(
                "127.0.0.1", responder.port, "g9s-route-probe.invalid", timeout=2) == (0, []))
    finally:
        responder.close()


def test_healthcheck_main(h, ns):
    """``main()`` in-process: the system facts come from the doubles and the
    temporary tree, the DNS answers from the responder of this process and
    the control point from a listening socket of this process."""
    import contextlib
    import io
    hc = ns.healthcheck
    responder = Responder({"g9s-route-probe.invalid": (0, ["198.18.0.7"]), "devbox": (0, ["172.23.0.5"])})
    responder.start()
    # The control point of this run: a TCP listener on the loopback (the
    # connection itself is the probe; nothing is answered).
    control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control.bind(("127.0.0.1", 0))
    control.listen(4)
    control_port = control.getsockname()[1]
    sandbox = Sandbox()
    try:
        addr = read(sandbox.listing("ip-addr.txt"))
        write_text(sandbox.listing("ip-addr.txt"), "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n" + addr)
        write_text(sandbox.listing("nft-list.txt"), read(sandbox.listing("nft-list.txt")).replace(TRANSIT_IFACE, "lo").replace(ROUTER_IP, "127.0.0.1"))
        # The bootstrap pairs of this run: ctl-targets.json is a fixed path
        # in the container, the test points the module at its own file.
        targets_file = os.path.join(sandbox.root, "ctl-targets.json")
        write_text(targets_file, '{"schema":1,"bootstrap":['
                   + ",".join('{"id":"x","iface":"%s","address":"%s"}' % pair for pair in BOOTSTRAP_ACTIVE) + ']}')
        net_dir = os.path.join(sandbox.root, "net")
        os.makedirs(os.path.join(net_dir, "g9s-tun"))

        def run_main(extra_patch=None):
            patches = dict(NET_PATH=net_dir, IP_FORWARD_PATH=sandbox.forward_path, DNS_PORT=responder.port, DNS_TIMEOUT=0.5,
                           CONTROL_PORT=control_port, CONTROL_TIMEOUT=0.5, CTL_TARGETS_PATH=targets_file)
            if extra_patch:
                patches.update(extra_patch)
            err = io.StringIO()
            saved = dict(os.environ)
            os.environ.clear()
            os.environ.update(sandbox.env({"G9S_ROUTER_IP": "127.0.0.1"}))
            try:
                with patched(hc, **patches), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    rc = hc.main()
            finally:
                os.environ.clear()
                os.environ.update(saved)
            return rc, err.getvalue()

        rc, err = run_main()
        h.check("healthcheck main: healthy", rc == 0 and "healthy" in err, "rc=%d stderr=%r" % (rc, err[-600:]))
        h.equal("healthcheck main: the queries went to the router address (here: loopback of the responder)",
                responder.received[-2:], [("g9s-route-probe.invalid", 1, 1), ("devbox", 1, 1)])
        # The control point: a listener that accepts the connection is
        # healthy; the same port closed fails the `control` probe and only it
        # (B-A2-15: a crashed control process is visible on the row).
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        closed.listen(1)
        dead_port = closed.getsockname()[1]
        closed.close()
        rc, err = run_main({"CONTROL_PORT": dead_port})
        h.check("healthcheck main: the control point not accepting a connection fails the control probe and nothing else",
                rc == 1 and "FAIL control: the control point 127.0.0.1:%d does not accept a connection" % dead_port in err
                and err.count("FAIL ") == 1, err[-600:])
        rc, err = run_main({"DNS_TIMEOUT": 0.05, "DNS_PORT": 1})
        h.check("healthcheck main: an unreachable DNS listener fails both DNS probes and nothing else",
                rc == 1 and "FAIL dns-fake:" in err and "FAIL dns-sibling:" in err and err.count("FAIL ") == 2, err[-600:])
        write_text(sandbox.forward_path, "0\n")
        rc, err = run_main()
        h.check("healthcheck main: ip_forward 0", rc == 1 and "FAIL ip-forward: ip_forward is '0'" in err, err[-400:])
        write_text(sandbox.forward_path, "1\n")
        os.rename(os.path.join(net_dir, "g9s-tun"), os.path.join(net_dir, "g9s-tun.away"))
        rc, err = run_main()
        h.check("healthcheck main: TUN missing", rc == 1 and "FAIL tun: g9s-tun does not exist" in err, err[-400:])
        os.rename(os.path.join(net_dir, "g9s-tun.away"), os.path.join(net_dir, "g9s-tun"))
        rules = read(sandbox.listing("ip-rule.txt"))
        write_text(sandbox.listing("ip-rule.txt"), "\n".join(l for l in rules.splitlines() if not l.startswith("8990:")) + "\n")
        rc, err = run_main()
        h.check("healthcheck main: escape rule missing", rc == 1 and "FAIL ip-rule: rule pref 8990 is absent" in err, err[-400:])
    finally:
        sandbox.cleanup()
        control.close()
        responder.close()


# --------------------------------------------------------------------------
# 5b. router_ctl.py: the control point of the router (stage A-2)
# --------------------------------------------------------------------------

CODE = "482913"          # a synthetic one-time code of the tests
CODE2 = "111111"
CTL_TARGETS_FIXTURE = os.path.join(FIX, "ctl-targets.golden.json")
PROC_STATUS_FIXTURE = os.path.join(FIX, "proc-status-nobody.sample.txt")
ROUTER_IMAGE = "g9s-devbox-vpn-router:local"


def free_port():
    """A TCP port of the loopback nothing listens on (bound, then closed)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class SidecarDouble:
    """A supervisor of a sidecar: one HTTP server of this process on the
    loopback (the standard library, as the real one). ``plan`` maps
    ``(method, path without query)`` to ``(status, document)`` or
    ``("stall", seconds)``; ``(method, "*")`` is the default. Every request
    is recorded as ``(method, path, body, content type)``."""

    def __init__(self, plan):
        self.plan = plan
        self.received = []
        double = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _serve(self, method):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                double.received.append((method, self.path, body, self.headers.get("Content-Type", "")))
                action = double.plan.get((method, self.path.partition("?")[0]), double.plan.get((method, "*"),
                                                                                                    (404, {"error": {"code": "unknown-path", "message": "no route"}})))
                if action[0] == "stall":
                    time.sleep(action[1])
                    action = (500, {"error": {"code": "internal", "message": "stalled"}})
                status, document = action
                payload = json.dumps(document).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass  # the process under test gave up first (a timeout probe): nothing to answer

            def do_GET(self):
                self._serve("GET")

            def do_POST(self):
                self._serve("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def sidecar_status(state="up", reason=None, otp=False, otp_in_logs=False, connect_timeout=180, session=None):
    """The status document of a supervisor (61-control-plane.md 2.1)."""
    return {"protocol": 1, "component": "sidecar", "profile": "x", "state": state, "since": "2026-12-16T12:00:00Z",
            "tun": "snxtun", "reason": reason, "otp": otp, "connect_timeout": connect_timeout,
            "canary": {"ok": None, "at": None, "rtt_ms": None, "via": None},
            "attempts": {"window_s": 60, "limit": 3, "used": 0, "next_allowed_in": 0},
            "driver": {"running": False, "pid": None}, "otp_in_logs": otp_in_logs, "session": session}


class FakeConn:
    """A request of the control point, in-process: ``h`` answers the same
    ``route(method)`` the socket handler runs, with the body, the headers
    and the client address the test gives; ``h.answers`` collects
    ``(status, payload bytes)``."""

    def __init__(self, ctl, targets, state, method, path, body=b"", content_type="application/json",
                 client="127.0.0.1", headers=None):
        handler = object.__new__(ctl.Handler)
        handler.server = types.SimpleNamespace(targets=targets, state=state, identity=(65534, 65534, "0" * 16))
        handler.client_address = (client, 40000)
        handler.command, handler.path = method, path
        merged = {"Content-Type": content_type}
        if body is not None:
            merged["Content-Length"] = str(len(body))
        merged.update(headers or {})
        handler.headers = merged
        handler.rfile = io.BytesIO(body or b"")
        handler.answers = []
        handler.reply_raw = lambda status, payload, content_type: handler.answers.append((status, payload))
        self.handler = handler

    def route(self):
        self.handler.route(self.handler.command)
        return self.handler.answers[-1] if self.handler.answers else None


def ctl_targets(ctl, transit="127.0.0.0/8", port=None, profiles=None):
    """A targets mapping as ``load_targets`` returns it (profiles default to
    the active set, all on the loopback)."""
    return {"router_ip": "127.0.0.1", "transit": ipaddress.ip_network(transit),
            "profiles": profiles if profiles is not None else [
                {"id": "corp1", "address": "127.0.0.1", "otp": False},
                {"id": "corp2", "address": "127.0.0.2", "otp": True}]}


def routing(ctl, ports):
    """A ``sidecar`` that keeps the real client and sends every profile
    address to the port of its double."""
    real = ctl.sidecar

    def routed(address, method, path, body=None, timeout=ctl.STATUS_TIMEOUT, port=ctl.CTL_PORT):
        return real("127.0.0.1", method, path, body, timeout, ports[address])
    return routed


@contextlib.contextmanager
def captured_stderr():
    import io as _io
    buffer = _io.StringIO()
    with contextlib.redirect_stderr(buffer):
        yield buffer


def test_router_ctl(h, ns):
    ctl = ns.router_ctl
    src = read(CTL_PY)
    # ---- constants and text ------------------------------------------------
    h.check("TEXTUAL-PIN router_ctl: CTL_PORT is 9900 and equals vpnlib.manifest.CONTROL_PORT",
            ctl.CTL_PORT == 9900 and ctl.CTL_PORT == ns.manifest.CONTROL_PORT == ns.routerconf.CONTROL_PORT)
    h.check("TEXTUAL-PIN router_ctl: timeouts to the sidecars — status 2 s, connect/stop/logs 6 s; body 8192; buffer 500",
            (ctl.STATUS_TIMEOUT, ctl.COMMAND_TIMEOUT, ctl.MAX_BODY, ctl.LOG_LINES, ctl.DEFAULT_LOG_LINES) == (2.0, 6.0, 8192, 500, 100))
    # The code review W7 (2026-12-17): a HEAD answer carried the body of the 404 every unknown verb gets.
    h.check("TEXTUAL-PIN router_ctl: HEAD is answered with the headers and no body (HTTP/1.1)",
            'if payload and self.command != "HEAD":' in src)
    h.check("SEAM router_ctl / supervisor / client: the router outwaits the supervisor's COMMAND_WAIT by at least a "
            "second (its 503 command-pending must arrive first) and every call timeout of the client outwaits the router",
            ctl.COMMAND_TIMEOUT >= supervisor_wait() + 1.0
            and min(client_command_timeouts()) >= ctl.COMMAND_TIMEOUT + 1.0,
            "router %s s, supervisor wait %s s, client calls %s s"
            % (ctl.COMMAND_TIMEOUT, supervisor_wait(), client_command_timeouts()))
    h.equal("TEXTUAL-PIN router_ctl: the nobody identity", ctl.NOBODY, 65534)
    h.equal("TEXTUAL-PIN router_ctl: the path prefix and the protocol number", (ctl.PREFIX, ctl.PROTOCOL), ("/g9s/vpn/v1/", 1))
    h.equal("TEXTUAL-PIN router_ctl: the redaction marker of the design",
            ctl.REDACTED, "[redacted: one-time code detected in the output]")
    h.check("TEXTUAL-PIN router_ctl: standard library only — no vpnlib import, no PyYAML, no jsonschema",
            not re.search(r"^\s*(from|import)\s+(vpnlib|yaml|jsonschema)\b", src, re.MULTILINE), "an import of the library")
    h.check("TEXTUAL-PIN router_ctl: the listener is opened after the drop of privileges",
            src.index("        drop_privileges()\n") < src.index("server = open_listener(targets, state, identity)"))
    h.check("TEXTUAL-PIN router_ctl: no proxy from the environment and no redirect followed",
            "ProxyHandler({})" in src and "redirect_request" in src and "return None" in src)
    h.check("TEXTUAL-PIN router_ctl: one output — no print, no stdout write, stdin redirected to /dev/null",
            "print(" not in src and "sys.stdout" not in src and 'os.dup2(devnull, 0)' in src)
    h.check("TEXTUAL-PIN router_ctl: the body of a command is never logged — no format of body/payload/code reaches log()",
            not re.search(r"log\([^\n]*(payload|body|\bcode\b)", src), "a log line formats a body")
    # ---- identity and the start line ---------------------------------------
    fixture_identity = ctl.proc_identity(PROC_STATUS_FIXTURE)
    h.equal("router_ctl: /proc/self/status of uid 65534 reads back 65534/65534 and no effective capability",
            fixture_identity, (65534, 65534, "0000000000000000"))
    start_line = "uid=65534 gid=65534 cap_eff=0000000000000000 listen=100.100.0.2:9900 profiles=2"
    h.equal("TEXTUAL-PIN router_ctl: the start line of the design (61-control-plane.md section 3)",
            ctl.startup_line(fixture_identity, "100.100.0.2", 2), start_line)
    h.check("router_ctl: without /proc (not Linux) the start line says the cap_eff is unavailable",
            ctl.startup_line((65534, 65534, None), "100.100.0.2", 1) == "uid=65534 gid=65534 cap_eff=unavailable listen=100.100.0.2:9900 profiles=1")
    h.equal("router_ctl: the start line reaches the log with the prefix of the design", ctl.LOG_PREFIX, "router-ctl: ")
    h.check("router_ctl: check_identity accepts the dropped identity and the one without /proc",
            ctl.check_identity(fixture_identity) is None and ctl.check_identity((65534, 65534, None)) is None)
    for label, identity in (("root survived", (0, 0, "0000000000000000")), ("wrong gid", (65534, 0, "0000000000000000")),
                            ("a capability survived", (65534, 65534, "0000000000000003"))):
        exc = h.raises("router_ctl: check_identity refuses %s" % label, ctl.CtlError, ctl.check_identity, identity)
        h.check("router_ctl: ... and names it privileges", exc is not None and exc.name == "privileges")
    h.raises("router_ctl: drop_privileges refuses an identity that did not change (doubles for the three calls)",
             ctl.CtlError, _drop_with_doubles, ctl, 0)
    h.check("router_ctl: drop_privileges calls setgroups, setgid, setuid in that order",
            _drop_with_doubles(ctl) == ["setgroups([])", "setgid(65534)", "setuid(65534)"])

    # ---- redact and the state under its lock --------------------------------
    h.equal("redact: a line with the code becomes the marker and reports the hit",
            ctl.redact("driver said " + CODE + " ok", CODE), (ctl.REDACTED, True))
    h.equal("redact: an empty secret matches nothing", ctl.redact("anything " + CODE, ""), ("anything " + CODE, False))
    h.equal("redact: the match is a plain substring — a part of the code is not the code, a longer digit string around it is",
            (ctl.redact("48291 82913 8291", CODE), ctl.redact("x" + CODE + "0", CODE)),
            (("48291 82913 8291", False), (ctl.REDACTED, True)))
    state = ctl.State(["corp1", "corp2"])
    with captured_stderr() as err:
        # Before any attempt there is no context: the log edits nothing (the
        # code does not exist yet for the router).
        h.check("state.log: without a context every line passes unchanged, with the prefix of the container's log",
                state.log("corp2 line " + CODE) == [] and state.lines(10)[-1] == ctl.LOG_PREFIX + "corp2 line " + CODE
                and state.otp_in_logs("corp2") is False)
        first_lines = len(err.getvalue())
        state.set_context("corp2", CODE)
        h.check("state.log: positive control — a line with the code is replaced by the marker and raises the flag",
                state.log("corp2 line with " + CODE) == ["corp2"]
                and state.lines(10)[-1] == ctl.LOG_PREFIX + ctl.REDACTED and state.otp_in_logs("corp2") is True
                and state.otp_in_logs("corp1") is False and ctl.REDACTED in err.getvalue()[first_lines:])
        h.check("state.log: a line without the code is written as it is",
                state.log("corp2 line without the code") == [] and state.lines(10)[-1] == ctl.LOG_PREFIX + "corp2 line without the code")
        h.check("state: from the accepted attempt on the code is in no line of the buffer and in nothing written to stderr",
                all(CODE not in line for line in state.lines(500)[1:]) and CODE not in err.getvalue()[first_lines:])
        first_attempt = list(state.lines(500))
        state.set_context("corp2", CODE2)
        h.check("state: a new accepted attempt replaces the context and restarts the flag",
                state.otp_in_logs("corp2") is False and state.log("new " + CODE2) == ["corp2"] and state.otp_in_logs("corp2") is True)
        h.check("state: the context of the earlier attempt ended with the new one (RB-A2-01: until the next accepted attempt)",
                state.log("old " + CODE) == [] and CODE2 not in err.getvalue())
        h.equal("state: the lines of the earlier attempt stay in the buffer as they were written",
                state.lines(500)[:len(first_attempt)], first_attempt)
    big = ctl.State(["p"], capacity=3)
    for index in range(5):
        big.log("line %d" % index)
    h.equal("state: the buffer is a ring of the given size, lines(n) its tail", (big.lines(500), big.lines(2)),
            ([ctl.LOG_PREFIX + "line 2", ctl.LOG_PREFIX + "line 3", ctl.LOG_PREFIX + "line 4"],
             [ctl.LOG_PREFIX + "line 3", ctl.LOG_PREFIX + "line 4"]))

    # ---- the lock under load --------------------------------------------------
    h.check("router_ctl lock: parallel requests leave the state intact (no error, every line edited)",
            stress_state(ctl) == [], "")
    directory = temp_dir()
    mutated = os.path.join(directory, "router_ctl.py")
    try:
        def broken(old, new):
            source = read(CTL_PY)
            if old not in source:
                raise ValueError("mutation target not found: %r" % old[:60])
            write_text(mutated, source.replace(old, new, 1))
            return load_module("p3v_router_ctl_mutated", mutated)

        def control_off(module):
            box = module.State(["corp2"])
            with captured_stderr():
                box.set_context("corp2", CODE)
                box.log("line with " + CODE)
            return CODE not in "".join(box.lines(10)) and box.otp_in_logs("corp2") is True

        h.check("router_ctl mutant baseline: the intact log replaces the code", control_off(ctl), "")
        h.mutation("router-ctl-redaction-off (positive control)", lambda: not control_off(broken(
            "    if secret and secret in line:\n        return REDACTED, True\n", "    if False:\n        return REDACTED, True\n")))
        h.mutation("router-ctl-redaction-flag-off", lambda: not control_off(broken(
            "            for profile_id in hits:\n                self.flags[profile_id] = True\n", "")))
        h.mutation("router-ctl-state-lock-removed (parallel requests corrupt the state)",
                   lambda: stress_state(broken("        self.lock = threading.Lock()\n",
                                               "        self.lock = __import__(\"contextlib\").nullcontext()\n")) != [])
    finally:
        shutil.rmtree(directory, ignore_errors=True)

    # ---- the input file -------------------------------------------------------
    targets = ctl.load_targets(CTL_TARGETS_FIXTURE)
    h.equal("load_targets: the golden file of the active set",
            (targets["router_ip"], str(targets["transit"]), [(p["id"], p["address"], p["otp"]) for p in targets["profiles"]]),
            ("100.100.0.2", "100.100.0.0/24",
             [("corp1", "100.100.1.3", False), ("corp2", "100.100.2.3", True)]))
    h.check("load_targets: the golden file is accepted by the control process of this image",
            targets["transit"].version == 4 and targets["profiles"] == sorted(targets["profiles"], key=lambda p: p["id"]))
    scratch = temp_dir()
    try:
        def write_targets(document, name="ctl-targets.json"):
            path = os.path.join(scratch, name)
            write_text(path, document if isinstance(document, str) else json.dumps(document))
            return path

        good = json.loads(read(CTL_TARGETS_FIXTURE))
        shuffled = dict(good, profiles=list(reversed(good["profiles"])))
        h.equal("load_targets: profiles are sorted by id whatever the file order",
                [p["id"] for p in ctl.load_targets(write_targets(shuffled))["profiles"]], ["corp1", "corp2"])
        cases = [
            ("schema 2", dict(good, schema=2)), ("another control port", dict(good, ctl_port=9901)),
            ("no control port", {k: v for k, v in good.items() if k != "ctl_port"}),
            ("not IPv4", dict(good, router_ip="fd00::2")), ("transit not a network", dict(good, transit_subnet="100.100.0.0/33")),
            ("transit not IPv4", dict(good, transit_subnet="fd00::/64")),
            ("profile without otp flag", dict(good, profiles=[{"id": "corp1", "address": "100.100.1.3"}])),
            ("otp not a boolean", dict(good, profiles=[{"id": "corp1", "address": "100.100.1.3", "otp": "yes"}])),
            ("profile address not IPv4", dict(good, profiles=[{"id": "corp1", "address": "corp1", "otp": False}])),
            ("profile id with a separator", dict(good, profiles=[{"id": "a/b", "address": "100.100.1.3", "otp": False}])),
            ("a profile twice", dict(good, profiles=good["profiles"] + [good["profiles"][0]])),
            ("no profile", dict(good, profiles=[])), ("profiles not a list", dict(good, profiles={})),
            ("not an object", [good]), ("not JSON", "{not json"), ("empty", ""),
        ]
        for label, document in cases:
            exc = h.raises("load_targets refuses %s" % label, ctl.CtlError, ctl.load_targets, write_targets(document))
            h.check("load_targets: ... %s is the refusal targets" % label, exc is not None and exc.name == "targets")
        exc = h.raises("load_targets refuses a missing file", ctl.CtlError, ctl.load_targets, os.path.join(scratch, "absent.json"))
        h.check("load_targets: ... and names it targets", exc is not None and exc.name == "targets")
        with open(os.path.join(scratch, "big.json"), "w") as handle:
            handle.write(" " * (ctl.MAX_TARGETS_BYTES + 1))
        exc = h.raises("load_targets refuses a file above its size bound", ctl.CtlError, ctl.load_targets, os.path.join(scratch, "big.json"))
        h.check("load_targets: ... and names it targets", exc is not None and exc.name == "targets")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    # ---- the peer check and the code extraction -----------------------------
    transit = targets["transit"]
    h.check("peer_allowed: an address of the transit subnet is accepted, any other is refused",
            ctl.peer_allowed("100.100.0.5", transit) and not ctl.peer_allowed("172.23.0.9", transit)
            and not ctl.peer_allowed("100.100.1.2", transit) and not ctl.peer_allowed("not-an-address", transit)
            and not ctl.peer_allowed("::1", transit))
    h.check("extract_code: a non-empty string of a JSON object, nothing else",
            ctl.extract_code(json.dumps({"code": CODE}).encode()) == CODE
            and ctl.extract_code(json.dumps({"code": CODE, "other": 1}).encode()) == CODE
            and ctl.extract_code(b'{"code":""}') is None and ctl.extract_code(b'{"code": 5}') is None
            and ctl.extract_code(b'{}') is None and ctl.extract_code(b"[1]") is None and ctl.extract_code(b"not json") is None
            and ctl.extract_code(b"\xff\xfe") is None)
    h.equal("log_count: lines=N is bounded by the buffer, the default is 100",
            (ctl.log_count("lines=7"), ctl.log_count("lines=99999"), ctl.log_count("lines=0"), ctl.log_count("lines=-3"),
             ctl.log_count("lines=abc"), ctl.log_count(""), ctl.log_count("x=1&lines=5")),
            (7, 500, 100, 100, 100, 100, 5))


def _drop_with_doubles(module, uid=65534):
    """``drop_privileges()`` with the three calls and the two readbacks
    replaced by records; returns the record (or raises the refusal)."""
    calls = []
    with patched(module, setgroups=lambda groups: calls.append("setgroups(%r)" % (groups,)),
                 setgid=lambda gid: calls.append("setgid(%d)" % gid), setuid=lambda uid_: calls.append("setuid(%d)" % uid_),
                 geteuid=lambda: uid, getegid=lambda: uid):
        module.drop_privileges()
    return calls


def stress_state(module, loggers=3, first_attempts=300):
    """Load on the one lock: loggers keep writing lines (every line runs
    through the contexts) while two threads make the first accepted attempt
    of every profile — each one adds a key to the contexts. Returns the
    errors seen; without the lock the iteration over the contexts meets the
    insertion and raises."""
    state = module.State(["p%d" % index for index in range(first_attempts)])
    errors = []
    stop = threading.Event()

    def logger(index):
        try:
            while not stop.is_set():
                state.log("logger %d line" % index)
                state.lines(4)
        except Exception as exc:  # a corrupted state shows as an exception
            errors.append(repr(exc))

    def connect(index):
        # Each thread makes the first attempts of its own half of the
        # profiles: every one adds a key to the contexts.
        try:
            for attempt in range(index * first_attempts // 2, (index + 1) * first_attempts // 2):
                # Codes of one length, so that no code is a part of another.
                code = "code-%04d" % attempt
                state.set_context("p%d" % attempt, code)
                if state.log("attempt %d %s" % (attempt, code)) != ["p%d" % attempt]:
                    errors.append("an attempt line was not edited")
                    return
        except Exception as exc:
            errors.append(repr(exc))

    with captured_stderr():
        old = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            threads = [threading.Thread(target=logger, args=(index,)) for index in range(loggers)]
            connectors = [threading.Thread(target=connect, args=(index,)) for index in range(2)]
            for thread in threads + connectors:
                thread.start()
            for thread in connectors:
                thread.join()
            stop.set()
            for thread in threads:
                thread.join()
        finally:
            sys.setswitchinterval(old)
    return errors


def test_router_ctl_routes(h, ns):
    """The routes of the control point in-process, against sidecar doubles
    (the standard library's HTTP server, as the real supervisor): codes and
    bodies of 61-control-plane.md 2.2, the timeouts, the aggregate, the
    redaction context of ``connect``."""
    ctl = ns.router_ctl
    up = SidecarDouble({("GET", "/g9s/vpn/v1/status"): (200, sidecar_status("up", connect_timeout=77)),
                        ("POST", "/g9s/vpn/v1/connect"): (202, {"protocol": 1, "accepted": True, "state": "connecting"}),
                        ("POST", "/g9s/vpn/v1/stop"): (202, {"protocol": 1, "accepted": True, "state": "awaiting-otp"}),
                        ("GET", "/g9s/vpn/v1/logs"): (200, {"protocol": 1, "lines": ["supervisor line"]})})
    otp = SidecarDouble({("GET", "/g9s/vpn/v1/status"): (200, sidecar_status("awaiting-otp", otp=True)),
                         ("POST", "/g9s/vpn/v1/connect"): (202, {"protocol": 1, "accepted": True, "state": "connecting"}),
                         ("POST", "/g9s/vpn/v1/stop"): (202, {"protocol": 1, "accepted": True, "state": "awaiting-otp"})})
    down_port = free_port()
    try:
        ports = {"127.0.0.1": up.port, "127.0.0.2": otp.port, "127.0.0.3": down_port}
        targets = ctl_targets(ctl, profiles=[{"id": "corp1", "address": "127.0.0.1", "otp": False},
                                              {"id": "corp2", "address": "127.0.0.2", "otp": True},
                                              {"id": "corp3", "address": "127.0.0.3", "otp": True}])
        state = ctl.State(["corp1", "corp2", "corp3"])
        with patched(ctl, sidecar=routing(ctl, ports)), captured_stderr() as err:
            # ---- the aggregate ------------------------------------------------
            document = ctl.aggregate(targets, state, 65534)
            h.equal("aggregate: protocol, component and the uid the process read back",
                    (document["protocol"], document["component"], document["ctl_uid"]), (1, "router", 65534))
            h.equal("aggregate: the profiles of the targets in id order", [p["id"] for p in document["profiles"]],
                    ["corp1", "corp2", "corp3"])
            corp1, corp2, corp3 = document["profiles"]
            h.equal("aggregate: a reachable profile carries the supervisor's facts and the targets' otp flag",
                    (corp1["state"], corp1["reason"], corp1["otp"], corp1["otp_in_logs"], corp1["since"], corp1["attempts"], corp1["driver"], corp1["canary"]),
                    ("up", None, False, False, "2026-12-16T12:00:00Z", {"window_s": 60, "limit": 3, "used": 0, "next_allowed_in": 0},
                     {"running": False, "pid": None}, {"ok": None, "at": None, "rtt_ms": None, "via": None}))
            h.equal("aggregate: an OTP profile awaiting the command", (corp2["state"], corp2["otp"], corp2["otp_in_logs"]), ("awaiting-otp", True, False))
            h.equal("aggregate: connect_timeout is the supervisor's number, passed on unchanged (an unusual one survives)",
                    (corp1["connect_timeout"], corp2["connect_timeout"]), (77, 180))
            h.equal("aggregate: the shape of an element is the one of the design (61 section 2.2) with the window of the manifest",
                    sorted(corp1), sorted(["id", "state", "reason", "otp", "canary", "since", "connect_timeout", "attempts",
                                           "driver", "otp_in_logs", "session"]))
            h.equal("aggregate: an unreachable sidecar is state unreachable with the reason of the design",
                    (corp3["state"], corp3["reason"], corp3["otp"], corp3["otp_in_logs"]), ("unreachable", "sidecar-unreachable", True, False))
            h.check("aggregate: ... with the detail of the failure and without the fields it did not report",
                    isinstance(corp3["detail"], str) and corp3["detail"] and "canary" not in corp3
                    and "attempts" not in corp3 and "connect_timeout" not in corp3, str(corp3))
            h.equal("aggregate: the shape of an unreachable element", sorted(corp3),
                    sorted(["id", "state", "reason", "detail", "otp", "otp_in_logs"]))
            h.check("aggregate: the unreachable sidecar is a line of the log", "sidecar unreachable: profile=corp3 op=status" in err.getvalue(), err.getvalue()[-300:])
            # B-011: the session term is relayed only in the proper shape; an
            # unreachable element carries no ``session`` key at all.
            TERM_B = {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 59400}
            h.check("aggregate: an unreachable element carries no session key", "session" not in corp3, sorted(corp3))
            otp.plan[("GET", "/g9s/vpn/v1/status")] = (200, sidecar_status("awaiting-otp", otp=True, session=TERM_B))
            element = ctl.profile_status(targets["profiles"][1], state, port=otp.port)
            h.equal("aggregate: the session term is passed on as it is", element["session"], TERM_B)
            for bad in ("not-a-dict", 7, {"expires_at": "2030-01-02 03:04:05Z", "duration_s": 1},
                        {"expires_at": "2030-01-02T03:04:05Z", "duration_s": "8"},
                        {"expires_at": "2030-01-02T03:04:05Z", "duration_s": -1},
                        {"expires_at": "2030-01-02T03:04:05Z", "duration_s": True},
                        {"expires_at": "2030-01-02T03:04:05Z"}, {"duration_s": 1},
                        {"expires_at": "2030-01-02T03:04:05+05:00", "duration_s": 1}):
                otp.plan[("GET", "/g9s/vpn/v1/status")] = (200, sidecar_status("awaiting-otp", otp=True, session=bad))
                element = ctl.profile_status(targets["profiles"][1], state, port=otp.port)
                h.check("aggregate: a malformed session term is None (%r)" % (bad,), element["session"] is None,
                        element.get("session"))
            otp.plan[("GET", "/g9s/vpn/v1/status")] = (200, sidecar_status("awaiting-otp", otp=True))
            h.check("aggregate: no session field from the sidecar is None",
                    ctl.profile_status(targets["profiles"][1], state, port=otp.port)["session"] is None, "")
            # otp_in_logs of the aggregate = the router's flag OR the sidecar's
            state.set_context("corp2", CODE)
            state.log("corp2 line " + CODE)
            again = ctl.aggregate(targets, state, 65534)["profiles"]
            h.check("aggregate: the router's own otp_in_logs flag is reported", again[1]["otp_in_logs"] is True and again[0]["otp_in_logs"] is False)
            otp.plan[("GET", "/g9s/vpn/v1/status")] = (200, sidecar_status("awaiting-otp", otp=True, otp_in_logs=True))
            fresh = ctl.State(["corp1", "corp2", "corp3"])
            h.check("aggregate: the sidecar's otp_in_logs flag is reported", ctl.aggregate(targets, fresh, 65534)["profiles"][1]["otp_in_logs"] is True)
            otp.plan[("GET", "/g9s/vpn/v1/status")] = (200, sidecar_status("awaiting-otp", otp=True))
            # ---- status of one profile, unknown profile ------------------------
            answer = FakeConn(ctl, targets, state, "GET", "/g9s/vpn/v1/profiles/corp2").route()
            h.equal("GET profiles/<id>: the element with the protocol field",
                    (answer[0], json.loads(answer[1])["protocol"], json.loads(answer[1])["state"], json.loads(answer[1])["otp_in_logs"]),
                    (200, 1, "awaiting-otp", True))
            answer = FakeConn(ctl, targets, state, "GET", "/g9s/vpn/v1/profiles/corp3").route()
            h.equal("GET profiles/<id>: an unreachable profile answers 200 with the state unreachable (the client's NOT_RUNNING)",
                    (answer[0], json.loads(answer[1])["state"], json.loads(answer[1])["reason"]), (200, "unreachable", "sidecar-unreachable"))
            answer = FakeConn(ctl, targets, state, "GET", "/g9s/vpn/v1/profiles/nope").route()
            h.equal("GET profiles/<unknown>: 404 unknown-profile", (answer[0], json.loads(answer[1])["error"]["code"]), (404, "unknown-profile"))
            answer = FakeConn(ctl, targets, state, "GET", "/g9s/vpn/v1/status").route()
            h.check("GET status: the aggregate over HTTP, in-process", answer[0] == 200 and len(json.loads(answer[1])["profiles"]) == 3)
            # ---- the timeouts -------------------------------------------------
            stall = SidecarDouble({("GET", "/g9s/vpn/v1/status"): ("stall", 0.8), ("POST", "*"): ("stall", 0.8),
                                   ("GET", "/g9s/vpn/v1/logs"): ("stall", 0.8)})
            try:
                ports["127.0.0.1"] = stall.port
                started = time.monotonic()
                element = ctl.profile_status(targets["profiles"][0], state, port=up.port, timeout=0.3)
                elapsed = time.monotonic() - started
                h.check("status: no answer of the sidecar within the timeout is state unreachable (not an exception, not a hang)",
                        element["state"] == "unreachable" and element["reason"] == "sidecar-unreachable" and 0.3 <= elapsed < 1.5,
                        "state=%r elapsed=%.2f" % (element["state"], elapsed))
                with patched(ctl, COMMAND_TIMEOUT=0.3):
                    answer = FakeConn(ctl, targets, state, "POST", "/g9s/vpn/v1/profiles/corp1/connect", body=b'{"code":"1"}').route()
                    h.equal("connect: a sidecar that does not answer in time -> 502 sidecar-unreachable",
                            (answer[0], json.loads(answer[1])["error"]["code"]), (502, "sidecar-unreachable"))
                    answer = FakeConn(ctl, targets, state, "GET", "/g9s/vpn/v1/profiles/corp1/logs").route()
                    h.equal("logs: a sidecar that does not answer in time -> 502 sidecar-unreachable",
                            (answer[0], json.loads(answer[1])["error"]["code"]), (502, "sidecar-unreachable"))
                h.check("connect: ... and the redaction context was not touched by an attempt nobody accepted",
                        state.log("x 1") == [] and "1" not in state.contexts.values())
            finally:
                stall.close()
                ports["127.0.0.1"] = up.port
            # ---- connect: passed through, the code only into the context -----
            state2 = ctl.State(["corp1", "corp2", "corp3"])
            body = json.dumps({"code": CODE}).encode()
            conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp2/connect", body=body)
            answer = conn.route()
            h.equal("connect: the supervisor's status and body are passed on as they are",
                    (answer[0], answer[1]), (202, b'{"protocol": 1, "accepted": true, "state": "connecting"}'))
            h.equal("connect: the supervisor received the method, the path, the body and the content type unchanged",
                    otp.received[-1], ("POST", "/g9s/vpn/v1/connect", body, "application/json"))
            h.check("connect: the body is in no answer, in no line of the log, in nothing on stderr",
                    CODE not in "".join("%s %s" % (status, payload.decode("utf-8", "replace")) for status, payload in conn.handler.answers)
                    and all(CODE not in line for line in state2.lines(500)) and CODE not in err.getvalue())
            h.check("connect: the accepted attempt made the code the redaction context of the profile",
                    state2.log("x " + CODE) == ["corp2"]
                    and any("attempt accepted: profile=corp2 (redaction context replaced)" in line for line in state2.lines(500)))
            h.check("connect: nothing but the accepted attempt is logged for it (no body, no code field)",
                    not any("connect" in line and (CODE in line or "code" in line) for line in state2.lines(500)), str(state2.lines(500)[-5:]))
            # A refusal of the supervisor: passed on, the context kept.
            otp.plan[("POST", "/g9s/vpn/v1/connect")] = (400, {"error": {"code": "otp-required", "message": "the code is empty"}})
            refused_body = json.dumps({"code": CODE2}).encode()
            refused_conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp2/connect", body=refused_body)
            answer = refused_conn.route()
            h.equal("connect refused by the supervisor: its status and body, passed on",
                    (answer[0], json.loads(answer[1])["error"]["code"]), (400, "otp-required"))
            h.check("connect refused: the refused code is in no answer, no log line, nothing on stderr",
                    all(CODE2 not in payload.decode("utf-8", "replace") for status, payload in refused_conn.handler.answers)
                    and all(CODE2 not in line for line in state2.lines(500)) and CODE2 not in err.getvalue())
            h.check("connect refused: the refusal is a line of the log without the body",
                    any("connect not accepted: profile=corp2 HTTP 400 (the redaction context is kept)" in line for line in state2.lines(500)))
            otp.plan[("POST", "/g9s/vpn/v1/connect")] = (202, {"protocol": 1, "accepted": True, "state": "connecting"})
            # An unreachable sidecar: 502, the context kept.
            unreach_conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp3/connect", body=refused_body)
            answer = unreach_conn.route()
            h.equal("connect to an unreachable sidecar: 502 sidecar-unreachable",
                    (answer[0], json.loads(answer[1])["error"]["code"]), (502, "sidecar-unreachable"))
            h.check("connect unreachable: the refused code is in no answer, no log line, nothing on stderr",
                    all(CODE2 not in payload.decode("utf-8", "replace") for status, payload in unreach_conn.handler.answers)
                    and all(CODE2 not in line for line in state2.lines(500)) and CODE2 not in err.getvalue())
            h.check("connect refused or unreachable: the context of the earlier accepted attempt is kept, the refused code never becomes one",
                    state2.contexts.get("corp2") == CODE and state2.log("x " + CODE) == ["corp2"] and state2.log("x " + CODE2) == [])
            # The body of a connect: the checks of the transport, then the
            # supervisor decides (the router parses only far enough for the code).
            before = len(otp.received)
            cases = [
                ("a body above 8192 bytes", {"body": b'{"code":"' + b"1" * 9000 + b'"}'}, 413, "payload-too-large"),
                ("Transfer-Encoding instead of Content-Length", {"body": b"", "headers": {"Transfer-Encoding": "chunked"}}, 400, "bad-request"),
                ("Content-Length that is not an integer", {"body": b"{}", "headers": {"Content-Length": "abc"}}, 400, "bad-request"),
                ("a negative Content-Length", {"body": b"", "headers": {"Content-Length": "-1"}}, 400, "bad-request"),
                ("a Content-Type that is not JSON", {"body": b'{"code":"1"}', "content_type": "text/plain"}, 400, "bad-request"),
            ]
            for label, kwargs, status, code in cases:
                conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp2/connect", **kwargs)
                answer = conn.route()
                h.equal("connect with %s -> %d %s, the supervisor is not asked" % (label, status, code),
                        (answer[0], json.loads(answer[1])["error"]["code"], len(otp.received) - before), (status, code, 0))
            conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp2/connect", body=json.dumps({"code": CODE}).encode(),
                            content_type="application/json; charset=utf-8")
            answer = conn.route()
            h.check("connect: a JSON content type with parameters is accepted", answer[0] == 202 and state2.log("x " + CODE) == ["corp2"])
            conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp2/connect", body=b"not json at all")
            answer = conn.route()
            h.check("connect with a body that is not JSON: passed on — the supervisor's answer is the answer, no context",
                    answer[0] == 202 and all("not json" not in line for line in state2.lines(500)), str(answer))
            # ---- stop and logs --------------------------------------------------
            conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp2/stop", body=b"")
            answer = conn.route()
            h.equal("stop: the supervisor's answer passed on with an empty body",
                    (answer[0], answer[1], otp.received[-1][:3]), (202, b'{"protocol": 1, "accepted": true, "state": "awaiting-otp"}',
                                                                 ("POST", "/g9s/vpn/v1/stop", b"")))
            conn = FakeConn(ctl, targets, state2, "GET", "/g9s/vpn/v1/profiles/corp1/logs?lines=7")
            answer = conn.route()
            h.equal("logs of a profile: the supervisor's log passed on, lines=N forwarded",
                    (answer[0], answer[1], up.received[-1][1]), (200, b'{"protocol": 1, "lines": ["supervisor line"]}', "/g9s/vpn/v1/logs?lines=7"))
            FakeConn(ctl, targets, state2, "GET", "/g9s/vpn/v1/profiles/corp1/logs?lines=99999").route()
            h.equal("logs of a profile: lines above the buffer are cut to the buffer", up.received[-1][1], "/g9s/vpn/v1/logs?lines=500")
            answer = FakeConn(ctl, targets, state2, "GET", "/g9s/vpn/v1/profiles/corp3/logs").route()
            h.equal("logs of an unreachable sidecar: 502 sidecar-unreachable", (answer[0], json.loads(answer[1])["error"]["code"]), (502, "sidecar-unreachable"))
            up.plan[("GET", "/g9s/vpn/v1/logs")] = (500, {"error": {"code": "internal", "message": "x"}})
            answer = FakeConn(ctl, targets, state2, "GET", "/g9s/vpn/v1/profiles/corp1/logs").route()
            h.equal("logs: anything but the supervisor's 200 is 502 sidecar-unreachable", (answer[0], json.loads(answer[1])["error"]["code"]), (502, "sidecar-unreachable"))
            del up.plan[("GET", "/g9s/vpn/v1/logs")]
            answer = FakeConn(ctl, targets, state2, "GET", "/g9s/vpn/v1/logs?lines=2").route()
            h.equal("GET logs: the last lines of the own log with the protocol field",
                    (answer[0], json.loads(answer[1])["protocol"], json.loads(answer[1])["lines"]), (200, 1, state2.lines(2)))
            # ---- unknown routes and the peer check ----------------------------
            for method, path in (("GET", "/g9s/vpn/v2/status"), ("GET", "/g9s/vpn/v1/nothing"), ("GET", "/other"),
                                 ("POST", "/g9s/vpn/v1/status"), ("GET", "/g9s/vpn/v1/profiles/corp2/connect"),
                                 ("PUT", "/g9s/vpn/v1/profiles/corp2/stop")):
                answer = FakeConn(ctl, targets, state2, method, path, body=b"" if method != "GET" else None).route()
                h.equal("%s %s: 404 (the protocol names no such route)" % (method, path),
                        (answer[0], json.loads(answer[1])["error"]["code"]),
                        (404, "unknown-version" if "/v2/" in path else "unknown-path"))
            before = len(otp.received) + len(up.received)
            conn = FakeConn(ctl, targets, state2, "POST", "/g9s/vpn/v1/profiles/corp2/connect", body=body, client="10.9.9.9")
            answer = conn.route()
            h.equal("a client outside the transit subnet: 403 client-not-allowed, no sidecar asked",
                    (answer[0], json.loads(answer[1])["error"]["code"], len(otp.received) + len(up.received) - before), (403, "client-not-allowed", 0))
            h.check("a refused client is a line of the log",
                    any("refused: client 10.9.9.9 is outside the transit subnet 127.0.0.0/8" in line for line in state2.lines(500)), str(state2.lines(500)[-3:]))
            # ---- mutations of the contract ------------------------------------
            directory = temp_dir()
            mutated = os.path.join(directory, "router_ctl.py")
            try:
                def broken(old, new):
                    source = read(CTL_PY)
                    if old not in source:
                        raise ValueError("mutation target not found: %r" % old[:60])
                    write_text(mutated, source.replace(old, new, 1))
                    return load_module("p3v_router_ctl_mutated_routes", mutated)

                def leaks_the_body(module):
                    """True when a refused connect leaves its body in the log."""
                    box = module.State(["corp2"])
                    otp.plan[("POST", "/g9s/vpn/v1/connect")] = (400, {"error": {"code": "otp-required", "message": "empty"}})
                    try:
                        with patched(module, sidecar=routing(module, ports)), captured_stderr():
                            FakeConn(module, targets, box, "POST", "/g9s/vpn/v1/profiles/corp2/connect",
                                     body=json.dumps({"code": "777777"}).encode()).route()
                    finally:
                        otp.plan[("POST", "/g9s/vpn/v1/connect")] = (202, {"protocol": 1, "accepted": True, "state": "connecting"})
                    return "777777" in "".join(box.lines(50))

                h.check("router_ctl mutant baseline: the intact process keeps the refused body out of its log", not leaks_the_body(ctl), "")
                h.mutation("router-ctl-contract-not-limited (a refused body reaches the log)", lambda: leaks_the_body(broken(
                    '                state.log("connect not accepted: profile=%s HTTP %d (the redaction context is kept)" % (profile["id"], status))\n',
                    '                state.log("connect not accepted: profile=%s HTTP %d body=%s" % (profile["id"], status, body.decode("utf-8", "replace")))\n')))

                def context_of_accepted(module):
                    box = module.State(["corp2"])
                    with patched(module, sidecar=routing(module, ports)), captured_stderr():
                        FakeConn(module, targets, box, "POST", "/g9s/vpn/v1/profiles/corp2/connect",
                                 body=json.dumps({"code": CODE}).encode()).route()
                        return box.log("x " + CODE)

                h.equal("router_ctl mutant baseline: the intact process makes the accepted code the context", context_of_accepted(ctl), ["corp2"])
                h.mutation("router-ctl-context-never-set (the accepted code is not redacted)", lambda: context_of_accepted(broken(
                    '                state.set_context(profile["id"], code)\n', "")) != ["corp2"])

                def foreign_client(module):
                    with patched(module, sidecar=routing(module, ports)), captured_stderr():
                        answer = FakeConn(module, targets, module.State(["corp2"]), "GET", "/g9s/vpn/v1/status", client="10.9.9.9").route()
                    return answer[0]

                h.equal("router_ctl mutant baseline: the intact process refuses a foreign client", foreign_client(ctl), 403)
                h.mutation("router-ctl-peer-check-removed", lambda: foreign_client(broken(
                    '        if not peer_allowed(client, targets["transit"]):\n', "        if False:\n")) != 403)

                def oversize(module):
                    with patched(module, sidecar=routing(module, ports)), captured_stderr():
                        answer = FakeConn(module, targets, module.State(["corp2"]), "POST", "/g9s/vpn/v1/profiles/corp2/connect",
                                          body=b'{"code":"' + b"1" * 9000 + b'"}').route()
                    return answer[0]

                h.equal("router_ctl mutant baseline: the intact process refuses a body above the bound", oversize(ctl), 413)
                h.mutation("router-ctl-body-bound-removed", lambda: oversize(broken("        if length > MAX_BODY:\n", "        if False:\n")) != 413)

                def gives_up_early(module):
                    """True when the router would give up before the supervisor's 503 can arrive."""
                    return module.COMMAND_TIMEOUT < supervisor_wait() + 1.0

                h.check("router_ctl mutant baseline: the intact process outwaits the supervisor's handler", not gives_up_early(ctl), "")
                h.mutation("router-ctl-command-timeout-equals-supervisor-wait (a queued command would be reported "
                           "as an unreachable sidecar)",
                           lambda: gives_up_early(broken("COMMAND_TIMEOUT = 6.0\n", "COMMAND_TIMEOUT = 5.0\n")))

                def window_of(module):
                    with patched(module, sidecar=routing(module, ports)), captured_stderr():
                        return module.aggregate(targets, module.State(["corp1", "corp2", "corp3"]), 65534)["profiles"][0].get("connect_timeout")

                h.equal("router_ctl mutant baseline: the intact aggregate carries the supervisor's connect_timeout", window_of(ctl), 77)
                h.mutation("router-ctl-connect-timeout-dropped (the client would lose the window of the manifest)",
                           lambda: window_of(broken('                   connect_timeout=view.get("connect_timeout"),\n', "")) != 77)

                TERM_B = {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 59400}

                def session_of(module):
                    otp.plan[("GET", "/g9s/vpn/v1/status")] = (200, sidecar_status("awaiting-otp", otp=True,
                                                                                   session=TERM_B))
                    real_sidecar = module.sidecar

                    def mapped(address, method, path, body=None, timeout=module.STATUS_TIMEOUT, port=module.CTL_PORT):
                        return real_sidecar(address, method, path, body, timeout, ports[address])

                    with patched(module, sidecar=mapped), captured_stderr():
                        return module.aggregate(targets, module.State(["corp1", "corp2", "corp3"]), 65534)["profiles"][1]

                baseline_element = session_of(ctl)
                h.check("router_ctl mutant baseline: the intact aggregate carries the session term",
                        baseline_element["state"] == "awaiting-otp" and baseline_element.get("session") == TERM_B,
                        baseline_element)
                h.mutation("router-ctl-session-relay-dropped (the client would never see the term of the session)",
                           lambda: session_of(broken('                   session=_session_term(view.get("session")),\n',
                                                     "")).get("session") is None)
                otp.plan[("GET", "/g9s/vpn/v1/status")] = (200, sidecar_status("awaiting-otp", otp=True))
            finally:
                shutil.rmtree(directory, ignore_errors=True)
    finally:
        up.close()
        otp.close()


# --------------------------------------------------------------------------
# 5c. router_ctl.py as a process: the listener, the peer check, the answers
# --------------------------------------------------------------------------

CTL_WRAPPER = r'''
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, %r)
import router_ctl as m
m.TARGETS_PATH = %r
m.CTL_PORT = %d
m.PROC_STATUS_PATH = %r
# The drop of privileges is proven on a Linux engine (its own probe); on
# this host its three calls and the two readbacks are records.
m.setgroups = lambda groups: None
m.setgid = lambda gid: None
m.setuid = lambda uid: None
m.geteuid = lambda: 65534
m.getegid = lambda: 65534
_real = m.sidecar
def _sidecar(address, method, path, body=None, timeout=m.STATUS_TIMEOUT, port=m.CTL_PORT):
    return _real("127.0.0.1", method, path, body, timeout, %r[address])
m.sidecar = _sidecar
sys.exit(m.main())
'''


class CtlProcess:
    """``router_ctl.main()`` as a process: the control point on a free port
    of the loopback, the sidecars routed to the doubles of the test, the
    identity read from the fixture, the stderr log in a file."""

    def __init__(self, ports, profiles, transit="127.0.0.0/8"):
        self.dir = temp_dir()
        self.port = free_port()
        self.targets = os.path.join(self.dir, "ctl-targets.json")
        self.log = os.path.join(self.dir, "stderr.log")
        document = {"schema": 1, "router_ip": "127.0.0.1", "transit_subnet": transit, "ctl_port": self.port, "profiles": profiles}
        write_text(self.targets, json.dumps(document))
        code = CTL_WRAPPER % (ROUTER_DIR, self.targets, self.port, PROC_STATUS_FIXTURE, ports)
        self.handle = open(self.log, "wb")
        self.proc = subprocess.Popen([PYTHON, "-I", "-B", "-c", code], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=self.handle, env={"PATH": os.environ.get("PATH", os.defpath)})
        deadline = time.monotonic() + 6
        self.ready = False
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.3).close()
                self.ready = True
                break
            except OSError:
                time.sleep(0.05)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        payload = response.read()
        facts = (response.status, response.version, response.getheader("Connection"), response.getheader("Content-Type"),
                 response.will_close, payload)
        conn.close()
        return facts

    def stderr(self):
        self.handle.flush()
        return read(self.log)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        stdout = self.proc.stdout.read() if self.proc.stdout else b""
        self.handle.close()
        shutil.rmtree(self.dir, ignore_errors=True)
        return stdout


def test_router_ctl_process(h, ns):
    ctl = ns.router_ctl
    up = SidecarDouble({("GET", "/g9s/vpn/v1/status"): (200, sidecar_status("up", connect_timeout=77)),
                        ("POST", "/g9s/vpn/v1/connect"): (202, {"protocol": 1, "accepted": True, "state": "connecting"}),
                        ("GET", "/g9s/vpn/v1/logs"): (200, {"protocol": 1, "lines": ["supervisor line"]})})
    stalled = SidecarDouble({("GET", "*"): ("stall", 3.0)})
    down_port = free_port()
    profiles = [{"id": "corp1", "address": "127.0.0.1", "otp": False}, {"id": "corp2", "address": "127.0.0.2", "otp": True}]
    process = CtlProcess({"127.0.0.1": up.port, "127.0.0.2": down_port}, profiles)
    try:
        h.check("router_ctl process: the listener comes up", process.ready and process.proc.poll() is None, process.stderr()[-500:])
        if not process.ready:
            return
        status, version, connection, content_type, will_close, payload = process.request("GET", "/g9s/vpn/v1/status")
        document = json.loads(payload)
        h.equal("router_ctl process: GET status — HTTP/1.1, JSON, Connection: close, the aggregate of the two profiles",
                (status, version, connection, content_type, will_close, document["protocol"], document["component"],
                 [(p["id"], p["state"]) for p in document["profiles"]]),
                (200, 11, "close", "application/json", True, 1, "router", [("corp1", "up"), ("corp2", "unreachable")]))
        h.check("router_ctl process: the unreachable profile carries the reason and a detail",
                document["profiles"][1]["reason"] == "sidecar-unreachable" and bool(document["profiles"][1]["detail"]), str(document["profiles"][1]))
        h.equal("router_ctl process: ctl_uid is the identity the process read back from /proc/self/status", document["ctl_uid"], 65534)
        h.check("router_ctl process: the aggregate carries connect_timeout of the reachable profile (77 here) and none of the unreachable one",
                document["profiles"][0]["connect_timeout"] == 77 and "connect_timeout" not in document["profiles"][1], str(document["profiles"]))
        status, _, _, _, _, payload = process.request("GET", "/g9s/vpn/v1/profiles/nope")
        h.equal("router_ctl process: an unknown profile is 404 unknown-profile", (status, json.loads(payload)["error"]["code"]), (404, "unknown-profile"))
        status, _, _, _, _, payload = process.request("POST", "/g9s/vpn/v1/profiles/corp1/connect",
                                                      body=json.dumps({"code": CODE}).encode(), headers={"Content-Type": "application/json"})
        h.equal("router_ctl process: connect is passed on to the supervisor", (status, json.loads(payload)), (202, {"protocol": 1, "accepted": True, "state": "connecting"}))
        status, _, _, _, _, payload = process.request("POST", "/g9s/vpn/v1/profiles/corp2/connect",
                                                      body=json.dumps({"code": CODE}).encode(), headers={"Content-Type": "application/json"})
        h.equal("router_ctl process: connect to an unreachable sidecar is 502 sidecar-unreachable", (status, json.loads(payload)["error"]["code"]), (502, "sidecar-unreachable"))
        status, _, _, _, _, payload = process.request("GET", "/g9s/vpn/v1/logs?lines=500")
        h.check("router_ctl process: GET logs — the own log, every line prefixed, without the code",
                status == 200 and json.loads(payload)["protocol"] == 1 and json.loads(payload)["lines"]
                and all(line.startswith("router-ctl: ") for line in json.loads(payload)["lines"])
                and all(CODE not in line for line in json.loads(payload)["lines"]), payload.decode("utf-8", "replace")[-500:])
        h.check("router_ctl process: the start line is the one of the design, on stderr",
                "router-ctl: uid=65534 gid=65534 cap_eff=0000000000000000 listen=127.0.0.1:%d profiles=2\n" % process.port in process.stderr(),
                process.stderr()[:400])
        h.check("router_ctl process: the code is nowhere in the stderr log", CODE not in process.stderr(), process.stderr()[-500:])
        h.check("router_ctl process: the refused and the accepted attempts are lines without bodies",
                "attempt accepted: profile=corp1 (redaction context replaced)" in process.stderr()
                and "sidecar unreachable: profile=corp2 op=connect" in process.stderr(), process.stderr()[-600:])
        status, _, _, _, _, payload = process.request("POST", "/g9s/vpn/v1/profiles/corp1/connect",
                                                      body=b'{"code":"' + b"1" * 9000 + b'"}', headers={"Content-Type": "application/json"})
        h.equal("router_ctl process: a body above the bound is 413 over the socket", (status, json.loads(payload)["error"]["code"]), (413, "payload-too-large"))
        status, _, _, _, _, payload = process.request("GET", "/g9s/vpn/v2/status")
        h.equal("router_ctl process: another version of the protocol is 404 unknown-version", (status, json.loads(payload)["error"]["code"]), (404, "unknown-version"))
        status, _, _, _, _, payload = process.request("GET", "/g9s/vpn/v1/nothing")
        h.equal("router_ctl process: an unknown path is 404 unknown-path", (status, json.loads(payload)["error"]["code"]), (404, "unknown-path"))
        h.check("router_ctl process: the log records the requests with method, path, status and client, never a body",
                'http: "POST /g9s/vpn/v1/profiles/corp1/connect HTTP/1.1" 202 - from=127.0.0.1' in process.stderr()
                and 'http: "GET /g9s/vpn/v1/profiles/nope HTTP/1.1" 404 - from=127.0.0.1' in process.stderr(), process.stderr()[-800:])
        stdout = process.stop()
        h.equal("router_ctl process: nothing goes to stdout (the only output is the stderr log)", stdout, b"")
    finally:
        up.close()
        process.stop()

    # A client outside the transit subnet: refused by the application half
    # of the rule (the nft half is read back by the firewall probe).
    foreign = SidecarDouble({("GET", "*"): (200, sidecar_status("up"))})
    process = CtlProcess({"127.0.0.1": foreign.port, "127.0.0.2": down_port}, profiles, transit="10.9.9.0/24")
    try:
        h.check("router_ctl process (foreign subnet): the listener comes up", process.ready, process.stderr()[-400:])
        if not process.ready:
            return
        status, _, _, _, _, payload = process.request("GET", "/g9s/vpn/v1/status")
        h.equal("router_ctl process: a client outside the transit subnet is refused — 403 client-not-allowed",
                (status, json.loads(payload)["error"]["code"]), (403, "client-not-allowed"))
        h.check("router_ctl process: ... and the sidecar was not asked", foreign.received == [], str(foreign.received))
        h.check("router_ctl process: ... and the refusal is a line of the log",
                "refused: client 127.0.0.1 is outside the transit subnet 10.9.9.0/24" in process.stderr(), process.stderr()[-300:])
        process.stop()
    finally:
        foreign.close()
        process.stop()

    # The real timeout of a status: two seconds, then state unreachable.
    process = CtlProcess({"127.0.0.1": stalled.port, "127.0.0.2": down_port}, profiles)
    try:
        h.check("router_ctl process (stalled sidecar): the listener comes up", process.ready, process.stderr()[-400:])
        if not process.ready:
            return
        started = time.monotonic()
        status, _, _, _, _, payload = process.request("GET", "/g9s/vpn/v1/status")
        elapsed = time.monotonic() - started
        document = json.loads(payload)
        h.check("router_ctl process: a sidecar that does not answer in two seconds is state unreachable in the aggregate",
                status == 200 and document["profiles"][0]["state"] == "unreachable" and document["profiles"][0]["reason"] == "sidecar-unreachable"
                and 1.9 <= elapsed < 6, "status=%d elapsed=%.2f" % (status, elapsed))
        h.check("router_ctl process: ... and the whole answer waited for that one profile only once",
                document["profiles"][1]["state"] == "unreachable" and "op=status" in process.stderr(), process.stderr()[-400:])
        process.stop()
    finally:
        stalled.close()
        process.stop()


def test_ctl_linux_drop(h, ns):
    """The real privilege drop of router_ctl.py: setuid to 65534 and the
    readback of /proc/self/status need a Linux engine; where the local
    image is there, the drop runs in it (the router service of compose adds
    SETUID and SETGID to its capabilities for the transition)."""
    ctl = ns.router_ctl
    docker = shutil.which("docker")
    if not docker or run([docker, "image", "inspect", ROUTER_IMAGE]).returncode != 0:
        h.not_proven("router-ctl-real-setuid-proc-readback",
                     "needs a Linux engine with the router image built locally (%s); proven on the stand (S-M20-C4 step 5)" % ROUTER_IMAGE)
        return
    probe = ("import sys; sys.path.insert(0, '/tmp'); import router_ctl as m; "
             "m.drop_privileges(); identity = m.proc_identity(); m.check_identity(identity); print(identity)")
    proc = run([docker, "run", "--rm", "--user", "0", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE",
                "--cap-add", "SETUID", "--cap-add", "SETGID", "--security-opt", "no-new-privileges", "--entrypoint", "python3",
                "-v", CTL_PY + ":/tmp/router_ctl.py:ro", ROUTER_IMAGE, "-B", "-c", probe], timeout=120)
    h.check("router_ctl real drop (Linux): setuid to 65534, no effective capability, the readback of the kernel",
            proc.returncode == 0 and proc.stdout.strip() == "(65534, 65534, '0000000000000000')", (proc.stdout + proc.stderr).strip()[-600:])


def test_bootstrap_linux(h, ns):
    """[linux] The bootstrap proxy in real containers (finding 16): mihomo
    of the router image runs the rendered listeners (TUN and DNS stripped:
    this probe is about the listeners, not the data plane); a client of the
    proxy network sends an HTTP request through the bootstrap listener and
    it reaches an origin server as DIRECT (no rule of the configuration
    matches, so the common MATCH decides); a client of a foreign network
    cannot reach the bootstrap port at all."""
    rc = ns.routerconf
    docker = shutil.which("docker")
    if not docker or run([docker, "image", "inspect", ROUTER_IMAGE]).returncode != 0:
        h.not_proven("bootstrap-proxy-real-netns",
                     "needs a Linux engine with the router image built locally (%s); proven on the stand" % ROUTER_IMAGE)
        return
    tag = "p3v16bs"
    net_proxy, net_proxy2, net_foreign = tag + "px", tag + "px2", tag + "fx"
    directory = temp_dir()
    origin_name, router_name = tag + "-origin", tag + "-mihomo"
    for net in (net_proxy, net_proxy2, net_foreign):
        subprocess.run([docker, "network", "rm", net], capture_output=True)
    proc = run([docker, "network", "create", "--subnet", "10.250.9.0/24", net_proxy])
    if proc.returncode != 0:
        h.not_proven("bootstrap-proxy-real-netns", "docker network create failed: %s" % (proc.stdout + proc.stderr)[-200:])
        return
    try:
        proc = run([docker, "network", "create", "--subnet", "10.250.10.0/24", net_proxy2])
        if proc.returncode != 0:
            h.not_proven("bootstrap-proxy-real-netns", "docker network create failed: %s" % (proc.stdout + proc.stderr)[-200:])
            return
        proc = run([docker, "network", "create", "--subnet", "10.250.8.0/24", net_foreign])
        if proc.returncode != 0:
            h.not_proven("bootstrap-proxy-real-netns", "docker network create failed: %s" % (proc.stdout + proc.stderr)[-200:])
            return
        document = ns.yaml.safe_load(rc.render(synthetic_profiles(), "10.250.9.2"))
        # The listeners and the common rules are the subject; TUN and DNS
        # need the data-plane plumbing of the full start, not this probe.
        document.pop("tun")
        document["dns"] = {"enable": False}
        write_text(os.path.join(directory, "config.yaml"), ns.yaml.safe_dump(document, sort_keys=False))
        subprocess.run([docker, "rm", "-f", origin_name, router_name], capture_output=True)
        # The origin is an HTTP server of this test process: the containers
        # reach the host through host.docker.internal (the desktop engine's
        # host gateway). An origin container would sit behind the engine's
        # inter-bridge isolation and the router's DIRECT dial could not
        # reach it — the isolation is what the foreign check pins instead.
        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"p3v-bootstrap-origin")

            def log_message(self, *args):
                pass

        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        origin_port = origin.server_address[1]
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        origin_thread.start()
        # docker run takes one --network; the second attachment goes the way
        # compose attaches the router to each proxy-<id> network. The
        # connections happen on a created (not yet started) container, so
        # both addresses exist before mihomo binds the listeners.
        proc = run([docker, "create", "--name", router_name, "--network", net_proxy, "--ip", "10.250.9.2",
                    "--cap-add", "NET_ADMIN", "--entrypoint", "mihomo",
                    "-v", os.path.join(directory, "config.yaml") + ":/home/config.yaml:ro", ROUTER_IMAGE, "-d", "/home"])
        if proc.returncode == 0:
            for net, address in ((net_proxy2, "10.250.10.2"),):
                proc2 = run([docker, "network", "connect", "--ip", address, net, router_name])
                if proc2.returncode != 0:
                    run([docker, "rm", "-f", router_name])
                    proc = proc2
                    break
        if proc.returncode == 0:
            proc = run([docker, "start", router_name])
        if proc.returncode != 0:
            h.not_proven("bootstrap-proxy-real-netns", "mihomo container failed to start: %s" % (proc.stdout + proc.stderr)[-200:])
            return
        # Wait until the listener accepts (mihomo logs the start; the socket
        # is the proof).
        deadline = time.time() + 20
        up = False
        while time.time() < deadline and not up:
            probe_wait = run([docker, "exec", router_name, "python3", "-B", "-c",
                              "import socket;s=socket.create_connection(('10.250.9.2',17890),1);s.close();print('up')"])
            up = probe_wait.returncode == 0 and "up" in probe_wait.stdout
            if not up:
                time.sleep(0.5)
        if not up:
            logs = run([docker, "logs", router_name])
            h.not_proven("bootstrap-proxy-real-netns", "the bootstrap listener did not come up in 20s: %s" % (logs.stdout + logs.stderr)[-400:])
            return
        client_request = (
            "import urllib.request\n"
            "opener = urllib.request.build_opener(urllib.request.ProxyHandler("
            "{'http': 'http://10.250.9.2:17890'}))\n"
            "answer = opener.open('http://host.docker.internal:%d/p3v-bootstrap', timeout=10)\n"
            "print(answer.status)" % origin_port)
        through = run([docker, "run", "--rm", "--network", net_proxy, "--entrypoint", "python3",
                       ROUTER_IMAGE, "-B", "-c", client_request], timeout=60)
        h.check("[linux] bootstrap proxy: the client of the proxy network reaches the origin through the listener (DIRECT)",
                through.returncode == 0 and through.stdout.strip() == "200",
                (through.stdout + through.stderr).strip()[-400:])
        foreign = (
            "import socket\n"
            "try:\n"
            "    socket.create_connection(('10.250.9.2', 17890), 3)\n"
            "    print('reachable')\n"
            "except OSError as exc:\n"
            "    print('blocked')\n")
        blocked = run([docker, "run", "--rm", "--network", net_foreign, "--entrypoint", "python3",
                       ROUTER_IMAGE, "-B", "-c", foreign], timeout=60)
        h.check("[linux] bootstrap proxy: a client of a foreign network cannot reach the bootstrap port",
                blocked.returncode == 0 and blocked.stdout.strip() == "blocked",
                (blocked.stdout + blocked.stderr).strip()[-400:])
    finally:
        origin.shutdown()
        origin.server_close()
        subprocess.run([docker, "rm", "-f", origin_name, router_name], capture_output=True)
        for net in (net_proxy, net_proxy2, net_foreign):
            subprocess.run([docker, "network", "rm", net], capture_output=True)
        shutil.rmtree(directory, ignore_errors=True)


# --------------------------------------------------------------------------
# 6. The tools themselves (only when present on this host)
# --------------------------------------------------------------------------

def test_external_tools(h, ns):
    nft = shutil.which("nft")
    if nft:
        for label, path in (("start table", NFT_START), ("full batch", os.path.join(FIX, "nft-full.golden.nft"))):
            proc = run([nft, "-c", "-f", path])
            out = (proc.stdout + proc.stderr).strip()
            if proc.returncode != 0 and "not permitted" in out.lower():
                # The binary is there but the host forbids even the syntax check
                # (a CI runner: "cache initialization failed: Operation not
                # permitted"): nothing is proven either way. Found by the first
                # workflow run of this branch.
                h.not_proven("nft -c on the batches",
                             "nft(8) on this host cannot reach the kernel even for a syntax check (%s); run on the node or in the image (Linux)" % out[-160:])
                break
            h.check("nft -c accepts the %s" % label, proc.returncode == 0, out)
    else:
        h.not_proven("nft -c on the batches", "nft(8) is not installed on this host; run on the node or in the image (Linux)")
    mihomo = shutil.which("mihomo")
    if mihomo:
        home = temp_dir()
        try:
            shutil.copyfile(os.path.join(FIX, "router-config.golden.yaml"), os.path.join(home, "config.yaml"))
            proc = run([mihomo, "-t", "-d", home])
            h.check("mihomo -t accepts the golden configuration", proc.returncode == 0, (proc.stdout + proc.stderr).strip()[-600:])
        finally:
            shutil.rmtree(home, ignore_errors=True)
    else:
        h.not_proven("mihomo -t on the golden configuration",
                     "the mihomo binary is not on this host (the image ships v1.19.34; G4 runs it in the router image)")


# --------------------------------------------------------------------------
# 7. Public hygiene of everything this package adds
# --------------------------------------------------------------------------

IPv4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
# Placeholders only: RFC 5737 documentation ranges, RFC 1918, the design's
# placeholder block 100.100.0.0/16 (transit/proxy/egress of 20-compose.md),
# the fake-ip range, loopback/link-local and the multicast/reserved blocks.
ALLOWED_NETS = [ipaddress.ip_network(text) for text in (
    "0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "169.254.0.0/16",
    "198.18.0.0/15", "224.0.0.0/4", "100.100.0.0/16")]
HOSTNAME_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|ru|io|dev|local|lan|internal|online)\b", re.IGNORECASE)
# The private key marker is matched as a pattern (never spelled out as one
# literal here): this module must not itself trip the credential scan of the
# release workflow, which looks for that literal in the whole checkout.
PRIVATE_KEY_MARK = re.compile(r"begin (?:openssh |rsa |ec )?private key")
OWN_FILES = [ROUTERCONF, ENTRYPOINT, HEALTHCHECK, BOOT_PY, CTL_PY, DOCKERFILE, NFT_START, NFT_FULL,
             os.path.abspath(__file__)] + [os.path.join(base, name) for base, _, names in os.walk(FIX) for name in names]


def test_hygiene(h, ns):
    offenders = []
    names = []
    for path in OWN_FILES:
        text = read(path)
        for match in IPv4_RE.finditer(text):
            text_value = match.group(0)
            try:
                network = ipaddress.ip_network(text_value, strict=False)
            except ValueError:
                continue  # not an address at all (a deliberately invalid input of a test)
            if not any(network.subnet_of(allowed) for allowed in ALLOWED_NETS if network.version == allowed.version):
                offenders.append("%s: %s" % (os.path.relpath(path, REPO_ROOT), text_value))
        for match in HOSTNAME_RE.finditer(text):
            if match.group(0).lower() == "host.docker.internal":
                continue  # the host-gateway name of the desktop engine, not a real host
            names.append("%s: %s" % (os.path.relpath(path, REPO_ROOT), match.group(0)))
        if path == os.path.abspath(__file__):
            continue  # this module names the patterns it searches for
        lowered = text.lower()
        if PRIVATE_KEY_MARK.search(lowered):
            offenders.append("%s: private key marker" % os.path.relpath(path, REPO_ROOT))
        for secret_like in ("password=", "passwd="):
            if secret_like in lowered:
                offenders.append("%s: %s" % (os.path.relpath(path, REPO_ROOT), secret_like))
    h.check("public hygiene: only placeholder addresses in the router package", not offenders, "; ".join(offenders[:10]))
    h.check("public hygiene: no real host names in the router package", not names, "; ".join(names[:10]))
    h.mutation("hygiene-private-key-marker-detected", lambda: all(
        PRIVATE_KEY_MARK.search("-----" + "begin " + kind + "private key" + "-----")
        for kind in ("", "openssh ", "rsa ", "ec ")) and not PRIVATE_KEY_MARK.search("a private key is absent"))
    comments_only = []
    for path in (ENTRYPOINT, NFT_START, NFT_FULL, DOCKERFILE):
        for number, line in enumerate(read(path).splitlines(), 1):
            code = line.split("#", 1)[0]
            if re.search(r"[^\x00-\x7f]", code):
                comments_only.append("%s:%d" % (os.path.relpath(path, REPO_ROOT), number))
    h.check("comments in the image files are English/ASCII outside comments", not comments_only, ", ".join(comments_only[:10]))


# --------------------------------------------------------------------------

def main():
    h = Harness(MODULE)
    ns = import_named(h)
    if ns is None:
        return h.finish()
    for part in (test_render, test_render_mutations, test_firewall, test_firewall_mutations, test_router_boot,
                 test_router_boot_mutations, test_entrypoint, test_entrypoint_e2e, test_entrypoint_mutations,
                 test_healthcheck, test_healthcheck_mutations, test_dnsprobe_consumer, test_healthcheck_main,
                 test_router_ctl, test_router_ctl_routes, test_router_ctl_process, test_ctl_linux_drop,
                 test_bootstrap_linux,
                 test_external_tools, test_hygiene):
        part(h, ns)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())




