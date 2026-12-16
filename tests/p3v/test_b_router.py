#!/usr/bin/env python3
"""B — the policy router: routerconf, nftables table, entrypoint, healthcheck.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS (named textual) — the golden mihomo configuration of the
   active set, the golden nft batches (start table and full table), the key
   set of the configuration against the sources of the pinned commit
   (fixtures/p3v/b/mihomo-keys.txt), the text of entrypoint.sh (first
   action, no /proc/sys write, no privileged) and of the Dockerfile.
2. MUTATION SELF-TESTS — broken copies of routerconf.py, of the nft
   template, of the nft listing and of the entrypoint must turn the
   matching detector red; the summary prints executed/rejected counts.
3. BEHAVIOURAL — render on synthetic profiles (set equality of the fake-ip
   filter and the routing rules, order, one outbound per profile, sorted
   direct prefixes, determinism, validation of inputs); render_firewall and
   the readbacks on samples; router_boot.py in-process with PATH mocks
   (happy path and every named refusal); entrypoint.sh end-to-end with PATH
   mocks (order of actions, refusals, mihomo never started after one); the
   healthcheck DNS client against a UDP responder of this process and its
   verdict function on facts.

NOT PROVEN on this host (macOS): `nft -c` on the batches, `mihomo -t` on the
golden configuration (both only when the binary exists), the real netns
(T1, T3, T11, T13 of the design), and the text formats of `ip`/`nft` on the
pinned node — the samples here are the formats documented by the tools.
Needs PyYAML and jsonschema (the isolated environment), else NOT PROVEN.
"""

import contextlib
import importlib
import importlib.machinery
import importlib.util
import ipaddress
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
import types

from _harness import (Harness, LIBRARY_REASON, load_vpnlib, read, read_bytes, run, write_text,
                      temp_dir, mutated_file, REPO_ROOT, VPNLIB_PARENT, DEPLOY_PROFILES, FIXTURES, PYTHON)

MODULE = "b_router"
FIX = os.path.join(FIXTURES, "b")
ROUTER_DIR = os.path.join(REPO_ROOT, "image", "vpn", "router")
ENTRYPOINT = os.path.join(ROUTER_DIR, "entrypoint.sh")
HEALTHCHECK = os.path.join(ROUTER_DIR, "router-healthcheck")
DNSPROBE = os.path.join(VPNLIB_PARENT, "vpnlib", "dnsprobe.py")
BOOT_PY = os.path.join(ROUTER_DIR, "router_boot.py")
DOCKERFILE = os.path.join(ROUTER_DIR, "Dockerfile")
NFT_START = os.path.join(ROUTER_DIR, "nft", "00-forward-drop.nft")
NFT_FULL = os.path.join(ROUTER_DIR, "nft", "10-router-full.nft")
ROUTERCONF = os.path.join(VPNLIB_PARENT, "vpnlib", "routerconf.py")

ROUTER_IP = "100.100.0.2"
TRANSIT_IFACE = "eth1"
CONNECTED = ["100.100.1.0/24", "172.23.0.0/16", "100.100.2.0/24", "100.100.0.0/24"]
SET_DESCRIPTOR_ACTIVE = "db69d5ded35a17dc"   # frozen by A1 for the active set
SET_DESCRIPTOR_PANEL = "d42ff05ace1388e5"    # local corp2 + panel vpn-manifest-corp1 (port 1081)

NFT_PROBE_NAMES = ("nft -c", "mihomo -t")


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
    """``(vpnlib, routerconf, router_boot, healthcheck, yaml)`` or None when
    the library stack is missing (reported NOT PROVEN)."""
    vpnlib = load_vpnlib(h)
    if vpnlib is None:
        return None
    manifest = importlib.import_module("vpnlib.manifest")
    routerconf = importlib.import_module("vpnlib.routerconf")
    router_boot = load_module("p3v_router_boot", BOOT_PY)
    healthcheck = load_module("p3v_router_healthcheck", HEALTHCHECK)
    yaml = importlib.import_module("yaml")
    return types.SimpleNamespace(vpnlib=vpnlib, manifest=manifest, routerconf=routerconf,
                                 router_boot=router_boot, healthcheck=healthcheck, yaml=yaml)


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
  "tuntap del") exit 0 ;;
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
  -d) echo "mihomo double: foreground run is out of scope of the test"; exit 0 ;;
esac
echo "mihomo double: unexpected arguments: $*" >&2
exit 99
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
        # Taken before any test swaps os.environ: the doubles need cat(1).
        self.base_path = os.environ.get("PATH", os.defpath)
        for path in (self.bin, self.state, self.run_dir, self.nft_dir):
            os.mkdir(path)
        for name, text in (("ip", MOCK_IP), ("nft", MOCK_NFT), ("mihomo", MOCK_MIHOMO)):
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

    def env(self, extra=None):
        env = dict(os.environ)
        if os.path.exists(self.log):
            os.unlink(self.log)
        env["PATH"] = self.bin + os.pathsep + os.path.dirname(PYTHON) + os.pathsep + self.base_path
        env["PYTHONPATH"] = VPNLIB_PARENT
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["G9S_TEST_LOG"] = self.log
        env["G9S_TEST_STATE"] = self.state
        for key in ("G9S_TEST_TUN_FAIL", "G9S_TEST_PROBE_FAIL", "G9S_TEST_MIHOMO_FAIL", "G9S_TEST_START_FAIL",
                    "G9S_ROUTER_IP", "G9S_SET_DESCRIPTOR"):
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


def run_boot(ns, sandbox, extra_env=None):
    """``router_boot.main()`` in-process against the sandbox: returns
    ``(rc, stdout, stderr, calls)``."""
    import contextlib
    import io
    out, err = io.StringIO(), io.StringIO()
    env = dict(os.environ)
    for key in ("G9S_ROUTER_IP", "G9S_SET_DESCRIPTOR"):
        env.pop(key, None)
    env.update(sandbox.env(extra_env))
    saved = dict(os.environ)
    os.environ.clear()
    os.environ.update(env)
    try:
        with patched(ns.router_boot, PANEL_DIR=sandbox.panel, LOCAL_DIR=sandbox.profiles, RUN_DIR=sandbox.run_dir,
                     CONFIG_PATH=os.path.join(sandbox.run_dir, "config.yaml"),
                     API_SECRET_PATH=os.path.join(sandbox.run_dir, "api-secret"),
                     FIREWALL_PATH=os.path.join(sandbox.run_dir, "router-full.nft"),
                     NFT_TEMPLATE=os.path.join(sandbox.nft_dir, "10-router-full.nft"),
                     IP_FORWARD_PATH=sandbox.forward_path):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = ns.router_boot.main()
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return rc, out.getvalue(), err.getvalue(), sandbox.calls()


BOOT_ENV = {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_ACTIVE}


# --------------------------------------------------------------------------
# Synthetic profiles (placeholders only) for the behavioural render probes
# --------------------------------------------------------------------------

def profile(pid, exact=(), suffix=(), cidrs=(), xexact=(), xsuffix=(), xcidrs=(), address="100.100.9.3", port=1080):
    return types.SimpleNamespace(id=pid, route_domains_exact=tuple(exact), route_domains_suffix=tuple(suffix),
                                 route_cidrs=tuple(cidrs), exception_domains_exact=tuple(xexact),
                                 exception_domains_suffix=tuple(xsuffix), exception_cidrs=tuple(xcidrs),
                                 listener_address=address, listener_port=port)


ALPHA = profile("alpha", exact=["git.alpha.example"], suffix=["alpha.example", "tools.alpha.example"],
                cidrs=["10.250.0.0/16", "192.0.2.128/25"], xexact=["public.alpha.example"], xcidrs=["10.250.7.0/24"])
BETA = profile("beta", exact=["app.beta.example"], cidrs=["10.251.0.0/24"], xsuffix=["public.beta.example"],
               address="100.100.10.3")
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
        return load_module("p3v_routerconf_mutated", mutated)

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


def full_structure(text):
    """The full template: atomic batch, policy drop in both chains, both
    accept rules of the TUN path, the reject rules, no extra rule."""
    if first_command(text) != "destroy table inet g9s_router":
        return False
    needed = ['iifname @TRANSIT_IFACE@ oifname "g9s-tun" accept',
              'iifname "g9s-tun" oifname @TRANSIT_IFACE@ accept',
              FORWARD_DECL, INPUT_DECL,
              'iifname "lo" accept',
              'iifname @TRANSIT_IFACE@ ip daddr @ROUTER_IP@ tcp dport 53 accept',
              'iifname @TRANSIT_IFACE@ ip daddr @ROUTER_IP@ udp dport 53 accept',
              'iifname @TRANSIT_IFACE@ ip protocol icmp accept',
              'ct state established,related accept']
    if any(item not in text for item in needed):
        return False
    if text.count("reject with icmpx type admin-prohibited") != 2 or text.count("policy accept") != 0:
        return False
    if "@TRANSIT_IFACE@" not in text or "@ROUTER_IP@" not in text or "@TUN_IFACE@" in text:
        return False
    return len([line for line in text.split("chain forward {", 1)[1].split("}", 1)[0].splitlines()
                if line.strip() and not line.strip().startswith(("#", "type"))]) == 3


def test_firewall(h, ns):
    rc = ns.routerconf
    h.check("TEXTUAL-PIN golden start table (image file == fixture)", read(NFT_START) == read(os.path.join(FIX, "nft-start.golden.nft")))
    h.check("TEXTUAL-PIN golden full batch (render of the image template == fixture)",
            rc.render_firewall(read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP) == read(os.path.join(FIX, "nft-full.golden.nft")))
    h.check("start table: atomic batch, one chain, policy drop, no rule", start_structure(read(NFT_START)), read(NFT_START))
    h.check("full template: structure of review delta RB-1", full_structure(read(NFT_FULL)), read(NFT_FULL))
    rendered = rc.render_firewall(read(NFT_FULL), TRANSIT_IFACE, ROUTER_IP)
    h.check("rendered full batch: both directions of the TUN path accepted",
            FORWARD_ACCEPT in rendered and REVERSE_ACCEPT in rendered, rendered)
    h.check("rendered full batch: no placeholder left and both chains drop",
            "@TRANSIT_IFACE@" not in rendered and "@ROUTER_IP@" not in rendered and rendered.count("policy drop;") == 2)
    h.equal("rendered full batch: atomic (destroy is the first command)", first_command(rendered), "destroy table inet g9s_router")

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
             rc.render_firewall, read(NFT_FULL).replace("@ROUTER_IP@", "@OTHER@"), TRANSIT_IFACE, ROUTER_IP)

    # Structural readback on the documented `nft list table` format.
    listing = read(os.path.join(FIX, "nft-list.sample.txt"))
    h.equal("check_ruleset accepts the expected listing", rc.check_ruleset(listing, TRANSIT_IFACE, ROUTER_IP), [])
    h.check("check_ruleset accepts a listing with other counter values",
            rc.check_ruleset(listing.replace("packets 0 bytes 0", "packets 17 bytes 1234"), TRANSIT_IFACE, ROUTER_IP) == [])
    h.check("check_ruleset refuses the start table listing (input chain absent)",
            "chain input is absent" in rc.check_ruleset(
                "table inet g9s_router {\n\tchain forward {\n\t\t%s\n\t}\n}\n" % FORWARD_DECL, TRANSIT_IFACE, ROUTER_IP))
    h.check("check_ruleset refuses an empty ruleset", rc.check_ruleset("", TRANSIT_IFACE, ROUTER_IP) == ["table inet g9s_router is absent"])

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
               lambda: bool(rc.check_ruleset(listing_without(rev_line), TRANSIT_IFACE, ROUTER_IP)))
    h.mutation("a-reverse-accept-removed (template structure)",
               lambda: not full_structure(template.replace(
                   '    iifname "g9s-tun" oifname @TRANSIT_IFACE@ accept comment "processed by mihomo -> client"\n', "")))
    h.mutation("a-reverse-accept-removed (golden batch)",
               lambda: rc.render_firewall(template.replace(
                   '    iifname "g9s-tun" oifname @TRANSIT_IFACE@ accept comment "processed by mihomo -> client"\n', ""),
                   TRANSIT_IFACE, ROUTER_IP) != read(os.path.join(FIX, "nft-full.golden.nft")))
    h.mutation("forward-accept-removed (readback)",
               lambda: bool(rc.check_ruleset(listing_without(fwd_line), TRANSIT_IFACE, ROUTER_IP)))
    h.mutation("policy-accept-in-forward (readback)",
               lambda: bool(rc.check_ruleset(listing.replace(FORWARD_DECL, FORWARD_DECL.replace("drop", "accept")),
                                             TRANSIT_IFACE, ROUTER_IP)))
    h.mutation("policy-accept-in-input (readback)",
               lambda: bool(rc.check_ruleset(listing.replace(INPUT_DECL, INPUT_DECL.replace("drop", "accept")),
                                             TRANSIT_IFACE, ROUTER_IP)))
    h.mutation("policy-accept-in-forward (template structure)",
               lambda: not full_structure(template.replace(FORWARD_DECL, FORWARD_DECL.replace("drop", "accept"))))
    h.mutation("extra-rule-in-forward (rule count)",
               lambda: bool(rc.check_ruleset(listing.replace(fwd_line, "\t\ttcp dport 22 accept\n" + fwd_line),
                                             TRANSIT_IFACE, ROUTER_IP)))
    h.mutation("reject-removed (readback)",
               lambda: bool(rc.check_ruleset(listing.replace("\t\tcounter packets 0 bytes 0 reject with icmpx type admin-prohibited comment \"forwarded leak attempt\"\n", ""),
                                             TRANSIT_IFACE, ROUTER_IP)))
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
        for path, mode in ((config_path, 0o600), (secret_path, 0o600), (batch_path, 0o644)):
            h.check("boot: mode of %s" % os.path.basename(path),
                    os.path.exists(path) and stat.S_IMODE(os.stat(path).st_mode) == mode,
                    "missing" if not os.path.exists(path) else oct(stat.S_IMODE(os.stat(path).st_mode)))
        if not os.path.exists(config_path):
            return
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
    panel_dir = Sandbox(local_dir=os.path.join(FIX, "profiles-local"), panel_dir=os.path.join(FIX, "panel"))
    try:
        code, out, err, calls = run_boot(ns, panel_dir, {"G9S_ROUTER_IP": ROUTER_IP, "G9S_SET_DESCRIPTOR": SET_DESCRIPTOR_PANEL})
        h.check("boot: the panel manifest wins over the local bind (descriptor of the panel set)", code == 0, err[-400:])
        h.check("boot: manifest-source lines name panel and local",
                "manifest-source: corp1=panel sha256=" in out and "manifest-source: corp2=local sha256=" in out, out)
        doc = ns.yaml.safe_load(read(os.path.join(panel_dir.run_dir, "config.yaml")))
        corp1 = [p for p in doc["proxies"] if p["name"] == "TUNNEL-corp1"][0]
        h.equal("boot: the outbound follows the panel manifest (port 1081)", corp1["port"], 1081)
        refused(h, ns, panel_dir, BOOT_ENV, "descriptor-drift", "the local set's descriptor with a panel file present", "V140")
        os.remove(os.path.join(panel_dir.panel, "vpn-manifest-corp1"))
        os.mkdir(os.path.join(panel_dir.panel, "vpn-manifest-corp1"))
        refused(h, ns, panel_dir, BOOT_ENV, "manifest-source", "panel candidate is a directory, not a regular file")
    finally:
        panel_dir.cleanup()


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

    def refuses(module, local_dir, env, prepare=None):
        """True when ``module.main()`` refuses (rc 1) on the given sandbox."""
        box = Sandbox(local_dir=local_dir) if local_dir else Sandbox()
        try:
            if prepare:
                prepare(box)
            with patched(module, PANEL_DIR=box.panel, LOCAL_DIR=box.profiles, RUN_DIR=box.run_dir,
                         CONFIG_PATH=os.path.join(box.run_dir, "config.yaml"),
                         API_SECRET_PATH=os.path.join(box.run_dir, "api-secret"),
                         FIREWALL_PATH=os.path.join(box.run_dir, "router-full.nft"),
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
    h.mutation("route-shadowed-check-removed", lambda: not shadowed_refused(broken(
        "manifest.load_and_validate(paths, direct_prefixes=connected,",
        "manifest.load_and_validate(paths, direct_prefixes=(),")))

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
        '    problems = routerconf.check_ruleset(listing, transit_iface, router_ip)\n'
        '    if problems:\n        raise BootError("firewall-readback", "; ".join(problems))\n', "")))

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
                                                             "PROBE_TUN=", "PROBE_TABLE=", "log()", "die()"))):
        index += 1
    return lines[index].strip() if index < len(lines) else ""


def stage_entrypoint(sandbox):
    """Copies of entrypoint.sh and router_boot.py with the image paths
    pointed at the sandbox (the path literals are replaced, nothing else);
    returns ``(entrypoint, boot)`` paths."""
    entry = os.path.join(sandbox.root, "entrypoint.sh")
    boot = os.path.join(sandbox.root, "router_boot.py")
    text = read(ENTRYPOINT)
    for old, new in (("NFT_DIR=/etc/g9s/nft", "NFT_DIR=" + sandbox.nft_dir),
                     ("RUN_DIR=/run/g9s-mihomo", "RUN_DIR=" + sandbox.run_dir),
                     ("BOOT=/usr/local/lib/g9svpn/router_boot.py", "BOOT=" + boot),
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
            'ip tuntap add dev "$PROBE_TUN" mode tun' in text and 'ip tuntap del dev "$PROBE_TUN"' in text
            and "ct mark set 0x2023" in text and 'nft destroy table inet "$PROBE_TABLE"' in text)
    h.check("TEXTUAL-PIN entrypoint: no iptables, no ip_forward sysctl, exec mihomo last",
            body.rstrip().splitlines()[-1] == 'exec mihomo -d "$RUN_DIR"' and "iptables" not in body)
    h.check("TEXTUAL-PIN entrypoint: capability-probe and start are named refusals",
            'die "capability-probe:' in text and 'die "start: router_boot.py refused' in text and 'die "run-dir:' in text)
    tokens = ('nft -f "$START_TABLE"', "ip tuntap add", "nft -f -", 'python3 "$BOOT"', 'exec mihomo -d "$RUN_DIR"')
    positions = [without_comments(text).index(token) for token in tokens]
    h.check("TEXTUAL-PIN entrypoint order: start table, probe, boot, exec", positions == sorted(positions), str(positions))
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
    h.check("TEXTUAL-PIN Dockerfile: every file of the router directory is copied",
            all(("image/vpn/router/" + name) in instructions for name in
                ("entrypoint.sh", "router-healthcheck", "router_boot.py", "nft/00-forward-drop.nft", "nft/10-router-full.nft")))
    h.equal("TEXTUAL-PIN router directory holds exactly the shipped files",
            sorted(os.path.relpath(os.path.join(base, name), ROUTER_DIR) for base, _, names in os.walk(ROUTER_DIR) for name in names),
            ["Dockerfile", "entrypoint.sh", "nft/00-forward-drop.nft", "nft/10-router-full.nft", "router-healthcheck", "router_boot.py"])


def test_entrypoint_e2e(h, ns):
    sandbox = Sandbox()
    try:
        rc, out, err, calls = run_entrypoint(sandbox, BOOT_ENV)
        h.check("entrypoint e2e: healthy start exits through the mihomo exec (mock)", rc == 0, "rc=%d stderr=%r" % (rc, err[-500:]))
        h.equal("entrypoint e2e: first action is the start table, then the probe, then the boot",
                calls[:6], ["nft -f " + os.path.join(sandbox.nft_dir, "00-forward-drop.nft"),
                            "ip tuntap add dev g9s-probe mode tun",
                            "ip tuntap del dev g9s-probe",
                            "nft -f -",
                            "nft destroy table inet g9s_probe",
                            "ip -o -4 addr show"])
        h.equal("entrypoint e2e: last action is exec mihomo -d", calls[-1], "mihomo -d " + sandbox.run_dir)
        h.equal("entrypoint e2e: the whole ordered action log", len(calls), 13)
        h.check("entrypoint e2e: the start table is loaded before anything else is touched",
                out.index("forward-drop:") < out.index("capability-probe:") < out.index("router-boot:"))
        h.check("entrypoint e2e: configuration, secret and batch exist on the tmpfs",
                os.path.exists(os.path.join(sandbox.run_dir, "config.yaml")) and os.path.exists(os.path.join(sandbox.run_dir, "api-secret"))
                and os.path.exists(os.path.join(sandbox.run_dir, "router-full.nft")))
        h.check("entrypoint e2e: the entrypoint never writes ip_forward itself",
                read(sandbox.forward_path) == "1\n")

        rc, out, err, calls = run_entrypoint(sandbox, dict(BOOT_ENV, G9S_TEST_START_FAIL="1"))
        h.check("entrypoint e2e: the start table cannot be loaded -> forward-drop, nothing else runs",
                rc == 1 and "FATAL: forward-drop:" in err and calls == ["nft -f " + os.path.join(sandbox.nft_dir, "00-forward-drop.nft")],
                "rc=%d calls=%r" % (rc, calls))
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
            "privileged" not in without_comments(broken('exec mihomo -d "$RUN_DIR"', 'exec privileged mihomo -d "$RUN_DIR"')).lower()))
        h.mutation("probe-tun-skipped", lambda: "ip tuntap add" not in broken(
            'if ! ip tuntap add dev "$PROBE_TUN" mode tun; then', 'if ! true; then'))
        h.mutation("boot-refusal-swallowed", lambda: not (
            'python3 "$BOOT" || die' in broken('python3 "$BOOT" || die "start: router_boot.py refused the start (the router-boot FATAL line above names the cause)"',
                                                 "python3 \"$BOOT\" || true")))
        h.mutation("probe-table-leaked", lambda: not (
            'nft destroy table inet "$PROBE_TABLE" || die' in broken('nft destroy table inet "$PROBE_TABLE" || die "capability-probe: cannot remove the probe nft table $PROBE_TABLE"',
                                                                        "true")))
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
    temporary tree, the DNS answers from the responder of this process."""
    import contextlib
    import io
    hc = ns.healthcheck
    responder = Responder({"g9s-route-probe.invalid": (0, ["198.18.0.7"]), "devbox": (0, ["172.23.0.5"])})
    responder.start()
    sandbox = Sandbox()
    try:
        addr = read(sandbox.listing("ip-addr.txt"))
        write_text(sandbox.listing("ip-addr.txt"), "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n" + addr)
        write_text(sandbox.listing("nft-list.txt"), read(sandbox.listing("nft-list.txt")).replace(TRANSIT_IFACE, "lo").replace(ROUTER_IP, "127.0.0.1"))
        net_dir = os.path.join(sandbox.root, "net")
        os.makedirs(os.path.join(net_dir, "g9s-tun"))

        def run_main(extra_patch=None):
            patches = dict(NET_PATH=net_dir, IP_FORWARD_PATH=sandbox.forward_path, DNS_PORT=responder.port, DNS_TIMEOUT=0.5)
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
        responder.close()


# --------------------------------------------------------------------------
# 6. The tools themselves (only when present on this host)
# --------------------------------------------------------------------------

def test_external_tools(h, ns):
    nft = shutil.which("nft")
    if nft:
        for label, path in (("start table", NFT_START), ("full batch", os.path.join(FIX, "nft-full.golden.nft"))):
            proc = run([nft, "-c", "-f", path])
            h.check("nft -c accepts the %s" % label, proc.returncode == 0, (proc.stdout + proc.stderr).strip())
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
OWN_FILES = [ROUTERCONF, ENTRYPOINT, HEALTHCHECK, BOOT_PY, DOCKERFILE, NFT_START, NFT_FULL,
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
                 test_external_tools, test_hygiene):
        part(h, ns)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())




