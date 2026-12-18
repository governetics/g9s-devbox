#!/usr/bin/env python3
"""D — sidecar: front configuration, kill-switch, supervisor logic, adapters,
hook, launcher, dummy driver, health check, control endpoint, PTY, code path.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS — golden files of the front configuration and of the
   kill-switch table; Dockerfile pins; no ``privileged``, no second proxy
   server; public hygiene over the package and its fixtures.
2. MUTATION SELF-TESTS — every pin and every checker goes red on a broken
   copy of the real module (frontconf, killswitch, supervisor, adapters,
   linuxnet, pty_driver); the summary prints how many executed and how many
   rejected.
3. BEHAVIOURAL — supervisor transitions as pure logic with injected events
   and time (the table of 61-control-plane.md section 4 and the recovery
   loop RB-7); the control endpoint on loopback (codes, bodies, the client
   address, the command queue of RB-A2-06); the driver's terminal (RB-A2-05:
   the code only after the prompt, echo off, early prompt and prompt timeout
   with the code never sent); the rate limit (B-A2-09); ``redact``;
   ``last-exit.json`` (RB-A2-01); the materialised driver directory
   (B-A2-13); kill-switch readback against a kernel-style listing; OpenVPN
   adaptation on synthetic
   configs; the hook proven not to touch the network (a sandbox ``ip`` that
   records every call, L-001); the launcher proven to keep the login out of
   the process command line (``/proc`` where it exists); the dummy's DNS and
   HTTP answers on loopback sockets; the health check exit codes.

NOT PROVEN on macOS/arm64: the TUN device of the dummy driver, the kill-switch
load and the routes (``nft``/``ip`` with ``NET_ADMIN``), the real cpyvpn entry
point and its prompts on the supervisor's terminal — all need the images on
the stand (the prompts are proven against the dummy with the text of ``ma.py``
only; the question of the gateway is proven on the node against the terminal
UI of the pinned driver, without the gateway — 2026-12-17).
"""

import contextlib
import dataclasses
import errno
import importlib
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
import urllib.error
import urllib.request

from _harness import (Harness, LIBRARY_REASON, load_vpnlib, run, read, read_bytes, write_text,
                      write_bytes, temp_dir, REPO_ROOT, DEPLOY_PROFILES, DEPLOY_EXAMPLES,
                      FIXTURES, PYTHON, mutated_file)

MODULE = "d_sidecar"
IMAGE_VPN = os.path.join(REPO_ROOT, "image", "vpn")
SIDE_DIR = os.path.join(IMAGE_VPN, "sidecar")
VPNLIB_DIR = os.path.join(IMAGE_VPN, "vpnlib")
FIX_D = os.path.join(FIXTURES, "d")
GOLDEN = os.path.join(FIX_D, "golden")
OVPN = os.path.join(FIX_D, "ovpn")
PROFILES = {
    "corp1": os.path.join(DEPLOY_PROFILES, "corp1.yaml"),
    "corp2": os.path.join(DEPLOY_PROFILES, "corp2.yaml"),
    "dummy": os.path.join(DEPLOY_EXAMPLES, "dummy.yaml"),
    "egress": os.path.join(DEPLOY_EXAMPLES, "egress.yaml"),
}
# Synthetic credentials of the test corpus only.
AUTH = b"placeholder-user\nplaceholder-pass\n"
LOGIN, PASSWORD = "placeholder-user", "placeholder-pass"
# Synthetic one-time code of the test corpus (never a real one).
CODE = "123456"
CTL_PORT = 9900
CROSS_PINS = {"eth0": "eth1"}  # proxy and egress interface names of the golden files

DATA_SUFFIXES = frozenset(["yaml", "yml", "json", "txt", "ovpn", "conf", "env", "ini"])
DOMAIN_TOKEN = re.compile(r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,})(?![A-Za-z0-9_-])")
IP_TOKEN = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])")
FILE_SUFFIXES = frozenset(["py", "json", "yaml", "yml", "ovpn", "txt", "md", "sh", "conf", "cfg",
                           "service", "example", "invalid", "nft", "openvpn", "cpyvpn", "dummy", "crt", "key"])
# Upstream source of the pinned driver package (a public code host, not a
# host of the client contour) and the standard schema dialect identifier.
EXACT_ALLOWED = frozenset(["json-schema.org", "gitlab.com"])
ALLOWED_NETWORKS = [ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "100.100.0.0/16", "127.0.0.0/8", "255.255.255.0/24", "0.0.0.0/8")]  # the last two: netmasks and the default prefix
PUBLIC_TLDS = frozenset(["com", "net", "org", "io", "ru", "edu", "gov", "dev", "cloud", "co", "me", "tv", "info", "biz", "name", "cz", "de", "uk", "su"])

SIDE_FILES = ["supervisor.py", "hook.py", "cpyvpn_launch.py", "killswitch.py", "linuxnet.py", "pty_driver.py",
              "vpn-healthcheck", "adapters/__init__.py", "adapters/openvpn.py", "adapters/cpyvpn.py",
              "adapters/dummy.py", "dummy/dummy_driver.py", "dummy/g9s-dummy-ctl"]


class Sidecar:
    """The package modules imported by path (the image layout puts them next
    to vpnlib; here the repository tree is used as is)."""

    def __init__(self, harness):
        self.vpnlib = load_vpnlib(harness)
        for entry in (SIDE_DIR, IMAGE_VPN):
            if entry not in sys.path:
                sys.path.insert(0, entry)
        self.frontconf = importlib.import_module("vpnlib.frontconf")
        self.killswitch = importlib.import_module("killswitch")
        self.linuxnet = importlib.import_module("linuxnet")
        self.supervisor = importlib.import_module("supervisor")
        self.adapters = importlib.import_module("adapters")
        self.pty = importlib.import_module("pty_driver")
        self.profiles = {}
        for pid, path in PROFILES.items():
            self.profiles[pid] = self.vpnlib.load_and_validate([path])[0]

    def profile(self, pid, **changes):
        return dataclasses.replace(self.profiles[pid], **changes)


_MUTANTS = [0]


def load_mutant(source_path, old, new):
    """A copy of ``source_path`` with one text mutation, importable under a
    fresh module name (a mutation that did not apply is not a mutation)."""
    source = read(source_path)
    if old not in source:
        raise ValueError("mutation target not found in %s: %r" % (source_path, old))
    _MUTANTS[0] += 1
    name = "p3v_mut_%d" % _MUTANTS[0]
    directory = tempfile.mkdtemp(prefix="mut-", dir=temp_dir())
    target = os.path.join(directory, os.path.basename(source_path))
    write_text(target, source.replace(old, new, 1))
    spec = importlib.util.spec_from_file_location(name, target)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def mutate(h, name, source_path, old, new, detector):
    try:
        mutant = load_mutant(source_path, old, new)
    except ValueError as exc:
        h.fail("mutation-" + name, "mutation is not applicable: %s" % exc)
        return
    h.mutation(name, lambda: detector(mutant))


def parse(text):
    import yaml
    return yaml.safe_load(text)


# ---- supervisor scenarios ---------------------------------------------------

def play(core, steps):
    """Feeds ``steps`` to a ``Core`` and returns the actions of every step
    flattened, with the tick outputs included: ``[("connect", Action), ...]``
    where the first element names the step that produced the action."""
    trace = []
    for step in steps:
        kind, *rest = step
        if kind == "start":
            actions = core.start(rest[0], rest[1] if len(rest) > 1 else None)
        elif kind == "event":
            actions = core.event(rest[0], rest[1], rest[2] if len(rest) > 2 else None)
        elif kind == "tick":
            actions = core.tick(rest[0])
        elif kind in ("command-connect", "command-stop"):
            actions = core.command(kind[len("command-"):], rest[0])[1]
        else:
            raise ValueError(kind)
        trace += [(kind, action) for action in actions]
    return trace


def names(trace):
    return [action.kind for _step, action in trace]


CONNECT = {"event": "connect", "tun": "tap0", "ip": {"local": "10.250.0.5", "gateway": "10.250.0.1"}}
CONNECT_SNXTUN = {"event": "connect", "tun": "snxtun", "ip": {"local": "10.251.0.7", "masklen": 32}}


def bring_up(core, t0, connect=CONNECT):
    """connect -> routes ok -> tunnel canary ok -> listener ok; returns trace."""
    steps = [("event", "connect", t0 + 1, connect), ("event", "routes-ok", t0 + 1),
             ("event", "canary-tunnel-ok", t0 + 2, 12), ("event", "listener-ok", t0 + 2)]
    return play(core, steps)


def recover(core, t0):
    """routes ok -> tunnel canary ok -> listener ok, with no driver event."""
    return play(core, [("event", "routes-ok", t0), ("event", "canary-tunnel-ok", t0 + 1, 12),
                       ("event", "listener-ok", t0 + 1)])


# ---- front configuration ------------------------------------------------------

def front_findings(profile, text):
    """``(ok, [finding, ...])`` of the structural pins of one front config."""
    findings = []
    doc = parse(text)
    if doc.get("mode") != "direct":
        findings.append("mode is %r, not direct" % doc.get("mode"))
    if doc.get("dns") != {"enable": False}:
        findings.append("dns is %r, not {enable: false}" % doc.get("dns"))
    for section in ("rules", "tun", "proxies", "external-controller"):
        if section in doc:
            findings.append("section %r present" % section)
    if doc.get("ipv6") is not False:
        findings.append("ipv6 is not false")
    if doc.get("log-level") != "info":
        findings.append("log-level is %r" % doc.get("log-level"))
    if doc.get("lan-allowed-ips") != [profile.proxy_subnet]:
        findings.append("lan-allowed-ips is %r, not the proxy subnet" % doc.get("lan-allowed-ips"))
    listeners = doc.get("listeners")
    if not isinstance(listeners, list) or len(listeners) != 1:
        findings.append("expected exactly one listener, got %r" % listeners)
    else:
        listener = listeners[0]
        expected = {"name": "front", "type": "socks", "listen": profile.listener_address,
                    "port": profile.listener_port, "udp": False}
        if listener != expected:
            findings.append("listener %r != %r" % (listener, expected))
    if doc.get("hosts", {}) != dict(profile.hosts):
        findings.append("hosts %r != the manifest pins" % doc.get("hosts"))
    for needle in ("rules:", "tun:", "proxies:", "mode: rule"):
        if needle in text:
            findings.append("text has %r" % needle)
    return (not findings), findings


def test_frontconf(h, s):
    frontconf = s.frontconf
    for pid, profile in s.profiles.items():
        text = frontconf.render(profile)
        h.equal("front-golden-" + pid, text, read(os.path.join(GOLDEN, "front-%s.yaml" % pid)))
        h.check("front-deterministic-" + pid, text == frontconf.render(profile), "render is not deterministic")
        ok, findings = front_findings(profile, text)
        h.check("front-pins-" + pid, ok, "; ".join(findings))
    corp1 = s.profiles["corp1"]
    real = frontconf.render(corp1)
    # A golden with an added section must not equal the real render (textual pin).
    for name, old, new in (("rules", "mode: direct\n", "mode: direct\nrules: []\n"),
                           ("tun", "dns:\n  enable: false\n", "dns:\n  enable: false\ntun:\n  enable: false\n"),
                           ("mode", "mode: direct\n", "mode: rule\n")):
        broken = read(os.path.join(GOLDEN, "front-corp1.yaml")).replace(old, new, 1)
        h.mutation("front-golden-" + name, lambda broken=broken: broken != real)
    source = os.path.join(VPNLIB_DIR, "frontconf.py")

    def pin_red(mutant):
        return not front_findings(corp1, mutant.render(corp1))[0]

    mutate(h, "front-udp-relay", source, '"udp": False,', '"udp": True,', pin_red)
    mutate(h, "front-rules-section", source, '"mode": "direct",', '"mode": "direct", "rules": [],', pin_red)
    mutate(h, "front-tun-section", source, '"ipv6": False,', '"ipv6": False, "tun": {"enable": False},', pin_red)
    mutate(h, "front-mode-rule", source, '"mode": "direct",', '"mode": "rule",', pin_red)
    mutate(h, "front-dns-enabled", source, '"dns": {"enable": False},', '"dns": {"enable": True},', pin_red)
    mutate(h, "front-lan-any", source, '"lan-allowed-ips": [profile.proxy_subnet],',
           '"lan-allowed-ips": ["0.0.0.0/0"],', pin_red)
    mutate(h, "front-second-listener", source, '    document["listeners"] = [{',
           '    document["listeners"] = [{}, {', pin_red)
    mutate(h, "front-no-hosts-pins", source, '        document["hosts"] = dict(profile.hosts)',
           '        document["hosts"] = {}', pin_red)
    # With no pins the hosts section is absent (nothing added by the renderer).
    h.check("front-no-hosts-without-pins", "hosts:" not in frontconf.render(s.profiles["corp2"]),
            frontconf.render(s.profiles["corp2"]))


# ---- kill-switch -----------------------------------------------------------------

def ks_findings(profile, text, proxy_if, egress_if):
    findings = []
    chains = importlib.import_module("killswitch").normalise(text)
    for chain in ("input", "output", "forward"):
        if chain not in chains:
            findings.append("chain %s missing" % chain)
    if findings:
        return False, findings
    for chain in ("input", "output"):
        if chains[chain][0] != "type filter hook %s priority filter; policy drop;" % chain:
            findings.append("%s chain header is %r" % (chain, chains[chain][0]))
    if chains["forward"] != ["type filter hook forward priority filter; policy drop;"]:
        findings.append("forward chain is %r" % chains["forward"])
    output = chains["output"][1:]
    if any("established" in rule for rule in output):
        findings.append("output has a connection-state rule: %r" % output)
    # Input takes connection state on the egress interface (the endpoint's
    # answers) and, for the profile whose driver talks to the bootstrap proxy
    # of the router, on the proxy interface too (the proxy's answers): both
    # are answers to connections this sidecar opened itself.
    wanted = ['iifname "%s" ct state established,related accept' % egress_if]
    if profile.kind == "cpyvpn":
        wanted.insert(0, 'iifname "%s" ct state established,related accept' % proxy_if)
    conditional = [rule for rule in chains["input"] if "established" in rule]
    if conditional != wanted:
        findings.append("input connection-state rules are %r" % conditional)
    if 'oifname "%s" accept' % profile.tun not in output:
        findings.append("output does not accept the tunnel device")
    if 'iifname "%s" accept' % profile.tun not in chains["input"]:
        findings.append("input does not accept the tunnel device")
    if 'iifname "%s" tcp dport %d accept' % (proxy_if, profile.listener_port) not in chains["input"]:
        findings.append("input does not accept the router on the front port")
    # The control endpoint (B-A2-03): the router only — the proxy subnet as the source.
    ctl = 'iifname "%s" ip saddr %s tcp dport %d accept' % (proxy_if, profile.proxy_subnet, CTL_PORT)
    if ctl not in chains["input"]:
        findings.append("input does not accept the router on the control port from the proxy subnet")
    if any("tcp dport %d" % CTL_PORT in rule and rule != ctl for rule in chains["input"]):
        findings.append("the control port is open to a wider source than the proxy subnet")
    if 'oifname "%s" accept' % proxy_if not in output:
        findings.append("output does not answer the router")
    if not output or not output[-1].startswith("counter reject"):
        findings.append("output has no visible reject: %r" % output)
    if profile.endpoint is not None:
        pinhole = "ip daddr %s %s dport %d accept" % (profile.endpoint.addr, profile.endpoint.proto, profile.endpoint.port)
        if pinhole not in output:
            findings.append("pinhole %r missing" % pinhole)
    elif any(rule.startswith("ip daddr") for rule in output):
        findings.append("a pinhole without an endpoint")
    return (not findings), findings


def test_killswitch(h, s):
    ks = s.killswitch
    corp1 = s.profiles["corp1"]
    for pid in ("corp1", "corp2", "dummy"):
        profile = s.profiles[pid]
        rendered = ks.render(profile, "eth0", "eth1", CTL_PORT)
        h.equal("ks-golden-" + pid, rendered, read(os.path.join(GOLDEN, "killswitch-%s.nft" % pid)))
        ok, findings = ks_findings(profile, rendered, "eth0", "eth1")
        h.check("ks-pins-" + pid, ok, "; ".join(findings))
    # Interface names are inputs, never assumed: other names, other lines.
    renamed = ks.render(corp1, "eth2", "eth3", CTL_PORT)
    h.check("ks-interface-names-are-inputs",
            'iifname "eth2" tcp dport 1080 accept' in renamed and 'iifname "eth3" ct state' in renamed
            and "eth0" not in renamed, renamed)
    h.check("ks-ctl-rule-follows-the-interface",
            'iifname "eth2" ip saddr 100.100.1.0/24 tcp dport 9900 accept' in renamed, renamed)
    rendered = ks.render(corp1, "eth0", "eth1", CTL_PORT)
    h.check("ks-batch-is-atomic", ks.batch(rendered).startswith("destroy table inet g9s_ks\ntable inet g9s_ks {"),
            ks.batch(rendered)[:80])
    # Readback against a kernel-style listing (counters, tabs, no comments).
    listing = read(os.path.join(GOLDEN, "killswitch-corp1.listing.nft"))
    h.equal("ks-readback-listing-ok", ks.readback(rendered, listing), (True, "ok"))
    folded = listing.replace("ip daddr 192.0.2.10 udp dport 1194 accept",
                             "ip daddr 192.0.2.10 meta l4proto udp udp dport 1194 accept")
    h.check("ks-readback-folds-l4proto", ks.readback(rendered, folded)[0], folded)

    def broken_listing(old, new):
        text = listing.replace(old, new, 1)
        if text == listing:
            raise ValueError("listing anchor not found: %r" % old)
        return text

    def listing_rejected(old, new):
        return not ks.readback(rendered, broken_listing(old, new))[0]

    h.mutation("ks-listing-established-in-output", lambda: listing_rejected(
        '\t\toifname "lo" accept\n', '\t\toifname "lo" accept\n\t\tct state established,related accept\n'))
    h.mutation("ks-listing-policy-drop-removed", lambda: listing_rejected(
        "type filter hook output priority filter; policy drop;", "type filter hook output priority filter;"))
    h.mutation("ks-listing-other-tunnel-device", lambda: listing_rejected(
        '\t\tiifname "tap0" accept\n', '\t\tiifname "tap9" accept\n'))
    h.mutation("ks-listing-extra-chain", lambda: not ks.readback(rendered, listing.replace(
        "\tchain forward {", "\tchain postrouting { type filter hook postrouting priority filter; policy accept; }\n\tchain forward {"))[0])
    source = os.path.join(SIDE_DIR, "killswitch.py")
    # The fixture is the real listing of nftables 1.1.3: the reject verdict is
    # printed without "type"; the normaliser must fold the two spellings.
    h.check("ks-listing-is-the-real-one", "reject with icmpx admin-prohibited" in listing
            and "reject with icmpx type" not in listing, listing)
    h.mutation("ks-reject-spelling-not-folded", lambda: not load_mutant(
        source, '        line = _REJECT_RE.sub("reject with icmpx ", line)', "        pass").readback(rendered, listing)[0])

    def pin_red(mutant):
        return not ks_findings(corp1, mutant.render(corp1, "eth0", "eth1", CTL_PORT), "eth0", "eth1")[0]
    mutate(h, "ks-ctl-rule-removed", source,
           "             '    iifname \"%s\" ip saddr %s tcp dport %d accept' % (proxy_if, profile.proxy_subnet, ctl_port)]\n",
           "]\n", pin_red)   # the removed line closed the list of the input rules: the mutant closes it itself
    mutate(h, "ks-ctl-rule-any-source", source,
           "             '    iifname \"%s\" ip saddr %s tcp dport %d accept' % (proxy_if, profile.proxy_subnet, ctl_port)]",
           "             '    iifname \"%s\" tcp dport %d accept' % (proxy_if, ctl_port)]", pin_red)
    mutate(h, "ks-established-in-output", source,
           "             '    oifname \"%s\" accept' % proxy_if,\n",
           "             '    oifname \"%s\" accept' % proxy_if,\n             '    ct state established,related accept',\n", pin_red)
    mutate(h, "ks-output-policy-accept", source,
           '"    type filter hook output priority filter; policy drop;",',
           '"    type filter hook output priority filter; policy accept;",', pin_red)
    mutate(h, "ks-tunnel-dropped-in-output", source,
           "             '    oifname \"%s\" accept' % tun]",
           "             '    oifname \"%s\" drop' % tun]", pin_red)
    mutate(h, "ks-pinhole-removed", source, "    if profile.endpoint is not None:", "    if False:", pin_red)
    mutate(h, "ks-egress-established-unconditional", source,
           "    lines += ['    iifname \"%s\" ct state established,related accept' % egress_if,",
           "    lines += ['    ct state established,related accept',", pin_red)
    mutate(h, "ks-forward-open", source,
           '"  chain forward { type filter hook forward priority filter; policy drop; }",',
           '"  chain forward { type filter hook forward priority filter; policy accept; }",', pin_red)
    # The answers of the bootstrap proxy of the router (finding 16): on the
    # node the driver's request reached the router and its answer was dropped
    # by this very chain — so the rule is pinned for the cpyvpn profile, for
    # its interface only, and for its kind only.
    corp2 = s.profiles["corp2"]

    def pin_red2(mutant):
        return not ks_findings(corp2, mutant.render(corp2, "eth0", "eth1", CTL_PORT), "eth0", "eth1")[0]

    mutate(h, "ks-proxy-established-removed", source,
           "        lines.append('    iifname \"%s\" ct state established,related accept' % proxy_if)\n", "        pass\n", pin_red2)
    mutate(h, "ks-proxy-established-unbound-to-the-interface", source,
           "        lines.append('    iifname \"%s\" ct state established,related accept' % proxy_if)",
           "        lines.append('    ct state established,related accept')", pin_red2)
    mutate(h, "ks-proxy-established-for-every-kind", source, '    if profile.kind == "cpyvpn":', "    if True:", pin_red)
    rendered2 = ks.render(corp2, "eth0", "eth1", CTL_PORT)
    input2 = ks.normalise(rendered2)["input"]
    h.check("ks-proxy-established-precedes-the-egress-one",
            input2.count('iifname "eth0" ct state established,related accept') == 1
            and input2.index('iifname "eth0" ct state established,related accept')
            < input2.index('iifname "eth1" ct state established,related accept'), rendered2)
    listing2 = read(os.path.join(GOLDEN, "killswitch-corp2.nft")).replace(
        "counter reject with icmpx type admin-prohibited", "counter packets 0 bytes 0 reject with icmpx admin-prohibited")
    h.equal("ks-readback-listing-ok-cpyvpn", ks.readback(rendered2, listing2), (True, "ok"))
    h.check("ks-readback-cpyvpn-refuses-the-table-without-the-proxy-rule",
            not ks.readback(rendered2, listing2.replace('    iifname "eth0" ct state established,related accept\n', "", 1))[0], listing2)
    h.check("ks-openvpn-profile-has-no-proxy-state-rule",
            'iifname "eth0" ct state established,related accept' not in ks.render(corp1, "eth0", "eth1", CTL_PORT))


# ---- supervisor: the pure transition logic ----------------------------------

T0 = 1_000_000.0


def core_of(s, otp=False, interval=30, retries=3, tun="tap0", connect_timeout=0):
    return s.supervisor.Core(otp, interval, retries, tun, connect_timeout)


def test_supervisor_core(h, s):
    interval = 30

    # (1) no OTP: start in connecting; nothing to do until the driver connects.
    core = core_of(s)
    trace = play(core, [("start", T0), ("tick", T0 + interval), ("tick", T0 + 2 * interval)])
    h.equal("sup-start-connecting", core.state, "connecting")
    h.equal("sup-no-actions-before-connect", [a.kind for _k, a in trace if a.kind != "write-state"], [])
    # connect -> link + routes; routes ok -> tunnel canary; ok -> front; listener -> up
    trace = play(core, [("event", "connect", T0 + 3, CONNECT)])
    h.equal("sup-connect-actions", [a.kind for _k, a in trace],
            ["apply-link", "check-routes", "write-state"])
    h.equal("sup-connect-state", (core.state, core.tunnel_ready, core.front_up), ("connecting", True, False))
    trace = play(core, [("event", "routes-ok", T0 + 3)])
    h.equal("sup-routes-ok-actions", [a.kind for _k, a in trace], ["canary-tunnel"])
    trace = play(core, [("event", "canary-tunnel-ok", T0 + 4, 12)])
    h.equal("sup-tunnel-canary-ok-actions", [a.kind for _k, a in trace], ["start-front", "write-state"])
    h.equal("sup-tunnel-canary-recorded", core.canary, {"ok": True, "at": "1970-01-12T13:46:44Z", "rtt_ms": 12, "via": "tunnel"})
    trace = play(core, [("event", "listener-ok", T0 + 4)])
    h.equal("sup-up", (core.state, core.front_up, core.reason), ("up", True, None))
    h.check("sup-up-actions", "write-state" in [a.kind for _k, a in trace], names(trace))
    # in up: a tick is a canary through the front; before the interval nothing
    h.equal("sup-no-early-tick", core.tick(T0 + 4 + interval - 1), [])
    h.equal("sup-up-tick", [a.kind for a in core.tick(T0 + 4 + interval)], ["canary-front"])
    play(core, [("event", "canary-front-ok", T0 + 5 + interval, 7)])
    h.equal("sup-front-canary-recorded", (core.canary["ok"], core.canary["via"]), (True, "front"))

    # (2) RB-7 recovery: front canary fails `retries` times -> front stopped ->
    # connecting -> routes -> tunnel canary -> front -> up, no new driver event.
    for attempt in range(1, 3):
        trace = play(core, [("event", "canary-front-fail", T0 + 6 + interval * attempt, "socks: reply 5")])
        h.equal("sup-front-failure-%d-stays-up" % attempt, (core.state, core.front_up, core.failures), ("up", True, attempt))
        h.check("sup-front-failure-%d-no-stop" % attempt, "stop-front" not in names(trace), names(trace))
    h.check("sup-front-failures-noted", any("front canary failed" in note for note in core.notes), core.notes)
    h.check("sup-failure-visible-in-canary", core.canary["ok"] is False, core.canary)
    trace = play(core, [("event", "canary-front-fail", T0 + 6 + interval * 3, "socks: reply 5")])
    h.equal("sup-front-stopped-actions", names(trace), ["stop-front", "write-state"])
    h.equal("sup-after-front-stopped", (core.state, core.front_up, core.reason), ("connecting", False, "canary-failed"))
    h.equal("sup-no-immediate-recheck", core.tick(T0 + 6 + interval * 4 - 1), [])
    h.equal("sup-recovery-recheck", [a.kind for a in core.tick(T0 + 6 + interval * 4)], ["check-routes"])
    recover(core, T0 + 6 + interval * 4)  # routes -> canary -> front -> up, no driver event
    h.equal("sup-recovered-without-driver-event", (core.state, core.front_up, core.reason), ("up", True, None))

    # (3) disconnect from up: front stopped; back to connecting (no OTP) / awaiting-otp (OTP).
    trace = play(core, [("event", "disconnect", T0 + 500)])
    h.equal("sup-disconnect-actions", names(trace), ["stop-front", "write-state"])
    h.equal("sup-disconnect-state", (core.state, core.front_up, core.tunnel_ready, core.reason),
            ("connecting", False, False, "driver-disconnected"))
    h.equal("sup-disconnect-tick-idle", core.tick(T0 + 500 + interval), [])
    otp_core = core_of(s, otp=True, tun="snxtun")
    trace = play(otp_core, [("start", T0)])
    h.equal("sup-otp-start", otp_core.state, "awaiting-otp")
    h.check("sup-otp-start-runs-no-driver", "start-driver" not in names(trace), names(trace))
    h.equal("sup-pre-init-noop", [a.kind for a in otp_core.event("pre-init", T0 + 1, {})], [])
    h.equal("sup-otp-state-after-pre-init", otp_core.state, "awaiting-otp")
    # A-7 (3): the driver starts on the command only, the state becomes connecting.
    trace = play(otp_core, [("command-connect", T0 + 1)])
    h.equal("sup-otp-command-connect", (otp_core.state, names(trace)), ("connecting", ["start-driver", "write-state"]))
    bring_up(otp_core, T0 + 2, connect=CONNECT_SNXTUN)
    h.equal("sup-otp-up", otp_core.state, "up")
    trace = play(otp_core, [("event", "disconnect", T0 + 60)])
    h.equal("sup-otp-disconnect", (otp_core.state, otp_core.reason), ("awaiting-otp", "driver-disconnected"))
    h.check("sup-otp-disconnect-stops-front", "stop-front" in names(trace), names(trace))
    h.check("sup-otp-disconnect-stops-driver", "stop-driver" in names(trace), names(trace))
    # The stand (2026-12-16): the hook of a driver that has just left on the supervisor's own decision
    # reports its device going down after the attempt has already ended. That late ``disconnect`` is not
    # an event: the reason of the attempt stays — an expired session keeps ``driver-exited``, the connect
    # timeout keeps ``connect-timeout`` (the status and the verdict of the client showed
    # ``driver-disconnected`` instead).
    play(otp_core, [("command-connect", T0 + 61)])
    bring_up(otp_core, T0 + 62, connect=CONNECT_SNXTUN)
    play(otp_core, [("event", "driver-exited", T0 + 63, 0)])
    h.equal("sup-otp-expired-session", (otp_core.state, otp_core.reason), ("awaiting-otp", "driver-exited"))
    h.check("sup-otp-expired-session-note-keeps-the-code", any("code 0:" in note for note in otp_core.notes), otp_core.notes)
    otp_core.notes = []
    trace = play(otp_core, [("event", "disconnect", T0 + 63)])
    h.equal("sup-otp-late-disconnect-keeps-the-reason (the stand: an expired session was reported as driver-disconnected)",
            (otp_core.state, otp_core.reason, names(trace)), ("awaiting-otp", "driver-exited", []))
    timed = core_of(s, otp=True, tun="snxtun", connect_timeout=60)
    play(timed, [("start", T0), ("command-connect", T0 + 1)])
    names(play(timed, [("tick", T0 + 62)]))
    h.check("sup-otp-timeout-armed", timed.reason == "connect-timeout" and timed.exit_code == 1
            and timed.state == "connecting", (timed.state, timed.reason, timed.exit_code))
    trace = play(timed, [("event", "disconnect", T0 + 62)])
    h.equal("sup-otp-late-disconnect-keeps-connect-timeout (the stand: the client said NOT_READY driver-disconnected)",
            (timed.reason, timed.exit_code, names(trace)), ("connect-timeout", 1, []))
    # an unsolicited disconnect of a running attempt is still the event it was
    live = core_of(s, otp=True, tun="snxtun")
    play(live, [("start", T0), ("command-connect", T0 + 1)])
    trace = play(live, [("event", "disconnect", T0 + 2)])
    h.equal("sup-otp-disconnect-of-a-running-attempt", (live.state, live.reason, "stop-driver" in names(trace)),
            ("awaiting-otp", "driver-disconnected", True))

    def late_disconnect_overwrites(module):
        core = module.Core(True, 30, 3, "snxtun")
        core.start(T0, None)
        core.event("command-connect", T0 + 1, None)
        core.event("driver-exited", T0 + 2, 0)
        core.event("disconnect", T0 + 2, None)
        return core.reason == "driver-exited"

    mutate(h, "sup-otp-late-disconnect-is-an-event (the stand: connect-timeout and driver-exited overwritten)",
           os.path.join(SIDE_DIR, "supervisor.py"),
           '        if self.otp and (self.state == "awaiting-otp" or self.exit_code is not None):\n            return self._out(dirty=False)\n',
           "", lambda mutant: not late_disconnect_overwrites(mutant))

    # (4) device gone from up; driver exit from up.
    core = core_of(s)
    play(core, [("start", T0)])
    bring_up(core, T0 + 1)
    trace = play(core, [("event", "device-gone", T0 + 100)])
    h.equal("sup-device-gone", (core.state, core.front_up, core.reason), ("connecting", False, "device-gone"))
    h.check("sup-device-gone-stops-front", "stop-front" in names(trace), names(trace))
    bring_up(core, T0 + 101)
    trace = play(core, [("event", "driver-exited", T0 + 200, 3)])
    h.check("sup-driver-exit-stops-front", "stop-front" in names(trace), names(trace))
    exit_actions = [a for a in trace if a[1].kind == "exit"]
    h.equal("sup-driver-exit-code", [a[1].detail for a in exit_actions], [3])
    h.equal("sup-driver-exit-reason", core.reason, "driver-exited")
    h.equal("sup-events-after-exit-ignored", core.event("connect", T0 + 201, CONNECT) + core.tick(T0 + 999), [])

    # (5) routes unexpected: front never starts; re-checked every interval; recovers.
    core = core_of(s)
    play(core, [("start", T0), ("event", "connect", T0 + 1, CONNECT)])
    trace = play(core, [("event", "routes-unexpected", T0 + 1, "through tap0: actual [], expected [...]")])
    h.equal("sup-routes-unexpected", (core.state, core.reason), ("connecting", "routes-unexpected"))
    h.check("sup-routes-unexpected-noted", any("routes unexpected" in note for note in core.notes), core.notes)
    h.equal("sup-routes-unexpected-tick", [a.kind for a in core.tick(T0 + 1 + interval)], ["check-routes"])
    trace = play(core, [("event", "routes-ok", T0 + 1 + interval)])
    h.equal("sup-routes-recovered-reason-cleared", (core.reason, names(trace)), (None, ["canary-tunnel", "write-state"]))

    # (6) tunnel canary failure keeps the front down; re-tried every interval.
    core = core_of(s)
    play(core, [("start", T0), ("event", "connect", T0 + 1, CONNECT), ("event", "routes-ok", T0 + 1)])
    trace = play(core, [("event", "canary-tunnel-fail", T0 + 2, "ProbeError: dns x: no A record")])
    h.equal("sup-tunnel-canary-fail", (core.state, core.front_up, core.reason), ("connecting", False, "canary-failed"))
    h.check("sup-tunnel-canary-fail-no-front", "start-front" not in names(trace), names(trace))
    h.equal("sup-tunnel-canary-retry", [a.kind for a in core.tick(T0 + 2 + interval)], ["check-routes"])

    # (7) the tun of the event must be the tun of the manifest.
    core = core_of(s)
    play(core, [("start", T0)])
    other = dict(CONNECT, tun="tap9")
    trace = play(core, [("event", "connect", T0 + 1, other)])
    h.equal("sup-tun-mismatch", (core.state, core.tunnel_ready, core.reason), ("connecting", False, "tun-mismatch"))
    h.check("sup-tun-mismatch-no-routes", "check-routes" not in names(trace), names(trace))

    # (8) retries: zero means one failure tears the front down.
    core = core_of(s, retries=0)
    play(core, [("start", T0)])
    bring_up(core, T0 + 1)
    play(core, [("event", "canary-front-fail", T0 + 2 + interval, "x")])
    h.equal("sup-zero-retries", (core.state, core.reason), ("connecting", "canary-failed"))

    # (9) front listener failure and front exit.
    core = core_of(s)
    play(core, [("start", T0), ("event", "connect", T0 + 1, CONNECT), ("event", "routes-ok", T0 + 1)])
    trace = play(core, [("event", "listener-fail", T0 + 2, "front-config-test: boom")])
    h.equal("sup-listener-fail", (core.state, core.front_up, core.reason), ("connecting", False, "front-config-test: boom"))
    h.check("sup-listener-fail-no-early-recheck", core.tick(T0 + 2 + interval - 1) == [], "recheck before the interval")
    bring_up(core, T0 + 2 + interval)
    trace = play(core, [("event", "front-exited", T0 + 300, "code 1")])
    h.equal("sup-front-exited", (core.state, core.front_up, core.reason), ("connecting", False, "front-exited"))
    h.check("sup-front-exited-cleans", "stop-front" in names(trace), names(trace))

    # (10) connect while up (a reconnect): the front is stopped and everything re-verified.
    core = core_of(s)
    play(core, [("start", T0)])
    bring_up(core, T0 + 1)
    trace = play(core, [("event", "connect", T0 + 400, CONNECT)])
    h.equal("sup-reconnect", (core.state, core.front_up, core.tunnel_ready), ("connecting", False, True))
    h.check("sup-reconnect-stops-front", names(trace)[:1] == ["stop-front"], names(trace))
    h.check("sup-reconnect-rechecks", "check-routes" in names(trace), names(trace))

    # (11) the state view carries the fields of the state file.
    core = core_of(s)
    play(core, [("start", T0)])
    h.equal("sup-view-keys", sorted(core.view()), ["canary", "reason", "session", "since", "state", "tun"])
    h.equal("sup-view-tun", core.view()["tun"], "tap0")

    # (11b) B-011: the session term the driver reported lives in the state
    # from ``connecting`` (the line arrives right after the hook ``connect``)
    # and through ``up``; in ``awaiting-otp`` it is a late line and is
    # ignored; every end of a session clears it.
    TERM = {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 28800}
    core = core_of(s, otp=True, tun="snxtun")
    play(core, [("start", T0)])
    h.equal("sup-session-term-ignored-in-awaiting", core.event("session-term", T0 + 1, TERM), [])
    h.equal("sup-session-term-not-kept-in-awaiting", core.session, None)
    play(core, [("command-connect", T0 + 1)])
    trace = play(core, [("event", "session-term", T0 + 2, TERM)])
    h.equal("sup-session-term-in-connecting", core.session, TERM)
    h.check("sup-session-term-writes-state", "write-state" in names(trace), names(trace))
    h.check("sup-view-carries-session", core.view()["session"] == TERM, core.view())
    bring_up(core, T0 + 2, connect=CONNECT_SNXTUN)
    core.event("session-term", T0 + 3, TERM)
    h.equal("sup-session-term-in-up", core.session, TERM)
    h.equal("sup-session-term-shape-only", core.event("session-term", T0 + 4, "garbage"), [])
    h.equal("sup-session-term-shape-kept", core.session, TERM)
    core2 = core_of(s, otp=True, tun="snxtun")
    play(core2, [("start", T0), ("command-connect", T0 + 1), ("event", "session-term", T0 + 2, TERM),
                 ("event", "driver-exited", T0 + 3, 0)])
    h.equal("sup-session-cleared-on-driver-exit", core2.session, None)
    core3 = core_of(s, otp=True, tun="snxtun")
    play(core3, [("start", T0), ("command-connect", T0 + 1), ("event", "session-term", T0 + 2, TERM),
                 ("event", "disconnect", T0 + 3)])
    h.equal("sup-session-cleared-on-disconnect", core3.session, None)
    core4 = core_of(s, otp=True, tun="snxtun")
    play(core4, [("start", T0), ("command-connect", T0 + 1), ("event", "session-term", T0 + 2, TERM),
                 ("command-stop", T0 + 3)])
    h.equal("sup-session-cleared-on-stop", core4.session, None)
    core5 = core_of(s, otp=True, tun="snxtun")
    play(core5, [("start", T0), ("command-connect", T0 + 1),
                 ("event", "prompt-timeout", T0 + 2, "no prompt within 60 s"),
                 ("event", "session-term", T0 + 2, TERM)])
    h.equal("sup-session-cleared-on-prompt-refusal", core5.session, None)

    # (12) FR-8: the first confirmed connect is bounded by connect_timeout
    # where no human is waited for; on expiry the driver is stopped and the
    # supervisor exits non-zero with the reason visible.
    core = core_of(s, connect_timeout=60)
    play(core, [("start", T0)])
    h.equal("sup-connect-timeout-not-early", core.tick(T0 + 59), [])
    actions = core.tick(T0 + 60)
    h.equal("sup-connect-timeout-actions", [a.kind for a in actions], ["stop-driver", "write-state", "exit"])
    h.equal("sup-connect-timeout-exit-code", [a.detail for a in actions if a.kind == "exit"], [1])
    h.equal("sup-connect-timeout-state", (core.state, core.reason, core.front_up), ("connecting", "connect-timeout", False))
    h.check("sup-connect-timeout-noted", any("connect-timeout" in note or "within 60 s" in note for note in core.notes), core.notes)
    h.equal("sup-connect-timeout-then-ignored", core.tick(T0 + 61) + core.event("connect", T0 + 61, CONNECT), [])
    core = core_of(s, connect_timeout=60)
    play(core, [("start", T0), ("event", "connect", T0 + 5, CONNECT)])
    h.equal("sup-connect-before-timeout-no-expiry", [a.kind for a in core.tick(T0 + 500) if a.kind in ("stop-driver", "exit")], [])
    h.equal("sup-connected-reason-clear", core.reason, None)
    otp_core = core_of(s, otp=True, tun="snxtun", connect_timeout=60)
    play(otp_core, [("start", T0)])
    h.equal("sup-otp-waits-for-the-human", otp_core.tick(T0 + 100000), [])
    h.equal("sup-otp-still-awaiting", otp_core.state, "awaiting-otp")
    core = core_of(s, connect_timeout=60)
    play(core, [("start", T0), ("event", "connect", T0 + 5, CONNECT), ("event", "disconnect", T0 + 6)])
    h.equal("sup-reconnect-bounded-too", [a.kind for a in core.tick(T0 + 6 + 60)], ["stop-driver", "write-state", "exit"])
    h.equal("sup-reconnect-bounded-reason", core.reason, "connect-timeout")

    # (13) A-2 (A-7 (3), RB-A2-01, RB-A2-05, B-A2-08): the command flow of an OTP profile.
    core = core_of(s, otp=True, tun="snxtun", connect_timeout=60)
    trace = play(core, [("start", T0)])
    h.equal("cmd-start-no-driver", names(trace), ["write-state"])
    h.equal("cmd-start-reason-none", core.reason, None)
    core = core_of(s, otp=True, tun="snxtun", connect_timeout=60)
    play(core, [("start", T0, "connect-timeout")])  # the runtime passes the previous exit's reason
    h.equal("cmd-start-shows-last-exit-reason", (core.state, core.reason), ("awaiting-otp", "connect-timeout"))
    h.equal("cmd-stop-while-waiting", core.command("stop", T0 + 1), ("stopped", []))
    h.equal("cmd-stop-while-waiting-keeps-reason", core.reason, "connect-timeout")
    h.equal("cmd-deadline-not-armed-before-the-command", core.connect_deadline, None)
    h.equal("cmd-connect-peek-changes-nothing", core.command("connect", T0 + 10, accept=False), ("accepted", []))
    h.equal("cmd-connect-peek-state", (core.state, core.connect_deadline), ("awaiting-otp", None))
    trace = play(core, [("command-connect", T0 + 10)])
    h.equal("cmd-connect-actions", names(trace), ["start-driver", "write-state"])
    h.equal("cmd-connect-state", (core.state, core.reason, core.connect_deadline), ("connecting", None, T0 + 70))
    h.equal("cmd-connect-while-connecting", core.command("connect", T0 + 11), ("attempt-in-progress", []))
    trace = play(core, [("event", "unexpected-prompt", T0 + 12, "realm-selection")])
    h.equal("cmd-unexpected-prompt", (core.state, core.reason, core.exit_code), ("awaiting-otp", "unexpected-prompt", None))
    h.equal("cmd-unexpected-prompt-actions", names(trace), ["stop-driver", "write-state"])
    h.check("cmd-unexpected-prompt-noted", any("unexpected-prompt (realm-selection)" in note and "not sent" in note
                                              for note in core.notes), core.notes)
    h.equal("cmd-late-prompt-event-ignored", core.event("prompt-timeout", T0 + 13, "x"), [])
    h.equal("cmd-late-driver-exit-ignored", core.event("driver-exited", T0 + 14, 1), [])
    h.equal("cmd-late-driver-exit-keeps-reason", core.reason, "unexpected-prompt")
    play(core, [("command-connect", T0 + 20)])
    trace = play(core, [("event", "prompt-timeout", T0 + 80, "no prompt within 60 s")])
    h.equal("cmd-prompt-timeout", (core.state, core.reason, core.exit_code), ("awaiting-otp", "prompt-timeout", None))
    h.check("cmd-prompt-timeout-stops-driver-without-exit", "stop-driver" in names(trace) and "exit" not in names(trace), names(trace))
    play(core, [("command-connect", T0 + 90)])
    trace = play(core, [("event", "driver-exited", T0 + 95, 1)])
    h.equal("cmd-driver-exited-waits-again", (core.state, core.reason, core.exit_code), ("awaiting-otp", "driver-exited", None))
    h.check("cmd-driver-exited-no-exit", "exit" not in names(trace), names(trace))
    play(core, [("command-connect", T0 + 100)])
    actions = core.tick(T0 + 100 + 60)
    h.equal("cmd-connect-timeout-actions", [a.kind for a in actions], ["stop-driver", "write-state", "exit"])
    h.equal("cmd-connect-timeout-reason", core.reason, "connect-timeout")
    h.equal("cmd-connect-timeout-exit-code", [a.detail for a in actions if a.kind == "exit"], [1])
    core = core_of(s, otp=True, tun="snxtun", connect_timeout=60)
    play(core, [("start", T0), ("command-connect", T0 + 1)])
    trace = play(core, [("command-stop", T0 + 2)])
    h.equal("cmd-stop-while-connecting", (core.state, core.reason, core.connect_deadline), ("awaiting-otp", "stopped", None))
    h.equal("cmd-stop-while-connecting-actions", names(trace), ["stop-driver", "write-state"])
    core = core_of(s, otp=True, tun="snxtun")
    play(core, [("start", T0), ("command-connect", T0 + 1)])
    bring_up(core, T0 + 2, connect=CONNECT_SNXTUN)
    h.equal("cmd-connect-while-up", core.command("connect", T0 + 3), ("not-awaiting", []))
    h.equal("cmd-connect-while-up-peek", core.command("connect", T0 + 3, accept=False), ("not-awaiting", []))
    trace = play(core, [("command-stop", T0 + 4)])
    h.equal("cmd-stop-from-up", (names(trace), core.state, core.front_up), (["stop-front", "stop-driver", "write-state"], "awaiting-otp", False))
    # the profile without OTP: connect/stop are not defined for it (B-A2-08)
    core = core_of(s)
    trace = play(core, [("start", T0)])
    h.equal("cmd-not-otp-connect", core.command("connect", T0 + 1), ("not-an-otp-profile", []))
    h.equal("cmd-not-otp-stop", core.command("stop", T0 + 1), ("not-an-otp-profile", []))
    h.equal("cmd-not-otp-unaffected", (core.state, names(trace)), ("connecting", ["write-state"]))


def test_supervisor_mutations(h, s):
    source = os.path.join(SIDE_DIR, "supervisor.py")

    def disconnected_front_kept(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0)])
        bring_up(core, T0 + 1)
        trace = play(core, [("event", "disconnect", T0 + 50)])
        return "stop-front" not in names(trace)

    mutate(h, "sup-disconnect-keeps-front", source,
           "        if self.front_up:\n            actions.append(\"stop-front\")\n        if stop_driver:\n            actions.append(\"stop-driver\")\n        changed = self.front_up or self.tunnel_ready",
           "        if stop_driver:\n            actions.append(\"stop-driver\")\n        changed = self.front_up or self.tunnel_ready", disconnected_front_kept)

    def front_never_stopped(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0)])
        bring_up(core, T0 + 1)
        for attempt in range(1, 6):
            play(core, [("event", "canary-front-fail", T0 + 10 + attempt, "x")])
        return core.state == "up"

    mutate(h, "sup-front-never-stopped", source, "        if self.failures < self.threshold:",
           "        if self.failures < 1000:", front_never_stopped)

    def front_before_canary(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0), ("event", "connect", T0 + 1, CONNECT)])
        return "start-front" in names(play(core, [("event", "routes-ok", T0 + 1)]))

    mutate(h, "sup-front-before-tunnel-canary", source, '        return self._out("canary-tunnel", dirty=changed)',
           '        return self._out("start-front", dirty=changed)', front_before_canary)

    def failure_invisible(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0), ("event", "connect", T0 + 1, CONNECT), ("event", "routes-ok", T0 + 1)])
        play(core, [("event", "canary-tunnel-fail", T0 + 2, "x")])
        return core.reason is None

    mutate(h, "sup-tunnel-failure-silent", source, '        self.reason = "canary-failed"\n        self.next_probe = now + self.interval  # retried at the next interval',
           '        self.next_probe = now + self.interval  # retried at the next interval', failure_invisible)

    def no_recovery(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0), ("event", "connect", T0 + 1, CONNECT), ("event", "routes-ok", T0 + 1)])
        play(core, [("event", "canary-tunnel-fail", T0 + 2, "x")])
        return [a.kind for a in core.tick(T0 + 2 + 30)] == []

    mutate(h, "sup-no-recovery-loop", source, '        if self.state == "connecting" and self.tunnel_ready:\n            return self._out("check-routes", dirty=False)',
           '        if False:\n            return self._out("check-routes", dirty=False)', no_recovery)

    def other_tun_accepted(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0)])
        return "check-routes" in names(play(core, [("event", "connect", T0 + 1, dict(CONNECT, tun="tap9"))]))

    mutate(h, "sup-other-tun-accepted", source, '        if event.get("tun") and event["tun"] != self.tun:',
           '        if False:', other_tun_accepted)

    def exit_zero(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0)])
        return [a.detail for _k, a in play(core, [("event", "driver-exited", T0 + 1, 0)]) if a.kind == "exit"] == [0]

    mutate(h, "sup-driver-exit-zero", source, "        self.exit_code = int(detail) if detail else 1",
           "        self.exit_code = 0", exit_zero)

    def front_stops_after_one(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0)])
        bring_up(core, T0 + 1)
        play(core, [("event", "canary-front-fail", T0 + 40, "x")])
        return core.state == "connecting"

    mutate(h, "sup-threshold-ignored", source, "        self.threshold = max(1, int(canary_retries))",
           "        self.threshold = 1", front_stops_after_one)

    def connect_never_bounded(mutant):
        core = mutant.Core(False, 30, 3, "tap0", 60)
        play(core, [("start", T0)])
        return "stop-driver" not in [a.kind for a in core.tick(T0 + 60)]

    mutate(h, "sup-connect-timeout-never", source,
           "        expired = self._connect_expired(now)\n        if expired:\n            return expired\n",
           "", connect_never_bounded)

    def otp_bounded(mutant):
        core = mutant.Core(True, 30, 3, "snxtun", 60)
        play(core, [("start", T0)])
        return core.connect_deadline is not None  # armed where a human is waited for

    mutate(h, "sup-connect-timeout-bounds-the-human", source,
           '        if self.connect_timeout and self.state == "connecting":\n            self.connect_deadline = now + self.connect_timeout',
           '        if self.connect_timeout and self.state in ("connecting", "awaiting-otp"):\n            self.connect_deadline = now + self.connect_timeout',
           otp_bounded)

    def driver_not_stopped(mutant):
        core = mutant.Core(False, 30, 3, "tap0", 60)
        play(core, [("start", T0)])
        return "stop-driver" not in [a.kind for a in core.tick(T0 + 60)]

    mutate(h, "sup-connect-timeout-exits-only", source,
           '        self.exit_code = 1\n        return self._out("stop-driver")',
           '        self.exit_code = 1\n        return self._out()', driver_not_stopped)

    def otp_exit_exits(mutant):
        core = mutant.Core(True, 30, 3, "snxtun", 60)
        play(core, [("start", T0), ("command-connect", T0 + 1), ("event", "driver-exited", T0 + 2, 1)])
        return core.exit_code is not None  # a refused code must not take the supervisor down (B-A2-07)

    mutate(h, "sup-otp-driver-exit-exits", source,
           "        if self.otp:\n            # A refused code or an expired session: the profile waits again,",
           "        if False:\n            # A refused code or an expired session: the profile waits again,", otp_exit_exits)

    def otp_exit_after_command_not_bounded(mutant):
        core = mutant.Core(True, 30, 3, "snxtun", 60)
        play(core, [("start", T0), ("command-connect", T0 + 1)])
        return "stop-driver" not in [a.kind for a in core.tick(T0 + 61)]  # A-6 (7): bounded after the command

    mutate(h, "sup-otp-connect-after-command-unbounded", source,
           '        if self.connect_timeout and self.state == "connecting":\n            self.connect_deadline = now + self.connect_timeout',
           '        if self.connect_timeout and not self.otp and self.state == "connecting":\n            self.connect_deadline = now + self.connect_timeout',
           otp_exit_after_command_not_bounded)

    def prompt_refusal_keeps_driver(mutant):
        core = mutant.Core(True, 30, 3, "snxtun", 60)
        play(core, [("start", T0), ("command-connect", T0 + 1)])
        return "stop-driver" not in names(play(core, [("event", "unexpected-prompt", T0 + 2, "x")]))

    mutate(h, "sup-prompt-refusal-keeps-driver", source,
           '        return self._out(*actions + ["stop-driver"])',
           '        return self._out(*actions)', prompt_refusal_keeps_driver)

    def command_starts_driver_before_the_limit(mutant):
        core = mutant.Core(True, 30, 3, "snxtun", 60)
        play(core, [("start", T0)])
        verdict, actions = core.command("connect", T0 + 1, accept=False)
        return verdict != "accepted" or core.state != "awaiting-otp"  # the peek must change nothing

    mutate(h, "sup-command-peek-is-a-commit", source,
           "            if accept:\n                self._enter(\"connecting\", now)",
           "            if True:\n                self._enter(\"connecting\", now)", command_starts_driver_before_the_limit)


# ---- paths and files of the container, on a temp dir ------------------------

def test_paths(tmp):
    paths = {
        "run": os.path.join(tmp, "run"),
        "driver_dir": os.path.join(tmp, "run", "driver"),
        "work": os.path.join(tmp, "run", "work"),
        "front_dir": os.path.join(tmp, "run", "work", "front"),
        "state": os.path.join(tmp, "run", "state.json"),
        "driver_json": os.path.join(tmp, "run", "driver.json"),
        "hook_log": os.path.join(tmp, "run", "work", "hook.log"),
        "dummy_ctl": os.path.join(tmp, "run", "work", "dummy-ctl.sock"),
        "dummy_mode": os.path.join(tmp, "run", "work", "dummy-mode.json"),
        "materialized_dir": os.path.join(tmp, "run", "work", "driver"),
        "panel_dir": os.path.join(tmp, "files"),
        "last_exit": os.path.join(tmp, "var-lib", "last-exit.json"),
        "resolv_conf": os.path.join(tmp, "run", "resolv.conf"),
        "hosts": os.path.join(tmp, "run", "hosts"),
        "hook": os.path.join(SIDE_DIR, "hook.py"),
        "launch": os.path.join(SIDE_DIR, "cpyvpn_launch.py"),
        "dummy_driver": os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"),
        "python": PYTHON,
    }
    for key in ("run", "driver_dir", "work"):
        os.makedirs(paths[key], exist_ok=True)
    return paths


def mode_of(path):
    return oct(stat.S_IMODE(os.stat(path).st_mode))


def load_by_path(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- OpenVPN adapter ------------------------------------------------------------

def test_openvpn_adapter(h, s, tmp):
    paths = test_paths(tmp)
    auth_path = os.path.join(paths["driver_dir"], "auth")
    write_bytes(auth_path, AUTH)
    os.chmod(auth_path, 0o600)
    adapter = s.adapters.get("openvpn")()
    corp1 = s.profiles["corp1"]
    config_path = os.path.join(paths["driver_dir"], "corp1.ovpn")
    original = read_bytes(os.path.join(OVPN, "legacy-positive.ovpn"))
    write_bytes(config_path, original)
    # The bundle mounts the profile's material beside its config: the three
    # relative references of the fixture resolve from that directory only.
    cert_files = ("corp1-ca.crt", "corp1-user.crt", "corp1-user.key")
    for name in cert_files:
        write_text(os.path.join(paths["driver_dir"], name), "placeholder material: %s\n" % name)
    files = adapter.prepare(corp1, paths)
    derived = read(files["config"])
    h.check("ovpn-remote-cert-tls", "remote-cert-tls server" in derived and "ns-cert-type" not in derived, derived)
    h.check("ovpn-auth-path", "auth-user-pass " + auth_path in derived, derived)
    h.equal("ovpn-original-untouched", read_bytes(config_path), original)
    h.equal("ovpn-derived-mode", mode_of(files["config"]), "0o600")
    h.check("ovpn-derived-header", derived.startswith("# derived by the sidecar from corp1.ovpn; never hand-edited\n"), derived[:80])
    h.check("ovpn-derived-keeps-the-rest", "remote vpn.corp1.example 1194\n" in derived and "dev tap\n" in derived, derived)
    h.equal("ovpn-auth-file-returned", files["auth"], auth_path)
    argv = adapter.argv(corp1, paths)
    joined = " ".join(argv)
    for flag in ("--route-nopull", "--route-noexec"):
        h.check("ovpn-pin-" + flag.strip("-"), flag in argv, joined)
    h.check("ovpn-script-security-2", argv[argv.index("--script-security") + 1] == "2", joined)
    h.check("ovpn-hooks-point-at-hook", argv[argv.index("--up") + 1] == paths["hook"]
            and argv[argv.index("--down") + 1] == paths["hook"], joined)
    h.check("ovpn-config-before-hooks", argv.index("--config") < argv.index("--up"), joined)
    h.check("ovpn-config-is-the-derived-file", argv[argv.index("--config") + 1] == files["config"], joined)
    # FR-5: the resolution root of the derived config is the directory of the
    # original profile (--cd before --config), and every relative file of the
    # profile is proven to resolve from there before the driver starts.
    h.equal("ovpn-cd-is-the-profile-directory", (argv[argv.index("--cd") + 1], argv.index("--cd") < argv.index("--config")),
            (paths["driver_dir"], True))
    h.equal("ovpn-unresolved-files-none", importlib.import_module("adapters.openvpn").unresolved_files(derived, paths["driver_dir"]), [])
    for name in cert_files:
        h.check("ovpn-relative-file-resolves-" + name, os.path.isfile(os.path.join(paths["driver_dir"], name)), name)
    h.equal("ovpn-unresolved-absolute-path", importlib.import_module("adapters.openvpn").unresolved_files(
        "ca /nonexistent/ca.crt\ncert %s\n" % os.path.join(paths["driver_dir"], "corp1-user.crt"), paths["driver_dir"]),
        ["/nonexistent/ca.crt"])
    h.check("ovpn-legacy-flags", "--providers" in argv and "DEFAULT:@SECLEVEL=0" in argv
            and "--tls-version-min" in argv and "--verb" in argv, joined)
    h.check("ovpn-no-credential-value-in-argv", LOGIN not in joined and PASSWORD not in joined, joined)
    h.check("ovpn-no-redirect-of-routes-in-argv", "--route-gateway" not in joined and "--redirect-gateway" not in joined, joined)
    h.equal("ovpn-tun", adapter.tun(corp1), "tap0")
    h.equal("ovpn-gateway-from-event", adapter.gateway_from_event({"ip": {"gateway": "10.250.0.1"}}), "10.250.0.1")
    h.equal("ovpn-gateway-absent", adapter.gateway_from_event({"ip": {}}), None)
    # --route-noexec keeps route_vpn_gateway from the up scenario: an event
    # without a gateway falls back to the manifest's driver.openvpn.gateway,
    # and neither source named leaves None.
    with_gw = dataclasses.replace(corp1, openvpn=dataclasses.replace(corp1.openvpn, gateway="10.250.0.1"))
    h.equal("ovpn-gateway-falls-back-to-manifest", adapter.gateway_from_event({"ip": {}}, with_gw), "10.250.0.1")
    h.equal("ovpn-gateway-event-beats-manifest", adapter.gateway_from_event({"ip": {"gateway": "10.250.0.254"}}, with_gw), "10.250.0.254")
    h.equal("ovpn-gateway-neither-source", adapter.gateway_from_event({"ip": {}}, corp1), None)
    h.equal("ovpn-route-commands-with-manifest-gateway", s.linuxnet.route_commands(with_gw, "tap0", adapter.gateway_from_event({"ip": {}}, with_gw)),
            [["10.250.0.0/16", "dev", "tap0", "via", "10.250.0.1"], ["192.0.2.128/25", "dev", "tap0", "via", "10.250.0.1"]])
    h.equal("ovpn-link-setup-empty", adapter.link_setup(corp1, {}), [])
    h.equal("ovpn-env-empty", adapter.env(corp1), {})
    modern = dataclasses.replace(corp1, openvpn=dataclasses.replace(corp1.openvpn, legacy=False))
    h.check("ovpn-modern-without-legacy-flags", "--providers" not in adapter.argv(modern, paths), " ".join(adapter.argv(modern, paths)))

    # Negative fixture: local route lines and redirect-gateway stay in the
    # derived file untouched; the routes the supervisor installs come from the
    # manifest only (RB-5) — nothing derives them from the config.
    negative = read_bytes(os.path.join(OVPN, "negative-local-routes.ovpn"))
    write_bytes(config_path, negative)
    files = adapter.prepare(corp1, paths)
    derived = read(files["config"])
    h.check("ovpn-negative-local-routes-kept-as-text",
            "route 203.0.113.0 255.255.255.0" in derived and "redirect-gateway def1" in derived, derived)
    commands = s.linuxnet.route_commands(corp1, "tap0", adapter.gateway_from_event({"ip": {"gateway": "10.250.0.1"}}))
    h.equal("ovpn-routes-from-manifest-only", commands,
            [["10.250.0.0/16", "dev", "tap0", "via", "10.250.0.1"], ["192.0.2.128/25", "dev", "tap0", "via", "10.250.0.1"]])

    # Directives that would run a program of the original profile: refused
    # loudly, naming the first forbidden line.
    forbidden = read(os.path.join(OVPN, "forbidden-up-script.ovpn"))
    write_text(config_path, forbidden)
    exc = h.raises("ovpn-refuses-script-security", s.adapters.AdapterError, adapter.prepare, corp1, paths)
    if exc is not None:
        h.check("ovpn-refusal-names-script-security", "script-security" in str(exc) and "line" in str(exc), str(exc))
    write_text(config_path, forbidden.replace("script-security 2\n", ""))
    exc = h.raises("ovpn-refuses-up", s.adapters.AdapterError, adapter.prepare, corp1, paths)
    if exc is not None:
        h.check("ovpn-refusal-names-up", " line 11: up" in str(exc), str(exc))
    write_bytes(config_path, original)  # the mutations below need a valid profile file
    # FR-5: a profile material file that does not resolve from the profile
    # directory is refused before the start, naming the file.
    ca_path = os.path.join(paths["driver_dir"], "corp1-ca.crt")
    os.remove(ca_path)
    exc = h.raises("ovpn-refuses-missing-material", s.adapters.AdapterError, adapter.prepare, corp1, paths)
    if exc is not None:
        h.check("ovpn-refusal-names-the-file", "corp1-ca.crt" in str(exc), str(exc))
    write_text(ca_path, "placeholder material: corp1-ca.crt\n")

    source = os.path.join(SIDE_DIR, "adapters", "openvpn.py")
    h.mutation("ovpn-route-noexec-removed", lambda: "--route-noexec" not in
               load_mutant(source, '"--route-nopull", "--route-noexec",', '"--route-nopull",',).Adapter().argv(corp1, paths))
    h.mutation("ovpn-auth-not-pointed-at-file", lambda: "auth-user-pass " + auth_path not in read(
               load_mutant(source, "        new = _AUTH_RE.sub(lambda m: m.group(1) + \"auth-user-pass \" + auth_path, new)",
                           "        new = _AUTH_RE.sub(lambda m: m.group(0), new)").Adapter().prepare(corp1, paths)["config"]))
    h.mutation("ovpn-forbidden-directive-allowed", lambda: _accepts_forbidden(
               load_mutant(source, "FORBIDDEN = (\"up\", \"down\", \"route-up\", \"route-pre-down\", \"script-security\",\n             \"plugin\", \"learn-address\", \"ipchange\")",
                           "FORBIDDEN = ()"), corp1, paths))
    h.mutation("ovpn-cd-removed", lambda: "--cd" not in load_mutant(
        source, '        argv = ["openvpn", "--cd", paths["driver_dir"], "--config", config,',
        '        argv = ["openvpn", "--config", config,').Adapter().argv(corp1, paths))

    def missing_material_accepted(mutant):
        os.remove(ca_path)
        try:
            return mutant.Adapter().prepare(corp1, paths) is not None
        finally:
            write_text(ca_path, "placeholder material: corp1-ca.crt\n")

    h.mutation("ovpn-missing-material-accepted", lambda: missing_material_accepted(load_mutant(
        source, "        missing = unresolved_files(derived, paths[\"driver_dir\"])", "        missing = []")))
    h.mutation("ovpn-unresolved-files-blind", lambda: load_mutant(
        source, "        if not os.path.isfile(name):\n            missing.append(match.group(3))",
        "        pass").unresolved_files("ca nowhere.crt\n", paths["driver_dir"]) == [])

    def manifest_gateway_ignored(mutant):
        with_gw = dataclasses.replace(corp1, openvpn=dataclasses.replace(corp1.openvpn, gateway="10.250.0.1"))
        return mutant.Adapter().gateway_from_event({"ip": {}}, with_gw) is None

    h.mutation("ovpn-manifest-gateway-ignored", lambda: manifest_gateway_ignored(load_mutant(
        source, "        if profile is not None and profile.openvpn is not None and profile.openvpn.gateway:",
        "        if False:")))


def _accepts_forbidden(module, profile, paths):
    try:
        module.Adapter().prepare(profile, paths)
        return True
    except s_adapters_error():
        return False


def s_adapters_error():
    return importlib.import_module("adapters").AdapterError


# ---- hook -----------------------------------------------------------------------

HOOK_ENV_OPENVPN = {
    "script_type": "up", "dev": "tap0", "dev_type": "tap", "ifconfig_local": "10.250.0.5",
    "ifconfig_netmask": "255.255.255.0", "route_vpn_gateway": "10.250.0.1", "redirect_gateway": "1",
    "foreign_option_1": "dhcp-option DNS 10.250.0.1", "foreign_option_2": "route 203.0.113.0 255.255.255.0",
}
HOOK_ENV_CPYVPN = {
    "reason": "connect", "TUNDEV": "snxtun", "VPNPID": "4242", "INTERNAL_IP4_ADDRESS": "10.251.0.7",
    "INTERNAL_IP4_NETMASK": "255.255.255.255", "INTERNAL_IP4_NETMASKLEN": "32", "VPNGATEWAY": "10.251.0.1",
    "INTERNAL_IP4_MTU": "1500", "INTERNAL_IP4_DNS": "10.251.0.1", "CISCO_DEF_DOMAIN": "corp2.example",
    "CISCO_SPLIT_INC": "1", "CISCO_SPLIT_INC_0_ADDR": "10.251.0.0", "CISCO_SPLIT_INC_0_MASK": "255.255.255.0",
    "CISCO_SPLIT_INC_0_MASKLEN": "24",
}


def test_hook(h, tmp):
    run_dir = os.path.join(tmp, "hook-run")
    os.makedirs(run_dir)
    # L-001: the sandbox holds one explicit instrument, a recording "ip"; the
    # hook that never configures the network must never call it.
    sandbox = os.path.join(tmp, "hook-sandbox")
    os.makedirs(sandbox)
    recorder = os.path.join(tmp, "ip-calls.log")
    write_text(os.path.join(sandbox, "ip"), "#!/bin/sh\necho \"$@\" >> '%s'\n" % recorder)
    os.chmod(os.path.join(sandbox, "ip"), 0o755)
    hook_path = os.path.join(SIDE_DIR, "hook.py")
    env = dict(HOOK_ENV_OPENVPN, PATH=sandbox, G9S_VPN_RUN_DIR=run_dir)
    proc = run([PYTHON, hook_path, "tap0", "1500", "0", "10.250.0.5", "255.255.255.0", "init"], env=env)
    h.equal("hook-exit-0-openvpn-up", proc.returncode, 0)
    event = json.loads(read(os.path.join(run_dir, "driver.json")))
    h.equal("hook-openvpn-event", (event["event"], event["driver"], event["tun"], event["reason"], event["stage"]),
            ("connect", "openvpn", "tap0", "up", "init"))
    h.equal("hook-openvpn-ip", event["ip"],
            {"local": "10.250.0.5", "remote": "", "netmask": "255.255.255.0", "masklen": 24,
             "gateway": "10.250.0.1", "mtu": "1500"})
    h.equal("hook-openvpn-foreign-options-recorded", event["foreign_options"],
            ["dhcp-option DNS 10.250.0.1", "route 203.0.113.0 255.255.255.0"])
    h.check("hook-openvpn-push-not-applied", not os.path.exists(recorder), read(recorder) if os.path.exists(recorder) else "")
    h.check("hook-event-has-no-application-keys", not [key for key in event if "appl" in key or "exec" in key], sorted(event))
    h.check("hook-log-written", "event=connect" in read(os.path.join(run_dir, "work", "hook.log")), "no hook.log line")
    # cpyvpn dialect, with a stripped environment (no PATH of the container)
    env = dict(HOOK_ENV_CPYVPN, PATH=sandbox, G9S_VPN_RUN_DIR=run_dir)
    proc = run([PYTHON, hook_path], env=env)
    h.equal("hook-exit-0-cpyvpn-connect", proc.returncode, 0)
    event = json.loads(read(os.path.join(run_dir, "driver.json")))
    h.equal("hook-cpyvpn-event", (event["event"], event["driver"], event["tun"]), ("connect", "cpyvpn", "snxtun"))
    h.equal("hook-cpyvpn-split-recorded", event["split"], [{"addr": "10.251.0.0", "mask": "255.255.255.0", "masklen": "24"}])
    h.equal("hook-cpyvpn-dns-recorded", (event["dns"], event["domain"], event["ip"]["gateway"]),
            (["10.251.0.1"], "corp2.example", "10.251.0.1"))
    h.check("hook-cpyvpn-split-not-applied", not os.path.exists(recorder), "ip was called by the hook")
    for reason, expected in (("pre-init", "pre-init"), ("disconnect", "disconnect"), ("bogus", "unknown")):
        proc = run([PYTHON, hook_path], env=dict(HOOK_ENV_CPYVPN, reason=reason, G9S_VPN_RUN_DIR=run_dir))
        event = json.loads(read(os.path.join(run_dir, "driver.json")))
        h.equal("hook-cpyvpn-" + reason, (proc.returncode, event["event"]), (0, expected))
    env = dict(HOOK_ENV_OPENVPN, script_type="down", G9S_VPN_RUN_DIR=run_dir)
    proc = run([PYTHON, hook_path, "tap0", "1500", "0", "10.250.0.5", "255.255.255.0"], env=env)
    h.equal("hook-openvpn-down", (proc.returncode, json.loads(read(os.path.join(run_dir, "driver.json")))["event"]),
            (0, "disconnect"))
    # The hook never fails the driver: an unusable run dir still exits 0.
    blocked = os.path.join(tmp, "hook-run-is-a-file")
    write_text(blocked, "not a directory\n")
    proc = run([PYTHON, hook_path], env=dict(HOOK_ENV_CPYVPN, G9S_VPN_RUN_DIR=blocked))
    h.equal("hook-exit-0-when-nothing-writable", proc.returncode, 0)
    h.check("hook-no-event-when-nothing-writable", not os.path.exists(os.path.join(os.path.dirname(blocked), "driver.json")), "event written elsewhere")
    source = read(hook_path)
    h.check("hook-text-no-process-or-route", "subprocess" not in source and "ip route" not in source and "os.system" not in source, "the hook would run something")


# ---- cpyvpn launcher (RB-3) -----------------------------------------------------

FAKE_CLIENT = """import json, os, sys, time
def main():
    with open(os.environ["FAKE_ARGV_OUT"], "w") as handle:
        json.dump(sys.argv, handle)
    sys.stdout.write("fake driver pid %d\\n" % os.getpid())
    sys.stdout.flush()
    time.sleep(float(os.environ.get("FAKE_SLEEP", "3")))
"""


def test_cpyvpn_launch(h, s, tmp):
    paths = test_paths(tmp)
    auth_path = os.path.join(paths["driver_dir"], "auth")
    write_bytes(auth_path, AUTH)
    os.chmod(auth_path, 0o600)
    adapter = s.adapters.get("cpyvpn")()
    corp2 = s.profiles["corp2"]
    files = adapter.prepare(corp2, paths)
    h.equal("cpy-pass-mode", mode_of(files["pass"]), "0o600")
    h.equal("cpy-pass-content", read_bytes(files["pass"]), b"placeholder-pass\n")
    launch_text = read(files["launch"])
    h.check("cpy-launch-file-has-no-values", LOGIN not in launch_text and PASSWORD not in launch_text, launch_text)
    launch = json.loads(launch_text)
    h.equal("cpy-launch-fields", (launch["entry"], launch["host"], launch["port"], launch["tun"], launch["hook"]),
            ("cpyvpn.client:main", "vpn.corp2.example", 443, "snxtun", paths["hook"]))
    h.check("cpy-launch-port-from-endpoint-only", "port" in launch and "driver" not in launch, launch_text)
    # The bootstrap proxy of the driver's own HTTP(S) requests (finding 16):
    # the router's first host of this profile's proxy subnet, the bootstrap
    # port; the gateway host stays out of the proxy (through the router it
    # would be sent back into this profile's own tunnel).
    h.equal("cpy-launch-http-proxy", launch["http_proxy"], "http://100.100.2.2:%d" % s.vpnlib.manifest.BOOTSTRAP_PORT)
    h.equal("cpy-launch-no-proxy-is-the-gateway", launch["no_proxy"], corp2.endpoint.host)
    h.check("cpy-launch-no-credential-in-proxy-values", PASSWORD not in launch_text and LOGIN not in launch_text, launch_text)
    h.equal("cpy-argv-is-the-launcher", adapter.argv(corp2, paths), [PYTHON, paths["launch"]])
    h.equal("cpy-gateway-none", adapter.gateway_from_event({"ip": {"gateway": "10.251.0.1"}}), None)
    h.equal("cpy-link-setup", adapter.link_setup(corp2, {"ip": {"local": "10.251.0.7", "masklen": 32}}),
            [("link-up", "snxtun"), ("addr", "10.251.0.7/32", "snxtun")])
    h.equal("cpy-link-setup-default-mask", adapter.link_setup(corp2, {"ip": {"local": "10.251.0.7"}}),
            [("link-up", "snxtun"), ("addr", "10.251.0.7/32", "snxtun")])
    write_bytes(auth_path, b"only-one-line\n")
    h.raises("cpy-bad-credential-refused", s.adapters.AdapterError, adapter.prepare, corp2, paths)
    write_bytes(auth_path, AUTH)
    os.chmod(auth_path, 0o600)

    launcher = load_by_path("p3v_launcher", paths["launch"])
    built = launcher.build_argv(launch, LOGIN)
    h.equal("cpy-built-program", built[0], "cp_client")
    h.equal("cpy-built-server", built[1], "vpn.corp2.example:443")
    h.equal("cpy-built-login", built[built.index("-u") + 1], LOGIN)
    h.equal("cpy-built-passwd-script", built[built.index("--passwd-script") + 1], "cat " + launch["pass_path"])
    h.equal("cpy-built-hook", built[built.index("-s") + 1], paths["hook"])
    h.equal("cpy-built-interface", built[built.index("-i") + 1], "snxtun")
    h.check("cpy-built-no-password-value", PASSWORD not in built, built)
    h.check("cpy-built-no-debug", "DEBUG" not in built and built[built.index("--loglevel") + 1] == "INFO", built)
    h.equal("cpy-read-login-first-line-only", launcher.read_login(auth_path), LOGIN)
    h.raises("cpy-launch-resolves-a-missing-entry", ModuleNotFoundError, launcher.resolve, "no_such_module:main")

    # Proxy variables (finding 16): set in both cases of every name only
    # when launch.json carries http_proxy; values are addresses, not secrets.
    saved_env = {k: os.environ.get(k) for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY")}
    try:
        for key in saved_env:
            os.environ.pop(key, None)
        launcher.set_proxy_env({"host": "vpn.corp2.example"})
        h.check("cpy-proxy-env-absent-without-http_proxy",
                all(os.environ.get(k) is None for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY")))
        launcher.set_proxy_env(launch)
        proxy = launch["http_proxy"]
        h.equal("cpy-proxy-env-set", [os.environ[k] for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY")], [proxy] * 4)
        h.equal("cpy-proxy-no-env-set", [os.environ["no_proxy"], os.environ["NO_PROXY"]], [launch["no_proxy"]] * 2)
    finally:
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    # In-process start with a fake driver package: an explicit sandbox on
    # PYTHONPATH (L-001), the fake records the sys.argv it was called with.
    sandbox = os.path.join(tmp, "fake-cpyvpn")
    os.makedirs(os.path.join(sandbox, "cpyvpn"))
    write_text(os.path.join(sandbox, "cpyvpn", "__init__.py"), "")
    write_text(os.path.join(sandbox, "cpyvpn", "client.py"), FAKE_CLIENT)
    argv_out = os.path.join(tmp, "fake-argv.json")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": sandbox, "FAKE_ARGV_OUT": argv_out,
           "FAKE_SLEEP": "6", "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.Popen([PYTHON, paths["launch"], files["launch"]], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.time() + 10
        while not os.path.exists(argv_out) and time.time() < deadline:
            time.sleep(0.05)
        h.check("cpy-fake-driver-called-in-process", os.path.exists(argv_out), "the launcher never called the entry point")
        if os.path.exists(argv_out):
            dumped = json.loads(read(argv_out))
            h.equal("cpy-in-process-argv-carries-login", dumped[dumped.index("-u") + 1], LOGIN)
            h.equal("cpy-in-process-argv-is-the-built-one", dumped, built)
            cmdline = None
            if os.path.exists("/proc/%d/cmdline" % proc.pid):
                cmdline = read_bytes("/proc/%d/cmdline" % proc.pid).replace(b"\0", b" ").decode()
                h.check("cpy-proc-cmdline-has-no-login", LOGIN not in cmdline and PASSWORD not in cmdline, cmdline)
                if os.path.exists("/proc/%d/environ" % proc.pid):
                    environ = read_bytes("/proc/%d/environ" % proc.pid).decode("utf-8", "replace")
                    h.check("cpy-proc-environ-has-no-values", LOGIN not in environ and PASSWORD not in environ, environ)
            else:
                h.not_proven("cpy-proc-cmdline", "/proc/<pid>/cmdline does not exist on this OS; proven on the stand (S-M20-02)")
            # The same fact through the OS process table where /proc is absent.
            # A process tool that cannot list the command line of one pid (the
            # busybox ps of an Alpine image, found on the node) proves nothing
            # either way: NOT PROVEN there, never a pass by silence.
            ps = run(["ps", "-o", "command=", "-p", str(proc.pid)])
            if ps.returncode == 0 and ps.stdout.strip():
                h.check("cpy-ps-command-line-has-no-login", LOGIN not in ps.stdout
                        and PASSWORD not in ps.stdout, ps.stdout)
                h.check("cpy-ps-command-line-is-the-launcher", paths["launch"] in ps.stdout, ps.stdout)
            else:
                h.not_proven("cpy-ps-command-line",
                             "the process tool of this host lists no command line of one pid (ps -o command= -p PID: "
                             "rc %s, %d bytes); /proc/<pid>/cmdline carries the fact here" % (ps.returncode, len(ps.stdout)))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    # A driver failure leaves a non-zero exit and prints the class only.
    failing = os.path.join(sandbox, "cpyvpn", "client.py")
    write_text(failing, "def main():\n    raise RuntimeError('server said: " + LOGIN + "')\n")
    proc = run([PYTHON, paths["launch"], files["launch"]], env=env, timeout=20)
    h.equal("cpy-driver-failure-exits-nonzero", proc.returncode, 1)
    h.check("cpy-driver-failure-prints-class-only", "RuntimeError" in proc.stderr and LOGIN not in proc.stderr + proc.stdout,
            proc.stderr)
    # The launcher itself: no value in its own text, the login lives in one list.
    text = read(paths["launch"])
    h.check("cpy-launcher-text-no-logging-of-argv", "sys.argv" in text and "print(sys.argv" not in text, "argv printed")


# ---- dummy driver --------------------------------------------------------------

    # Mutations (finding 16): the adapter loses the proxy keys, or the
    # launcher's proxy setup no-ops — each must turn its detector red.
    adapter_path = os.path.join(SIDE_DIR, "adapters", "cpyvpn.py")
    launcher_path = os.path.join(SIDE_DIR, "cpyvpn_launch.py")

    def prepare_without_proxy(mutant):
        paths_ = test_paths(temp_dir())
        auth = os.path.join(paths_["driver_dir"], "auth")
        write_bytes(auth, AUTH)
        os.chmod(auth, 0o600)
        files_ = mutant.Adapter().prepare(s.profiles["corp2"], paths_)
        document = json.loads(read(files_["launch"]))
        return "http_proxy" in document and "no_proxy" in document

    mutate(h, "cpy-adapter-proxy-dropped", adapter_path,
           "            \"http_proxy\": \"http://%s:%d\" % (router_proxy_address(profile), BOOTSTRAP_PORT),\n"
           "            \"no_proxy\": profile.endpoint.host,\n", "",
           lambda m: not prepare_without_proxy(m))

    def guard_kept(mutant):
        # The intact function returns silently without http_proxy; a mutant
        # that lost the guard raises or touches the environment instead.
        names = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY")
        saved = {name: os.environ.get(name) for name in names}
        try:
            for name in names:
                os.environ.pop(name, None)
            try:
                mutant.set_proxy_env({"host": "gw.example"})
            except Exception:
                return True
            return any(os.environ.get(name) is not None for name in names)
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    mutate(h, "cpy-launcher-proxy-guard-removed", launcher_path,
           "    if not proxy:\n        return\n", "",
           lambda m: guard_kept(m))

def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def http_get(port, path="/", host="app.dummy.example"):
    sock = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (path, host)).encode("ascii"))
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(1024)
            if not chunk:
                break
            data += chunk
        return data.split(b"\r\n", 1)[0].decode("ascii", "replace")
    finally:
        sock.close()


def test_dummy(h, s, tmp):
    paths = test_paths(tmp)
    dummy = load_by_path("p3v_dummy_driver", paths["dummy_driver"])
    launch = {
        "profile": "dummy", "tun": "g9sdummy0", "dns_servers": ["10.254.10.53"], "canary_host": "10.254.10.80",
        "canary_port": 8080, "canary_name": "app.dummy.example", "driver_json": paths["driver_json"],
        "hook_log": paths["hook_log"], "ctl": paths["dummy_ctl"], "mode_file": paths["dummy_mode"],
        "otp": False, "auto_connect": True,
    }
    adapter = s.adapters.get("dummy")()
    written = adapter.prepare(s.profiles["dummy"], paths)
    h.equal("dummy-launch-from-adapter", json.loads(read(written["launch"])), launch)
    h.equal("dummy-argv", adapter.argv(s.profiles["dummy"], paths),
            [PYTHON, paths["dummy_driver"], "--launch", written["launch"]])
    dns_port, http_port = free_port(), free_port()
    driver = dummy.DummyDriver(launch, "127.0.0.1", dns_port, http_port, with_tun=False)
    driver.start()
    try:
        events = json.loads(read(paths["driver_json"]))
        h.equal("dummy-connect-event", (events["event"], events["driver"], events["tun"]), ("connect", "cpyvpn", "g9sdummy0"))
        h.equal("dummy-dns-answer", s.supervisor._dns_query("127.0.0.1", "app.dummy.example", 2, dns_port), "10.254.10.80")
        h.raises("dummy-dns-other-name-no-answer", s.supervisor.ProbeError, s.supervisor._dns_query,
                 "127.0.0.1", "other.dummy.example", 2, dns_port)
        h.check("dummy-http-answer", http_get(http_port) == "HTTP/1.1 200 OK", http_get(http_port))
        ctl_env = dict(os.environ, G9S_DUMMY_CTL=paths["dummy_ctl"])
        proc = run([PYTHON, os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl"), "status"], env=ctl_env)
        h.equal("dummy-ctl-status-connected", (proc.returncode, proc.stdout.strip()), (0, "OK connected"))
        proc = run([PYTHON, os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl"), "disconnect"], env=ctl_env)
        h.equal("dummy-ctl-disconnect", (proc.returncode, proc.stdout.strip()), (0, "OK disconnected"))
        events = json.loads(read(paths["driver_json"]))
        h.equal("dummy-disconnect-event", events["event"], "disconnect")
        h.raises("dummy-dns-silent-after-disconnect", s.supervisor.ProbeError, s.supervisor._dns_query,
                 "127.0.0.1", "app.dummy.example", 1, dns_port)
        try:
            http_get(http_port)
            http_down = False
        except OSError:
            http_down = True
        h.check("dummy-http-silent-after-disconnect", http_down, "HTTP still answered")
        proc = run([PYTHON, os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl"), "connect"], env=ctl_env)
        h.equal("dummy-ctl-reconnect", (proc.returncode, proc.stdout.strip()), (0, "OK connected"))
        h.equal("dummy-dns-back", s.supervisor._dns_query("127.0.0.1", "app.dummy.example", 2, dns_port), "10.254.10.80")
        h.equal("dummy-reconnect-event", json.loads(read(paths["driver_json"]))["event"], "connect")
        # An expired session is an exit, not a disconnect (the stand, 2026-12-16: with the disconnect
        # event ahead of the exit the supervisor recorded the expired session as ``driver-disconnected``):
        # the last event the hook wrote stays ``connect``, and the shutdown of the ending process adds nothing.
        driver.expire()
        driver.shutdown()
        h.equal("dummy-expire-is-an-exit-not-a-disconnect (the stand: the expired session was recorded as driver-disconnected)",
                (json.loads(read(paths["driver_json"]))["event"], driver.status()), ("connect", "OK disconnected"))

        def expire_by_disconnect(self):
            return dummy.DummyDriver.disconnect(self)  # the code before the stand: the expiry disconnected first

        saved_expire = dummy.DummyDriver.expire
        dummy.DummyDriver.expire = expire_by_disconnect
        try:
            again = dummy.DummyDriver(launch, "127.0.0.1", free_port(), free_port(), with_tun=False)
            again.start()
            again.expire()
            again.shutdown()
        finally:
            dummy.DummyDriver.expire = saved_expire
        h.mutation("dummy-expire-emits-the-disconnect-event",
                   lambda: json.loads(read(paths["driver_json"]))["event"] == "disconnect")
        proc = run([PYTHON, os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl"), "bogus"], env=ctl_env)
        h.equal("dummy-ctl-usage", (proc.returncode, proc.stdout.strip()), (2, ""))
        proc = run([PYTHON, os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl"), "status"],
                   env=dict(os.environ, G9S_DUMMY_CTL=os.path.join(tmp, "no-such.sock")))
        h.equal("dummy-ctl-unreachable", (proc.returncode, proc.stdout.strip()), (1, ""))
        # The stand modes (B-A2-16): one file in the work dir, one key per call.
        mode_path = os.path.join(tmp, "mode.json")
        mode_env = dict(os.environ, G9S_DUMMY_MODE=mode_path)
        ctl = os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl")
        proc = run([PYTHON, ctl, "mode", "reject"], env=mode_env)
        h.equal("dummy-mode-reject", (proc.returncode, proc.stdout.strip(), json.loads(read(mode_path))),
                (0, "OK mode reject", {"mode": "reject"}))
        for args, key, value in ((["prompt-delay", "2.5"], "prompt_delay", 2.5), (["expire", "30"], "expire", 30.0),
                                 (["pre-prompt", "Select login option:"], "pre_prompt", "Select login option:"),
                                 (["flush-input", "on"], "flush_input", True), (["mode", "echo"], "mode", "echo")):
            proc = run([PYTHON, ctl] + args, env=mode_env)
            h.equal("dummy-mode-" + args[0], (proc.returncode, json.loads(read(mode_path))[key]), (0, value))
        h.equal("dummy-mode-file-keeps-the-other-keys", json.loads(read(mode_path)),
                {"mode": "echo", "prompt_delay": 2.5, "expire": 30.0, "pre_prompt": "Select login option:", "flush_input": True})
        proc = run([PYTHON, ctl, "pre-prompt", "off"], env=mode_env)
        h.equal("dummy-mode-pre-prompt-off", (proc.returncode, json.loads(read(mode_path))["pre_prompt"]), (0, None))
        for args in (["mode", "bogus"], ["prompt-delay", "x"], ["expire", "-1"], ["pre-prompt", "no colon"], ["flush-input", "maybe"]):
            proc = run([PYTHON, ctl] + args, env=mode_env)
            h.check("dummy-mode-refused-" + args[0] + "-" + args[1], proc.returncode == 1 and proc.stdout.startswith("ERR "), proc.stdout)
        h.equal("dummy-mode-file-unchanged-after-refusals", json.loads(read(mode_path))["mode"], "echo")
        proc = run([PYTHON, ctl, "pre-prompt"], env=mode_env)
        h.equal("dummy-mode-pre-prompt-without-text-is-usage", proc.returncode, 2)
        h.equal("dummy-mode-mode-file-mode", mode_of(mode_path), "0o600")
        h.equal("dummy-read-mode", dummy.read_mode(mode_path)["mode"], "echo")
        write_text(mode_path, "not json\n")
        h.equal("dummy-read-mode-unreadable-is-defaults", dummy.read_mode(mode_path), dummy.DEFAULT_MODE)
        write_text(mode_path, "[1, 2]\n")
        h.equal("dummy-read-mode-non-object-is-defaults", dummy.read_mode(mode_path), dummy.DEFAULT_MODE)
        h.equal("dummy-read-mode-absent-is-defaults", dummy.read_mode(os.path.join(tmp, "no-mode.json")), dummy.DEFAULT_MODE)
    finally:
        driver.disconnect()
        if driver.ctl is not None:
            driver.ctl.close()
    h.check("dummy-tun-refused-off-linux" if not sys.platform.startswith("linux") else "dummy-tun-platform",
            sys.platform.startswith("linux") or _tun_refused(dummy), "the device guard did not refuse")
    h.not_proven("dummy-tun-device", "TUNSETIFF and the ip configuration of g9sdummy0 need Linux with NET_ADMIN: stand (g9s-devbox-vpn-dummy)")
    h.not_proven("dummy-in-image", "the driver as PID of the sidecar container (device + ctl socket at /run/g9s-vpn): stand")


def _tun_refused(dummy):
    try:
        dummy.TunDevice("g9sdummy0")
        return False
    except (RuntimeError, OSError):
        return True


# ---- routing facts (parsers and route commands) --------------------------------

# Real captures of iproute2 6.15.0 (the pin of the images), taken in a
# throwaway container of the base image with NET_ADMIN: dummy interfaces
# addressed and routed like the two driver families (tests/fixtures/p3v/d/linux).
LINUX = os.path.join(FIX_D, "linux")


def fixture(name):
    return read(os.path.join(LINUX, name))


def test_linuxnet(h, s):
    net = s.linuxnet
    # The old invented input stays as a second shape (the local table lines).
    addr_show = fixture("ip-addr-show.txt")
    table = net.parse_addr_show(addr_show)
    h.equal("net-iface-of-addr", net.iface_of_addr("172.17.0.2", table), "eth0")
    h.equal("net-iface-of-addr-unknown", net.iface_of_addr("192.0.2.99", table), None)
    h.equal("net-iface-of-second-address", net.iface_of_addr("10.254.10.53", table), "tun9")
    h.equal("net-iface-in-subnet-proxy", net.iface_in_subnet("172.17.0.0/16", table), "eth0")
    h.equal("net-iface-in-subnet-none", net.iface_in_subnet("10.99.0.0/16", table), None)
    synthetic = net.parse_addr_show(
        "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
        "2: eth0    inet 100.100.1.3/24 brd 100.100.1.255 scope global eth0\\       valid_lft forever preferred_lft forever\n"
        "3: eth1    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth1\\       valid_lft forever preferred_lft forever\n")
    h.equal("net-iface-in-subnet-egress", net.iface_in_subnet("172.16.0.0/12", synthetic), "eth1")
    defaults = fixture("ip-route-default.txt")
    h.equal("net-parse-default", net.parse_default(defaults), ("172.17.0.1", "eth0"))
    h.equal("net-parse-default-none", net.parse_default("default dev snxtun \n" + defaults)[0], None)
    h.equal("net-parse-defaults-all", net.parse_defaults("default dev snxtun \n" + defaults),
            [(None, "snxtun"), ("172.17.0.1", "eth0")])
    # FR-4: a manifest route on a point-to-point device is `scope link` and
    # must be counted; only the kernel's own connected route is excluded.
    corp1, corp2, egress = s.profiles["corp1"], s.profiles["corp2"], s.profiles["egress"]
    tun_routes = net.global_routes(fixture("ip-route-dev-tun.txt"))
    h.equal("net-real-tun-routes-keep-scope-link", tun_routes, {"10.251.0.0/24"})
    h.equal("net-real-tun-readback-corp2", tun_routes, net.expected_routes(corp2))
    tap_routes = net.global_routes(fixture("ip-route-dev-tap.txt"))
    h.equal("net-real-tap-routes-drop-kernel-owned", tap_routes, {"10.250.0.0/16", "192.0.2.128/25"})
    h.equal("net-real-tap-readback-corp1", tap_routes, net.expected_routes(corp1))
    h.equal("net-global-routes-default", net.global_routes("default dev snxtun \n"), {"0.0.0.0/0"})
    h.equal("net-global-routes-local-table-lines",
            net.global_routes("local 10.8.0.2 dev tap0 proto kernel scope host src 10.8.0.2 \n"
                              "broadcast 10.8.0.255 dev tap0 proto kernel scope link src 10.8.0.2 \n"), set())
    # K6: a device may legally be named "kernel"; only the adjacent pair
    # "proto kernel" marks a kernel-owned route.
    h.equal("net-device-named-kernel-is-data",
            net.global_routes("10.251.0.0/24 dev kernel scope link \n"
                              "10.9.0.0/24 dev kernel proto kernel scope link src 10.9.0.2 \n"
                              "broadcast 10.9.0.255 dev kernel proto kernel scope link \n"),
            {"10.251.0.0/24"})
    h.equal("net-kernel-word-not-adjacent-is-data", net.global_routes("10.251.0.0/24 dev kernel scope link \n"),
            {"10.251.0.0/24"})
    h.equal("net-expected-split", net.expected_routes(corp1), {"10.250.0.0/16", "192.0.2.128/25"})
    h.equal("net-expected-tunnel-all", net.expected_routes(egress), {"0.0.0.0/0"})
    h.equal("net-route-commands-tap", net.route_commands(corp1, "tap0", "10.250.0.1"),
            [["10.250.0.0/16", "dev", "tap0", "via", "10.250.0.1"], ["192.0.2.128/25", "dev", "tap0", "via", "10.250.0.1"]])
    h.equal("net-route-commands-without-gateway", net.route_commands(corp1, "tap0"), [["10.250.0.0/16", "dev", "tap0"], ["192.0.2.128/25", "dev", "tap0"]])
    h.equal("net-route-commands-tunnel-all", net.route_commands(egress, "g9s-egress0"), [["default", "dev", "g9s-egress0"]])
    h.equal("net-route-commands-cpyvpn", net.route_commands(corp2, "snxtun"), [["10.251.0.0/24", "dev", "snxtun"]])
    h.equal("net-pinhole", net.pinhole_command(corp1, "172.18.0.1", "eth1"),
            ["192.0.2.10/32", "via", "172.18.0.1", "dev", "eth1"])
    h.equal("net-pinhole-without-gateway", net.pinhole_command(corp2, None, "eth1"),
            ["198.51.100.20/32", "dev", "eth1"])
    extra = net.global_routes(fixture("ip-route-dev-tap.txt") + "203.0.113.0/24 via 10.9.0.1 \n")
    h.check("net-readback-extra-route", extra != net.expected_routes(corp1), extra)
    missing = net.global_routes("192.0.2.128/25 via 10.9.0.1 \n")
    h.check("net-readback-missing-route", missing != net.expected_routes(corp1), missing)
    source = os.path.join(SIDE_DIR, "linuxnet.py")

    def scope_link_dropped(mutant):
        return mutant.global_routes(fixture("ip-route-dev-tun.txt")) != net.expected_routes(corp2)

    # the old form: every `scope link` line dropped (the manifest route with it)
    h.mutation("net-scope-link-dropped", lambda: scope_link_dropped(load_mutant(
        source, '        if fields[0] in ("local", "broadcast") or _kernel_owned(fields):',
        '        if fields[0] in ("local", "broadcast") or _kernel_owned(fields) or "scope" in fields:')))
    h.mutation("net-kernel-routes-counted", lambda: load_mutant(
        source, '        if fields[0] in ("local", "broadcast") or _kernel_owned(fields):',
        "        if False:").global_routes(fixture("ip-route-dev-tap.txt")) != net.expected_routes(corp1))
    # the old form of K6: any bare token "kernel" excluded a route
    h.mutation("net-kernel-word-matched-anywhere", lambda: load_mutant(
        source, '        if fields[0] in ("local", "broadcast") or _kernel_owned(fields):',
        '        if fields[0] in ("local", "broadcast") or "kernel" in fields:'
    ).global_routes("10.251.0.0/24 dev kernel scope link \n") != {"10.251.0.0/24"})
    h.mutation("net-tunnel-all-forgot", lambda: load_mutant(
        source, "    if profile.tunnel_all_allowed:\n        return {\"0.0.0.0/0\"}",
        "    if False:\n        return {\"0.0.0.0/0\"}").expected_routes(egress) != {"0.0.0.0/0"})
    h.mutation("net-pinhole-wide", lambda: load_mutant(
        source, "    args = [profile.endpoint.addr + \"/32\"]", "    args = [profile.endpoint.addr + \"/24\"]"
    ).pinhole_command(corp1, "172.18.0.1", "eth1")[0] != "192.0.2.10/32")


class FakeSocks(threading.Thread):
    """One SOCKS5 CONNECT served on loopback: records the address type and
    the requested name; answers the given REP, then HTTP 200 as the tunnel."""

    def __init__(self, port, rep=0):
        super().__init__(daemon=True)
        self.rep = rep
        self.seen = {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(1)
        self.start()

    def run(self):
        conn, _peer = self.sock.accept()
        conn.settimeout(2)
        try:
            conn.recv(2)
            conn.recv(1)
            conn.sendall(b"\x05\x00")
            head = b""
            while len(head) < 4:
                head += conn.recv(4 - len(head))
            self.seen["atyp"] = head[3]
            if head[3] == 3:
                length = conn.recv(1)[0]
                self.seen["name"] = conn.recv(length).decode("ascii")
            elif head[3] == 1:
                self.seen["name"] = socket.inet_ntoa(conn.recv(4))
            self.seen["port"] = struct.unpack("!H", conn.recv(2))[0]
            if self.rep:
                conn.sendall(bytes([5, self.rep, 0, 1]) + socket.inet_aton("0.0.0.0") + b"\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + b"\x00\x00")
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(1024)
            self.seen["request"] = data.split(b"\r\n")[0].decode("ascii", "replace")
            self.seen["host"] = [line for line in data.split(b"\r\n") if line.lower().startswith(b"host:")][0].decode()
            body = b"ok"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        except OSError:
            pass
        finally:
            conn.close()
            self.sock.close()


def test_probes(h, s):
    sup = s.supervisor
    corp1 = s.profiles["corp1"]
    port = free_port()
    fake = FakeSocks(port)
    profile = s.profile("corp1", listener_address="127.0.0.1", listener_port=port)
    ok, detail = sup.canary_through_front(profile, 2)
    h.check("socks-front-canary-ok", ok, detail)
    h.equal("socks-domain-atyp", fake.seen["name"], "git.corp1.example")
    h.equal("socks-atyp-is-domain", fake.seen["atyp"], 3)
    h.equal("socks-canary-port", fake.seen["port"], 8080)
    h.check("socks-http-host-is-the-name", fake.seen["host"] == "Host: git.corp1.example", fake.seen["host"])
    port = free_port()
    fake = FakeSocks(port, rep=5)
    ok, detail = sup.canary_through_front(s.profile("corp1", listener_address="127.0.0.1", listener_port=port), 2)
    h.equal("socks-front-canary-rejected", (ok, detail), (False, "ProbeError: socks: reply 5"))
    # A listener that speaks something else: refused and named.
    port = free_port()
    bogus = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bogus.bind(("127.0.0.1", port))
    bogus.listen(1)

    def answer_garbage():
        conn, _peer = bogus.accept()
        conn.recv(16)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        conn.close()

    threading.Thread(target=answer_garbage, daemon=True).start()
    ok, detail = sup.canary_through_front(s.profile("corp1", listener_address="127.0.0.1", listener_port=port), 1)
    bogus.close()
    h.equal("socks-front-canary-not-socks", (ok, detail.startswith("ProbeError: socks: greeting")), (False, True))
    # The canary address: literal, then the manifest pin, then the DNS servers.
    h.equal("canary-address-literal", sup.canary_address(corp1, 1), ("10.250.0.172", "literal"))
    named = s.profile("corp1", canary_host="git.corp1.example")
    h.equal("canary-address-pin", sup.canary_address(named, 1), ("10.250.0.172", "hosts-pin"))
    unpinned = s.profile("corp1", canary_host="app.corp1.example", hosts={})
    # The DNS branch dispatches to the profile's servers in order and nothing
    # else: an explicit stand-in for the query (the real UDP-53 path through
    # the tunnel is the stand's; on this host every DNS query is answered by
    # the host's own fake-IP tunnel, so no negative can be observed here).
    real_query = sup._dns_query
    asked = []

    def fake_query(server, name, timeout, port=53):
        asked.append(server)
        return "10.250.0.9"

    sup._dns_query = fake_query
    try:
        h.equal("canary-address-dns-path", sup.canary_address(unpinned, 1), ("10.250.0.9", "dns"))
        h.equal("canary-address-dns-first-server", asked, ["10.250.0.1"])

        def failing_query(server, name, timeout, port=53):
            asked.append(server)
            raise sup.ProbeError("dns %s: timeout" % server)

        sup._dns_query = failing_query
        exc = h.raises("canary-address-dns-failure-named", sup.ProbeError, sup.canary_address, unpinned, 1)
        h.equal("canary-address-dns-tries-every-server", asked[1:], ["10.250.0.1", "10.250.0.2"])
        if exc is not None:
            h.check("canary-address-dns-failure-reason", "10.250.0.2" in str(exc), str(exc))
    finally:
        sup._dns_query = real_query
    h.not_proven("canary-address-udp53-path", "the profile DNS servers are reached on UDP 53 through the tunnel (needs the stand); on this host a fake-IP tunnel answers every DNS query, so neither the unreachable nor the real path is observable")
    # Through the tunnel: TCP to the dummy's HTTP responder on loopback.
    port = free_port()
    responder = load_by_path("p3v_http", os.path.join(SIDE_DIR, "dummy", "dummy_driver.py")).HttpResponder("127.0.0.1", port)
    responder.start()
    try:
        ok, detail = sup.canary_through_tunnel(s.profile("dummy", canary_host="127.0.0.1", canary_port=port), 2)
        h.check("tunnel-canary-ok", ok, detail)
        ok, detail = sup.canary_through_tunnel(s.profile("dummy", canary_host="127.0.0.1", canary_port=free_port()), 1)
        h.equal("tunnel-canary-refused", ok, False)
        ok, detail = sup.canary_through_tunnel(s.profile("dummy", canary_host="127.0.0.1", canary_port=port,
                                                          canary_http_expect=500), 2)
        h.equal("tunnel-canary-http-mismatch", (ok, detail), (False, "ProbeError: http: status 200, expected 500"))
    finally:
        responder.stop()
    # Stage A-2, found on the node (Linux): a ``close`` alone does not take the
    # listener down while its own thread is blocked in ``accept`` — the dummy kept
    # answering after a disconnect. The stop refuses new connections at once, and
    # the thread has left when it returns.
    port = free_port()
    responder = load_by_path("p3v_http_stop", os.path.join(SIDE_DIR, "dummy", "dummy_driver.py")).HttpResponder("127.0.0.1", port)
    responder.start()
    try:
        ok, detail = sup.canary_through_tunnel(s.profile("dummy", canary_host="127.0.0.1", canary_port=port), 2)
        h.check("http-responder-answers-before-stop", ok, detail)
    finally:
        responder.stop()
    h.check("http-responder-thread-left-after-stop", not responder._thread.is_alive())
    ok, detail = sup.canary_through_tunnel(s.profile("dummy", canary_host="127.0.0.1", canary_port=port), 1)
    h.check("http-responder-silent-after-stop", not ok, "the listener answered after stop: %s" % detail)
    dummy_py = os.path.join(SIDE_DIR, "dummy", "dummy_driver.py")

    def http_part(text):
        return text[text.index("class HttpResponder"):text.index("# ---- the device and the driver")]

    h.check("pin-http-stop-shuts-down-before-close",
            "sock.shutdown(socket.SHUT_RDWR)" in http_part(read(dummy_py))
            and http_part(read(dummy_py)).index("sock.shutdown(socket.SHUT_RDWR)") < http_part(read(dummy_py)).rindex("sock.close()"),
            "HttpResponder.stop: shutdown wakes the blocked accept and stops the handshakes; a close alone is not enough on Linux")
    with mutated_file(dummy_py,
                      "            try:\n                sock.shutdown(socket.SHUT_RDWR)\n            except OSError:\n"
                      "                pass\n            sock.close()\n",
                      "            sock.close()\n", temp_dir()) as mutated:
        h.mutation("dummy-http-stop-without-shutdown (the listener would stay open on Linux)",
                   lambda: "sock.shutdown(socket.SHUT_RDWR)" not in http_part(read(mutated)))


# ---- pins, hygiene, syntax ------------------------------------------------------

# ---- the manifest set of the container (FR-9) --------------------------------

def manifest_collector(collect, local_dir, panel_dir):
    """``collect`` bound to the two directories of the test."""
    return lambda profile_id: collect(
        profile_id, stat=os.stat, listdir=os.listdir, panel_dir=panel_dir, local_dir=local_dir)


def write_manifest(directory, pid, text=None):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, pid + ".yaml")
    write_text(path, text if text is not None else read(PROFILES[pid]))
    return path


def test_manifest_set(h, s, tmp):
    sup = s.supervisor
    vpnlib = s.vpnlib
    local_dir, panel_dir = os.path.join(tmp, "profiles"), os.path.join(tmp, "files")
    write_manifest(local_dir, "corp1")
    write_manifest(local_dir, "corp2")
    collect = manifest_collector(sup.collect_manifests, local_dir, panel_dir)
    sources = collect("corp2")
    h.equal("set-sources-both-local", {pid: source for pid, (source, _p) in sources.items()}, {"corp1": "local", "corp2": "local"})
    profiles = sup.load_set(sources, "corp2", vpnlib)
    h.equal("set-valid-profiles", [profile.id for profile in profiles], ["corp1", "corp2"])
    # the own profile must be in the set: V170 otherwise
    exc = h.raises("set-own-profile-missing", sup.InitFailure, collect, "ghost")
    if exc is not None:
        h.equal("set-own-profile-missing-reason", (exc.reason, "V170" in exc.message), ("manifest-set", True))
    # a set with a cross-profile violation is rejected as a whole
    overlapping = read(PROFILES["corp1"]).replace("id: corp1", "id: corp3").replace(
        "subnet: 100.100.1.0/24", "subnet: 100.100.3.0/24").replace(
        "subnet: 100.100.101.0/24", "subnet: 100.100.103.0/24").replace(
        "address: 100.100.1.3", "address: 100.100.3.3")
    write_manifest(local_dir, "corp3", overlapping)
    sources = collect("corp2")
    exc = h.raises("set-cross-profile-violation-rejected", sup.InitFailure, sup.load_set, sources, "corp2", vpnlib)
    if exc is not None:
        h.equal("set-cross-profile-reason", (exc.reason, "V025" in exc.message), ("manifest-set", True))
    os.remove(os.path.join(local_dir, "corp3.yaml"))
    # a file that is not YAML and dotfiles are not profiles
    write_text(os.path.join(local_dir, "notes.txt"), "not a manifest\n")
    write_text(os.path.join(local_dir, ".hidden.yaml"), "schema: 1\n")
    h.equal("set-ignores-non-manifest-files", sorted(collect("corp2")), ["corp1", "corp2"])
    os.remove(os.path.join(local_dir, "notes.txt"))
    os.remove(os.path.join(local_dir, ".hidden.yaml"))
    # Path A: the panel files are the one source; two sources of one profile
    # are refused (A-6 (4): no precedence, no merge)
    os.makedirs(panel_dir, exist_ok=True)
    panel_corp2 = os.path.join(panel_dir, "vpn-manifest-corp2")
    write_text(panel_corp2, read(PROFILES["corp2"]))
    exc = h.raises("set-two-sources-refused", sup.InitFailure, collect, "corp2")
    if exc is not None:
        h.equal("set-two-sources-reason", (exc.reason, "two sources" in exc.message and panel_corp2 in exc.message
                                           and "corp2.yaml" in exc.message), ("manifest-set", True))
    os.remove(os.path.join(local_dir, "corp2.yaml"))
    write_text(os.path.join(panel_dir, "vpn-manifest-egress"), read(PROFILES["egress"]))
    sources = collect("corp2")
    h.equal("set-panel-source", sources["corp2"], ("panel", panel_corp2))
    h.equal("set-panel-only-profile-joins", sources["egress"][0], "panel")
    profiles = sup.load_set(sources, "corp2", vpnlib)
    h.equal("set-panel-and-local-validate", [profile.id for profile in profiles], ["corp1", "corp2", "egress"])

    # K4: only an absent directory is an empty source. A listing or stat that
    # fails for any other reason (EACCES, EIO) is a set that cannot be
    # verified: init-failed, never "validated as complete".
    write_manifest(local_dir, "corp2")  # one source again for this part: the local directory
    def listing(denied=(), missing=()):
        def listdir(path):
            if path in denied:
                raise PermissionError(errno.EACCES, "Permission denied", path)
            if path in missing:
                raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
            return os.listdir(path)
        return listdir

    def statting(broken=()):
        def stat(path):
            if any(path.startswith(prefix) for prefix in broken):
                raise OSError(errno.EIO, "Input/output error", path)
            return os.stat(path)
        return stat

    exc = h.raises("set-listing-denied-is-fatal", sup.InitFailure, sup.collect_manifests, "corp2",
                   stat=os.stat, listdir=listing(denied=(local_dir,)), panel_dir=panel_dir, local_dir=local_dir)
    if exc is not None:
        h.equal("set-listing-denied-reason", (exc.reason, "cannot list" in exc.message and local_dir in exc.message),
                ("manifest-set", True))
    exc = h.raises("set-panel-listing-error-is-fatal", sup.InitFailure, sup.collect_manifests, "corp2",
                   stat=os.stat, listdir=listing(denied=(panel_dir,)), panel_dir=panel_dir, local_dir=local_dir)
    if exc is not None:
        h.equal("set-panel-listing-error-reason", (exc.reason, "cannot list" in exc.message), ("manifest-set", True))
    exc = h.raises("set-stat-error-is-fatal", sup.InitFailure, sup.collect_manifests, "corp2",
                   stat=statting(broken=(os.path.join(local_dir, "corp1.yaml"),)),
                   listdir=os.listdir, panel_dir=panel_dir, local_dir=local_dir)
    if exc is not None:
        h.equal("set-stat-error-reason", (exc.reason, "cannot stat" in exc.message and "corp1.yaml" in exc.message),
                ("manifest-set", True))
    exc = h.raises("set-panel-stat-error-is-fatal", sup.InitFailure, sup.collect_manifests, "corp2",
                   stat=statting(broken=(os.path.join(panel_dir, "vpn-manifest-"),)),
                   listdir=os.listdir, panel_dir=panel_dir, local_dir=local_dir)
    if exc is not None:
        h.equal("set-panel-stat-error-reason", (exc.reason, "cannot stat" in exc.message), ("manifest-set", True))
    # An absent directory (a source not mounted) stays an empty source.
    absent = manifest_collector(sup.collect_manifests, local_dir, os.path.join(tmp, "no-panel-dir"))
    h.equal("set-absent-directory-is-empty", sorted(absent("corp2")), ["corp1", "corp2"])
    def panel_only(path):  # the local tree is not there at all: listing and stat agree
        if path.startswith(local_dir):
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
        return os.stat(path)
    gone_both = sup.collect_manifests("corp2", stat=panel_only, listdir=listing(missing=(local_dir, panel_dir)),
                                      panel_dir=panel_dir, local_dir=local_dir)
    h.equal("set-absent-directories-leave-the-own-profile", sorted(gone_both), ["corp2"])
    h.equal("set-absent-directories-own-source", gone_both["corp2"][0], "panel")
    os.remove(os.path.join(local_dir, "corp2.yaml"))  # Path A again: the panel file is the one source

    # The runtime: the whole set before anything starts, the own descriptor
    # against the own profile, every failure written to the state file.
    paths = test_paths(os.path.join(tmp, "runtime"))
    runtime = sup.Runtime(paths, run=FakeRun())
    real_collect = sup.collect_manifests
    sup.collect_manifests = collect
    env = dict(os.environ)
    try:
        os.environ["G9S_PROFILE"] = "corp2"
        os.environ["G9S_PROFILE_DESCRIPTOR"] = vpnlib.descriptor(s.profiles["corp2"])
        runtime.load_manifest()
        h.equal("runtime-set-own-profile", (runtime.profile.id, runtime.source, runtime.core.connect_timeout), ("corp2", "panel", 60))
        os.environ["G9S_PROFILE_DESCRIPTOR"] = "0" * 16
        runtime = sup.Runtime(paths, run=FakeRun())
        h.raises("runtime-own-descriptor-drift-is-fatal", SystemExit, runtime.load_manifest)
        h.equal("runtime-descriptor-drift-in-state", _state(paths), ("corp2", "init-failed", "descriptor-drift"))
        del os.environ["G9S_PROFILE_DESCRIPTOR"]
        runtime = sup.Runtime(paths, run=FakeRun())
        h.raises("runtime-own-descriptor-missing-is-fatal", SystemExit, runtime.load_manifest)
        h.equal("runtime-descriptor-missing-in-state", _state(paths)[2], "descriptor-drift")
        os.environ["G9S_PROFILE"] = "ghost"
        os.environ["G9S_PROFILE_DESCRIPTOR"] = "0" * 16
        runtime = sup.Runtime(paths, run=FakeRun())
        h.raises("runtime-own-profile-missing-is-fatal", SystemExit, runtime.load_manifest)
        h.equal("runtime-own-profile-missing-in-state", _state(paths), ("ghost", "init-failed", "manifest-set"))
        write_manifest(local_dir, "corp3", overlapping)
        os.environ["G9S_PROFILE"] = "corp2"
        runtime = sup.Runtime(paths, run=FakeRun())
        h.raises("runtime-invalid-set-is-fatal", SystemExit, runtime.load_manifest)
        h.equal("runtime-invalid-set-in-state", _state(paths), ("corp2", "init-failed", "manifest-set"))
        h.check("runtime-invalid-set-started-nothing", runtime.proc is None and runtime.adapter is None, "driver touched")
    finally:
        os.environ.clear()
        os.environ.update(env)
        sup.collect_manifests = real_collect

    source = os.path.join(SIDE_DIR, "supervisor.py")

    def violations_ignored(mutant):
        try:
            mutant.load_set(collect("corp2"), "corp2", vpnlib)
            return True  # an invalid set was accepted
        except mutant.InitFailure:
            return False  # refused properly
        except Exception:
            return True  # crashed instead of refusing

    write_manifest(local_dir, "corp3", overlapping)
    h.mutation("set-violations-swallowed", lambda: violations_ignored(load_mutant(
        source, '    except vpnlib.ManifestError as exc:\n        raise InitFailure("manifest-set", "the set is rejected: %s" % exc)',
        '    except vpnlib.ManifestError as exc:\n        pass')))
    os.remove(os.path.join(local_dir, "corp3.yaml"))

    def only_own_profile(mutant):
        collect2 = lambda pid: mutant.collect_manifests(pid, stat=os.stat, listdir=os.listdir, panel_dir=panel_dir, local_dir=local_dir)
        return sorted(collect2("corp2")) == ["corp2"]

    h.mutation("set-directory-ignored", lambda: only_own_profile(load_mutant(
        source, "        for name in _listdir_or_absent(listdir, directory):\n            if name.startswith(\".\"):",
        "        for name in []:\n            if name.startswith(\".\"):")))

    def two_sources_accepted(mutant):
        collect2 = lambda pid: mutant.collect_manifests(pid, stat=os.stat, listdir=os.listdir, panel_dir=panel_dir, local_dir=local_dir)
        write_manifest(local_dir, "corp2")
        try:
            collect2("corp2")  # the panel file and the local file of corp2 both exist
            return True  # the second source was preferred or merged in silence
        except mutant.InitFailure as exc:
            return "two sources" not in exc.message
        finally:
            os.remove(os.path.join(local_dir, "corp2.yaml"))

    mutate(h, "set-two-sources-merged", source,
           "        if in_panel and in_local:\n            raise InitFailure(\"manifest-set\", \"manifest of %s is in two sources: %s and %s\" % (pid, panel, local))",
           "        if in_panel and in_local:\n            pass", two_sources_accepted)

    def own_profile_not_required(mutant):
        try:
            mutant.load_set({"corp1": ("local", os.path.join(local_dir, "corp1.yaml"))}, "corp2", vpnlib)
            return True
        except mutant.InitFailure:
            return False

    h.mutation("set-own-profile-not-required", lambda: own_profile_not_required(load_mutant(
        source, '    if profile_id not in [profile.id for profile in profiles]:', "    if False:")))

    def listing_error_swallowed(mutant):
        try:
            mutant.collect_manifests("corp2", stat=os.stat, listdir=listing(denied=(local_dir,)),
                                     panel_dir=panel_dir, local_dir=local_dir)
            return True  # the denied directory was read as "no profiles here"
        except mutant.InitFailure as exc:
            return "cannot list" not in exc.message
        except Exception:
            return True

    h.mutation("set-listing-error-swallowed", lambda: listing_error_swallowed(load_mutant(
        source, '    except OSError as exc:\n        raise InitFailure("manifest-set", "cannot list %s: %s" % (directory, exc.strerror or exc))',
        "    except OSError:\n        return []")))

    def stat_error_swallowed(mutant):
        try:
            mutant.collect_manifests("corp2", stat=statting(broken=(os.path.join(local_dir, "corp1.yaml"),)),
                                     listdir=os.listdir, panel_dir=panel_dir, local_dir=local_dir)
            return True  # the unreadable file was taken as absent, and the set passed
        except mutant.InitFailure as exc:
            return "cannot stat" not in exc.message  # a misleading reason hides the real failure
        except Exception:
            return True

    h.mutation("set-stat-error-swallowed", lambda: stat_error_swallowed(load_mutant(
        source, '    except OSError as exc:\n        raise InitFailure("manifest-set", "cannot stat %s: %s" % (path, exc.strerror or exc))',
        "    except OSError:\n        return False")))


def _state(paths):
    document = json.loads(read(paths["state"]))
    return (document["profile"], document["state"], document["reason"])


class FakeRun:
    """``subprocess.run`` stand-in for the init of the runtime: the ip calls
    answer the real captures of the fixtures (tests/fixtures/p3v/d/linux),
    ``nft -f`` takes the batch and ``nft list`` gives it back the way the
    kernel lists it (counters, the reject verdict without "type"), every
    ``ip route replace`` succeeds."""

    def __init__(self):
        self.loaded = ""
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        result = subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:5] == ["ip", "-o", "-4", "addr", "show"]:
            result.stdout = fixture("ip-addr-show.txt")
        elif cmd[:2] == ["nft", "-f"]:
            self.loaded = kwargs.get("input") or ""
        elif cmd[:2] == ["nft", "list"]:
            listed = [line for line in self.loaded.splitlines() if not line.startswith("destroy table")]
            result.stdout = "\n".join(
                (line + " packets 0 bytes 0" if line.strip().startswith("counter") else line).replace(
                    "reject with icmpx type", "reject with icmpx") for line in listed) + "\n"
        elif cmd[:4] == ["ip", "-4", "-o", "route"] and cmd[4] == "show" and "default" in cmd:
            result.stdout = fixture("ip-route-default.txt")
        elif cmd[:2] == ["ip", "route"] and cmd[2] == "replace":
            result.stdout = ""
        else:
            raise AssertionError("unexpected command %r" % (cmd,))
        return result


def docker_sidecar_image():
    """The local sidecar image for the bind-mount probe, or None."""
    docker = shutil.which("docker")
    if not docker:
        return None
    for name in ("g9s-devbox-vpn-dummy:local", "g9s-devbox-vpn-openvpn:local", "g9s-devbox-vpn-cpyvpn:local"):
        if run([docker, "image", "inspect", name], timeout=60).returncode == 0:
            return name
    return None


BIND_MOUNT_PROBE = r'''
import json, os, sys
sys.path.insert(0, "/usr/local/lib/g9svpn/sidecar")
import supervisor
out = {}
for path in ("/etc/resolv.conf", "/etc/hosts"):
    entry = {"mount": os.path.ismount(path)}
    try:
        supervisor._atomic_write(path, "nameserver 10.250.0.1\n", 0o644)
        entry["rename"] = "ok"
    except OSError as exc:
        entry["rename"] = "errno %d" % exc.errno
    # the failed rename of the probe leaves its own temp file: removed here,
    # so the leftover check below speaks about the in-place writer only
    for name in os.listdir("/etc"):
        if name.startswith(os.path.basename(path) + ".tmp."):
            os.unlink(os.path.join("/etc", name))
    try:
        supervisor.write_managed(path, "nameserver 10.250.0.1\n", 0o644)
        entry["inplace"] = "ok"
    except OSError as exc:
        entry["inplace"] = "errno %d" % exc.errno
    entry["content"] = open(path).read()
    entry["still_mounted"] = os.path.ismount(path)
    out[path] = entry
out["leftovers"] = [n for n in os.listdir("/etc") if ".tmp." in n]
print(json.dumps(out))
'''


def test_managed_files(h, s, tmp):
    sup = s.supervisor
    root = os.path.join(tmp, "managed")
    os.makedirs(root)
    target = os.path.join(root, "resolv.conf")
    write_text(target, "nameserver 127.0.0.11\n")
    os.chmod(target, 0o644)
    sup._write_in_place(target, "nameserver 10.250.0.1\nnameserver 10.250.0.2\n")
    h.equal("inplace-content", read(target), "nameserver 10.250.0.1\nnameserver 10.250.0.2\n")
    h.equal("inplace-no-rename-leftovers", sorted(os.listdir(root)), ["resolv.conf"])
    h.equal("inplace-mode-kept", mode_of(target), "0o644")
    link = os.path.join(root, "link.conf")
    os.symlink(target, link)
    exc = h.raises("inplace-refuses-symlink", OSError, sup._write_in_place, link, "x\n")
    if exc is not None:
        h.equal("inplace-symlink-errno", exc.errno, errno.ELOOP)
    h.raises("inplace-refuses-directory", OSError, sup._write_in_place, root, "x\n")
    created = os.path.join(root, "new.conf")
    sup.write_managed(created, "created\n", 0o644)
    h.equal("managed-creates-missing-file", (read(created), mode_of(created)), ("created\n", "0o644"))
    h.equal("managed-writes-existing-in-place", sup.write_managed(target, "again\n") is None and read(target) == "again\n", True)

    # The init of the runtime writes both Docker-managed files in place and
    # keeps the lines of /etc/hosts that are not its own.
    paths = test_paths(os.path.join(tmp, "runtime"))
    write_text(paths["resolv_conf"], "nameserver 127.0.0.11\noptions ndots:0\n")
    write_text(paths["hosts"], "127.0.0.1 localhost\n::1 localhost\n")
    runtime = sup.Runtime(paths, run=FakeRun())
    runtime.profile_id = "corp1"
    runtime.profile = s.profile("corp1", proxy_subnet="172.17.0.0/16", listener_address="172.17.0.2",
                                   egress_subnet="10.9.0.0/24")
    runtime.source, runtime.sha = "local", "0" * 64
    runtime.core = sup.Core(False, 30, 3, "tap0")
    runtime.init_network()
    h.equal("runtime-resolv-from-profile", read(paths["resolv_conf"]), "nameserver 10.250.0.1\nnameserver 10.250.0.2\n")
    hosts = read(paths["hosts"])
    h.check("runtime-hosts-keeps-foreign-lines", hosts.startswith("127.0.0.1 localhost\n::1 localhost\n"), hosts)
    h.check("runtime-hosts-managed-block", "192.0.2.10 vpn.corp1.example\n10.250.0.172 git.corp1.example\n" in hosts
            and hosts.count(sup.HOSTS_BEGIN) == 1 and hosts.count(sup.HOSTS_END) == 1, hosts)
    h.check("runtime-no-tmp-files", not [n for n in os.listdir(paths["run"]) if ".tmp." in n], os.listdir(paths["run"]))
    h.check("runtime-idempotent-hosts", (runtime.write_hosts() or read(paths["hosts"])) == hosts, "second write differs")
    h.raises("runtime-unwritable-resolv-is-loud", SystemExit, _init_with_unwritable, sup, paths, s)

    # FR-1 in a real container: Docker bind-mounts the two files; a rename
    # over the mount point must fail (EBUSY) while the in-place write works.
    image = docker_sidecar_image()
    if image is None:
        h.not_proven("bind-mount-inplace", "no local sidecar image (scripts/vpn-build-images.sh) or no docker on this host")
    else:
        mount_dir = os.path.join(tmp, "mounts")
        os.makedirs(mount_dir)
        for name in ("resolv.conf", "hosts"):
            write_text(os.path.join(mount_dir, name), "nameserver 127.0.0.11\n")
        proc = run(["docker", "run", "--rm", "--entrypoint", "python3", "-v",
                    os.path.join(mount_dir, "resolv.conf") + ":/etc/resolv.conf", "-v",
                    os.path.join(mount_dir, "hosts") + ":/etc/hosts", image, "-c", BIND_MOUNT_PROBE], timeout=180)
        try:
            report = json.loads(proc.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            report = {}
            h.fail("bind-mount-probe-ran", (proc.stdout + proc.stderr)[-400:])
        for path in ("/etc/resolv.conf", "/etc/hosts"):
            entry = report.get(path, {})
            h.check("bind-mount-is-mounted-" + path.strip("/").replace("/", "-"), entry.get("mount") is True, entry)
            h.check("bind-mount-rename-fails-" + path.strip("/").replace("/", "-"),
                    entry.get("rename", "").startswith("errno"), entry)
            h.check("bind-mount-rename-is-ebusy-" + path.strip("/").replace("/", "-"), entry.get("rename") == "errno %d" % errno.EBUSY, entry)
            h.equal("bind-mount-inplace-works-" + path.strip("/").replace("/", "-"), entry.get("inplace"), "ok")
            h.equal("bind-mount-content-written-" + path.strip("/").replace("/", "-"), entry.get("content"), "nameserver 10.250.0.1\n")
            h.equal("bind-mount-still-mounted-" + path.strip("/").replace("/", "-"), entry.get("still_mounted"), True)
        h.equal("bind-mount-no-leftovers", report.get("leftovers"), [])


def _init_with_unwritable(sup, paths, s):
    runtime = sup.Runtime(paths, run=FakeRun())
    runtime.profile_id = "corp1"
    runtime.profile = s.profile("corp1", proxy_subnet="172.17.0.0/16", listener_address="172.17.0.2",
                                   egress_subnet="10.9.0.0/24")
    runtime.source, runtime.sha = "local", "0" * 64
    runtime.core = sup.Core(False, 30, 3, "tap0")
    os.remove(paths["resolv_conf"])
    os.symlink(os.path.join(paths["run"], "elsewhere"), paths["resolv_conf"])  # a symlink: refused, never followed
    try:
        runtime.init_network()
    finally:
        os.unlink(paths["resolv_conf"])


def test_managed_files_mutations(h, s):
    source = os.path.join(SIDE_DIR, "supervisor.py")

    def symlink_followed(mutant):
        directory = temp_dir()
        target = os.path.join(directory, "target")
        link = os.path.join(directory, "link")
        write_text(target, "original\n")
        os.symlink(target, link)
        try:
            mutant._write_in_place(link, "through the symlink\n")
            return True
        except OSError:
            return False

    h.mutation("inplace-follows-symlink", lambda: symlink_followed(load_mutant(
        source, "    flags = os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, \"O_CLOEXEC\", 0)",
        "    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, \"O_CLOEXEC\", 0)")))
    # The writer must not come back to rename: the textual pin below holds it.
    text = read(source)
    h.check("pin-managed-files-written-in-place", "write_managed(self.paths[\"resolv_conf\"]" in text
            and "write_managed(path, text + " in text and "os.replace" not in text.split("def _write_in_place")[1].split("def write_managed")[0],
            "resolv.conf/hosts are not written in place")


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


class CannedDns(threading.Thread):
    """A UDP DNS responder: one A record for ``name``, an empty answer for
    any other name."""

    def __init__(self, name, address):
        super().__init__(daemon=True)
        self.name_to_answer, self.address = name, address
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.running = True

    def run(self):
        while self.running:
            try:
                packet, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            offset, labels = 12, []
            while offset < len(packet) and packet[offset]:
                labels.append(packet[offset + 1:offset + 1 + packet[offset]].decode("ascii", "replace"))
                offset += 1 + packet[offset]
            asked = ".".join(labels)
            answers = struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton(self.address) if asked == self.name_to_answer else b""
            reply = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if answers else 0, 0, 0) \
                + packet[12:offset + 5] + (b"\xc0\x0c" + answers if answers else b"")
            try:
                self.sock.sendto(reply, peer)
            except OSError:
                pass

    def close(self):
        self.running = False
        self.join(timeout=2)
        self.sock.close()


def test_dnsprobe_consumer(h, s):
    """FR-12: the supervisor's DNS probe is the shared codec
    ``vpnlib.dnsprobe`` — no local copy is left, the refusal names are the
    supervisor's, and a codec whose parser finds nothing makes the probe
    refuse."""
    text = read(os.path.join(SIDE_DIR, "supervisor.py"))
    h.check("supervisor-has-no-local-codec", "HHHHHH" not in text and "_skip_name" not in text
            and "from vpnlib import dnsprobe" in text, "a local codec is left")
    server = CannedDns("app.dummy.example", "10.254.10.80")
    server.start()
    try:
        h.equal("supervisor-dns-through-the-codec",
                s.supervisor._dns_query("127.0.0.1", "app.dummy.example", 2, server.port), "10.254.10.80")
        exc = h.raises("supervisor-dns-no-a-record", s.supervisor.ProbeError, s.supervisor._dns_query,
                       "127.0.0.1", "other.example", 2, server.port)
        h.check("supervisor-dns-refusal-name-kept", exc is not None and str(exc) == "dns: no A record for the canary name",
                repr(exc))
        mutant = load_mutant(os.path.join(VPNLIB_DIR, "dnsprobe.py"), "return flags & 0x000F, addresses", "return 0, []")
        with injected(mutant):
            spec = importlib.util.spec_from_file_location("supervisor_dnsprobe_mut", os.path.join(SIDE_DIR, "supervisor.py"))
            sup = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(sup)

            def refuses():
                try:
                    sup._dns_query("127.0.0.1", "app.dummy.example", 2, server.port)
                    return False
                except sup.ProbeError:
                    return True
            h.mutation("supervisor-calls-the-shared-codec", refuses)
    finally:
        server.close()


# ---- the driver's terminal (RB-A2-05) -----------------------------------------

def dummy_launch(tmp, mode=None, otp=True):
    """A launch file for the dummy driver off-Linux: no device, responders on
    loopback; returns ``(launch path, mode path, ports)``."""
    work = os.path.join(tmp, "work")
    os.makedirs(work, exist_ok=True)
    mode_path = os.path.join(work, "dummy-mode.json")
    if mode is not None:
        write_text(mode_path, json.dumps(mode))
    dns_port, http_port = free_port(), free_port()
    launch = {
        "profile": "dummy", "tun": "g9sdummy0", "dns_servers": ["10.254.10.53"], "canary_host": "10.254.10.80",
        "canary_port": 8080, "canary_name": "app.dummy.example", "driver_json": os.path.join(tmp, "driver.json"),
        "hook_log": os.path.join(work, "hook.log"), "ctl": os.path.join(work, "dummy-ctl.sock"), "mode_file": mode_path,
        "otp": otp, "auto_connect": not otp, "with_tun": False,
        "bind": {"host": "127.0.0.1", "dns_port": dns_port, "http_port": http_port},
    }
    path = os.path.join(work, "dummy.json")
    write_text(path, json.dumps(launch))
    return path, mode_path, (dns_port, http_port)


def wait_until(predicate, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def run_terminal(h, s, tmp, mode=None, adapter=None, connect_timeout=60, code=CODE, until=None, timeout=8.0):
    """The dummy driver on a supervisor PTY until ``until(driver)`` holds;
    returns ``(driver, lines, logs, exit code)`` with the driver stopped."""
    path, _mode_path, _ports = dummy_launch(tmp, mode)
    lines, logs = [], []
    driver = s.pty.PtyDriver(adapter or s.adapters.get("dummy")(), bytearray(code.encode()), lines.append, logs.append,
                             connect_timeout)
    argv = [PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path]
    proc = driver.start(argv, dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    try:
        met = wait_until(lambda: until(driver, lines) if until else driver.poll() is not None, timeout)
        h.check("pty-condition-met", met, "lines=%r logs=%r events=%r" % (lines, logs, list(driver.events.queue)))
        code_out = proc.poll()  # None while the driver keeps running (connected, or waiting to be stopped)
    finally:
        driver.stop()
    return driver, lines, logs, code_out


def test_pty_driver(h, s, tmp):
    pty = s.pty
    import termios
    # The terminal: echo off on the slave before anything runs.
    master, slave = pty.open_terminal()
    h.check("pty-echo-off-on-the-slave", pty.echo_off(slave))
    attrs = termios.tcgetattr(slave)
    h.equal("pty-echo-flags-cleared", (attrs[3] & termios.ECHO, attrs[3] & termios.ECHONL), (0, 0))
    h.check("pty-fds-above-stdio", master >= 3 and slave >= 3, (master, slave))
    os.close(master)
    os.close(slave)
    # The adapter settings: the pinned driver's prompt, the defaults filled in.
    cpy_module = importlib.import_module("adapters.cpyvpn")
    cpy = s.adapters.get("cpyvpn")()
    settings = s.adapters.otp_settings(cpy)
    h.equal("pty-settings-cpyvpn", (settings["otp_prompt"], settings["otp_pre_prompts"][1:], settings["prompt_timeout"],
                                    settings["otp_send_delay"], settings["fixed_delay"]),
            (cpy_module.OTP_PROMPT, cpy_module.OTP_PRE_PROMPTS[1:], 60.0, 0.2, False))
    plain = s.adapters.otp_settings(type("Plain", (), {})())
    h.equal("pty-settings-defaults", plain, {"otp_prompt": None, "otp_pre_prompts": (), "prompt_timeout": 60.0,
                                             "otp_send_delay": 0.2, "fixed_delay": True})
    dummy = s.adapters.get("dummy")()
    dummy_prompt = s.adapters.otp_settings(dummy)["otp_prompt"]
    # the stand's driver asks with the driver's text ``Your input: ``; its adapter knows that text only
    h.check("pty-settings-dummy-prompt-is-the-stand-drivers-text",
            re.search(dummy_prompt, b"Your input: ") and not re.search(dummy_prompt, b"Enter OTP code: "), dummy_prompt)
    # The prompt expressions of the pinned commit (61-control-plane.md section 5).
    # A tail never contains a newline (lines are split off first), so the
    # expressions are read on newline-free tails.
    prompt = re.compile(cpy.otp_prompt)
    for tail in (b"Your input: ", b"\r\nYour input: ", b"header line\r\nYour input: "):
        h.check("pty-prompt-matches-" + repr(tail), prompt.search(tail), tail)
    for tail in (b"xYour input: ", b"Your input", b"Your input: x"):
        h.check("pty-prompt-rejects-" + repr(tail), not prompt.search(tail), tail)
    # Finding 16, the third gap (real environment, 2026-12-17): the gateway asks its second factor with its
    # OWN question — measured after the line ``Standard login``: ``Enter OTP code: `` — and the adapter that
    # knew ``Your input: `` only met it as ``unexpected-prompt (password-prompt)``; the code was never
    # written. The question is recognised by the word, on the stripped line (the decision of the operator:
    # the prompt is not compared as a whole) — the blanks at both ends and the text before it on the line
    # do not matter while it carries no colon (a line of the form ``key: value`` is not a question — finding
    # W15); the questions of the first factor, a line with a value after the colon and a traceback that
    # merely mentions the word are not the question.
    for tail in (b"Enter OTP code: ", b"Enter OTP code:", b"Standard login\r\nEnter OTP code: ", b"  Enter OTP code: ",
                 b"Enter OTP code:\t", b"Authenticating... Enter OTP code: ", b"Enter your one-time OTP: "):
        h.check("pty-gateway-question-matches-" + repr(tail), prompt.search(tail), tail)
    for tail in (b"Password: ", b"Passcode: ", b"Tokencode: ", b"Keyfob PIN: ", b"Enter OTP code: x", b"OTP",
                 b"OTP: 123456", b"OTP maker found: 'x'.", b"Note: Enter OTP code: ",
                 b"RuntimeError: OTP form is abnormal! Please, use browser to and fix the issue(s):"):
        h.check("pty-gateway-question-rejects-" + repr(tail), not prompt.search(tail), tail)
    realm = [re.compile(p) for p, label in cpy.otp_pre_prompts if label == "realm-selection"]
    keyfob = [re.compile(p) for p, label in cpy.otp_pre_prompts if label == "keyfob-pin"]
    h.check("pty-pre-prompt-realm-line", any(r.search(b"Select login option\r\n") for r in realm))
    h.check("pty-pre-prompt-realm-index", any(r.search(b"Index [1-3]:") for r in realm))
    h.check("pty-pre-prompt-keyfob", any(r.search(b"\r\nKeyfob PIN: ") for r in keyfob))
    h.check("pty-pre-prompt-keyfob-not-mid-line", not any(r.search(b"xKeyfob PIN: ") for r in keyfob))

    # (a) the prompt, then the code: sent after the prompt, not echoed, read by the driver.
    driver, lines, logs, rc = run_terminal(h, s, os.path.join(tmp, "accept"), mode={"mode": "accept"},
                                            until=lambda d, ls: any(b"connected" in line for line in ls))
    h.check("pty-code-sent-after-the-prompt", driver.sent == "after the prompt" and driver.prompt_seen is not None, (driver.sent, logs))
    h.check("pty-prompt-was-the-tail", any(line.startswith(b"Your input: ") for line in lines), lines)
    h.check("pty-code-not-echoed", CODE.encode() not in b"\n".join(lines), lines)
    h.check("pty-driver-read-the-code", any(b"connected" in line for line in lines), lines)
    h.check("pty-driver-still-running-at-stop", rc is None, rc)
    # (b) echo mode: the driver prints the code (the positive control of the log scan, RB-A2-01).
    _d, lines, _l, _rc = run_terminal(h, s, os.path.join(tmp, "echo"), mode={"mode": "echo"},
                                      until=lambda d, ls: any(b"connected" in line for line in ls))
    h.check("pty-echo-mode-prints-the-code", any(CODE.encode() in line for line in lines), lines)
    # (c) a request for input before the prompt: unexpected-prompt, the code never written.
    driver, lines, logs, rc = run_terminal(h, s, os.path.join(tmp, "pre"), mode={"pre_prompt": "Select login option:"},
                                            until=lambda d, ls: not d.events.empty())
    name, detail = driver.events.get_nowait()
    h.equal("pty-early-prompt-outcome", (name, detail), ("unexpected-prompt", "password-prompt"))
    h.check("pty-early-prompt-code-never-written", driver.sent is None and driver.prompt_seen is None, (driver.sent, logs))
    h.check("pty-early-prompt-no-code-in-output", CODE.encode() not in b"\n".join(lines), lines)
    h.check("pty-early-prompt-driver-never-connected", not any(b"connected" in line for line in lines), lines)
    # the known preceding prompts carry their label
    class Realm:
        otp_prompt = cpy.otp_prompt
        otp_pre_prompts = ((rb"(?:^|[\r\n])Index \[1-\d+\]:$", "realm-selection"),)
    driver, lines, logs, rc = run_terminal(h, s, os.path.join(tmp, "index"), mode={"pre_prompt": "Index [1-2]:"},
                                            adapter=Realm(), until=lambda d, ls: not d.events.empty())
    name, detail = driver.events.get_nowait()
    h.equal("pty-known-pre-prompt-label", (name, detail), ("unexpected-prompt", "realm-selection"))
    h.check("pty-known-pre-prompt-code-never-written", driver.sent is None, driver.sent)
    # the realm selection of the pinned driver: the option lines, then ``Index [1-N]:`` — the adapter's list names it
    class CpyPrompts:
        otp_prompt = cpy.otp_prompt
        otp_pre_prompts = cpy.otp_pre_prompts
    driver, lines, logs, rc = run_terminal(h, s, os.path.join(tmp, "realm"), mode={"pre_prompt": "Select login option\n1 first realm\n2 second realm\nIndex [1-2]:"},
                                            adapter=CpyPrompts(), until=lambda d, ls: not d.events.empty())
    name, detail = driver.events.get_nowait()
    h.equal("pty-realm-line-outcome", (name, detail), ("unexpected-prompt", "realm-selection"))
    # (d) no prompt in time: prompt-timeout (bounded by connect_timeout), the code never written.
    started = time.monotonic()
    driver, lines, logs, rc = run_terminal(h, s, os.path.join(tmp, "late"), mode={"prompt_delay": 30}, connect_timeout=2,
                                            until=lambda d, ls: not d.events.empty())
    name, detail = driver.events.get_nowait()
    h.equal("pty-prompt-timeout-outcome", name, "prompt-timeout")
    h.check("pty-prompt-timeout-in-time", 2.0 <= time.monotonic() - started < 6.0, time.monotonic() - started)
    h.check("pty-prompt-timeout-code-never-written", driver.sent is None and CODE.encode() not in b"\n".join(lines), (driver.sent, lines))
    # (e) stop: no write after it, even with the prompt still to come.
    path, _m, _p = dummy_launch(os.path.join(tmp, "stop"), mode={"prompt_delay": 30})
    driver = pty.PtyDriver(s.adapters.get("dummy")(), bytearray(CODE.encode()), lambda line: None, lambda m: None, 60)
    proc = driver.start([PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path], dict(os.environ))
    time.sleep(0.3)
    driver.stop()
    h.check("pty-stop-ends-the-driver", proc.poll() is not None, proc.poll())
    h.check("pty-stop-nothing-written", driver.sent is None, driver.sent)
    # (f) an adapter without a declared prompt: the fixed delay from the driver start.
    class Fixed:
        otp_prompt = None
        otp_send_delay = 0.3
    driver, lines, logs, rc = run_terminal(h, s, os.path.join(tmp, "fixed"), mode={"mode": "accept"}, adapter=Fixed(),
                                            until=lambda d, ls: any(b"connected" in line for line in ls))
    h.equal("pty-fixed-delay-mode-writes-after-the-start", driver.sent, "fixed delay after the driver start")
    h.check("pty-fixed-delay-no-prompt-recognised", driver.prompt_seen is None, driver.prompt_seen)
    h.equal("pty-child-is-a-childprocess", type(driver.proc).__name__, "ChildProcess")
    # (f2) B-011: the session term of the driver's line lands in the queue as
    # ``("session-term", parsed)`` — after the code was sent (the spot runs
    # for every whole line, the ``_decided`` check sits below); a line of
    # another kind and an adapter without the declaration give no event.
    term_parse = s.adapters.parse_session_term
    dummy_adapter = s.adapters.get("dummy")()
    synth = b"Session will expire around 2030-01-02 03:04:05. Duration is 8.0 hour(s)."
    h.equal("term-parse-synthetic", term_parse(cpy, synth), {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 28800})
    h.check("term-parse-prefix-tolerant",
            term_parse(cpy, b"driver[12]: Session will expire around 2030-01-02 03:04:05. Duration is 16.5 hour(s).")
            == {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 59400}, "")
    h.check("term-parse-no-match", term_parse(cpy, b"nothing of the kind here") is None, "")
    h.check("term-parse-non-bytes", term_parse(cpy, synth.decode()) is None, "")
    import datetime
    # The dummy adapter declares the SAME pattern object as the cpyvpn one
    # (one source, adapters/__init__): the stand's OTP profile carries the
    # term like a real one.
    h.check("term-parse-one-source", dummy_adapter.session_term is cpy.session_term, "")
    # The line dummy_driver.report_session_term prints is parsed by the
    # dummy adapter's declaration into the expected term; with
    # session_hours = null the driver prints no line — no event.
    import io as _io
    import contextlib as _cl
    dspec = importlib.util.spec_from_file_location(
        "b011_dummy_driver", os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"))
    dmod = importlib.util.module_from_spec(dspec)
    dspec.loader.exec_module(dmod)

    class _StubDriver:
        mode = {"session_hours": 8.0}

    buf = _io.StringIO()
    with _cl.redirect_stdout(buf):
        dmod.report_session_term(_StubDriver())
    driver_line = buf.getvalue().encode()
    parsed_line = term_parse(dummy_adapter, driver_line)
    expected_moment = datetime.datetime.now() + datetime.timedelta(hours=8)
    h.check("term-parse-dummy-driver-line",
            parsed_line is not None and parsed_line["duration_s"] == 28800
            and parsed_line["expires_at"].endswith("Z")
            and abs(datetime.datetime.fromisoformat(parsed_line["expires_at"].replace("Z", "+00:00")).replace(tzinfo=None)
                    - expected_moment) <= datetime.timedelta(seconds=3), driver_line)

    class _NullDriver:
        mode = {"session_hours": None}

    buf = _io.StringIO()
    with _cl.redirect_stdout(buf):
        dmod.report_session_term(_NullDriver())
    h.check("term-parse-dummy-driver-null-no-line", buf.getvalue() == "", buf.getvalue())
    # Any unreasonable term is no term: the pattern admits a digit run that
    # overflows float to inf (its round would raise OverflowError in the
    # reader thread), negatives and beyond ten years are refused too.
    for absurd in (b"Session will expire around 2030-01-02 03:04:05. Duration is " + b"9" * 400 + b" hour(s).",
                   b"Session will expire around 2030-01-02 03:04:05. Duration is -1.0 hour(s).",
                   b"Session will expire around 2030-01-02 03:04:05. Duration is 87601.0 hour(s)."):
        h.check("term-parse-absurd-" + repr(absurd[-20:])[:24], term_parse(cpy, absurd) is None, term_parse(cpy, absurd))

    # The reader thread survives such a line and keeps processing the next
    # one (the code was written before: the spot runs after ``_decided``).
    class AbsurdAdapter:
        otp_prompt = None
        otp_send_delay = 0.1
        session_term = cpy.session_term
    absurd_script = ("import sys\nsys.stdin.readline()\n"
                     "print('Session will expire around 2030-01-02 03:04:05. Duration is ' + '9' * 400 + ' hour(s).', flush=True)\n"
                     "print('after-absurd', flush=True)\n")
    lines, logs = [], []
    driver = s.pty.PtyDriver(AbsurdAdapter(), bytearray(CODE.encode()), lines.append, logs.append, 60)
    driver.start([PYTHON, "-c", absurd_script], dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    try:
        met = wait_until(lambda: any(b"after-absurd" in line for line in lines), 8)
        h.check("pty-session-term-absurd-line-reader-alive",
                met and driver.sent is not None and not any(item[0] == "session-term" for item in list(driver.events.queue)),
                (met, driver.sent, list(driver.events.queue)))
    finally:
        driver.stop()

    class NoTerm:
        pass

    h.check("term-parse-adapter-without-declaration", term_parse(NoTerm(), synth) is None, "")

    class TermAdapter:
        otp_prompt = dummy_adapter.otp_prompt
        session_term = cpy_module.SESSION_TERM
    driver, lines, logs, rc = run_terminal(h, s, os.path.join(tmp, "term"), mode={"mode": "accept"},
                                            adapter=TermAdapter(), until=lambda d, ls: not d.events.empty())
    h.equal("pty-session-term-event-name", driver.events.get_nowait()[0], "session-term")
    h.check("pty-session-term-no-other-events", driver.events.empty(), list(driver.events.queue))
    _d, lines, _l, _rc = run_terminal(h, s, os.path.join(tmp, "term-line"), mode={"mode": "accept"},
                                      adapter=TermAdapter(), until=lambda d, ls: any(b"Session will expire" in l for l in ls))
    h.check("pty-session-term-line-passes-the-owner", any(b"Session will expire around" in l for l in lines), lines)
    class NoTermAdapter:
        otp_prompt = dummy_adapter.otp_prompt

    _d, lines, _l, _rc = run_terminal(h, s, os.path.join(tmp, "term-plain"), mode={"mode": "accept"},
                                      adapter=NoTermAdapter(), until=lambda d, ls: any(b"Session will expire" in l for l in ls))
    h.check("pty-session-term-no-declaration-no-event", _d.events.empty()
            and any(b"Session will expire" in l for l in lines), (list(_d.events.queue), len(lines)))
    # (g) finding 16, the third gap: the gateway's own question, asked the way the pinned driver's UI asks
    # it — ``getpass`` after the line ``Standard login`` — on a stand-in child with the same calls. The code
    # is written after the question, is read by it and is never echoed (the child reports the length only).
    question = ("import getpass\n"
                "print('Checking SSL mode.')\n"
                "print('Standard login', flush=True)\n"
                "answer = getpass.getpass('Enter OTP code: ')\n"
                "print('read %d bytes' % len(answer), flush=True)\n")

    def ask_the_gateway_question(adapter):
        lines, logs = [], []
        driver = pty.PtyDriver(adapter, bytearray(CODE.encode()), lines.append, logs.append, 60)
        driver.start([PYTHON, "-c", question], dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        try:
            met = wait_until(lambda: any(line.startswith(b"read ") for line in lines) or not driver.events.empty(), 8)
            outcome = driver.events.get_nowait() if not driver.events.empty() else None
        finally:
            driver.stop()
        return driver, lines, logs, met, outcome

    driver, lines, logs, met, outcome = ask_the_gateway_question(cpy)
    h.check("pty-gateway-question-condition-met", met, "lines=%r logs=%r outcome=%r" % (lines, logs, outcome))
    h.equal("pty-gateway-question-code-sent-after-the-prompt", driver.sent, "after the prompt")
    h.check("pty-gateway-question-read-by-the-driver", b"read %d bytes" % len(CODE.encode()) in lines, (lines, logs, outcome))
    h.check("pty-gateway-question-code-not-echoed", CODE.encode() not in b"\n".join(lines), lines)
    h.check("pty-gateway-question-header-is-a-line", b"Standard login" in lines, lines)

    def gateway_question_not_known(mutant):
        # the adapter that knows the driver's text only: the gateway's question is met as unexpected-prompt
        # with the generic label and the code is never written — the symptom of the real environment
        _d, _lines, _logs, _met, outcome = ask_the_gateway_question(mutant.Adapter())
        return outcome == ("unexpected-prompt", "password-prompt") and _d.sent is None

    mutate(h, "cpy-adapter-gateway-question-not-known", os.path.join(SIDE_DIR, "adapters", "cpyvpn.py"),
           r"Your input|(?i:[^:\r\n]*otp[^:\r\n]*)", "Your input", gateway_question_not_known)

    source = os.path.join(SIDE_DIR, "pty_driver.py")

    def sends_before_the_prompt(mutant):
        # prompt-delay 1.0: the driver's journal line comes first; the prompt itself not before 1.0 s.
        lines, logs = [], []
        path, _m, _p = dummy_launch(os.path.join(temp_dir(), "mut"), mode={"prompt_delay": 1.0})
        driver = mutant.PtyDriver(s.adapters.get("dummy")(), bytearray(CODE.encode()), lines.append, logs.append, 60)
        argv = [PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path]
        started = time.monotonic()
        driver.start(argv, dict(os.environ))
        try:
            wait_until(lambda: driver.sent is not None, 6)
            return driver.sent is not None and driver.prompt_seen is not None and driver.prompt_seen - started < 0.9
        finally:
            driver.stop()

    mutate(h, "pty-code-written-without-the-prompt", source,
           "                if self.prompt_re.search(buffer):", "                if True:", sends_before_the_prompt)

    def sends_at_the_pre_prompt(mutant):
        # the realm selection waits for an answer: the code must not be that answer
        lines, logs = [], []
        path, _m, _p = dummy_launch(os.path.join(temp_dir(), "mut1b"), mode={"pre_prompt": "Select login option:"})
        driver = mutant.PtyDriver(s.adapters.get("dummy")(), bytearray(CODE.encode()), lines.append, logs.append, 60)
        driver.start([PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path], dict(os.environ))
        try:
            wait_until(lambda: driver.sent is not None or not driver.events.empty(), 8)
            return driver.sent is not None
        finally:
            driver.stop()

    mutate(h, "pty-code-written-at-a-foreign-prompt", source,
           "                if self.prompt_re.search(buffer):",
           "                if self.prompt_re.search(buffer) or self.unknown_re.search(buffer):", sends_at_the_pre_prompt)

    def pre_prompt_labels_lost(mutant):
        lines, logs = [], []
        path, _m, _p = dummy_launch(os.path.join(temp_dir(), "mut2"), mode={"pre_prompt": "Index [1-2]:"})
        driver = mutant.PtyDriver(Realm(), bytearray(CODE.encode()), lines.append, logs.append, 60)
        driver.start([PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path], dict(os.environ))
        try:
            wait_until(lambda: not driver.events.empty(), 8)
            return driver.events.empty() or driver.events.get_nowait()[1] != "realm-selection"
        finally:
            driver.stop()

    mutate(h, "pty-known-pre-prompts-ignored", source,
           "        for pattern, label in self.pre_prompts:", "        for pattern, label in ():", pre_prompt_labels_lost)

    def echo_left_on(mutant):
        lines, logs = [], []
        path, _m, _p = dummy_launch(os.path.join(temp_dir(), "mut3"), mode={"mode": "accept"})
        driver = mutant.PtyDriver(s.adapters.get("dummy")(), bytearray(CODE.encode()), lines.append, logs.append, 60)
        driver.start([PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path], dict(os.environ))
        try:
            wait_until(lambda: any(b"connected" in line for line in lines), 8)
            return CODE.encode() in b"\n".join(lines)
        finally:
            driver.stop()

    mutate(h, "pty-echo-left-on", source, "    attrs[3] &= ~(termios.ECHO | termios.ECHONL)", "    pass", echo_left_on)

    def code_not_sent_ever(mutant):
        lines, logs = [], []
        path, _m, _p = dummy_launch(os.path.join(temp_dir(), "mut4"), mode={"mode": "accept"})
        driver = mutant.PtyDriver(s.adapters.get("dummy")(), bytearray(CODE.encode()), lines.append, logs.append, 60)
        driver.start([PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path], dict(os.environ))
        try:
            wait_until(lambda: driver.prompt_seen is not None, 6)
            time.sleep(0.6)
            return not any(b"connected" in line for line in lines)  # the prompt came, the code did not
        finally:
            driver.stop()

    h.mutation("pty-code-never-written", lambda: code_not_sent_ever(load_mutant(
        source, "        if delay > 0:\n            self.sleep(delay)\n        with self._lock:\n            if self._decided:\n                return\n            self._decided = True\n            payload = bytes(self.code) + b\"\\n\"\n        os.write(self.master, payload)",
        "        pass")))

    # B-011 mutations.
    def session_term_not_recognised(mutant):
        lines, logs = [], []
        path, _m, _p = dummy_launch(os.path.join(temp_dir(), "mut-term"), mode={"mode": "accept"})
        driver = mutant.PtyDriver(TermAdapter(), bytearray(CODE.encode()), lines.append, logs.append, 60)
        driver.start([PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path], dict(os.environ))
        try:
            wait_until(lambda: any(b"Session will expire" in line for line in lines), 8)
            return not any(item[0] == "session-term" for item in list(driver.events.queue))
        finally:
            driver.stop()

    h.mutation("pty-session-term-not-recognised", lambda: session_term_not_recognised(load_mutant(
        source, "parsed = parse_session_term(self.adapter, last_line)",
        "parsed = None if True else parse_session_term(self.adapter, last_line)")))

    def session_kept_after_driver_exit(mutant):
        core = mutant.Core(True, 30, 3, "snxtun")
        TERM_MUT = {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 28800}
        core.start(T0, None)
        core.command("connect", T0 + 1)
        core.event("session-term", T0 + 2, TERM_MUT)
        core.event("driver-exited", T0 + 3, 0)
        return core.session == TERM_MUT

    h.mutation("sup-session-kept-after-driver-exited", lambda: session_kept_after_driver_exit(load_mutant(
        os.path.join(SIDE_DIR, "supervisor.py"),
        "        self.session = None  # an expired session ends here too (B-011)\n", "")))

    def session_term_taken_in_awaiting(mutant):
        core = mutant.Core(True, 30, 3, "snxtun")
        TERM_MUT = {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 28800}
        core.start(T0, None)
        core.event("session-term", T0 + 1, TERM_MUT)
        return core.session is not None

    h.mutation("sup-session-term-taken-in-awaiting-otp", lambda: session_term_taken_in_awaiting(load_mutant(
        os.path.join(SIDE_DIR, "supervisor.py"),
        "        if self.state not in (\"connecting\", \"up\"):",
        "        if False:")))
    # (the real driver's prompts on this terminal are the NOT PROVEN of the end of the module)


# ---- the code's path: redaction, the previous exit ----------------------------

def run_dummy_process(tmp, mode, code=CODE, timeout=8.0, settle=0.3):
    """The dummy driver in OTP mode as a process on pipes (no terminal): the
    code goes in when the prompt appears (``code=None`` sends nothing);
    returns ``(proc, rc | None, output bytes after ``settle`` seconds, events)``
    once the prompt was answered, the process ended, or ``timeout`` passed."""
    path, _mode_path, _ports = dummy_launch(tmp, mode)
    proc = subprocess.Popen([PYTHON, os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"), "--launch", path],
                            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1"),  # a pipe is block-buffered; the terminal is not
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = bytearray()

    def read_all():
        while True:
            chunk = proc.stdout.read1(256) if hasattr(proc.stdout, "read1") else os.read(proc.stdout.fileno(), 256)
            if not chunk:
                return
            output.extend(chunk)

    reader = threading.Thread(target=read_all, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and proc.poll() is None:
        if bytes(output).endswith(b"Your input: "):
            if code is not None:
                proc.stdin.write(code.encode() + b"\n")
                proc.stdin.flush()
            else:
                proc.stdin.close()  # the terminal is gone before the code
            break
        time.sleep(0.02)
    if code is None:  # the driver must notice the closed terminal and end
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
    time.sleep(settle)
    rc = proc.poll()
    events = []
    try:  # the hook writes one event per file: the last one is what the supervisor reads
        with open(os.path.join(tmp, "driver.json"), "r", encoding="utf-8") as handle:
            events = [json.load(handle)["event"]]
    except (OSError, ValueError, KeyError):
        pass
    return proc, rc, bytes(output), events


def end(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    for stream in (proc.stdin, proc.stdout):
        try:
            stream.close()
        except OSError:
            pass
    return proc.returncode


def test_dummy_otp_modes(h, s, tmp):
    # accept: the code is read, the driver connects; the wrong code is refused like the gateway does
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "acc"), {"mode": "accept"})
    h.check("dummy-otp-prompt-printed", output.endswith(b"Your input: ") or b"Your input: " in output, output)
    rc = end(proc)
    h.equal("dummy-otp-accept-connected", (rc, b"connected" in output, events), (0, True, ["connect"]))
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "wrong"), {"mode": "accept"}, code="000000")
    rc = end(proc)
    h.equal("dummy-otp-wrong-code-refused", (rc, b"refused" in output, b"connected" in output, events), (1, True, False, []))
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "rej"), {"mode": "reject"})
    rc = end(proc)
    h.equal("dummy-otp-reject-mode", (rc, b"code refused" in output, events), (1, True, []))
    # stall: the code is read, nothing connects, the driver waits to be stopped (the connect timeout of the stand)
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "stall"), {"mode": "stall"})
    h.equal("dummy-otp-stall-reading", (rc, b"mode stall" in output), (None, True))
    time.sleep(0.5)
    h.equal("dummy-otp-still-alive", proc.poll(), None)
    rc = end(proc)
    h.equal("dummy-otp-stall-stopped", (rc, events), (0, []))
    # echo: the code is printed (the positive control of the log scan)
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "echo"), {"mode": "echo"})
    rc = end(proc)
    h.check("dummy-otp-echo-prints-the-code", CODE.encode() in output and b"connected" in output, output)
    # expire: the session ends by itself after N seconds (C2 step 6)
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "expire"), {"mode": "accept", "expire": 1}, settle=2.0)
    h.equal("dummy-otp-expire-exits-by-itself", rc, 0)
    rc = end(proc)
    h.equal("dummy-otp-expire-exits", (rc, b"session expired" in output), (0, True))
    h.equal("dummy-otp-expire-event (an exit: the last event stays the connect)", events, ["connect"])
    # a request for input before the prompt: the driver waits for an answer the supervisor never gives
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "pre"), {"pre_prompt": "Keyfob PIN:"})
    h.check("dummy-otp-pre-prompt-is-the-tail", bytes(output).endswith(b"Keyfob PIN:"), output)
    time.sleep(0.3)
    h.equal("dummy-otp-pre-prompt-waits", proc.poll(), None)
    rc = end(proc)
    h.check("dummy-otp-pre-prompt-no-connect", b"connected" not in output, output)
    # prompt-delay: the prompt comes late
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "late"), {"prompt_delay": 1.0}, timeout=0.5)
    h.check("dummy-otp-delayed-prompt-not-yet", b"Your input: " not in output, output)
    rc = end(proc)
    h.check("dummy-otp-delayed-prompt-announced", b"prompt in 1 s" in output, output)
    # a terminal that closes before the code: the driver ends (the attempt is over)
    proc, rc, output, events = run_dummy_process(os.path.join(tmp, "closed"), {"mode": "accept"}, code=None)
    proc.stdin.close()
    deadline = time.monotonic() + 5
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    rc = end(proc)
    h.equal("dummy-otp-terminal-closed-exits", rc, 1)
    h.check("dummy-otp-terminal-closed-announced", b"terminal closed" in output, output)
    dummy = load_by_path("p3v_dummy_modes", os.path.join(SIDE_DIR, "dummy", "dummy_driver.py"))
    h.equal("dummy-otp-wrong-code-is-reserved", dummy.WRONG_CODE, "000000")
    h.equal("dummy-otp-prompt-is-the-pinned-text", dummy.OTP_PROMPT, "Your input: ")
    h.equal("dummy-modes", dummy.MODES, ("accept", "reject", "stall", "echo"))


def test_redact_and_journal(h, s, tmp):
    sup = s.supervisor
    secret = CODE.encode()
    line, leaked = sup.redact(b"the driver printed " + secret + b" in clear", secret)
    h.equal("redact-hits", (leaked, line), (True, sup.REDACTION_MARK))
    h.equal("redact-marker-text", sup.REDACTION_MARK, b"[redacted: one-time code detected in the output]")
    h.equal("redact-str", sup.redact("code %s here" % CODE, secret), ("[redacted: one-time code detected in the output]", True))
    h.equal("redact-miss", sup.redact(b"nothing to see", secret), (b"nothing to see", False))
    h.equal("redact-exact-not-normalised", sup.redact(b"12 3456", secret), (b"12 3456", False))
    h.equal("redact-no-secret", (sup.redact(b"x " + secret, b""), sup.redact(b"x", None)), ((b"x " + secret, False), (b"x", False)))
    # The journal of the runtime: every line passes redact while a code is held.
    paths = test_paths(os.path.join(tmp, "journal"))
    runtime = sup.Runtime(paths)
    runtime.profile, runtime.profile_id, runtime.source, runtime.sha = s.profiles["corp2"], "corp2", "local", "0" * 64
    runtime.core = sup.Core(True, 30, 3, "snxtun", 60)
    runtime.begin_attempt(CODE)
    h.equal("journal-code-is-a-bytearray", bytes(runtime.code), secret)
    runtime.log("driver argv: nothing secret")
    runtime.driver_line(b"Your input: " + secret)
    h.check("journal-leak-flag-raised", runtime.otp_in_logs is True)
    h.check("journal-line-replaced", any(sup.REDACTION_MARK.decode() in line for line in runtime.ring), list(runtime.ring))
    h.check("journal-no-code-in-the-ring", not any(CODE in line for line in runtime.ring), list(runtime.ring))
    h.check("journal-lines-are-prefixed", all(line.startswith(("supervisor[", "driver[")) for line in runtime.ring), list(runtime.ring))
    runtime.wipe_code()
    h.equal("journal-code-wiped", runtime.code, None)
    held = bytearray(CODE.encode())
    runtime.code = held
    runtime.wipe_code()
    h.equal("journal-code-zeroed", bytes(held), b"\x00" * len(CODE))
    runtime.begin_attempt(CODE)
    h.equal("journal-flag-lives-until-the-next-attempt", runtime.otp_in_logs, False)
    runtime.log("x")
    runtime.ring.extend("line %d" % i for i in range(sup.LOG_LINES + 10))
    h.equal("journal-ring-bounded", len(runtime.ring), sup.LOG_LINES)

    source = os.path.join(SIDE_DIR, "supervisor.py")

    def leak_passes(mutant):
        return mutant.redact(b"the driver printed " + secret, secret)[1] is False

    h.mutation("redact-removed", lambda: leak_passes(load_mutant(
        source, "    if not secret:\n        return line, False", "    return line, False")))

    def flag_not_raised(mutant):
        paths2 = test_paths(os.path.join(tmp, "journal-mut"))
        runtime = mutant.Runtime(paths2)
        runtime.begin_attempt(CODE)
        runtime.driver_line(b"code " + secret)
        return runtime.otp_in_logs is False

    h.mutation("journal-leak-flag-not-raised", lambda: flag_not_raised(load_mutant(
        source, "        if leaked:\n            self.otp_in_logs = True", "        pass")))

    def code_not_wiped(mutant):
        paths2 = test_paths(os.path.join(tmp, "journal-mut2"))
        runtime = mutant.Runtime(paths2)
        runtime.begin_attempt(CODE)
        runtime.wipe_code()
        return runtime.code is not None and bytes(runtime.code) == secret

    h.mutation("journal-code-not-wiped", lambda: code_not_wiped(load_mutant(
        source, "        if self.code is not None:\n            for index in range(len(self.code)):\n                self.code[index] = 0\n            self.code = None",
        "        pass")))


def test_last_exit(h, s, tmp):
    sup = s.supervisor
    path = os.path.join(tmp, "last-exit.json")
    h.equal("last-exit-absent", sup.read_last_exit(path), None)
    sup.write_last_exit(path, "connect-timeout", 0)
    h.equal("last-exit-written", json.loads(read(path)), {"schema": 1, "reason": "connect-timeout", "at": "1970-01-01T00:00:00Z"})
    h.equal("last-exit-read", sup.read_last_exit(path), ("connect-timeout", "1970-01-01T00:00:00Z"))
    h.equal("last-exit-mode", mode_of(path), "0o644")
    sup.remove_last_exit(path)
    h.check("last-exit-removed", not os.path.exists(path))
    sup.remove_last_exit(path)  # idempotent
    for text in ("{bad", "[]", '{"schema": 2, "reason": "x"}', '{"schema": 1, "reason": ""}', '{"schema": 1, "reason": 5}'):
        write_text(path, text)
        h.equal("last-exit-invalid-" + text[:12], sup.read_last_exit(path), ("invalid", None))
    sup.remove_last_exit(path)
    # The runtime writes it before an exit with a reason and reads it at init (RB-A2-01).
    paths = test_paths(os.path.join(tmp, "runtime"))
    runtime = sup.Runtime(paths, run=FakeRun())
    runtime.profile, runtime.profile_id, runtime.source, runtime.sha = s.profiles["corp2"], "corp2", "local", "0" * 64
    runtime.core = sup.Core(True, 30, 3, "snxtun", 60)
    play(runtime.core, [("start", 1_000_000.0), ("command-connect", 1_000_001.0)])
    h.check("last-exit-not-written-while-running", not os.path.exists(paths["last_exit"]))
    clock = [1_000_061.0]
    runtime.clock = lambda: clock[0]
    h.check("last-exit-exit-perform-returns-false", runtime.perform(runtime.core.tick(clock[0])) is False)
    h.equal("last-exit-written-on-exit", sup.read_last_exit(paths["last_exit"])[0], "connect-timeout")
    h.check("last-exit-code-wiped-on-exit", runtime.code is None, runtime.code)
    h.check("last-exit-state-says-connect-timeout", _state(paths)[1:], ("connecting", "connect-timeout"))
    # init: read into the runtime, the file removed, the state shows the reason until the next attempt
    runtime2 = sup.Runtime(paths, run=FakeRun())
    runtime2.profile, runtime2.profile_id = s.profiles["corp2"], "corp2"
    runtime2.core = sup.Core(True, 30, 3, "snxtun", 60)
    # what load_manifest does with the file (the env-bound init itself runs in test_manifest_set)
    runtime2.last_exit = sup.read_last_exit(paths["last_exit"])
    sup.remove_last_exit(paths["last_exit"])
    h.equal("last-exit-read-at-init", runtime2.last_exit, ("connect-timeout", "1970-01-12T13:47:41Z"))
    h.check("last-exit-file-removed-at-init", not os.path.exists(paths["last_exit"]))
    play(runtime2.core, [("start", 2_000_000.0, runtime2.last_exit[0])])
    h.equal("last-exit-reason-shown", (runtime2.core.state, runtime2.core.reason), ("awaiting-otp", "connect-timeout"))
    play(runtime2.core, [("command-connect", 2_000_001.0)])
    h.equal("last-exit-reason-cleared-by-the-next-attempt", runtime2.core.reason, None)
    # an unwritable location is loud, not silent
    blocked = os.path.join(tmp, "blocked")
    write_text(blocked, "a file, not a directory\n")
    warnings = []
    runtime.log = lambda message, source="supervisor": warnings.append(message)
    runtime.core.reason = "connect-timeout"
    runtime.paths = dict(paths, last_exit=os.path.join(blocked, "last-exit.json"))
    runtime.write_last_exit()
    h.check("last-exit-unwritable-is-loud", any("will not survive a restart" in line for line in warnings), warnings)

    source = os.path.join(SIDE_DIR, "supervisor.py")

    def not_written(mutant):
        paths2 = test_paths(os.path.join(temp_dir(), "le-mut"))
        runtime = mutant.Runtime(paths2, run=FakeRun())
        runtime.core = mutant.Core(False, 30, 3, "tap0", 60)
        play(runtime.core, [("start", 0.0)])
        runtime.perform(runtime.core.tick(60.0))
        return not os.path.exists(paths2["last_exit"])

    mutate(h, "last-exit-not-written", source,
           "                self.write_last_exit()\n                self.write_state()\n                return False",
           "                self.write_state()\n                return False", not_written)

    def invalid_read_as_reason(mutant):
        target = os.path.join(temp_dir(), "last-exit.json")
        write_text(target, '{"schema": 2, "reason": "x"}')
        return mutant.read_last_exit(target) not in (("invalid", None), None)

    h.mutation("last-exit-invalid-read-as-reason", lambda: invalid_read_as_reason(load_mutant(
        source, "    if not isinstance(document, dict) or document.get(\"schema\") != 1 \\\n            or not isinstance(document.get(\"reason\"), str) or not document[\"reason\"]:\n        return (\"invalid\", None)",
        "    pass")))


# ---- attempts per profile (B-A2-09) ---------------------------------------------

def test_rate_limiter(h, s):
    limiter = s.supervisor.RateLimiter()
    h.equal("limit-first-allowed", limiter.check(1_000.0), (True, 0))
    limiter.record(1_000.0)
    h.equal("limit-gap", limiter.check(1_004.0), (False, 1))
    h.equal("limit-gap-of-4-seconds", limiter.check(1_001.0), (False, 4))
    h.equal("limit-gap-over", limiter.check(1_005.0), (True, 0))
    limiter.record(1_005.0)
    limiter.record(1_010.0)
    h.equal("limit-three-in-the-window", limiter.check(1_015.0), (False, 45))
    h.equal("limit-view", limiter.view(1_015.0), {"window_s": 60, "limit": 3, "used": 3, "next_allowed_in": 45})
    h.equal("limit-view-before-window-passed", limiter.view(1_044.0), {"window_s": 60, "limit": 3, "used": 3, "next_allowed_in": 16})
    h.equal("limit-window-passed", limiter.check(1_060.0), (True, 0))
    h.equal("limit-view-when-allowed", limiter.view(1_060.0), {"window_s": 60, "limit": 3, "used": 2, "next_allowed_in": 0})
    limiter.record(1_060.0)
    h.equal("limit-gap-and-window", limiter.check(1_061.0), (False, 4))
    small = s.supervisor.RateLimiter(gap=0.2)
    small.record(0.0)
    h.equal("limit-retry-after-rounded-up", small.check(0.1), (False, 1))
    source = os.path.join(SIDE_DIR, "supervisor.py")

    def gap_ignored(mutant):
        limiter = mutant.RateLimiter()
        limiter.record(0.0)
        return limiter.check(1.0)[0]

    mutate(h, "limit-gap-ignored", source, "        if self.marks and now - self.marks[-1] < self.gap:",
           "        if False:", gap_ignored)

    def window_ignored(mutant):
        limiter = mutant.RateLimiter()
        for mark in (0.0, 10.0, 20.0):
            limiter.record(mark)
        return limiter.check(30.0)[0]

    mutate(h, "limit-window-ignored", source, "        if len(self.marks) >= self.limit:",
           "        if False:", window_ignored)


# ---- the command queue (RB-A2-06) and the control endpoint ---------------------

class FakeAdapter:
    """Stands in for a driver adapter: records the paths it was given and
    starts a process that sleeps (or exits at once when ``exit_at_once``)."""

    kind = "fake"
    seen = None
    exit_at_once = False

    def prepare(self, profile, paths):
        FakeAdapter.seen = dict(paths)
        return {}

    def argv(self, profile, paths):
        if FakeAdapter.exit_at_once:
            return [PYTHON, "-c", "import sys; sys.exit(3)"]
        return [PYTHON, "-c", "import time; time.sleep(60)"]

    def env(self, profile):
        return {}

    def gateway_from_event(self, event):
        return None

    def link_setup(self, profile, event):
        return []


def otp_runtime(s, tmp, otp=True, **changes):
    """A ``Runtime`` on temp paths with its core started, the main loop not
    running: ``run_commands``/``perform`` are driven by the test (or by
    ``main_loop``)."""
    paths = test_paths(tmp)
    runtime = s.supervisor.Runtime(paths)
    fields = dict(listener_address="127.0.0.1", proxy_subnet="127.0.0.0/8", otp=bool(otp))
    fields.update(changes)
    profile = dataclasses.replace(s.profiles["corp2"], **fields)
    runtime.profile, runtime.profile_id, runtime.source, runtime.sha = profile, profile.id, "local", "0" * 64
    runtime.core = s.supervisor.Core(bool(otp), 30, 3, profile.tun, profile.connect_timeout)
    play(runtime.core, [("start", time.time())])
    runtime.starts = []
    runtime.start_driver = lambda: (runtime.starts.append(1), setattr(runtime, "proc", None))
    return runtime


def main_loop(runtime, stop):
    """The runtime's loop body without the hook/device polling: commands,
    terminal events and time — the way ``loop`` runs them on its own thread."""
    while not stop.is_set():
        try:
            if not runtime.perform(runtime.run_commands(runtime.clock()) + runtime.poll_terminal(runtime.clock())
                                   + runtime.core.tick(runtime.clock())):
                return
        except SystemExit:
            return
        runtime.wake.wait(0.02)
        runtime.wake.clear()


def http(base, method, path, body=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    request = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode()), response.headers.get("Connection")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode()), exc.headers.get("Connection")


def test_command_queue(h, s, tmp):
    runtime = otp_runtime(s, os.path.join(tmp, "queue"))
    stop = threading.Event()
    threading.Thread(target=main_loop, args=(runtime, stop), name="main-loop", daemon=True).start()
    time.sleep(0.1)
    # nothing executed on the caller's thread: the main loop owns Core
    h.equal("queue-idle-executed-nothing", runtime.executed_on, None)
    results = {}

    def submit(name, wait=5.0):
        results[name] = runtime.submit(s.supervisor.Command("connect", CODE), wait=wait)

    threads = [threading.Thread(target=submit, args=(name,)) for name in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    codes = sorted(results[name][0] for name in results)
    h.equal("queue-parallel-connect-one-attempt", (codes, runtime.starts), ([202, 409], [1]))
    h.check("queue-second-is-attempt-in-progress", sorted(results[name][1].get("error", {}).get("code", "accepted") for name in results)
            == ["accepted", "attempt-in-progress"], results)
    h.equal("queue-executed-by-the-main-loop", runtime.executed_on, "main-loop")
    h.equal("queue-attempt-counted-once", len(runtime.limiter.marks), 1)
    h.equal("queue-state-connecting", runtime.core.state, "connecting")
    results = {}

    def submit_pair(name, command):
        results[name] = runtime.submit(command, wait=5.0)

    runtime.limiter = s.supervisor.RateLimiter()  # the stand of the test: the gap does not interfere
    h.equal("queue-stop-through-the-queue", runtime.submit(s.supervisor.Command("stop"))[0], 202)
    h.equal("queue-back-to-waiting", runtime.core.state, "awaiting-otp")
    threads = [threading.Thread(target=submit_pair, args=("connect", s.supervisor.Command("connect", CODE))),
               threading.Thread(target=submit_pair, args=("stop", s.supervisor.Command("stop")))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    h.check("queue-connect-stop-one-attempt", len(runtime.starts) == 2 and runtime.core.state == "awaiting-otp", (runtime.starts, runtime.core.state))
    h.check("queue-connect-stop-answers", sorted(results[name][0] for name in results) in ([200, 202], [202, 202]), results)
    h.check("queue-connect-stop-no-second-attempt", len(runtime.limiter.marks) == 1, list(runtime.limiter.marks))
    stop.set()
    time.sleep(0.1)
    # the main loop gone (busy or down): 503 command-pending after the wait, the command stays queued
    runtime.core = s.supervisor.Core(True, 30, 3, "snxtun", 60)
    play(runtime.core, [("start", time.time())])
    runtime.limiter = s.supervisor.RateLimiter()
    command = s.supervisor.Command("connect", CODE)
    h.equal("queue-pending-503", runtime.submit(command, wait=0.3), s.supervisor.COMMAND_PENDING)
    h.equal("queue-pending-body", s.supervisor.COMMAND_PENDING, (503, {"error": {"code": "command-pending", "message": s.supervisor.COMMAND_PENDING[1]["error"]["message"]}}))
    h.check("queue-pending-command-kept", not command.event.is_set() and runtime.commands.qsize() == 1, runtime.commands.qsize())
    # the limit is checked in the same step as the transition (B-A2-09): the second connect inside the gap is refused
    actions = runtime.run_commands(time.time())
    h.check("queue-queued-command-executed-later", [a.kind for a in actions][:1] == ["start-driver"], [a.kind for a in actions])
    runtime.perform(actions)
    h.equal("queue-queued-command-started-the-driver", len(runtime.starts), 3)
    runtime.commands.put(s.supervisor.Command("stop"))
    actions = runtime.run_commands(time.time())
    h.check("queue-stop-executed", "stop-driver" in [a.kind for a in actions], [a.kind for a in actions])
    runtime.perform(actions)
    command = s.supervisor.Command("connect", CODE)
    runtime.commands.put(command)
    runtime.perform(runtime.run_commands(time.time()))
    h.equal("queue-second-attempt-within-gap-is-429", command.result[0], 429)
    h.check("queue-429-retry-after", command.result[1]["error"]["retry_after"] >= 1, command.result)
    h.equal("queue-refused-attempt-not-counted", len(runtime.limiter.marks), 1)

    source = os.path.join(SIDE_DIR, "supervisor.py")

    def executed_on_the_handler_thread(mutant):
        paths = test_paths(os.path.join(temp_dir(), "q-mut"))
        runtime = mutant.Runtime(paths)
        profile = dataclasses.replace(s.profiles["corp2"])
        runtime.profile, runtime.profile_id, runtime.source, runtime.sha = profile, profile.id, "local", "0" * 64
        runtime.core = mutant.Core(True, 30, 3, profile.tun, profile.connect_timeout)
        play(runtime.core, [("start", 0.0)])
        runtime.start_driver = lambda: None
        command = mutant.Command("connect", CODE)
        runtime.submit(command, wait=0.3)
        return command.result is not None  # no main loop runs here: a result means the handler executed it itself

    mutate(h, "queue-bypassed", source,
           "        self.commands.put(command)\n        self.wake.set()\n        if not command.wait(wait):\n            return COMMAND_PENDING\n        return command.result",
           "        return self.execute(command, self.clock()) and COMMAND_PENDING or command.result", executed_on_the_handler_thread)

    def limit_not_checked(mutant):
        paths = test_paths(os.path.join(temp_dir(), "q-mut2"))
        runtime = mutant.Runtime(paths)
        profile = dataclasses.replace(s.profiles["corp2"])
        runtime.profile, runtime.profile_id, runtime.source, runtime.sha = profile, profile.id, "local", "0" * 64
        runtime.core = mutant.Core(True, 30, 3, profile.tun, profile.connect_timeout)
        play(runtime.core, [("start", 0.0)])
        runtime.start_driver = lambda: None
        first = mutant.Command("connect", CODE)
        runtime.commands.put(first)
        runtime.run_commands(0.0)
        runtime.core.state = "awaiting-otp"  # the previous attempt ended (the stand's reject mode)
        second = mutant.Command("connect", CODE)
        runtime.commands.put(second)
        runtime.run_commands(1.0)
        return second.result[0] == 202  # one second after the first attempt: the gap says 429

    mutate(h, "queue-limit-not-checked", source,
           "            allowed, retry_after = self.limiter.check(now)", "            allowed, retry_after = True, 0", limit_not_checked)


def test_ctl_endpoint(h, s, tmp):
    sup = s.supervisor
    runtime = otp_runtime(s, os.path.join(tmp, "ctl"))
    stop = threading.Event()
    threading.Thread(target=main_loop, args=(runtime, stop), name="main-loop", daemon=True).start()
    port = free_port()
    h.equal("ctl-port-returned", runtime.start_ctl(port=port), port)
    time.sleep(0.15)
    base = "http://127.0.0.1:%d/g9s/vpn/v1/" % port
    status, body, connection = http(base, "GET", "status")
    h.equal("ctl-status", (status, body["protocol"], body["component"], body["profile"], body["state"], body["otp"],
                           body["connect_timeout"], body["reason"]), (200, 1, "sidecar", "corp2", "awaiting-otp", True, 60, None))
    h.equal("ctl-status-attempts", body["attempts"], {"window_s": 60, "limit": 3, "used": 0, "next_allowed_in": 0})
    h.equal("ctl-status-driver", body["driver"], {"running": False, "pid": None})
    h.equal("ctl-status-no-code-field", ("code" in body, body["otp_in_logs"], body["canary"]["ok"]), (False, False, None))
    h.equal("ctl-connection-closed", connection, "close")
    status, body, _ = http("http://127.0.0.1:%d/g9s/vpn/v2/" % port, "GET", "status")
    h.equal("ctl-unknown-version-404", (status, body["error"]["code"]), (404, "not-found"))
    status, body, _ = http(base, "GET", "statusX")
    h.equal("ctl-unknown-endpoint-404", (status, body["error"]["code"]), (404, "not-found"))
    status, body, _ = http("http://127.0.0.1:%d/other/v1/status" % port, "GET", "")
    h.equal("ctl-unknown-prefix-404", status, 404)
    status, body, _ = http(base, "POST", "connect", raw=b"not json")
    h.equal("ctl-connect-not-json", (status, body["error"]["code"]), (400, "bad-request"))
    status, body, _ = http(base, "POST", "connect", body=[1])
    h.equal("ctl-connect-not-object", (status, body["error"]["code"]), (400, "bad-request"))
    status, body, _ = http(base, "POST", "connect", body={})
    h.equal("ctl-connect-code-missing", (status, body["error"]["code"]), (400, "otp-required"))
    status, body, _ = http(base, "POST", "connect", body={"code": "   "})
    h.equal("ctl-connect-code-blank", (status, body["error"]["code"]), (400, "otp-required"))
    status, body, _ = http(base, "POST", "connect", body={"code": "x" * 65})
    h.equal("ctl-connect-code-too-long", (status, body["error"]["code"]), (400, "code-invalid"))
    status, body, _ = http(base, "POST", "connect", body={"code": "ab\x7fc"})
    h.equal("ctl-connect-code-control-char", (status, body["error"]["code"]), (400, "code-invalid"))
    status, body, _ = http(base, "POST", "connect", body={"code": "абв"})
    h.equal("ctl-connect-code-non-ascii", (status, body["error"]["code"]), (400, "code-invalid"))
    status, body, _ = http(base, "POST", "connect", raw=b"x" * (sup.MAX_BODY + 1))
    h.equal("ctl-body-too-large-413", (status, body["error"]["code"]), (413, "body-too-large"))
    h.equal("ctl-refusals-started-nothing", runtime.starts, [])
    status, body, _ = http(base, "POST", "stop")
    h.equal("ctl-stop-while-waiting-200", (status, body), (200, {"protocol": 1, "state": "awaiting-otp"}))
    runtime.ring.extend("journal line %d" % i for i in range(150))
    status, body, _ = http(base, "GET", "logs")
    h.equal("ctl-logs-default-100", (status, body["protocol"], len(body["lines"]), body["lines"][-1]), (200, 1, 100, "journal line 149"))
    status, body, _ = http(base, "GET", "logs?lines=2")
    h.equal("ctl-logs-lines", body["lines"], ["journal line 148", "journal line 149"])
    status, body, _ = http(base, "GET", "logs?lines=501")
    h.equal("ctl-logs-too-many", status, 400)
    status, body, _ = http(base, "GET", "logs?lines=abc")
    h.equal("ctl-logs-not-a-number", status, 400)
    status, body, _ = http(base, "POST", "connect", body={"code": CODE})
    h.equal("ctl-connect-202", (status, body), (202, {"protocol": 1, "accepted": True, "state": "connecting"}))
    h.check("ctl-connect-started-the-driver", runtime.starts == [1] and bytes(runtime.code) == CODE.encode(), (runtime.starts, runtime.code))
    status, body, _ = http(base, "GET", "status")
    h.equal("ctl-status-connecting", (body["state"], body["attempts"]["used"], body["attempts"]["next_allowed_in"] >= 1), ("connecting", 1, True))
    status, body, _ = http(base, "POST", "connect", body={"code": "654321"})
    h.equal("ctl-connect-while-connecting-409", (status, body["error"]["code"]), (409, "attempt-in-progress"))
    h.check("ctl-second-code-not-held", bytes(runtime.code) == CODE.encode(), runtime.code)
    status, body, _ = http(base, "POST", "stop")
    h.equal("ctl-stop-202", (status, body), (202, {"protocol": 1, "accepted": True, "state": "awaiting-otp"}))
    h.check("ctl-stop-wiped-the-code", runtime.code is None, runtime.code)
    status, body, _ = http(base, "POST", "connect", body={"code": CODE})
    h.equal("ctl-rate-limited-429", (status, body["error"]["code"], body["error"]["retry_after"] >= 1), (429, "rate-limited", True))
    status, body, _ = http(base, "GET", "status")
    h.equal("ctl-status-attempts-counted", (body["attempts"]["used"], body["attempts"]["next_allowed_in"] >= 1), (1, True))
    # connect while up
    play(runtime.core, [("event", "connect", time.time(), CONNECT_SNXTUN), ("event", "routes-ok", time.time()),
                        ("event", "canary-tunnel-ok", time.time(), 5), ("event", "listener-ok", time.time())])
    status, body, _ = http(base, "POST", "connect", body={"code": CODE})
    h.equal("ctl-connect-while-up-409", (status, body["error"]["code"]), (409, "not-awaiting"))
    play(runtime.core, [("command-stop", time.time())])
    stop.set()
    time.sleep(0.1)
    runtime.stop_ctl()
    # a profile without OTP: 400 for both commands (B-A2-08); the router reads status and logs
    runtime = otp_runtime(s, os.path.join(tmp, "ctl-plain"), otp=False)
    stop = threading.Event()
    threading.Thread(target=main_loop, args=(runtime, stop), name="main-loop", daemon=True).start()
    port = runtime.start_ctl(port=free_port())
    time.sleep(0.15)
    base = "http://127.0.0.1:%d/g9s/vpn/v1/" % port
    status, body, _ = http(base, "GET", "status")
    h.equal("ctl-plain-status", (status, body["state"], body["otp"]), (200, "connecting", False))
    status, body, _ = http(base, "POST", "connect", body={"code": CODE})
    h.equal("ctl-plain-connect-400", (status, body["error"]["code"]), (400, "not-an-otp-profile"))
    status, body, _ = http(base, "POST", "stop")
    h.equal("ctl-plain-stop-400", (status, body["error"]["code"]), (400, "not-an-otp-profile"))
    stop.set()
    runtime.stop_ctl()
    # the client address: only the proxy subnet (B-A2-03), the kernel rule's second check
    h.equal("ctl-peer-allowed", (sup.peer_allowed("100.100.2.9", s.profiles["corp2"].proxy_network),
                                sup.peer_allowed("100.100.1.9", s.profiles["corp2"].proxy_network),
                                sup.peer_allowed("bad", s.profiles["corp2"].proxy_network)), (True, False, False))
    runtime = otp_runtime(s, os.path.join(tmp, "ctl-peer"), proxy_subnet="10.9.0.0/24")
    stop = threading.Event()
    threading.Thread(target=main_loop, args=(runtime, stop), name="main-loop", daemon=True).start()
    port = runtime.start_ctl(port=free_port())
    time.sleep(0.15)
    base = "http://127.0.0.1:%d/g9s/vpn/v1/" % port
    status, body, _ = http(base, "GET", "status")
    h.equal("ctl-peer-outside-subnet-403", (status, body["error"]["code"]), (403, "peer-rejected"))
    stop.set()
    runtime.stop_ctl()
    h.equal("ctl-port-is-the-design-constant", (sup.CTL_PORT, importlib.import_module("vpnlib.manifest").CONTROL_PORT), (9900, 9900))
    h.check("ctl-prefix-and-protocol", (sup.PREFIX, sup.PROTOCOL, sup.MAX_BODY, sup.COMMAND_WAIT), ("/g9s/vpn/v1/", 1, 8192, 5.0))


# ---- the driver's files in Path A (B-A2-13) ------------------------------------

def panel_driver_files(tmp, corp1, config=OVPN, credentials=True, empty=None):
    """The panel files of ``corp1`` under ``tmp/files``: the driver config and
    the auth credential; ``empty`` names a file written empty."""
    panel_dir = os.path.join(tmp, "files")
    os.makedirs(panel_dir, exist_ok=True)
    files = {"vpn-driver-corp1-config": os.path.join(panel_dir, "vpn-driver-corp1-config"),
             "vpn-cred-corp1-auth": os.path.join(panel_dir, "vpn-cred-corp1-auth")}
    write_bytes(files["vpn-driver-corp1-config"], read_bytes(os.path.join(OVPN, "legacy-positive.ovpn")))
    write_bytes(files["vpn-cred-corp1-auth"], AUTH)
    for name in (empty or ()):
        write_bytes(files[name], b"")
    if not credentials:
        os.remove(files["vpn-cred-corp1-auth"])
    return panel_dir, files


def test_materialize(h, s, tmp):
    sup = s.supervisor
    corp1, corp2 = s.profiles["corp1"], s.profiles["corp2"]
    h.equal("mat-panel-files-corp1", [(name, os.path.basename(source)) for name, source in sup.panel_files(corp1)],
            [("corp1.ovpn", "vpn-driver-corp1-config"), ("auth", "vpn-cred-corp1-auth")])
    h.equal("mat-panel-files-corp2", [(name, os.path.basename(source)) for name, source in sup.panel_files(corp2)],
            [("auth", "vpn-cred-corp2-auth")])
    h.equal("mat-panel-files-dummy", sup.panel_files(s.profiles["dummy"]), [])
    h.check("mat-names-start-not-with-the-manifest-prefix",
            all(not os.path.basename(source).startswith(sup.PANEL_PREFIX) for p in (corp1, corp2) for _n, source in sup.panel_files(p)))
    panel_dir, files = panel_driver_files(tmp, corp1)
    h.equal("mat-check-ok", sup.check_driver_files(corp1, panel_dir), None)
    target = os.path.join(tmp, "work", "driver")
    h.equal("mat-target-returned", sup.materialize_driver_dir(corp1, target, panel_dir), target)
    h.equal("mat-dir-mode", mode_of(target), "0o700")
    h.equal("mat-files", sorted(os.listdir(target)), ["auth", "corp1.ovpn"])
    h.equal("mat-config-bytes", read_bytes(os.path.join(target, "corp1.ovpn")), read_bytes(files["vpn-driver-corp1-config"]))
    h.equal("mat-credential-bytes", read_bytes(os.path.join(target, "auth")), AUTH)
    h.equal("mat-config-mode", mode_of(os.path.join(target, "corp1.ovpn")), "0o600")
    h.equal("mat-credential-mode", mode_of(os.path.join(target, "auth")), "0o600")
    # a rotated value in the live container is read at the next start; a stale file goes
    write_bytes(files["vpn-cred-corp1-auth"], b"placeholder-user\nrotated-pass\n")
    write_text(os.path.join(target, "stale"), "from an earlier profile generation\n")
    os.chmod(target, 0o755)
    sup.materialize_driver_dir(corp1, target, panel_dir)
    h.equal("mat-rematerialized-bytes", read_bytes(os.path.join(target, "auth")), b"placeholder-user\nrotated-pass\n")
    h.equal("mat-rematerialized-no-stale-files", sorted(os.listdir(target)), ["auth", "corp1.ovpn"])
    h.equal("mat-rematerialized-dir-mode", mode_of(target), "0o700")
    # the panel files are not interpreted: any bytes are copied as they are
    write_bytes(files["vpn-driver-corp1-config"], b"\x00\xff not a config\n")
    sup.materialize_driver_dir(corp1, target, panel_dir)
    h.equal("mat-bytes-not-interpreted", read_bytes(os.path.join(target, "corp1.ovpn")), b"\x00\xff not a config\n")
    # missing or empty values: the init reasons of A-8 (4) / RB-A2-02
    os.remove(files["vpn-cred-corp1-auth"])
    h.equal("mat-credential-missing", sup.check_driver_files(corp1, panel_dir)[0], "credentials-missing")
    exc = h.raises("mat-credential-missing-refuses", sup.InitFailure, sup.materialize_driver_dir, corp1, target, panel_dir)
    if exc is not None:
        h.equal("mat-credential-missing-reason", (exc.reason, "vpn-cred-corp1-auth" in exc.message), ("credentials-missing", True))
    write_bytes(files["vpn-cred-corp1-auth"], b"")
    h.equal("mat-credential-empty-is-missing", sup.check_driver_files(corp1, panel_dir)[0], "credentials-missing")
    write_bytes(files["vpn-cred-corp1-auth"], AUTH)
    os.remove(files["vpn-driver-corp1-config"])
    h.equal("mat-config-missing", sup.check_driver_files(corp1, panel_dir)[0], "driver-config-missing")
    h.raises("mat-config-missing-refuses", sup.InitFailure, sup.materialize_driver_dir, corp1, target, panel_dir)
    h.equal("mat-config-missing-left-nothing", sorted(os.listdir(target)), ["auth", "corp1.ovpn"])  # refused before rebuilding
    # the init of a Path A container: the check runs before anything starts (state init-failed)
    paths = test_paths(os.path.join(tmp, "runtime"))
    shutil.rmtree(paths["driver_dir"])  # no bind: Path A
    paths = dict(paths, panel_dir=panel_dir)
    env = dict(os.environ)
    real_collect = sup.collect_manifests
    try:
        os.environ["G9S_PROFILE"] = "corp1"
        os.environ["G9S_PROFILE_DESCRIPTOR"] = s.vpnlib.descriptor(corp1)
        sup.collect_manifests = lambda pid, **kw: {"corp1": ("local", PROFILES["corp1"])}
        runtime = sup.Runtime(paths, run=FakeRun())
        h.raises("mat-init-fails-loudly", SystemExit, runtime.load_manifest)
        h.equal("mat-init-failed-in-state", _state(paths), ("corp1", "init-failed", "driver-config-missing"))
        h.check("mat-init-failed-started-nothing", runtime.proc is None and runtime.adapter is None, "driver touched")
        write_bytes(files["vpn-driver-corp1-config"], read_bytes(os.path.join(OVPN, "legacy-positive.ovpn")))
        runtime = sup.Runtime(paths, run=FakeRun())
        runtime.load_manifest()
        h.equal("mat-init-delivery", runtime.delivery, "panel")
        # start_driver: materialised, and the adapter reads the materialised copy only
        FakeAdapter.seen = None
        real_get = s.supervisor.adapters.get
        s.supervisor.adapters.get = lambda kind: FakeAdapter
        try:
            FakeAdapter.exit_at_once = False
            runtime.start_driver()
            try:
                h.equal("mat-adapter-sees-the-materialised-dir", FakeAdapter.seen["driver_dir"], paths["materialized_dir"])
                h.equal("mat-adapter-sees-the-bind-path-no-longer", FakeAdapter.seen["driver_dir"] != paths["driver_dir"], True)
                h.equal("mat-materialised-content", sorted(os.listdir(paths["materialized_dir"])), ["auth", "corp1.ovpn"])
                h.check("mat-log-names-the-materialisation", any("materialised" in line for line in runtime.ring), list(runtime.ring))
            finally:
                runtime.stop_driver()
        finally:
            s.supervisor.adapters.get = real_get
    finally:
        os.environ.clear()
        os.environ.update(env)
        sup.collect_manifests = real_collect
    source = os.path.join(SIDE_DIR, "supervisor.py")
    target2 = os.path.join(tmp, "mut", "driver")

    def world_readable(mutant):
        panel_dir, files = panel_driver_files(os.path.join(temp_dir(), "mat-mut"), corp1)
        target = os.path.join(temp_dir(), "mat-mut", "driver")
        mutant.materialize_driver_dir(corp1, target, panel_dir)
        return any(mode_of(os.path.join(target, name)) != "0o600" for name in os.listdir(target))

    mutate(h, "mat-files-world-readable", source, "        _write_bytes(os.path.join(target, name), data, 0o600)",
           "        _write_bytes(os.path.join(target, name), data, 0o644)", world_readable)

    def dir_not_private(mutant):
        panel_dir, files = panel_driver_files(os.path.join(temp_dir(), "mat-mut2"), corp1)
        target = os.path.join(temp_dir(), "mat-mut2", "driver")
        mutant.materialize_driver_dir(corp1, target, panel_dir)
        return mode_of(target) != "0o700"

    h.mutation("mat-dir-not-private", lambda: dir_not_private(load_mutant(
        source, "    os.makedirs(target, mode=0o700)\n    os.chmod(target, 0o700)", "    os.makedirs(target, mode=0o700)\n    os.chmod(target, 0o755)")))

    def stale_value_kept(mutant):
        panel_dir, files = panel_driver_files(os.path.join(temp_dir(), "mat-mut3"), corp1)
        target = os.path.join(temp_dir(), "mat-mut3", "driver")
        mutant.materialize_driver_dir(corp1, target, panel_dir)
        write_bytes(files["vpn-cred-corp1-auth"], b"placeholder-user\nrotated-pass\n")
        write_text(os.path.join(target, "stale"), "x\n")
        try:
            mutant.materialize_driver_dir(corp1, target, panel_dir)
        except OSError:  # the second start cannot even rebuild the directory
            return True
        return read_bytes(os.path.join(target, "auth")) != b"placeholder-user\nrotated-pass\n" or os.path.exists(os.path.join(target, "stale"))

    h.mutation("mat-stale-copy-kept", lambda: stale_value_kept(load_mutant(
        source, "    if os.path.lexists(target):\n        shutil.rmtree(target)  # the directory of the previous start: ours alone\n",
        "")))

    def empty_value_accepted(mutant):
        panel_dir, files = panel_driver_files(os.path.join(temp_dir(), "mat-mut4"), corp1, empty=("vpn-cred-corp1-auth",))
        return mutant.check_driver_files(corp1, panel_dir) is None

    h.mutation("mat-empty-value-accepted", lambda: empty_value_accepted(load_mutant(
        source, "            empty = stat(path).st_size == 0", "            empty = False")))

    def missing_value_accepted(mutant):
        panel_dir, files = panel_driver_files(os.path.join(temp_dir(), "mat-mut5"), corp1, credentials=False)
        return mutant.check_driver_files(corp1, panel_dir) is None

    h.mutation("mat-missing-value-accepted", lambda: missing_value_accepted(load_mutant(
        source, "        except FileNotFoundError:\n            empty = True", "        except FileNotFoundError:\n            continue")))

    def panel_dir_used_directly(mutant):
        paths = test_paths(os.path.join(temp_dir(), "mat-mut6"))
        shutil.rmtree(paths["driver_dir"])
        panel_dir, files = panel_driver_files(os.path.join(temp_dir(), "mat-mut6"), corp1)
        paths = dict(paths, panel_dir=panel_dir)
        runtime = mutant.Runtime(paths, run=FakeRun())
        runtime.profile, runtime.profile_id, runtime.source, runtime.sha = corp1, "corp1", "local", "0" * 64
        runtime.core = mutant.Core(False, 30, 3, corp1.tun)
        runtime.delivery = "panel"
        FakeAdapter.seen = None
        real_get = s.supervisor.adapters.get
        s.supervisor.adapters.get = lambda kind: FakeAdapter
        try:
            runtime.start_driver()
            return FakeAdapter.seen["driver_dir"] != paths["materialized_dir"]
        finally:
            s.supervisor.adapters.get = real_get
            runtime.stop_driver()

    mutate(h, "mat-panel-files-read-past-materialisation", source,
           "                self.paths[\"driver_dir\"] = materialize_driver_dir(profile, self.paths[\"materialized_dir\"],\n                                                                  self.paths[\"panel_dir\"])",
           "                self.paths[\"driver_dir\"] = self.paths[\"panel_dir\"]", panel_dir_used_directly)

    def not_rematerialised(mutant):
        paths = test_paths(os.path.join(temp_dir(), "mat-mut7"))
        shutil.rmtree(paths["driver_dir"])
        panel_dir, files = panel_driver_files(os.path.join(temp_dir(), "mat-mut7"), corp1)
        paths = dict(paths, panel_dir=panel_dir)
        runtime = mutant.Runtime(paths, run=FakeRun())
        runtime.profile, runtime.profile_id, runtime.source, runtime.sha = corp1, "corp1", "local", "0" * 64
        runtime.core = mutant.Core(False, 30, 3, corp1.tun)
        runtime.delivery = "panel"
        FakeAdapter.seen = None
        real_get = s.supervisor.adapters.get
        s.supervisor.adapters.get = lambda kind: FakeAdapter
        try:
            runtime.start_driver()
            runtime.stop_driver()
            write_bytes(files["vpn-cred-corp1-auth"], b"placeholder-user\nrotated-pass\n")
            runtime.start_driver()
            return read_bytes(os.path.join(paths["materialized_dir"], "auth")) != b"placeholder-user\nrotated-pass\n"
        finally:
            s.supervisor.adapters.get = real_get
            runtime.stop_driver()

    mutate(h, "mat-start-skips-rematerialisation", source,
           "        if self.delivery == \"panel\":\n            try:\n                self.paths[\"driver_dir\"] = materialize_driver_dir(",
           "        if self.delivery == \"panel\" and not os.path.isdir(self.paths[\"materialized_dir\"]):\n            try:\n                self.paths[\"driver_dir\"] = materialize_driver_dir(",
           not_rematerialised)


# ---- the program of the driver's terminal (the stand, 2026-12-16) ---------------

def spawn_capture(s, argv, env, timeout=8.0):
    """``(process, output, exit code)`` of a program started by the terminal's own
    ``spawn`` with ``env``; the master end is read here until the program ends."""
    import select
    master, slave = s.pty.open_terminal()
    try:
        proc = s.pty.spawn(argv, env, master, slave)
    finally:
        os.close(slave)
    chunks, deadline = [], time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            ready, _w, _x = select.select([master], [], [], 0.1)
            if ready:
                try:
                    data = os.read(master, 4096)
                except OSError:  # EIO: the slave end is gone (the program ended)
                    break
                if not data:
                    break
                chunks.append(data)
            elif proc.poll() is not None:
                break
        try:
            proc.wait(timeout=5)  # the slave end closes a moment before the program is reaped
        except subprocess.TimeoutExpired:
            pass
        return proc, b"".join(chunks), proc.poll()
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        os.close(master)


def test_pty_program(h, s, tmp):
    """``argv[0]`` without a slash is looked up in the PATH of the driver's environment
    — the way ``subprocess.Popen`` starts the same argv. The stand (2026-12-16): the
    first real start of an OTP driver ended with exit 127 at once ("driver started …
    driver exited with code 127"), while the driver of the profile without OTP, the same
    bare ``python3`` through ``Popen``, ran: the terminal exec'd ``argv[0]`` as a path."""
    first, second = os.path.join(tmp, "bin-first"), os.path.join(tmp, "bin-second")
    for directory, word in ((first, "first"), (second, "second")):
        os.makedirs(directory, exist_ok=True)
        program = "#!%s\nimport sys\nsys.stdout.write('from-' + %r + ' argv0=' + sys.argv[0] + chr(10))\n" % (PYTHON, word)
        write_text(os.path.join(directory, "g9s-pty-probe"), program)
        os.chmod(os.path.join(directory, "g9s-pty-probe"), 0o755)
    name = "g9s-pty-probe"
    # the first directory of the PATH wins (a script run through its shebang line sees the executed
    # file as its argv[0]: the kernel replaces it — so the line names the file that was exec'd)
    proc, out, rc = spawn_capture(s, [name], {"PATH": first + os.pathsep + second})
    h.check("pty-program-by-name", rc == 0 and b"from-first argv0=" + os.path.join(first, name).encode() in out,
            "rc=%r out=%r" % (rc, out[-300:]))
    proc, out, rc = spawn_capture(s, [name], {"PATH": second + os.pathsep + first})
    h.check("pty-program-path-order", rc == 0 and b"from-second" in out, "rc=%r out=%r" % (rc, out[-200:]))
    # the PATH of the driver's environment, not the one of the supervisor
    saved = os.environ.get("PATH")
    os.environ["PATH"] = second
    try:
        proc, out, rc = spawn_capture(s, [name], {"PATH": first})
    finally:
        if saved is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = saved
    h.check("pty-program-path-of-the-child", rc == 0 and b"from-first" in out, "rc=%r out=%r" % (rc, out[-200:]))
    # an empty element of the PATH is the current directory
    cwd = os.getcwd()
    try:
        os.chdir(first)
        proc, out, rc = spawn_capture(s, [name], {"PATH": os.pathsep + second})
    finally:
        os.chdir(cwd)
    h.check("pty-program-empty-path-element", rc == 0 and b"from-first" in out, "rc=%r out=%r" % (rc, out[-200:]))
    # no PATH in the environment: the default of the platform, as Popen uses it
    real_defpath, os.defpath = os.defpath, first + os.pathsep + second
    try:
        found = s.pty.resolve_program([name], {})
    finally:
        os.defpath = real_defpath
    h.equal("pty-program-no-path-default", found, os.path.join(first, name))
    # a file of that name that is not executable is not the program
    locked = os.path.join(second, "g9s-pty-locked")
    write_text(locked, "#!%s\nimport sys\nsys.stdout.write('locked-ran')\n" % PYTHON)
    os.chmod(locked, 0o644)
    h.raises("pty-program-not-executable-skipped", FileNotFoundError, s.pty.resolve_program, ["g9s-pty-locked"], {"PATH": second})
    os.chmod(locked, 0o755)
    h.equal("pty-program-executable-found", s.pty.resolve_program(["g9s-pty-locked"], {"PATH": second}), locked)
    # nowhere: the answer of Popen to the same argv, before any fork
    opened = len(os.listdir("/dev/fd"))
    for probe in (["g9s-no-such-program"], ["g9s-no-such-program", "an argument"]):
        master, slave = s.pty.open_terminal()
        try:
            exc = h.raises("pty-program-unknown-refused", FileNotFoundError, s.pty.spawn, probe, {"PATH": second}, master, slave)
        finally:
            os.close(master)
            os.close(slave)
        h.check("pty-program-unknown-names-the-program", exc is not None and exc.errno == errno.ENOENT
                and exc.filename == "g9s-no-such-program", repr(exc))
    h.equal("pty-program-unknown-leaks-no-descriptor", len(os.listdir("/dev/fd")), opened)
    # a name with a slash is a path: never looked up (relative to the working directory)
    cwd = os.getcwd()
    try:
        os.chdir(second)
        proc, out, rc = spawn_capture(s, [os.curdir + os.sep + name], {"PATH": first})
    finally:
        os.chdir(cwd)
    h.check("pty-program-with-a-slash-is-a-path", rc == 0 and b"from-second" in out, "rc=%r out=%r" % (rc, out[-200:]))
    proc, out, rc = spawn_capture(s, [os.path.join(first, name)], {"PATH": second})
    h.check("pty-program-absolute", rc == 0 and b"from-first" in out, "rc=%r out=%r" % (rc, out[-200:]))
    # the broken copies: the code before the stand, a lookup in the wrong PATH, no executability check
    source_path = os.path.join(SIDE_DIR, "pty_driver.py")
    source = read(source_path)
    real = "    path = os.fsencode(resolve_program(argv, env))\n"

    def holder(module):
        box = type("SidecarBox", (), {})()
        box.pty = module
        return box

    def raw_path(mutant):
        _proc, out, rc = spawn_capture(holder(mutant), [name], {"PATH": first + os.pathsep + second})
        return rc == 127 and out == b""

    mutate(h, "pty-program-argv0-executed-as-a-path (every OTP driver ends with exit 127 — the stand)", source_path,
           real, "    path = os.fsencode(argv[0])\n", raw_path)

    def parent_path(mutant):
        saved = os.environ.get("PATH")
        os.environ["PATH"] = second
        try:
            return mutant.resolve_program([name], {"PATH": first}) != os.path.join(first, name)
        finally:
            if saved is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = saved

    mutate(h, "pty-program-looked-up-in-the-parent-path", source_path,
           "    for directory in os.get_exec_path(env):\n", "    for directory in os.get_exec_path(None):\n", parent_path)

    def no_x_check(mutant):
        os.chmod(locked, 0o644)
        try:
            return mutant.resolve_program(["g9s-pty-locked"], {"PATH": second}) == locked
        finally:
            os.chmod(locked, 0o755)

    mutate(h, "pty-program-not-executable-taken", source_path,
           "        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):\n",
           "        if os.path.isfile(candidate):\n", no_x_check)
    h.check("pin-pty-resolves-the-program", source.count(real) == 1 and "def resolve_program(argv, env):" in source
            and "os.get_exec_path(env)" in source, "the terminal no longer resolves argv[0]")


# ---- the runtime with an OTP profile: the driver on the terminal ----------------

def test_runtime_otp(h, s, tmp):
    sup = s.supervisor
    real_get = s.supervisor.adapters.get
    try:
        # the driver starts on the command only, on the supervisor's terminal
        runtime = otp_runtime(s, os.path.join(tmp, "rt"))
        runtime.start_driver = sup.Runtime.start_driver.__get__(runtime)  # the real one, not the test's stand-in
        runtime.delivery = "bind"
        os.makedirs(runtime.paths["driver_dir"], exist_ok=True)
        FakeAdapter.seen, FakeAdapter.exit_at_once = None, False
        s.supervisor.adapters.get = lambda kind: FakeAdapter
        play(runtime.core, [("command-connect", time.time())])
        runtime.begin_attempt(CODE)
        actions = [sup.Action("start-driver"), sup.Action("write-state")]
        # the OTP profile gets a terminal, not inherited stdio
        try:
            h.check("rt-start-driver-perform", runtime.perform(actions))
            h.check("rt-driver-on-a-terminal", runtime.pty is not None and runtime.proc is not None and runtime.proc.poll() is None, (runtime.pty, runtime.proc))
            h.check("rt-code-held-for-the-attempt", bytes(runtime.code) == CODE.encode(), runtime.code)
            state = json.loads(read(runtime.paths["state"]))
            h.equal("rt-state-driver", (state["driver"]["running"], state["driver"]["pid"] == runtime.proc.pid, state["otp"], state["otp_in_logs"]), (True, True, True, False))
            h.equal("rt-state-attempts", (state["attempts"]["limit"], state["attempts"]["used"]), (3, 0))
            # stop: the terminal closed, the driver ended, the code zeroed
            h.check("rt-stop-driver", runtime.perform([sup.Action("stop-driver"), sup.Action("write-state")]))
            h.check("rt-stop-closed-the-terminal", runtime.pty is None and runtime.proc.poll() is not None, (runtime.pty, runtime.proc.poll()))
            h.equal("rt-stop-wiped-the-code", runtime.code, None)
            # the driver left by itself: awaiting-otp without exit, the terminal closed by the runtime
            play(runtime.core, [("command-connect", time.time())])
            runtime.begin_attempt(CODE)
            FakeAdapter.exit_at_once = True
            h.check("rt-start-again", runtime.perform(actions))
            h.check("rt-driver-exited-by-itself", wait_until(lambda: runtime.proc.poll() is not None, 5), runtime.proc.poll())
            FakeAdapter.exit_at_once = False
            runtime.driver_stopped_by_us = False
            exits = runtime.core.event("driver-exited", time.time(), runtime.proc.returncode)
            h.check("rt-driver-exit-perform", runtime.perform(exits))
            h.equal("rt-driver-exit-state", (runtime.core.state, runtime.core.reason, runtime.core.exit_code), ("awaiting-otp", "driver-exited", None))
            h.check("rt-driver-exit-closed-the-terminal", runtime.pty is None, runtime.pty)
            h.equal("rt-driver-exit-wiped-the-code", runtime.code, None)
            # the prompt outcomes through the runtime: the action stop-driver ends the attempt
            play(runtime.core, [("command-connect", time.time())])
            runtime.begin_attempt(CODE)
            h.check("rt-start-third", runtime.perform(actions))
            runtime.pty.events.put(("unexpected-prompt", "realm-selection"))
            found = runtime.poll_terminal(time.time())
            h.check("rt-poll-terminal-perform", runtime.perform(found))
            h.equal("rt-unexpected-prompt-state", (runtime.core.state, runtime.core.reason), ("awaiting-otp", "unexpected-prompt"))
            h.check("rt-unexpected-prompt-stopped-driver", runtime.pty is None and runtime.proc.poll() is not None, (runtime.pty, runtime.proc.poll()))
            h.equal("rt-unexpected-prompt-wiped-code", runtime.code, None)
            h.equal("rt-poll-terminal-empty-after", runtime.poll_terminal(time.time()), [])
            # the code path: a driver line with the code is replaced in the journal
            play(runtime.core, [("command-connect", time.time())])
            runtime.begin_attempt(CODE)
            h.check("rt-start-fourth", runtime.perform(actions))
            runtime.driver_line(b"echo: " + CODE.encode())
            h.check("rt-driver-line-redacted", runtime.otp_in_logs and not any(CODE in line for line in runtime.ring), list(runtime.ring)[-3:])
            # connect timeout after the command: stop, last-exit, exit (A-6 (7))
            runtime.core.connect_deadline = time.time() - 1
            clocked = [time.time()]
            runtime.clock = lambda: clocked[0]
            h.check("rt-connect-timeout-perform-exits", runtime.perform(runtime.core.tick(clocked[0])) is False)
            h.equal("rt-connect-timeout-last-exit", sup.read_last_exit(runtime.paths["last_exit"])[0], "connect-timeout")
            h.check("rt-connect-timeout-closed-everything", runtime.pty is None and runtime.code is None, (runtime.pty, runtime.code))
        finally:
            runtime.stop_driver()
    finally:
        s.supervisor.adapters.get = real_get
    # a profile without OTP: inherited stdio, no terminal
    runtime = otp_runtime(s, os.path.join(tmp, "rt-plain"), otp=False)
    runtime.start_driver = sup.Runtime.start_driver.__get__(runtime)
    runtime.delivery = "bind"
    os.makedirs(runtime.paths["driver_dir"], exist_ok=True)
    FakeAdapter.seen, FakeAdapter.exit_at_once = None, False
    s.supervisor.adapters.get = lambda kind: FakeAdapter
    try:
        runtime.start_driver()
        try:
            h.check("rt-plain-no-terminal", runtime.pty is None and runtime.proc.poll() is None, (runtime.pty, runtime.proc))
            runtime.write_state()
            state = json.loads(read(runtime.paths["state"]))
            h.equal("rt-plain-state", (state["otp"], state["driver"]["running"], state["driver"]["pid"]), (False, True, runtime.proc.pid))
        finally:
            runtime.stop_driver()
        h.equal("rt-plain-core-state", runtime.core.state, "connecting")
    finally:
        s.supervisor.adapters.get = real_get
    real_get_bare = s.supervisor.adapters.get
    s.supervisor.adapters.get = lambda kind: FakeAdapter
    try:
        # The stand (2026-12-16): on the node the program of the driver is a bare name ("python3",
        # "openvpn"); the terminal looks it up in the PATH of the driver's environment.
        bare_bin = os.path.join(tmp, "bare-bin")
        os.makedirs(bare_bin, exist_ok=True)
        write_text(os.path.join(bare_bin, "g9s-bare-driver"), "#!%s\nimport time\ntime.sleep(60)\n" % PYTHON)
        os.chmod(os.path.join(bare_bin, "g9s-bare-driver"), 0o755)
        real_argv, real_env = FakeAdapter.argv, FakeAdapter.env
        FakeAdapter.argv = lambda self, profile, paths: ["g9s-bare-driver"]
        FakeAdapter.env = lambda self, profile: {"PATH": bare_bin}
        runtime = otp_runtime(s, os.path.join(tmp, "rt-bare"))
        runtime.start_driver = sup.Runtime.start_driver.__get__(runtime)
        runtime.delivery = "bind"
        os.makedirs(runtime.paths["driver_dir"], exist_ok=True)
        try:
            runtime.start_driver()
            h.check("rt-bare-name-driver-runs-on-the-terminal",
                    runtime.pty is not None and runtime.proc is not None and wait_until(lambda: runtime.proc.poll() is not None, 1.0) is False
                    and runtime.proc.poll() is None, "exit code %r" % (runtime.proc.poll() if runtime.proc else None))
        finally:
            runtime.stop_driver()
            FakeAdapter.argv, FakeAdapter.env = real_argv, real_env

        class Stopped(Exception):
            pass

        dead = []

        def capture_die(reason, message):
            dead.append((reason, message))
            raise Stopped()

        FakeAdapter.argv = lambda self, profile, paths: ["g9s-no-such-driver"]
        FakeAdapter.env = lambda self, profile: {"PATH": bare_bin}
        runtime = otp_runtime(s, os.path.join(tmp, "rt-none"))
        runtime.start_driver = sup.Runtime.start_driver.__get__(runtime)
        runtime.die = capture_die
        runtime.delivery = "bind"
        os.makedirs(runtime.paths["driver_dir"], exist_ok=True)
        try:
            runtime.start_driver()
            h.fail("rt-unknown-program-starts", "no refusal")
        except Stopped:
            h.check("rt-unknown-program-is-driver-start",
                    dead and dead[0][0] == "driver-start" and "g9s-no-such-driver" in dead[0][1], dead)
        finally:
            FakeAdapter.argv, FakeAdapter.env = real_argv, real_env
            runtime.proc = None
            runtime.stop_driver()
    finally:
        s.supervisor.adapters.get = real_get_bare
    h.check("rt-status-shape", sorted(otp_runtime(s, os.path.join(tmp, "rt-status")).status()),
            ["attempts", "canary", "component", "connect_timeout", "driver", "otp", "otp_in_logs", "profile", "protocol", "reason", "session", "since", "state", "tun"])
    # B-011 in the environment: the main loop carries the terminal's
    # session-term into the profile state; ``status`` and the state file
    # carry ``session`` — the term while the session lives, ``None`` after
    # the driver left.
    runtime = otp_runtime(s, os.path.join(tmp, "rt-session"))
    stop_loop = threading.Event()
    threading.Thread(target=main_loop, args=(runtime, stop_loop), name="main-loop", daemon=True).start()
    time.sleep(0.1)

    class _TermPty:
        import queue as _q
        events = _q.Queue()

    runtime.pty = _TermPty()
    runtime.submit(s.supervisor.Command("connect", CODE))
    h.check("rt-session-attempt-started", wait_until(lambda: runtime.core.state == "connecting", 5.0), runtime.core.state)
    _TermPty.events.put(("session-term", {"expires_at": "2030-01-02T03:04:05Z", "duration_s": 28800}))
    h.check("rt-session-loop-carries-the-event", wait_until(lambda: runtime.core.session is not None, 3.0),
            runtime.core.session)
    h.check("rt-session-status-carries-the-term", runtime.status().get("session") == runtime.core.session,
            runtime.status().get("session"))
    write_state_document = json.loads(read(runtime.paths["state"]))
    h.check("rt-session-state-file-carries-the-term", write_state_document.get("session") == runtime.core.session,
            write_state_document.get("session"))
    _TermPty.events.put(("driver-exited", 0))
    h.check("rt-session-cleared-after-the-driver-exit",
            wait_until(lambda: runtime.status().get("session") is None and runtime.core.state == "awaiting-otp", 3.0),
            (runtime.status().get("session"), runtime.core.state))
    stop_loop.set()
    time.sleep(0.1)
    h.check("pin-main-starts-the-driver-on-the-command-only",
            "if not runtime.profile.otp:\n            runtime.start_driver()" in read(os.path.join(SIDE_DIR, "supervisor.py")))
    h.check("pin-start-ctl-after-init", read(os.path.join(SIDE_DIR, "supervisor.py")).index("runtime.start_ctl()") >
            read(os.path.join(SIDE_DIR, "supervisor.py")).index("runtime.core.start(time.time(), reason)"))
    h.check("pin-no-echo-on-fd0", "echo_off" not in read(os.path.join(SIDE_DIR, "supervisor.py")) and "termios" not in read(os.path.join(SIDE_DIR, "supervisor.py")))


def test_adapter_calls(h, s, tmp):
    """Every method the supervisor calls on an adapter exists on every real adapter, and the link
    commands of a real adapter reach the system layer as `ip` commands. Found on the stand
    (2026-12-16): the supervisor asked `linkSetup` where the adapters define `link_setup` —
    the first real TUN connect of the stand crashed the sidecar with an AttributeError; no
    probe had executed that line with a real adapter (the fake adapter of the queue tests
    spells it right, and the line was never reached with it either)."""
    source = os.path.join(SIDE_DIR, "supervisor.py")
    called = sorted(set(re.findall(r"self\.adapter\.([A-Za-z_]+)\(", read(source))))
    h.check("adapter-calls-present", {"prepare", "argv", "env", "gateway_from_event", "link_setup"} <= set(called), called)
    classes = {"openvpn": importlib.import_module("adapters.openvpn").Adapter,
               "cpyvpn": importlib.import_module("adapters.cpyvpn").Adapter,
               "dummy": importlib.import_module("adapters.dummy").Adapter}
    for kind in sorted(classes):
        missing = [name for name in called if not callable(getattr(classes[kind], name, None))]
        h.check("adapter-%s-has-every-method-the-supervisor-calls" % kind, not missing, "missing: %s" % missing)

    class Recorder:
        def __init__(self):
            self.calls = []

        def __call__(self, cmd, **_kwargs):
            self.calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

    cases = (("openvpn", "corp1", {}, []),
             ("cpyvpn", "corp2", {"ip": {"local": "10.251.0.7", "masklen": 32}},
              [["ip", "link", "set", "dev", "snxtun", "up"], ["ip", "addr", "replace", "10.251.0.7/32", "dev", "snxtun"]]),
             ("dummy", "dummy", {"ip": {"local": "10.251.0.9"}}, []))
    for kind, profile_id, event, expected in cases:
        runtime = s.supervisor.Runtime(test_paths(os.path.join(tmp, "link-" + kind)))
        runtime.adapter, runtime.profile, runtime.last_connect = classes[kind](), s.profiles[profile_id], event
        runtime.run = Recorder()
        runtime.apply_link()
        h.equal("apply-link-%s-with-the-real-adapter" % kind, runtime.run.calls, expected)

    def crashes_with_the_spelling_of_the_stand(mutant):
        runtime = mutant.Runtime(test_paths(os.path.join(tmp, "link-mutant")))
        runtime.adapter, runtime.profile = classes["cpyvpn"](), s.profiles["corp2"]
        runtime.last_connect, runtime.run = {"ip": {"local": "10.251.0.7"}}, Recorder()
        try:
            runtime.apply_link()
        except AttributeError:
            return True
        return False

    h.mutation("supervisor-asks-linkSetup (the spelling of the stand: every real connect crashed the sidecar)",
               lambda: crashes_with_the_spelling_of_the_stand(load_mutant(
                   source, "self.adapter.link_setup(self.profile", "self.adapter.linkSetup(self.profile")))


def test_front_single(h, s, tmp):
    """One verification chain and one front after a connect. Found on the stand (2026-12-16): the
    connect armed the next periodic probe for "now", the tick of the same loop iteration queued a
    second "check-routes", two chains ran and the front was started twice — the first listener
    process was orphaned and kept serving."""
    interval, now = 30, time.time()
    core = s.supervisor.Core(False, interval, 3, "g9sdummy0", 60)
    core.start(now, None)
    h.equal("connect-queues-one-verification", [a.kind for a in core.event("connect", now, {"tun": "g9sdummy0"}) if a.kind != "write-state"],
            ["apply-link", "check-routes"])
    h.check("connect-then-tick-in-the-same-iteration-queues-nothing", core.tick(now) == [], core.tick(now))
    h.equal("connect-then-tick-an-interval-later-queues-the-periodic-check",
            [a.kind for a in core.tick(now + interval) if a.kind != "write-state"], ["check-routes"])

    def tick_queues_a_second_chain(mutant):
        other = mutant.Core(False, interval, 3, "g9sdummy0", 60)
        other.start(now, None)
        other.event("connect", now, {"tun": "g9sdummy0"})
        return bool(other.tick(now))

    h.mutation("connect-arms-the-periodic-probe-for-now (two verification chains: the front started twice — the stand)",
               lambda: tick_queues_a_second_chain(load_mutant(
                   os.path.join(SIDE_DIR, "supervisor.py"),
                   '        self.next_probe = now + self.interval\n        actions += ["apply-link", "check-routes"]\n',
                   '        self.next_probe = now\n        actions += ["apply-link", "check-routes"]\n')))

    # The runtime never starts a second front while one runs, whatever the state machine asks.
    spawned = []

    class FakeProcess:
        def __init__(self, argv):
            self.pid, self.terminated = 100 + len(spawned), False
            spawned.append(list(argv))

        def poll(self):
            return None

        def terminate(self):
            self.terminated = True

        def wait(self, timeout=None):
            return 0

    class RunOK:
        def __call__(self, cmd, **_kwargs):
            return subprocess.CompletedProcess(cmd, 0, "", "")

    def two_starts(module):
        del spawned[:]
        runtime = module.Runtime(test_paths(os.path.join(tmp, "front-single")))
        runtime.profile = dataclasses.replace(s.profiles["dummy"], listener_address="127.0.0.1", listener_port=free_port())
        runtime.listener_open, runtime.run = (lambda: True), RunOK()
        first = runtime.start_front()
        second = runtime.start_front()
        processes = list(spawned)
        runtime.stop_front()
        return first, second, processes

    real_popen = subprocess.Popen
    subprocess.Popen = lambda argv, **_kwargs: FakeProcess(argv)
    try:
        first, second, processes = two_starts(s.supervisor)
        h.equal("front-starts-once", first, (True, None))
        h.equal("front-second-start-refused", second, (False, "front-already-running"))
        h.equal("front-one-process", len(processes), 1)
        h.mutation("second-front-started (the first process would be orphaned and keep serving — the stand)",
                   lambda: two_starts(load_mutant(
                       os.path.join(SIDE_DIR, "supervisor.py"),
                       '            return False, "front-already-running"\n', '            pass\n'))[2].__len__() == 2)
    finally:
        subprocess.Popen = real_popen


def test_pins(h, s):
    side_text = {name: read(os.path.join(SIDE_DIR, name)) for name in SIDE_FILES}
    for name in ("Dockerfile.openvpn", "Dockerfile.cpyvpn", "Dockerfile.dummy"):
        side_text[name] = read(os.path.join(SIDE_DIR, name))
    side_text["vpnlib/frontconf.py"] = read(os.path.join(VPNLIB_DIR, "frontconf.py"))
    h.equal("pin-sidecar-files", sorted(name for name in side_text if not name.startswith("vpnlib/")),
            sorted(SIDE_FILES + ["Dockerfile.openvpn", "Dockerfile.cpyvpn", "Dockerfile.dummy"]))
    for name, text in side_text.items():
        lowered = text.lower()
        h.check("pin-no-privileged-" + name.replace("/", "-"), "privileged" not in lowered, name)
        h.check("pin-no-second-proxy-server-" + name.replace("/", "-"),
                "dante" not in lowered and "sockd" not in lowered, name)
    for name in ("Dockerfile.openvpn", "Dockerfile.cpyvpn", "Dockerfile.dummy"):
        text = side_text[name]
        h.check("pin-base-image-arg-" + name, text.startswith("ARG BASE_IMAGE=g9s-devbox-vpn-base:local\nFROM ${BASE_IMAGE}\n"), text[:80])
        h.check("pin-entrypoint-tini-" + name, 'ENTRYPOINT ["tini", "-g", "--", "python3", "/usr/local/lib/g9svpn/sidecar/supervisor.py"]' in text, name)
        h.check("pin-healthcheck-" + name, "vpn-healthcheck" in text, name)
        # the compose fragments of A2 call /usr/local/bin/vpn-healthcheck
        h.check("pin-healthcheck-bin-path-" + name, "ln -sf /usr/local/lib/g9svpn/sidecar/vpn-healthcheck /usr/local/bin/vpn-healthcheck" in text, name)
        h.check("pin-no-latest-" + name, ":latest" not in text and "apk add --no-cache \\\n        openvpn\n" not in text, name)
    # The control tool of the stand is called by name from the node (the stand, 2026-12-16: every
    # `g9s-dummy-ctl` step ended with "executable file not found in $PATH").
    link = "    && ln -sf /usr/local/lib/g9svpn/sidecar/dummy/g9s-dummy-ctl /usr/local/bin/g9s-dummy-ctl\n"
    dummy_dockerfile = read(os.path.join(SIDE_DIR, "Dockerfile.dummy"))
    h.check("pin-dummy-ctl-on-path", dummy_dockerfile.count(link) == 1)
    h.mutation("pin-dummy-ctl-not-on-path (every stand step that sets a dummy mode fails on the node)",
               lambda: link not in dummy_dockerfile.replace(link, ""))
    h.check("pin-openvpn-pins", "openvpn=2.6.23-r1" in side_text["Dockerfile.openvpn"]
            and "openssl=3.5.10-r0" in side_text["Dockerfile.openvpn"], "openvpn/openssl pins")
    h.check("pin-cpyvpn-commit-and-build-pins",
            "db5acf53dcd599383539bdf8e99bbc56894e00de" in side_text["Dockerfile.cpyvpn"]
            and "git=2.49.1-r0" in side_text["Dockerfile.cpyvpn"] and "py3-pip=25.1.1-r0" in side_text["Dockerfile.cpyvpn"]
            and "apk del .build-deps" in side_text["Dockerfile.cpyvpn"], "cpyvpn build pins")
    h.check("pin-dummy-no-packages", "apk add" not in side_text["Dockerfile.dummy"], "dummy needs nothing beyond base")
    # FR-11: the dummy driver is a stand image only — the two production
    # images copy the common runtime and their own adapter, nothing of it.
    common = ["supervisor.py", "hook.py", "cpyvpn_launch.py", "killswitch.py", "linuxnet.py", "pty_driver.py",
              "vpn-healthcheck", "adapters/__init__.py"]
    for name, own in (("Dockerfile.openvpn", "adapters/openvpn.py"), ("Dockerfile.cpyvpn", "adapters/cpyvpn.py")):
        text = side_text[name]
        h.check("pin-production-image-common-runtime-" + name, all(needle in text for needle in common) and own in text, name)
        h.check("pin-production-image-without-dummy-" + name,
                "adapters/dummy.py" not in text and "/dummy/" not in text and "Dockerfile." not in text
                and "g9s-dummy-ctl" not in text and "dummy_driver" not in text, name)
        h.check("pin-production-image-copies-by-file-" + name, "COPY image/vpn/sidecar/ /" not in text, name)
    full = side_text["Dockerfile.dummy"]
    h.check("pin-stand-image-complete", all(needle in full for needle in common + ["adapters/dummy.py", "adapters/openvpn.py", "adapters/cpyvpn.py", "dummy/dummy_driver.py", "dummy/g9s-dummy-ctl"]), "Dockerfile.dummy")
    # An image without the adapter of a kind refuses that kind before anything starts.
    sandbox = os.path.join(temp_dir(), "nodummy")
    os.makedirs(os.path.join(sandbox, "adapters_nodummy"))
    write_text(os.path.join(sandbox, "adapters_nodummy", "__init__.py"), read(os.path.join(SIDE_DIR, "adapters", "__init__.py")))
    write_text(os.path.join(sandbox, "adapters_nodummy", "openvpn.py"), read(os.path.join(SIDE_DIR, "adapters", "openvpn.py")))
    sys.path.insert(0, sandbox)
    try:
        nodummy = importlib.import_module("adapters_nodummy")
        exc = h.raises("pin-image-without-dummy-refuses-it", nodummy.AdapterError, nodummy.get, "dummy")
        if exc is not None:
            h.check("pin-image-without-dummy-names-it", "not in this image" in str(exc) and "dummy" in str(exc), str(exc))
        h.equal("pin-image-loads-its-own-adapter", nodummy.get("openvpn").kind, "openvpn")
    finally:
        sys.path.remove(sandbox)
    h.check("pin-killswitch-table", "inet g9s_ks" in side_text["killswitch.py"] and "destroy table" in side_text["killswitch.py"], "table")
    h.check("pin-state-file-keys", '"manifest_sha256"' in side_text["supervisor.py"] and '"otp_in_logs"' in side_text["supervisor.py"]
            and '"attempts"' in side_text["supervisor.py"] and '"driver"' in side_text["supervisor.py"], "state keys")
    # The compose fragment mounts a tmpfs at /run/g9s-vpn/work only: every
    # derived file lives under it; the contract files keep their paths.
    adapters_text = side_text["adapters/__init__.py"]
    h.check("pin-derived-paths-under-tmpfs-work",
            '"front_dir": WORK + "/front"' in adapters_text and '"hook_log": WORK + "/hook.log"' in adapters_text
            and '"dummy_ctl": WORK + "/dummy-ctl.sock"' in adapters_text and '"work": WORK' in adapters_text
            and '"materialized_dir": WORK + "/driver"' in adapters_text,
            adapters_text)
    h.check("pin-contract-paths-beside-work",
            '"state": RUN + "/state.json"' in adapters_text and '"driver_json": RUN + "/driver.json"' in adapters_text
            and '"driver_dir": RUN + "/driver"' in adapters_text
            and '"last_exit": "/var/lib/g9s-vpn/last-exit.json"' in adapters_text
            and '"panel_dir": "/etc/g9s/files"' in adapters_text, adapters_text)
    h.check("pin-ctl-port-constant", "CTL_PORT = 9900" in side_text["supervisor.py"], "the port of the control endpoint")
    h.check("pin-front-port-parsed-from-string", "int(front_port) != profile.listener_port" in side_text["supervisor.py"],
            "G9S_FRONT_PORT arrives as a string")
    h.check("pin-supervisor-never-writes-stdin", "stdin=" not in side_text["supervisor.py"].replace("stdin=None", ""), "stdin piped to the driver")
    # The one-time code: a bytearray, written only by the PTY driver, never in argv or env (A-7 (4)).
    pty_text = side_text["pty_driver.py"]
    h.check("pin-code-written-once-and-only-to-the-terminal", pty_text.count("os.write(self.master") == 1
            and "bytearray" in side_text["supervisor.py"] and "code.encode(\"ascii\")" in side_text["supervisor.py"], pty_text.count("os.write(self.master"))
    h.check("pin-code-not-in-argv-or-environment", "os.environ" not in pty_text
            and "self.code" not in side_text["adapters/cpyvpn.py"] and "self.code" not in side_text["adapters/dummy.py"],
            "an adapter or the PTY module touches the environment or the code")
    h.check("pin-pty-driver-stdlib-only", "subprocess.Popen(" not in pty_text and "preexec_fn=" not in pty_text, "the child is started the pty.fork way")
    h.check("pin-preexec-not-used", "preexec_fn" not in side_text["supervisor.py"], "preexec_fn is not safe with threads")
    h.check("pin-route-flags-in-adapter", '"--route-nopull", "--route-noexec"' in side_text["adapters/openvpn.py"], "flags")
    # The scripts find their modules through a symlink (/usr/local/bin/vpn-healthcheck).
    for name in ("supervisor.py", "vpn-healthcheck", "dummy/dummy_driver.py"):
        h.check("pin-resolves-symlink-" + name.replace("/", "-"), "realpath(__file__)" in side_text[name], name)
    # Every Python file parses under the running interpreter (3.9 on the Mac).
    sources = [os.path.join(SIDE_DIR, name) for name in SIDE_FILES if name.endswith(".py") or "." not in os.path.basename(name)]
    sources += [os.path.join(VPNLIB_DIR, "frontconf.py"), os.path.abspath(__file__)]
    for source in sources:
        h.check("py39-syntax-" + os.path.relpath(source, REPO_ROOT).replace(os.sep, "-"), _parses(source), source)
    h.equal("pin-executable-scripts", sorted(name for name in SIDE_FILES if os.stat(os.path.join(SIDE_DIR, name)).st_mode & stat.S_IXUSR),
             ["cpyvpn_launch.py", "dummy/dummy_driver.py", "dummy/g9s-dummy-ctl", "hook.py", "supervisor.py", "vpn-healthcheck"])
    shell_scripts = [name for name in side_text if name.endswith(".sh")]
    h.equal("pin-no-shell-scripts", shell_scripts, [])
    for name in shell_scripts:  # none today; the check stays for the day one appears
        proc = run(["bash", "-n", os.path.join(SIDE_DIR, name)])
        h.check("bash-n-" + name, proc.returncode == 0, proc.stderr)
    # The front binary is the base image's (package F): no download here.
    h.check("pin-no-mihomo-download", "mihomo" not in side_text["Dockerfile.openvpn"] + side_text["Dockerfile.cpyvpn"]
            + side_text["Dockerfile.dummy"], "a Dockerfile fetches the front binary")


def _parses(path):
    import ast
    try:
        ast.parse(read(path), filename=path)
        return True
    except SyntaxError:
        return False


def hygiene_findings(root):
    """Textual pin over every text file below ``root``: ``(file, finding)``.
    Host names are read from data files (and, under a public top-level domain,
    from source files); addresses from every text file. Only the names and
    ranges of the examples are allowed."""
    findings = []
    for directory, _dirs, names in os.walk(root):
        for name in sorted(names):
            path = os.path.join(directory, name)
            try:
                text = read(path)
            except (UnicodeDecodeError, OSError):
                continue
            data_file = name.rsplit(".", 1)[-1].lower() in DATA_SUFFIXES
            for match in DOMAIN_TOKEN.finditer(text):
                token = match.group(1)
                suffix = token.rsplit(".", 1)[1].lower()
                if text[match.end():match.end() + 1] == "(":
                    continue
                if suffix in FILE_SUFFIXES or token.lower() in EXACT_ALLOWED:
                    continue
                if not data_file and suffix not in PUBLIC_TLDS:
                    continue
                if not (token.lower().endswith(".example") or token.lower().endswith(".invalid")):
                    findings.append((path, "host name outside *.example / *.invalid: %s" % token))
            for match in IP_TOKEN.finditer(text):
                address = ipaddress.ip_address(match.group(1))
                if not any(address in net for net in ALLOWED_NETWORKS):
                    findings.append((path, "address outside documentation and reserved ranges: %s" % address))
    return findings


def test_hygiene(h, tmp):
    findings = hygiene_findings(SIDE_DIR) + hygiene_findings(os.path.join(VPNLIB_DIR, "frontconf.py")) \
        + hygiene_findings(FIX_D)
    h.equal("hygiene-sidecar-and-fixtures", [f for f in findings], [])
    copy = os.path.join(tmp, "hygiene")
    shutil.copytree(SIDE_DIR, copy)
    with open(os.path.join(copy, "adapters", "dummy.py"), "a", encoding="utf-8") as handle:
        handle.write("WRAPPED = \"vpn.real.example.net\"\n")
    h.mutation("hygiene-real-looking-name", lambda: any("vpn.real.example.net" in f[1] for f in hygiene_findings(copy)))
    with open(os.path.join(copy, "adapters", "dummy.py"), "a", encoding="utf-8") as handle:
        handle.write("RESOLVER = \"8.8.8.8\"\n")
    h.mutation("hygiene-public-address", lambda: any("8.8.8.8" in f[1] for f in hygiene_findings(copy)))


# ---- health check --------------------------------------------------------------

def test_healthcheck(h, s, tmp):
    os.makedirs(tmp, exist_ok=True)
    state_path = os.path.join(tmp, "state.json")
    manifest = os.path.join(tmp, "loopback.yaml")
    # A loopback listener profile with a free port: port 1080 of the example
    # is not assumed free on the test host.
    closed_port, open_port, other_port = free_port(), free_port(), free_port()
    text = read(PROFILES["dummy"]).replace("subnet: 100.100.10.0/24", "subnet: 127.0.0.0/8").replace(
        "address: 100.100.10.3", "address: 127.0.0.1").replace("  port: 1080\n", "  port: %d\n" % closed_port)
    write_text(manifest, text)
    env = dict(os.environ, G9S_VPN_STATE=state_path, G9S_VPN_PROFILE_MANIFEST=manifest, PYTHONDONTWRITEBYTECODE="1")
    check = os.path.join(SIDE_DIR, "vpn-healthcheck")
    proc = run([PYTHON, check], env=env)
    h.equal("hc-no-state", (proc.returncode, proc.stdout.startswith("no state")), (1, True))
    base = {"schema": 1, "profile": "dummy", "state": "up", "since": None, "tun": "g9sdummy0", "driver_pid": 1,
            "manifest_source": "local", "manifest_sha256": "0" * 64, "canary": {"ok": True, "at": None, "rtt_ms": 1, "via": "front"},
            "reason": None}
    write_text(state_path, json.dumps(dict(base, state="awaiting-otp", reason="driver-disconnected")))
    proc = run([PYTHON, check], env=env)
    h.equal("hc-awaiting-otp", (proc.returncode, "awaiting-otp" in proc.stdout), (1, True))
    write_text(state_path, json.dumps(base))
    proc = run([PYTHON, check], env=env)
    h.equal("hc-port-closed", (proc.returncode, "closed" in proc.stdout), (1, True))
    write_text(state_path, json.dumps(dict(base, schema=2)))
    proc = run([PYTHON, check], env=env)
    h.equal("hc-unknown-schema", (proc.returncode, "schema" in proc.stdout), (1, True))
    write_text(state_path, json.dumps(base))
    # The manifest names the port: a listener on another port is still closed.
    manifest_other = os.path.join(tmp, "other.yaml")
    write_text(manifest_other, text.replace("  port: %d\n" % closed_port, "  port: %d\n" % other_port))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", open_port))
    listener.listen(4)
    accepted = []

    def accept_loop():
        while True:
            try:
                conn, _peer = listener.accept()
            except OSError:
                return
            accepted.append(1)
            conn.close()

    threading.Thread(target=accept_loop, daemon=True).start()
    try:
        proc = run([PYTHON, check], env=env)
        h.equal("hc-up-listener-elsewhere", (proc.returncode, "closed" in proc.stdout), (1, True))
        write_text(manifest, text.replace("  port: %d\n" % closed_port, "  port: %d\n" % open_port))
        proc = run([PYTHON, check], env=env)
        h.equal("hc-up-and-port-open", (proc.returncode, proc.stdout.strip()), (0, "up"))
        # The image reaches the check through /usr/local/bin (a symlink).
        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        linked = os.path.join(bin_dir, "vpn-healthcheck")
        os.symlink(check, linked)
        proc = run([PYTHON, linked], env=env)
        h.equal("hc-through-symlink", (proc.returncode, proc.stdout.strip()), (0, "up"))
        env_other = dict(env, G9S_VPN_PROFILE_MANIFEST=manifest_other)
        proc = run([PYTHON, check], env=env_other)
        h.equal("hc-up-port-of-the-manifest-only", (proc.returncode, "closed" in proc.stdout), (1, True))
    finally:
        listener.close()


def main():
    h = Harness(MODULE)
    tmp = temp_dir()
    try:
        try:
            s = Sidecar(h)
        except ImportError as exc:
            h.not_proven("sidecar-import", LIBRARY_REASON % exc)
            return h.finish()
        test_frontconf(h, s)
        test_killswitch(h, s)
        test_supervisor_core(h, s)
        test_supervisor_mutations(h, s)
        test_openvpn_adapter(h, s, os.path.join(tmp, "ovpn"))
        test_hook(h, os.path.join(tmp, "hook"))
        test_cpyvpn_launch(h, s, os.path.join(tmp, "launch"))
        test_dummy(h, s, os.path.join(tmp, "dummy"))
        test_linuxnet(h, s)
        test_manifest_set(h, s, os.path.join(tmp, "set"))
        test_managed_files(h, s, os.path.join(tmp, "managed"))
        test_managed_files_mutations(h, s)
        test_probes(h, s)
        test_dnsprobe_consumer(h, s)
        test_pty_driver(h, s, os.path.join(tmp, "pty"))
        test_pty_program(h, s, os.path.join(tmp, "pty-program"))
        test_dummy_otp_modes(h, s, os.path.join(tmp, "dummy-otp"))
        test_redact_and_journal(h, s, os.path.join(tmp, "journal"))
        test_last_exit(h, s, os.path.join(tmp, "last-exit"))
        test_rate_limiter(h, s)
        test_command_queue(h, s, os.path.join(tmp, "queue"))
        test_ctl_endpoint(h, s, os.path.join(tmp, "ctl"))
        test_materialize(h, s, os.path.join(tmp, "materialize"))
        test_runtime_otp(h, s, os.path.join(tmp, "runtime-otp"))
        test_adapter_calls(h, s, os.path.join(tmp, "adapter-calls"))
        test_front_single(h, s, os.path.join(tmp, "front-single"))
        test_pins(h, s)
        test_hygiene(h, tmp)
        test_healthcheck(h, s, os.path.join(tmp, "hc"))
        h.not_proven("kill-switch-load", "nft -f and the readback against the kernel need NET_ADMIN; proven in a container of the built image with nftables 1.1.3 (evidence/D-build-fix1.log); the node kernel (7.0, nft_ct) — stand (S-M18-01b, T1)")
        h.not_proven("supervisor-runtime", "the runtime loop needs the images; the init and the connect-timeout path ran in a container of the built image (evidence/D-build-fix1.log), the up-path (mihomo front, canary through the tunnel) — stand (T6, T7)")
        h.not_proven("cpyvpn-entry-pinned-commit", "the real entry point of the pinned driver commit was read in the design session (setup.cfg, client.py); the stand proves it in the image; the prompts of the pinned commit (cui.py, ma.py — the realm selection) on the supervisor's terminal are proven here against the dummy with the text of ma.py only; the question of the gateway (auth.py, measured 2026-12-17) is proven on the node against the terminal UI of the pinned driver, without the gateway; the login with the code on the real contour is stage D")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
