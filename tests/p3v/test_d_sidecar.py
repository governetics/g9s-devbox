#!/usr/bin/env python3
"""D — sidecar: front configuration, kill-switch, supervisor logic, adapters,
hook, launcher, dummy driver, health check.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS — golden files of the front configuration and of the
   kill-switch table; Dockerfile pins; no ``privileged``, no second proxy
   server; public hygiene over the package and its fixtures.
2. MUTATION SELF-TESTS — every pin and every checker goes red on a broken
   copy of the real module (frontconf, killswitch, supervisor, adapters,
   linuxnet); the summary prints how many executed and how many rejected.
3. BEHAVIOURAL — supervisor transitions as pure logic with injected events
   and time (the table of section 5 and the recovery loop RB-7); kill-switch
   readback against a kernel-style listing; OpenVPN adaptation on synthetic
   configs; the hook proven not to touch the network (a sandbox ``ip`` that
   records every call, L-001); the launcher proven to keep the login out of
   the process command line (``/proc`` where it exists); the dummy's DNS and
   HTTP answers on loopback sockets; the health check exit codes.

NOT PROVEN on macOS/arm64: the TUN device of the dummy driver, the kill-switch
load and the routes (``nft``/``ip`` with ``NET_ADMIN``), the real cpyvpn entry
point — all need the images on the stand.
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

from _harness import (Harness, LIBRARY_REASON, load_vpnlib, run, read, read_bytes, write_text,
                      write_bytes, temp_dir, REPO_ROOT, DEPLOY_PROFILES, DEPLOY_EXAMPLES,
                      FIXTURES, PYTHON)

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

SIDE_FILES = ["supervisor.py", "hook.py", "cpyvpn_launch.py", "killswitch.py", "linuxnet.py",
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
            actions = core.start(rest[0])
        elif kind == "event":
            actions = core.event(rest[0], rest[1], rest[2] if len(rest) > 2 else None)
        elif kind == "tick":
            actions = core.tick(rest[0])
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
    conditional = [rule for rule in chains["input"] if "established" in rule]
    if conditional != ['iifname "%s" ct state established,related accept' % egress_if]:
        findings.append("input connection-state rules are %r" % conditional)
    if 'oifname "%s" accept' % profile.tun not in output:
        findings.append("output does not accept the tunnel device")
    if 'iifname "%s" accept' % profile.tun not in chains["input"]:
        findings.append("input does not accept the tunnel device")
    if 'iifname "%s" tcp dport %d accept' % (proxy_if, profile.listener_port) not in chains["input"]:
        findings.append("input does not accept the router on the front port")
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
        rendered = ks.render(profile, "eth0", "eth1")
        h.equal("ks-golden-" + pid, rendered, read(os.path.join(GOLDEN, "killswitch-%s.nft" % pid)))
        ok, findings = ks_findings(profile, rendered, "eth0", "eth1")
        h.check("ks-pins-" + pid, ok, "; ".join(findings))
    # Interface names are inputs, never assumed: other names, other lines.
    renamed = ks.render(corp1, "eth2", "eth3")
    h.check("ks-interface-names-are-inputs",
            'iifname "eth2" tcp dport 1080 accept' in renamed and 'iifname "eth3" ct state' in renamed
            and "eth0" not in renamed, renamed)
    rendered = ks.render(corp1, "eth0", "eth1")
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
        return not ks_findings(corp1, mutant.render(corp1, "eth0", "eth1"), "eth0", "eth1")[0]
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
           "             '    iifname \"%s\" ct state established,related accept' % egress_if,",
           "             '    ct state established,related accept',", pin_red)
    mutate(h, "ks-forward-open", source,
           '"  chain forward { type filter hook forward priority filter; policy drop; }",',
           '"  chain forward { type filter hook forward priority filter; policy accept; }",', pin_red)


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
    h.equal("sup-pre-init-noop", [a.kind for a in otp_core.event("pre-init", T0 + 1, {})], [])
    h.equal("sup-otp-state-after-pre-init", otp_core.state, "awaiting-otp")
    bring_up(otp_core, T0 + 2, connect=CONNECT_SNXTUN)
    h.equal("sup-otp-up", otp_core.state, "up")
    trace = play(otp_core, [("event", "disconnect", T0 + 60)])
    h.equal("sup-otp-disconnect", (otp_core.state, otp_core.reason), ("awaiting-otp", "driver-disconnected"))
    h.check("sup-otp-disconnect-stops-front", "stop-front" in names(trace), names(trace))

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
    h.equal("sup-view-keys", sorted(core.view()), ["canary", "reason", "since", "state", "tun"])
    h.equal("sup-view-tun", core.view()["tun"], "tap0")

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


def test_supervisor_mutations(h, s):
    source = os.path.join(SIDE_DIR, "supervisor.py")

    def disconnected_front_kept(mutant):
        core = mutant.Core(False, 30, 3, "tap0")
        play(core, [("start", T0)])
        bring_up(core, T0 + 1)
        trace = play(core, [("event", "disconnect", T0 + 50)])
        return "stop-front" not in names(trace)

    mutate(h, "sup-disconnect-keeps-front", source, "        if self.front_up:\n            actions.append(\"stop-front\")\n        changed = self.front_up or self.tunnel_ready",
           "        changed = self.front_up or self.tunnel_ready", disconnected_front_kept)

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
           '        if self.connect_timeout and not self.otp and self.state == "connecting":',
           '        if self.connect_timeout and self.state in ("connecting", "awaiting-otp"):', otp_bounded)

    def driver_not_stopped(mutant):
        core = mutant.Core(False, 30, 3, "tap0", 60)
        play(core, [("start", T0)])
        return "stop-driver" not in [a.kind for a in core.tick(T0 + 60)]

    mutate(h, "sup-connect-timeout-exits-only", source,
           '        self.exit_code = 1\n        return self._out("stop-driver")',
           '        self.exit_code = 1\n        return self._out()', driver_not_stopped)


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
            ps = run(["ps", "-o", "command=", "-p", str(proc.pid)])
            h.check("cpy-ps-command-line-has-no-login", ps.returncode == 0 and LOGIN not in ps.stdout
                    and PASSWORD not in ps.stdout, ps.stdout)
            h.check("cpy-ps-command-line-is-the-launcher", paths["launch"] in ps.stdout, ps.stdout)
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
        "hook_log": paths["hook_log"], "ctl": paths["dummy_ctl"], "auto_connect": True,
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
        proc = run([PYTHON, os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl"), "bogus"], env=ctl_env)
        h.equal("dummy-ctl-usage", (proc.returncode, proc.stdout.strip()), (2, ""))
        proc = run([PYTHON, os.path.join(SIDE_DIR, "dummy", "g9s-dummy-ctl"), "status"],
                   env=dict(os.environ, G9S_DUMMY_CTL=os.path.join(tmp, "no-such.sock")))
        h.equal("dummy-ctl-unreachable", (proc.returncode, proc.stdout.strip()), (1, ""))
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
    # the panel source wins over the local one for the same id, and a panel
    # file without a local twin joins the set
    os.makedirs(panel_dir, exist_ok=True)
    panel_corp2 = os.path.join(panel_dir, "vpn-manifest-corp2")
    write_text(panel_corp2, read(PROFILES["corp2"]))
    write_text(os.path.join(panel_dir, "vpn-manifest-egress"), read(PROFILES["egress"]))
    sources = collect("corp2")
    h.equal("set-panel-wins", sources["corp2"], ("panel", panel_corp2))
    h.equal("set-panel-only-profile-joins", sources["egress"][0], "panel")
    profiles = sup.load_set(sources, "corp2", vpnlib)
    h.equal("set-panel-and-local-validate", [profile.id for profile in profiles], ["corp1", "corp2", "egress"])

    # K4: only an absent directory is an empty source. A listing or stat that
    # fails for any other reason (EACCES, EIO) is a set that cannot be
    # verified: init-failed, never "validated as complete".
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
    gone_both = sup.collect_manifests("corp2", stat=os.stat, listdir=listing(missing=(local_dir, panel_dir)),
                                      panel_dir=panel_dir, local_dir=local_dir)
    h.equal("set-absent-directories-leave-the-own-profile", sorted(gone_both), ["corp2"])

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

    def panel_loses(mutant):
        collect2 = lambda pid: mutant.collect_manifests(pid, stat=os.stat, listdir=os.listdir, panel_dir=panel_dir, local_dir=local_dir)
        try:
            return collect2("corp2")["corp2"][0] != "panel"
        except Exception:  # the broken precedence lost a profile of the set
            return True

    h.mutation("set-local-wins-over-panel", lambda: panel_loses(load_mutant(
        source, "        if _present(stat, panel):\n            sources[pid] = (\"panel\", panel)",
        "        if _present(stat, local):\n            sources[pid] = (\"local\", local)")))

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
    h.check("pin-openvpn-pins", "openvpn=2.6.23-r1" in side_text["Dockerfile.openvpn"]
            and "openssl=3.5.10-r0" in side_text["Dockerfile.openvpn"], "openvpn/openssl pins")
    h.check("pin-cpyvpn-commit-and-build-pins",
            "db5acf53dcd599383539bdf8e99bbc56894e00de" in side_text["Dockerfile.cpyvpn"]
            and "git=2.49.1-r0" in side_text["Dockerfile.cpyvpn"] and "py3-pip=25.1.1-r0" in side_text["Dockerfile.cpyvpn"]
            and "apk del .build-deps" in side_text["Dockerfile.cpyvpn"], "cpyvpn build pins")
    h.check("pin-dummy-no-packages", "apk add" not in side_text["Dockerfile.dummy"], "dummy needs nothing beyond base")
    # FR-11: the dummy driver is a stand image only — the two production
    # images copy the common runtime and their own adapter, nothing of it.
    common = ["supervisor.py", "hook.py", "cpyvpn_launch.py", "killswitch.py", "linuxnet.py", "vpn-healthcheck",
              "adapters/__init__.py"]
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
    h.check("pin-state-file-keys", '"manifest_sha256"' in side_text["supervisor.py"] and '"driver_pid"' in side_text["supervisor.py"], "state keys")
    # The compose fragment mounts a tmpfs at /run/g9s-vpn/work only: every
    # derived file lives under it; the contract files keep their paths.
    adapters_text = side_text["adapters/__init__.py"]
    h.check("pin-derived-paths-under-tmpfs-work",
            '"front_dir": WORK + "/front"' in adapters_text and '"hook_log": WORK + "/hook.log"' in adapters_text
            and '"dummy_ctl": WORK + "/dummy-ctl.sock"' in adapters_text and '"work": WORK' in adapters_text,
            adapters_text)
    h.check("pin-contract-paths-beside-work",
            '"state": RUN + "/state.json"' in adapters_text and '"driver_json": RUN + "/driver.json"' in adapters_text
            and '"driver_dir": RUN + "/driver"' in adapters_text, adapters_text)
    h.check("pin-front-port-parsed-from-string", "int(front_port) != profile.listener_port" in side_text["supervisor.py"],
            "G9S_FRONT_PORT arrives as a string")
    h.check("pin-supervisor-never-writes-stdin", "stdin=" not in side_text["supervisor.py"].replace("stdin=None", ""), "stdin piped to the driver")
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
        test_pins(h, s)
        test_hygiene(h, tmp)
        test_healthcheck(h, s, os.path.join(tmp, "hc"))
        h.not_proven("kill-switch-load", "nft -f and the readback against the kernel need NET_ADMIN; proven in a container of the built image with nftables 1.1.3 (evidence/D-build-fix1.log); the node kernel (7.0, nft_ct) — stand (S-M18-01b, T1)")
        h.not_proven("supervisor-runtime", "the runtime loop needs the images; the init and the connect-timeout path ran in a container of the built image (evidence/D-build-fix1.log), the up-path (mihomo front, canary through the tunnel) — stand (T6, T7)")
        h.not_proven("cpyvpn-entry-pinned-commit", "the real entry point of the pinned driver commit was read in the design session (setup.cfg, client.py); the stand proves it in the image")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
