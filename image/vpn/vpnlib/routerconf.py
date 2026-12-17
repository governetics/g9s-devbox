"""Router configuration: mihomo TUN policy router and its nftables table.

The router is the single point of policy (Amendment A-1 to D-004): every
routing decision is taken here from the validated profile set, the sidecars
are adapters. This module turns a validated set (``vpnlib.manifest``) into

* the mihomo configuration (``render``): one TUN device, fake-ip DNS, one
  fixed ``socks5`` outbound per profile, no groups and no fallback, and the
  ordered rule list of the design (30-dataplane.md section 1, review delta
  RB-2);
* one plain HTTP ``listener`` per profile (``BOOTSTRAP_PORT``, on the
  router's own address in that profile's proxy network,
  ``vpnlib.manifest.router_proxy_address``): the bootstrap proxy of the
  sidecars — the driver's own HTTP(S) requests (publisher certificates the
  pinned ``cpyvpn`` fetches by an AIA link and the like) enter the router
  here and are routed by the COMMON rules only; the listener carries no
  ``rule`` and no ``proxy`` key of its own, so a request outside the VPN
  rules goes DIRECT. This is not a client path: the sidecars' fronts still
  answer their consumers through the TUN data plane;
* the full nftables table (``render_firewall``) from the template shipped in
  the image (review delta RB-1: FORWARD accepts both directions of the TUN
  path; stage A-2: the input chain accepts the control point of the router
  on ``CONTROL_PORT`` from the transit interface only and counts the rejects
  of every other source on that port);
* the structural readbacks of that table and of the escape rule
  (``check_ruleset``, ``check_escape_rule``).

``CONTROL_PORT`` is not defined here: it is the one copy of the library,
``vpnlib.manifest.CONTROL_PORT``, re-exported for the healthcheck and the
tests. ``BOOTSTRAP_PORT`` follows the same pattern (the single copy lives
next to ``CONTROL_PORT`` in ``vpnlib.manifest``; the cpyvpn adapter and its
launcher carry their own constants with the same value).

One ordered list of ``(kind, value, profile_id)`` entries (``collect``)
produces both the routing rules and the fake-ip filter, so the two can never
drift apart; the design's set equality (A8, M17) is asserted by the tests.

Every key rendered here was checked against the mihomo sources at the pinned
commit ``0455d0d28c4526937380505153e65a843d8612e8`` (tag ``v1.19.34``):
``config/config.go`` (RawConfig, RawTun, RawDNS, DefaultRawConfig,
parseDNS, parseTun, parseRules), ``constant/dns.go`` (DNSMode, FilterMode),
``tunnel/mode.go``, ``log/level.go``, ``component/process/
find_process_mode.go`` (the enum values), ``rules/parser.go`` and
``rules/common`` (DOMAIN, DOMAIN-SUFFIX, IP-CIDR with ``no-resolve``,
NETWORK, MATCH), ``component/fakeip/skipper.go`` and ``dns/middleware.go``
(fake-ip-filter-mode ``rule``: first match wins, ``fake-ip`` / ``real-ip``),
``adapter/outbound/socks5.go`` (``udp`` option), ``listener/sing_tun/server.go``
(``dns-hijack`` ``any`` -> ``0.0.0.0``, ``iproute2-*`` defaults), and for the
bootstrap listeners: ``config/config.go`` (``listeners``, RawConfig line 458;
``parseListeners`` 1001-1022), ``listener/parse.go`` (the ``http`` case),
``listener/inbound/base.go`` (``BaseOption``: ``name`` 93, ``listen`` 94,
``port`` 95, ``rule`` 96 and ``proxy`` 97 — both deliberately omitted),
``listener/inbound/http.go`` (``HTTPOption``).

The mihomo YAML loader ignores unknown keys silently (``yaml.Unmarshal``
without KnownFields), so ``mihomo -t`` does not catch a misspelled key:
the test module pins the key set of the golden configuration against the
sources. Serialization is PyYAML only — no hand-written text with
substitutions.
"""

import ipaddress
import re
from collections import namedtuple

import yaml

from .manifest import CONTROL_PORT, BOOTSTRAP_PORT, router_proxy_address

__all__ = [
    "Entry", "collect", "routing_rules", "fake_ip_filter", "render",
    "render_firewall", "check_ruleset", "check_escape_rule",
    "TUN_DEVICE", "ROUTING_MARK", "ROUTING_MARK_HEX",
    "ESCAPE_RULE_PREF", "TUN_RULE_INDEX", "TUN_TABLE_INDEX", "FAKE_IP_RANGE",
    "FAKE_IP_PROBE", "PROBE_DOMAIN", "SERVICE_DIRECT_CIDRS", "UPSTREAM_DNS",
    "API_LISTEN", "TUNNEL_PREFIX", "NFT_TABLE", "NFT_FAMILY", "NFT_NAME",
    "CONTROL_PORT", "BOOTSTRAP_PORT",
]

# --------------------------------------------------------------------------
# Constants the entrypoint, the healthcheck and the tests agree on
# --------------------------------------------------------------------------

TUN_DEVICE = "g9s-tun"
# SO_MARK of every socket mihomo opens itself; the entrypoint adds the
# matching escape rule `pref 8990 fwmark 0x2023 lookup main` outside the
# range sing-tun cleans up ([9000; 9010]).
ROUTING_MARK = 8227
ROUTING_MARK_HEX = "0x2023"
ESCAPE_RULE_PREF = 8990
# Explicit, not the sing-tun defaults: the readbacks and the escape rule
# depend on them.
TUN_RULE_INDEX = 9000
TUN_TABLE_INDEX = 2022
# The fake-ip pool starts three addresses after the network address and the
# TUN address is the first address of this range with a /30 prefix (mihomo
# component/fakeip/pool.go New(), config.parseTun at the pinned commit). The
# default range keeps the pool clear of the TUN /30; 198.18.0.0/16 would put
# the first fake IP on the TUN broadcast address.
FAKE_IP_RANGE = "198.18.0.1/16"
FAKE_IP_PROBE = "198.18.0.0/15"
# Barrier probe name of the design (B07): reserved TLD, fake-ip by a
# dedicated filter entry, so no profile rule is needed for it.
PROBE_DOMAIN = "g9s-route-probe.invalid"
# Service DIRECT exceptions that precede every profile rule.
SERVICE_DIRECT_CIDRS = ("127.0.0.0/8", "169.254.0.0/16")
# Docker embedded DNS of the router's own netns: service names + the host
# resolver. The only upstream the DNS module ever queries.
UPSTREAM_DNS = "127.0.0.11"
# Readback API, netns-local (loopback of the router) only.
API_LISTEN = "127.0.0.1:9090"
TUNNEL_PREFIX = "TUNNEL-"

NFT_FAMILY = "inet"
NFT_NAME = "g9s_router"
NFT_TABLE = "%s %s" % (NFT_FAMILY, NFT_NAME)

IFNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")  # IFNAMSIZ - 1

_HEADER = "# mihomo configuration of the policy router: generated by vpnlib.routerconf, never hand-edited\n"

Entry = namedtuple("Entry", "kind value profile_id")

_EXCEPTION_KINDS = ("exception-exact", "exception-suffix", "exception-cidr")
_ROUTE_KINDS = ("route-exact", "route-suffix", "route-cidr")


# --------------------------------------------------------------------------
# One ordered list for the rules and the fake-ip filter
# --------------------------------------------------------------------------

def collect(profiles):
    """The ordered policy entries of a validated set.

    Profiles in id order; per kind group in manifest order. Exceptions of
    every profile precede the routes of every profile; within each half
    exact names, then suffixes, then CIDRs. ``kind`` is one of
    ``exception-exact`` / ``exception-suffix`` / ``exception-cidr`` /
    ``route-exact`` / ``route-suffix`` / ``route-cidr``; ``value`` is the
    canonical domain or CIDR text; ``profile_id`` names the profile.
    """
    ordered = sorted(profiles, key=lambda p: p.id)
    entries = []
    for kind, attr in (("exception-exact", "exception_domains_exact"),
                       ("exception-suffix", "exception_domains_suffix"),
                       ("exception-cidr", "exception_cidrs"),
                       ("route-exact", "route_domains_exact"),
                       ("route-suffix", "route_domains_suffix"),
                       ("route-cidr", "route_cidrs")):
        for profile in ordered:
            for value in getattr(profile, attr):
                entries.append(Entry(kind, value, profile.id))
    return entries


def _direct_prefixes(direct_prefixes):
    """Canonical, unique, sorted IPv4 prefixes; never overlapping the
    fake-ip range and never the default route (a /0 exception would make
    everything DIRECT before any profile rule)."""
    networks = []
    for text in direct_prefixes:
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise ValueError("direct prefix %r: %s" % (text, exc))
        if network.version != 4:
            raise ValueError("direct prefix %r: not IPv4" % text)
        if network.prefixlen == 0:
            raise ValueError("direct prefix %r: the default route cannot be a direct exception" % text)
        if network.overlaps(ipaddress.ip_network(FAKE_IP_PROBE)):
            raise ValueError("direct prefix %r: overlaps the fake-ip range %s" % (text, FAKE_IP_PROBE))
        networks.append(network)
    return sorted(set(networks), key=lambda n: (int(n.network_address), n.prefixlen))


def routing_rules(entries, direct_prefixes=()):
    """The ordered mihomo rule list: UDP REJECT, service DIRECT exceptions,
    exceptions, routes (exact, suffix, CIDR no-resolve), MATCH,DIRECT."""
    rules = ["NETWORK,UDP,REJECT"]
    prefixes = [ipaddress.ip_network(text) for text in SERVICE_DIRECT_CIDRS]
    prefixes += _direct_prefixes(direct_prefixes)
    for network in prefixes:
        rules.append("IP-CIDR,%s,DIRECT,no-resolve" % network)
    for entry in entries:
        if entry.kind == "exception-exact":
            rules.append("DOMAIN,%s,DIRECT" % entry.value)
        elif entry.kind == "exception-suffix":
            rules.append("DOMAIN-SUFFIX,%s,DIRECT" % entry.value)
        elif entry.kind == "exception-cidr":
            rules.append("IP-CIDR,%s,DIRECT,no-resolve" % entry.value)
        elif entry.kind == "route-exact":
            rules.append("DOMAIN,%s,%s%s" % (entry.value, TUNNEL_PREFIX, entry.profile_id))
        elif entry.kind == "route-suffix":
            rules.append("DOMAIN-SUFFIX,%s,%s%s" % (entry.value, TUNNEL_PREFIX, entry.profile_id))
        elif entry.kind == "route-cidr":
            rules.append("IP-CIDR,%s,%s%s,no-resolve" % (entry.value, TUNNEL_PREFIX, entry.profile_id))
        else:
            raise ValueError("unknown entry kind %r" % entry.kind)
    rules.append("MATCH,DIRECT")
    return rules


def fake_ip_filter(entries):
    """The fake-ip filter in ``rule`` mode from the same list: the barrier
    probe and the routed names get a fake IP, the exceptions resolve real,
    everything else is real-ip (final ``MATCH,real-ip``)."""
    rules = ["DOMAIN,%s,fake-ip" % PROBE_DOMAIN]
    for entry in entries:
        if entry.kind == "exception-exact":
            rules.append("DOMAIN,%s,real-ip" % entry.value)
        elif entry.kind == "exception-suffix":
            rules.append("DOMAIN-SUFFIX,%s,real-ip" % entry.value)
        elif entry.kind == "route-exact":
            rules.append("DOMAIN,%s,fake-ip" % entry.value)
        elif entry.kind == "route-suffix":
            rules.append("DOMAIN-SUFFIX,%s,fake-ip" % entry.value)
    rules.append("MATCH,real-ip")
    return rules


# --------------------------------------------------------------------------
# mihomo configuration
# --------------------------------------------------------------------------

def render(profiles, router_ip, direct_prefixes=(), *, api_secret=""):
    """The mihomo configuration of the router as block YAML (a ``str``).

    ``profiles`` — the validated set (``vpnlib.load_and_validate``);
    ``router_ip`` — ``G9S_ROUTER_IP`` (the DNS listener);
    ``direct_prefixes`` — the live connected prefixes of the router (IPv4
    CIDR text), rendered as service DIRECT exceptions in sorted order;
    ``api_secret`` — the per-start secret of the loopback readback API,
    omitted from the document when empty. Deterministic: same inputs, same
    bytes (key order fixed, lists in policy order, no timestamps).
    """
    router_ip = str(ipaddress.IPv4Address(router_ip))
    prefixes = _direct_prefixes(direct_prefixes)
    entries = collect(profiles)
    document = {
        "mode": "rule",
        "ipv6": False,
        "log-level": "info",
        "find-process-mode": "off",
        "routing-mark": ROUTING_MARK,
        "external-controller": API_LISTEN,
    }
    if api_secret:
        document["secret"] = str(api_secret)
    document["profile"] = {"store-selected": False, "store-fake-ip": False}
    document["tun"] = {
        "enable": True,
        "device": TUN_DEVICE,
        "auto-route": True,
        "auto-redirect": False,
        "strict-route": False,
        "auto-detect-interface": True,
        "dns-hijack": ["any:53"],
        "iproute2-table-index": TUN_TABLE_INDEX,
        "iproute2-rule-index": TUN_RULE_INDEX,
    }
    document["dns"] = {
        "enable": True,
        "listen": "%s:53" % router_ip,
        "ipv6": False,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": FAKE_IP_RANGE,
        "fake-ip-filter-mode": "rule",
        "fake-ip-filter": fake_ip_filter(entries),
        # Stated explicitly although unused with an IP-literal nameserver:
        # the mihomo default nameservers are public resolvers, and no
        # resolution of this router may ever depend on an implicit one.
        "default-nameserver": [UPSTREAM_DNS],
        "nameserver": [UPSTREAM_DNS],
        "respect-rules": False,
    }
    # One bootstrap proxy per profile (id order): the sidecar's own HTTP(S)
    # requests enter here; no `rule` and no `proxy` key — the common rules
    # of this configuration decide (outside the VPN rules: DIRECT).
    document["listeners"] = [{
        "name": "bootstrap-%s" % profile.id,
        "type": "http",
        "listen": router_proxy_address(profile),
        "port": BOOTSTRAP_PORT,
    } for profile in sorted(profiles, key=lambda p: p.id)]
    document["proxies"] = [{
        "name": "%s%s" % (TUNNEL_PREFIX, profile.id),
        "type": "socks5",
        "server": profile.listener_address,
        "port": profile.listener_port,
        "udp": False,
    } for profile in sorted(profiles, key=lambda p: p.id)]
    document["rules"] = routing_rules(entries, [str(n) for n in prefixes])
    return _HEADER + yaml.safe_dump(document, sort_keys=False, default_flow_style=False,
                                    allow_unicode=False, width=4096)


# --------------------------------------------------------------------------
# nftables table: render and structural readback
# --------------------------------------------------------------------------

_PLACEHOLDER_RE = re.compile(r"@[A-Z_]+@")


def render_firewall(template, transit_iface, router_ip, bootstrap=()):
    """The full ``inet g9s_router`` batch from the image template.

    ``@TRANSIT_IFACE@`` becomes the interface that owns ``router_ip`` and
    ``@ROUTER_IP@`` the router's transit address; both are validated so a
    hostile or malformed value cannot inject nft syntax. ``bootstrap`` — the
    ordered ``(interface, address)`` pairs of the router in the proxy
    networks (one per profile, id order, as ``router_boot`` derives them
    from ``ip -o addr``); each becomes an accept rule of the bootstrap proxy
    on ``BOOTSTRAP_PORT``, followed by one counted reject of every other
    source on that port. The batch itself (``destroy table`` of the start
    table and the creation of the full one in one ``nft -f``) lives in the
    template; nothing is appended here.
    """
    router_ip = str(ipaddress.IPv4Address(router_ip))
    transit_iface = str(transit_iface)
    if not IFNAME_RE.match(transit_iface):
        raise ValueError("transit interface name %r is not a valid interface name" % transit_iface)
    if transit_iface == TUN_DEVICE:
        raise ValueError("the transit interface cannot be the TUN device %s" % TUN_DEVICE)
    lines = []
    for iface, address in bootstrap:
        iface = str(iface)
        if not IFNAME_RE.match(iface):
            raise ValueError("bootstrap interface name %r is not a valid interface name" % iface)
        if iface == TUN_DEVICE:
            raise ValueError("a bootstrap interface cannot be the TUN device %s" % TUN_DEVICE)
        address = str(ipaddress.IPv4Address(address))
        lines.append('    iifname "%s" ip daddr %s tcp dport %d accept comment '
                     '"bootstrap proxy of the sidecar (%s): its own requests, routed by the common rules"'
                     % (iface, address, BOOTSTRAP_PORT, address))
    lines.append('    tcp dport %d counter reject with icmpx type admin-prohibited '
                 'comment "bootstrap proxy from another source"' % BOOTSTRAP_PORT)
    block = "\n".join(lines)
    if lines:
        block += "\n"
    rendered = template.replace("@TRANSIT_IFACE@", '"%s"' % transit_iface)
    rendered = rendered.replace("@ROUTER_IP@", router_ip)
    rendered = rendered.replace("@BOOTSTRAP_RULES@\n", block)
    leftover = _PLACEHOLDER_RE.search(rendered)
    if leftover:
        raise ValueError("template placeholder %s is unknown" % leftover.group(0))
    return rendered


_CHAIN_OPEN_RE = re.compile(r"^\s*chain\s+(\S+)\s*\{")
_CHAIN_DECL_RE = re.compile(r"^\s*type\s+\S+\s+hook\s+(\S+)\s+priority\s+\S+;\s*policy\s+(\S+);")


def _chains(listing):
    """``{chain name: [rule line, ...]}`` of an ``nft list table`` output,
    with the chain declaration line kept as the first element."""
    chains = {}
    current = None
    for raw in listing.splitlines():
        line = raw.strip()
        match = _CHAIN_OPEN_RE.match(line)
        if match:
            current = match.group(1)
            chains[current] = []
            continue
        if current is None:
            continue
        if line == "}":
            current = None
            continue
        if line:
            chains[current].append(line)
    return chains


def _has_rule(lines, pattern):
    return any(re.search(pattern, line) for line in lines)


def check_ruleset(listing, transit_iface, router_ip, bootstrap=()):
    """Structural readback of ``nft list table inet g9s_router``.

    ``bootstrap`` — the ordered ``(interface, address)`` pairs of the
    router's bootstrap proxies (as ``render_firewall`` received them; one
    per profile). Returns the list of discrepancies (empty = the table is
    the one this start rendered): table present, ``policy drop`` in both
    chains, both accept rules of the TUN path with the expected interfaces,
    the accept of the control point on ``CONTROL_PORT`` from the transit
    interface and the counted reject of every other source on that port,
    every bootstrap accept rule of ``bootstrap``, the counted reject of
    every other source on ``BOOTSTRAP_PORT``, the reject rules, and exactly
    the expected number of rules per chain (3 in ``forward``, ``8 +
    len(bootstrap) + 1`` in ``input``). Counter values and comments of a
    line are ignored; the interface names and the addresses are matched
    literally.
    """
    transit_iface = str(transit_iface)
    router_ip = str(ipaddress.IPv4Address(router_ip))
    problems = []
    if not re.search(r"^\s*table\s+%s\s*\{" % re.escape(NFT_TABLE), listing, re.MULTILINE):
        return ["table %s is absent" % NFT_TABLE]
    chains = _chains(listing)
    tun = re.escape(TUN_DEVICE)
    transit = re.escape(transit_iface)
    input_checks = [
        (r"^type\s+filter\s+hook\s+input\s+priority\s+\S+;\s*policy\s+drop;$", "chain input: policy drop declaration missing"),
        (r'^iifname\s+"lo"\s+accept\b', "chain input: loopback accept missing"),
        (r'^iifname\s+"%s"\s+ip\s+daddr\s+%s\s+tcp\s+dport\s+53\s+accept\b' % (transit, re.escape(router_ip)), "chain input: DNS TCP accept missing"),
        (r'^iifname\s+"%s"\s+ip\s+daddr\s+%s\s+udp\s+dport\s+53\s+accept\b' % (transit, re.escape(router_ip)), "chain input: DNS UDP accept missing"),
        (r'^iifname\s+"%s"\s+ip\s+daddr\s+%s\s+tcp\s+dport\s+%d\s+accept\b' % (transit, re.escape(router_ip), CONTROL_PORT),
         "chain input: control point accept from the transit interface missing"),
        (r'^tcp\s+dport\s+%d\s+counter\s+.*\b' % CONTROL_PORT + REJECT_VERDICT,
         "chain input: counted reject of the control point from other sources missing"),
        (r'^iifname\s+"%s"\s+ip\s+protocol\s+icmp\s+accept\b' % transit, "chain input: ICMP accept missing"),
        (r"^ct\s+state\s+established,related\s+accept\b", "chain input: established,related accept missing"),
        # The bootstrap proxy of the sidecars: one accept per (interface,
        # address) pair, then one counted reject of every other source.
        (r'^tcp\s+dport\s+%d\s+counter\s+.*\b' % BOOTSTRAP_PORT + REJECT_VERDICT,
         "chain input: counted reject of the bootstrap proxy from other sources missing"),
        # Anchored at the counter: the counted rejects of the control point
        # and of the bootstrap proxy carry the same verdict and must not
        # stand in for the final one.
        (r"^counter\s+.*\b" + REJECT_VERDICT, "chain input: reject rule missing"),
    ]
    for iface, address in bootstrap:
        input_checks.insert(
            -1,
            (r'^iifname\s+"%s"\s+ip\s+daddr\s+%s\s+tcp\s+dport\s+%d\s+accept\b'
             % (re.escape(str(iface)), re.escape(str(ipaddress.IPv4Address(str(address)))), BOOTSTRAP_PORT),
             "chain input: bootstrap proxy accept missing"))
    expected = {
        "forward": [
            (r"^type\s+filter\s+hook\s+forward\s+priority\s+\S+;\s*policy\s+drop;$", "chain forward: policy drop declaration missing"),
            (r'^iifname\s+"%s"\s+oifname\s+"%s"\s+accept\b' % (transit, tun), "chain forward: accept transit -> TUN missing"),
            (r'^iifname\s+"%s"\s+oifname\s+"%s"\s+accept\b' % (tun, transit), "chain forward: accept TUN -> transit (processed by mihomo) missing"),
            # The listing prints the reject verdict without the optional "type" keyword (nftables 1.1.3 on the
            # stand node: "reject with icmpx admin-prohibited"); both forms are the rule.
            (REJECT_VERDICT, "chain forward: reject rule missing"),
        ],
        "input": input_checks,
    }
    rule_counts = {"forward": 3, "input": 8 + len(bootstrap) + 1}
    for name, checks in expected.items():
        if name not in chains:
            problems.append("chain %s is absent" % name)
            continue
        lines = chains[name]
        for pattern, message in checks:
            if not _has_rule(lines, pattern):
                problems.append(message)
        rules = [line for line in lines if not _CHAIN_DECL_RE.match(line)]
        if len(rules) != rule_counts[name]:
            problems.append("chain %s: %d rule(s), expected %d" % (name, len(rules), rule_counts[name]))
    return problems


# "reject with icmpx type admin-prohibited" is written in the batch; the listing may name the verdict
# without the optional "type" keyword (measured on the stand node, kernel 7.0, nftables 1.1.3 of the
# router image: the router refused its own freshly loaded table until both forms were accepted).
REJECT_VERDICT = r"reject\s+with\s+icmpx(?:\s+type)?\s+admin-prohibited\b"


def check_escape_rule(ip_rule_output):
    """Readback of ``ip rule show``: exactly one rule with preference
    ``ESCAPE_RULE_PREF`` matching ``fwmark ROUTING_MARK_HEX lookup main``.
    Returns the list of discrepancies (empty = present as rendered)."""
    wanted = r"^%d:\s+.*\bfwmark\s+%s(?:/0xffffffff)?\b.*\blookup\s+main\b" % (ESCAPE_RULE_PREF, ROUTING_MARK_HEX)
    lines = [line for line in ip_rule_output.splitlines() if re.match(r"^%d:" % ESCAPE_RULE_PREF, line)]
    if not lines:
        return ["rule pref %d is absent" % ESCAPE_RULE_PREF]
    problems = []
    if len(lines) != 1:
        problems.append("%d rules with pref %d, expected 1" % (len(lines), ESCAPE_RULE_PREF))
    for line in lines:
        if not re.search(wanted, line):
            problems.append("rule pref %d differs from the rendered one: %s" % (ESCAPE_RULE_PREF, " ".join(line.split())))
    return problems
