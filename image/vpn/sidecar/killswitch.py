"""Kill-switch of the VPN sidecar: table ``inet g9s_ks`` exactly as RB-4.

Design: 30-dataplane.md section 4, replaced by 00b-review-deltas.md RB-4
(permission by interface, never by connection state in ``output``: an
established session must not leave through egress when the tunnel route is
lost). The table is loaded by the supervisor at init, before the driver
starts, and is never removed while the container lives.

Interface names are not assumed: the supervisor resolves them from the
addresses of the container (``ip -o addr``) and hands them in.

Readback is structural: the kernel listing (``nft list table inet g9s_ks``)
is normalised and compared with the normalised rendering — every rule of
every chain in order, plus hook and policy of each base chain. The normaliser
compares values, not spelling: counters, handles, comments and whitespace
are ignored, and the two spellings nftables 1.1.3 accepts for the same rule
are folded — ``reject with icmpx type X`` (input) is listed as ``reject with
icmpx X``, and the implicit ``meta l4proto udp`` of ``udp dport`` may be
printed or not. The fixture of the readback is the real listing of the
pinned nftables (tests/fixtures/p3v/d/golden/killswitch-corp1.listing.nft).

Input accepts connection state on two interfaces only, and only for the
answers of connections this sidecar itself opened: the egress interface
(the endpoint's answers) and — for the cpyvpn profile, whose driver sends
its own HTTP requests to the bootstrap proxy of the router — the proxy
interface. Nothing new can enter through either: a packet of an
established connection exists only after the sidecar has sent first.

Control endpoint (design 61-control-plane.md section 1, B-A2-03): the
supervisor's command endpoint listens on the listener address at the control
port and accepts the router only. The kernel half of that rule is here —
``iifname "<proxy-iface>" ip saddr <proxy-subnet> tcp dport <ctl_port>
accept``: the proxy network is internal with exactly two members (the router
and this sidecar), so "source inside the proxy subnet, arrived through the
proxy interface" is the router and nobody else; the application repeats the
address check. The port is handed in by the supervisor (its ``CTL_PORT``
constant is the one the router's and the client's are pinned against).
"""

import re

__all__ = ["TABLE", "render", "batch", "normalise", "readback", "apply"]

TABLE = "inet g9s_ks"

_COUNTER_RE = re.compile(r"\bpackets \d+ bytes \d+ ?")
_HANDLE_RE = re.compile(r"\s*# handle \d+")
_COMMENT_RE = re.compile(r"\s*comment \"[^\"]*\"")
_WS_RE = re.compile(r"\s+")
# The kernel listing may spell the implicit dependency of a transport match:
# "meta l4proto udp udp dport 1194" is the same rule as "udp dport 1194".
_L4PROTO_RE = re.compile(r"meta l4proto (udp|tcp) (?=\1 dport)")
# The listing prints the reject verdict without the optional "type" keyword:
# "reject with icmpx type admin-prohibited" is listed as "reject with icmpx admin-prohibited".
_REJECT_RE = re.compile(r"\breject with icmpx type ")


def render(profile, proxy_if, egress_if, ctl_port):
    """The ruleset text (``table inet g9s_ks { ... }``) for one profile;
    ``ctl_port`` is the port of the supervisor's control endpoint."""
    tun = profile.tun
    port = profile.listener_port
    lines = ["table %s {" % TABLE,
             "  chain input {",
             "    type filter hook input priority filter; policy drop;",
             '    iifname "lo" accept',
             '    iifname "%s" tcp dport %d accept' % (proxy_if, port),
             '    iifname "%s" ip saddr %s tcp dport %d accept' % (proxy_if, profile.proxy_subnet, ctl_port)]
    if profile.kind == "cpyvpn":
        # The answers of the router's bootstrap proxy (the driver's own HTTP
        # requests leave by the proxy interface, see adapters/cpyvpn.py): they
        # are established connections this sidecar itself opened towards the
        # router — the input half of what the output chain already allows.
        lines.append('    iifname "%s" ct state established,related accept' % proxy_if)
    lines += ['    iifname "%s" ct state established,related accept' % egress_if,
             '    iifname "%s" accept' % tun,
             "    counter reject with icmpx type admin-prohibited",
             "  }",
             "  chain output {",
             "    type filter hook output priority filter; policy drop;",
             '    oifname "lo" accept',
             '    oifname "%s" accept' % proxy_if,
             '    oifname "%s" accept' % tun]
    if profile.endpoint is not None:
        lines.append("    ip daddr %s %s dport %d accept"
                     % (profile.endpoint.addr, profile.endpoint.proto, profile.endpoint.port))
    lines.append("    counter reject with icmpx type admin-prohibited")
    lines += ["  }",
              "  chain forward { type filter hook forward priority filter; policy drop; }",
              "}"]
    return "\n".join(lines) + "\n"


def batch(ruleset):
    """``nft -f`` input: the previous table (if any) and the new one in one
    atomic transaction, so there is no instant without the table."""
    return "destroy table %s\n%s" % (TABLE, ruleset)


def normalise(text):
    """``{chain: [line, ...]}`` of a ruleset or of a kernel listing: rule text
    without counters, handles, comments or layout; the first line of every
    chain is its ``type ... policy ...`` header when present."""
    chains = {}
    current = None
    lines = []
    for raw in text.splitlines():
        line = _COUNTER_RE.sub("", raw)
        line = _HANDLE_RE.sub("", line)
        line = _COMMENT_RE.sub("", line)
        line = _WS_RE.sub(" ", line).strip()
        line = _L4PROTO_RE.sub("", line)
        line = _REJECT_RE.sub("reject with icmpx ", line)
        if not line or line.startswith("#"):
            continue
        # a chain written on one line: "chain forward { type ...; }"
        inline = re.match(r"^chain (\S+) \{ (.*) \}$", line)
        if inline:
            lines.append("chain %s {" % inline.group(1))
            lines.append(inline.group(2))
            lines.append("}")
            continue
        lines.append(line)
    for line in lines:
        if line.startswith("table ") or line == "}":
            continue
        if line.startswith("chain ") and line.endswith("{"):
            current = line[len("chain "):-1].strip()
            chains[current] = []
            continue
        if line.startswith("}"):
            current = None
            continue
        if current is None:
            continue
        chains[current].append(line)
    return chains


def readback(rendered, listing):
    """``(ok, detail)`` of a kernel listing against the rendered ruleset."""
    expected = normalise(rendered)
    actual = normalise(listing)
    for chain in expected:
        if chain not in actual:
            return False, "chain %s missing" % chain
        if actual[chain] != expected[chain]:
            missing = [rule for rule in expected[chain] if rule not in actual[chain]]
            extra = [rule for rule in actual[chain] if rule not in expected[chain]]
            return False, "chain %s differs: missing=%r extra=%r" % (chain, missing, extra)
    for chain in actual:
        if chain not in expected:
            return False, "unexpected chain %s" % chain
    return True, "ok"


def apply(rendered, run):
    """Load the table with ``run`` (a ``subprocess.run``-like callable) and
    read it back; raises ``RuntimeError`` naming the failing step."""
    result = run(["nft", "-f", "-"], input=batch(rendered), capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError("nft -f failed: %s" % (result.stderr or result.stdout).strip())
    result = run(["nft", "list", "table", TABLE], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError("nft list failed: %s" % (result.stderr or result.stdout).strip())
    ok, detail = readback(rendered, result.stdout)
    if not ok:
        raise RuntimeError("kill-switch readback: %s" % detail)
    return detail
