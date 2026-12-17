#!/usr/bin/env python3
"""Router start: manifests -> mihomo configuration -> escape rule -> firewall.

Runs inside the router container between the capability probe of
entrypoint.sh and the start of mihomo and of the control process (order of
review delta RB-2):

1. manifests: the one source of each profile — a panel file or the local
   bind, in every compose variant exactly one exists (63-path-a-delivery.md
   section 3); strict parse and set validation by the same
   ``vpnlib.manifest`` the host tools use, set descriptor (V140),
   route-shadowed (RB-6: canonical routes against the live connected
   prefixes), configuration render, ``mihomo -t``;
2. escape rule ``pref 8990 fwmark 0x2023 lookup main`` + readback;
3. the full nft table as one atomic batch (FORWARD default-deny, the input
   rules of DNS and ICMP, the control point on ``CTL_PORT``, one bootstrap
   accept per profile plus the counted reject on ``BOOTSTRAP_PORT``) +
   structural readback;
4. ``/run/g9s-mihomo/ctl-targets.json`` — the only input of the control
   process (stage A-2), written from the validated set;
5. readback ``ip_forward == 1``: the sysctl is set by compose when the
   container is created; ``/proc/sys`` is read-only here and is never
   written.

Every refusal is a named line on stderr and a non-zero exit; after one,
mihomo is never started (the start table keeps FORWARD at ``policy drop``
until the netns dies). Inputs are the environment of the container:
``G9S_ROUTER_IP`` and ``G9S_SET_DESCRIPTOR``. The log (stdout) carries the
``manifest-source: <id>=<panel|local> sha256=<12 hex>`` lines and no secret.

``ip``/``nft``/``mihomo`` are called by name (PATH); the paths are module
constants so the tests can point them at a temporary tree.
"""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from vpnlib import manifest  # noqa: E402
from vpnlib import routerconf  # noqa: E402

PANEL_DIR = "/etc/g9s/files"
PANEL_PREFIX = "vpn-manifest-"
LOCAL_DIR = "/etc/g9s/vpn/profiles"
RUN_DIR = "/run/g9s-mihomo"
CONFIG_PATH = os.path.join(RUN_DIR, "config.yaml")
API_SECRET_PATH = os.path.join(RUN_DIR, "api-secret")
FIREWALL_PATH = os.path.join(RUN_DIR, "router-full.nft")
CTL_TARGETS_PATH = os.path.join(RUN_DIR, "ctl-targets.json")
NFT_TEMPLATE = "/etc/g9s/nft/10-router-full.nft"
IP_FORWARD_PATH = "/proc/sys/net/ipv4/ip_forward"
DESCRIPTOR_RE = re.compile(r"^[0-9a-f]{16}$")
CONNECTED_LOG_LIMIT = 24


class BootError(Exception):
    """A named refusal of the router start: ``name`` is the stable token the
    operator greps for, ``detail`` says what was found."""

    def __init__(self, name, detail):
        super().__init__("%s: %s" % (name, detail))
        self.name = name
        self.detail = str(detail)


def log(message):
    print("router-boot: %s" % message)
    sys.stdout.flush()


def run(cmd, what, name):
    """Run ``cmd`` (no shell); a non-zero exit is the named refusal
    ``name`` with the stderr of the command as detail."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise BootError(name, "%s: cannot run: %s" % (what, exc))
    if proc.returncode != 0:
        detail = " ".join((proc.stderr or proc.stdout).split())[:400]
        raise BootError(name, "%s failed (rc=%d): %s" % (what, proc.returncode, detail or "no output"))
    return proc.stdout


def write_atomic(path, data, mode):
    """Write ``data`` to ``path`` through a temporary file in the same
    directory and rename: a reader never sees a partial configuration."""
    directory = os.path.dirname(path)
    tmp = os.path.join(directory, ".%s.tmp.%d" % (os.path.basename(path), os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def sha12(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()[:12]


# --------------------------------------------------------------------------
# Step 1a: manifests — panel/local source per profile
# --------------------------------------------------------------------------

def _source_directory(path, what):
    """A directory of manifests, or None when it does not exist (ENOENT
    only): a source that is not there is empty, never a refusal. Any other
    fault of the path — no permission, a file where a directory is expected
    — is the named refusal (K4: a listing error is not swallowed)."""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BootError("manifest-source", "%s %s cannot be inspected: %s" % (what, path, exc.strerror or exc.errno))
    if not stat.S_ISDIR(mode):
        raise BootError("manifest-source", "%s %s is not a directory" % (what, path))
    return path


def _listdir(path, what):
    try:
        return sorted(os.listdir(path))
    except OSError as exc:
        raise BootError("manifest-source", "%s %s cannot be listed: %s" % (what, path, exc.strerror or exc.errno))


def select_manifests(panel_dir, local_dir):
    """``[(profile_id, path, source)]`` sorted by id: one source per profile
    — the panel file ``<panel_dir>/vpn-manifest-<id>`` (Path A) or the
    local bind ``<local_dir>/<id>.yaml`` (``standalone``); in every compose
    variant exactly one of the two exists (A-6 (4)). A source that does not
    exist is empty, never a refusal; two sources of one profile are the
    refusal ``manifest-source`` (no priority, no merge); a non-YAML entry or
    a panel candidate that is not a regular file is a delivery fault, never
    skipped; no manifest at all -> ``manifest-set``. A panel candidate is a
  symlink by the panel's own delivery (``<consumer>/<key>`` points into the
  current version directory, so that a new value is a swap of one link): the
  link is followed and its target must be a regular file (the stand,
  2026-12-16: with ``lstat`` the router refused every panel manifest)."""
    candidates = {}
    local = _source_directory(local_dir, "local profiles directory")
    if local is not None:
        for name in _listdir(local, "local profiles directory"):
            path = os.path.join(local, name)
            if name.startswith(".") or os.path.isdir(path):
                continue
            if not name.endswith(".yaml"):
                raise BootError("manifest-source", "local profiles directory %s holds a non-YAML entry %r" % (local, name))
            candidates.setdefault(name[:-len(".yaml")], {})["local"] = path
    panel = _source_directory(panel_dir, "panel directory")
    if panel is not None:
        for name in _listdir(panel, "panel directory"):
            if not name.startswith(PANEL_PREFIX) or name.startswith("."):
                continue
            path = os.path.join(panel, name)
            try:
                mode = os.stat(path).st_mode  # the panel's symlink is followed
            except OSError as exc:
                raise BootError("manifest-source", "panel candidate %s cannot be read: %s" % (path, exc.strerror or exc.errno))
            if not stat.S_ISREG(mode):
                raise BootError("manifest-source", "panel candidate %s is not a regular file" % path)
            candidates.setdefault(name[len(PANEL_PREFIX):], {})["panel"] = path
    chosen = []
    for profile_id in sorted(candidates):
        sources = candidates[profile_id]
        if len(sources) == 2:
            raise BootError("manifest-source", "profile %s has two sources: panel %s and local %s (exactly one source per profile)"
                            % (profile_id, sources["panel"], sources["local"]))
        source, path = next(iter(sources.items()))
        chosen.append((profile_id, path, source))
    if not chosen:
        raise BootError("manifest-set", "no profile manifest found under %s or %s" % (local_dir, panel_dir))
    return chosen


# --------------------------------------------------------------------------
# Live addresses: transit interface and connected prefixes
# --------------------------------------------------------------------------

def address_facts(ip_addr_output, router_ip):
    """``(transit_iface, connected_cidrs, transit_subnet)`` from the output
    of ``ip -o -4 addr show``. The transit interface is the one that owns
    ``router_ip`` (names ``ethN`` are not assumed); connected prefixes are
    every IPv4 prefix of every live interface except ``lo`` and the TUN
    device (its /30 is the fake-ip gateway, not a direct network)."""
    router = ipaddress.IPv4Address(router_ip)
    transit_iface = None
    transit_subnet = None
    networks = []
    for raw in ip_addr_output.splitlines():
        fields = raw.split()
        if len(fields) < 4 or fields[2] != "inet":
            continue
        iface = fields[1].split("@")[0].rstrip(":")
        try:
            network = ipaddress.ip_network(fields[3], strict=False)
        except ValueError:
            continue
        if network.version != 4:
            continue
        if network.prefixlen == 0:
            raise BootError("connected-prefix", "interface %s carries a /0 address %s" % (iface, fields[3]))
        if iface == routerconf.TUN_DEVICE:
            continue
        if router in network:
            if transit_iface is None:
                transit_iface = iface
            transit_subnet = str(network)
        if iface == "lo":
            continue
        networks.append(str(network))
    if transit_iface is None:
        raise BootError("router-ip", "G9S_ROUTER_IP %s is not assigned to any interface of this netns" % router_ip)
    unique = sorted(set(networks), key=lambda text: (int(ipaddress.ip_network(text).network_address),
                                                     ipaddress.ip_network(text).prefixlen))
    return transit_iface, unique, transit_subnet


# --------------------------------------------------------------------------
# Step 1b: validate the set, descriptor, route-shadowed, render, config test
# --------------------------------------------------------------------------

def bootstrap_endpoints(addresses, profiles):
    """``[(interface, address)]`` of the router in the proxy networks — one
    per profile, id order: the interface of this netns that owns the first
    host of the profile's proxy subnet (``vpnlib.manifest.router_proxy_address``).
    A subnet without such an interface is the named refusal ``bootstrap-iface``
    (fail-closed: a sidecar without its bootstrap proxy cannot fetch the
    certificates of the gateway); the start table stays in place."""
    facts = []
    for profile in sorted(profiles, key=lambda p: p.id):
        wanted = ipaddress.ip_address(manifest.router_proxy_address(profile))
        iface = None
        for raw in addresses.splitlines():
            fields = raw.split()
            if len(fields) < 4 or fields[2] != "inet":
                continue
            try:
                network = ipaddress.ip_network(fields[3], strict=False)
            except ValueError:
                continue
            if network.version == 4 and wanted in network:
                iface = fields[1].split("@")[0].rstrip(":")
                break
        if iface is None:
            raise BootError("bootstrap-iface", "no interface of this netns owns %s, "
                            "the router address in the proxy network of %s" % (wanted, profile.id))
        facts.append((iface, str(wanted)))
    return facts


def load_profiles(sources, connected, transit_subnet):
    """The validated set from the chosen manifests. V028 (a canonical route
    intersecting a direct prefix) is reported as ``route-shadowed`` (RB-6):
    the connected prefixes of this netns were handed to the validator as
    direct prefixes."""
    paths = [path for _, path, _ in sources]
    try:
        return manifest.load_and_validate(paths, direct_prefixes=connected,
                                          transit_subnet=transit_subnet, warnings=[])
    except manifest.ManifestError as exc:
        if exc.has("V028"):
            raise BootError("route-shadowed", str(exc))
        raise BootError("manifest-set", str(exc))
    except manifest.ManifestSetupError as exc:
        raise BootError("manifest-setup", exc.message)


def prepare(expected_descriptor, connected, transit_subnet, panel_dir, local_dir, template_path):
    """Steps 1a-1b: the chosen manifests, the validated set, the
    ``manifest-source`` lines, the descriptor check (V140) and the firewall
    template of the image. Returns ``(profiles, template)``."""
    sources = select_manifests(panel_dir, local_dir)
    # Logged before the validation: the chosen file of every profile stays
    # visible in the log even when the set is refused below (M14 compares
    # these lines between the router and the sidecars).
    for profile_id, path, source in sources:
        log("manifest-source: %s=%s sha256=%s" % (profile_id, source, sha12(path)))
    profiles = load_profiles(sources, connected, transit_subnet)
    actual = manifest.set_descriptor(profiles)
    if actual != expected_descriptor:
        raise BootError("descriptor-drift", "V140: set descriptor %s != G9S_SET_DESCRIPTOR %s "
                         "(manifests and compose are of different generations; regenerate)" % (actual, expected_descriptor))
    try:
        with open(template_path, "r", encoding="utf-8") as handle:
            template = handle.read()
    except OSError as exc:
        raise BootError("firewall-template", "%s: %s" % (template_path, exc.strerror or exc.errno))
    return profiles, template


def render_configs(profiles, router_ip, connected, transit_iface, template, run_dir,
                   config_path, secret_path, firewall_path, bootstrap=()):
    """Step 1c: configuration, API secret and firewall batch on the tmpfs,
    then ``mihomo -t``."""
    if not os.path.isdir(run_dir):
        raise BootError("run-dir", "%s is missing (the compose tmpfs of the router)" % run_dir)
    api_secret = secrets.token_hex(32)
    try:
        write_atomic(secret_path, api_secret + "\n", 0o600)
        config = routerconf.render(profiles, router_ip, connected, api_secret=api_secret)
        write_atomic(config_path, config, 0o600)
        firewall = routerconf.render_firewall(template, transit_iface, router_ip, bootstrap=bootstrap)
        write_atomic(firewall_path, firewall, 0o644)
    except (OSError, ValueError) as exc:
        raise BootError("render", "cannot render the configuration: %s" % exc)
    run(["mihomo", "-t", "-d", run_dir], "mihomo -t (configuration test)", "config-test")
    log("configuration: %d profile(s) (%s); config and firewall batch rendered and tested"
        % (len(profiles), ", ".join(p.id for p in profiles)))


# --------------------------------------------------------------------------
# Steps 2-4: escape rule, firewall batch, ip_forward readback
# --------------------------------------------------------------------------

def ensure_escape_rule():
    """``ip rule add pref 8990 fwmark 0x2023/0xffffffff table main`` unless
    the very same rule is already present; anything else on pref 8990 is a
    conflict, never overwritten. Read back before returning."""
    existing = run(["ip", "rule", "show", "pref", str(routerconf.ESCAPE_RULE_PREF)],
                   "ip rule show pref %d" % routerconf.ESCAPE_RULE_PREF, "escape-rule")
    if existing.strip():
        problems = routerconf.check_escape_rule(existing)
        if problems:
            raise BootError("escape-rule", "pref %d is already taken: %s" % (routerconf.ESCAPE_RULE_PREF, "; ".join(problems)))
        log("escape rule pref %d already present" % routerconf.ESCAPE_RULE_PREF)
    else:
        run(["ip", "rule", "add", "pref", str(routerconf.ESCAPE_RULE_PREF),
             "fwmark", routerconf.ROUTING_MARK_HEX + "/0xffffffff", "table", "main"],
            "ip rule add pref %d (escape of the router's own sockets)" % routerconf.ESCAPE_RULE_PREF, "escape-rule")
    readback = run(["ip", "rule", "show", "pref", str(routerconf.ESCAPE_RULE_PREF)],
                   "ip rule show pref %d" % routerconf.ESCAPE_RULE_PREF, "escape-rule")
    problems = routerconf.check_escape_rule(readback)
    if problems:
        raise BootError("escape-rule-readback", "; ".join(problems))


def apply_firewall(transit_iface, router_ip, firewall_path, bootstrap=()):
    """The full table as one atomic batch (``destroy table`` of the start
    table + creation of the full one in the same ``nft -f``), then the
    structural readback (with the bootstrap rules the batch carries)."""
    run(["nft", "-f", firewall_path], "nft -f (atomic firewall batch)", "firewall-apply")
    listing = run(["nft", "-s", "list", "table", routerconf.NFT_FAMILY, routerconf.NFT_NAME],
                  "nft list table %s" % routerconf.NFT_TABLE, "firewall-readback")
    problems = routerconf.check_ruleset(listing, transit_iface, router_ip, bootstrap=bootstrap)
    if problems:
        raise BootError("firewall-readback", "; ".join(problems))


def readback_ip_forward(path):
    """``ip_forward == 1`` or the named refusal; never a write."""
    try:
        with open(path, "r", encoding="ascii") as handle:
            value = handle.read().strip()
    except OSError as exc:
        raise BootError("ip_forward-unreadable", "%s: %s" % (path, exc.strerror or exc.errno))
    if value != "1":
        raise BootError("ip_forward-disabled", "%s is %r, needed 1 (/proc/sys is read-only here; "
                         "net.ipv4.ip_forward=1 belongs to the sysctls of the router service)" % (path, value))


def write_ctl_targets(path, router_ip, transit_subnet, profiles, bootstrap=()):
    """``/run/g9s-mihomo/ctl-targets.json`` — the input of the control
    process (schema of 64-work-packages-a2.md 4.5) and of the healthcheck's
    firewall probe: the nonsecret facts of the validated set, the sidecar's
    address being ``listener.address`` and ``otp`` the profile's flag, plus
    the ``bootstrap`` endpoints (id, iface, address — the pairs the firewall
    batch carries; the control process ignores the extra key, ``schema``
    stays 1). 0644 inside the 0700 tmpfs (the root
    stage of ``router_ctl.py`` reads it before it drops its privileges)."""
    document = {
        "schema": 1,
        "router_ip": router_ip,
        "transit_subnet": transit_subnet,
        "ctl_port": manifest.CONTROL_PORT,
        "profiles": [{"id": profile.id, "address": profile.listener_address, "otp": bool(profile.otp)}
                     for profile in sorted(profiles, key=lambda p: p.id)],
        "bootstrap": [{"id": profile.id, "iface": iface, "address": address}
                      for profile, (iface, address)
                      in zip(sorted(profiles, key=lambda p: p.id), bootstrap)],
    }
    try:
        write_atomic(path, json.dumps(document, separators=(",", ":")) + "\n", 0o644)
    except OSError as exc:
        raise BootError("ctl-targets", "cannot write %s: %s" % (path, exc.strerror or exc.errno))


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main():
    try:
        router_ip = os.environ.get("G9S_ROUTER_IP", "").strip()
        if not router_ip:
            raise BootError("router-ip", "G9S_ROUTER_IP is not set (compose maps it from VPN_ROUTER_TRANSIT_IP)")
        try:
            ipaddress.IPv4Address(router_ip)
        except ValueError:
            raise BootError("router-ip", "G9S_ROUTER_IP %r is not an IPv4 address" % router_ip)
        expected = os.environ.get("G9S_SET_DESCRIPTOR", "").strip()
        if not DESCRIPTOR_RE.match(expected):
            raise BootError("descriptor-input", "G9S_SET_DESCRIPTOR must be 16 lowercase hex characters, got %r" % expected)

        addresses = run(["ip", "-o", "-4", "addr", "show"], "ip -o -4 addr show", "addresses")
        transit_iface, connected, transit_subnet = address_facts(addresses, router_ip)
        shown = ", ".join(connected[:CONNECTED_LOG_LIMIT]) + (" ..." if len(connected) > CONNECTED_LOG_LIMIT else "")
        log("transit interface %s (%s); connected prefixes: %s" % (transit_iface, transit_subnet, shown))

        profiles, template = prepare(expected, connected, transit_subnet, PANEL_DIR, LOCAL_DIR, NFT_TEMPLATE)
        bootstrap = bootstrap_endpoints(addresses, profiles)
        render_configs(profiles, router_ip, connected, transit_iface, template,
                       RUN_DIR, CONFIG_PATH, API_SECRET_PATH, FIREWALL_PATH, bootstrap=bootstrap)
        ensure_escape_rule()
        apply_firewall(transit_iface, router_ip, FIREWALL_PATH, bootstrap=bootstrap)
        write_ctl_targets(CTL_TARGETS_PATH, router_ip, transit_subnet, profiles, bootstrap=bootstrap)
        log("control targets: %d profile(s) written to %s" % (len(profiles), CTL_TARGETS_PATH))
        readback_ip_forward(IP_FORWARD_PATH)
        log("ready: manifests, configuration, escape rule, firewall, control targets and ip_forward verified; starting mihomo")
        return 0
    except BootError as exc:
        sys.stderr.write("router-boot: FATAL: %s: %s\n" % (exc.name, exc.detail))
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    sys.exit(main())
