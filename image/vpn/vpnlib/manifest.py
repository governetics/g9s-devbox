"""Profile manifest v1: strict YAML form, JSON Schema check, set validation.

Form and rules: design document 10-manifest.md (with the review deltas RB-6
and RB-9) and, for the control plane of stage A-2, 60-overview-a2.md (rules
V043 and V044, the dummy kind of rule V151). One profile is one YAML file; a
set of profiles is validated as a whole, and every violation is collected
before the set is rejected.

Error model:
  * ``Violation(profile_id, code, detail)`` — one rule broken; ``code`` is the
    V-code of the rule table (V001..V170), ``profile_id`` is the profile the
    line is reported for (``<set>`` for a set-level problem that belongs to no
    single profile).
  * ``ManifestError(records)`` — the set is rejected; ``records`` holds every
    violation, ``str(exc)`` is the ``<id>: <code> <detail>`` report.
  * ``ManifestSetupError(message)`` — the validator itself could not run
    (unreadable directory, bad ``--direct-prefix``, schema file missing). Not
    a property of the profiles; the CLI maps it to its startup exit code.

Two decisions of this module that the rule table leaves open are marked
``Note:`` in the code and repeated in the package report.
"""

import dataclasses
import hashlib
import ipaddress
import itertools
import json
import os
import re
import stat as statmod
import types
from collections import namedtuple
from typing import Mapping, Optional, Tuple

import jsonschema
import yaml

from . import check_auth_format

__all__ = [
    "Violation", "ManifestError", "ManifestSetupError", "StrictLoader",
    "Endpoint", "OpenvpnOptions", "Profile", "DEFAULT_TRANSIT_SUBNET",
    "RESERVED_CIDRS", "CONTROL_PORT", "BOOTSTRAP_PORT", "load_yaml", "parse_manifest", "profile_paths_in",
    "load_and_validate", "descriptor", "set_descriptor", "router_proxy_address",
    "check_auth_format", "SCHEMA_CODES",
    "schema_path", "load_schema", "schema_violations",
]

Violation = namedtuple("Violation", "profile_id code detail")

SET = "<set>"

# Transit network of the router, a compose key (VPN_TRANSIT_SUBNET) outside the
# manifest. The validator needs it for V028/V030; the CLI takes the real value
# as --transit-subnet. Note: the default is the first /24 of the reserved
# 100.100.0.0/16 block (rule V024 names the block for transit and the
# proxy/egress networks); the compose model decides the final value.
DEFAULT_TRANSIT_SUBNET = "100.100.0.0/24"

# Rule V024: routes and exceptions never intersect these blocks.
RESERVED_CIDRS = (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
    "198.18.0.0/15", "100.100.0.0/16",
)

# Port of the two control-plane listeners (stage A-2), the same number in both
# places: the router on its transit address, the supervisor of each sidecar on
# the ``listener.address`` of its profile. The number is never passed by the
# environment. The router, the supervisor and the client carry their own
# constants with the same value (a pin test compares them); this one is the
# only copy in the library and is read by rules V043 and V044.
CONTROL_PORT = 9900

# Port of the bootstrap proxy the router runs for its sidecars: one plain
# HTTP listener per profile on the router's own address in that profile's
# proxy network (``router_proxy_address``). The sidecar's driver sends its
# own HTTP(S) requests (publisher certificates fetched by AIA and the like)
# through it; the listener carries no rules of its own — the common routing
# rules of the router decide, so a request outside the VPN rules goes
# DIRECT. The number is never passed by the environment; the router, the
# cpyvpn adapter and the launcher carry their own constants with the same
# value (a pin test compares them).
BOOTSTRAP_PORT = 17890

ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
# A credential or config reference is a bare file name: no path separator, no
# leading dot or dash, no shell metacharacter (rule V055).
BARE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class ManifestError(Exception):
    """The profile set is rejected: ``records`` lists every violation."""

    def __init__(self, records):
        ordered = tuple(sorted(records, key=lambda v: (v.profile_id, v.code, v.detail)))
        super().__init__("\n".join("%s: %s %s" % v for v in ordered))
        self.records = ordered

    @property
    def codes(self):
        """The set of V-codes present in the records."""
        return frozenset(v.code for v in self.records)

    def for_profile(self, profile_id):
        """The records reported for ``profile_id`` (a tuple)."""
        return tuple(v for v in self.records if v.profile_id == profile_id)

    def has(self, code):
        return any(v.code == code for v in self.records)


class ManifestSetupError(Exception):
    """The validator could not run; ``message`` says why."""

    def __init__(self, message):
        super().__init__(message)
        self.message = str(message)


# --------------------------------------------------------------------------
# YAML form (V004 syntax, V005 forbidden construct)
# --------------------------------------------------------------------------

_BOOL_TAG = "tag:yaml.org,2002:bool"
_INT_TAG = "tag:yaml.org,2002:int"
_NULL_TAG = "tag:yaml.org,2002:null"


class _Forbidden(yaml.constructor.ConstructorError):
    """A construct the manifest form does not allow (reported as V005)."""


class StrictLoader(yaml.SafeLoader):
    """SafeLoader restricted to the manifest form.

    Refused: anchors, aliases, explicit tags (``!x``, ``!!str``), duplicate
    mapping keys, complex keys (V005). Scalars are typed by shape only:
    ``true``/``false`` (any case) are booleans, decimal integers are ints,
    ``~``/``null``/empty is None, everything else is a string — ``yes``, ``no``,
    ``on``, ``off``, ``010``, ``0x1f``, ``1_000``, ``1:30``, floats and
    timestamps stay strings.
    """

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent):
            raise _Forbidden(None, None, "alias is not allowed", event.start_mark)
        if getattr(event, "anchor", None):
            raise _Forbidden(None, None, "anchor is not allowed", event.start_mark)
        if getattr(event, "tag", None):
            raise _Forbidden(None, None, "tag is not allowed", event.start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _value_node in node.value:
            if not isinstance(key_node, yaml.ScalarNode):
                raise _Forbidden("while constructing a mapping", node.start_mark,
                                 "complex mapping keys are not allowed", key_node.start_mark)
            key = (key_node.tag, key_node.value)
            if key in seen:
                raise _Forbidden("while constructing a mapping", node.start_mark,
                                 "found duplicate key %r" % key_node.value, key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _restrict_scalar_typing(loader):
    table = {}
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items():
        kept = [(tag, regexp) for tag, regexp in resolvers if tag == _NULL_TAG]
        if kept:
            table[first] = kept
    loader.yaml_implicit_resolvers = table
    loader.add_implicit_resolver(_INT_TAG, re.compile(r"^(?:[-+]?[0-9]+)$"), list("-+0123456789"))
    loader.add_implicit_resolver(_BOOL_TAG, re.compile(r"^(?:true|false|True|False|TRUE|FALSE)$"), list("tTfF"))


_restrict_scalar_typing(StrictLoader)


# The stock int constructor reads YAML 1.1 forms (0o17, 0x1f, 1_000, 1:30);
# a manifest integer is decimal digits only.
def _construct_decimal_int(loader, node):
    return int(node.value)


StrictLoader.add_constructor(_INT_TAG, _construct_decimal_int)


def _position(mark):
    if mark is None:
        return ""
    return "line %d column %d: " % (mark.line + 1, mark.column + 1)


def load_yaml(text, source=SET):
    """Parse one manifest document (``text`` is str) into plain data.

    Raises ``ManifestError`` with one V004 (syntax) or V005 (forbidden
    construct, byte order mark) record whose ``profile_id`` is ``source``.
    """
    if text.startswith("\ufeff"):
        raise ManifestError([Violation(source, "V005", "byte order mark at the start of the file")])
    try:
        return yaml.load(text, Loader=StrictLoader)
    except _Forbidden as exc:
        raise ManifestError([Violation(source, "V005", _position(exc.problem_mark) + exc.problem)]) from exc
    except yaml.composer.ComposerError as exc:
        # A stream with more than one document (or an undefined alias) is a
        # construct the form does not have, not a syntax slip.
        raise ManifestError([Violation(source, "V005", _position(exc.problem_mark) + str(exc.problem))]) from exc
    except yaml.YAMLError as exc:
        raise ManifestError([Violation(source, "V004", _position(exc.problem_mark) + str(exc.problem))]) from exc


def parse_manifest(text, source=SET):
    """Parse one manifest document and check it against the form; returns the
    plain data. Raises ``ManifestError`` (V004/V005, then V001-V003) — the
    per-profile and set rules are applied by ``load_and_validate``."""
    data = load_yaml(text, source)
    violations = schema_violations(data, source)
    if violations:
        raise ManifestError(violations)
    return data


# --------------------------------------------------------------------------
# JSON Schema (V001 unknown field, V002 type, V003 missing / version)
# --------------------------------------------------------------------------

_HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_NAME = "manifest-v1.schema.json"
# Repository layout: <repo>/image/vpn/vpnlib -> <repo>/deploy/vpn/<schema>.
# Image layout: the schema sits beside the package directory. An explicit
# path (G9S_MANIFEST_SCHEMA) wins over both.
_SCHEMA_CANDIDATES = (
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(_HERE))), "deploy", "vpn", SCHEMA_NAME),
    os.path.join(os.path.dirname(_HERE), SCHEMA_NAME),
)

_VALIDATOR = jsonschema.Draft202012Validator
_FORMAT_CHECKER = _VALIDATOR.FORMAT_CHECKER

# Schema constraint -> V-code, keyed by (data path, validator keyword). The
# item index of a sequence element is dropped, so ``consumers[0]`` maps as
# ``consumers``. A constraint without an entry falls back to KEYWORD_CODES;
# the test module pins that every constrained path in the schema file has an
# entry here, so a schema edit cannot silently lose its named code.
SCHEMA_CODES = {
    ("schema", "const"): "V003",
    ("profile.id", "pattern"): "V011",
    ("consumers", "enum"): "V130",
    ("consumers", "minItems"): "V131",
    ("consumers", "uniqueItems"): "V023",
    ("driver.kind", "enum"): "V150",
    ("driver.credentials", "additionalProperties"): "V055",
    ("driver.endpoint.addr", "format"): "V120",
    ("driver.endpoint.proto", "enum"): "V120",
    ("driver.endpoint.port", "minimum"): "V120",
    ("driver.endpoint.port", "maximum"): "V120",
    ("driver.openvpn.dev", "enum"): "V002",
    ("driver.openvpn.gateway", "format"): "V002",
    ("driver.tun", "pattern"): "V002",
    ("profile.description", "maxLength"): "V002",
    ("networks.proxy.subnet", "pattern"): "V030",
    ("networks.egress.subnet", "pattern"): "V030",
    ("listener.address", "format"): "V030",
    ("listener.port", "minimum"): "V040",
    ("listener.port", "maximum"): "V040",
    ("routes.domains.exact", "pattern"): "V021",
    ("routes.domains.suffix", "pattern"): "V021",
    ("routes.domains.exact", "uniqueItems"): "V023",
    ("routes.domains.suffix", "uniqueItems"): "V023",
    ("routes.cidrs", "pattern"): "V022",
    ("routes.cidrs", "uniqueItems"): "V023",
    ("exceptions.domains.exact", "pattern"): "V021",
    ("exceptions.domains.suffix", "pattern"): "V021",
    ("exceptions.domains.exact", "uniqueItems"): "V023",
    ("exceptions.domains.suffix", "uniqueItems"): "V023",
    ("exceptions.cidrs", "pattern"): "V022",
    ("exceptions.cidrs", "uniqueItems"): "V023",
    ("dns.servers", "minItems"): "V070",
    ("dns.servers", "format"): "V071",
    ("dns.servers", "uniqueItems"): "V023",
    ("tunnel_all_allowed", "type"): "V090",
    ("hosts", "propertyNames"): "V120",
    ("hosts", "format"): "V120",
    ("hosts", "type"): "V120",
    ("canary", "required"): "V080",
    ("canary.port", "minimum"): "V081",
    ("canary.port", "maximum"): "V081",
    ("canary.name", "pattern"): "V081",
    ("canary.http", "required"): "V081",
    ("canary.http", "type"): "V081",
    ("canary.http.path", "pattern"): "V081",
    ("canary.http.path", "type"): "V081",
    ("canary.http.expect", "minimum"): "V081",
    ("canary.http.expect", "maximum"): "V081",
    ("timings.connect_timeout", "minimum"): "V110",
    ("timings.connect_timeout", "maximum"): "V110",
    ("timings.canary_interval", "minimum"): "V110",
    ("timings.canary_interval", "maximum"): "V110",
    ("timings.canary_timeout", "minimum"): "V110",
    ("timings.canary_timeout", "maximum"): "V110",
    ("timings.canary_retries", "minimum"): "V110",
    ("timings.canary_retries", "maximum"): "V110",
    ("resources.limits", "required"): "V100",
    ("resources.limits.cpus", "pattern"): "V101",
    ("resources.limits.memory", "pattern"): "V101",
    ("resources.limits.pids", "minimum"): "V101",
    ("resources.limits.pids", "maximum"): "V101",
}

_MISSING_RE = re.compile(r"'([^']+)' is a required property")

# Fallback by keyword alone.
KEYWORD_CODES = {
    "additionalProperties": "V001",
    "type": "V002",
    # Every other structural constraint of the form (description length, tun
    # syntax, ``openvpn.dev``) has no code of its own: reported as the type /
    # form violation it is.
    "required": "V003",
}

# Keywords that carry a constraint beyond structure; each use in the schema
# file must map to a named code (checked by the test module).
CONSTRAINT_KEYWORDS = frozenset([
    "const", "enum", "pattern", "format", "minItems", "maxItems", "uniqueItems",
    "minimum", "maximum", "maxLength", "minLength", "propertyNames",
])


def schema_path():
    """The schema file the validator reads; ``ManifestSetupError`` if absent."""
    candidates = []
    explicit = os.environ.get("G9S_MANIFEST_SCHEMA")
    if explicit:
        candidates.append(explicit)
    candidates.extend(_SCHEMA_CANDIDATES)
    for path in candidates:
        if os.path.isfile(path):
            return path
    raise ManifestSetupError("schema file not found; looked at: %s" % ", ".join(candidates))


def load_schema():
    """The manifest form as a dict (read from ``schema_path()``)."""
    path = schema_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            schema = json.load(handle)
    except (OSError, ValueError) as exc:
        raise ManifestSetupError("schema file %s is not readable JSON: %s" % (path, exc)) from exc
    try:
        _VALIDATOR.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise ManifestSetupError("schema file %s is not a valid schema: %s" % (path, exc)) from exc
    return schema


def _error_key(error):
    """``(path, keyword)`` of a jsonschema error, sequence indexes dropped;
    ``hosts.<name>`` collapses to ``hosts``."""
    parts = [part for part in error.absolute_path if not isinstance(part, int)]
    path = ".".join(str(part) for part in parts)
    if path.startswith("hosts."):
        path = "hosts"
    return path, error.validator


def _sort_key(path):
    # Path elements are ints (sequence indexes) or strings; order by position.
    return [(0, str(part)) if isinstance(part, int) else (1, part) for part in path]


def schema_violations(data, profile_id, schema=None):
    """Every schema violation of one parsed document, with its V-code."""
    if schema is None:
        schema = load_schema()
    validator = _VALIDATOR(schema, format_checker=_FORMAT_CHECKER)
    out = []
    for error in sorted(validator.iter_errors(data), key=lambda e: _sort_key(e.absolute_path)):
        path, keyword = _error_key(error)
        if keyword == "required":
            # "canary is a required property" at the root names the part
            # whose own code applies (V080), not the object it sits in.
            for missing in _MISSING_RE.findall(error.message):
                full = (path + "." + missing).strip(".")
                code = (SCHEMA_CODES.get((full, "required")) or SCHEMA_CODES.get((path, "required"))
                        or KEYWORD_CODES["required"])
                out.append(Violation(profile_id, code, "%s: is a required property" % full))
            continue
        code = SCHEMA_CODES.get((path, keyword)) or KEYWORD_CODES.get(keyword, "V002")
        where = path or "manifest"
        out.append(Violation(profile_id, code, "%s: %s" % (where, error.message)))
    return out


# --------------------------------------------------------------------------
# Profile model
# --------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Endpoint:
    """``driver.endpoint``: the pinned control/bootstrap peer of the tunnel."""
    host: str
    addr: str
    proto: str
    port: int


@dataclasses.dataclass(frozen=True)
class OpenvpnOptions:
    dev: str
    legacy: bool = False
    # The gateway of the tap segment, named by the manifest. Under
    # ``--route-noexec`` the ``up`` hook does not receive ``route_vpn_gateway``
    # from the driver, so the segment gateway must be explicit (rule V154
    # keeps it on ``tap`` only).
    gateway: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class Profile:
    """One validated profile. Text fields are canonical (lowercase domains,
    ``ipaddress``-canonical IPv4 and CIDR text); ``credentials`` and ``hosts``
    are read-only mappings in file order. Networks are CIDR strings; the
    ``*_network`` / ``*_ip`` / ``*_addresses`` properties return the parsed
    objects. Nothing here is secret: credential values live in files named by
    ``credentials`` and are never read into the model."""

    id: str
    source: str
    description: str
    consumers: Tuple[str, ...]
    kind: str
    tun: str
    config: Optional[str]
    credentials: Mapping[str, str]
    otp: bool
    endpoint: Optional[Endpoint]
    openvpn: Optional[OpenvpnOptions]
    proxy_subnet: str
    egress_subnet: str
    listener_address: str
    listener_port: int
    route_domains_exact: Tuple[str, ...]
    route_domains_suffix: Tuple[str, ...]
    route_cidrs: Tuple[str, ...]
    exception_domains_exact: Tuple[str, ...]
    exception_domains_suffix: Tuple[str, ...]
    exception_cidrs: Tuple[str, ...]
    dns_servers: Tuple[str, ...]
    tunnel_all_allowed: bool
    hosts: Mapping[str, str]
    canary_host: str
    canary_port: int
    canary_name: Optional[str]
    canary_http_path: Optional[str]
    canary_http_expect: Optional[int]
    connect_timeout: int
    canary_interval: int
    canary_timeout: int
    canary_retries: int
    cpus: str
    memory: str
    pids: int

    @property
    def split(self):
        """True when only ``routes`` go through the tunnel."""
        return not self.tunnel_all_allowed

    @property
    def proxy_network(self):
        return ipaddress.ip_network(self.proxy_subnet)

    @property
    def router_proxy_ip(self):
        """The router's static address in this profile's proxy network (see
        ``router_proxy_address``) as a parsed address."""
        return ipaddress.ip_address(router_proxy_address(self))

    @property
    def egress_network(self):
        return ipaddress.ip_network(self.egress_subnet)

    @property
    def route_networks(self):
        return tuple(ipaddress.ip_network(text) for text in self.route_cidrs)

    @property
    def exception_networks(self):
        return tuple(ipaddress.ip_network(text) for text in self.exception_cidrs)

    @property
    def listener_ip(self):
        return ipaddress.ip_address(self.listener_address)

    @property
    def endpoint_ip(self):
        return None if self.endpoint is None else ipaddress.ip_address(self.endpoint.addr)

    @property
    def dns_addresses(self):
        return tuple(ipaddress.ip_address(text) for text in self.dns_servers)

    @property
    def host_addresses(self):
        return {name: ipaddress.ip_address(text) for name, text in self.hosts.items()}


# --------------------------------------------------------------------------
# Per-profile semantic rules (after the schema check)
# --------------------------------------------------------------------------

def _network(text):
    try:
        return ipaddress.ip_network(text, strict=True)
    except ValueError:
        return None


def _address(text):
    try:
        return ipaddress.IPv4Address(text)
    except ValueError:
        return None


def _has_suffix(domain, suffixes):
    return any(domain == suffix or domain.endswith("." + suffix) for suffix in suffixes)


def _domain_intersects(exact_a, suffix_a, exact_b, suffix_b):
    """The first intersecting pair of two route/exception domain lists, as
    text, or None. A suffix matches a name at a DNS-label boundary only."""
    for name in exact_a:
        if name in exact_b:
            return "%s is exact in both lists" % name
        for suffix in suffix_b:
            if name == suffix or name.endswith("." + suffix):
                return "%s is under suffix %s" % (name, suffix)
    for name in exact_b:
        for suffix in suffix_a:
            if name == suffix or name.endswith("." + suffix):
                return "%s is under suffix %s" % (name, suffix)
    for suffix in suffix_a:
        for other in suffix_b:
            if suffix == other or suffix.endswith("." + other) or other.endswith("." + suffix):
                return "suffix %s overlaps suffix %s" % (suffix, other)
    return None


def _check_driver(driver, pid, out):
    kind = driver["kind"]
    config = driver.get("config")
    credentials = driver.get("credentials", {})
    endpoint = driver.get("endpoint")
    if config is not None and not BARE_NAME_RE.match(config):
        out.append(Violation(pid, "V055", "driver.config %r is not a bare file name" % config))
    for slot, name in credentials.items():
        if not BARE_NAME_RE.match(name):
            out.append(Violation(pid, "V055", "driver.credentials.%s %r is not a bare file name" % (slot, name)))
    if kind == "dummy":
        if credentials:
            out.append(Violation(pid, "V055", "driver.credentials is not allowed for kind dummy"))
    elif "auth" not in credentials:
        out.append(Violation(pid, "V055", "driver.credentials.auth is required for kind %s" % kind))
    # V151: ``otp: true`` belongs to cpyvpn and to the dummy driver. The dummy
    # driver is never met in a real installation (its image is not published);
    # on the stand it is the only driver an OTP profile can be built on, and
    # the control-plane probes are not executable without such a profile.
    if driver.get("otp", False) and kind not in ("cpyvpn", "dummy"):
        out.append(Violation(pid, "V151", "driver.otp is true but kind is %s (only cpyvpn and dummy ask for a one-time password)" % kind))
    if kind == "openvpn":
        if config is None:
            out.append(Violation(pid, "V152", "driver.config is required for kind openvpn"))
    else:
        if config is not None:
            out.append(Violation(pid, "V152", "driver.config is only allowed for kind openvpn (kind %s)" % kind))
        if "openvpn" in driver:
            out.append(Violation(pid, "V152", "driver.openvpn is only allowed for kind openvpn (kind %s)" % kind))
    # V154: the gateway of the tap segment is a route detail of the openvpn
    # driver only; a point-to-point tun routes without a gateway.
    openvpn = driver.get("openvpn") or {}
    if openvpn.get("gateway") and openvpn.get("dev") != "tap":
        out.append(Violation(pid, "V154", "driver.openvpn.gateway is only allowed for dev tap (dev %s is point-to-point: its routes go without a gateway)" % openvpn.get("dev")))
    if kind == "dummy":
        if endpoint is not None:
            out.append(Violation(pid, "V153", "driver.endpoint is not allowed for kind dummy"))
    elif endpoint is None:
        out.append(Violation(pid, "V153", "driver.endpoint is required for kind %s" % kind))


def _cidr_list(texts, pid, out, what):
    """Parse a CIDR list strictly; every unparsable or non-canonical entry is
    a V022. Returns ``[(text, network-or-None)]`` in file order."""
    pairs = []
    for text in texts:
        network = _network(text)
        if network is None:
            out.append(Violation(pid, "V022", "%s: %r is not a canonical IPv4 CIDR" % (what, text)))
        pairs.append((text, network))
    return pairs


def _semantic(data, pid, source):
    """Rules the schema cannot carry (kind-dependent fields, split-tunnel
    relations, ranges of patterned values, V020/V024/V028 inputs). Returns
    ``(violations, profile_or_None)``: a profile is built only when nothing
    is violated, since the set-level rules need parsed values."""
    out = []
    profile = data["profile"]
    driver = data["driver"]
    networks = data["networks"]
    listener = data["listener"]
    routes = data["routes"]
    domains = routes["domains"]
    exceptions = data.get("exceptions", {})
    exc_domains = exceptions.get("domains", {})
    dns = data["dns"]
    canary = data["canary"]
    timings = data["timings"]
    limits = data["resources"]["limits"]
    tunnel_all = data.get("tunnel_all_allowed", False)
    split = not tunnel_all

    _check_driver(driver, pid, out)

    proxy = _network(networks["proxy"]["subnet"])
    if proxy is None:
        out.append(Violation(pid, "V030", "networks.proxy.subnet %r is not a canonical IPv4 CIDR" % networks["proxy"]["subnet"]))
    egress = _network(networks["egress"]["subnet"])
    if egress is None:
        out.append(Violation(pid, "V030", "networks.egress.subnet %r is not a canonical IPv4 CIDR" % networks["egress"]["subnet"]))
    if proxy is not None and egress is not None and proxy.overlaps(egress):
        out.append(Violation(pid, "V031", "networks.proxy.subnet and networks.egress.subnet intersect"))
    listener_ip = _address(listener["address"])
    if listener_ip is None:
        out.append(Violation(pid, "V030", "listener.address %r is not an IPv4 address" % listener["address"]))

    route_pairs = _cidr_list(routes["cidrs"], pid, out, "routes.cidrs")
    exc_pairs = _cidr_list(exceptions.get("cidrs", []), pid, out, "exceptions.cidrs")
    route_cidrs = [network for _text, network in route_pairs if network is not None]
    exc_cidrs = [network for _text, network in exc_pairs if network is not None]
    if not domains["exact"] and not domains["suffix"] and not routes["cidrs"]:
        out.append(Violation(pid, "V020", "routes: no domains and no CIDRs"))

    for text, network in route_pairs + exc_pairs:
        for reserved in RESERVED_CIDRS:
            if network is not None and network.overlaps(ipaddress.ip_network(reserved)):
                out.append(Violation(pid, "V024", "%s intersects reserved block %s" % (text, reserved)))

    if listener_ip is not None and proxy is not None:
        if listener_ip not in proxy:
            out.append(Violation(pid, "V032", "listener.address %s is outside networks.proxy.subnet %s" % (listener_ip, proxy)))
        elif listener_ip == proxy.network_address or (proxy.prefixlen < 31 and listener_ip == proxy.broadcast_address):
            out.append(Violation(pid, "V032", "listener.address %s is the network or broadcast address of networks.proxy.subnet" % listener_ip))

    port = listener["port"]
    if port == 53 and listener["address"] in dns["servers"]:
        out.append(Violation(pid, "V041", "listener (%s, %d) equals a dns.servers address on port 53" % (listener["address"], port)))
    if port == canary["port"] and listener["address"] == canary["host"]:
        out.append(Violation(pid, "V041", "listener (%s, %d) equals the canary endpoint" % (listener["address"], port)))
    # V044: the sidecar supervisor listens on port CONTROL_PORT at the listener
    # address of this profile, whatever that address is. A front bound to the
    # same port would be a second listener on the same address and port in one
    # netns.
    if port == CONTROL_PORT:
        out.append(Violation(pid, "V044", "listener (%s, %d) is on the control port: the sidecar supervisor listens on %s:%d (the control endpoint of this profile), and a front on the same port would be a second listener on the same address and port in the same netns"
                             % (listener["address"], port, listener["address"], CONTROL_PORT)))
    # V043: the sidecar supervisor listens on <listener.address>:CONTROL_PORT of
    # this profile. The dummy driver of the stand answers the canary at its own
    # address and port; the same pair here would be a second listener on the
    # control endpoint in one netns.
    if canary["port"] == CONTROL_PORT and listener_ip is not None and _address(canary["host"]) == listener_ip:
        out.append(Violation(pid, "V043", "canary (%s, %d) is the control endpoint of this profile: the sidecar supervisor listens on %s:%d, and a driver answering the canary at the same address and port (the dummy driver of the stand does) would be a second listener there in the same netns"
                             % (canary["host"], canary["port"], listener["address"], CONTROL_PORT)))

    route_set = set(route_cidrs)
    if split:
        for server in dns["servers"]:
            address = _address(server)
            if address is not None and not any(address in network for network in route_set):
                out.append(Violation(pid, "V072", "dns.servers %s is outside routes.cidrs (split needs the resolver behind the tunnel)" % server))
        canary_ip = _address(canary["host"])
        if canary_ip is None:
            out.append(Violation(pid, "V082", "canary.host %r is not an IPv4 literal (split needs a literal inside routes.cidrs)" % canary["host"]))
        elif not any(canary_ip in network for network in route_set):
            out.append(Violation(pid, "V082", "canary.host %s is outside routes.cidrs" % canary_ip))
    else:
        if _address(canary["host"]) is None and not DOMAIN_RE.match(canary["host"]):
            out.append(Violation(pid, "V081", "canary.host %r is neither an IPv4 literal nor a canonical domain" % canary["host"]))

    hosts = data.get("hosts", {})
    if split:
        for name, text in hosts.items():
            address = _address(text)
            if address is not None and not any(address in network for network in route_set):
                out.append(Violation(pid, "V121", "hosts %s = %s is outside routes.cidrs (split)" % (name, address)))
            if name not in domains["exact"] and not _has_suffix(name, domains["suffix"]):
                out.append(Violation(pid, "V122", "hosts pins %s, which no route of this profile covers" % name))
    endpoint = driver.get("endpoint")
    if endpoint is not None:
        if not DOMAIN_RE.match(endpoint["host"]):
            out.append(Violation(pid, "V120", "driver.endpoint.host %r is not a canonical domain" % endpoint["host"]))
        pinned = hosts.get(endpoint["host"])
        if pinned is not None and pinned != endpoint["addr"]:
            out.append(Violation(pid, "V123", "hosts pins %s to %s but driver.endpoint.addr is %s" % (endpoint["host"], pinned, endpoint["addr"])))

    try:
        cpus = float(limits["cpus"])
        if not 0.1 <= cpus <= 4.0:
            out.append(Violation(pid, "V101", "resources.limits.cpus %s is outside 0.1-4.0" % limits["cpus"]))
    except ValueError:
        out.append(Violation(pid, "V101", "resources.limits.cpus %r is not a number" % limits["cpus"]))
    memory = int(limits["memory"][:-1])
    if not 64 <= memory <= 4096:
        out.append(Violation(pid, "V101", "resources.limits.memory %s is outside 64m-4096m" % limits["memory"]))

    if out:
        return out, None
    http = canary.get("http")
    built = Profile(
        id=profile["id"], source=source, description=profile.get("description", ""),
        consumers=tuple(data["consumers"]), kind=driver["kind"], tun=driver["tun"],
        config=driver.get("config"),
        credentials=types.MappingProxyType(dict(driver.get("credentials", {}))),
        otp=driver.get("otp", False),
        endpoint=None if endpoint is None else Endpoint(endpoint["host"], endpoint["addr"], endpoint["proto"], endpoint["port"]),
        openvpn=None if "openvpn" not in driver else OpenvpnOptions(driver["openvpn"]["dev"], driver["openvpn"].get("legacy", False), driver["openvpn"].get("gateway")),
        proxy_subnet=str(proxy), egress_subnet=str(egress),
        listener_address=str(listener_ip), listener_port=port,
        route_domains_exact=tuple(domains["exact"]), route_domains_suffix=tuple(domains["suffix"]),
        route_cidrs=tuple(str(network) for network in route_cidrs),
        exception_domains_exact=tuple(exc_domains.get("exact", [])),
        exception_domains_suffix=tuple(exc_domains.get("suffix", [])),
        exception_cidrs=tuple(str(network) for network in exc_cidrs),
        dns_servers=tuple(dns["servers"]), tunnel_all_allowed=tunnel_all,
        hosts=types.MappingProxyType(dict(hosts)),
        canary_host=canary["host"], canary_port=canary["port"], canary_name=canary.get("name"),
        canary_http_path=None if http is None else http["path"],
        canary_http_expect=None if http is None else http["expect"],
        connect_timeout=timings["connect_timeout"], canary_interval=timings["canary_interval"],
        canary_timeout=timings["canary_timeout"], canary_retries=timings["canary_retries"],
        cpus=limits["cpus"], memory=limits["memory"], pids=limits["pids"],
    )
    return [], built


# --------------------------------------------------------------------------
# Set-level rules
# --------------------------------------------------------------------------

def _check_set(profiles, direct_prefixes, transit, warnings):
    """V010, V025, V026, V027 (warning), V028, V030 over the valid profiles.
    Pairwise findings are reported once, on the profile that sorts last."""
    out = []
    by_id = {}
    for profile in profiles:
        if profile.id in by_id:
            for other in (by_id[profile.id], profile):
                out.append(Violation(other.id, "V010", "profile.id %s is declared twice (%s and %s)"
                                     % (other.id, os.path.basename(other.source), os.path.basename(profile.source))))
        else:
            by_id[profile.id] = profile

    direct = [transit] + list(direct_prefixes)
    for profile in profiles:
        direct.extend([profile.proxy_network, profile.egress_network])

    for first, second in itertools.combinations(profiles, 2):
        pair = sorted((first, second), key=lambda p: p.id)
        later, earlier = pair[1], pair[0]
        for label, nets_a, nets_b in (("proxy", first.proxy_network, second.proxy_network),
                                      ("egress", first.egress_network, second.egress_network)):
            if nets_a.overlaps(nets_b):
                out.append(Violation(later.id, "V031", "networks.%s.subnet %s intersects %s of %s"
                                     % (label, nets_a, nets_b, earlier.id)))
        if first.proxy_network.overlaps(second.egress_network) or first.egress_network.overlaps(second.proxy_network):
            out.append(Violation(later.id, "V031", "proxy/egress subnets intersect those of %s" % earlier.id))
        domains = _domain_intersects(first.route_domains_exact, first.route_domains_suffix,
                                     second.route_domains_exact, second.route_domains_suffix)
        if domains:
            out.append(Violation(later.id, "V025", "routes: %s (routes of %s)" % (domains, earlier.id)))
        for net_a in first.route_networks:
            for net_b in second.route_networks:
                if net_a.overlaps(net_b):
                    out.append(Violation(later.id, "V025", "routes.cidrs %s intersects %s of %s" % (net_a, net_b, earlier.id)))
        for owner, other in ((first, second), (second, first)):
            for net_e in owner.exception_networks:
                for net_r in other.route_networks:
                    if net_e.overlaps(net_r):
                        out.append(Violation(owner.id, "V026", "exceptions.cidrs %s overlaps route %s of %s"
                                             % (net_e, net_r, other.id)))
            hit = _domain_intersects(other.route_domains_exact, other.route_domains_suffix,
                                     owner.exception_domains_exact, owner.exception_domains_suffix)
            if hit:
                out.append(Violation(owner.id, "V026", "exceptions: %s (routes of %s)" % (hit, other.id)))

    for profile in profiles:
        for label, network in (("proxy", profile.proxy_network), ("egress", profile.egress_network)):
            if network.overlaps(transit):
                out.append(Violation(profile.id, "V031", "networks.%s.subnet %s intersects the transit subnet %s"
                                     % (label, network, transit)))

    # V028: a canonical route must not intersect a direct prefix, except the
    # part the profile's own exceptions.cidrs cover. An exception entry is by
    # definition covered by itself, so exceptions.cidrs are not checked here.
    for profile in profiles:
        for text, network in zip(profile.route_cidrs, profile.route_networks):
            pieces = _uncovered(network, profile.exception_networks)
            for prefix in direct:
                if any(piece.overlaps(prefix) for piece in pieces):
                    out.append(Violation(profile.id, "V028", "routes.cidrs %s intersects direct prefix %s and exceptions.cidrs of this profile do not cover that part"
                                         % (text, prefix)))
        if warnings is not None:
            for description, narrows in _exception_narrowing(profile):
                if not narrows:
                    warnings.append(Violation(profile_id=profile.id, code="V027",
                                              detail="exception %s narrows no route of this profile" % description))
    return out


def _uncovered(network, exceptions):
    """The subnets of ``network`` left after subtracting every exception."""
    pieces = [network]
    for exception in exceptions:
        remaining = []
        for piece in pieces:
            if exception.subnet_of(piece):
                remaining.extend(piece.address_exclude(exception))
            elif not piece.subnet_of(exception):
                remaining.append(piece)
        pieces = remaining
    return pieces

def _exception_narrowing(profile):
    """``[(description, narrows_a_route)]`` for every exception entry."""
    result = []
    for name in profile.exception_domains_exact:
        narrows = name in profile.route_domains_exact or _has_suffix(name, profile.route_domains_suffix)
        result.append((name, narrows))
    for suffix in profile.exception_domains_suffix:
        narrows = (any(name == suffix or name.endswith("." + suffix) for name in profile.route_domains_exact)
                   or any(suffix == other or suffix.endswith("." + other) or other.endswith("." + suffix)
                          for other in profile.route_domains_suffix))
        result.append(("suffix " + suffix, narrows))
    for text, network in zip(profile.exception_cidrs, profile.exception_networks):
        result.append((text, any(network.overlaps(route) for route in profile.route_networks)))
    return result


# --------------------------------------------------------------------------
# Stored files of the operator bundle (V050-V054 credentials, V060-V062 config)
# --------------------------------------------------------------------------

def _check_bundle_file(path, pid, out, missing, empty, mode, unreadable, auth=False):
    """Type, owner, mode, size and (for credentials) line format of one stored
    file. Only counts and modes are examined; the content never enters a
    detail string."""
    if not os.path.lexists(path):
        out.append(Violation(pid, missing, "%s: file is absent" % os.path.basename(path)))
        return
    try:
        info = os.lstat(path)
    except OSError as exc:
        out.append(Violation(pid, unreadable, "%s: lstat failed: %s" % (os.path.basename(path), exc.strerror or exc.errno)))
        return
    if not statmod.S_ISREG(info.st_mode):
        out.append(Violation(pid, unreadable, "%s: not a regular file (symlinks and special files are refused)" % os.path.basename(path)))
        return
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        out.append(Violation(pid, unreadable, "%s: cannot read: %s" % (os.path.basename(path), exc.strerror or exc.errno)))
        return
    if not data:
        out.append(Violation(pid, empty, "%s: file is empty" % os.path.basename(path)))
    if info.st_uid != 0 or info.st_gid != 0 or statmod.S_IMODE(info.st_mode) != 0o600:
        out.append(Violation(pid, mode, "%s: owner uid/gid %d/%d mode %04o (needed: root/root 0600)"
                             % (os.path.basename(path), info.st_uid, info.st_gid, statmod.S_IMODE(info.st_mode))))
    if auth and data and not check_auth_format(data):
        out.append(Violation(pid, "V053", "%s: not exactly two non-empty lines (username, password)" % os.path.basename(path)))


def _check_bundle(profiles, bundle_root):
    out = []
    for profile in profiles:
        driver_dir = os.path.join(bundle_root, profile.id, "driver")
        if profile.config is not None:
            _check_bundle_file(os.path.join(driver_dir, profile.config), profile.id, out,
                               "V060", "V061", "V062", "V062")
        for slot, name in profile.credentials.items():
            _check_bundle_file(os.path.join(driver_dir, name), profile.id, out,
                               "V050", "V051", "V052", "V054", auth=True)
    return out


# --------------------------------------------------------------------------
# Loading a set
# --------------------------------------------------------------------------

def profile_paths_in(directory):
    """The ``*.yaml`` profile files of a directory, sorted by name. Dotfiles
    and subdirectories are ignored; any other non-YAML entry and an empty
    directory are ``ManifestSetupError`` (nothing is skipped silently)."""
    if not os.path.isdir(directory):
        raise ManifestSetupError("profiles directory %s is not a directory" % directory)
    try:
        names = sorted(os.listdir(directory))
    except OSError as exc:
        raise ManifestSetupError("profiles directory %s cannot be listed: %s" % (directory, exc.strerror or exc.errno)) from exc
    paths = []
    for name in names:
        path = os.path.join(directory, name)
        if name.startswith(".") or os.path.isdir(path):
            continue
        if not name.endswith(".yaml"):
            raise ManifestSetupError("profiles directory %s holds a non-YAML entry %r" % (directory, name))
        paths.append(path)
    if not paths:
        raise ManifestSetupError("profiles directory %s holds no *.yaml profile" % directory)
    return paths


def _read_manifest(path, pid):
    """Text of one manifest file; V170 when absent, V004 when unreadable."""
    if not os.path.lexists(path):
        raise ManifestError([Violation(pid, "V170", "manifest %s is absent" % path)])
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise ManifestError([Violation(pid, "V004", "manifest %s cannot be read: %s" % (path, exc.strerror or exc.errno))]) from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError([Violation(pid, "V004", "manifest %s is not UTF-8: %s" % (path, exc.reason))]) from exc


def _parse_prefixes(values, what):
    try:
        return [ipaddress.ip_network(value, strict=True) for value in values]
    except ValueError as exc:
        raise ManifestSetupError("%s: %s" % (what, exc)) from exc


def load_and_validate(paths, *, direct_prefixes=(), bundle_root=None,
                      transit_subnet=DEFAULT_TRANSIT_SUBNET, warnings=None):
    """Validate a set of manifest files and return the profiles sorted by id.

    ``paths`` — manifest files (one per profile; the profile id is the
    ``profile.id`` of the file, not its name). ``direct_prefixes`` — CIDR
    strings of networks reached directly (rule V028: the project default
    network and the node LAN; the transit network and every profile's
    proxy/egress network are always direct prefixes). ``transit_subnet`` —
    the ``VPN_TRANSIT_SUBNET`` value. ``bundle_root`` — the operator store
    (``DEVBOX_HOST_PATH/services/vpn``); when given, the credential and
    driver-config files of every valid profile are checked for presence,
    type, owner, mode, size and format without their content leaving this
    process; when absent the check is skipped and the caller must say so.
    ``warnings`` — a list that receives the V027 records (an exception that
    narrows no route); without a list they are dropped.

    Raises ``ManifestError`` with every violation when the set is rejected,
    ``ManifestSetupError`` when the validator itself cannot run.
    """
    paths = list(paths)
    if not paths:
        raise ManifestSetupError("no manifest paths given")
    transit = _parse_prefixes([transit_subnet], "transit subnet")[0]
    direct = _parse_prefixes(direct_prefixes, "direct prefix")
    schema = load_schema()
    records = []
    profiles = []
    for path in paths:
        pid = os.path.splitext(os.path.basename(path))[0]
        text = _read_manifest(path, pid)
        try:
            data = load_yaml(text, pid)
        except ManifestError as exc:
            records.extend(exc.records)
            continue
        violations = schema_violations(data, pid, schema)
        if violations:
            records.extend(violations)
            continue
        violations, profile = _semantic(data, pid, path)
        records.extend(violations)
        if profile is not None:
            profiles.append(profile)
    profiles.sort(key=lambda p: p.id)
    records.extend(_check_set(profiles, direct, transit, warnings))
    if bundle_root is not None:
        if not os.path.isdir(bundle_root):
            raise ManifestSetupError("bundle root %s is not a directory" % bundle_root)
        records.extend(_check_bundle(profiles, bundle_root))
    if records:
        raise ManifestError(records)
    return profiles


# --------------------------------------------------------------------------
# Descriptors (drift of compose-relevant fields, rule V140)
# --------------------------------------------------------------------------

DESCRIPTOR_FIELDS = ("profile.id", "driver.kind", "driver.tun", "networks", "listener", "resources.limits")


def router_proxy_address(profile):
    """The router's static address in the proxy network of ``profile`` — the
    first host of the subnet (``x.x.x.2``; ``.1`` is the bridge gateway) as
    text. Derived from ``profile.proxy_subnet``, so it belongs to no
    descriptor and no compose key; duck-typed on ``proxy_subnet``."""
    network = ipaddress.ip_network(profile.proxy_subnet)
    if network.prefixlen >= 31:
        # a bridge gateway (.1), the router (.2) and the sidecar (.3) need a subnet of at least four addresses
        raise ValueError("proxy subnet %s of profile %s is too narrow for the router address (at least a /30)" % (profile.proxy_subnet, profile.id))
    address = network.network_address + 2
    if address == network.broadcast_address:
        raise ValueError("proxy subnet %s of profile %s has no first host" % (profile.proxy_subnet, profile.id))
    return str(address)


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha16(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def descriptor(profile):
    """sha256(canonical JSON) of the compose-relevant fields, 16 hex chars.
    The generator embeds it in the compose fragment (G9S_PROFILE_DESCRIPTOR);
    a container recomputes it from the manifest it was given and refuses on a
    difference (V140)."""
    document = {
        "profile": {"id": profile.id},
        "driver": {"kind": profile.kind, "tun": profile.tun},
        "networks": {"proxy": {"subnet": profile.proxy_subnet},
                     "egress": {"subnet": profile.egress_subnet}},
        "listener": {"address": profile.listener_address, "port": profile.listener_port},
        "resources": {"limits": {"cpus": profile.cpus, "memory": profile.memory, "pids": profile.pids}},
    }
    return _sha16(_canonical_json(document))


def set_descriptor(profiles):
    """sha256 over the sorted ``<id>:<descriptor>`` lines of a set (the
    router's G9S_SET_DESCRIPTOR), 16 hex chars; independent of input order."""
    profiles = list(profiles)
    ids = [profile.id for profile in profiles]
    if len(set(ids)) != len(ids):
        raise ValueError("set_descriptor: duplicate profile id in the set")
    return _sha16("\n".join(sorted("%s:%s" % (profile.id, descriptor(profile)) for profile in profiles)))
