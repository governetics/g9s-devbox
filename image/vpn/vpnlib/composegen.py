"""Compose fragments of the VPN deployment variants, from validated profiles.

The compose model (deploy/compose.model.yml) carries seven generated regions
(R1c, R1k, R2, R3n, R3e, R4, R5): the lines between the markers of a region
are written only by deploy/vpn/profiles.py from the validated profile set,
never by hand. This module is the single producer of those lines and the
single reader of the region grammar:

  * ``fragments(profiles)`` — the canonical data of every region;
  * ``render(region, fragment)`` — its text (block style, the style of the
    hand-written model; ``x-g9s-config`` entries keep their one-line flow
    form; every string scalar is double-quoted, so no value can change its
    type on the way through a YAML 1.1 reader);
  * ``regions(profiles)`` — the text of all seven regions, each parsed back
    with PyYAML and compared with its data: a text that does not mean what
    the data says is refused, not emitted;
  * ``split_regions(model_text)`` / ``splice_regions(model_text, regions)``
    — read the regions of a model, replace them (all seven at once or not
    at all).

Profiles are ordered by id, so the output depends on the set only. Compose
duplicates no policy here: a profile's fragment carries only what the
deployment needs — the service and network names, the image key, the listener
address, the resource limits and its own descriptor; every other field of the
manifest is read by the router and the sidecar from the manifest itself.

The definition of a sidecar depends on its own profile only. The router and
every sidecar mount one directory — the manifests of the whole set, read-only
(``services/vpn/manifests`` on the host): each validates the set before it
acts (a sidecar before it starts its driver), so no tunnel comes up on a set
that is not valid as a whole. The set descriptor is the router's alone: a
sidecar that carried it would change whenever a profile is added, and
``compose up`` would recreate every existing sidecar. A profile added to the
set therefore changes only its own sidecar and networks, the router (its
attachments and the set descriptor) and the ``x-g9s-config`` keys. Driver
configs and credentials are mounted to the sidecar of their own profile only.

Environment key names: ``VPN_<ID>_IMAGE`` is the upper-cased profile id with
``-`` written as ``_`` (an environment name holds no dash; the mapping cannot
merge two ids, because ``_`` is not allowed in an id).
"""

import re
from collections import namedtuple

import yaml

from . import manifest

__all__ = [
    "REGION_ORDER", "CONFIG_REGIONS", "ComposeGenError", "Region",
    "service_name", "proxy_network", "egress_network", "image_key",
    "manifest_file_key", "required_substitution",
    "sidecar_service", "sidecar_volumes", "manifests_bind", "network_definitions",
    "host_path_consumers", "image_keys", "manifest_files",
    "fragments", "render", "regions", "split_regions", "splice_regions",
    "require_all", "begin_marker", "end_marker",
]

# The regions of the model, in the order ``--print`` shows them. R3v (one
# bind per manifest of the router) no longer exists: the manifests are one
# directory, mounted by a hand-written bind of the model.
REGION_ORDER = ("R1c", "R1k", "R2", "R3n", "R3e", "R4", "R5")
# The regions that hold ``x-g9s-config`` entries (one flow mapping per line).
CONFIG_REGIONS = ("R1c", "R1k", "R2")

HOST_PATH_KEY = "DEVBOX_HOST_PATH"
BASE_HOST_PATH_CONSUMERS = ("devbox", "sftpgo", "samba")
ROUTER = "router"
ROUTE_INIT = "route-init"
# The manifests of the set live in one host directory, apart from the driver
# configs and credentials; the router and every sidecar mount it read-only.
HOST_MANIFESTS_DIR = "services/vpn/manifests"
MANIFESTS_DIR = "/etc/g9s/vpn/profiles"
DRIVER_DIR = "/run/g9s-vpn/driver"
WORK_TMPFS = "/run/g9s-vpn/work:mode=0700,size=16m,uid=0,gid=0"

BEGIN_FORMAT = "# g9s-generated-begin: %s"
END_FORMAT = "# g9s-generated-end: %s"
REGION_ID = r"R[0-9][a-z]?"
BEGIN_RE = re.compile(r"^( *)# g9s-generated-begin: (%s)$" % REGION_ID)
END_RE = re.compile(r"^( *)# g9s-generated-end: (%s)$" % REGION_ID)

# name: region id; indent: the indentation of its markers; lines: the content
# lines without that indentation; begin / end: 1-based marker line numbers.
Region = namedtuple("Region", "name indent lines begin end")


class ComposeGenError(Exception):
    """A profile value that cannot become a compose fragment, or a model
    whose generated regions are missing, malformed or unknown."""


# --------------------------------------------------------------------------
# Names
# --------------------------------------------------------------------------

def service_name(profile):
    """``vpn-<id>``."""
    return "vpn-" + profile.id


def proxy_network(profile):
    """``proxy-<id>``: internal, router + the sidecar of the profile."""
    return "proxy-" + profile.id


def egress_network(profile):
    """``egress-<id>``: non-internal, the sidecar of the profile only."""
    return "egress-" + profile.id


def image_key(profile):
    """``VPN_<ID>_IMAGE``: the compose key of the sidecar image."""
    return "VPN_%s_IMAGE" % profile.id.upper().replace("-", "_")


def manifest_file_key(profile):
    """``vpn-manifest-<id>``: the ``x-g9s-config.files`` key of the panel
    delivery (the panel mounts it at /etc/g9s/files/<key>)."""
    return "vpn-manifest-" + profile.id


def required_substitution(key):
    """``${KEY:?KEY is not set}`` — the required form of a declared key."""
    return "${%s:?%s is not set}" % (key, key)


# --------------------------------------------------------------------------
# Fragments (canonical data)
# --------------------------------------------------------------------------

def _bind(source, target, read_only):
    """A long-syntax bind that never creates its source on the host."""
    entry = {"type": "bind", "source": source, "target": target}
    if read_only:
        entry["read_only"] = True
    entry["bind"] = {"create_host_path": False}
    return entry


def manifests_bind():
    """The one read-only bind of the manifest directory of the set — the
    same mount in the router and in every sidecar (the model carries it
    for the router by hand; it does not depend on the set)."""
    return _bind("%s/%s" % (required_substitution(HOST_PATH_KEY), HOST_MANIFESTS_DIR),
                 MANIFESTS_DIR, True)


def sidecar_volumes(profile):
    """The mounts of one sidecar: the manifest directory of the set read-only
    (its supervisor validates the whole set before it starts the driver) and
    the driver directory — configs and credentials — of its own profile only.
    Neither depends on the rest of the set."""
    return [manifests_bind(),
            _bind("%s/services/vpn/%s/driver" % (required_substitution(HOST_PATH_KEY), profile.id),
                  DRIVER_DIR, True)]


def sidecar_service(profile):
    """The ``vpn-<id>`` service: driver + front + kill-switch live in the
    image; the fragment mounts the manifest directory and its own driver
    directory, pins the listener address and carries the limits and the
    profile descriptor. Nothing in it names the rest of the set."""
    pid = profile.id
    return {
        "image": required_substitution(image_key(profile)),
        "labels": {"g9s.devbox.role": "sidecar", "g9s.devbox.profile": pid},
        "cap_drop": ["ALL"],
        "cap_add": ["NET_ADMIN"],
        "devices": ["/dev/net/tun"],
        "security_opt": ["no-new-privileges:true"],
        # The TTY stays open for a profile with a one-time password.
        "stdin_open": True,
        "tty": True,
        "restart": "unless-stopped",
        "stop_grace_period": "10s",
        "networks": {
            proxy_network(profile): {"ipv4_address": profile.listener_address},
            egress_network(profile): {},
        },
        "tmpfs": [WORK_TMPFS],
        "volumes": sidecar_volumes(profile),
        # No G9S_SET_DESCRIPTOR here: it would tie this sidecar to the rest
        # of the set and recreate it whenever a profile is added.
        "environment": {
            "G9S_PROFILE": pid,
            "G9S_FRONT_PORT": str(profile.listener_port),
            "G9S_PROFILE_DESCRIPTOR": manifest.descriptor(profile),
        },
        "healthcheck": {
            "test": ["CMD", "/usr/local/bin/vpn-healthcheck"],
            "interval": "30s", "timeout": "10s", "retries": 3, "start_period": "60s",
        },
        "deploy": {"resources": {"limits": {
            "cpus": profile.cpus, "memory": profile.memory, "pids": profile.pids}}},
        "logging": {"driver": "json-file",
                    "options": {"max-size": "10m", "max-file": "3"}},
    }


def network_definitions(profiles):
    """R5: ``proxy-<id>`` (internal) and ``egress-<id>`` of every profile,
    each with its explicit subnet; the transit network is hand-written."""
    networks = {}
    for profile in _sorted(profiles):
        networks[proxy_network(profile)] = {
            "internal": True, "ipam": {"config": [{"subnet": profile.proxy_subnet}]}}
        networks[egress_network(profile)] = {
            "ipam": {"config": [{"subnet": profile.egress_subnet}]}}
    return networks


def host_path_consumers(profiles):
    """R1c: the consumers of ``DEVBOX_HOST_PATH`` in the VPN variants."""
    return (list(BASE_HOST_PATH_CONSUMERS) + [ROUTER, ROUTE_INIT]
            + [service_name(profile) for profile in _sorted(profiles)])


def image_keys(profiles):
    """R1k: ``VPN_<ID>_IMAGE`` for every profile, consumed by its sidecar."""
    return {image_key(profile): {"consumers": [service_name(profile)]}
            for profile in _sorted(profiles)}


def manifest_files(profiles):
    """R2: the panel delivery keys of the manifests, each delivered to the
    router and to every sidecar (each supervisor validates the whole set)."""
    ordered = _sorted(profiles)
    consumers = [ROUTER] + [service_name(profile) for profile in ordered]
    return {manifest_file_key(profile): {"consumers": list(consumers)} for profile in ordered}


def fragments(profiles):
    """The canonical data of every region: ``{region id: dict | list}``. The
    profiles are sorted by id here, so the data depends on the set only."""
    ordered = _sorted(profiles)
    return {
        "R1c": {HOST_PATH_KEY: {"consumers": host_path_consumers(ordered)}},
        "R1k": image_keys(ordered),
        "R2": manifest_files(ordered),
        "R3n": {proxy_network(profile): {} for profile in ordered},
        "R3e": {"G9S_SET_DESCRIPTOR": manifest.set_descriptor(ordered)},
        "R4": {service_name(profile): sidecar_service(profile) for profile in ordered},
        "R5": network_definitions(ordered),
    }


def _checked(profiles):
    """The profiles as a list: ``manifest.Profile`` objects with valid,
    distinct ids and at least one of them."""
    ordered = list(profiles)
    if not ordered:
        raise ComposeGenError("no profile: the active set is empty")
    ids = []
    for profile in ordered:
        if not isinstance(profile, manifest.Profile):
            raise TypeError("a compose fragment needs manifest.Profile objects, got %s"
                            % type(profile).__name__)
        if not manifest.ID_RE.match(profile.id):
            raise ComposeGenError("profile id %r is not a valid id" % profile.id)
        ids.append(profile.id)
    if len(set(ids)) != len(ids):
        raise ComposeGenError("profile id named twice in the set: %s"
                             % sorted({pid for pid in ids if ids.count(pid) > 1}))
    return ordered


def _sorted(profiles):
    return sorted(_checked(profiles), key=lambda profile: profile.id)


# --------------------------------------------------------------------------
# Text: a fixed-shape block-style emitter over validated scalars
# --------------------------------------------------------------------------

_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
# Printable ASCII only: nothing that a YAML reader could read as markup.
_PLAIN_RE = re.compile(r"^[\x20-\x7e]+$")


def _scalar(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        if '"' in value or "\\" in value or not _PLAIN_RE.match(value) or value != value.strip():
            raise ComposeGenError("cannot write %r as a compose scalar" % (value,))
        return '"' + value + '"'
    raise ComposeGenError("unsupported compose value type %s" % type(value).__name__)


def _key(key):
    if not isinstance(key, str) or not _KEY_RE.match(key):
        raise ComposeGenError("cannot write %r as a compose key" % (key,))
    return key


def _inline(value):
    """The text of a scalar or of an empty collection, else None."""
    if isinstance(value, dict):
        return "{}" if not value else None
    if isinstance(value, list):
        return "[]" if not value else None
    return _scalar(value)


def _emit_node(head, value, indent, out):
    """``head`` is the indented key (or the bare indentation of a list
    item); a collection continues on the following lines at ``indent + 2``."""
    inline = _inline(value)
    if inline is not None:
        out.append(head + ": " + inline + "\n")
        return
    out.append(head + ":\n")
    if isinstance(value, dict):
        _emit_mapping(value, indent + 2, out)
    else:
        _emit_sequence(value, indent + 2, out)


def _emit_mapping(mapping, indent, out):
    pad = " " * indent
    for key, value in mapping.items():
        _emit_node(pad + _key(key), value, indent, out)


def _emit_sequence(items, indent, out):
    """``- `` lines: an item is written like a child at ``indent + 2`` and
    its first line opens with ``- `` instead of two spaces."""
    pad = " " * indent
    for item in items:
        inline = _inline(item)
        if inline is not None:
            out.append(pad + "- " + inline + "\n")
        elif isinstance(item, dict):
            keys = list(item)
            _emit_node(pad + "- " + _key(keys[0]), item[keys[0]], indent + 2, out)
            for key in keys[1:]:
                _emit_node(" " * (indent + 2) + _key(key), item[key], indent + 2, out)
        else:
            lines = []
            _emit_sequence(item, indent + 2, lines)
            out.append(pad + "- " + lines[0][indent + 2:])
            out.extend(lines[1:])


def _config_entry(key, spec):
    """One ``x-g9s-config`` entry in the one-line flow form of the model."""
    if set(spec) != {"consumers"} or not spec["consumers"]:
        raise ComposeGenError("x-g9s-config key %r must have consumers and nothing else" % key)
    return "%s: {consumers: [%s]}\n" % (
        _key(key), ", ".join(_key(name) for name in spec["consumers"]))


# --------------------------------------------------------------------------
# Regions
# --------------------------------------------------------------------------

def begin_marker(name):
    return BEGIN_FORMAT % name


def end_marker(name):
    return END_FORMAT % name


def render(region, fragment):
    """The text of one region at column 0: ``\\n``-terminated lines, no
    markers, no blank line."""
    out = []
    if region in CONFIG_REGIONS:
        for key, spec in fragment.items():
            out.append(_config_entry(key, spec))
    elif isinstance(fragment, dict):
        _emit_mapping(fragment, 0, out)
    else:
        _emit_sequence(fragment, 0, out)
    text = "".join(out)
    if not text.strip():
        raise ComposeGenError("region %s would be empty" % region)
    return text


def regions(profiles):
    """``{region id: text}`` for the whole set, each text parsed back with
    PyYAML and compared with its data first."""
    data = fragments(profiles)
    text = {}
    for region in REGION_ORDER:
        rendered = render(region, data[region])
        if yaml.safe_load(rendered) != data[region]:
            raise ComposeGenError("region %s does not parse back to its data" % region)
        text[region] = rendered
    return text


def _marker_like(line):
    return line.lstrip(" \t").startswith("# g9s-generated-")


def split_regions(model_text):
    """``{region id: Region}`` — every region of the model with its
    indentation and its content lines (markers excluded, indentation
    removed). Anything that looks like a marker and is not one, a marker of
    another region or indentation inside an open one, a blank or a foreign
    line inside a region, an open region at the end: ComposeGenError."""
    lines = model_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # the terminator of the last line, not a line of its own
    found = {}
    open_name = open_indent = open_begin = None
    content = []
    for number, line in enumerate(lines, 1):
        if open_name is None:
            if not _marker_like(line):
                continue
            match = BEGIN_RE.match(line)
            if match is None:
                if END_RE.match(line) is not None:
                    raise ComposeGenError("line %d: end marker %r without an open region"
                                          % (number, line.strip()))
                raise ComposeGenError("line %d: malformed region marker %r"
                                      % (number, line.strip()))
            open_name, open_indent, open_begin = match.group(2), match.group(1), number
            if open_name in found:
                raise ComposeGenError("line %d: region %s appears twice (first at line %d)"
                                      % (number, open_name, found[open_name].begin))
            content = []
            continue
        match = END_RE.match(line)
        if match is not None:
            if match.group(2) != open_name or match.group(1) != open_indent:
                raise ComposeGenError(
                    "line %d: region %s (opened at line %d) is closed by a marker of "
                    "another region or another indentation" % (number, open_name, open_begin))
            found[open_name] = Region(open_name, open_indent, content, open_begin, number)
            open_name = None
            continue
        if _marker_like(line) or "g9s-generated-" in line:
            raise ComposeGenError("line %d: marker inside region %s" % (number, open_name))
        width = len(open_indent)
        if line == "":
            raise ComposeGenError("line %d: blank line inside region %s" % (number, open_name))
        if not line.startswith(open_indent) or len(line) <= width or line != line.rstrip():
            raise ComposeGenError(
                "line %d: content of region %s is not indented like its markers: %r"
                % (number, open_name, line))
        content.append(line[width:])
    if open_name is not None:
        raise ComposeGenError("line %d: region %s is never closed" % (open_begin, open_name))
    return found


def require_all(found):
    """Every region of ``REGION_ORDER`` present, no other: else ComposeGenError."""
    missing = [name for name in REGION_ORDER if name not in found]
    if missing:
        raise ComposeGenError("the model has no region %s (expected the regions %s)"
                              % (", ".join(missing), ", ".join(REGION_ORDER)))
    unknown = sorted(name for name in found if name not in REGION_ORDER)
    if unknown:
        raise ComposeGenError("the model carries region %s, which the generator does not write"
                              % ", ".join(unknown))


def splice_regions(model_text, regions_text):
    """``model_text`` with the content of every region replaced by
    ``regions_text[region]`` (column-0 lines from ``regions``); the markers
    are rewritten canonically at the indentation they had. All seven regions
    are replaced or none: the text is returned, never written."""
    found = split_regions(model_text)
    require_all(found)
    for name in REGION_ORDER:
        if name not in regions_text:
            raise ComposeGenError("no generated text for region %s" % name)
    lines = model_text.split("\n")
    for name in sorted(found, key=lambda item: found[item].begin, reverse=True):
        region = found[name]
        content = regions_text[name].splitlines()
        if not content or content[0][0] in " \t" or any(not line for line in content):
            raise ComposeGenError("region %s: generated lines must be non-empty and "
                                  "start at column 0" % name)
        lines[region.begin - 1:region.end] = (
            [region.indent + begin_marker(name)]
            + [region.indent + line for line in content]
            + [region.indent + end_marker(name)])
    return "\n".join(lines)

