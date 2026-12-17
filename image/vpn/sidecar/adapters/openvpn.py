"""OpenVPN adapter: derived config (cert/auth directives only) and the CLI.

Mechanism of the working wrapper, values never copied: the original profile
file is not touched; a derived copy replaces the obsolete ``ns-cert-type``
directive with ``remote-cert-tls`` and points ``auth-user-pass`` at the
mounted credential file; the legacy flag set is added on the command line.

RB-5: ``--route-nopull`` drops pushed routes/DNS, ``--route-noexec`` stops
OpenVPN from installing any route at all — pushed, local ``route`` lines and
``redirect-gateway`` alike (``do_route`` skips ``add_routes`` when the option
is set). The supervisor installs the manifest's routes after ``connect``.

Directives that would run a program or script of the original profile are
refused (``AdapterError``) instead of being edited: a foreign ``up`` script
could still issue ``ip route`` and would see the environment of the driver.

The gateway of a tap segment comes from the hook event (the driver's
``route_vpn_gateway``), but under ``--route-noexec`` the driver never exports
it to the ``up`` scenario — so the manifest names the gateway explicitly
(``driver.openvpn.gateway``); the event value, when present, still wins.
"""

import os
import re

from adapters import AdapterError

LEGACY_FLAGS = [
    "--providers", "legacy", "default",
    "--data-ciphers", "BF-CBC:AES-256-GCM:AES-128-GCM",
    "--data-ciphers-fallback", "BF-CBC",
    "--allow-compression", "yes",
    "--auth-nocache",
    "--tls-cipher", "DEFAULT:@SECLEVEL=0",
    "--tls-version-min", "1.0",
    "--verb", "3",
]

# A directive of the original profile that executes something, or changes how
# hooks run: not adapted, refused.
FORBIDDEN = ("up", "down", "route-up", "route-pre-down", "script-security",
             "plugin", "learn-address", "ipchange")

_NS_CERT_RE = re.compile(r"^(\s*)ns-cert-type\s+server\s*$")
_AUTH_RE = re.compile(r"^(\s*)auth-user-pass\b.*$")
_DIRECTIVE_RE = re.compile(r"^\s*(--)?([A-Za-z0-9-]+)")
# File directives of the profile that must resolve from the directory of the
# original profile (``--cd``); a missing one is refused before the start.
FILE_DIRECTIVES = ("ca", "cert", "key", "pkcs12", "crl-verify", "tls-auth", "tls-crypt",
                   "tls-crypt-v2", "dh", "secret")
_FILE_RE = re.compile(r"^\s*(--)?(%s)\s+(\S+)" % "|".join(FILE_DIRECTIVES))


def unresolved_files(text, root):
    """Relative file directives of ``text`` (the derived config) that do not
    exist under ``root`` — the resolution root the driver gets with ``--cd``.
    Absolute paths are checked as they are."""
    missing = []
    for line in text.splitlines():
        match = _FILE_RE.match(line)
        if not match:
            continue
        name = match.group(3)
        if not os.path.isabs(name):
            name = os.path.join(root, name)
        if not os.path.isfile(name):
            missing.append(match.group(3))
    return missing


def adapt_config(text, auth_path, header):
    """The derived configuration text; ``AdapterError`` on a forbidden
    directive. Only the two cert/auth directives are rewritten."""
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        match = _DIRECTIVE_RE.match(line)
        if match and match.group(2).lower() in FORBIDDEN:
            raise AdapterError("config directive not allowed at line %d: %s" % (number, match.group(2)))
        new = _NS_CERT_RE.sub(lambda m: m.group(1) + "remote-cert-tls server", line)
        new = _AUTH_RE.sub(lambda m: m.group(1) + "auth-user-pass " + auth_path, new)
        out.append(new)
    body = "\n".join(out)
    return header + body + ("" if body.endswith("\n") else "\n")


class Adapter:
    kind = "openvpn"

    def tun(self, profile):
        return profile.tun

    def prepare(self, profile, paths):
        source = os.path.join(paths["driver_dir"], profile.config)
        with open(source, "r", encoding="utf-8") as handle:
            text = handle.read()
        auth_name = profile.credentials["auth"]
        auth_path = os.path.join(paths["driver_dir"], auth_name)
        target = os.path.join(paths["work"], profile.id + ".conf")
        header = "# derived by the sidecar from %s; never hand-edited\n" % profile.config
        derived = adapt_config(text, auth_path, header)
        missing = unresolved_files(derived, paths["driver_dir"])
        if missing:
            raise AdapterError("profile files not found in %s: %s" % (paths["driver_dir"], ", ".join(missing)))
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(derived)
        return {"config": target, "auth": auth_path}

    def argv(self, profile, paths):
        config = os.path.join(paths["work"], profile.id + ".conf")
        # --cd before --config: the derived file lives in the work directory,
        # while relative ca/cert/key (and every other file of the profile)
        # resolve from the directory of the original profile, where the bundle
        # mounted them (the option changes directory before any file is read).
        argv = ["openvpn", "--cd", paths["driver_dir"], "--config", config,
                "--route-nopull", "--route-noexec",
                "--script-security", "2", "--up", paths["hook"], "--down", paths["hook"]]
        if profile.openvpn is not None and profile.openvpn.legacy:
            argv += LEGACY_FLAGS
        return argv

    def env(self, profile):
        return {}

    def gateway_from_event(self, event, profile=None):
        """The tap-segment gateway: the driver's ``route_vpn_gateway`` from the
        hook event when the driver passed it, otherwise the manifest's
        ``driver.openvpn.gateway`` (``--route-noexec`` keeps the event without
        it); ``None`` when neither names one."""
        gateway = (event.get("ip") or {}).get("gateway") or ""
        if gateway:
            return gateway
        if profile is not None and profile.openvpn is not None and profile.openvpn.gateway:
            return profile.openvpn.gateway
        return None

    def link_setup(self, profile, event):
        # OpenVPN configures its device itself (address, MTU, link state).
        return []
