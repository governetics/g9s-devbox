"""g9s-devbox VPN profile library (Python 3.9+).

One reader and validator of the profile manifest v1 for the host tools
(deploy/vpn/*.py) and the containers (the same package is copied into every
VPN image). The manifest model, the set validation and the descriptors live in
``manifest``; the YAML and JSON Schema work needs PyYAML and ``jsonschema``
(pinned in deploy/vpn/requirements.txt).

``check_auth_format`` is standard-library only on purpose: the blind transfer
tool on a node imports it without the schema stack. The manifest names are
resolved lazily, so ``import vpnlib`` succeeds even where PyYAML or
``jsonschema`` is not installed; accessing them then raises ``ImportError``
naming the missing module.
"""

__all__ = [
    "ManifestError", "ManifestSetupError", "Profile", "Violation",
    "DEFAULT_TRANSIT_SUBNET", "StrictLoader", "check_auth_format",
    "descriptor", "load_and_validate", "parse_manifest", "set_descriptor",
]

# The format of a stored credential file: exactly two non-empty lines
# (username, password), LF-separated, optional final newline, no CR, NUL or
# other control character, each line at most 255 bytes.
AUTH_MAX_LINE = 255


def check_auth_format(data):
    """True when ``data`` (bytes) is a credential file of the stored format:
    exactly two non-empty lines. Only the line count and the byte classes are
    examined; the caller must not log or print the content either way."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("check_auth_format expects bytes")
    lines = bytes(data).split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if len(lines) != 2:
        return False
    for line in lines:
        if not line or len(line) > AUTH_MAX_LINE:
            return False
        for byte in line:
            if byte < 0x20 or byte == 0x7F:
                return False
    return True


# Names that need the third-party stack; resolved from manifest on first use.
_LAZY = ("ManifestError", "ManifestSetupError", "Profile", "Violation",
         "DEFAULT_TRANSIT_SUBNET", "StrictLoader", "descriptor",
         "load_and_validate", "parse_manifest", "set_descriptor")


def __getattr__(name):
    if name in _LAZY:
        from . import manifest
        return getattr(manifest, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))


def __dir__():
    return sorted(set(globals()) | set(_LAZY))
