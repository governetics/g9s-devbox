#!/usr/bin/env python3
"""Validate a set of VPN profile manifests (form version 1).

Python 3.9+ with PyYAML and jsonschema (deploy/vpn/requirements.txt). The
library is image/vpn/vpnlib, imported by path relative to this file.

    validate.py [--profiles-dir DIR] [--direct-prefix CIDR]...
               [--transit-subnet CIDR] [--bundle-root DIR] [--print-descriptors]

Every violation is reported as one line ``<id>: <code> <detail>``; the set is
rejected as a whole. Output on stdout: violations first, then ``WARN`` lines
(V027: an exception that narrows no route — a warning, not a rejection), then
the bundle line, then ``OK`` and the descriptors. Startup problems (a
directory that cannot be opened, a bad CIDR, a missing schema or library) go
to stderr.

Exit codes: 0 — valid; 1 — at least one violation; 2 — startup error.
Without ``--bundle-root`` the stored credential and driver-config files are
not examined; the run says so in its own line, never silently.
"""

import argparse
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO_ROOT, "image", "vpn"))
sys.dont_write_bytecode = True

try:
    import vpnlib
    from vpnlib import manifest
except ImportError as exc:  # PyYAML or jsonschema is not installed
    sys.stderr.write("validate.py: startup error: %s (install deploy/vpn/requirements.txt)\n" % exc)
    sys.exit(2)

DEFAULT_PROFILES_DIR = os.path.join(REPO_ROOT, "deploy", "vpn", "profiles")


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Validate VPN profile manifests (form v1).")
    parser.add_argument("--profiles-dir", default=DEFAULT_PROFILES_DIR,
                        help="directory of *.yaml profiles (default: deploy/vpn/profiles of the repository)")
    parser.add_argument("--direct-prefix", action="append", default=[], metavar="CIDR",
                        help="a network reached directly (project default network, node LAN); repeatable")
    parser.add_argument("--transit-subnet", default=manifest.DEFAULT_TRANSIT_SUBNET, metavar="CIDR",
                        help="the VPN_TRANSIT_SUBNET value (default: %(default)s)")
    parser.add_argument("--bundle-root", metavar="DIR",
                        help="DEVBOX_HOST_PATH/services/vpn: also check the stored credential and config files")
    parser.add_argument("--print-descriptors", action="store_true",
                        help="print the profile descriptors and the set descriptor")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        paths = manifest.profile_paths_in(args.profiles_dir)
    except manifest.ManifestSetupError as exc:
        sys.stderr.write("validate.py: startup error: %s\n" % exc.message)
        return 2
    warnings = []
    try:
        profiles = manifest.load_and_validate(
            paths, direct_prefixes=args.direct_prefix, bundle_root=args.bundle_root,
            transit_subnet=args.transit_subnet, warnings=warnings)
    except manifest.ManifestSetupError as exc:
        sys.stderr.write("validate.py: startup error: %s\n" % exc.message)
        return 2
    except manifest.ManifestError as exc:
        for record in exc.records:
            print("%s: %s %s" % record)
        print("REJECTED %d profile(s), %d violation(s)" % (len(paths), len(exc.records)))
        return 1
    for record in warnings:
        print("WARN %s: %s %s" % record)
    if args.bundle_root:
        print("bundle: checked credential and driver-config files of %d profile(s) under %s (content not read into any output)"
              % (len(profiles), args.bundle_root))
    else:
        print("bundle: NOT CHECKED (no --bundle-root; credential and driver-config files were not examined)")
    print("OK %d profile(s): %s" % (len(profiles), " ".join(profile.id for profile in profiles)))
    if args.print_descriptors:
        for profile in profiles:
            print("descriptor %s %s" % (profile.id, vpnlib.descriptor(profile)))
        print("set-descriptor %s" % vpnlib.set_descriptor(profiles))
    return 0


if __name__ == "__main__":
    sys.exit(main())
