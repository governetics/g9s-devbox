#!/usr/bin/env python3
"""Write, check or print the generated regions of deploy/compose.model.yml.

Python 3.9+ with PyYAML and jsonschema (deploy/vpn/requirements.txt). The
library is image/vpn/vpnlib, imported by path relative to this file.

    profiles.py [--profiles-dir DIR] [--transit-subnet CIDR] [--direct-prefix CIDR]...
               [--model FILE] (--write | --check | --print)

The regions R1c, R1p, R1k, R2, R3n, R3e, R4, R4p and R5 of the compose model
(the lines between ``# g9s-generated-begin: <R>`` and ``# g9s-generated-end:
<R>``) are derived from the active profile set and written by nothing else:
R1c and R4 are the local delivery (with-vpn), R1p, R2 and R4p the panel
delivery (with-vpn-panel), the rest shared. The set is validated first with
the rules of validate.py (vpnlib.manifest.load_and_validate); an invalid set
is rejected here too and never "repaired" into a compose file.

  --write   replace the content of all nine regions in the model — all of
            them or none, atomically; prints ``written <R> <id>...`` for the
            regions that changed and ``unchanged ...`` for the others
  --check   compare the regions of the model with the regenerated ones;
            ``OK <R>`` per region, ``DIFFERS <R>`` on stderr and exit 1 on
            drift (run it before every `up` and in CI)
  --print   the regenerated regions to stdout, for review; reads no model

After --write, ``python3 deploy/render.py with-vpn --write`` and
``python3 deploy/render.py with-vpn-panel --write`` materialize the two VPN
compose files. Nothing outside the regions of the model is ever written.

Exit codes: 0 — done as asked; 1 — drift (--check); 2 — startup error: no
action given, the library is missing, the set is invalid or empty, the model
cannot be read or its regions are missing, malformed or unknown.
"""

import argparse
import os
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO_ROOT, "image", "vpn"))
sys.dont_write_bytecode = True

try:
    from vpnlib import composegen, manifest
except ImportError as exc:  # PyYAML or jsonschema is not installed
    sys.stderr.write("profiles.py: startup error: %s (install deploy/vpn/requirements.txt)\n" % exc)
    sys.exit(2)

DEFAULT_PROFILES_DIR = os.path.join(REPO_ROOT, "deploy", "vpn", "profiles")
DEFAULT_MODEL = os.path.join(REPO_ROOT, "deploy", "compose.model.yml")
RENDER_NEXT = ("next: python3 deploy/render.py with-vpn --write && "
               "python3 deploy/render.py with-vpn-panel --write")


class SetupError(Exception):
    """The run cannot start or must not produce anything: named reason."""


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Write, check or print the generated regions of deploy/compose.model.yml "
                    "from the active VPN profile set.")
    parser.add_argument("--profiles-dir", default=DEFAULT_PROFILES_DIR,
                        help="directory of *.yaml profiles (default: deploy/vpn/profiles of the repository)")
    parser.add_argument("--transit-subnet", default=manifest.DEFAULT_TRANSIT_SUBNET, metavar="CIDR",
                        help="the VPN_TRANSIT_SUBNET value (default: %(default)s)")
    parser.add_argument("--direct-prefix", action="append", default=[], metavar="CIDR",
                        help="a network reached directly (project default network, node LAN); repeatable")
    parser.add_argument("--model", default=DEFAULT_MODEL, metavar="FILE",
                        help="the compose model to read and write (default: %(default)s)")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true",
                        help="replace the content of every generated region in the model")
    action.add_argument("--check", action="store_true",
                        help="compare the regions of the model with the regenerated ones; exit 1 on drift")
    action.add_argument("--print", action="store_true",
                        help="print the regenerated regions; read no model")
    return parser.parse_args(argv)


def load_profiles(args):
    paths = manifest.profile_paths_in(args.profiles_dir)
    try:
        return manifest.load_and_validate(paths, direct_prefixes=args.direct_prefix,
                                          transit_subnet=args.transit_subnet)
    except manifest.ManifestError as exc:
        raise SetupError("the profile set is rejected (%d violation(s)); nothing is generated:\n  %s"
                         % (len(exc.records), "\n  ".join(str(exc).splitlines())))


def read_model(path):
    try:
        with open(path, "r", encoding="utf-8", newline="") as handle:
            return handle.read()
    except OSError as exc:
        raise SetupError("cannot read the model %s: %s" % (path, exc)) from exc
    except UnicodeDecodeError as exc:
        raise SetupError("the model %s is not UTF-8: %s" % (path, exc.reason)) from exc


def write_model(path, text):
    """Atomically replace the model with ``text`` (UTF-8, the line endings it
    carries), only when the bytes differ."""
    data = text.encode("utf-8")
    try:
        with open(path, "rb") as handle:
            if handle.read() == data:
                return False
    except OSError as exc:
        raise SetupError("cannot read the model %s: %s" % (path, exc)) from exc
    temp_path = None
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".compose-model.", dir=os.path.dirname(os.path.abspath(path)))
        os.chmod(temp_path, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        temp_path = None
    except OSError as exc:
        raise SetupError("cannot write the model %s: %s" % (path, exc)) from exc
    finally:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass
    return True


def print_regions(generated):
    for name in composegen.REGION_ORDER:
        print(composegen.begin_marker(name))
        sys.stdout.write(generated[name])
        print(composegen.end_marker(name))


def main(argv=None):
    args = parse_args(argv)
    try:
        profiles = load_profiles(args)
        try:
            generated = composegen.regions(profiles)
        except (composegen.ComposeGenError, ValueError) as exc:
            raise SetupError("the profile set cannot become compose fragments: %s" % exc)
    except (SetupError, manifest.ManifestSetupError) as exc:
        sys.stderr.write("profiles.py: startup error: %s\n" % exc)
        return 2
    ids = " ".join(profile.id for profile in profiles)

    if args.print:
        print_regions(generated)
        return 0

    try:
        model_text = read_model(args.model)
        found = composegen.split_regions(model_text)
        composegen.require_all(found)
    except (SetupError, composegen.ComposeGenError) as exc:
        sys.stderr.write("profiles.py: startup error: %s\n" % exc)
        return 2

    changed = [name for name in composegen.REGION_ORDER
               if found[name].lines != generated[name].splitlines()]

    if args.check:
        for name in composegen.REGION_ORDER:
            if name in changed:
                print("DIFFERS %s" % name, file=sys.stderr)
            else:
                print("OK %s" % name)
        return 1 if changed else 0

    try:
        new_text = composegen.splice_regions(model_text, generated)
        if write_model(args.model, new_text):
            print("model %s: %d region(s) written" % (args.model, len(changed)))
    except (SetupError, composegen.ComposeGenError) as exc:
        sys.stderr.write("profiles.py: startup error: %s\n" % exc)
        return 2
    for name in composegen.REGION_ORDER:
        print("%s %s %s" % ("written" if name in changed else "unchanged", name, ids))
    if changed:
        print(RENDER_NEXT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
