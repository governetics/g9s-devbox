#!/usr/bin/env python3
"""Blind transfer of the bundle files (profile manifests, driver configs,
credential files) from the operator workstation to the node.

    bundle.py push --node <ssh-alias> --repo-on-node <path> --host-path <dir>
                  --profile <id> --slot manifest|driver-config|auth
                  --source <path> [--name <file>] [--rotate]
    bundle.py receive --host-path <dir> --profile <id> --slot ...
                  [--name <file>] [--rotate] [--dest-root DIR]      (node, root)

push reads the source as bytes, hashes them and hands the bytes to the
standard input of ``ssh <alias> sudo -n python3 -I <repo>/deploy/vpn/bundle.py
receive ...`` as the frame ``sha256\\n<length>\\n<bytes>``. receive verifies
the destination directory (the strict bundle layout of host-prep --with-vpn;
nothing is created), writes a temporary file in the slot directory (0600,
fsync), verifies the hash of what reached the disk and renames the file into
place. The value never becomes text: only the result line and the exit code
are printed, never the hash and never the content.

Layout below DEVBOX_HOST_PATH/services/vpn (prepared by host-prep --with-vpn;
receive never creates anything): the manifests of the set live together in
``manifests/<id>.yaml`` (one bind mount for every consumer, so adding a
profile recreates no existing sidecar); the driver config and the credentials
live in ``<id>/driver/`` and are mounted to their own sidecar only.

Verdicts (exactly one line on stdout; push relays it):
  MATCH          written (exit 0)
  ROTATED        replaced an existing different file, --rotate (exit 0)
  UNCHANGED      the destination already holds these bytes (exit 0)
  MISMATCH       the frame hash does not match the bytes (exit 2)
  FORMAT         the bytes are not of the slot's format (exit 3)
  REFUSE exists  the destination holds other bytes and --rotate is absent (exit 4)
  ERROR <why>    layout, frame, destination, transport (exit 1)

``--dest-root DIR`` is a test seam: the bundle tree is taken below DIR instead
of / and the root/owner checks are skipped. It is named "tests only" here on
purpose; on a node it is not used.
"""

import argparse
import hashlib
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO_ROOT, "image", "vpn"))
sys.dont_write_bytecode = True

try:
    import vpnlib
except ImportError as exc:  # the library is standard-library only; this is a broken checkout
    sys.stderr.write("bundle.py: startup error: cannot import vpnlib (%s)\n" % exc)
    sys.exit(1)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_MISMATCH = 2
EXIT_FORMAT = 3
EXIT_REFUSE = 4
VERDICT_EXIT = {"MATCH": EXIT_OK, "ROTATED": EXIT_OK, "UNCHANGED": EXIT_OK,
                "MISMATCH": EXIT_MISMATCH, "FORMAT": EXIT_FORMAT,
                "REFUSE exists": EXIT_REFUSE}
VERDICT_RE = re.compile(r"^(MATCH|MISMATCH|FORMAT|ROTATED|UNCHANGED|REFUSE exists"
                        r"|ERROR\b.*)$")

SLOTS = ("manifest", "driver-config", "auth")
ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
MAX_BYTES = 4 * 1024 * 1024
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class LayoutError(Exception):
    """The destination tree is not the strict bundle layout."""


class FrameError(Exception):
    """The incoming frame is malformed."""


def say(verdict):
    """The one allowed output line."""
    print(verdict)


def fail(message):
    say("ERROR %s" % " ".join(str(message).split()))
    return EXIT_ERROR


def fixed_name(slot, profile):
    """The file name the layout fixes for a slot: ``manifests/<id>.yaml`` for
    the manifest, ``auth`` for the credential slot."""
    return "%s.yaml" % profile if slot == "manifest" else "auth"


def resolve_name(slot, name, profile):
    """``(file name, usage error)`` of the destination file."""
    if slot in ("manifest", "auth"):
        wanted = fixed_name(slot, profile)
        if name and name != wanted:
            return None, "slot %s writes %s; --name %r is not accepted" % (slot, wanted, name)
        return wanted, None
    if not name:
        return None, "slot driver-config needs --name <bare file name> (the driver.config name of the manifest)"
    if not NAME_RE.match(name) or name in (".", ".."):
        return None, "--name %r is not a bare file name" % name
    return name, None


def check_dir(path, owner_check):
    """A directory of the strict layout: real directory, 0700, root:root."""
    try:
        st = os.lstat(path)
    except OSError:
        raise LayoutError("%s is missing (receive never creates anything; host-prep --with-vpn prepares the tree)" % path)
    if stat.S_ISLNK(st.st_mode):
        raise LayoutError("%s is a symlink" % path)
    if not stat.S_ISDIR(st.st_mode):
        raise LayoutError("%s is not a directory" % path)
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise LayoutError("%s has mode %04o, expected 0700" % (path, stat.S_IMODE(st.st_mode)))
    if owner_check and (st.st_uid != 0 or st.st_gid != 0):
        raise LayoutError("%s is owned by %d:%d, expected root:root" % (path, st.st_uid, st.st_gid))


def slot_directory(dest_root, host_path, profile, slot, owner_check):
    """The directory the slot's file lives in, verified; raises LayoutError."""
    if dest_root:
        base = os.path.join(dest_root, host_path.lstrip("/"))
    else:
        base = host_path
    services = os.path.join(base, "services")
    vpn = os.path.join(services, "vpn")
    try:
        check_dir(services, owner_check)
        check_dir(vpn, owner_check)
        if slot == "manifest":
            slot_dir = os.path.join(vpn, "manifests")
        else:
            slot_dir = os.path.join(vpn, profile, "driver")
            check_dir(os.path.join(vpn, profile), owner_check)
        check_dir(slot_dir, owner_check)
    except LayoutError as exc:
        raise LayoutError(str(exc))
    return slot_dir


def read_frame(stream):
    """``(sha256 hex, bytes)`` of the frame ``sha256\\n<length>\\n<bytes>``."""
    line = stream.readline(256)
    if not line.endswith(b"\n"):
        raise FrameError("missing hash line")
    sha_hex = line.strip().decode("ascii", "replace")
    if not re.match(r"^[0-9a-f]{64}$", sha_hex):
        raise FrameError("hash line is not 64 lowercase hex digits")
    line = stream.readline(64)
    if not line.endswith(b"\n") or not re.match(rb"^[0-9]{1,9}$", line.strip()):
        raise FrameError("length line is not a decimal length")
    length = int(line.strip())
    # Zero bytes is a well-formed frame of empty content: the slot format
    # check names it FORMAT, it is not a transport problem.
    if length > MAX_BYTES:
        raise FrameError("length %d is outside 0..%d" % (length, MAX_BYTES))
    data = stream.read(length)
    if len(data) != length:
        raise FrameError("frame carries %d of %d bytes" % (len(data), length))
    if stream.read(1):
        raise FrameError("trailing bytes after the frame")
    return sha_hex, data


def format_problem(slot, data):
    """None when the bytes are of the slot's format, else a short reason."""
    if not data:
        return "empty"
    if b"\x00" in data:
        return "contains a NUL byte"
    if slot == "auth" and not vpnlib.check_auth_format(data):
        return "auth slot: not exactly two non-empty lines"
    return None


def read_existing(path, owner_check):
    """``(sha256 hex of the file at path, None)`` or ``(None, error)``; a
    missing file is ``(None, None)``. Opened without following a symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | O_NOFOLLOW)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, "destination %s cannot be opened (%s)" % (path, exc.strerror or exc)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "destination %s is not a regular file" % path
        if owner_check and (st.st_uid != 0 or st.st_gid != 0):
            return None, "destination %s is owned by %d:%d, expected root:root" % (path, st.st_uid, st.st_gid)
        if stat.S_IMODE(st.st_mode) != 0o600:
            return None, "destination %s has mode %04o, expected 0600" % (path, stat.S_IMODE(st.st_mode))
        chunks = []
        with os.fdopen(fd, "rb") as handle:
            fd = None
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if sum(len(c) for c in chunks) > MAX_BYTES:
                    return None, "destination %s is larger than %d bytes" % (path, MAX_BYTES)
    except OSError as exc:
        return None, "destination %s cannot be read (%s)" % (path, exc.strerror or exc)
    finally:
        if fd is not None:
            os.close(fd)
    return hashlib.sha256(b"".join(chunks)).hexdigest(), None


def write_slot_file(slot_dir, name, data, sha_hex):
    """Write the temporary file, verify what reached the disk, rename.
    Returns ``(verdict, error)``: verdict is MATCH, ROTATED or MISMATCH; on
    MISMATCH and on error the temporary file is removed."""
    try:
        fd, tmp = tempfile.mkstemp(prefix=".%s.tmp." % name, dir=slot_dir)
    except OSError as exc:
        return None, "cannot create a temporary file in %s (%s)" % (slot_dir, exc.strerror or exc)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        with open(tmp, "rb") as handle:
            back = handle.read()
        if hashlib.sha256(back).hexdigest() != sha_hex or back != data:
            os.unlink(tmp)
            return "MISMATCH", None
        if stat.S_IMODE(os.lstat(tmp).st_mode) != 0o600:
            os.chmod(tmp, 0o600)
        existed = os.path.lexists(os.path.join(slot_dir, name))
        os.rename(tmp, os.path.join(slot_dir, name))
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return None, "cannot write %s (%s)" % (os.path.join(slot_dir, name), exc.strerror or exc)
    try:
        dir_fd = os.open(slot_dir, os.O_RDONLY | O_NOFOLLOW)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        return None, "%s was written but the directory could not be synced (%s)" % (name, exc.strerror or exc)
    return ("ROTATED" if existed else "MATCH"), None


def receive(args):
    """The node side (root): verify the tree, read the frame, write a
    temporary file, verify again, rename into place. The slot directory is
    never created."""
    dest_root = args.dest_root or ""
    owner_check = args.dest_root is None
    if owner_check and os.geteuid() != 0:
        return fail("receive must run as root on the node (try: sudo -n python3 -I bundle.py receive ...)")
    if not ID_RE.match(args.profile) or args.profile == "route-init":
        return fail("--profile %r must match ^[a-z][a-z0-9-]{1,31}$ and must not be route-init" % args.profile)
    if not os.path.isabs(args.host_path):
        return fail("--host-path must be absolute")
    name, problem = resolve_name(args.slot, args.slot_file, args.profile)
    if problem:
        return fail(problem)
    try:
        slot_dir = slot_directory(dest_root, args.host_path, args.profile, args.slot, owner_check)
    except LayoutError as exc:
        return fail(exc)
    try:
        sha_hex, data = read_frame(sys.stdin.buffer)
    except FrameError as exc:
        return fail("frame: %s" % exc)
    if hashlib.sha256(data).hexdigest() != sha_hex:
        say("MISMATCH")
        return EXIT_MISMATCH
    problem = format_problem(args.slot, data)
    if problem:
        say("FORMAT")
        return EXIT_FORMAT
    dest = os.path.join(slot_dir, name)
    existing_sha, problem = read_existing(dest, owner_check)
    if problem:
        return fail(problem)
    if existing_sha == sha_hex:
        say("UNCHANGED")
        return EXIT_OK
    if existing_sha is not None and not args.rotate:
        say("REFUSE exists")
        return EXIT_REFUSE
    verdict, problem = write_slot_file(slot_dir, name, data, sha_hex)
    if problem:
        return fail(problem)
    say(verdict)
    return EXIT_MISMATCH if verdict == "MISMATCH" else EXIT_OK


def push(args):
    """The workstation side: bytes -> frame -> ssh; relays the verdict."""
    if not ID_RE.match(args.profile) or args.profile == "route-init":
        return fail("--profile %r must match ^[a-z][a-z0-9-]{1,31}$ and must not be route-init" % args.profile)
    name, problem = resolve_name(args.slot, args.slot_file, args.profile)
    if problem:
        return fail(problem)
    if not os.path.isabs(args.repo_on_node) or not os.path.isabs(args.host_path):
        return fail("--repo-on-node and --host-path must be absolute paths on the node")
    try:
        with open(args.source, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        sys.stderr.write("bundle.py: cannot read the source: %s\n" % (exc.strerror or exc))
        return EXIT_ERROR
    if len(data) > MAX_BYTES:
        return fail("source is larger than %d bytes" % MAX_BYTES)
    problem = format_problem(args.slot, data)
    if problem:
        say("FORMAT")
        return EXIT_FORMAT
    sha_hex = hashlib.sha256(data).hexdigest()
    remote = ["sudo", "-n", "python3", "-I",
              os.path.join(args.repo_on_node, "deploy", "vpn", "bundle.py"), "receive",
              "--host-path", args.host_path, "--profile", args.profile, "--slot", args.slot,
              "--name", name]
    if args.rotate:
        remote.append("--rotate")
    frame = ("%s\n%d\n" % (sha_hex, len(data))).encode("ascii") + data
    del data
    try:
        proc = subprocess.run(["ssh", "-T", args.node, shlex.join(remote)], input=frame,
                              capture_output=True)
    except OSError as exc:
        return fail("cannot start ssh (%s)" % (exc.strerror or exc))
    verdict = None
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if VERDICT_RE.match(line.strip()):
            verdict = line.strip()
    if proc.stderr:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
    if verdict is None or verdict.startswith("ERROR"):
        if verdict is None:
            verdict = "ERROR transport: ssh exited %d without a verdict line" % proc.returncode
        say(verdict)
        return EXIT_ERROR
    say(verdict)
    return VERDICT_EXIT.get(verdict, EXIT_ERROR)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Blind transfer of bundle files; prints one result line, never the content.")
    sub = parser.add_subparsers(dest="command", metavar="push|receive")
    sub.required = True
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--host-path", required=True, metavar="DIR",
                        help="DEVBOX_HOST_PATH on the node (absolute)")
    common.add_argument("--profile", required=True, metavar="ID")
    common.add_argument("--slot", required=True, choices=SLOTS)
    common.add_argument("--name", dest="slot_file", metavar="FILE",
                        help="destination file name (driver-config: the driver.config name; fixed for manifest/auth)")
    common.add_argument("--rotate", action="store_true",
                        help="replace an existing different destination file (default: REFUSE exists)")
    p = sub.add_parser("push", parents=[common], help="workstation side: source file -> node")
    p.add_argument("--node", required=True, metavar="SSH-ALIAS")
    p.add_argument("--repo-on-node", required=True, metavar="PATH")
    p.add_argument("--source", required=True, metavar="PATH")
    r = sub.add_parser("receive", parents=[common],
                       help="node side (root), invoked by push over ssh; reads the frame on stdin")
    r.add_argument("--dest-root", metavar="DIR",
                   help="TESTS ONLY: take the bundle tree below DIR instead of / and skip the root checks")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.command == "push":
        return push(args)
    return receive(args)


if __name__ == "__main__":
    sys.exit(main())
