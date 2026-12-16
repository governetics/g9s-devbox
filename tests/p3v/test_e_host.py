#!/usr/bin/env python3
"""E — host side: host-prep --with-vpn, bundle.py, port baseline, paired
recreate (a tool of the local installation and the stands), the stand files.

The paired-recreate boot unit is gone (D-004, Amendment A-5 (4)): the pair
devbox/route-init is restored by compose itself. Its former probes — unit
template, unit install/revoke, the unit options of host-prep, the
--unit-config mode of paired-recreate.sh — are removed and replaced by probes
that none of it comes back; host-prep instead normalises the mode of the two
directories the container engine creates 0755 (the bundle root services/vpn
and the route-init state directory) when they are owned by root.

The host helper vpn-otp is gone as well (D-004, Amendment A-11, replacing
Amendment A-7 (9)): the driver's terminal belongs to the sidecar supervisor,
so the helper's relay into the container's stdin reached no driver in any
delivery; the code is entered with `g9s-vpn connect <profile>` in devbox. Its
file is deleted, and its probes went with it — the superseded contract, the
PTY relay, the root check, the lock and the log scan on the docker double.
What holds its removal are the ABSENCE PINS below: no file named vpn-otp under
scripts/, deploy/, image/ and tests/stand/, no product file under scripts/,
deploy/ and image/ naming it, and the stand README naming g9s-vpn — not the
helper — as the way the code is entered.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS — scripts/host-prep.sh (the P3V layer: tolerated name, strict
   bundle tree, the two engine-created directories and their normalised mode,
   refusals before any mutation, no unit / no unit option / no WARN about a
   unit, no rm), deploy/vpn/paired-recreate.sh (steps, exit codes, no
   --unit-config and no mention of a unit, its scope named in the header); the
   absence of the unit template directory and of the removed helper vpn-otp
   (its file, its name, any mention of it, the stand README).
   The P1 and P3 textual contracts of host-prep are re-checked by their own
   checkers imported from tests/test_p1.py and tests/test_p3.py (import only:
   those suites are not run here — the manager runs them at integration).
2. MUTATION SELF-TESTS — every textual checker must go red on a broken copy
   (a re-installed unit, a restored unit option, a refused or un-normalised
   directory mode, a corrected owner, the helper's file, name or mention back
   on a tree copy); bundle.py, paired-recreate.sh and vpn-port-baseline.sh are
   also executed as mutated copies against their doubles.
3. BEHAVIORAL — bundle.py receive on temporary trees with --dest-root and push
   through an ssh double (frame, verdict relay, non-leak of hash and content);
   the port baseline on synthetic ss output; paired-recreate.sh through the
   docker double (command order, the named exit codes, --unit-config as a
   usage error); the stand profiles through validate.py.

host-prep.sh proves ownership only on Linux as root: its tree behaviour is
executed there and reports NOT PROVEN with the reason anywhere else (its
argument-level refusals — the unit options among them — run before the root
check and are proven everywhere).
"""

import importlib.util
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from _harness import (Harness, REPO_ROOT, DEPLOY_VPN, FIXTURES, PYTHON, run, read, read_bytes,
                      write_text, write_bytes)

MODULE = "e_host"
HOSTPREP = os.path.join(REPO_ROOT, "scripts", "host-prep.sh")
BUNDLE = os.path.join(DEPLOY_VPN, "bundle.py")
PAIRED = os.path.join(DEPLOY_VPN, "paired-recreate.sh")
# The former home of the unit template: it must stay absent.
SYSTEMD_DIR = os.path.join(DEPLOY_VPN, "systemd")
# The former home of the removed helper (D-004, Amendment A-11): it must stay absent.
OTP = os.path.join(REPO_ROOT, "scripts", "vpn-otp")
BASELINE = os.path.join(REPO_ROOT, "scripts", "vpn-port-baseline.sh")
STAND = os.path.join(REPO_ROOT, "tests", "stand", "p3v")
ENV_EXAMPLE = os.path.join(REPO_ROOT, ".env.example")
VALIDATE_PY = os.path.join(DEPLOY_VPN, "validate.py")
FIX = os.path.join(FIXTURES, "e")
STAND_TRANSIT = "100.100.200.0/24"
LINUX_ROOT_REASON = ("host-prep proves ownership only on Linux as root (uname=%s, euid=%d); "
                     "the tree behaviour is run by the manager at integration on a Linux node")
# Invented markers standing in for what must never appear in a public file: names
# of two client circuits, a surname, a client network prefix, a device name and a
# credentials file name. The probes look for exactly these and must not find them.
SECRETS_WORDS = ("mark-client-alpha", "mark-client-beta", "mark-surname", "203.0.113.99", "mark-device", "mark-creds-file")
# Every IPv4 literal of the package E files lies in the documentation ranges (RFC
# 5737), RFC 1918 or the reserved 100.100.0.0/16 of the design, or is the
# unspecified address 0.0.0.0 of a listening socket; nothing else.
ALLOWED_NETWORKS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12",
                   "192.168.0.0/16", "100.100.0.0/16", "0.0.0.0/32")


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------

def bash():
    return shutil.which("bash")


def strip_comments(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def compiles(path):
    """Python source compiles in memory (no bytecode file is written)."""
    try:
        compile(read(path), path, "exec")
        return True, ""
    except SyntaxError as exc:
        return False, str(exc)


def bash_n(harness, name, path):
    if not bash():
        harness.not_proven(name, "bash not found")
        return
    proc = run([bash(), "-n", path])
    harness.check(name, proc.returncode == 0, proc.stderr.strip()[:300])


def load_p3_checkers():
    """check_hostprep (P1) and check_hostprep_p3 (P3) imported by path, or None."""
    try:
        spec = importlib.util.spec_from_file_location("test_p3_for_e", os.path.join(REPO_ROOT, "tests", "test_p3.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception as exc:  # the import itself broke: a failure, not a proof gap
        return exc


def sandbox_dir(name, links=("cat", "sed", "tail", "sleep", "sort", "wc", "tr", "mktemp", "dirname", "mv", "rm",
                             "awk", "comm")):
    """Explicit sandbox PATH (L-001): the package E doubles and symlinks to
    exactly the tools the doubles need; nothing else is reachable."""
    base = tempfile.mkdtemp(prefix="p3v-e-%s-" % name)
    box = os.path.join(base, "sandbox")
    os.mkdir(box)
    for tool in ("docker", "ss", "ssh"):
        shutil.copyfile(os.path.join(FIX, tool), os.path.join(box, tool))
        os.chmod(os.path.join(box, tool), 0o755)
    for link in links:
        real = shutil.which(link)
        if real:
            os.symlink(real, os.path.join(box, link))
    return base, box


def env_with_path(box, extra=None):
    env = {"PATH": box, "LC_ALL": "C", "HOME": box}
    env.update(extra or {})
    return env


def python3_wrapper(box, interpreter):
    """``<box>/python3`` runs ``interpreter`` by its real path: a symlink would
    make the interpreter look for its own prefix next to the link."""
    path = os.path.join(box, "python3")
    write_text(path, "#!/bin/sh\nexec %s \"$@\"\n" % interpreter)
    os.chmod(path, 0o755)
    return path


def copy_with(path, old, new, directory, suffix=""):
    """A copy of ``path`` with ``old`` replaced by ``new`` (first occurrence)."""
    text = read(path)
    if old not in text:
        raise ValueError("mutation target not found in %s: %r" % (path, old))
    target = os.path.join(directory, os.path.basename(path) + suffix)
    write_text(target, text.replace(old, new, 1))
    os.chmod(target, 0o755)
    return target


def mode_of(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def mktree(root, dirs, mode=0o700):
    for rel in dirs:
        path = os.path.join(root, rel)
        os.makedirs(path, mode=mode)
        os.chmod(path, mode)


BUNDLE_TREE = ("services", "services/vpn", "services/vpn/manifests", "services/vpn/corp1", "services/vpn/corp1/driver")


def frame_of(data, sha_hex=None):
    sha_hex = sha_hex or __import__("hashlib").sha256(data).hexdigest()
    return ("%s\n%d\n" % (sha_hex, len(data))).encode("ascii") + data


def receive(root, data, slot="auth", name=None, rotate=False, frame=None, profile="corp1"):
    cmd = [PYTHON, "-I", BUNDLE, "receive", "--host-path", "/var/lib/devbox", "--profile", profile,
           "--slot", slot, "--dest-root", root]
    if name:
        cmd += ["--name", name]
    if rotate:
        cmd += ["--rotate"]
    return subprocess.run(cmd, input=frame_of(data) if frame is None else frame, capture_output=True)


def bundle_tree(mode=0o700):
    root = tempfile.mkdtemp(prefix="p3v-e-tree-")
    mktree(os.path.join(root, "var/lib/devbox"), BUNDLE_TREE, mode)
    return root


def leaky(text, secrets):
    """The first secret found in ``text`` (bytes), or None."""
    for secret in secrets:
        if secret in text:
            return secret
    return None


# ---------------------------------------------------------------------------
# TEXTUAL PINS: scripts/host-prep.sh (P3V layer), deploy/vpn/paired-recreate.sh,
# the absence of the unit template and of the removed helper vpn-otp.
# ---------------------------------------------------------------------------

# The bundle directories host-prep proves and creates with owner/mode 0:0 700.
# The bundle root and the route-init state directory are NOT in this tuple:
# the container engine creates both 0755 in the panel delivery, so their mode
# is normalised instead of refused — pinned separately in check_hostprep_vpn.
VPN_STRICT_DIRS = ('"$dir/manifests" 0 0 700', '"$dir/$id" 0 0 700', '"$dir/$id/driver" 0 0 700')
VPN_READY_FILES = ('"$dir/route-init/original-default.json" 0 0 600',
                   '"$dir/route-init/readiness.json" 0 0 644',
                   '"$dir/manifests/$id.yaml" 0 0 600')
CALL_RE = r'(?m)^[ \t]*%s ((?:"[^"]+"[ \t]+)+[0-9]+[ \t]+[0-9]+[ \t]+[0-9]+)(?:[ \t]+"[^"]*")?[ \t]*$'
# What the former paired-recreate unit left in host-prep: none of it may return
# (comment-stripped code is scanned). The options are a usage error now.
UNIT_TOKENS = ("systemd", "systemctl", "VPN_UNIT_NAME", "VPN_COMPOSE_FILE_ARGS", "REVOKE_PAIRED",
               "vpn_check_unit_inputs", "vpn_render_unit", "vpn_install_paired_unit",
               "vpn_revoke_paired_unit", "vpn_path_ok", "COMPOSE_DIR", "ENV_FILE", "COMPOSE_FILES",
               "HEALTH_TIMEOUT", "PROJECT", "paired-recreate unit", "recovery is not armed")
UNIT_OPTIONS = ("--compose-dir", "--env-file", "--compose-file", "--project",
                "--health-timeout", "--vpn-revoke-paired")
# The two directories the container engine may have created 0755: the path as
# host-prep names it and the label of its log/die lines.
ENGINE_DIRS = (('"$dir"', "the bundle root"), ('"$dir/route-init"', "the state directory"))


def calls_of(code, func):
    found = []
    for match in re.finditer(CALL_RE % func, code):
        found.append(" ".join(match.group(1).replace('"', "").split()))
    return found


def norm(fragment):
    return " ".join(fragment.replace('"', "").split())


def function_body(code, name):
    """The body of the shell function ``name() { ... }`` of comment-stripped
    ``code`` ("" when there is none)."""
    match = re.search(r"(?m)^%s\(\) \{[^\n]*\n(.*?)^\}[ \t]*$" % re.escape(name), code, re.S)
    return match.group(1) if match else ""


def check_hostprep_vpn(text):
    problems = []
    code = strip_comments(text)
    # --- arguments: the two P3V switches and their refusals ------------------
    for frag in ("--with-vpn) WITH_VPN=1; shift", "--vpn-profile)",
                 'die "--with-vpn requires at least one --vpn-profile <id>"',
                 "''|route-init) return 1"):
        if frag not in code:
            problems.append("host-prep P3V pin missing: %r" % frag)
    # The P3V argument validation stands before the root/Linux checks: the
    # refusals are reachable without root (and proven below on every OS).
    if not (code.find("VPN_IDS=") < code.find('[ "$(id -u)" -eq 0 ] || die')):
        problems.append("P3V argument validation must precede the root check")
    # --- no paired-recreate unit: nothing of it stays, no option reaches it ----
    for token in UNIT_TOKENS:
        if token in code:
            problems.append("host-prep must not carry %r: the paired-recreate unit is gone (compose restores the pair)" % token)
    for option in UNIT_OPTIONS:
        if option in code:
            problems.append("host-prep must not accept %r: a former unit option is a usage error" % option)
    # --- services/ level: vpn is tolerated, only as a real directory -----------
    if "! -name sftpgo ! -name samba ! -name vpn" not in code:
        problems.append("the services/ unknown-entry check must tolerate the name vpn")
    if not any("'$ROOT/services/vpn' is a symlink" in line and ('|| die "' in line or line.lstrip().startswith("die "))
               for line in code.splitlines()):
        problems.append("a symlinked services/vpn must be refused by a die line")
    # --- strict bundle tree: the same directories on both paths -----------
    for func in ("check_existing_derived_dir", "ensure_derived_dir"):
        got = calls_of(code, func)
        for wanted in VPN_STRICT_DIRS:
            if norm(wanted) not in got:
                problems.append("%s must cover the bundle directory %s (owner/mode 0 0 700)" % (func, wanted))
    got = calls_of(code, "validate_ready_file")
    for wanted in VPN_READY_FILES:
        if norm(wanted) not in got:
            problems.append("validate_ready_file must cover the bundle file %s" % wanted)
    if norm('"$dir/manifests/$id.yaml" 0 0 600') not in calls_of(code, "report_ready_file"):
        problems.append("a missing manifests/<id>.yaml must be reported NOT READY via report_ready_file")
    # --- the two engine-created directories (the bundle root and the state
    # directory): type and owner proven read-only, the mode normalised in the
    # prepare step (never the owner) ------------------------------------------
    for path, label in ENGINE_DIRS:
        if norm("%s 0 0 700" % path) in calls_of(code, "check_existing_derived_dir"):
            problems.append("the MODE of %s must not be a refusal: check_existing_derived_dir on it would refuse "
                            "the 0755 the container engine creates" % path)
        if not re.search(r'(?m)^[ \t]*vpn_check_engine_dir %s "%s"\s*$' % (re.escape(path), label), code):
            problems.append('vpn_check_tree must call vpn_check_engine_dir %s "%s" (the read-only proof)' % (path, label))
        if not re.search(r'(?m)^[ \t]*vpn_prepare_engine_dir %s "%s"\s*$' % (re.escape(path), label), code):
            problems.append('vpn_prepare_tree must call vpn_prepare_engine_dir %s "%s"' % (path, label))
    if re.search(r'ensure_derived_dir "\$dir(/route-init)?" ', function_body(code, "vpn_prepare_tree")):
        problems.append("vpn_prepare_tree must not create the bundle root or the state directory through "
                        "ensure_derived_dir directly (the mode normalisation would be lost)")
    body = function_body(code, "vpn_check_engine_dir")
    for frag in ("is a symlink", "is not a directory", 'stat -c \'%u %g\' "$dir"',
                 '[ "$actual" = "0 0" ] || die', "the owner is not corrected"):
        if frag not in body:
            problems.append("vpn_check_engine_dir must refuse everything but a root-owned real directory: %r" % frag)
    if "derived directory '$dir' is a symlink" in body or "refusing without automatic correction" in body:
        problems.append("vpn_check_engine_dir must not reuse the pinned wording of check_existing_derived_dir "
                        "(the P3 contract counts that wording on its own die lines)")
    if "chmod" in body or "chown" in body:
        problems.append("vpn_check_engine_dir is a read-only proof: it must neither chmod nor chown")
    body = function_body(code, "vpn_prepare_engine_dir")
    for frag in ('ensure_derived_dir "$dir" 0 0 700', 'chmod 700 "$dir"', '[ "$actual" = "0 0 700" ]'):
        if frag not in body:
            problems.append("vpn_prepare_engine_dir must create the directory 0:0 700 and bring an existing one to it: %r" % frag)
    if "chown" in body:
        problems.append("vpn_prepare_engine_dir must never correct the owner (it was proven read-only)")
    # --- unknown state at every level, refused on a die line -------------------
    for frag in ('vpn_unknown_entry "$dir" "route-init manifests $VPN_IDS" "bundle root"',
                 'vpn_unknown_entry "$dir/route-init" "original-default.json readiness.json"',
                 'vpn_unknown_entry "$dir/manifests" "$(vpn_manifest_names)" "manifest set"',
                 'vpn_unknown_entry "$dir/$id" "driver" "profile $id"',
                 "vpn_driver_files \"$dir/$id/driver\"",
                 "[ -s \"$1\" ]"):
        if frag not in code:
            problems.append("host-prep P3V pin missing: %r" % frag)
    for frag in ("unknown state: an entry other than $allowed exists under",
                 "unknown state: an entry that is not a plain [A-Za-z0-9._-] file exists under",
                 "bundle file '$1' is empty; expected a non-empty root-owned file",
                 "find failed under '$dir' (rc=$rc)"):
        if not any(frag in line and ('|| die "' in line or line.lstrip().startswith("die "))
                   for line in code.splitlines()):
            problems.append("host-prep P3V refusal missing (a die carrying it): %r" % frag)
    # --- order: read-only proofs before the first mutation; the tree only
    # after the no-marker early exit ------
    first_mutation = code.find('ensure_dir "$ROOT"')
    for call in ("vpn_check_tree",):
        pos = re.search(r"(?m)^[ \t]*%s\s*$" % call, code)
        if not pos:
            problems.append("host-prep must call %s (read-only proof)" % call)
        elif first_mutation != -1 and pos.start() > first_mutation:
            problems.append("%s must run BEFORE the first mutation" % call)
    no_marker = code.find('if [ "$HAVE_MARKER" -eq 0 ]; then')
    prepare = re.search(r"(?m)^[ \t]*vpn_prepare_tree\s*$", code)
    if not prepare:
        problems.append("host-prep must call vpn_prepare_tree with --with-vpn")
    elif no_marker == -1 or prepare.start() < no_marker:
        problems.append("vpn_prepare_tree may only run AFTER the no-marker early exit")
    # --- never delete, never recursive (same token scan as the P1/P3 pins) -----
    if re.search(r"(^|[\s;|&])rm\s", code):
        problems.append("host-prep must not run rm at all (no deletes)")
    return problems


PAIRED_PINS = ('up -d --force-recreate devbox route-init', 'run --rm --no-deps route-init readback',
               'RC_OK=0 RC_USAGE=2 RC_PRECONDITION=3',
               'RC_UP_FAILED=10 RC_HEALTH_TIMEOUT=20 RC_HEALTH_UNHEALTHY=21 RC_READBACK_FAILED=30',
               'usage: $0 --compose-dir <dir> --env-file <file> [--compose-file <file>]... --project <name> [--health-timeout <seconds>]',
               'validate-set: REJECTED', 'step 0 done: manifest set validated')
# The former boot unit: neither its --unit-config mode nor a mention may stay.
PAIRED_UNIT_TRACES = ("--unit-config", "UNIT_CONFIG", "systemd", "ExecStart", "unit config")


def check_paired_text(text):
    problems = []
    code = strip_comments(text)
    for pin in PAIRED_PINS:
        if pin not in code:
            problems.append("paired-recreate pin missing: %r" % pin)
    for trace in PAIRED_UNIT_TRACES:
        if trace in text:
            problems.append("paired-recreate must not carry %r: the boot unit is gone" % trace)
    header = text.split("set -uo pipefail", 1)[0]
    for word in ("standalone", "stands"):
        if word not in header:
            problems.append("the header of paired-recreate.sh must name its scope: %r" % word)
    return problems


def systemd_dir_problems(path):
    return ["deploy/vpn/systemd still exists: the unit template went with the unit"] if os.path.lexists(path) else []


def hostprep_pin_probes(h):
    text = read(HOSTPREP)
    problems = check_hostprep_vpn(text)
    h.check("hostprep-vpn-textual-contract", not problems, problems)
    h.check("systemd-dir-absent", not systemd_dir_problems(SYSTEMD_DIR), systemd_dir_problems(SYSTEMD_DIR))
    paired = read(PAIRED)
    problems = check_paired_text(paired)
    h.check("paired-recreate-textual-contract", not problems, problems)
    p3 = load_p3_checkers()
    if isinstance(p3, Exception):
        h.fail("hostprep-p1-p3-contracts-hold", "cannot import the P1/P3 checkers: %r" % (p3,))
    else:
        code3 = p3.check_hostprep_p3(text)
        code1 = p3.test_p1.check_hostprep(text)
        h.check("hostprep-p3-contract-hold", not code3, code3)
        h.check("hostprep-p1-contract-hold", not code1, code1)
    # --- mutation self-tests ----------------------------------------------------
    base_host = text
    h.mutation("hostprep-vpn-tolerance-removed",
               lambda: check_hostprep_vpn(base_host.replace("! -name sftpgo ! -name samba ! -name vpn",
                                                            "! -name sftpgo ! -name samba", 1)))
    h.mutation("hostprep-vpn-precheck-removed",
               lambda: check_hostprep_vpn(base_host.replace("    vpn_check_tree\n", "", 1)))
    h.mutation("hostprep-vpn-driver-mode-widened",
               lambda: check_hostprep_vpn(base_host.replace('ensure_derived_dir "$dir/$id/driver" 0 0 700',
                                                            'ensure_derived_dir "$dir/$id/driver" 0 0 755', 1)))
    h.mutation("hostprep-vpn-readiness-mode-widened",
               lambda: check_hostprep_vpn(base_host.replace('"$dir/route-init/readiness.json"        0 0 644',
                                                            '"$dir/route-init/readiness.json"        0 0 600', 1)))
    h.mutation("hostprep-vpn-manifest-dir-not-strict",
               lambda: check_hostprep_vpn(base_host.replace('vpn_unknown_entry "$dir/manifests" "$(vpn_manifest_names)" "manifest set"',
                                                            'log "manifests left unverified"', 1)))
    h.mutation("hostprep-vpn-manifest-dir-not-created",
               lambda: check_hostprep_vpn(base_host.replace('ensure_derived_dir "$dir/manifests" 0 0 700\n', '', 1)))
    h.mutation("hostprep-vpn-old-manifest-place-tolerated",
               lambda: check_hostprep_vpn(base_host.replace('vpn_unknown_entry "$dir/$id" "driver" "profile $id"',
                                                            'vpn_unknown_entry "$dir/$id" "driver manifest.yaml" "profile $id"', 1)))
    h.mutation("hostprep-vpn-symlink-die-demoted",
               lambda: check_hostprep_vpn(base_host.replace(
                   "die \"'$ROOT/services/vpn' is a symlink; refusing before any mutation\"",
                   "log \"'$ROOT/services/vpn' is a symlink; refusing before any mutation\"", 1)))
    # --- the unit must not come back, in any of its former shapes --------------
    def with_unit_install(source):
        head, _, tail = source.rpartition("\nexit 0\n")
        return head + '\n  systemctl enable g9s-devbox-paired.service || die "not armed"\nexit 0\n' + tail
    h.mutation("hostprep-unit-install-restored", lambda: check_hostprep_vpn(with_unit_install(base_host)))
    h.mutation("hostprep-unit-option-restored",
               lambda: check_hostprep_vpn(base_host.replace(
                   "    --with-vpn) WITH_VPN=1; shift ;;\n",
                   "    --with-vpn) WITH_VPN=1; shift ;;\n    --compose-dir) COMPOSE_DIR=$2; shift 2 ;;\n", 1)))
    h.mutation("hostprep-unit-warn-restored",
               lambda: check_hostprep_vpn(base_host.replace(
                   "  vpn_prepare_tree\nfi\n",
                   '  vpn_prepare_tree\n  log "WARN paired-recreate unit NOT installed: recovery is not armed"\nfi\n', 1)))
    # --- the two engine-created directories: their mode is normalised, their
    # owner never is (each call site on its own, so a regression of one of them
    # is seen) ------
    OWNER_CHECK = "  [ \"$actual\" = \"0 0\" ] || die \"$label '$dir' has actual owner"
    CHMOD_LINE = '  chmod 700 "$dir" || die "chmod failed on $label $dir"\n'
    h.mutation("hostprep-bundle-root-mode-refused-again",
               lambda: check_hostprep_vpn(base_host.replace(
                   '  vpn_check_engine_dir "$dir" "the bundle root"\n',
                   '  check_existing_derived_dir "$dir" 0 0 700\n', 1).replace(
                   '  vpn_prepare_engine_dir "$dir" "the bundle root"\n',
                   '  ensure_derived_dir "$dir" 0 0 700\n', 1)))
    h.mutation("hostprep-state-dir-mode-refused-again",
               lambda: check_hostprep_vpn(base_host.replace(
                   '      vpn_check_engine_dir "$dir/route-init" "the state directory"\n',
                   '      check_existing_derived_dir "$dir/route-init" 0 0 700\n', 1).replace(
                   '  vpn_prepare_engine_dir "$dir/route-init" "the state directory"\n',
                   '  ensure_derived_dir "$dir/route-init" 0 0 700\n', 1)))
    h.mutation("hostprep-engine-dir-chmod-removed",
               lambda: check_hostprep_vpn(base_host.replace(CHMOD_LINE, "", 1)))
    h.mutation("hostprep-engine-dir-owner-check-removed",
               lambda: check_hostprep_vpn(base_host.replace(OWNER_CHECK, "  true || die \"x", 1)))
    h.mutation("hostprep-engine-dir-read-only-proof-mutates",
               lambda: check_hostprep_vpn(base_host.replace(OWNER_CHECK, '  chmod 700 "$dir"\n' + OWNER_CHECK, 1)))
    # The pinned wording of check_existing_derived_dir belongs to its own die
    # lines: a second carrier would blind the P3 mutation controls.
    h.mutation("hostprep-engine-dir-reuses-the-p3-pinned-wording",
               lambda: check_hostprep_vpn(base_host.replace(
                   "expected '0 0'; the owner is not corrected; refusing\"",
                   "expected '0 0'; refusing without automatic correction\"", 1)))
    h.mutation("hostprep-engine-dir-owner-corrected",
               lambda: check_hostprep_vpn(base_host.replace(CHMOD_LINE, '  chown 0:0 "$dir"\n' + CHMOD_LINE, 1)))
    # --- paired-recreate.sh: the unit mode must not come back --------------------
    base_paired = paired
    h.mutation("paired-unit-config-mode-restored",
               lambda: check_paired_text(base_paired.replace(
                   "    --health-timeout) [ $# -ge 2 ] || usage; HEALTH_TIMEOUT=$2; shift 2 ;;\n",
                   "    --health-timeout) [ $# -ge 2 ] || usage; HEALTH_TIMEOUT=$2; shift 2 ;;\n"
                   "    --unit-config)   [ $# -ge 2 ] || usage; UNIT_CONFIG=$2; shift 2 ;;\n", 1)))
    h.mutation("paired-unit-mentioned-in-the-header",
               lambda: check_paired_text(base_paired.replace(
                   "# part of the panel delivery, and nothing runs it at boot",
                   "# part of the panel delivery, and no systemd unit runs it at boot", 1)))
    h.mutation("paired-force-recreate-pin-removed",
               lambda: check_paired_text(base_paired.replace(
                   'up -d --force-recreate devbox route-init; then', 'up -d devbox route-init; then', 1)))
    h.mutation("paired-scope-not-named",
               lambda: check_paired_text(base_paired.replace(
                   "# A tool of the local installation (standalone) and of the stands: ONE command",
                   "# ONE command", 1)))
    # --- the unit template directory: a present copy is recognised ---------------
    work = tempfile.mkdtemp(prefix="p3v-e-mut-")
    try:
        fake = os.path.join(work, "systemd")
        os.mkdir(fake)
        h.mutation("systemd-dir-present-is-detected", lambda: bool(systemd_dir_problems(fake)))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# ABSENCE PINS: the host helper vpn-otp is removed (D-004, Amendment A-11).
# ---------------------------------------------------------------------------

# The name must not come back as a file or a directory under the four trees
# that carried the helper or carry the stand.
OTP_NAME = "vpn-otp"
OTP_TREES = ("scripts", "deploy", "image", os.path.join("tests", "stand"))
# The product files of these trees must not name it any more: a reference to a
# removed tool is a command that fails on the node.
OTP_NO_MENTION_TREES = ("scripts", "deploy", "image")
STAND_README = os.path.join(STAND, "README.md")
# The one way the code is entered, as the stand README names it (Amendment A-11 (1)).
CODE_ENTRY = "g9s-vpn connect"
# A line names the helper when the name stands on its own: a longer token that
# merely ends in it (cpyvpn-otp-accepted, openvpn-otp-rejected) does not.
OTP_NAME_TEXT = re.compile(r"(?<![A-Za-z0-9_-])" + re.escape(OTP_NAME))
OTP_NAME_BYTES = re.compile(OTP_NAME_TEXT.pattern.encode("ascii"))


def otp_named_entries(root):
    """([relative paths of the entries named vpn-otp], [missing trees]) below
    OTP_TREES of ``root``. A missing tree is reported, never skipped: a pin
    that scans nothing proves nothing."""
    found, missing = [], []
    for rel in OTP_TREES:
        top = os.path.join(root, rel)
        if not os.path.isdir(top):
            missing.append(rel)
            continue
        for dirpath, dirnames, filenames in os.walk(top):
            for name in dirnames + filenames:
                if name == OTP_NAME:
                    found.append(os.path.relpath(os.path.join(dirpath, name), root))
    return sorted(found), missing


def otp_mentions(root):
    """([(relative path, line)], [missing trees]) of every line naming vpn-otp
    in a regular file below OTP_NO_MENTION_TREES of ``root``; line 0 marks an
    entry that could not be read — reported, not passed over."""
    found, missing = [], []
    for rel in OTP_NO_MENTION_TREES:
        top = os.path.join(root, rel)
        if not os.path.isdir(top):
            missing.append(rel)
            continue
        for dirpath, _dirnames, filenames in os.walk(top):
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                if not os.path.isfile(path):
                    found.append((os.path.relpath(path, root), 0))
                    continue
                try:
                    data = read_bytes(path)
                except OSError:
                    found.append((os.path.relpath(path, root), 0))
                    continue
                for number, line in enumerate(data.split(b"\n"), 1):
                    if OTP_NAME_BYTES.search(line):
                        found.append((os.path.relpath(path, root), number))
    return sorted(found), missing


def otp_absence_problems(root):
    """Why ``root`` still carries the removed helper (empty = gone): its file
    at the former place, an entry of its name under the four trees, a tree
    that was not there to scan, a product file naming it."""
    problems = []
    if os.path.lexists(os.path.join(root, "scripts", OTP_NAME)):
        problems.append("scripts/%s exists: the helper is removed (Amendment A-11)" % OTP_NAME)
    found, missing = otp_named_entries(root)
    problems += ["an entry named %s is back: %s" % (OTP_NAME, path) for path in found]
    problems += ["the tree %s is missing: nothing was scanned for the name %s" % (rel, OTP_NAME) for rel in missing]
    mentions, missing = otp_mentions(root)
    for path, number in mentions:
        problems.append("%s:%d names %s" % (path, number, OTP_NAME) if number
                        else "%s cannot be read: the scan for the name %s is not proven" % (path, OTP_NAME))
    problems += ["the tree %s is missing: nothing was scanned for a mention of %s" % (rel, OTP_NAME) for rel in missing]
    return problems


def stand_readme_problems(text):
    """The stand README does not name the removed helper and names g9s-vpn
    as the way the code is entered."""
    problems = ["tests/stand/p3v/README.md:%d names %s" % (number, OTP_NAME)
                for number, line in enumerate(text.split("\n"), 1) if OTP_NAME_TEXT.search(line)]
    if CODE_ENTRY not in text:
        problems.append("tests/stand/p3v/README.md does not name `%s` as the way the code is entered" % CODE_ENTRY)
    return problems


def otp_tree(work, name):
    """A copy of scripts/ and empty deploy/, image/ and tests/stand/ below
    ``work/name``: the four scanned trees of a tree the mutations change."""
    root = os.path.join(work, name)
    shutil.copytree(os.path.join(REPO_ROOT, "scripts"), os.path.join(root, "scripts"), symlinks=True)
    for rel in OTP_TREES[1:]:
        os.makedirs(os.path.join(root, rel))
    return root


def otp_absence_probes(h):
    """The helper is gone from the repository tree and does not come back:
    the tree itself, then tree copies with one thing restored each."""
    h.check("vpn-otp-file-absent", not os.path.lexists(OTP),
            "scripts/%s exists: the helper is removed (Amendment A-11)" % OTP_NAME)
    found, missing = otp_named_entries(REPO_ROOT)
    h.check("vpn-otp-no-file-named", not found and not missing,
            "entries named %s: %r; trees missing: %r" % (OTP_NAME, found, missing))
    mentions, missing = otp_mentions(REPO_ROOT)
    h.check("vpn-otp-named-by-no-product-file", not mentions and not missing,
            "product files naming %s: %r; trees missing: %r" % (OTP_NAME, mentions, missing))
    readme = read(STAND_README)
    problems = stand_readme_problems(readme)
    h.check("stand-readme-code-entry-is-g9s-vpn", not problems, problems)
    # --- mutation self-tests: tree copies, one thing restored each --------------
    work = tempfile.mkdtemp(prefix="p3v-e-otp-")
    try:
        base = otp_tree(work, "base")
        # The positive control of every mutation below: the unmodified copy is clean.
        h.check("vpn-otp-absence-check-clean-tree-control", otp_absence_problems(base) == [],
                otp_absence_problems(base))

        def mutant(name, change):
            root = shutil.copytree(base, os.path.join(work, name))
            change(root)
            return root

        def put(path, data=""):
            def change(root):
                target = os.path.join(root, path)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                write_text(target, data)
            return change

        def mkdir(path):
            def change(root):
                os.makedirs(os.path.join(root, path))
            return change

        def append(path, line):
            def change(root):
                with open(os.path.join(root, path), "a", encoding="utf-8", newline="\n") as handle:
                    handle.write(line)
            return change

        def remove(path):
            def change(root):
                shutil.rmtree(os.path.join(root, path))
            return change

        h.mutation("vpn-otp-file-restored",
                   lambda: bool(otp_absence_problems(mutant("file", put("scripts/" + OTP_NAME)))))
        h.mutation("vpn-otp-named-file-back-under-deploy",
                   lambda: bool(otp_absence_problems(mutant("deploy-name", put("deploy/vpn/" + OTP_NAME)))))
        h.mutation("vpn-otp-named-directory-back-under-image",
                   lambda: bool(otp_absence_problems(mutant("image-name", mkdir("image/" + OTP_NAME)))))
        h.mutation("vpn-otp-named-file-back-under-stand",
                   lambda: bool(otp_absence_problems(mutant("stand-name", put("tests/stand/p3v/" + OTP_NAME)))))
        h.mutation("vpn-otp-named-by-host-prep",
                   lambda: bool(otp_absence_problems(mutant("hostprep", append(
                       "scripts/host-prep.sh", '  log "enter the code with vpn-otp"\n')))))
        h.mutation("vpn-otp-named-under-deploy",
                   lambda: bool(otp_absence_problems(mutant("deploy-mention", put(
                       "deploy/vpn/notes.txt", "# the code: vpn-otp corp2\n")))))
        h.mutation("vpn-otp-named-under-image",
                   lambda: bool(otp_absence_problems(mutant("image-mention", put(
                       "image/entrypoint.sh", "#!/bin/sh\nvpn-otp corp2\n")))))
        # The name must stand on its own: a longer token that merely ends in it
        # (the names of other probes) is not a reference to the helper.
        longer = mutant("longer-token", put("deploy/vpn/notes.txt",
                                            "PASS v151-cpyvpn-otp-accepted\nPASS v151-openvpn-otp-rejected\n"))
        h.check("vpn-otp-mention-check-ignores-longer-names", otp_absence_problems(longer) == [],
                otp_absence_problems(longer))
        # A tree that is not there must fail the pin, not empty it.
        h.mutation("vpn-otp-tree-missing-passes-unseen",
                   lambda: bool(otp_absence_problems(mutant("no-image", remove("image")))))
        h.mutation("stand-readme-names-the-removed-helper",
                   lambda: bool(stand_readme_problems(readme + "Run vpn-otp corp2 instead.\n")))
        h.mutation("stand-readme-names-no-way-to-enter-the-code",
                   lambda: bool(stand_readme_problems(readme.replace(CODE_ENTRY, "g9s-vpn status"))))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def static_probes(h):
    for name, path in (("hostprep", HOSTPREP), ("paired-recreate", PAIRED), ("port-baseline", BASELINE),
                       ("double-docker", os.path.join(FIX, "docker")), ("double-ss", os.path.join(FIX, "ss")),
                       ("double-ssh", os.path.join(FIX, "ssh"))):
        bash_n(h, "bash-n-%s" % name, path)
    ok, detail = compiles(BUNDLE)
    h.check("py-compile-bundle", ok, detail)
    hostprep_pin_probes(h)
    otp_absence_probes(h)


# ---------------------------------------------------------------------------
# BEHAVIOURAL: scripts/host-prep.sh.
# ---------------------------------------------------------------------------

HP_MIN_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def linux_root():
    return sys.platform.startswith("linux") and os.geteuid() == 0


def hostprep_argument_probes(h):
    """Refusals decided from the arguments alone: before the root check, so
    they are proven on every OS; a refused run prints nothing on stdout."""
    bashp = bash()
    if not bashp:
        h.not_proven("hostprep-args", "bash not found")
        return
    base = [bashp, HOSTPREP, "--path", "/tmp/p3v-e-never-created", "--uid", "1000", "--gid", "1000"]

    def call(*extra):
        return subprocess.run(base + list(extra), capture_output=True, text=True, env=dict(HP_MIN_ENV))

    cases = [
        ("with-vpn-without-profile", ["--with-vpn"], "requires at least one --vpn-profile"),
        ("profile-without-with-vpn", ["--vpn-profile", "corp1"], "--vpn-profile requires --with-vpn"),
        ("reserved-route-init", ["--with-vpn", "--vpn-profile", "route-init"], "must not be the reserved name"),
        ("bad-id", ["--with-vpn", "--vpn-profile", "Corp1"], "must match ^[a-z][a-z0-9-]{1,31}$"),
        ("duplicate-profile", ["--with-vpn", "--vpn-profile", "corp1", "--vpn-profile", "corp1"], "given more than once"),
    ]
    for name, extra, needle in cases:
        proc = call(*extra)
        h.check("hostprep-arg-%s" % name,
                proc.returncode == 1 and needle in proc.stderr and proc.stdout == "",
                "rc=%d stderr=%r stdout=%r" % (proc.returncode, proc.stderr.strip()[-200:], proc.stdout.strip()[-200:]))
    # --- the former unit options: a usage error (exit 2) before the root check
    # and before anything on disk; bare and next to a valid --with-vpn --------
    never_dir = tempfile.mkdtemp(prefix="p3v-e-never-")
    try:
        never = os.path.join(never_dir, "never-created")
        unit_options = (
            ("compose-dir", ["--compose-dir", "/x"]),
            ("env-file", ["--env-file", "/x/.env"]),
            ("compose-file", ["--compose-file", "deploy/compose.vpn.yml"]),
            ("project", ["--project", "p3v-e-stand"]),
            ("health-timeout", ["--health-timeout", "7"]),
            ("revoke-paired", ["--vpn-revoke-paired"]),
        )
        for name, extra in unit_options:
            for label, args in (("bare", list(extra)),
                                ("with-vpn", ["--with-vpn", "--vpn-profile", "corp1"] + list(extra))):
                proc = subprocess.run(base[:base.index("--path") + 1] + [never, "--uid", "1000", "--gid", "1000"] + args,
                                      capture_output=True, text=True, env=dict(HP_MIN_ENV))
                h.check("hostprep-arg-unit-option-%s-%s" % (name, label),
                        proc.returncode == 2 and "usage:" in proc.stderr
                        and proc.stdout == "" and not os.path.lexists(never) and os.listdir(never_dir) == [],
                        "rc=%d stderr=%r stdout=%r" % (proc.returncode, proc.stderr.strip()[-200:], proc.stdout.strip()[-200:]))
    finally:
        shutil.rmtree(never_dir, ignore_errors=True)
    if linux_root():
        h.not_proven("hostprep-arg-valid-reaches-root-check", "runs as root on Linux: the valid-argument path continues into the tree probes")
        return
    proc = call("--with-vpn", "--vpn-profile", "corp1")
    h.check("hostprep-arg-valid-reaches-root-check",
            proc.returncode == 1 and "must run as root" in proc.stderr,
            "rc=%d stderr=%r" % (proc.returncode, proc.stderr.strip()[-200:]))


def hostprep_tree_probes(h):
    """The bundle tree on a real directory: Linux + root only."""
    if not linux_root():
        h.not_proven("hostprep-tree-linux-root",
                     LINUX_ROOT_REASON % (sys.platform, os.geteuid()))
        return
    if not shutil.which("setpriv"):
        h.not_proven("hostprep-tree-linux-root", "setpriv not found in PATH; the P3 probes of host-prep cannot run")
        return
    bashp = bash()
    base = tempfile.mkdtemp(prefix="p3v-e-hp-", dir="/tmp")
    # The private 0700 of mkdtemp would stop the probe made as the user at the
    # first component of the path: the real tree lives under a traversable
    # /var/lib (found by the first run of these probes as root, on the node).
    os.chmod(base, 0o755)
    root = os.path.join(base, "var", "lib", "devbox")
    vpn = os.path.join(root, "services", "vpn")

    def mkdir(rel, mode, uid=0, gid=0):
        path = os.path.join(root, rel)
        os.makedirs(path, exist_ok=True)
        os.chown(path, uid, gid)
        os.chmod(path, mode)
        return path

    def put(rel, data, mode, uid=0, gid=0):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        write_bytes(path, data)
        os.chown(path, uid, gid)
        os.chmod(path, mode)
        return path

    def hp(*extra):
        return subprocess.run([bashp, HOSTPREP, "--path", root, "--uid", "1000", "--gid", "1000"] + list(extra),
                              capture_output=True, text=True, env=dict(HP_MIN_ENV))

    try:
        os.makedirs(root, mode=0o755)
        os.chmod(root, 0o755)
        # The tree of a first boot that has already happened (the base run of
        # host-prep made home and workspaces, the container wrote the marker):
        # the writability probe at the end of every run is made as uid/gid of
        # the user against these two directories. (The first run of these probes
        # as root — on the node — showed that the fixture had neither.)
        mkdir("home", 0o750, 1000, 1000)
        mkdir("workspaces", 0o750, 1000, 1000)
        mkdir("system", 0o700)
        put("system/identity", b"schema=1\nuid=1000\ngid=1000\n", 0o600)
        marker = "identity marker verified"
        with_vpn = ("--with-vpn", "--vpn-profile", "corp1")

        # --- --with-vpn without the marker: the early exit, nothing under vpn --
        os.rename(os.path.join(root, "system", "identity"), os.path.join(base, "identity.saved"))
        proc = hp(*with_vpn)
        h.check("hostprep-vpn-no-marker-no-tree",
                proc.returncode == 0 and not os.path.exists(vpn) and "deferred until the identity marker" in proc.stdout,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-200:], proc.stderr[-200:]))
        os.rename(os.path.join(base, "identity.saved"), os.path.join(root, "system", "identity"))

        # --- first run: directories created, the manifest is NOT READY (exit 1) --
        proc = hp(*with_vpn)
        h.check("hostprep-vpn-tree-created-not-ready",
                proc.returncode == 1 and marker in proc.stdout
                and "NOT READY: missing %s/manifests/corp1.yaml" % vpn in proc.stdout
                and "with-vpn: the bundle directories are prepared" in proc.stderr,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))
        for rel, mode in (("services/vpn", 0o700), ("services/vpn/route-init", 0o700), ("services/vpn/manifests", 0o700),
                          ("services/vpn/corp1", 0o700), ("services/vpn/corp1/driver", 0o700)):
            path = os.path.join(root, rel)
            st = os.lstat(path)
            h.check("hostprep-vpn-dir-%s" % rel.replace("/", "-"),
                    stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == mode and st.st_uid == 0 and st.st_gid == 0,
                    "mode=%o uid=%d gid=%d" % (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid))
        h.check("hostprep-vpn-only-requested-profiles", not os.path.lexists(os.path.join(vpn, "corp2")))

        # --- the state directory: an existing root-owned directory with another
        # mode (the container engine of the panel delivery creates it 0755) is
        # brought to 0700 — on a NOT READY run too (directories are prepared
        # before that exit) — and the correction is not repeated on the next run.
        # Nothing of a unit is printed and no unit is touched: the run has no
        # compose-project inputs at all. ---------------------------------------
        state_dir = os.path.join(vpn, "route-init")
        os.chmod(state_dir, 0o755)
        proc = hp(*with_vpn)
        h.check("hostprep-vpn-state-dir-mode-normalised",
                proc.returncode == 1 and mode_of(state_dir) == 0o700
                and "adjusted %s: brought to 0:0 700 (the state directory; non-recursive)" % state_dir in proc.stdout
                and "refusing without automatic correction" not in proc.stderr
                and "NOT READY: missing %s/manifests/corp1.yaml" % vpn in proc.stdout,
                "rc=%d out=%r err=%r mode=%o" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:], mode_of(state_dir)))
        proc2 = hp(*with_vpn)
        h.check("hostprep-vpn-state-dir-normalisation-not-repeated",
                "adjusted" not in proc2.stdout and "ok %s (0:0 700)" % state_dir in proc2.stdout
                and mode_of(state_dir) == 0o700 and proc2.returncode == 1,
                "rc=%d out=%r" % (proc2.returncode, proc2.stdout[-300:]))

        # --- deliver the files: READY, idempotent rerun; no WARN about a unit --
        put("services/samba/config/samba.yml", b"# synthetic stand config\n", 0o600)
        put("services/sftpgo/config/bootstrap.json", b"{}\n", 0o640, 1000, 1000)
        put("services/vpn/manifests/corp1.yaml", b"schema: 1\nprofile:\n  id: corp1\n", 0o600)
        proc = hp(*with_vpn)
        h.check("hostprep-vpn-ready",
                proc.returncode == 0 and "READY: %s/manifests/corp1.yaml" % vpn in proc.stdout
                and "WARN" not in proc.stdout and "unit" not in proc.stdout and "done." in proc.stdout,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))
        proc2 = hp(*with_vpn)
        h.check("hostprep-vpn-idempotent",
                proc2.returncode == 0 and "created %s" % vpn not in proc2.stdout and proc2.stdout == proc.stdout,
                "rc=%d out=%r" % (proc2.returncode, proc2.stdout[-300:]))

        # --- refusals before any mutation: the damage is named, and the tree
        # (every entry with its mode, owner and size) is byte-for-byte the same
        # after the refused run; the second requested profile is not created. --
        def snapshot():
            entries = []
            for dirpath, dirnames, filenames in os.walk(root):
                for name in dirnames + filenames:
                    path = os.path.join(dirpath, name)
                    st = os.lstat(path)
                    entries.append((os.path.relpath(path, root), stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_size))
            return sorted(entries)

        def refuses(name, mutate, needle, restore):
            mutate()
            before = snapshot()
            try:
                proc = hp("--with-vpn", "--vpn-profile", "corp1", "--vpn-profile", "corp2")
                after = snapshot()
                h.check("hostprep-vpn-refuse-%s" % name,
                        proc.returncode == 1 and needle in proc.stderr and before == after
                        and not os.path.lexists(os.path.join(vpn, "corp2")) and "NOT READY" not in proc.stdout,
                        "rc=%d err=%r mutated=%s corp2=%s" % (proc.returncode, proc.stderr.strip()[-220:],
                                                              before != after, os.path.lexists(os.path.join(vpn, "corp2"))))
            finally:
                restore()

        def add_dir(rel):
            def go():
                os.makedirs(os.path.join(vpn, rel), exist_ok=True)
            return go

        def del_dir(rel):
            def go():
                os.rmdir(os.path.join(vpn, rel))
            return go

        def put_file(rel, data, mode):
            def go():
                path = os.path.join(vpn, rel)
                write_bytes(path, data)
                os.chmod(path, mode)
            return go

        def del_file(rel):
            def go():
                os.unlink(os.path.join(vpn, rel))
            return go

        def set_mode(rel, mode):
            def go():
                os.chmod(os.path.join(vpn, rel), mode)
            return go

        def set_owner(rel, uid, gid):
            def go():
                os.chown(os.path.join(vpn, rel), uid, gid)
            return go

        refuses("unknown-under-profile", add_dir("corp1/extra"), "an entry other than driver exists under", del_dir("corp1/extra"))
        refuses("manifest-at-the-old-place", put_file("corp1/manifest.yaml", b"schema: 1\n", 0o600),
                "an entry other than driver exists under", del_file("corp1/manifest.yaml"))
        refuses("unknown-in-manifests", put_file("manifests/other.yaml", b"schema: 1\n", 0o600),
                "an entry other than corp1.yaml corp2.yaml exists under", del_file("manifests/other.yaml"))
        refuses("unknown-at-bundle-root", add_dir("stray"), "an entry other than route-init manifests corp1 corp2 exists under", del_dir("stray"))
        refuses("unknown-under-route-init", put_file("route-init/other.json", b"{}\n", 0o600),
                "an entry other than original-default.json readiness.json exists under", del_file("route-init/other.json"))
        # The exception is the MODE of the state directory only: its owner, like
        # every other owner and every other mode, is damage and is refused
        # uncorrected (the 0755 above was normalised; this is not).
        refuses("state-dir-wrong-owner", set_owner("route-init", 1000, 1000),
                "route-init' has actual owner '1000 1000', expected '0 0'; the owner is not corrected; refusing",
                set_owner("route-init", 0, 0))

        def symlinked_profile():
            os.symlink("/etc", os.path.join(vpn, "corp2"))

        symlinked_profile()
        proc = hp("--with-vpn", "--vpn-profile", "corp1", "--vpn-profile", "corp2")
        h.check("hostprep-vpn-refuse-symlink-profile",
                proc.returncode == 1 and "derived directory '%s/corp2' is a symlink" % vpn in proc.stderr
                and os.path.islink(os.path.join(vpn, "corp2")),
                "rc=%d err=%r" % (proc.returncode, proc.stderr.strip()[-220:]))
        os.unlink(os.path.join(vpn, "corp2"))
        os.symlink("/etc", os.path.join(vpn, "link"))
        proc = hp("--with-vpn", "--vpn-profile", "corp1")
        h.check("hostprep-vpn-refuse-symlink-at-root",
                proc.returncode == 1 and "unknown state: an entry other than route-init manifests corp1 exists under" in proc.stderr,
                "rc=%d err=%r" % (proc.returncode, proc.stderr.strip()[-220:]))
        os.unlink(os.path.join(vpn, "link"))

        refuses("wrong-dir-mode", set_mode("corp1/driver", 0o755), "refusing without automatic correction", set_mode("corp1/driver", 0o700))
        # The bundle root follows the state directory's rule (the engine creates
        # it 0755 as well): owned by root it is brought to 0700 — not again on
        # the next run; another owner is damage and is refused uncorrected.
        os.chmod(vpn, 0o755)
        proc = hp(*with_vpn)
        h.check("hostprep-vpn-bundle-root-mode-normalised",
                proc.returncode == 0 and mode_of(vpn) == 0o700
                and "adjusted %s: brought to 0:0 700 (the bundle root; non-recursive)" % vpn in proc.stdout
                and "refusing without automatic correction" not in proc.stderr and "done." in proc.stdout,
                "rc=%d out=%r err=%r mode=%o" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:], mode_of(vpn)))
        proc2 = hp(*with_vpn)
        h.check("hostprep-vpn-bundle-root-normalisation-not-repeated",
                "adjusted" not in proc2.stdout and "ok %s (0:0 700)" % vpn in proc2.stdout
                and mode_of(vpn) == 0o700 and proc2.returncode == 0,
                "rc=%d out=%r" % (proc2.returncode, proc2.stdout[-300:]))
        refuses("bundle-root-wrong-owner", set_owner("", 1000, 1000),
                "the bundle root '%s' has actual owner '1000 1000', expected '0 0'; the owner is not corrected; refusing" % vpn,
                set_owner("", 0, 0))
        refuses("wrong-manifests-dir-mode", set_mode("manifests", 0o755), "refusing without automatic correction", set_mode("manifests", 0o700))
        refuses("wrong-manifest-mode", set_mode("manifests/corp1.yaml", 0o644),
                "corp1.yaml' has actual owner/mode '0 0 644', expected '0 0 600'", set_mode("manifests/corp1.yaml", 0o600))
        saved = read_bytes(os.path.join(vpn, "manifests", "corp1.yaml"))
        refuses("empty-manifest", put_file("manifests/corp1.yaml", b"", 0o600), "is empty; expected a non-empty root-owned file",
                put_file("manifests/corp1.yaml", saved, 0o600))
        refuses("driver-file-mode", put_file("corp1/driver/auth", b"a\nb\n", 0o644),
                "driver/auth' has actual owner/mode '0 0 644', expected '0 0 600'", del_file("corp1/driver/auth"))
        refuses("driver-file-empty", put_file("corp1/driver/auth", b"", 0o600), "is empty; expected a non-empty root-owned file",
                del_file("corp1/driver/auth"))
        refuses("driver-file-odd-name", put_file("corp1/driver/a b.txt", b"x\n", 0o600),
                "not a plain [A-Za-z0-9._-] file exists under", del_file("corp1/driver/a b.txt"))
        refuses("driver-subdirectory", add_dir("corp1/driver/sub"), "not a plain [A-Za-z0-9._-] file exists under", del_dir("corp1/driver/sub"))
        refuses("readiness-mode", put_file("route-init/readiness.json", b"{}\n", 0o600),
                "readiness.json' has actual owner/mode '0 0 600', expected '0 0 644'", del_file("route-init/readiness.json"))
        # A correct driver file and correct state files pass; a second profile joins.
        put("services/vpn/corp1/driver/auth", b"synthetic-user\nsynthetic-pass\n", 0o600)
        put("services/vpn/route-init/original-default.json", b'{"schema": 1}\n', 0o600)
        put("services/vpn/route-init/readiness.json", b'{"schema": 1, "state": "enabled"}\n', 0o644)
        proc = hp(*with_vpn)
        h.check("hostprep-vpn-ready-with-driver-and-state",
                proc.returncode == 0 and "ok %s/corp1/driver/auth (0:0 600; contents not read)" % vpn in proc.stdout and "done." in proc.stdout,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))

        # --- a second profile joins; the manifest of the second is NOT READY --
        proc = hp("--with-vpn", "--vpn-profile", "corp1", "--vpn-profile", "corp2")
        h.check("hostprep-vpn-second-profile-not-ready",
                proc.returncode == 1 and "NOT READY: missing %s/manifests/corp2.yaml" % vpn in proc.stdout
                and mode_of(os.path.join(vpn, "corp2")) == 0o700 and mode_of(os.path.join(vpn, "corp2", "driver")) == 0o700,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))

        # --- without --with-vpn: vpn is tolerated, not created, not inspected ---
        put("services/vpn/stray-file", b"x\n", 0o600)
        proc = hp()
        h.check("hostprep-vpn-tolerated-without-flag",
                proc.returncode == 0 and "done." in proc.stdout and "unknown state" not in proc.stderr
                and "NOT READY" not in proc.stdout,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-200:], proc.stderr[-200:]))
        os.unlink(os.path.join(vpn, "stray-file"))
        os.symlink("/etc", os.path.join(vpn, "link"))
        proc = hp()
        # Without --with-vpn the bundle directory is not inspected at all: a
        # symlink inside it is tolerated like the stray file (the directory is
        # mounted by the VPN variants only). The first run of these probes as
        # root — on the node — showed that the earlier expectation (a refusal)
        # contradicted the script's own contract; the script itself is unchanged
        # since stage A.
        h.check("hostprep-vpn-symlink-inside-tolerated-without-flag",
                proc.returncode == 0 and "done." in proc.stdout and "unknown state" not in proc.stderr,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-200:], proc.stderr[-200:]))
        os.unlink(os.path.join(vpn, "link"))
        # A symlinked services/vpn itself is refused in every mode.
        os.rename(vpn, os.path.join(base, "vpn.real"))  # out of services/: no unexpected entry next to the symlink
        os.symlink("/etc", vpn)
        proc = hp()
        h.check("hostprep-vpn-symlinked-services-vpn-refused-without-flag",
                proc.returncode == 1 and "'%s' is a symlink" % vpn in proc.stderr,
                "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        os.unlink(vpn)
        os.rename(os.path.join(base, "vpn.real"), vpn)
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------
# BEHAVIOURAL: deploy/vpn/bundle.py (receive on temporary trees, push via the
# ssh double).
# ---------------------------------------------------------------------------

AUTH = b"synthetic-user\nsynthetic-pass\n"
OTHER = b"another-user\nanother-pass\n"
MANIFEST = b"schema: 1\nprofile:\n  id: corp1\n"


def bundle_probes(h):
    import hashlib
    sha = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731
    secrets = (AUTH, OTHER, sha(AUTH).encode(), sha(OTHER).encode(), b"synthetic-user", b"another-pass")

    def quiet(proc):
        return leaky(proc.stdout, secrets) is None and leaky(proc.stderr, secrets) is None

    def no_tmp(path):
        return not [n for n in os.listdir(path) if ".tmp." in n]

    # --- receive: every verdict, on temporary trees with --dest-root ------------
    root = bundle_tree()
    driver = os.path.join(root, "var/lib/devbox/services/vpn/corp1/driver")
    manifests = os.path.join(root, "var/lib/devbox/services/vpn/manifests")
    proc = receive(root, AUTH)
    h.check("bundle-receive-match", proc.returncode == 0 and proc.stdout == b"MATCH\n" and quiet(proc)
            and read_bytes(os.path.join(driver, "auth")) == AUTH and mode_of(os.path.join(driver, "auth")) == 0o600
            and no_tmp(driver), "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout, proc.stderr[-200:]))
    proc = receive(root, AUTH)
    h.check("bundle-receive-unchanged", proc.returncode == 0 and proc.stdout == b"UNCHANGED\n" and quiet(proc), "rc=%d out=%r" % (proc.returncode, proc.stdout))
    proc = receive(root, OTHER)
    h.check("bundle-receive-refuse-exists", proc.returncode == 4 and proc.stdout == b"REFUSE exists\n" and quiet(proc)
            and read_bytes(os.path.join(driver, "auth")) == AUTH and no_tmp(driver), "rc=%d out=%r" % (proc.returncode, proc.stdout))
    proc = receive(root, OTHER, rotate=True)
    h.check("bundle-receive-rotated", proc.returncode == 0 and proc.stdout == b"ROTATED\n" and quiet(proc)
            and read_bytes(os.path.join(driver, "auth")) == OTHER and os.listdir(driver) == ["auth"]
            and mode_of(os.path.join(driver, "auth")) == 0o600, "rc=%d out=%r files=%r" % (proc.returncode, proc.stdout, os.listdir(driver)))
    proc = receive(root, b"a\nb\nc\n", rotate=True)
    h.check("bundle-receive-format-auth", proc.returncode == 3 and proc.stdout == b"FORMAT\n" and quiet(proc)
            and read_bytes(os.path.join(driver, "auth")) == OTHER, "rc=%d out=%r" % (proc.returncode, proc.stdout))
    for name, data in (("empty", b""), ("nul", b"user\x00\npass\n"), ("one-line", b"only-one-line\n"),
                       ("cr", b"user\r\npass\n"), ("blank-first", b"\npass\n")):
        proc = receive(root, data, rotate=True)
        h.check("bundle-receive-format-auth-%s" % name, proc.returncode == 3 and proc.stdout == b"FORMAT\n" and quiet(proc),
                "rc=%d out=%r" % (proc.returncode, proc.stdout))
    proc = receive(root, AUTH, frame=frame_of(AUTH, "0" * 64))
    h.check("bundle-receive-mismatch", proc.returncode == 2 and proc.stdout == b"MISMATCH\n" and quiet(proc)
            and read_bytes(os.path.join(driver, "auth")) == OTHER and no_tmp(driver), "rc=%d out=%r" % (proc.returncode, proc.stdout))
    for name, frame in (("truncated", b"abc"), ("bad-hash", b"ZZ\n5\nhello"), ("bad-length", b"%s\nx5\nhello" % sha(b"hello").encode()),
                        ("short-body", b"%s\n10\nhello" % sha(b"hello").encode()), ("trailing", frame_of(b"hello") + b"x"),
                        ("huge", b"%s\n999999999\n" % sha(b"x").encode())):
        # (an empty frame is a FORMAT verdict of the slot, see the format list above)
        proc = receive(root, AUTH, frame=frame, rotate=True)
        h.check("bundle-receive-frame-%s" % name,
                proc.returncode == 1 and proc.stdout.startswith(b"ERROR frame:") and quiet(proc) and no_tmp(driver),
                "rc=%d out=%r" % (proc.returncode, proc.stdout))
    proc = receive(root, AUTH, slot="driver-config")
    h.check("bundle-receive-driver-config-needs-name", proc.returncode == 1 and b"ERROR slot driver-config needs --name" in proc.stdout,
            "rc=%d out=%r" % (proc.returncode, proc.stdout))
    before = sorted(os.listdir(driver))
    for name in ("../x", "a/b", ".hidden", "x y", "", "..", "auth "):
        proc = receive(root, b"client\ndev tap\n", slot="driver-config", name=name)
        h.check("bundle-receive-bad-name-%s" % (name or "empty").replace("/", "_").replace("..", "up"),
                proc.returncode == 1 and proc.stdout.startswith(b"ERROR") and sorted(os.listdir(driver)) == before,
                "rc=%d out=%r files=%r" % (proc.returncode, proc.stdout, sorted(os.listdir(driver))))
    proc = receive(root, b"client\ndev tap\n", slot="driver-config", name="corp1.ovpn")
    h.check("bundle-receive-driver-config-match", proc.returncode == 0 and proc.stdout == b"MATCH\n" and quiet(proc)
            and read_bytes(os.path.join(driver, "corp1.ovpn")) == b"client\ndev tap\n", "rc=%d out=%r" % (proc.returncode, proc.stdout))
    manifests = os.path.join(root, "var/lib/devbox/services/vpn/manifests")
    proc = receive(root, MANIFEST, slot="manifest")
    h.check("bundle-receive-manifest-match", proc.returncode == 0 and proc.stdout == b"MATCH\n" and quiet(proc)
            and read_bytes(os.path.join(manifests, "corp1.yaml")) == MANIFEST
            and mode_of(os.path.join(manifests, "corp1.yaml")) == 0o600 and os.listdir(manifests) == ["corp1.yaml"]
            and not os.path.exists(os.path.join(root, "var/lib/devbox/services/vpn/corp1/manifest.yaml")),
            "rc=%d out=%r files=%r" % (proc.returncode, proc.stdout, os.listdir(manifests)))
    proc = receive(root, MANIFEST, slot="manifest", name="corp1.yaml")
    h.check("bundle-receive-manifest-own-name-accepted", proc.returncode == 0 and proc.stdout == b"UNCHANGED\n", "rc=%d out=%r" % (proc.returncode, proc.stdout))
    proc = receive(root, MANIFEST, slot="manifest", name="other.yaml")
    h.check("bundle-receive-manifest-name-fixed", proc.returncode == 1 and b"ERROR slot manifest writes corp1.yaml; --name 'other.yaml' is not accepted" in proc.stdout
            and os.listdir(manifests) == ["corp1.yaml"], "rc=%d out=%r" % (proc.returncode, proc.stdout))
    # The manifest slot needs its own directory: absent, nothing is created.
    root_m = bundle_tree()
    shutil.rmtree(os.path.join(root_m, "var/lib/devbox/services/vpn/manifests"))
    proc = receive(root_m, MANIFEST, slot="manifest")
    h.check("bundle-receive-manifests-dir-not-created", proc.returncode == 1 and b"vpn/manifests is missing" in proc.stdout
            and not os.path.exists(os.path.join(root_m, "var/lib/devbox/services/vpn/manifests")),
            "rc=%d out=%r" % (proc.returncode, proc.stdout))
    shutil.rmtree(root_m, ignore_errors=True)
    # The driver slots do not need manifests/, and the manifest slot does not need <id>/.
    root_d = bundle_tree()
    shutil.rmtree(os.path.join(root_d, "var/lib/devbox/services/vpn/manifests"))
    proc = receive(root_d, AUTH)
    h.check("bundle-receive-driver-slot-without-manifests", proc.returncode == 0 and proc.stdout == b"MATCH\n", "rc=%d out=%r" % (proc.returncode, proc.stdout))
    shutil.rmtree(root_d, ignore_errors=True)
    proc = receive(root, b"", slot="manifest")
    h.check("bundle-receive-manifest-empty-format", proc.returncode == 3 and proc.stdout == b"FORMAT\n", "rc=%d out=%r" % (proc.returncode, proc.stdout))
    # --- the strict layout: nothing is created, damage is refused -----------------
    root2 = bundle_tree()
    shutil.rmtree(os.path.join(root2, "var/lib/devbox/services/vpn/corp2"), ignore_errors=True)
    proc = receive(root2, AUTH, profile="corp2")
    h.check("bundle-receive-missing-dir-not-created",
            proc.returncode == 1 and b"ERROR" in proc.stdout and b"is missing" in proc.stdout
            and not os.path.exists(os.path.join(root2, "var/lib/devbox/services/vpn/corp2")),
            "rc=%d out=%r" % (proc.returncode, proc.stdout))
    os.chmod(os.path.join(root2, "var/lib/devbox/services/vpn/corp1/driver"), 0o755)
    proc = receive(root2, AUTH)
    h.check("bundle-receive-slot-dir-mode", proc.returncode == 1 and b"has mode 0755, expected 0700" in proc.stdout,
            "rc=%d out=%r" % (proc.returncode, proc.stdout))
    os.chmod(os.path.join(root2, "var/lib/devbox/services/vpn/corp1/driver"), 0o700)
    os.chmod(os.path.join(root2, "var/lib/devbox/services/vpn/manifests"), 0o755)
    proc = receive(root2, MANIFEST, slot="manifest")
    h.check("bundle-receive-manifests-dir-mode", proc.returncode == 1 and b"vpn/manifests has mode 0755, expected 0700" in proc.stdout,
            "rc=%d out=%r" % (proc.returncode, proc.stdout))
    os.chmod(os.path.join(root2, "var/lib/devbox/services/vpn/manifests"), 0o700)
    os.rename(os.path.join(root2, "var/lib/devbox/services/vpn/manifests"), os.path.join(root2, "manifests.real"))
    os.symlink(os.path.join(root2, "manifests.real"), os.path.join(root2, "var/lib/devbox/services/vpn/manifests"))
    proc = receive(root2, MANIFEST, slot="manifest")
    h.check("bundle-receive-manifests-dir-symlink", proc.returncode == 1 and b"vpn/manifests is a symlink" in proc.stdout, "rc=%d out=%r" % (proc.returncode, proc.stdout))
    os.unlink(os.path.join(root2, "var/lib/devbox/services/vpn/manifests"))
    os.rename(os.path.join(root2, "manifests.real"), os.path.join(root2, "var/lib/devbox/services/vpn/manifests"))
    os.rename(os.path.join(root2, "var/lib/devbox/services/vpn/corp1/driver"), os.path.join(root2, "driver.real"))
    os.symlink(os.path.join(root2, "driver.real"), os.path.join(root2, "var/lib/devbox/services/vpn/corp1/driver"))
    proc = receive(root2, AUTH)
    h.check("bundle-receive-slot-dir-symlink", proc.returncode == 1 and b"is a symlink" in proc.stdout, "rc=%d out=%r" % (proc.returncode, proc.stdout))
    os.unlink(os.path.join(root2, "var/lib/devbox/services/vpn/corp1/driver"))
    os.rename(os.path.join(root2, "driver.real"), os.path.join(root2, "var/lib/devbox/services/vpn/corp1/driver"))
    dest = os.path.join(root2, "var/lib/devbox/services/vpn/corp1/driver/auth")
    write_bytes(dest, OTHER)
    os.chmod(dest, 0o644)
    proc = receive(root2, AUTH, rotate=True)
    h.check("bundle-receive-dest-mode", proc.returncode == 1 and b"has mode 0644, expected 0600" in proc.stdout and read_bytes(dest) == OTHER,
            "rc=%d out=%r" % (proc.returncode, proc.stdout))
    os.chmod(dest, 0o600)
    os.unlink(dest)
    os.symlink("/etc/passwd", dest)
    proc = receive(root2, AUTH, rotate=True)
    h.check("bundle-receive-dest-symlink", proc.returncode == 1 and b"ERROR" in proc.stdout and os.path.islink(dest),
            "rc=%d out=%r" % (proc.returncode, proc.stdout))
    os.unlink(dest)
    for bad in ("Route-init", "corp1/x", "c", "corp1/../corp2"):
        proc = receive(root2, AUTH, profile=bad)
        h.check("bundle-receive-bad-profile-%s" % bad.replace("/", "_").replace("..", "up"),
                proc.returncode == 1 and b"ERROR --profile" in proc.stdout, "rc=%d out=%r" % (proc.returncode, proc.stdout))
    # --- the root check is live unless the test seam is used --------------------
    if os.geteuid() == 0:
        h.not_proven("bundle-receive-root-check", "runs as root: the refusal of a non-root receive cannot be observed")
    else:
        proc = subprocess.run([PYTHON, "-I", BUNDLE, "receive", "--host-path", "/var/lib/devbox", "--profile", "corp1",
                               "--slot", "auth"], input=frame_of(AUTH), capture_output=True)
        h.check("bundle-receive-root-check", proc.returncode == 1 and b"ERROR receive must run as root" in proc.stdout,
                "rc=%d out=%r" % (proc.returncode, proc.stdout))
    shutil.rmtree(root, ignore_errors=True)
    shutil.rmtree(root2, ignore_errors=True)

    # --- push through the ssh double: the frame, the command line, the relay ----
    base, box = sandbox_dir("bundle")
    try:
        case = os.path.join(base, "case")
        os.mkdir(case)
        source = os.path.join(base, "source-auth")
        write_bytes(source, AUTH)
        os.chmod(source, 0o600)
        env = env_with_path(box, {"P3V_SSH_CASE": case})
        cmd = [PYTHON, "-I", BUNDLE, "push", "--node", "node-alias", "--repo-on-node", "/opt/g9s-devbox",
               "--host-path", "/var/lib/devbox", "--profile", "corp1", "--slot", "auth", "--source", source]
        proc = subprocess.run(cmd, capture_output=True, env=env)
        argv = read(os.path.join(case, "argv.log")).splitlines()
        frame = read_bytes(os.path.join(case, "stdin.bin"))
        h.check("bundle-push-relays-verdict", proc.returncode == 0 and proc.stdout == b"MATCH\n" and quiet(proc)
                and argv[:2] == ["-T", "node-alias"], "rc=%d out=%r err=%r argv=%r" % (proc.returncode, proc.stdout, proc.stderr[-200:], argv[:3]))
        h.check("bundle-push-frame", frame == frame_of(AUTH) and len(argv) == 3, "frame=%r argv=%r" % (frame[:80], argv))
        remote = argv[2] if len(argv) == 3 else ""
        want = ("sudo -n python3 -I /opt/g9s-devbox/deploy/vpn/bundle.py receive --host-path /var/lib/devbox "
                "--profile corp1 --slot auth --name auth")
        h.check("bundle-push-remote-command", remote == want, "remote=%r" % remote)
        h.check("bundle-push-no-double-fail", not any(l.startswith("double-fail") for l in argv), "argv=%r" % argv)
        # rotate reaches the remote side; driver-config carries its name
        for slot, name, data in (("driver-config", "corp1.ovpn", b"client\ndev tap\n"), ("manifest", "corp1.yaml", MANIFEST)):
            src = os.path.join(base, "source-" + slot)
            write_bytes(src, data)
            proc = subprocess.run(cmd[:cmd.index("--slot") + 1] + [slot, "--name", name, "--source", src, "--rotate"],
                                  capture_output=True, env=env)
            remote = read(os.path.join(case, "argv.log")).splitlines()[-1]
            h.check("bundle-push-remote-%s" % slot,
                    proc.returncode == 0 and proc.stdout == b"MATCH\n"
                    and remote == want.replace("--slot auth --name auth", "--slot %s --name %s --rotate" % (slot, name)),
                    "rc=%d out=%r remote=%r" % (proc.returncode, proc.stdout, remote))
        # the verdicts and exit codes of the node side are relayed unchanged
        for verdict, rc_file, want_rc in ((b"MISMATCH\n", 2, 2), (b"FORMAT\n", 3, 3), (b"REFUSE exists\n", 4, 4),
                                          (b"ROTATED\n", 0, 0), (b"UNCHANGED\n", 0, 0), (b"ERROR destination x has mode 0644, expected 0600\n", 0, 1)):
            write_bytes(os.path.join(case, "stdout.txt"), verdict)
            write_text(os.path.join(case, "rc"), str(rc_file))
            proc = subprocess.run(cmd, capture_output=True, env=env)
            h.check("bundle-push-relay-%s" % verdict.strip().decode().replace(" ", "-")[:24],
                    proc.returncode == want_rc and proc.stdout == verdict, "rc=%d out=%r" % (proc.returncode, proc.stdout))
        write_bytes(os.path.join(case, "stdout.txt"), b"Welcome to the node\nMATCH\n")
        write_text(os.path.join(case, "rc"), "0")
        proc = subprocess.run(cmd, capture_output=True, env=env)
        h.check("bundle-push-only-the-verdict-is-printed", proc.returncode == 0 and proc.stdout == b"MATCH\n", "rc=%d out=%r" % (proc.returncode, proc.stdout))
        os.unlink(os.path.join(case, "stdout.txt"))
        write_text(os.path.join(case, "rc"), "255")
        proc = subprocess.run(cmd, capture_output=True, env=env)
        h.check("bundle-push-transport-error", proc.returncode == 1 and proc.stdout == b"ERROR transport: ssh exited 255 without a verdict line\n",
                "rc=%d out=%r" % (proc.returncode, proc.stdout))
        os.unlink(os.path.join(case, "rc"))
        # a bad source and a bad format are refused before anything is sent
        calls_before = read(os.path.join(case, "argv.log"))
        proc = subprocess.run(cmd[:-1] + [os.path.join(base, "missing")], capture_output=True, env=env)
        h.check("bundle-push-missing-source", proc.returncode == 1 and proc.stdout == b"" and b"cannot read the source" in proc.stderr
                and read(os.path.join(case, "argv.log")) == calls_before, "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout, proc.stderr[-200:]))
        bad = os.path.join(base, "bad-auth")
        write_bytes(bad, b"a\nb\nc\n")
        proc = subprocess.run(cmd[:-1] + [bad], capture_output=True, env=env)
        h.check("bundle-push-format-before-transport", proc.returncode == 3 and proc.stdout == b"FORMAT\n"
                and read(os.path.join(case, "argv.log")) == calls_before, "rc=%d out=%r" % (proc.returncode, proc.stdout))
        # --- mutation self-tests: broken copies executed against the same tree ---
        root3 = bundle_tree()
        work = os.path.join(base, "mut")
        os.mkdir(work)
        # A copy of bundle.py must sit at deploy/vpn depth: it locates vpnlib
        # relative to its own file (REPO_ROOT/image/vpn).
        os.makedirs(os.path.join(work, "deploy", "vpn"))
        os.makedirs(os.path.join(work, "image"))
        os.symlink(os.path.join(REPO_ROOT, "image", "vpn"), os.path.join(work, "image", "vpn"))
        work = os.path.join(work, "deploy", "vpn")
        mutated = copy_with(BUNDLE, "if existing_sha is not None and not args.rotate:", "if False:", work)
        proc = subprocess.run([PYTHON, "-I", mutated, "receive", "--host-path", "/var/lib/devbox", "--profile", "corp1",
                               "--slot", "auth", "--dest-root", root3], input=frame_of(AUTH), capture_output=True)
        proc2 = subprocess.run([PYTHON, "-I", mutated, "receive", "--host-path", "/var/lib/devbox", "--profile", "corp1",
                                "--slot", "auth", "--dest-root", root3, "--rotate"], input=frame_of(OTHER), capture_output=True)
        h.mutation("bundle-refuse-exists-removed", lambda: not (proc2.returncode == 4 and proc2.stdout == b"REFUSE exists\n"))
        mutated = copy_with(BUNDLE, "if stat.S_IMODE(st.st_mode) != 0o600:", "if False:", work)
        dest = os.path.join(root3, "var/lib/devbox/services/vpn/corp1/driver/auth")
        write_bytes(dest, OTHER)
        os.chmod(dest, 0o644)
        proc = subprocess.run([PYTHON, "-I", mutated, "receive", "--host-path", "/var/lib/devbox", "--profile", "corp1",
                               "--slot", "auth", "--dest-root", root3, "--rotate"], input=frame_of(AUTH), capture_output=True)
        h.mutation("bundle-dest-mode-check-removed", lambda: proc.returncode == 0 and proc.stdout == b"ROTATED\n")
        mutated = copy_with(BUNDLE, 'if slot == "auth" and not vpnlib.check_auth_format(data):', "if False:", work)
        proc = subprocess.run([PYTHON, "-I", mutated, "receive", "--host-path", "/var/lib/devbox", "--profile", "corp1",
                               "--slot", "auth", "--dest-root", root3, "--rotate"], input=frame_of(b"a\nb\nc\n"), capture_output=True)
        h.mutation("bundle-auth-format-check-removed", lambda: proc.returncode == 0 and proc.stdout.startswith(b"ROTATED"))
        mutated = copy_with(BUNDLE, 'if stat.S_IMODE(st.st_mode) != 0o700:', "if False:", work)
        os.chmod(os.path.join(root3, "var/lib/devbox/services/vpn/corp1/driver"), 0o755)
        proc = subprocess.run([PYTHON, "-I", mutated, "receive", "--host-path", "/var/lib/devbox", "--profile", "corp1",
                               "--slot", "auth", "--dest-root", root3, "--rotate"], input=frame_of(AUTH), capture_output=True)
        h.mutation("bundle-slot-dir-mode-check-removed", lambda: proc.returncode == 0)
        mutated = copy_with(BUNDLE, "if hashlib.sha256(data).hexdigest() != sha_hex:", "if False:", work)
        proc = subprocess.run([PYTHON, "-I", mutated, "receive", "--host-path", "/var/lib/devbox", "--profile", "corp1",
                               "--slot", "auth", "--dest-root", root3, "--rotate"], input=frame_of(AUTH, "0" * 64), capture_output=True)
        h.mutation("bundle-frame-hash-check-removed",
                   lambda: not (proc.returncode == 2 and proc.stdout == b"MISMATCH\n"))
        shutil.rmtree(root3, ignore_errors=True)
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------
# BEHAVIOURAL: scripts/vpn-port-baseline.sh on synthetic ss output.
# ---------------------------------------------------------------------------

SS_A = """Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128          192.0.2.1:22        0.0.0.0:*
tcp   LISTEN 0      128             [::]:22           [::]:*
udp   UNCONN 0      0          198.51.100.53:53        0.0.0.0:*
udp   UNCONN 0      0           192.0.2.53:53        0.0.0.0:*
tcp   LISTEN 0      4096         192.0.2.10:2222    0.0.0.0:*
"""
SS_SET_A = ["tcp 192.0.2.1 22", "tcp 192.0.2.10 2222", "tcp [::] 22", "udp 192.0.2.53 53", "udp 198.51.100.53 53"]
SS_B = SS_A.replace("192.0.2.53:53", "192.0.2.53:54").replace("192.0.2.10:2222", "192.0.2.10:8080")


def baseline_probes(h):
    bashp = bash()
    if not bashp:
        h.not_proven("port-baseline", "bash not found")
        return
    base, box = sandbox_dir("ss")
    try:
        ss_input = os.path.join(base, "ss.txt")

        def run(mode, *extra, ss=SS_A, rc=0):
            write_text(ss_input, ss)
            return subprocess.run([bashp, BASELINE, mode] + list(extra), capture_output=True, text=True,
                                  env=env_with_path(box, {"P3V_SS_INPUT": ss_input, "P3V_SS_RC": str(rc)}))

        snap = os.path.join(base, "baseline.txt")
        proc = run("snapshot", "--out", snap)
        lines = read(snap).splitlines()
        h.check("port-baseline-snapshot", proc.returncode == 0 and lines == SS_SET_A
                and "5 listening socket(s) written to %s" % snap in proc.stdout and "users:" not in read(snap)
                and "Process" not in read(snap), "rc=%d out=%r lines=%r" % (proc.returncode, proc.stdout, lines))
        calls = read(ss_input + ".calls").splitlines()
        h.check("port-baseline-ss-form", calls == ["-H -lntu"], "calls=%r" % calls)
        proc = run("compare", "--baseline", snap)
        h.check("port-baseline-same", proc.returncode == 0 and proc.stdout.strip() == "vpn-port-baseline: SAME", "rc=%d out=%r" % (proc.returncode, proc.stdout))
        proc = run("compare", "--baseline", snap, ss=SS_B)
        want = ["vpn-port-baseline: DIFFERS", "vpn-port-baseline: + tcp 192.0.2.10 8080",
                "vpn-port-baseline: - tcp 192.0.2.10 2222", "vpn-port-baseline: + udp 192.0.2.53 54",
                "vpn-port-baseline: - udp 192.0.2.53 53"]
        got = proc.stdout.splitlines()
        h.check("port-baseline-differs", proc.returncode == 1 and got[0] == want[0] and sorted(got[1:]) == sorted(want[1:]),
                "rc=%d out=%r" % (proc.returncode, got))
        h.check("port-baseline-snapshot-untouched-by-compare", read(snap).splitlines() == SS_SET_A)
        proc = run("compare", "--baseline", os.path.join(base, "absent"))
        h.check("port-baseline-missing-baseline", proc.returncode == 3 and "is missing" in proc.stderr, "rc=%d err=%r" % (proc.returncode, proc.stderr))
        proc = run("snapshot", "--out", os.path.join(base, "no-such-dir", "x.txt"))
        h.check("port-baseline-unwritable-snapshot", proc.returncode == 3 and "the baseline is NOT recorded" in proc.stderr
                and not os.path.exists(os.path.join(base, "no-such-dir", "x.txt")), "rc=%d err=%r" % (proc.returncode, proc.stderr))
        proc = run("snapshot", "--out", os.path.join(base, "x.txt"), rc=2)
        h.check("port-baseline-ss-fails", proc.returncode == 3 and "ss -H -lntu failed (rc=2)" in proc.stderr
                and not os.path.exists(os.path.join(base, "x.txt")), "rc=%d err=%r" % (proc.returncode, proc.stderr))
        proc = subprocess.run([bashp, BASELINE], capture_output=True, text=True, env=env_with_path(box))
        h.check("port-baseline-usage", proc.returncode == 2 and "usage:" in proc.stderr, "rc=%d err=%r" % (proc.returncode, proc.stderr))
        empty_box = os.path.join(base, "empty")
        os.mkdir(empty_box)
        proc = subprocess.run([bashp, BASELINE, "snapshot", "--out", os.path.join(base, "y.txt")], capture_output=True, text=True,
                              env=env_with_path(empty_box))
        h.check("port-baseline-ss-absent", proc.returncode == 3 and "ss(1) not found" in proc.stderr, "rc=%d err=%r" % (proc.returncode, proc.stderr))
        # --- mutation self-tests: broken copies against the double -----------------
        work = os.path.join(base, "mut")
        os.mkdir(work)
        mutated = copy_with(BASELINE, "out=$(ss -H -lntu 2>&1)", "out=$(ss -H -lntup 2>&1)", work)
        write_text(ss_input, SS_A)
        proc = subprocess.run([bashp, mutated, "snapshot", "--out", os.path.join(base, "z.txt")], capture_output=True, text=True,
                              env=env_with_path(box, {"P3V_SS_INPUT": ss_input}))
        h.mutation("port-baseline-asks-for-processes", lambda: proc.returncode == 3 and "unexpected arguments: -H -lntup" in proc.stderr)
        mutated = copy_with(BASELINE, 'if [ "$now" = "$base" ]; then', 'if false; then', work)
        write_text(ss_input, SS_A)
        proc = subprocess.run([bashp, mutated, "compare", "--baseline", snap], capture_output=True, text=True,
                              env=env_with_path(box, {"P3V_SS_INPUT": ss_input}))
        h.mutation("port-baseline-same-never-reported", lambda: proc.returncode == 1)
        mutated = copy_with(BASELINE, "    exit 1\n    ;;\n  *) usage ;;", "    exit 0\n    ;;\n  *) usage ;;", work)
        write_text(ss_input, SS_B)
        proc = subprocess.run([bashp, mutated, "compare", "--baseline", snap], capture_output=True, text=True,
                              env=env_with_path(box, {"P3V_SS_INPUT": ss_input}))
        h.mutation("port-baseline-differs-exits-zero", lambda: proc.returncode == 0)
        write_text(ss_input, SS_A)
        proc = subprocess.run([bashp, BASELINE, "compare", "--baseline", snap], capture_output=True, text=True,
                              env=env_with_path(box, {"P3V_SS_INPUT": ss_input}))
        h.check("port-baseline-differs-exit-code-control", proc.returncode == 0, "rc=%d out=%r" % (proc.returncode, proc.stdout))
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------
# BEHAVIOURAL: deploy/vpn/paired-recreate.sh through the docker double.
# ---------------------------------------------------------------------------

PAIRED_RC = {"OK": 0, "UP_FAILED": 10, "HEALTH_TIMEOUT": 20, "HEALTH_UNHEALTHY": 21, "READBACK_FAILED": 30, "PRECONDITION": 3}


def paired_probes(h):
    bashp = bash()
    if not bashp:
        h.not_proven("paired-recreate", "bash not found")
        return
    base, box = sandbox_dir("paired")
    # The node python with the schema stack: the step-0 validation of the
    # manifest set runs through `python3` of the sandbox PATH.
    python3_wrapper(box, PYTHON)
    # The bundle the validation reads: a stand dummy profile as the only manifest.
    host_tree = os.path.join(base, "host")
    manifests = os.path.join(host_tree, "services", "vpn", "manifests")
    os.makedirs(manifests)
    stand_manifest = read(os.path.join(STAND, "profiles", "corp1.yaml"))
    write_text(os.path.join(manifests, "corp1.yaml"), stand_manifest)
    env_file = os.path.join(base, "stand.env")
    write_text(env_file, "DEVBOX_HOST_PATH=%s\nVPN_TRANSIT_SUBNET=%s\n" % (host_tree, STAND_TRANSIT))
    flags = ["--compose-dir", REPO_ROOT, "--env-file", env_file, "--compose-file", "deploy/compose.yml",
             "--project", "g9s-p3v-stand", "--health-timeout", "6"]

    def case(files=None):
        path = os.path.join(base, "case-%d" % (len(os.listdir(base)) + 1))
        os.mkdir(path)
        os.mkdir(os.path.join(path, "out"))
        write_text(os.path.join(path, "expect-project"), "g9s-p3v-stand")
        for name, data in (files or {}).items():
            write_text(os.path.join(path, name), data)
        return path

    def run(path, *extra, box_path=box, script=PAIRED):
        return subprocess.run([bashp, script] + flags + list(extra), capture_output=True, text=True,
                              env=env_with_path(box_path, {"P3V_CASE": path}))

    def calls(path):
        log = os.path.join(path, "out", "calls.log")
        return read(log).splitlines() if os.path.exists(log) else []

    def with_manifest(text):
        """Rewrite the only manifest of the set; returns a restore function."""
        write_text(os.path.join(manifests, "corp1.yaml"), text)
        return lambda: write_text(os.path.join(manifests, "corp1.yaml"), stand_manifest)

    try:
        path = case({"health.seq": "starting\nhealthy\n"})
        proc = run(path)
        got = calls(path)
        h.check("paired-ok", proc.returncode == 0 and proc.stdout.endswith("paired-recreate: RESULT OK\n")
                and got == ["compose -p g9s-p3v-stand --env-file %s -f %s/deploy/compose.yml up -d --force-recreate devbox route-init" % (env_file, REPO_ROOT),
                            "compose -p g9s-p3v-stand --env-file %s -f %s/deploy/compose.yml ps -q devbox" % (env_file, REPO_ROOT),
                            "inspect --format {{.State.Health.Status}} aa11",
                            "inspect --format {{.State.Health.Status}} aa11",
                            "compose -p g9s-p3v-stand --env-file %s -f %s/deploy/compose.yml run --rm --no-deps route-init readback" % (env_file, REPO_ROOT)]
                and "step 0 done: manifest set validated" in proc.stdout and "validate-set: OK 1 profile(s): corp1" in proc.stdout
                and proc.stdout.index("step 0 done") < proc.stdout.index("step 1 done")
                and "step 1 done" in proc.stdout and "step 2 done: devbox healthy after 2s" in proc.stdout
                and "step 3 done" in proc.stdout and not os.path.exists(os.path.join(path, "out", "double-fail.log")),
                "rc=%d out=%r calls=%r" % (proc.returncode, proc.stdout[-400:], got))
        h.check("paired-no-secret-output", "stand.env" not in proc.stdout and host_tree not in proc.stdout + proc.stderr
                and STAND_TRANSIT not in proc.stdout + proc.stderr, "out=%r err=%r" % (proc.stdout, proc.stderr[-200:]))
        # --- FR-9: the manifest set is validated BEFORE up; an invalid set, or a
        # check that cannot run, is PRECONDITION and nothing is started -------------
        for name, text, needle in (
                ("schema", stand_manifest.replace("schema: 1", "schema: 2", 1), "V003"),
                ("limits", stand_manifest.replace('cpus: "0.50"', 'cpus: "9.0"', 1), "V101"),
                # the egress network of the profile crosses the transit network of the env file
                ("transit-clash", stand_manifest.replace("subnet: 100.100.211.0/24", "subnet: " + STAND_TRANSIT, 1), "V031"),
                ("duplicate-key", stand_manifest + "schema: 1\n", "V005")):
            restore = with_manifest(text)
            try:
                path = case({"health.seq": "healthy\n"})
                proc = run(path)
                h.check("paired-invalid-set-%s" % name, proc.returncode == PAIRED_RC["PRECONDITION"]
                        and needle in proc.stderr and "validate-set: REJECTED 1 profile(s)" in proc.stderr
                        and "nothing was started" in proc.stderr and not calls(path),
                        "rc=%d err=%r calls=%r" % (proc.returncode, proc.stderr[-300:], calls(path)))
            finally:
                restore()
        # A set that cannot be checked at all: no manifest directory, an empty
        # one, a non-yaml file, a missing env key, no python3, a python3
        # without the schema stack.
        removed = os.path.join(base, "manifests.saved")
        os.rename(manifests, removed)
        path = case({"health.seq": "healthy\n"})
        proc = run(path)
        h.check("paired-set-uncheckable-no-manifests-dir", proc.returncode == PAIRED_RC["PRECONDITION"]
                and "manifest directory" in proc.stderr and "is missing" in proc.stderr and not calls(path),
                "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        os.mkdir(manifests)
        path = case({"health.seq": "healthy\n"})
        proc = run(path)
        h.check("paired-set-uncheckable-empty-manifests-dir", proc.returncode == PAIRED_RC["PRECONDITION"]
                and "validate-set: startup error" in proc.stderr and not calls(path), "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        write_text(os.path.join(manifests, "notes.txt"), "not a profile\n")
        write_text(os.path.join(manifests, "corp1.yaml"), stand_manifest)
        path = case({"health.seq": "healthy\n"})
        proc = run(path)
        h.check("paired-set-uncheckable-foreign-file", proc.returncode == PAIRED_RC["PRECONDITION"]
                and "validate-set: startup error" in proc.stderr and not calls(path), "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        os.unlink(os.path.join(manifests, "notes.txt"))
        no_key = os.path.join(base, "nokey.env")
        write_text(no_key, "VPN_TRANSIT_SUBNET=%s\n" % STAND_TRANSIT)
        path = case({"health.seq": "healthy\n"})
        proc = run(path, "--env-file", no_key)
        h.check("paired-set-uncheckable-no-host-path", proc.returncode == PAIRED_RC["PRECONDITION"]
                and "names no DEVBOX_HOST_PATH" in proc.stderr and not calls(path), "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        write_text(no_key, "DEVBOX_HOST_PATH=%s\n" % host_tree)
        path = case({"health.seq": "healthy\n"})
        proc = run(path, "--env-file", no_key)
        h.check("paired-set-uncheckable-no-transit", proc.returncode == PAIRED_RC["PRECONDITION"]
                and "names no VPN_TRANSIT_SUBNET" in proc.stderr and not calls(path), "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        no_python = os.path.join(base, "no-python")
        os.mkdir(no_python)
        shutil.copyfile(os.path.join(FIX, "docker"), os.path.join(no_python, "docker"))
        os.chmod(os.path.join(no_python, "docker"), 0o755)
        path = case({"health.seq": "healthy\n"})
        proc = run(path, box_path=no_python)
        h.check("paired-set-uncheckable-no-python3", proc.returncode == PAIRED_RC["PRECONDITION"]
                and "python3 not found" in proc.stderr and not calls(path), "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        system_python = "/usr/bin/python3"
        if not os.path.exists(system_python):
            h.not_proven("paired-set-uncheckable-python-without-schema-stack", "no /usr/bin/python3 on this host")
        else:
            probe = subprocess.run([system_python, "-I", "-c", "import yaml, jsonschema"], capture_output=True)
            if probe.returncode == 0:
                h.not_proven("paired-set-uncheckable-python-without-schema-stack", "the system python3 has the schema stack; the refusal cannot be observed")
            else:
                bare = os.path.join(base, "bare-python")
                os.mkdir(bare)
                shutil.copyfile(os.path.join(FIX, "docker"), os.path.join(bare, "docker"))
                os.chmod(os.path.join(bare, "docker"), 0o755)
                python3_wrapper(bare, system_python)
                path = case({"health.seq": "healthy\n"})
                proc = run(path, box_path=bare)
                h.check("paired-set-uncheckable-python-without-schema-stack",
                        proc.returncode == PAIRED_RC["PRECONDITION"] and "validate-set: startup error" in proc.stderr
                        and "python3-yaml and python3-jsonschema" in proc.stderr,
                        "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        path = case({"health.seq": "healthy\n", "up.rc": "1\n"})
        proc = run(path)
        h.check("paired-up-failed", proc.returncode == PAIRED_RC["UP_FAILED"] and "step 1 failed" in proc.stderr
                and len(calls(path)) == 1, "rc=%d err=%r calls=%r" % (proc.returncode, proc.stderr[-200:], calls(path)))
        path = case({"health.seq": "healthy\n", "ps.devbox.rc": "1\n", "devbox.cid": ""})
        proc = run(path)
        h.check("paired-no-container-id", proc.returncode == PAIRED_RC["HEALTH_UNHEALTHY"] and "no container id for service devbox" in proc.stderr
                and len(calls(path)) == 2, "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        path = case({"health.seq": "starting\n", "inspect.rc": "0\n"})
        proc = run(path, "--health-timeout", "2")
        h.check("paired-health-timeout", proc.returncode == PAIRED_RC["HEALTH_TIMEOUT"] and "not healthy within 2s (last status: starting)" in proc.stderr
                and len(calls(path)) == 4, "rc=%d err=%r calls=%r" % (proc.returncode, proc.stderr[-200:], calls(path)))
        path = case({"health.seq": "starting\nunhealthy\n"})
        proc = run(path)
        h.check("paired-health-unhealthy", proc.returncode == PAIRED_RC["HEALTH_UNHEALTHY"] and "devbox is unhealthy after 2s" in proc.stderr
                and len(calls(path)) == 4, "rc=%d err=%r calls=%r" % (proc.returncode, proc.stderr[-200:], calls(path)))
        path = case({"health.seq": "healthy\n", "readback.rc": "1\n"})
        proc = run(path)
        h.check("paired-readback-failed", proc.returncode == PAIRED_RC["READBACK_FAILED"] and "step 3 failed" in proc.stderr
                and calls(path)[-1].endswith("run --rm --no-deps route-init readback"), "rc=%d err=%r calls=%r" % (proc.returncode, proc.stderr[-200:], calls(path)))
        path = case({"expect-project": "other-project\n"})
        proc = run(path)
        h.check("paired-project-name-is-passed", proc.returncode == PAIRED_RC["UP_FAILED"] and os.path.exists(os.path.join(path, "out", "double-fail.log")),
                "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        # --- preconditions and usage ------------------------------------------------
        path = case({"health.seq": "healthy\n"})
        empty_box = os.path.join(base, "empty")
        os.mkdir(empty_box)
        proc = run(path, box_path=empty_box)
        h.check("paired-docker-missing", proc.returncode == PAIRED_RC["PRECONDITION"] and "docker CLI not found" in proc.stderr
                and not calls(path), "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        base_args = ["--compose-dir", REPO_ROOT, "--env-file", env_file, "--project", "g9s-p3v-stand"]
        for name, args, needle, want_rc in (
                ("no-compose-dir", ["--env-file", env_file], "usage:", 2),
                ("bad-project", base_args[:4] + ["--project", "Bad"], "--project must match", PAIRED_RC["PRECONDITION"]),
                ("bad-timeout", base_args + ["--health-timeout", "0"], "1..3600", PAIRED_RC["PRECONDITION"]),
                ("missing-env-file", ["--compose-dir", REPO_ROOT, "--env-file", os.path.join(base, "absent"), "--project", "g9s-p3v-stand"],
                 "must be an existing regular file", PAIRED_RC["PRECONDITION"]),
                ("relative-path", ["--compose-dir", "relative/x", "--env-file", env_file, "--project", "g9s-p3v-stand"], "must be absolute", PAIRED_RC["PRECONDITION"]),
                ("missing-compose-file", base_args + ["--compose-file", "deploy/absent.yml"], "compose file", PAIRED_RC["PRECONDITION"]),
                ("missing-compose-dir", ["--compose-dir", os.path.join(base, "absent-dir"), "--env-file", env_file, "--project", "g9s-p3v-stand"],
                 "must be an existing real directory", PAIRED_RC["PRECONDITION"]),
                # The --unit-config mode is gone with the boot unit: a usage error,
                # not a precondition — the file is not even looked at.
                ("unit-config-flag", ["--unit-config", os.path.join(base, "absent.cfg")], "usage:", 2),
                ("no-project", ["--compose-dir", REPO_ROOT, "--env-file", env_file], "usage:", 2)):
            proc = subprocess.run([bashp, PAIRED] + args, capture_output=True, text=True, env=env_with_path(box))
            h.check("paired-precondition-%s" % name, proc.returncode == want_rc and needle in proc.stderr,
                    "rc=%d err=%r" % (proc.returncode, proc.stderr[-200:]))
        proc = subprocess.run([bashp, PAIRED], capture_output=True, text=True, env=env_with_path(box))
        h.check("paired-usage", proc.returncode == 2 and "usage:" in proc.stderr, "rc=%d err=%r" % (proc.returncode, proc.stderr))
        # The former --unit-config mode: a well-formed file of the old format is a
        # usage error too — alone, next to the flags, and without a value; the
        # flag is no longer named by the usage text. Nothing is read, nothing is
        # started.
        cfg = os.path.join(base, "paired.cfg")
        write_text(cfg, "COMPOSE_DIR=%s\nENV_FILE=%s\nCOMPOSE_FILES=deploy/compose.yml\nPROJECT=g9s-p3v-stand\nHEALTH_TIMEOUT=6\n" % (REPO_ROOT, env_file))
        for name, args in (("alone", ["--unit-config", cfg]),
                           ("with-flags", ["--unit-config", cfg, "--project", "g9s-p3v-stand"]),
                           ("no-value", ["--unit-config"])):
            path = case({"health.seq": "healthy\n"})
            proc = subprocess.run([bashp, PAIRED] + args, capture_output=True, text=True, env=env_with_path(box, {"P3V_CASE": path}))
            h.check("paired-unit-config-flag-is-usage-%s" % name,
                    proc.returncode == 2 and "usage:" in proc.stderr and "--unit-config" not in proc.stderr
                    and proc.stdout == "" and not calls(path),
                    "rc=%d out=%r err=%r calls=%r" % (proc.returncode, proc.stdout[-200:], proc.stderr[-200:], calls(path)))
        # --- mutation self-tests: broken copies against the double -----------------
        work = os.path.join(base, "mut")
        os.mkdir(work)
        mutated = copy_with(PAIRED, 'if ! "${COMPOSE[@]}" up -d --force-recreate devbox route-init; then', 'if ! "${COMPOSE[@]}" up -d devbox route-init; then', work)
        path = case({"health.seq": "healthy\n"})
        proc = run(path, script=mutated)
        h.mutation("paired-force-recreate-removed", lambda: proc.returncode == PAIRED_RC["UP_FAILED"])
        mutated = copy_with(PAIRED, 'if ! "${COMPOSE[@]}" run --rm --no-deps route-init readback; then', 'if ! "${COMPOSE[@]}" run --rm route-init readback; then', work)
        path = case({"health.seq": "healthy\n"})
        proc = run(path, script=mutated)
        h.mutation("paired-readback-no-deps-removed", lambda: proc.returncode == PAIRED_RC["READBACK_FAILED"])
        mutated = copy_with(PAIRED, "    exit $RC_HEALTH_TIMEOUT\n", "    exit $RC_OK\n", work)
        path = case({"health.seq": "starting\n"})
        proc = run(path, "--health-timeout", "2", script=mutated)
        h.mutation("paired-timeout-exits-ok", lambda: proc.returncode == 0)
        mutated = copy_with(PAIRED, '[ "$validate_rc" -eq 0 ] || pre "the manifest set', 'true # pre "the manifest set', work, suffix="-novalidate")
        restore = with_manifest(stand_manifest.replace("schema: 1", "schema: 2", 1))
        try:
            path = case({"health.seq": "healthy\n"})
            proc = run(path, script=mutated)
            h.mutation("paired-set-validation-ignored", lambda: proc.returncode == 0 and calls(path) and calls(path)[0].endswith("devbox route-init"))
        finally:
            restore()
        mutated = copy_with(PAIRED, "    healthy) break ;;", "    starting) break ;;", work)
        path = case({"health.seq": "starting\nstarting\nhealthy\n"})
        proc = run(path, script=mutated)
        h.mutation("paired-health-wait-skipped", lambda: proc.returncode == 0 and calls(path).count("inspect --format {{.State.Health.Status}} aa11") == 1)
        mutated = copy_with(PAIRED, "  [ -f \"$fp\" ] && [ ! -L \"$fp\" ] || pre", "  [ -f \"$fp\" ] && [ ! -L \"$fp\" ] || log", work)
        proc = subprocess.run([bashp, mutated] + flags + ["--compose-file", "deploy/absent.yml"], capture_output=True, text=True,
                              env=env_with_path(box, {"P3V_CASE": case({"health.seq": "healthy\n"})}))
        h.mutation("paired-missing-compose-file-tolerated", lambda: proc.returncode != PAIRED_RC["PRECONDITION"] and "is missing" in proc.stdout)
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------
# BEHAVIOURAL: the stand files.
# ---------------------------------------------------------------------------

PACKAGE_E_FILES = (HOSTPREP, BUNDLE, PAIRED, BASELINE,
                   os.path.join(STAND, "compose.stand.yml"), os.path.join(STAND, "env.stand.example"),
                   os.path.join(STAND, "README.md"), os.path.join(STAND, "profiles", "corp1.yaml"),
                   os.path.join(STAND, "profiles", "corp2.yaml"), os.path.join(STAND, "extra", "corp3.yaml"),
                   os.path.join(FIX, "docker"), os.path.join(FIX, "ss"), os.path.join(FIX, "ssh"))


def env_keys(path):
    return set(re.findall(r"(?m)^([A-Z0-9_]+)=", read(path)))


def stand_probes(h):
    if not os.path.exists(VALIDATE_PY):
        h.not_proven("stand-profiles-validate", "deploy/vpn/validate.py (package A1) is absent")
    else:
        proc = subprocess.run([PYTHON, VALIDATE_PY, "--profiles-dir", os.path.join(STAND, "profiles"),
                               "--transit-subnet", STAND_TRANSIT], capture_output=True, text=True)
        h.check("stand-profiles-validate", proc.returncode == 0 and "OK 2 profile(s): corp1 corp2" in proc.stdout,
                "rc=%d out=%r err=%r" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))
        both = os.path.join(tempfile.mkdtemp(prefix="p3v-e-stand-", dir="/tmp"), "profiles")
        os.mkdir(both)
        for name in ("corp1.yaml", "corp2.yaml"):
            shutil.copyfile(os.path.join(STAND, "profiles", name), os.path.join(both, name))
        shutil.copyfile(os.path.join(STAND, "extra", "corp3.yaml"), os.path.join(both, "corp3.yaml"))
        proc = subprocess.run([PYTHON, VALIDATE_PY, "--profiles-dir", both, "--transit-subnet", STAND_TRANSIT], capture_output=True, text=True)
        h.check("stand-profiles-validate-with-c", proc.returncode == 0 and "OK 3 profile(s): corp1 corp2 corp3" in proc.stdout,
                "rc=%d out=%r" % (proc.returncode, proc.stdout[-300:]))
        shutil.rmtree(os.path.dirname(both), ignore_errors=True)
        # A stand profile that crossed the working transit would be rejected (V031).
        clash = os.path.join(tempfile.mkdtemp(prefix="p3v-e-stand-clash-", dir="/tmp"), "profiles")
        os.mkdir(clash)
        shutil.copyfile(os.path.join(STAND, "profiles", "corp1.yaml"), os.path.join(clash, "corp1.yaml"))
        write_text(os.path.join(clash, "corp2.yaml"), read(os.path.join(STAND, "profiles", "corp2.yaml"))
                   .replace("subnet: 100.100.212.0/24", "subnet: " + STAND_TRANSIT))
        proc = subprocess.run([PYTHON, VALIDATE_PY, "--profiles-dir", clash, "--transit-subnet", STAND_TRANSIT], capture_output=True, text=True)
        h.check("stand-profile-clash-control", proc.returncode == 1 and "V031" in proc.stdout,
                "rc=%d out=%r" % (proc.returncode, proc.stdout[-300:]))
        shutil.rmtree(os.path.dirname(clash), ignore_errors=True)
    # --- the override resets the three published endpoints ------------------------
    override = read(os.path.join(STAND, "compose.stand.yml"))
    for service in ("devbox", "sftpgo", "samba"):
        h.check("stand-override-resets-%s" % service,
                re.search(r"(?m)^  %s:\n    ports: !reset \[\]\n" % service, override) is not None, "override=%r" % override[-300:])
    h.check("stand-override-publishes-nothing", re.search(r"(?m)^\s*- \"?\$\{DEVBOX_(SSH|SMB|WEBDAV)_", override) is None)
    # --- the stand env: every key of the working example, other networks -------------
    stand_env = env_keys(os.path.join(STAND, "env.stand.example"))
    # The example must be committable: the repository ignores `.env.*`. What is
    # judged is the tracked set, not the directory: the operator's own working
    # copy `.env.stand` (the README tells to create it next to the example; it
    # is gitignored) exists in every tree where the stand is being run from.
    stand_env_name = "env.stand.example"
    stand_tracked = subprocess.run(["git", "-C", REPO_ROOT, "ls-files", "tests/stand/p3v"],
                                   capture_output=True, text=True).stdout.split("\n")
    h.check("stand-env-example-is-committable", os.path.exists(os.path.join(STAND, stand_env_name))
            and not stand_env_name.startswith(".env")
            and subprocess.run(["git", "-C", REPO_ROOT, "check-ignore", "-q", os.path.join("tests", "stand", "p3v", stand_env_name)],
                               capture_output=True).returncode == 1
            and "tests/stand/p3v/" + stand_env_name in stand_tracked
            and not any(os.path.basename(n).startswith(".env") for n in stand_tracked),
            "tracked .env files: %r" % [n for n in stand_tracked if os.path.basename(n).startswith(".env")])
    h.check("stand-readme-names-nothing-outside-the-repository", "/docs/sessions/" not in read(os.path.join(STAND, "README.md"))
            and "design/" not in read(os.path.join(STAND, "README.md")), "README carries a session path")
    work_env = env_keys(ENV_EXAMPLE) if os.path.exists(ENV_EXAMPLE) else set()
    missing = sorted(work_env - stand_env)
    h.check("stand-env-carries-every-working-key", not missing, "missing=%r" % missing)
    for key in ("VPN_TRANSIT_SUBNET", "VPN_ROUTER_TRANSIT_IP", "VPN_DEVBOX_TRANSIT_IP", "VPN_ROUTER_IMAGE", "VPN_ROUTE_INIT_IMAGE",
                "VPN_CORP1_IMAGE", "VPN_CORP2_IMAGE", "VPN_CORP3_IMAGE"):
        h.check("stand-env-has-%s" % key, key in stand_env)
    values = dict(re.findall(r"(?m)^([A-Z0-9_]+)=(.*)$", read(os.path.join(STAND, "env.stand.example"))))
    h.check("stand-env-other-networks", values.get("VPN_TRANSIT_SUBNET") == STAND_TRANSIT and values.get("VPN_TRANSIT_SUBNET") != "100.100.0.0/24"
            and values.get("VPN_ROUTER_TRANSIT_IP") not in ("100.100.0.2", "") and values.get("VPN_ROUTER_TRANSIT_IP", "").startswith(STAND_TRANSIT.rsplit(".", 1)[0] + ".")
            and values.get("VPN_DEVBOX_TRANSIT_IP", "").startswith(STAND_TRANSIT.rsplit(".", 1)[0] + ".")
            and values.get("VPN_DEVBOX_TRANSIT_IP") not in ("", values.get("VPN_ROUTER_TRANSIT_IP"))
            and values.get("DEVBOX_HOST_PATH") not in ("/var/lib/devbox", "", None)
            and all(not values.get(k, "").startswith("127.") for k in ("DEVBOX_SSH_BIND", "DEVBOX_SMB_BIND", "DEVBOX_WEBDAV_BIND")), "values=%r" % values)
    h.check("stand-env-local-images", all(values.get(k, "").endswith(":local") for k in ("VPN_ROUTER_IMAGE", "VPN_ROUTE_INIT_IMAGE", "VPN_CORP1_IMAGE")))
    # --- compose config of the stand: zero published ports (when the with-vpn file exists) ---
    vpn_compose = os.path.join(REPO_ROOT, "deploy", "compose.vpn.yml")
    docker = shutil.which("docker")
    if not docker or not os.path.exists(vpn_compose):
        h.not_proven("stand-compose-config-no-ports",
                     "docker CLI or deploy/compose.vpn.yml (package A2) is absent (%s / %s)" % (bool(docker), os.path.exists(vpn_compose)))
    else:
        env_copy = os.path.join(tempfile.mkdtemp(prefix="p3v-e-cfg-", dir="/tmp"), ".env.stand")
        shutil.copyfile(os.path.join(STAND, "env.stand.example"), env_copy)
        proc = subprocess.run([docker, "compose", "-p", "g9s-p3v-stand", "--env-file", env_copy, "-f", vpn_compose,
                               "-f", os.path.join(STAND, "compose.stand.yml"), "config", "--format", "json"],
                              capture_output=True, text=True, cwd=REPO_ROOT, timeout=120)
        try:
            import json
            rendered = json.loads(proc.stdout) if proc.returncode == 0 else {}
            published = {name: svc.get("ports", []) for name, svc in rendered.get("services", {}).items() if svc.get("ports")}
            h.check("stand-compose-config-no-ports", proc.returncode == 0 and not published,
                    "rc=%d published=%r err=%r" % (proc.returncode, published, proc.stderr[-300:]))
        except ValueError as exc:
            h.fail("stand-compose-config-no-ports", "compose config did not answer JSON: %r (%r)" % (exc, proc.stderr[-200:]))
        shutil.rmtree(os.path.dirname(env_copy), ignore_errors=True)


def hygiene_probes(h):
    """Public hygiene over every package E file INCLUDING this test module:
    no invented marker of a client circuit, no address outside the
    documentation / private / reserved ranges. The one line that defines the
    markers is excluded from the word scan (it names them by construction)."""
    import ipaddress
    networks = [ipaddress.ip_network(net) for net in ALLOWED_NETWORKS]

    def problems_in(path):
        text = read(path)
        scanned = "\n".join(line for line in text.splitlines() if not line.startswith("SECRETS_WORDS = ("))
        found = [word for word in SECRETS_WORDS if word in scanned]
        bad_addresses = []
        for match in re.finditer(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])", text):
            try:
                address = ipaddress.ip_address(match.group(1))
            except ValueError:
                continue
            if not any(address in net for net in networks):
                bad_addresses.append(str(address))
        return found, bad_addresses

    for path in PACKAGE_E_FILES + (os.path.abspath(__file__),):
        if not os.path.exists(path):
            continue
        found, bad_addresses = problems_in(path)
        h.check("public-hygiene-%s" % os.path.basename(path), not found and not bad_addresses,
                "found=%r addresses=%r" % (found, bad_addresses))
    # No file of the profile format anywhere in the public tree of the stand: a real profile
    # must never be mistaken for — or hidden as — a stand file (the stand's driver configs
    # are named by their own names, the validator does not read the extension).
    h.check("public-hygiene-no-ovpn-files",
            not [os.path.join(root, n) for root, _dirs, names in os.walk(STAND) for n in names if n.endswith(".ovpn")])
    h.check("public-hygiene-stand-profile-names",
            sorted(os.listdir(os.path.join(STAND, "profiles"))) == ["corp1.yaml", "corp2.yaml"]
            and sorted(os.listdir(os.path.join(STAND, "extra"))) == ["corp3.yaml"])
    # --- mutation self-tests: a marker or a foreign address in a copy goes red ---
    work = tempfile.mkdtemp(prefix="p3v-e-hyg-")
    try:
        source = read(os.path.abspath(__file__))
        copy = os.path.join(work, "copy.py")
        write_text(copy, source.replace("def hygiene_probes(h):", "MARK = '%s'\ndef hygiene_probes(h):" % SECRETS_WORDS[0], 1))
        found, _ = problems_in(copy)
        h.mutation("hygiene-marker-in-the-test-source", lambda: bool(found))
        # The foreign address is assembled at run time: the literal must not
        # sit in this module, which its own hygiene scan reads.
        foreign = "%d.%d.%d.%d" % (198, 18, 0, 5)  # outside every allowed range
        write_text(copy, source.replace("def hygiene_probes(h):", "ADDRESS = '%s'\ndef hygiene_probes(h):" % foreign, 1))
        _, bad = problems_in(copy)
        h.mutation("hygiene-address-outside-the-ranges", lambda: bool(bad))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    h = Harness(MODULE)
    static_probes(h)
    hostprep_argument_probes(h)
    hostprep_tree_probes(h)
    bundle_probes(h)
    baseline_probes(h)
    paired_probes(h)
    stand_probes(h)
    hygiene_probes(h)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())
