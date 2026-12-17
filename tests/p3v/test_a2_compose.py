#!/usr/bin/env python3
"""A2 — canonical compose model, the four variants of render.py, the generator
of the profile regions.

Three kinds of probes, as in the P1-P3 suites:

1. TEXTUAL PINS — the two pre-VPN materialized files by digest and against
   the base commit; the unmarked header of the model unchanged; in router,
   route-init and every vpn-* service no privileged, no compose profiles and
   no published port; every ${KEY:?...} declared in x-g9s-config with
   consumers, every declared key substituted somewhere and only by its
   consumers, no key of the envs group named in an environment mapping (panel
   env_precedence); create_host_path: false on every bind of every file but
   one documented exception — exactly one `create_host_path: true`, at
   route-init:/state in with-vpn-panel (the engine creates the state
   directory in Path A), zero in the other three files; no named volume and
   no top-level volumes: in any file; labels; the permanent route-init:
   restart unless-stopped, command keep, the status healthcheck, no networks;
   devbox without cap_add, devices, new volumes or new ports, with the router
   address (DEVBOX_RUNTIME_ROUTER_IP) and without DEVBOX_RUNTIME_ROUTE_STATE_DIR;
   the sysctl of the router and its four capabilities — NET_ADMIN,
   NET_BIND_SERVICE, SETUID and SETGID, the last two for the control process
   to drop root to an unprivileged uid (RB-A2-09); the sidecars and
   route-init hold NET_ADMIN only, devbox nothing; the descriptors; FR-9 by
   delivery — in with-vpn
   every sidecar mounts exactly the manifest directory of the set and the
   driver directory of its own profile read-only and so does the router, no
   other mount and no set descriptor in its environment; in with-vpn-panel
   neither the router nor a sidecar declares volumes (the panel appends the
   mounts of its file keys) and x-g9s-config.files carries the three kinds
   of keys: vpn-manifest-<id> to the router and every sidecar (visible,
   0600), vpn-driver-<id>-config and vpn-cred-<id>-<slot> to the sidecar of
   the profile only (invisible, 0600), all required and mutable, no key of
   the driver starting with vpn-manifest-; no stdin_open and no tty on a
   sidecar; growth — for BOTH VPN deliveries a profile added to the set
   leaves devbox, the file services, route-init, every existing sidecar and
   its networks byte-identical (D-004 (в)), proven on the fragments (R4 and
   R4p) and end to end through profiles.py --write and render.py on a temp
   copy; K3 — the panel delivery (Path A) has a named limit, pinned as it
   stands: adding a profile makes every existing sidecar a consumer of the
   new manifest key, so its delivered configuration changes (the template
   definition does not; whether the panel recreates the container is proven
   on the stand, not here); the model: nine generated regions, each inside
   the variant block of its delivery (R1c and R4 with-vpn only, R1p, R2 and
   R4p with-vpn-panel only, the rest shared), no directive inside a region,
   the delivery-specific variant blocks exactly the declared ones; the panel
   templates as one document under 256 KiB without build: and profiles:;
   no directive line in a generated file.
2. MUTATION SELF-TESTS — every checker above goes red on a broken copy of the
   real file (privileged: true, a port, an undeclared key, a key without
   consumers, an envs key in environment, a bind without create_host_path:
   false, a second created bind or the exception removed, a wrong label,
   networks, the old restart or command on route-init, the healthcheck
   missing, NET_ADMIN or a device on devbox, the router address missing, a
   state directory variable on devbox, stdin_open or tty on a sidecar, the
   router or a sidecar of the panel delivery with volumes, a driver key
   visible, shared or named like a manifest, the router without its sysctl,
   a second DNS on devbox, depends_on on a sidecar, a changed descriptor,
   a named volume, build:, a second document; a model with a region in the
   wrong delivery or a directive inside a region).
3. BEHAVIOURAL — render.py on a synthetic model (a list of names is emitted
   to each; the single form and the error templates unchanged; unknown,
   duplicate and malformed refused) and on the repository (--check green for
   four; stdout render byte-identical to each file); profiles.py --print ==
   the regions of the model == the golden fixture; --check catching a changed
   manifest and a hand-edited region; --write atomic and idempotent; the
   generator deterministic and independent of the input order; the
   acceptance of all four files by `docker compose config` and the "base
   blocks equal" comparison of the two topology pairs on its output (NOT
   PROVEN without the CLI — the same comparison on the un-interpolated YAML
   objects always runs and is named a pin, not a runtime proof).

Honesty contract: `docker compose config` proves that the Compose client
accepts the files and what it would hand to the engine (networks, mounts,
limits, start order); nothing here starts a container. Needs PyYAML and
jsonschema: without them the module reports NOT PROVEN with the reason.
"""

import ast
import copy
import dataclasses
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from _harness import (Harness, LIBRARY_REASON, load_vpnlib, one_line, run, read, read_bytes,
                      write_text, temp_dir, REPO_ROOT, DEPLOY_PROFILES, FIXTURES, PYTHON)

MODULE = "a2_compose"
MODEL = "deploy/compose.model.yml"
RENDER = "deploy/render.py"
PROFILES_PY = "deploy/vpn/profiles.py"
ENV_EXAMPLE = ".env.example"
BASE_COMMIT = "b801f63"
ENV_VPN_MARKER = "# ---- Transparent policy routing (P3V)"
SHALLOW_REASON = ("the base revision %s is not in this checkout (a shallow clone); the comparison against the base "
                  "runs where the history is present (the desktop host, a full clone)")


def base_available():
    """False in a shallow checkout (a CI runner): the base revision is not in the object store."""
    return run(["git", "-C", REPO_ROOT, "cat-file", "-e", "%s^{commit}" % BASE_COMMIT]).returncode == 0
# The four variants: name -> materialized file (the order of render.VARIANTS).
VARIANT_FILES = {
    "standalone": "deploy/compose.yml",
    "panel": "deploy/compose.panel.yml",
    "with-vpn": "deploy/compose.vpn.yml",
    "with-vpn-panel": "deploy/compose.vpn.panel.yml",
}
VPN_VARIANTS = ("with-vpn", "with-vpn-panel")
PANEL_VARIANTS = ("panel", "with-vpn-panel")
# Each topology pair: the pre-VPN file and its VPN counterpart of the same
# delivery. "Base blocks equal" is proven for every pair.
TOPOLOGY_PAIRS = (("standalone", "with-vpn"), ("panel", "with-vpn-panel"))
# The two pre-VPN files keep the bytes they had at the base commit.
PRE_VPN_DIGESTS = {
    "deploy/compose.yml": "a94af385cc4073aed097d581fe4b75d228c21fff5d439a90c4250019581332db",
    "deploy/compose.panel.yml": "61bdfbf564e37464dc19c866dc1f3078330ecb492dda3f5009c84174970b11d0",
}
BASE_SERVICES = ("devbox", "sftpgo", "samba")
HOST_SUBST = "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}"
ROUTER_IP_SUBST = "${VPN_ROUTER_TRANSIT_IP:?VPN_ROUTER_TRANSIT_IP is not set}"
TRANSIT_SUBST = "${VPN_TRANSIT_SUBNET:?VPN_TRANSIT_SUBNET is not set}"
DEVBOX_TRANSIT_SUBST = "${VPN_DEVBOX_TRANSIT_IP:?VPN_DEVBOX_TRANSIT_IP is not set}"
# Descriptors of the active set (design 00d-api-a1.md section 2; they change
# only with a regeneration of the compose regions).
GOLDEN_DESCRIPTORS = {"corp1": "c6f114ab173f1722", "corp2": "6d607a4a50dc6aea"}
GOLDEN_SET_DESCRIPTOR = "db69d5ded35a17dc"
# The set-level image keys and their consumers (interface invariant).
SET_IMAGE_KEYS = {
    "VPN_TRANSIT_SUBNET": ["router"],
    "VPN_ROUTER_TRANSIT_IP": ["router", "devbox", "route-init"],
    # Both members of the transit network have static addresses (found on the stand, 2026-12-16: after a
    # restart of the daemon the engine handed devbox the router's address as a dynamic one, and the
    # router could not return).
    "VPN_DEVBOX_TRANSIT_IP": ["devbox"],
    "VPN_ROUTER_IMAGE": ["router"],
    "VPN_ROUTE_INIT_IMAGE": ["route-init"],
}
# Declared in every variant since the pre-VPN model, substituted only by the
# panel deliveries (the local variants build their own tag): the one key a
# local variant declares without using it.
LOCAL_UNUSED_KEYS = {"DEVBOX_IMAGE"}
# The sidecar fragment of the active set as the materialized file carries it:
# id -> (listener address, port, descriptor, proxy subnet, egress subnet).
ACTIVE_SIDECARS = {
    "corp1": ("100.100.1.3", "1080", GOLDEN_DESCRIPTORS["corp1"], "100.100.1.0/24", "100.100.101.0/24"),
    "corp2": ("100.100.2.3", "1080", GOLDEN_DESCRIPTORS["corp2"], "100.100.2.0/24", "100.100.102.0/24"),
}
SIDE_LIMITS = {"cpus": "0.50", "memory": "128m", "pids": 64}
ROUTER_TMPFS = "/run/g9s-mihomo:mode=0700,size=16m,uid=0,gid=0"
# The router alone gets four capabilities (RB-A2-09): NET_ADMIN for the TUN
# device and nftables, NET_BIND_SERVICE for the :53 listener, SETUID and
# SETGID for the control process to drop root to an unprivileged uid.
ROUTER_CAP_ADD = ["NET_ADMIN", "NET_BIND_SERVICE", "SETUID", "SETGID"]
WORK_TMPFS = "/run/g9s-vpn/work:mode=0700,size=16m,uid=0,gid=0"
# The permanent route-init (62 §6, §9): the status command of the keeper is
# the healthcheck.
ROUTE_INIT_HEALTHCHECK = {"test": ["CMD", "/usr/local/bin/route-init-entrypoint.sh", "status"],
                          "interval": "10s", "timeout": "10s", "retries": 3, "start_period": "20s"}
# The consumers of DEVBOX_HOST_PATH beyond the base services, per VPN
# delivery (64 §4.2): the local delivery bind-mounts the bundle, the panel
# delivery only the state directory of route-init.
HOST_TAIL = {"with-vpn": ["router", "route-init"], "with-vpn-panel": ["route-init"]}
# The state bind of route-init per delivery: created by host-prep (local) or
# by the engine (Path A — the one exception from create_host_path: false).
ROUTE_INIT_CREATES_STATE = {"with-vpn": False, "with-vpn-panel": True}
# The panel file keys of the active set as the design declares them (63 §1):
# the manifest keys are checked per profile; these are the driver config
# (corp1 is OpenVPN and has one) and the credential keys.
ACTIVE_DRIVER_FILES = {
    "vpn-driver-corp1-config": {"consumers": ["vpn-corp1"], "mode": "0600", "visibility": "invisible"},
    "vpn-cred-corp1-auth": {"consumers": ["vpn-corp1"], "mode": "0600", "visibility": "invisible"},
    "vpn-cred-corp2-auth": {"consumers": ["vpn-corp2"], "mode": "0600", "visibility": "invisible"},
}
MANIFEST_FILE_SPEC = {"mode": "0600"}   # visible, required, mutable: the panel defaults
TEMPLATE_LIMIT = 256 * 1024
# The unmarked header of the model (emitted to every variant): first and
# last line of the block that must stay byte-identical to the base commit.
HEADER_FIRST = "# g9s-devbox — deployment compose: services, keys, binds, health and limits."
HEADER_LAST = "#     CPU/memory/PIDs limits and stop grace on every service."
DIRECTIVE = re.compile(r"#@ variant ([A-Za-z0-9][A-Za-z0-9_-]*(?:, ?[A-Za-z0-9][A-Za-z0-9_-]*)*)|#@ end|#@ model-only")
SUBST_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]*):([?-])")
ENV_VALUE = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$", re.M)
FIX_A2 = os.path.join(FIXTURES, "a2")
FIX_PROFILES = os.path.join(FIX_A2, "profiles")
GOLDEN_REGIONS = os.path.join(FIX_A2, "regions.golden.txt")

try:
    import yaml
except ImportError:  # reported by the caller as NOT PROVEN
    yaml = None


def sha256_file(path):
    return hashlib.sha256(read_bytes(path)).hexdigest()


def run_bytes(cmd, cwd=None, env=None, timeout=120):
    return subprocess.run(cmd, cwd=cwd or REPO_ROOT, capture_output=True, env=env, timeout=timeout)


def load_render():
    spec = importlib.util.spec_from_file_location("g9s_render_a2", os.path.join(REPO_ROOT, RENDER))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def banner(variant):
    return (
        "# GENERATED FILE — DO NOT EDIT.\n"
        "# Source: deploy/compose.model.yml\n"
        "# Variant: %s\n"
        "# Render: python3 deploy/render.py %s --write\n"
        "# Check: python3 deploy/render.py --check\n"
        "#\n" % (variant, variant))


def header_block(text):
    """The unmarked header of the model, from HEADER_FIRST to HEADER_LAST."""
    lines = text.split("\n")
    try:
        first = lines.index(HEADER_FIRST)
        last = lines.index(HEADER_LAST)
    except ValueError:
        return None
    return lines[first:last + 1]


def substitutions(value):
    """{declared key name: set of forms ':' '?'/-'} of every ${KEY:?..} /
    ${KEY:-..} in the document (strings anywhere)."""
    found = {}

    def walk(node):
        if isinstance(node, dict):
            for key, item in node.items():
                walk(key)
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, str):
            for match in SUBST_RE.finditer(node):
                found.setdefault(match.group(1), set()).add(match.group(2))

    walk(value)
    return found


# -----------------------------------------------------------------------
# 1. The pre-VPN files and the model header are untouched
# -----------------------------------------------------------------------

def test_pristine(h):
    for rel, digest in sorted(PRE_VPN_DIGESTS.items()):
        h.equal("digest-" + os.path.basename(rel), sha256_file(os.path.join(REPO_ROOT, rel)), digest)
    if base_available():
        proc = run(["git", "-C", REPO_ROOT, "diff", "--quiet", BASE_COMMIT, "--"] + sorted(PRE_VPN_DIGESTS))
        h.check("pre-vpn-files-unchanged-since-base", proc.returncode == 0,
                "git diff --quiet rc=%s %s" % (proc.returncode, proc.stderr.strip()))
        base = run(["git", "-C", REPO_ROOT, "show", "%s:%s" % (BASE_COMMIT, MODEL)])
        now = read(os.path.join(REPO_ROOT, MODEL))
        h.check("model-header-unchanged", base.returncode == 0
                and header_block(base.stdout) is not None
                and header_block(base.stdout) == header_block(now),
                "the unmarked header of the model differs from %s" % BASE_COMMIT)
    else:
        # A shallow checkout (a CI runner) has no base to diff against: the
        # digests above hold the two files; the comparison itself is NOT PROVEN
        # here, never a pass and never a false refusal (found by the first
        # workflow run of this branch).
        h.not_proven("pre-vpn-files-vs-base", SHALLOW_REASON % BASE_COMMIT)
    # The banner of the two pre-VPN files is the pre-VPN banner: byte for
    # byte the first six lines of the files themselves (pinned by digest).
    for variant in ("standalone", "panel"):
        rel = VARIANT_FILES[variant]
        lines = read(os.path.join(REPO_ROOT, rel)).split("\n")
        h.check("banner-of-" + os.path.basename(rel), lines[:6] == banner(variant).split("\n")[:6],
                "first six lines %r" % lines[:6])


# -----------------------------------------------------------------------
# 2. render.py: the directive with a list of names
# -----------------------------------------------------------------------

# A shared line, a block of two names, a shared line, a block of one name,
# a shared line: what each variant must receive.
SYNTHETIC = ("shared-a\n#@ variant panel, with-vpn-panel\nboth\n#@ end\n"
             "shared-b\n#@ variant standalone\nsolo\n#@ end\nshared-c\n")
SYNTHETIC_EXPECT = {
    "standalone": "shared-a\nshared-b\nsolo\nshared-c\n",
    "panel": "shared-a\nboth\nshared-b\nshared-c\n",
    "with-vpn": "shared-a\nshared-b\nshared-c\n",
    "with-vpn-panel": "shared-a\nboth\nshared-b\nshared-c\n",
}


def render_error(module, model, fragment):
    """True when render_text refuses ``model`` naming ``fragment``."""
    try:
        module.render_text(model, "standalone")
    except module.RenderError as exc:
        return fragment in str(exc)
    except Exception:
        return False
    return False


def test_render_synthetic(h, module):
    h.equal("variants-table", list(module.VARIANTS), list(VARIANT_FILES))
    h.equal("variants-paths", [os.path.basename(module.VARIANTS[name]) for name in module.VARIANTS],
            [os.path.basename(path) for path in VARIANT_FILES.values()])
    for variant, expected in SYNTHETIC_EXPECT.items():
        h.equal("synthetic-emitted-" + variant, module.render_text(SYNTHETIC, variant),
                banner(variant) + expected)
    # The single-name form is unchanged; the order of the names and the
    # optional space after the comma change nothing.
    single = "a\n#@ variant panel\np\n#@ end\nb\n"
    h.equal("single-form-panel", module.render_text(single, "panel"), banner("panel") + "a\np\nb\n")
    h.equal("single-form-standalone", module.render_text(single, "standalone"), banner("standalone") + "a\nb\n")
    swapped = "x\n#@ variant with-vpn-panel, panel\ny\n#@ end\nz\n#@ variant with-vpn-panel,panel\ny\n#@ end\n"
    for variant in ("panel", "with-vpn-panel"):
        h.equal("names-order-and-space-" + variant, module.render_text(swapped, variant),
                banner(variant) + "x\ny\nz\ny\n")
    # Model-only prose stays out of every variant; directives never appear.
    for variant in VARIANT_FILES:
        out = module.render_text("#@ model-only\n# prose\n#@ end\n" + SYNTHETIC, variant)
        h.check("no-directive-line-" + variant, "#@" not in out and "prose" not in out, out)
    # A directive-looking line inside a block scalar is content.
    scalar = "svc:\n  command: |\n    #@ variant standalone\n    echo hi\n"
    for variant in VARIANT_FILES:
        h.check("directive-in-block-scalar-kept-" + variant,
                "    #@ variant standalone\n" in module.render_text(scalar, variant))
    # Refusals: each broken model is a mutation that the renderer must reject.
    negatives = (
        ("nested", "#@ variant panel\n#@ variant standalone\nx\n#@ end\n", "nested variant"),
        ("nested-list", "#@ variant panel, with-vpn-panel\n#@ variant panel\nx\n#@ end\n", "nested variant"),
        ("unknown", "#@ variant panel, nope\nx\n#@ end\n", "unknown variant 'nope'"),
        ("duplicate", "#@ variant panel,panel\nx\n#@ end\n", "named twice"),
        ("malformed-space", "#@ variant panel, with-vpn-panel extra\n", "malformed directive"),
        ("malformed-empty-name", "#@ variant panel,,standalone\n", "malformed directive"),
        ("malformed-leading-comma", "#@ variant ,panel\n", "malformed directive"),
        ("malformed-space-before-comma", "#@ variant panel ,standalone\n", "malformed directive"),
        ("malformed-tab", "#@ variant panel,\tstandalone\n", "malformed directive"),
        ("malformed-two-spaces", "#@ variant panel,  standalone\n", "malformed directive"),
        ("malformed-no-name", "#@ variant\n", "malformed directive"),
        ("malformed-indented", "  #@ variant panel\n", "column 0"),
        ("unclosed", "#@ variant panel, with-vpn-panel\nx\n", "unclosed variant 'panel,with-vpn-panel'"),
        ("end-without-open", "#@ end\n", "#@ end without an open variant"),
        ("model-only-in-variant", "#@ variant panel\n#@ model-only\n#@ end\n#@ end\n", "nested model-only"),
        ("variant-in-model-only", "#@ model-only\n#@ variant panel\n#@ end\n#@ end\n", "nested variant"),
        ("model-only-nested", "#@ model-only\n#@ model-only\n#@ end\n#@ end\n", "nested model-only block"),
        ("bom", chr(0xFEFF) + "a\n", "byte order mark"),
    )
    for name, model, fragment in negatives:
        h.mutation("render-" + name, lambda m=model, f=fragment: render_error(module, m, f))
    # The error templates the P3 suite pins are still the ones raised.
    for fragment in ("nested variant %r", "unknown variant %r", "unclosed variant %r",
                     "#@ end without an open variant", "malformed directive %r"):
        h.check("error-template-%s" % fragment.split()[0], fragment in read(os.path.join(REPO_ROOT, RENDER)))


def temp_deploy(h):
    """A temp copy of deploy/render.py and deploy/compose.model.yml."""
    deploy = os.path.join(temp_dir(), "deploy")
    os.makedirs(deploy)
    shutil.copy(os.path.join(REPO_ROOT, RENDER), deploy)
    return deploy


def test_render_repo(h):
    check = run([PYTHON, "-B", RENDER, "--check"])
    h.check("render-check-four-ok", check.returncode == 0 and check.stdout.count("OK ") == 4
            and all(("OK %s  sha256=" % os.path.join(REPO_ROOT, rel)) in check.stdout
                    for rel in VARIANT_FILES.values()),
            "rc=%s stdout=%r stderr=%r" % (check.returncode, check.stdout, check.stderr))
    for rel, digest in PRE_VPN_DIGESTS.items():
        h.check("render-check-digest-" + os.path.basename(rel), ("OK %s  sha256=%s" % (os.path.join(REPO_ROOT, rel), digest)) in check.stdout)
    listing = run([PYTHON, "-B", RENDER, "--list"])
    h.check("render-list", listing.returncode == 0 and sorted(listing.stdout.split()) == sorted(VARIANT_FILES)
            and len(listing.stdout.split()) == 4, listing.stdout)
    for variant, rel in VARIANT_FILES.items():
        out = run_bytes([PYTHON, "-B", RENDER, variant])
        h.check("render-stdout-equals-file-" + variant, out.returncode == 0
                and out.stdout == read_bytes(os.path.join(REPO_ROOT, rel)),
                "rc=%s stderr=%r" % (out.returncode, out.stderr[-200:]))
    # The CLI on a temp copy: --check names the four missing files, --write
    # materializes each, --check is green, stdout render equals the file.
    deploy = temp_deploy(h)
    try:
        write_text(os.path.join(deploy, "compose.model.yml"), SYNTHETIC)
        script = os.path.join(deploy, "render.py")
        missing = run([PYTHON, "-B", script, "--check"])
        h.check("cli-check-names-missing", missing.returncode == 1 and missing.stderr.count("MISSING ") == 4, missing.stderr)
        for variant in VARIANT_FILES:
            written = run([PYTHON, "-B", script, variant, "--write"])
            h.check("cli-write-" + variant, written.returncode == 0 and "written" in written.stdout, written.stderr)
        again = run([PYTHON, "-B", script, "--check"])
        h.check("cli-check-green-after-writes", again.returncode == 0 and again.stdout.count("OK ") == 4, again.stderr)
        for variant, expected in SYNTHETIC_EXPECT.items():
            h.equal("cli-file-" + variant, read(os.path.join(deploy, os.path.basename(VARIANT_FILES[variant]))),
                    banner(variant) + expected)
        idempotent = run([PYTHON, "-B", script, "with-vpn", "--write"])
        h.check("cli-write-idempotent", idempotent.returncode == 0 and "unchanged" in idempotent.stdout, idempotent.stdout)
        unknown = run([PYTHON, "-B", script, "with-vpnx"])
        h.check("cli-unknown-variant-is-usage-error", unknown.returncode == 2 and "invalid choice" in unknown.stderr, unknown.stderr)
        both = run([PYTHON, "-B", script, "--check", "standalone"])
        h.check("cli-check-takes-no-variant", both.returncode == 2 and "do not accept a variant" in both.stderr, both.stderr)
        none = run([PYTHON, "-B", script])
        h.check("cli-needs-an-action", none.returncode == 2 and "a variant is required" in none.stderr, none.stderr)
    finally:
        shutil.rmtree(os.path.dirname(deploy), ignore_errors=True)


# -----------------------------------------------------------------------
# 3. Textual pins of the two VPN files (checkers are pure functions over
#    the parsed document and its text, so a mutated copy can run through)
# -----------------------------------------------------------------------

MANIFESTS_DIR = "/etc/g9s/vpn/profiles"
DRIVER_MOUNT = "/run/g9s-vpn/driver"


def expected_manifests_bind():
    """The one read-only mount of the manifest directory of the set — the
    same in the router and in every sidecar (D-004 (в): it does not depend
    on the set, so adding a profile changes no existing service)."""
    return {"type": "bind", "source": HOST_SUBST + "/services/vpn/manifests",
            "target": MANIFESTS_DIR, "read_only": True, "bind": {"create_host_path": False}}


def conditions(service):
    return {name: (spec or {}).get("condition") for name, spec in (service.get("depends_on") or {}).items()}


def pin_findings(doc, text, variant):
    """[] when every pin holds; otherwise one message per broken pin, each
    starting with the tag of its pin."""
    problems = []
    services = doc.get("services") or {}
    config = doc.get("x-g9s-config") or {}
    envs = config.get("envs") or {}
    files = config.get("files") or {}
    vpn_services = sorted(set(services) - set(BASE_SERVICES))
    sidecars = sorted(name for name in vpn_services if name.startswith("vpn-"))

    # No full capability set, no compose profiles, no published port on a
    # VPN service — and no such key anywhere in the file.
    for name in vpn_services:
        for key in ("privileged", "profiles", "ports"):
            if key in services[name]:
                problems.append("no-%s: service %s carries %s" % (key, name, key))
    for key in ("privileged", "profiles"):
        if re.search(r"(?m)^[ \t]*%s[ \t]*:" % key, text):
            problems.append("no-%s: a %s key is in the file" % (key, key))
    published = sum(len(svc.get("ports") or []) for svc in services.values())
    if published != 3:
        problems.append("no-ports: %d published endpoints, expected the three of the base services" % published)

    # Every substitution stands for a declared key; every declared key has
    # consumers, is substituted somewhere and only by its consumers.
    used = substitutions({key: value for key, value in doc.items() if key != "x-g9s-config"})
    for key in sorted(used):
        if key not in envs:
            problems.append("undeclared-key: %s is substituted but not declared in x-g9s-config" % key)
    for key in sorted(envs):
        spec = envs[key] or {}
        consumers = spec.get("consumers")
        if not isinstance(consumers, list) or not consumers:
            problems.append("no-consumer: declared key %s has no consumer" % key)
            consumers = []
        if key not in used and not (key in LOCAL_UNUSED_KEYS and variant not in PANEL_VARIANTS):
            problems.append("declared-but-unused: declared key %s is substituted nowhere" % key)
        strangers = [name for name in services if key in substitutions(services[name]) and name not in consumers]
        if strangers:
            problems.append("consumers-mismatch: %s is substituted by %s, declared for %s"
                            % (key, strangers, consumers))
        missing = [name for name in consumers if name not in services]
        if missing:
            problems.append("unknown-consumer: %s names services that do not exist: %s" % (key, missing))
        forms = used.get(key, set())
        if spec.get("presence") == "optional" and "?" in forms:
            problems.append("optional-key: optional key %s is substituted as required" % key)
        if spec.get("presence") != "optional" and forms - {"?"}:
            problems.append("required-key: required key %s is substituted with a default" % key)
    for key in sorted(files):
        consumers = (files[key] or {}).get("consumers") or []
        if not consumers or [name for name in consumers if name not in services]:
            problems.append("file-consumers: file key %s names no existing consumer" % key)
        elif not key.startswith("vpn-"):
            # A VPN file key is read by the container code at /etc/g9s/files/<key>
            # (the routers and the supervisors list and materialize them); the
            # base file keys are named in the service definition itself.
            for name in consumers:
                if ("/etc/g9s/files/" + key) not in yaml.safe_dump(services[name], width=10 ** 6):
                    problems.append("file-consumers: consumer %s never names /etc/g9s/files/%s" % (name, key))

    # A key of the envs group is never mapped in environment (env_precedence).
    folded = {key.upper() for key in envs}
    for name, svc in services.items():
        for env_name in (svc.get("environment") or {}):
            if env_name.upper() in folded:
                problems.append("envs-in-environment: service %s maps %s, a key of the envs group" % (name, env_name))

    # Every mount of every service is a long-syntax bind with an explicit
    # create_host_path — false everywhere but on one documented bind: the
    # state directory of route-init in the panel delivery, which the engine
    # creates (B-A2-19; in the other three files no bind is created). No
    # named volume anywhere: no top-level volumes: key, no type: volume.
    created = []
    for name in sorted(services):
        for vol in services[name].get("volumes") or []:
            bind = vol.get("bind") if isinstance(vol, dict) else None
            if (not isinstance(vol, dict) or vol.get("type") != "bind" or not isinstance(bind, dict)
                    or bind.get("create_host_path") not in (True, False)):
                problems.append("create-host-path: service %s has a volume that is not a "
                                "long-syntax bind with an explicit create_host_path: %r" % (name, vol))
            elif bind.get("create_host_path") is True:
                created.append((name, vol.get("target")))
    expected_created = [("route-init", "/state")] if variant == "with-vpn-panel" else []
    if sorted(created) != sorted(expected_created):
        problems.append("create-host-path: create_host_path: true on %r, expected %r — the one documented "
                        "exception is route-init:/state in with-vpn-panel" % (sorted(created), sorted(expected_created)))
    if "volumes" in doc:
        problems.append("no-named-volumes: the file carries a top-level volumes: key")
    if any(isinstance(vol, dict) and vol.get("type") not in (None, "bind")
           for svc in services.values() for vol in (svc.get("volumes") or [])):
        problems.append("no-named-volumes: a volume of another type than bind is declared")

    # Labels are the selection surface of the host tools.
    labels = {"router": {"g9s.devbox.role": "router"},
              "route-init": {"g9s.devbox.role": "route-init"}}
    for pid in ACTIVE_SIDECARS:
        labels["vpn-" + pid] = {"g9s.devbox.role": "sidecar", "g9s.devbox.profile": pid}
    for name in vpn_services:
        if services[name].get("labels") != labels.get(name):
            problems.append("labels: service %s carries %r, expected %r"
                            % (name, services[name].get("labels"), labels.get(name)))
    if sorted(vpn_services) != sorted(labels):
        problems.append("labels: VPN services %s, expected %s" % (vpn_services, sorted(labels)))

    # route-init: the permanent keeper in the network namespace of devbox.
    ri = services.get("route-init") or {}
    if "networks" in ri:
        problems.append("route-init: carries networks (it shares the namespace of devbox)")
    for key, expected in (("network_mode", "service:devbox"), ("restart", "unless-stopped"), ("command", ["keep"]),
                          ("cap_drop", ["ALL"]), ("cap_add", ["NET_ADMIN"]),
                          ("environment", {"G9S_ROUTER_IP": ROUTER_IP_SUBST}),
                          ("healthcheck", ROUTE_INIT_HEALTHCHECK)):
        if ri.get(key) != expected:
            problems.append("route-init: %s is %r, expected %r" % (key, ri.get(key), expected))
    if conditions(ri) != {"devbox": "service_started", "router": "service_healthy"}:
        problems.append("route-init: depends_on %r" % (ri.get("depends_on"),))
    state = ri.get("volumes") or []
    if (len(state) != 1 or state[0].get("target") != "/state" or state[0].get("read_only")
            or state[0].get("source") != HOST_SUBST + "/services/vpn/route-init"
            or (state[0].get("bind") or {}).get("create_host_path") is not ROUTE_INIT_CREATES_STATE[variant]):
        problems.append("route-init: /state bind is %r (create_host_path must be %s in %s)"
                        % (state, ROUTE_INIT_CREATES_STATE[variant], variant))

    # devbox: exactly dns, networks, depends_on, the barrier flag, the
    # router address and one namespaced sysctl (its devices are born with
    # the loose reverse-path filter — the stand, 2026-12-16); no new mount,
    # no state directory variable.
    dev = services.get("devbox") or {}
    if dev.get("dns") != [ROUTER_IP_SUBST]:
        problems.append("devbox-dns: the only external upstream of devbox must be the router, got %r" % (dev.get("dns"),))
    if sorted(dev.get("networks") or {}) != ["default", "vpn-transit"]:
        problems.append("devbox-networks: %r" % (dev.get("networks"),))
    elif dev["networks"].get("vpn-transit") != {"ipv4_address": DEVBOX_TRANSIT_SUBST}:
        problems.append("devbox-transit-address: %r, expected the static address of devbox on the transit "
                        "network (a dynamic one can be the router's own after a restart of the daemon)"
                        % (dev["networks"].get("vpn-transit"),))
    if conditions(dev) != {"router": "service_healthy"}:
        problems.append("devbox-depends-on: %r" % (dev.get("depends_on"),))
    if (dev.get("environment") or {}).get("DEVBOX_RUNTIME_ROUTE_BARRIER") != "1":
        problems.append("devbox-barrier: DEVBOX_RUNTIME_ROUTE_BARRIER is not \"1\"")
    if (dev.get("environment") or {}).get("DEVBOX_RUNTIME_ROUTER_IP") != ROUTER_IP_SUBST:
        problems.append("devbox-router-ip: DEVBOX_RUNTIME_ROUTER_IP must carry the router address, got %r"
                        % ((dev.get("environment") or {}).get("DEVBOX_RUNTIME_ROUTER_IP"),))
    if "DEVBOX_RUNTIME_ROUTE_STATE_DIR" in (dev.get("environment") or {}):
        problems.append("devbox-no-route-state-dir: DEVBOX_RUNTIME_ROUTE_STATE_DIR is set (a test seam only; "
                        "the barrier reads the state through the root bind)")
    dev_volumes = dev.get("volumes") or []
    if len(dev_volumes) != 1 or dev_volumes[0].get("target") != "/var/lib/devbox":
        problems.append("devbox-volumes: devbox mounts %r, expected only the root bind" % (dev_volumes,))
    if "cap_drop" in dev:
        problems.append("devbox-no-cap_drop: devbox drops %r (its capability set is the one of the base file)"
                        % (dev.get("cap_drop"),))
    if dev.get("sysctls") not in DEVBOX_SYSCTL_FORMS:
        problems.append("devbox-sysctls: %r, expected net.ipv4.conf.default.rp_filter=2 only" % (dev.get("sysctls"),))
    for key in ("cap_add", "devices", "privileged", "network_mode", "tmpfs"):
        if key in dev:
            problems.append("devbox-no-%s: devbox carries %s" % (key, key))

    # router: unprivileged, the forwarding sysctl, the transit address, the
    # proxy attachments, the manifest bind (local delivery only), the set
    # descriptor. In the panel delivery the router mounts nothing: the panel
    # appends the mounts of its file keys.
    router = services.get("router") or {}
    if router.get("sysctls") not in (["net.ipv4.ip_forward=1"], {"net.ipv4.ip_forward": "1"}):
        problems.append("router-sysctls: %r, expected net.ipv4.ip_forward=1" % (router.get("sysctls"),))
    router_volumes = [expected_manifests_bind()] if variant == "with-vpn" else None
    # Exactly four capabilities: a TUN device (NET_ADMIN), the :53 listener
    # (NET_BIND_SERVICE), and SETUID/SETGID for the control process to drop
    # root to an unprivileged uid (RB-A2-09: the drop needs both; afterwards
    # the process holds no capability at all).
    for key, expected in (("cap_drop", ["ALL"]), ("cap_add", ROUTER_CAP_ADD),
                          ("devices", ["/dev/net/tun"]), ("security_opt", ["no-new-privileges:true"]),
                          ("restart", "unless-stopped"), ("tmpfs", [ROUTER_TMPFS]),
                          ("volumes", router_volumes),
                          ("environment", {"G9S_ROUTER_IP": ROUTER_IP_SUBST,
                                           "G9S_SET_DESCRIPTOR": GOLDEN_SET_DESCRIPTOR})):
        if router.get(key) != expected:
            problems.append("router-%s: %r, expected %r" % (key, router.get(key), expected))
    if variant == "with-vpn-panel" and "volumes" in router:
        problems.append("router-volumes: the router declares volumes in the panel delivery")
    networks = router.get("networks") or {}
    if sorted(networks) != sorted(["default", "vpn-transit"] + ["proxy-" + pid for pid in ACTIVE_SIDECARS]):
        problems.append("router-networks: %s" % sorted(networks))
    if networks.get("vpn-transit") != {"ipv4_address": ROUTER_IP_SUBST}:
        problems.append("router-networks: vpn-transit is %r" % (networks.get("vpn-transit"),))
    for pid, (_address, _port, _descriptor, proxy, _egress) in ACTIVE_SIDECARS.items():
        want = str(ipaddress.ip_network(proxy).network_address + 2)
        if networks.get("proxy-" + pid) != {"ipv4_address": want}:
            problems.append("router-networks: proxy-%s is %r, expected the router's static address %s" % (pid, networks.get("proxy-" + pid), want))
    if "depends_on" in router:
        problems.append("no-depends-on: router depends on %s" % sorted(router["depends_on"]))
    if (router.get("healthcheck") or {}).get("test") != ["CMD", "/usr/local/bin/router-healthcheck"]:
        problems.append("router-healthcheck: %r" % ((router.get("healthcheck") or {}).get("test"),))

    # One sidecar per profile of the active set, each exactly as designed.
    if sidecars != sorted("vpn-" + pid for pid in ACTIVE_SIDECARS):
        problems.append("sidecar-set: %s" % (sidecars,))
    for pid, (address, port, descriptor, proxy, egress) in sorted(ACTIVE_SIDECARS.items()):
        svc = services.get("vpn-" + pid) or {}
        key = "VPN_%s_IMAGE" % pid.upper()
        expected = {
            "image": "${%s:?%s is not set}" % (key, key),
            "networks": {"proxy-" + pid: {"ipv4_address": address}, "egress-" + pid: {}},
            "tmpfs": [WORK_TMPFS], "cap_drop": ["ALL"], "cap_add": ["NET_ADMIN"],
            "devices": ["/dev/net/tun"], "security_opt": ["no-new-privileges:true"],
            "restart": "unless-stopped",
            "deploy": {"resources": {"limits": dict(SIDE_LIMITS)}},
        }
        for field, want in expected.items():
            if svc.get(field) != want:
                problems.append("sidecar-%s-%s: %r, expected %r" % (pid, field, svc.get(field), want))
        # No stdin and no TTY: the one-time password reaches the driver
        # through the supervisor's own PTY, not through `docker attach`.
        if "stdin_open" in svc or "tty" in svc:
            problems.append("sidecar-%s-stdin: a sidecar must not declare stdin_open or tty" % pid)
        volumes = svc.get("volumes") or []
        if variant == "with-vpn":
            # FR-9 as one directory: the supervisor of a sidecar validates the
            # whole set before it starts the driver — the manifest directory of
            # the set mounted read-only once (no bind per manifest: that would
            # tie this sidecar to the set), the driver directory of its own
            # profile, and nothing else.
            manifests = [vol for vol in volumes if isinstance(vol, dict)
                         and str(vol.get("target", "")).startswith("/etc/g9s/vpn/profiles")]
            drivers = [vol for vol in volumes if isinstance(vol, dict) and vol.get("target") == DRIVER_MOUNT]
            if manifests != [expected_manifests_bind()]:
                problems.append("sidecar-%s-manifest-mount: expected exactly one read-only bind of the manifest "
                                "directory %s and no bind of a single manifest, got %r" % (pid, MANIFESTS_DIR, manifests))
            own_driver = {"type": "bind", "source": HOST_SUBST + "/services/vpn/%s/driver" % pid,
                          "target": DRIVER_MOUNT, "read_only": True, "bind": {"create_host_path": False}}
            if drivers != [own_driver]:
                problems.append("sidecar-%s-driver: expected exactly its own read-only driver bind, got %r" % (pid, drivers))
            strangers = [vol for vol in volumes if vol not in manifests and vol not in drivers]
            if strangers:
                problems.append("sidecar-%s-foreign-mount: %r" % (pid, strangers))
        elif "volumes" in svc:
            problems.append("sidecar-%s-volumes: a sidecar of the panel delivery declares volumes "
                            "(the panel appends the mounts of its file keys)" % pid)
        environment = dict(svc.get("environment") or {})
        if "G9S_SET_DESCRIPTOR" in environment:
            problems.append("sidecar-%s-set-descriptor-env: a sidecar must not carry G9S_SET_DESCRIPTOR "
                            "(it changes whenever a profile is added and would recreate the sidecar)" % pid)
        if environment != {"G9S_PROFILE": pid, "G9S_FRONT_PORT": port, "G9S_PROFILE_DESCRIPTOR": descriptor}:
            problems.append("sidecar-%s-environment: %r" % (pid, environment))
        if "depends_on" in svc:
            problems.append("no-depends-on: vpn-%s depends on %s" % (pid, sorted(svc["depends_on"])))
        if (svc.get("healthcheck") or {}).get("test") != ["CMD", "/usr/local/bin/vpn-healthcheck"]:
            problems.append("sidecar-%s-healthcheck: %r" % (pid, (svc.get("healthcheck") or {}).get("test")))

    # The image keys of the set and of the profiles.
    for key, consumers in sorted(SET_IMAGE_KEYS.items()):
        if (envs.get(key) or {}).get("consumers") != consumers:
            problems.append("set-image-keys: %s is declared for %r, expected %r"
                            % (key, (envs.get(key) or {}).get("consumers"), consumers))
    for pid in ACTIVE_SIDECARS:
        key = "VPN_%s_IMAGE" % pid.upper()
        if (envs.get(key) or {}).get("consumers") != ["vpn-" + pid]:
            problems.append("image-key: %s is declared for %r" % (key, (envs.get(key) or {}).get("consumers")))
    known = set(SET_IMAGE_KEYS) | {"VPN_%s_IMAGE" % pid.upper() for pid in ACTIVE_SIDECARS}
    stray = sorted(key for key in envs if key.startswith("VPN_") and key not in known)
    if stray:
        problems.append("image-key: VPN keys outside the design %s" % stray)
    host = (envs.get("DEVBOX_HOST_PATH") or {}).get("consumers")
    expected_host = list(BASE_SERVICES) + HOST_TAIL[variant] + (sorted(sidecars) if variant == "with-vpn" else [])
    if host != expected_host:
        problems.append("host-path-consumers: DEVBOX_HOST_PATH is declared for %r, expected %r" % (host, expected_host))

    # Panel file keys: only in the panel delivery; three kinds (63 §1).
    vpn_keys = sorted(key for key in files if key.startswith("vpn-"))
    manifest_keys = sorted(key for key in files if key.startswith("vpn-manifest-"))
    if variant == "with-vpn-panel":
        if manifest_keys != sorted("vpn-manifest-" + pid for pid in ACTIVE_SIDECARS):
            problems.append("panel-files: manifest keys %s" % (manifest_keys,))
        for pid in ACTIVE_SIDECARS:
            declared = files.get("vpn-manifest-" + pid)
            if declared != dict(MANIFEST_FILE_SPEC, consumers=["router"] + sorted(sidecars)):
                problems.append("panel-files: vpn-manifest-%s is declared %r, expected the router and every "
                                "sidecar, mode 0600, visible, required, mutable" % (pid, declared))
        driver_keys = {key: value for key, value in files.items() if key.startswith(("vpn-driver-", "vpn-cred-"))}
        if driver_keys != ACTIVE_DRIVER_FILES:
            problems.append("panel-files: driver keys %r, expected %r (own sidecar only, invisible, 0600)"
                            % (driver_keys, ACTIVE_DRIVER_FILES))
        for key in vpn_keys:
            spec = files.get(key) or {}
            if spec.get("mode") != "0600" or spec.get("presence", "required") != "required" \
                    or "mutability" in spec or "owner" in spec:
                problems.append("panel-files: %s is declared %r, expected mode 0600, required, mutable, owner 0:0" % (key, spec))
            if not key.startswith("vpn-manifest-") and spec.get("visibility") != "invisible":
                problems.append("panel-files: %s is not invisible (a driver config or a credential must be)" % key)
    elif vpn_keys:
        problems.append("no-panel-files: the local variant declares panel file keys %s" % (vpn_keys,))

    # Top-level networks: the transit network and one proxy / egress pair per
    # profile, each with its explicit subnet; nothing else, no IPv6.
    nets = doc.get("networks") or {}
    if nets.get("vpn-transit") != {"internal": True, "ipam": {"config": [{"subnet": TRANSIT_SUBST}]}}:
        problems.append("networks: vpn-transit is %r" % (nets.get("vpn-transit"),))
    for pid, (_address, _port, _descriptor, proxy, egress) in ACTIVE_SIDECARS.items():
        if nets.get("proxy-" + pid) != {"internal": True, "ipam": {"config": [{"subnet": proxy}]}}:
            problems.append("networks: proxy-%s is %r" % (pid, nets.get("proxy-" + pid)))
        if nets.get("egress-" + pid) != {"ipam": {"config": [{"subnet": egress}]}}:
            problems.append("networks: egress-%s is %r" % (pid, nets.get("egress-" + pid)))
    if sorted(nets) != sorted(["default", "vpn-transit"] + ["proxy-" + pid for pid in ACTIVE_SIDECARS]
                              + ["egress-" + pid for pid in ACTIVE_SIDECARS]):
        problems.append("networks: %s" % sorted(nets))
    if any((net or {}).get("enable_ipv6") for net in nets.values()):
        problems.append("networks: enable_ipv6 is set")

    # A generated file: its own banner, no directive line, no model prose.
    if not text.startswith(banner(variant)):
        problems.append("banner: the file does not start with the banner of %s" % variant)
    if any(line.startswith("#@") for line in text.split("\n")):
        problems.append("directive: a directive line is in a generated file")
    for fragment in ("single hand-maintained source of truth", "Do not run this file directly", "#@ model-only"):
        if fragment in text:
            problems.append("model-prose: %r is in a generated file" % fragment)

    # The panel template: one document, at most 256 KiB, no build, no profiles.
    if variant in PANEL_VARIANTS:
        size = len(text.encode("utf-8"))
        if size > TEMPLATE_LIMIT:
            problems.append("template-size: %d bytes, at most %d" % (size, TEMPLATE_LIMIT))
        if len(list(yaml.safe_load_all(text))) != 1:
            problems.append("template-document: the template is not exactly one YAML document")
        if re.search(r"(?m)^[ \t]*build[ \t]*:", text):
            problems.append("no-build: a build key is in the panel template")
    return problems


def test_pins(h):
    if yaml is None:
        h.not_proven("pins", "PyYAML is not importable")
        return None
    docs = {}
    for variant in VPN_VARIANTS:
        text = read(os.path.join(REPO_ROOT, VARIANT_FILES[variant]))
        doc = yaml.safe_load(text)
        docs[variant] = (doc, text)
        problems = pin_findings(doc, text, variant)
        h.check("pins-" + variant, not problems,
                one_line("; ".join(problems[:8])) + (" (+%d more)" % (len(problems) - 8) if len(problems) > 8 else ""))
    # The pre-VPN files carry nothing of the VPN variants — and no named
    # volume and no created bind either (the exception lives in one file).
    for variant in ("standalone", "panel"):
        doc = yaml.safe_load(read(os.path.join(REPO_ROOT, VARIANT_FILES[variant])))
        config = doc.get("x-g9s-config") or {}
        problems = []
        if any(key.startswith("VPN_") for key in (config.get("envs") or {})):
            problems.append("VPN env keys")
        if any(key.startswith("vpn-") for key in (config.get("files") or {})):
            problems.append("VPN file keys")
        if sorted(doc.get("services") or {}) != sorted(BASE_SERVICES):
            problems.append("services %s" % sorted(doc.get("services") or {}))
        for key in ("networks", "volumes"):
            if key in doc:
                problems.append("top-level %s" % key)
        if (config.get("envs") or {}).get("DEVBOX_HOST_PATH", {}).get("consumers") != list(BASE_SERVICES):
            problems.append("DEVBOX_HOST_PATH consumers")
        if any((vol.get("bind") or {}).get("create_host_path") is True
               for svc in (doc.get("services") or {}).values() for vol in (svc.get("volumes") or []) if isinstance(vol, dict)):
            problems.append("a created bind")
        h.check("no-vpn-in-" + variant, not problems, "; ".join(problems))
    return docs


# The allowed sets of names of one block — topology by delivery. A line of
# the local delivery belongs to both local topologies (standalone,
# with-vpn), a line of the panel delivery to both panel topologies (panel,
# with-vpn-panel); a VPN line reaches both VPN deliveries or, when it is a
# panel-delivery line, the panel topology of both VPN-free and VPN.
ALLOWED_COMBINATIONS = tuple(frozenset(names) for names in (
    ("standalone",), ("standalone", "panel"), ("standalone", "with-vpn"),
    ("panel", "with-vpn-panel"), ("with-vpn", "with-vpn-panel"), ("with-vpn-panel",), ("with-vpn",)))
# The variant block each generated region must sit in (64 §4.2, B-A2-11): the
# rest is shared by both VPN deliveries.
REGION_BLOCKS = {"R1c": frozenset(("with-vpn",)), "R1p": frozenset(("with-vpn-panel",)),
                 "R2": frozenset(("with-vpn-panel",)), "R4": frozenset(("with-vpn",)),
                 "R4p": frozenset(("with-vpn-panel",))}
VPN_BOTH = frozenset(VPN_VARIANTS)
# The blocks that belong to one VPN delivery alone — exactly these, so that a
# line that reaches one delivery by mistake is seen: (container, marker), in
# file order. A block that opens a generated region is named by the region.
DELIVERY_BLOCKS = {
    "with-vpn": [("x-g9s-config.envs", "region R1c"), ("router", "volumes:"),
                 ("route-init", "volumes:"), ("services", "region R4")],
    "with-vpn-panel": [("x-g9s-config.envs", "region R1p"), ("x-g9s-config.files", "region R2"),
                       ("route-init", "volumes:"), ("services", "region R4p")],
}


def model_blocks(text):
    """[(names, first line, last line)] of every variant block of the model."""
    blocks = []
    current = None
    for number, line in enumerate(text.split("\n"), 1):
        match = DIRECTIVE.fullmatch(line)
        if match is None:
            continue
        if line.startswith("#@ variant"):
            if current is None:
                current = ([name.strip() for name in match.group(1).split(",")], number)
        elif line == "#@ end" and current is not None:
            blocks.append((current[0], current[1], number))
            current = None
    return blocks


def model_delivery_blocks(text):
    """``{vpn variant: [(container, marker), ...]}`` of the blocks that name
    that VPN variant alone, in file order. The container is the service the
    block sits in, or ``x-g9s-config.envs`` / ``x-g9s-config.files``; the
    marker is ``region <R>`` when the block opens a generated region, else
    its first non-comment line without indentation."""
    found = {"with-vpn": [], "with-vpn-panel": []}
    section = subsection = service = None
    current = None
    for line in text.split("\n"):
        if line and not line.startswith((" ", "#")) and line.endswith(":"):
            section, subsection, service = line[:-1], None, None
        head = re.fullmatch(r"  ([A-Za-z0-9][A-Za-z0-9_-]*):", line)
        if head is not None:
            if section == "services":
                service, subsection = head.group(1), None
            elif section == "x-g9s-config":
                subsection, service = head.group(1), None
        match = DIRECTIVE.fullmatch(line)
        if match is None:
            if current is not None and line.strip():
                current[2].append(line)
            continue
        if line.startswith("#@ variant"):
            names = [name.strip() for name in match.group(1).split(",")]
            current = (names, service or ("x-g9s-config." + subsection if subsection else section), [])
            if len(names) == 1 and names[0] in VPN_VARIANTS:
                found[names[0]].append(current)
            continue
        if line == "#@ end" and current is not None:
            names, container, lines = current
            if len(names) == 1 and names[0] in VPN_VARIANTS:
                region = next((item for item in lines if "g9s-generated-begin: " in item), None)
                if region is not None:
                    container = "services" if section == "services" else container
                    marker = "region " + region.split("g9s-generated-begin: ", 1)[1].strip()
                else:
                    marker = next(item.strip() for item in lines if not item.lstrip().startswith("#"))
                found[names[0]][-1] = (container, marker)
            current = None
    return found


def model_combination_problems(text):
    """Messages for every column-0 ``#@`` line that is not a well-formed
    directive and for every block whose names are not one of the allowed
    combinations."""
    problems = []
    for number, line in enumerate(text.split("\n"), 1):
        if line.startswith("#@") and DIRECTIVE.fullmatch(line) is None:
            problems.append("directive: line %d is not a well-formed directive: %r" % (number, line))
    for names, first, last in model_blocks(text):
        if frozenset(names) not in ALLOWED_COMBINATIONS:
            problems.append("combinations: lines %d-%d: block names %s" % (first, last, names))
    return problems


def model_region_problems(composegen, text):
    """Messages for every region that is not inside the block it belongs to."""
    problems = []
    blocks = model_blocks(text)
    found = composegen.split_regions(text)
    composegen.require_all(found)
    for name in sorted(found):
        region = found[name]
        enclosing = [frozenset(names) for names, first, last in blocks if first < region.begin and last > region.end]
        if REGION_BLOCKS.get(name, VPN_BOTH) not in enclosing:
            problems.append("region-%s: lines %d-%d inside %s" % (name, region.begin, region.end,
                                                                   [sorted(s) for s in enclosing]))
    return problems


def test_model_pins(h, composegen):
    text = read(os.path.join(REPO_ROOT, MODEL))
    h.check("model-only-header-opens-the-file", text.startswith("#@ model-only\n"))
    blocks = model_blocks(text)
    problems = model_combination_problems(text)
    h.check("model-block-combinations", blocks and not problems, "; ".join(problems[:5]) or "no block")
    counts = {name: sum(1 for names, _first, _last in blocks if name in names) for name in VARIANT_FILES}
    # The two VPN variants share at least one block; every block that belongs
    # to one delivery alone is one of the declared ones (variant-specific
    # regions and the volumes blocks of the deliveries) — a line that reaches
    # one delivery by mistake would add a block to its table.
    both = sum(1 for names, _f, _l in blocks if VPN_BOTH <= set(names))
    h.check("model-shares-vpn-blocks", both >= 1 and counts["with-vpn"] > 0 and counts["with-vpn-panel"] > 0,
            "%s (shared %d)" % (counts, both))
    h.check("model-delivery-blocks-exact", model_delivery_blocks(text) == DELIVERY_BLOCKS,
            "%r" % (model_delivery_blocks(text),))
    h.check("model-deliveries-reach-both-topologies", counts["standalone"] > 0 and counts["panel"] > 0
            and sum(1 for names, _f, _l in blocks if "standalone" in names and "with-vpn" in names) == 4
            and sum(1 for names, _f, _l in blocks if "panel" in names and "with-vpn-panel" in names) == 3,
            "%s" % (counts,))
    h.equal("model-panel-delivery-blocks",
            sum(1 for names, _first, _last in blocks if names == ["panel", "with-vpn-panel"]), 3)
    found = composegen.split_regions(text)
    composegen.require_all(found)
    h.equal("model-regions", sorted(found), sorted(composegen.REGION_ORDER))
    h.equal("model-region-order", composegen.REGION_ORDER, ("R1c", "R1p", "R1k", "R2", "R3n", "R3e", "R4", "R4p", "R5"))
    problems = model_region_problems(composegen, text)
    h.check("model-regions-in-their-blocks", not problems, "; ".join(problems[:5]))
    h.check("model-regions-non-empty", all(found[name].lines for name in found))
    # A directive may not stand inside a region: the renderer would read it.
    h.check("model-no-directive-in-region",
            not [name for name in found if any(line.startswith("#@") for line in found[name].lines)])


# -----------------------------------------------------------------------
# 4. Base blocks equal: each VPN file against its pre-VPN counterpart
# -----------------------------------------------------------------------

def canon(value):
    """One service (or x-g9s-config) with the decorations of `compose config`
    removed: `required` flags dropped, a networks mapping reduced to its
    names, so YAML objects and Compose output compare alike."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key == "required":
                continue
            if key == "networks" and isinstance(item, dict):
                out[key] = sorted(item)
                continue
            out[key] = canon(item)
        return out
    if isinstance(value, list):
        return [canon(item) for item in value]
    return value


def diff_paths(left, right, path="$", out=None):
    """Up to 12 paths where two documents differ (for the failure message)."""
    out = [] if out is None else out
    if len(out) >= 12:
        return out
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(set(left) | set(right)):
            if key not in left:
                out.append("%s.%s: only in the VPN file" % (path, key))
            elif key not in right:
                out.append("%s.%s: only in the base file" % (path, key))
            else:
                diff_paths(left[key], right[key], path + "." + key, out)
    elif left != right:
        out.append("%s: %r != %r" % (path, left if not isinstance(left, (dict, list)) else "<collection>",
                                     right if not isinstance(right, (dict, list)) else "<collection>"))
    return out


def topology_findings(base, vpn, router_ip, host_tail=("router", "route-init"), with_sidecars=True):
    """[] when the VPN document differs from the base one by exactly the VPN
    additions: the VPN keys of x-g9s-config, the consumers of DEVBOX_HOST_PATH
    (the base ones, then ``host_tail``, then the sidecars when
    ``with_sidecars`` — the local delivery only) and, in devbox, dns /
    networks / depends_on / the barrier flag / the router address / one
    namespaced sysctl (the reverse-path filter of its devices)."""
    problems = []
    if base.get("name") != vpn.get("name"):
        problems.append("name: the project name differs")
    extra = sorted(set(vpn) - set(base) - {"networks"})
    if extra:
        problems.append("top-level: the VPN file adds %s beyond networks" % (extra,))
    for name in ("sftpgo", "samba"):
        if canon(base["services"][name]) != canon(vpn["services"].get(name)):
            problems.append("%s: differs: %s" % (name, diff_paths(canon(base["services"][name]), canon(vpn["services"][name]))))
    b, v = copy.deepcopy(base.get("x-g9s-config") or {}), copy.deepcopy(vpn.get("x-g9s-config") or {})
    for cfg in (b, v):
        cfg["envs"] = {key: dict(value) for key, value in (cfg.get("envs") or {}).items() if not key.startswith("VPN_")}
        cfg["files"] = {key: dict(value) for key, value in (cfg.get("files") or {}).items() if not key.startswith("vpn-")}
    sidecars = sorted(name for name in vpn["services"] if name.startswith("vpn-"))
    host = (v["envs"].pop("DEVBOX_HOST_PATH", None) or {}).get("consumers")
    base_host = (b["envs"].pop("DEVBOX_HOST_PATH", None) or {}).get("consumers", [])
    expected_host = base_host + list(host_tail) + (sidecars if with_sidecars else [])
    if host != expected_host:
        problems.append("x-g9s-config: DEVBOX_HOST_PATH consumers %r, expected %r" % (host, expected_host))
    if b != v:
        problems.append("x-g9s-config: differs beyond the VPN keys: %s" % (diff_paths(b, v),))
    bd, vd = canon(copy.deepcopy(base["services"]["devbox"])), canon(copy.deepcopy(vpn["services"]["devbox"]))
    # Compose attaches every service to the default network itself; the base
    # devbox is on that network and no other.
    if bd.pop("networks", None) not in (None, ["default"]):
        problems.append("devbox: the base file attaches devbox to more than the default network")
    added = {}
    if "sysctls" in bd:
        problems.append("devbox: the base file carries sysctls %r" % (bd["sysctls"],))
    for key in ("dns", "networks", "depends_on", "sysctls"):
        if key not in vd:
            problems.append("devbox: the VPN file lacks %s" % key)
        added[key] = vd.pop(key, None)
    environment = dict(vd.get("environment") or {})
    flag = environment.pop("DEVBOX_RUNTIME_ROUTE_BARRIER", None)
    router_ip_env = environment.pop("DEVBOX_RUNTIME_ROUTER_IP", None)
    vd["environment"] = environment
    if bd != vd:
        problems.append("devbox: differs beyond dns/networks/depends_on/sysctls/barrier/router address: %s" % (diff_paths(bd, vd),))
    if flag != "1":
        problems.append("devbox: the barrier flag is %r" % (flag,))
    if router_ip_env != router_ip:
        problems.append("devbox: DEVBOX_RUNTIME_ROUTER_IP is %r, expected the router address" % (router_ip_env,))
    if added["sysctls"] not in DEVBOX_SYSCTL_FORMS:
        problems.append("devbox-sysctls: %r, expected net.ipv4.conf.default.rp_filter=2 only" % (added["sysctls"],))
    if added["dns"] != [router_ip]:
        problems.append("devbox: dns is %r, expected the router alone" % (added["dns"],))
    # (canon reduced the networks mapping to its names; the static transit address of devbox is a
    # pin of the service findings above)
    if added["networks"] != ["default", "vpn-transit"]:
        problems.append("devbox: networks %r" % (added["networks"],))
    if added["depends_on"] != {"router": {"condition": "service_healthy"}}:
        problems.append("devbox: depends_on %r" % (added["depends_on"],))
    expected_services = sorted(set(base["services"]) | {"router", "route-init"} | set(sidecars))
    if sorted(vpn["services"]) != expected_services:
        problems.append("services: %s, expected %s" % (sorted(vpn["services"]), expected_services))
    return problems


PLACEHOLDERS = {
    "DEVBOX_HOST_PATH": "/var/lib/devbox", "DEVBOX_UID": "1000", "DEVBOX_GID": "1000",
    "DEVBOX_AUTHORIZED_KEYS": "ssh-ed25519-AAAAplaceholder-a2", "DEVBOX_SSH_BIND": "127.0.0.1",
    "DEVBOX_SSH_PORT": "2222", "DEVBOX_SMB_BIND": "127.0.0.1", "DEVBOX_WEBDAV_BIND": "127.0.0.1",
    "DEVBOX_WEBDAV_PORT": "8081", "DEVBOX_CPU_LIMIT": "6.0", "DEVBOX_MEMORY_LIMIT": "6656m",
    "DEVBOX_PIDS_LIMIT": "1024", "DEVBOX_IMAGE": "g9s-devbox:p2-local",
    "VPN_TRANSIT_SUBNET": "100.100.0.0/24", "VPN_ROUTER_TRANSIT_IP": "100.100.0.2", "VPN_DEVBOX_TRANSIT_IP": "100.100.0.3",
}
DAEMON_DOWN = re.compile(r"cannot connect to the docker daemon|error during connect|permission denied|"
                         r"is the docker daemon running", re.I)


def env_for(doc):
    """A placeholder environment for `docker compose config`: fixed values
    for the base keys, one distinct placeholder per other declared key."""
    values = dict(PLACEHOLDERS)
    for key in (doc.get("x-g9s-config") or {}).get("envs") or {}:
        values.setdefault(key, "placeholder-" + key.lower())
    return "".join("%s=%s\n" % (key, value) for key, value in sorted(values.items()))


def compose_config(path, env_text, directory):
    """(document | None, reason | None) of `docker compose config --format
    json`. The reason starts with "environment:" when the CLI could not run
    or reach its daemon (NOT PROVEN); otherwise the file was rejected."""
    docker = shutil.which("docker")
    if docker is None:
        return None, "environment: docker CLI not found"
    env_path = os.path.join(directory, "placeholder.env")
    write_text(env_path, env_text)
    try:
        proc = subprocess.run([docker, "compose", "--env-file", env_path, "-f", path, "config", "--format", "json"],
                              cwd=REPO_ROOT, capture_output=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "environment: docker compose config could not run: %s" % exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace")
        if DAEMON_DOWN.search(err):
            return None, "environment: docker compose config could not reach the daemon: %s" % one_line(err[-200:])
        return None, "the Compose client rejected %s: rc=%s %s" % (
            os.path.basename(path), proc.returncode, one_line(err[-300:]))
    try:
        return json.loads(proc.stdout.decode("utf-8")), None
    except ValueError as exc:
        return None, "environment: docker compose config printed no JSON: %s" % exc


def test_topology(h, docs):
    # The same comparison on the un-interpolated YAML objects: a pin, not a
    # runtime proof; it runs where no Compose CLI exists.
    for base_variant, vpn_variant in TOPOLOGY_PAIRS:
        base = yaml.safe_load(read(os.path.join(REPO_ROOT, VARIANT_FILES[base_variant])))
        problems = topology_findings(base, docs[vpn_variant][0], ROUTER_IP_SUBST, HOST_TAIL[vpn_variant],
                                     with_sidecars=vpn_variant == "with-vpn")
        h.check("topology-yaml-%s-vs-%s" % (base_variant, vpn_variant), not problems,
                one_line("; ".join(problems[:6])))
    # What Compose would hand to the engine for all four files.
    directory = temp_dir()
    try:
        rendered = {}
        for variant, rel in VARIANT_FILES.items():
            document, reason = compose_config(os.path.join(REPO_ROOT, rel),
                                              env_for(yaml.safe_load(read(os.path.join(REPO_ROOT, rel)))), directory)
            rendered[variant] = document
            if document is None and reason.startswith("environment:"):
                h.not_proven("compose-config-" + variant, reason)
            else:
                h.check("compose-config-" + variant, document is not None, reason or "no document")
        if any(rendered[variant] is None for variant in VARIANT_FILES):
            h.not_proven("topology-compose-config", "the four files were not all rendered by the Compose client")
            return
        for base_variant, vpn_variant in TOPOLOGY_PAIRS:
            problems = topology_findings(rendered[base_variant], rendered[vpn_variant],
                                         PLACEHOLDERS["VPN_ROUTER_TRANSIT_IP"], HOST_TAIL[vpn_variant],
                                         with_sidecars=vpn_variant == "with-vpn")
            h.check("topology-compose-config-%s-vs-%s" % (base_variant, vpn_variant), not problems,
                    one_line("; ".join(problems[:6])))
        # The mounts as the engine would see them, per delivery: FR-9 in the
        # local delivery (the router and every sidecar mount the manifest
        # directory, each sidecar its own driver directory, nothing else);
        # nothing of it in the panel delivery (the panel appends the file
        # mounts); the state bind of route-init in both, created by the
        # engine only in the panel delivery.
        for variant in VPN_VARIANTS:
            svcs = rendered[variant]["services"]
            label = "compose-config-" + variant
            h.equal(label + "-published-endpoints", sum(len(s.get("ports") or []) for s in svcs.values()), 3)
            h.equal(label + "-devbox-dns", svcs["devbox"]["dns"], [PLACEHOLDERS["VPN_ROUTER_TRANSIT_IP"]])
            h.equal(label + "-devbox-router-ip", svcs["devbox"]["environment"].get("DEVBOX_RUNTIME_ROUTER_IP"),
                    PLACEHOLDERS["VPN_ROUTER_TRANSIT_IP"])
            h.check(label + "-devbox-no-route-state-dir", "DEVBOX_RUNTIME_ROUTE_STATE_DIR" not in svcs["devbox"]["environment"])
            h.equal(label + "-router-sysctl", svcs["router"]["sysctls"], {"net.ipv4.ip_forward": "1"})
            h.equal(label + "-devbox-sysctl", svcs["devbox"].get("sysctls"), DEVBOX_SYSCTL)
            # As the engine would see them: the router alone holds SETUID and
            # SETGID (for the control process to drop root), the sidecars and
            # route-init only NET_ADMIN, devbox neither cap_add nor cap_drop
            # (its capability set is the one of the base file).
            h.equal(label + "-router-cap-add", svcs["router"].get("cap_add"), ROUTER_CAP_ADD)
            h.check(label + "-others-cap-add",
                    all(svcs[name].get("cap_add") == ["NET_ADMIN"] for name in ("vpn-corp1", "vpn-corp2", "route-init"))
                    and "cap_add" not in svcs["devbox"] and "cap_drop" not in svcs["devbox"],
                    "%r" % ({name: svcs[name].get("cap_add") for name in svcs}))
            h.check(label + "-no-stdin-tty",
                    all("stdin_open" not in svcs[name] and "tty" not in svcs[name]
                        for name in svcs if name.startswith("vpn-")))
            # The normalized output of the Compose client omits create_host_path
            # where it holds the engine default (true): a bind of the document
            # is "created" unless the output says false. The literal values of
            # the files are pinned by pin_findings.
            state = [m for m in (svcs["route-init"].get("volumes") or []) if m["target"] == "/state"]
            created_here = bool(state) and (state[0].get("bind") or {}).get("create_host_path") is not False
            h.check(label + "-route-init-state-bind",
                    len(state) == 1 and state[0]["source"] == "/var/lib/devbox/services/vpn/route-init"
                    and created_here == ROUTE_INIT_CREATES_STATE[variant],
                    "%r" % (state,))
            h.equal(label + "-route-init-keep", (svcs["route-init"].get("restart"), svcs["route-init"].get("command")),
                    ("unless-stopped", ["keep"]))
            h.equal(label + "-route-init-healthcheck", svcs["route-init"]["healthcheck"]["test"],
                    ROUTE_INIT_HEALTHCHECK["test"])
            created = sorted((name, m["target"]) for name, svc in svcs.items() for m in (svc.get("volumes") or [])
                             if (m.get("bind") or {}).get("create_host_path") is not False)
            h.equal(label + "-created-binds", created,
                    [("route-init", "/state")] if variant == "with-vpn-panel" else [])
            if variant == "with-vpn":
                mounts = svcs["router"]["volumes"]
                h.equal("compose-config-router-mounts", sorted(m["target"] for m in mounts), [MANIFESTS_DIR])
                h.equal("compose-config-router-mount-source", [m["source"] for m in mounts],
                        ["/var/lib/devbox/services/vpn/manifests"])
                h.check("compose-config-router-mounts-readonly",
                        all(m.get("read_only") is True and (m.get("bind") or {}).get("create_host_path") is False for m in mounts))
                for name in ("vpn-corp1", "vpn-corp2"):
                    side_mounts = svcs[name]["volumes"]
                    h.equal("compose-config-%s-mounts" % name, sorted(m["target"] for m in side_mounts),
                            [MANIFESTS_DIR, DRIVER_MOUNT])
                    h.check("compose-config-%s-mounts-readonly" % name,
                            all(m.get("read_only") is True and (m.get("bind") or {}).get("create_host_path") is False
                                for m in side_mounts)
                            and [m["source"] for m in side_mounts if m["target"] == DRIVER_MOUNT]
                            == ["/var/lib/devbox/services/vpn/%s/driver" % name[4:]]
                            and [m["source"] for m in side_mounts if m["target"] == MANIFESTS_DIR]
                            == ["/var/lib/devbox/services/vpn/manifests"])
            else:
                h.check("compose-config-panel-router-no-mounts", "volumes" not in svcs["router"], "%r" % (svcs["router"].get("volumes"),))
                h.check("compose-config-panel-sidecars-no-mounts",
                        all("volumes" not in svcs[name] for name in ("vpn-corp1", "vpn-corp2")))
        cfg = rendered["with-vpn-panel"]
        svcs = cfg["services"]
        # The set descriptor is the router's alone.
        h.equal("compose-config-set-descriptor-holders",
                {name: svc["environment"].get("G9S_SET_DESCRIPTOR") for name, svc in svcs.items()
                 if "G9S_SET_DESCRIPTOR" in (svc.get("environment") or {})},
                {"router": GOLDEN_SET_DESCRIPTOR})
        h.equal("compose-config-route-init-netns", svcs["route-init"].get("network_mode"), "service:devbox")
        h.check("compose-config-route-init-no-networks", "networks" not in svcs["route-init"])
        h.equal("compose-config-start-order",
                {name: {k: v.get("condition") for k, v in (svcs[name].get("depends_on") or {}).items()}
                 for name in ("devbox", "route-init", "router", "vpn-corp1", "vpn-corp2")},
                {"devbox": {"router": "service_healthy"},
                 "route-init": {"devbox": "service_started", "router": "service_healthy"},
                 "router": {}, "vpn-corp1": {}, "vpn-corp2": {}})
        limits = svcs["vpn-corp1"]["deploy"]["resources"]["limits"]
        # Compose normalizes memory to bytes and cpus to a number.
        memory = limits.get("memory")
        memory_ok = memory in ("128m", 128 * 1024 * 1024, str(128 * 1024 * 1024))
        h.check("compose-config-sidecar-limits",
                float(str(limits.get("cpus"))) == 0.5 and memory_ok and limits.get("pids") == 64,
                "%r" % (limits,))
        nets = cfg["networks"]
        h.check("compose-config-networks-internal",
                nets["vpn-transit"].get("internal") is True and nets["proxy-corp1"].get("internal") is True
                and nets["proxy-corp2"].get("internal") is True and not nets["egress-corp1"].get("internal")
                and not nets["egress-corp2"].get("internal")
                and [c["subnet"] for c in nets["vpn-transit"]["ipam"]["config"]] == ["100.100.0.0/24"],
                "%s" % ({k: {kk: vv for kk, vv in v.items() if kk != "name"} for k, v in nets.items()},))
    finally:
        shutil.rmtree(directory, ignore_errors=True)


# -----------------------------------------------------------------------
# 5. The generator: --print == the regions of the model == the golden
# -----------------------------------------------------------------------

MARKER_RE = re.compile(r"^# g9s-generated-(begin|end): (R[0-9][a-z]?)$")


def profiles_cli(args):
    return run([PYTHON, "-B", PROFILES_PY] + args)


def printed_regions(text):
    """{region: content text} of a ``--print`` output."""
    found = {}
    current, lines = None, []
    for line in text.split("\n"):
        match = MARKER_RE.match(line)
        if match is None:
            if current is not None:
                lines.append(line)
            continue
        if match.group(1) == "begin":
            current, lines = match.group(2), []
        else:
            found[current] = "\n".join(lines) + "\n"
            current = None
    return found


def model_regions(composegen, text):
    found = composegen.split_regions(text)
    composegen.require_all(found)
    return {name: "\n".join(found[name].lines) + "\n" for name in found}


def active_set(manifest):
    return manifest.load_and_validate(manifest.profile_paths_in(DEPLOY_PROFILES))


def test_generator(h, composegen, manifest, docs):
    active = active_set(manifest)
    generated = composegen.regions(active)
    model_text = read(os.path.join(REPO_ROOT, MODEL))
    out = profiles_cli(["--print"])
    h.check("generator-print", out.returncode == 0 and out.stderr == "",
            "rc=%s stderr=%r" % (out.returncode, out.stderr[-300:]))
    printed = printed_regions(out.stdout)
    h.check("generator-print-nine-regions", sorted(printed) == sorted(composegen.REGION_ORDER), "%s" % sorted(printed))
    h.check("generator-print-equal-library", printed == generated,
            "regions differing: %s" % sorted(r for r in generated if printed.get(r) != generated[r]))
    in_model = model_regions(composegen, model_text)
    h.check("generator-print-equal-model", printed == in_model,
            "regions differing: %s" % sorted(r for r in generated if in_model.get(r) != generated[r]))
    h.check("generator-print-equal-golden", out.stdout == read(GOLDEN_REGIONS),
            "the golden fixture differs; regenerate it with `profiles.py --print > tests/fixtures/p3v/a2/regions.golden.txt` "
            "only after a deliberate change of the generator or of the active set")
    again = profiles_cli(["--print"])
    h.check("generator-deterministic-cli", again.returncode == 0 and again.stdout == out.stdout)
    h.check("generator-deterministic-order", composegen.regions(list(reversed(active))) == generated)
    h.check("generator-deterministic-repeat", composegen.regions(active) == generated)
    for pid, descriptor in sorted(GOLDEN_DESCRIPTORS.items()):
        profile = next(p for p in active if p.id == pid)
        h.equal("generator-descriptor-" + pid, manifest.descriptor(profile), descriptor)
    h.equal("generator-set-descriptor", manifest.set_descriptor(active), GOLDEN_SET_DESCRIPTOR)
    # The materialized files carry exactly the generated fragments, each
    # delivery its own editions of R1 and R4.
    fragments = composegen.fragments(active)
    for variant, (doc, _text) in docs.items():
        panel = variant in PANEL_VARIANTS
        services, config, nets = doc["services"], doc["x-g9s-config"], doc["networks"]
        for profile in active:
            h.check("materialized-sidecar-%s-%s" % (variant, profile.id),
                    services.get("vpn-" + profile.id) == composegen.sidecar_service(profile, panel=panel)
                    and (("volumes" not in services["vpn-" + profile.id]) if panel
                         else services["vpn-" + profile.id]["volumes"] == composegen.sidecar_volumes(profile)))
        h.check("materialized-router-attachments-" + variant,
                {k: v for k, v in services["router"]["networks"].items() if k.startswith("proxy-")} == fragments["R3n"])
        h.check("materialized-router-mount-" + variant,
                (("volumes" not in services["router"]) if panel
                 else services["router"]["volumes"] == [composegen.manifests_bind()]))
        h.check("materialized-router-descriptor-" + variant,
                {k: v for k, v in services["router"]["environment"].items() if k == "G9S_SET_DESCRIPTOR"} == fragments["R3e"])
        profile_keys = set(composegen.image_keys(active))
        h.check("materialized-image-keys-" + variant,
                {k: v for k, v in config["envs"].items() if k in profile_keys} == fragments["R1k"])
        h.check("materialized-host-path-consumers-" + variant,
                config["envs"]["DEVBOX_HOST_PATH"] == fragments["R1p" if panel else "R1c"]["DEVBOX_HOST_PATH"]
                and fragments["R1c"]["DEVBOX_HOST_PATH"]["consumers"] != fragments["R1p"]["DEVBOX_HOST_PATH"]["consumers"])
        h.check("materialized-networks-" + variant,
                {k: v for k, v in nets.items() if k.startswith(("proxy-", "egress-"))} == fragments["R5"])
        vpn_files = {k: v for k, v in (config.get("files") or {}).items() if k.startswith("vpn-")}
        h.check("materialized-panel-files-" + variant,
                vpn_files == (fragments["R2"] if panel else {}), "%s" % sorted(vpn_files))
    # The two editions of R4 differ in the volumes only (and in nothing else:
    # a sidecar is the same service in both deliveries).
    r4, r4p = fragments["R4"], fragments["R4p"]
    h.check("generator-r4-editions-differ-in-volumes-only",
            list(r4) == list(r4p) and all({k: v for k, v in r4[name].items() if k != "volumes"} == r4p[name] for name in r4)
            and all(r4p[name] == {k: v for k, v in r4[name].items() if k != "volumes"} for name in r4))
    # The file keys by kind: the manifests first, then per profile its driver
    # config (when the driver has one) and its credential slots.
    h.equal("generator-file-key-order", list(fragments["R2"]),
            ["vpn-manifest-corp1", "vpn-manifest-corp2", "vpn-driver-corp1-config",
             "vpn-cred-corp1-auth", "vpn-cred-corp2-auth"])
    h.equal("generator-driver-keys", {key: value for key, value in fragments["R2"].items()
                                      if key.startswith(("vpn-driver-", "vpn-cred-"))}, ACTIVE_DRIVER_FILES)
    h.check("generator-manifest-keys-visible",
            all(fragments["R2"][composegen.manifest_file_key(p)]
                == {"consumers": ["router"] + [composegen.service_name(q) for q in sorted(active, key=lambda q: q.id)], "mode": "0600"}
                for p in active)
            and all(not composegen.driver_config_key(p).startswith("vpn-manifest-") for p in active if p.config is not None)
            and all(not composegen.credential_key(p, slot).startswith("vpn-manifest-") for p in active for slot in p.credentials))
    # No placeholder of the first write survived in the regions.
    leftovers = [name for name, text in model_regions(composegen, model_text).items()
                 if "placeholder" in text or "0000000000000000" in text]
    h.check("model-regions-hold-no-placeholder", not leftovers, "%s" % (leftovers,))


def test_generator_cli(h, composegen, manifest):
    ok = profiles_cli(["--check"])
    regions = len(composegen.REGION_ORDER)
    h.check("generator-check-ok", ok.returncode == 0 and ok.stderr == "" and ok.stdout.count("OK ") == regions,
            "rc=%s stdout=%r stderr=%r" % (ok.returncode, ok.stdout, ok.stderr[-300:]))
    model_text = read(os.path.join(REPO_ROOT, MODEL))
    model_copy = os.path.join(temp_dir(), "compose.model.yml")
    profiles_copy = os.path.join(os.path.dirname(model_copy), "profiles")
    shutil.copytree(DEPLOY_PROFILES, profiles_copy)
    try:
        corp1 = read(os.path.join(DEPLOY_PROFILES, "corp1.yaml"))

        def write_corpus(text):
            write_text(os.path.join(profiles_copy, "corp1.yaml"), text)
            return ["--profiles-dir", profiles_copy]

        # A changed manifest is drift: the address moves (R4 and R4p — both
        # editions of the sidecars — and the set descriptor), a limit moves
        # the same regions; the names do not move (R1k stays OK).
        moved = write_corpus(corp1.replace("address: 100.100.1.3", "address: 100.100.1.4", 1))
        drift = profiles_cli(["--check"] + moved)
        h.check("generator-check-catches-address-change", drift.returncode == 1
                and "DIFFERS R4\n" in drift.stderr and "DIFFERS R4p\n" in drift.stderr
                and "DIFFERS R3e\n" in drift.stderr and "OK R1k\n" in drift.stdout
                and drift.stdout.count("OK ") == regions - 3,
                "rc=%s stdout=%r stderr=%r" % (drift.returncode, drift.stdout, drift.stderr))
        limited = write_corpus(corp1.replace("memory: 128m", "memory: 256m", 1))
        drift = profiles_cli(["--check"] + limited)
        h.check("generator-check-catches-limit-change", drift.returncode == 1
                and "DIFFERS R4\n" in drift.stderr and "DIFFERS R4p\n" in drift.stderr
                and "DIFFERS R3e\n" in drift.stderr and drift.stdout.count("OK ") == regions - 3,
                drift.stdout + drift.stderr)
        # An invalid set is rejected by the generator itself; --write leaves
        # the model untouched.
        invalid = write_corpus(corp1.replace("address: 100.100.1.3", "address: 10.250.0.9", 1))
        shutil.copy(os.path.join(REPO_ROOT, MODEL), model_copy)
        before = sha256_file(model_copy)
        rejected = profiles_cli(["--write"] + invalid + ["--model", model_copy])
        h.check("generator-invalid-set-rejected", rejected.returncode == 2 and "V032" in rejected.stderr
                and "rejected" in rejected.stderr and sha256_file(model_copy) == before,
                "rc=%s stderr=%r" % (rejected.returncode, rejected.stderr[-300:]))
        # A hand-edited region is drift; --write restores exactly the
        # repository model and is then idempotent.
        shutil.copy(os.path.join(REPO_ROOT, MODEL), model_copy)
        write_text(model_copy, model_text.replace('G9S_PROFILE_DESCRIPTOR: "c6f114ab173f1722"',
                                                  'G9S_PROFILE_DESCRIPTOR: "0000000000000000"', 1))
        drift = profiles_cli(["--check", "--model", model_copy])
        h.check("generator-check-catches-hand-edit", drift.returncode == 1 and drift.stderr.strip() == "DIFFERS R4"
                and drift.stdout.count("OK ") == regions - 1, "rc=%s stdout=%r stderr=%r" % (drift.returncode, drift.stdout, drift.stderr))
        written = profiles_cli(["--write", "--model", model_copy])
        h.check("generator-write-restores", written.returncode == 0
                and sha256_file(model_copy) == sha256_file(os.path.join(REPO_ROOT, MODEL))
                and "written R4 corp1 corp2" in written.stdout and "unchanged R1c corp1 corp2" in written.stdout
                and "render.py with-vpn --write" in written.stdout, "rc=%s stdout=%r" % (written.returncode, written.stdout))
        again = profiles_cli(["--write", "--model", model_copy])
        h.check("generator-write-idempotent", again.returncode == 0 and again.stdout.count("unchanged ") == regions
                and "written" not in again.stdout and "next:" not in again.stdout
                and sha256_file(model_copy) == sha256_file(os.path.join(REPO_ROOT, MODEL)), again.stdout)
        # A model without a region, with a malformed marker, with an unknown
        # region, with a marker inside a region, or closed by a foreign
        # marker: a startup error that names the defect, nothing written.
        broken = (
            ("missing-region", model_text.replace("  # g9s-generated-begin: R5\n", "", 1).replace(
                "  # g9s-generated-end: R5\n", "", 1), "no region R5"),
            ("missing-region-r4p", model_text.replace("  # g9s-generated-begin: R4p\n", "", 1).replace(
                "  # g9s-generated-end: R4p\n", "", 1), "no region R4p"),
            ("malformed-marker", model_text.replace("# g9s-generated-begin: R5", "# g9s-generated-begin: R5 networks", 1),
             "malformed region marker"),
            ("unknown-region", model_text + "  # g9s-generated-begin: R9\n  x: 1\n  # g9s-generated-end: R9\n", "region R9"),
            ("marker-inside-region", model_text.replace("      proxy-corp1:\n",
                                                        "      proxy-corp1:\n      # g9s-generated-begin: R3x\n", 1),
             "marker inside region R3n"),
            ("foreign-end-marker", model_text.replace("  # g9s-generated-end: R5\n", "  # g9s-generated-end: R4\n", 1),
             "closed by a marker of another region"),
            ("region-never-closed", model_text.replace("  # g9s-generated-end: R5\n#@ end\n", "", 1), "never closed"),
            ("less-indented-content", model_text.replace("  proxy-corp1:\n    internal: true\n", " proxy-corp1:\n", 1),
             "not indented like its markers"),
            ("end-without-begin", model_text.replace("  # g9s-generated-begin: R5\n", "", 1), "without an open region"),
        )
        for name, text, fragment in broken:
            shutil.copy(os.path.join(REPO_ROOT, MODEL), model_copy)
            write_text(model_copy, text)
            before = sha256_file(model_copy)
            proc = profiles_cli(["--check", "--model", model_copy])
            h.mutation("generator-model-" + name,
                       lambda proc=proc, fragment=fragment, before=before: (
                           proc.returncode == 2 and fragment in proc.stderr and sha256_file(model_copy) == before))
        # Startup errors of the set and of the command line.
        empty = os.path.join(os.path.dirname(model_copy), "empty")
        os.makedirs(empty)
        h.check("generator-empty-dir-is-startup-error",
                profiles_cli(["--print", "--profiles-dir", empty]).returncode == 2)
        h.check("generator-missing-dir-is-startup-error",
                profiles_cli(["--print", "--profiles-dir", empty + "-nope"]).returncode == 2)
        h.check("generator-needs-one-action", profiles_cli([]).returncode == 2
                and profiles_cli(["--write", "--check"]).returncode == 2
                and profiles_cli(["--print", "--model", empty + "-nope"]).returncode == 0)
        h.check("generator-check-missing-model", profiles_cli(["--check", "--model", empty + "-nope"]).returncode == 2)
        # The fixture corpus: three profiles, one of them with a dash in its
        # id; the names follow the id order; every region parses back.
        fixture_profiles = manifest.load_and_validate(manifest.profile_paths_in(FIX_PROFILES))
        out = profiles_cli(["--print", "--profiles-dir", FIX_PROFILES])
        regions = printed_regions(out.stdout)
        fragments = composegen.fragments(fixture_profiles)
        h.check("generator-fixture-order", out.returncode == 0
                and list(yaml.safe_load(regions.get("R4", ""))) == ["vpn-alpha", "vpn-beta", "vpn-gamma-x"]
                and list(yaml.safe_load(regions.get("R4p", ""))) == ["vpn-alpha", "vpn-beta", "vpn-gamma-x"],
                "rc=%s stderr=%r" % (out.returncode, out.stderr[-200:]))
        h.check("generator-fixture-dash-id",
                "VPN_GAMMA_X_IMAGE: {consumers: [vpn-gamma-x]}" in regions.get("R1k", "")
                and 'image: "${VPN_GAMMA_X_IMAGE:?VPN_GAMMA_X_IMAGE is not set}"' in regions.get("R4", "")
                and 'image: "${VPN_GAMMA_X_IMAGE:?VPN_GAMMA_X_IMAGE is not set}"' in regions.get("R4p", "")
                and 'vpn-manifest-gamma-x: {consumers: [router, vpn-alpha, vpn-beta, vpn-gamma-x], mode: "0600"}\n' in regions.get("R2", "")
                and 'vpn-driver-alpha-config: {consumers: [vpn-alpha], mode: "0600", visibility: invisible}\n' in regions.get("R2", "")
                and 'vpn-cred-beta-auth: {consumers: [vpn-beta], mode: "0600", visibility: invisible}\n' in regions.get("R2", "")
                and "vpn-cred-gamma-x" not in regions.get("R2", "") and "vpn-driver-beta" not in regions.get("R2", ""),
                regions.get("R2", ""))
        # The panel edition of the sidecars mounts nothing; the local edition does.
        r4_text, r4p_text = yaml.safe_load(regions.get("R4", "")), yaml.safe_load(regions.get("R4p", ""))
        h.check("generator-fixture-r4p-without-volumes",
                all("volumes" not in svc for svc in r4p_text.values())
                and all(len(svc["volumes"]) == 2 for svc in r4_text.values()))
        h.check("generator-fixture-parse-back",
                all(yaml.safe_load(regions[name]) == fragments[name] for name in composegen.REGION_ORDER))
        h.check("generator-fixture-check-is-drift", profiles_cli(["--check", "--profiles-dir", FIX_PROFILES]).returncode == 1)
    finally:
        shutil.rmtree(os.path.dirname(model_copy), ignore_errors=True)


# -----------------------------------------------------------------------
# 5b. Growth: the local delivery leaves the neighbours alone (D-004 (в));
#     the panel delivery carries a named limit (K3)
# -----------------------------------------------------------------------

def service_blocks(lines):
    """{name: text} of the lines of a region (or of a ``services:`` section):
    a block opens at a column-0 key and runs to the next one."""
    blocks, current = {}, None
    for line in lines:
        if line[:1] not in ("", " ", "#"):
            current = line.split(":", 1)[0]
            blocks[current] = line + "\n"
        elif current is not None:
            blocks[current] += line + "\n"
    return blocks


def file_service_blocks(text):
    """{name: text} of the services (or networks) of a materialized file:
    indent-2 keys. Region marker lines are left out, so a block that happens
    to be the last one before a marker compares with the same block placed
    before another service."""
    blocks, current = {}, None
    for line in text.split("\n"):
        if re.match(r"^ *# g9s-generated-(begin|end): ", line):
            continue
        if re.match(r"^  [a-z0-9-]+:\s*$", line):
            current = line.strip().rstrip(":")
            blocks[current] = line + "\n"
        elif current is not None and (line.startswith("    ") or line.startswith("  #") or line == ""):
            blocks[current] += line + "\n"
        elif line.strip():
            current = None
    return {name: block.rstrip("\n") + "\n" for name, block in blocks.items()}


def growth_findings(composegen, manifest, two, three, service_renderer=None, before_set=None):
    """[] when the third profile leaves the definitions of the two existing
    sidecars and of their networks byte-identical in BOTH editions of the
    sidecar region (R4 — local delivery, R4p — panel delivery): only the new
    sidecar, its networks, the image keys and the router (its attachments and
    the set descriptor) may change. ``service_renderer`` / ``before_set``
    exist for the mutation self-test of this very checker."""
    service_renderer = service_renderer or composegen.sidecar_service
    problems = []

    def sidecars(profiles, region):
        if before_set is not None:
            before_set(profiles)
        return composegen.render(region, {composegen.service_name(profile): service_renderer(profile)
                                           for profile in sorted(profiles, key=lambda p: p.id)})

    added = [profile.id for profile in three if profile.id not in {p.id for p in two}]
    for region in ("R4", "R4p"):
        old, new = sidecars(two, region), sidecars(three, region)
        old_blocks, new_blocks = service_blocks(old.splitlines()), service_blocks(new.splitlines())
        for profile in sorted(two, key=lambda p: p.id):
            name = composegen.service_name(profile)
            if old_blocks.get(name) != new_blocks.get(name):
                problems.append("sidecar-%s: its definition changes when a profile is added (%s)" % (profile.id, region))
        if list(new_blocks) != list(old_blocks) + ["vpn-" + pid for pid in added] or not new.startswith(old):
            problems.append("%s: the three-profile sidecars are not the two-profile text plus the new ones" % region)
    old_nets = service_blocks(composegen.render("R5", composegen.network_definitions(two)).splitlines())
    new_nets = service_blocks(composegen.render("R5", composegen.network_definitions(three)).splitlines())
    for profile in two:
        for prefix in ("proxy-", "egress-"):
            if old_nets.get(prefix + profile.id) != new_nets.get(prefix + profile.id):
                problems.append("network-%s%s: its definition changes when a profile is added" % (prefix, profile.id))
    old_keys, new_keys = composegen.image_keys(two), composegen.image_keys(three)
    if any(new_keys.get(key) != value for key, value in old_keys.items()) or len(new_keys) != len(old_keys) + len(added):
        problems.append("image-keys: the keys of the existing profiles change")
    if manifest.set_descriptor(two) == manifest.set_descriptor(three):
        problems.append("router: the set descriptor does not follow the set")
    return problems


def file_sections(text):
    """(service blocks, network blocks) of a materialized file."""
    return (file_service_blocks(text[text.index("\nservices:\n"):text.index("\nnetworks:\n")]),
            file_service_blocks(text[text.index("\nnetworks:\n"):]))


# (label, profiles directory) of the growth renders: the two-profile set and
# the same set plus one profile.
GROWTH_SETS = (("two", ("alpha.yaml", "beta.yaml")), ("three", ("alpha.yaml", "beta.yaml", "gamma-x.yaml")))


def test_growth(h, composegen, manifest):
    """D-004 (в) for both deliveries: a profile added to the set changes no
    existing service definition — devbox, the file services, route-init and
    every existing sidecar are byte-identical in with-vpn and in
    with-vpn-panel alike. What the panel makes of the template afterwards is
    the named limit pinned by ``test_panel_delivery_limit`` (K3), not a growth
    claim."""
    three = manifest.load_and_validate(manifest.profile_paths_in(FIX_PROFILES))
    two_dir = os.path.join(temp_dir(), "profiles")
    os.makedirs(two_dir)
    for name in ("alpha.yaml", "beta.yaml"):
        shutil.copy(os.path.join(FIX_PROFILES, name), two_dir)
    two = manifest.load_and_validate(manifest.profile_paths_in(two_dir))
    h.equal("growth-sets", ([p.id for p in two], [p.id for p in three]), (["alpha", "beta"], ["alpha", "beta", "gamma-x"]))
    problems = growth_findings(composegen, manifest, two, three)
    h.check("growth-fragments-leave-the-neighbours-alone", not problems, "; ".join(problems[:5]))
    # The same through the real tools: profiles.py --write and render.py on
    # a temp copy of deploy/, once per set; the files are compared block by
    # block (text, so a recreated container would be visible as a changed
    # definition even where the YAML objects would compare equal).
    deploy = temp_deploy(h)
    model_copy = os.path.join(deploy, "compose.model.yml")
    panel_renders = {}
    try:
        for variant in VPN_VARIANTS:
            label = "growth-e2e"
            rendered = {}
            for set_label, _names in GROWTH_SETS:
                shutil.copy(os.path.join(REPO_ROOT, MODEL), model_copy)
                profiles_dir = two_dir if set_label == "two" else FIX_PROFILES
                write = profiles_cli(["--write", "--profiles-dir", profiles_dir, "--model", model_copy])
                h.check("%s-%s-write-%s" % (label, variant, set_label), write.returncode == 0
                        and "DIFFERS" not in write.stdout, write.stderr)
                out = run([PYTHON, "-B", os.path.join(deploy, "render.py"), variant])
                h.check("%s-%s-render-%s" % (label, variant, set_label), out.returncode == 0, out.stderr)
                rendered[set_label] = out.stdout
            if variant in PANEL_VARIANTS:
                panel_renders.update(rendered)
            old_blocks, old_nets = file_sections(rendered["two"])
            new_blocks, new_nets = file_sections(rendered["three"])
            for name in ("vpn-alpha", "vpn-beta") + BASE_SERVICES + ("route-init",):
                h.check("%s-%s-%s-byte-identical" % (label, variant, name),
                        name in old_blocks and old_blocks[name] == new_blocks.get(name))
            h.check("%s-%s-new-sidecar-only-in-three" % (label, variant),
                    "vpn-gamma-x" not in old_blocks and "vpn-gamma-x" in new_blocks)
            # The router changes exactly in its generated attachments and
            # the set descriptor.
            def generated_attachment(lines):
                # The generated proxy attachments: the "      proxy-<id>:"
                # keys and the static ipv4_address children inside them.
                out, in_proxy = [], False
                for line in lines:
                    if line.startswith("      proxy-"):
                        in_proxy = True
                        continue
                    if in_proxy and line.startswith("        "):
                        continue
                    in_proxy = False
                    if "G9S_SET_DESCRIPTOR" not in line:
                        out.append(line)
                return out

            old_router = generated_attachment(old_blocks["router"].split("\n"))
            new_router = generated_attachment(new_blocks["router"].split("\n"))
            h.check("%s-%s-router-changes-only-in-generated-lines" % (label, variant), old_router == new_router)
            added = [profile.id for profile in three if profile.id not in {p.id for p in two}]
            added_sidecars = ["vpn-" + pid for pid in added]
            h.check("%s-%s-existing-services-and-networks-unchanged" % (label, variant),
                    all(old_blocks[name] == new_blocks.get(name) for name in old_blocks if name != "router")
                    and set(new_blocks) - set(old_blocks) == set(added_sidecars)
                    and all(old_nets[name] == new_nets.get(name) for name in old_nets)
                    and set(new_nets) - set(old_nets) == {"proxy-" + pid for pid in added} | {"egress-" + pid for pid in added},
                    "%s / %s" % (sorted(new_blocks), sorted(new_nets)))
            old_envs = yaml.safe_load(rendered["two"])["x-g9s-config"]["envs"]
            new_envs = yaml.safe_load(rendered["three"])["x-g9s-config"]["envs"]
            # The consumers of the host path grow with the set only in the
            # local delivery; in the panel delivery the list does not depend
            # on the set (R1p).
            host_grows = (new_envs["DEVBOX_HOST_PATH"]["consumers"]
                          == old_envs["DEVBOX_HOST_PATH"]["consumers"] + added_sidecars) if variant == "with-vpn" \
                else new_envs["DEVBOX_HOST_PATH"] == old_envs["DEVBOX_HOST_PATH"]
            h.check("%s-%s-config-env-keys" % (label, variant),
                    host_grows
                    and all(new_envs.get(key) == value for key, value in old_envs.items() if key != "DEVBOX_HOST_PATH")
                    and set(new_envs) - set(old_envs) == {"VPN_%s_IMAGE" % pid.upper().replace("-", "_") for pid in added},
                    "%r" % (new_envs,))
            old_files = yaml.safe_load(rendered["two"])["x-g9s-config"].get("files") or {}
            new_files = yaml.safe_load(rendered["three"])["x-g9s-config"].get("files") or {}
            if variant not in PANEL_VARIANTS:
                # Local delivery: no VPN file key at all and the file keys of
                # the base services unchanged, so nothing is delivered to an
                # existing container beyond its unchanged definition.
                h.check("growth-e2e-%s-no-vpn-file-keys" % variant,
                        new_files == old_files and not any(key.startswith("vpn-") for key in new_files),
                        "%r" % (new_files,))
            else:
                # Template fact: the keys of the base services and the driver
                # and credential keys of the existing profiles are unchanged
                # (each reaches its own sidecar only); the manifest keys are
                # the named limit (K3, pinned below); the added profile brings
                # exactly its own keys — gamma-x is a dummy: its manifest only.
                h.check("growth-e2e-%s-driver-file-keys-unchanged" % variant,
                        all(new_files.get(key) == value for key, value in old_files.items() if not key.startswith("vpn-manifest-"))
                        and set(new_files) - set(old_files) == {"vpn-manifest-" + pid for pid in added},
                        "%r" % (new_files,))
    finally:
        shutil.rmtree(os.path.dirname(deploy), ignore_errors=True)
    return panel_renders


# K3 — a named limit of the panel delivery (Path A). The panel appends one
# file mount per declared file key to every consumer. FR-9 needs the whole
# set of manifests in every sidecar, so every vpn-manifest-<p> key names
# every sidecar as a consumer — and a profile added to the set therefore
# changes the DELIVERED configuration of every existing sidecar (it gains the
# key of the new profile) although its definition in the template is
# unchanged. Whether the panel recreates those containers is not proven
# here (P5); the decision on the delivery scheme belongs to P5. This pin
# holds the limit as it stands: it goes red when the scheme changes — and
# also when the delivery of the set to the sidecars is removed, because then
# no sidecar could validate the whole set.

def panel_delivery_findings(doc, previous=None, added=()):
    """Messages when the panel delivery is not as the named limit states:
    every ``vpn-manifest-<p>`` key reaches the router and every sidecar; with
    ``previous`` (the smaller set) and the ``added`` ids, every existing key
    reaches the previous consumers plus the new sidecars, and the key of each
    added profile reaches the existing sidecars too (the limit itself)."""
    problems = []
    services = doc.get("services") or {}
    files = (doc.get("x-g9s-config") or {}).get("files") or {}
    sidecars = sorted(name for name in services if name.startswith("vpn-"))
    manifests = sorted(key for key in files if key.startswith("vpn-manifest-"))
    if manifests != sorted("vpn-manifest-" + name[4:] for name in sidecars):
        problems.append("set-delivery: manifest keys %s, expected one per profile %s" % (manifests, sidecars))
    for key in manifests:
        consumers = (files.get(key) or {}).get("consumers")
        if consumers != ["router"] + sidecars:
            problems.append("set-delivery: %s reaches %r, expected the router and every sidecar %r — without the "
                            "whole set no sidecar can validate it" % (key, consumers, ["router"] + sidecars))
    # The driver config and every credential of a profile reach the sidecar of
    # that profile only and are invisible (63 §1).
    for key in sorted(files):
        own = re.match(r"^vpn-(?:driver|cred)-([a-z0-9][a-z0-9-]*?)-(?:config|[a-z0-9]+)$", key)
        if own and ((files.get(key) or {}).get("consumers") != ["vpn-" + own.group(1)]
                    or (files.get(key) or {}).get("visibility") != "invisible"):
            problems.append("own-delivery: %s is %r, expected its own sidecar vpn-%s only, invisible"
                            % (key, files.get(key), own.group(1)))
    if previous is not None:
        old_files = (previous.get("x-g9s-config") or {}).get("files") or {}
        old_sidecars = sorted(name for name in previous.get("services") or {} if name.startswith("vpn-"))
        new_sidecars = [name for name in sidecars if name not in old_sidecars]
        for key in sorted(old_files):
            if key.startswith("vpn-manifest-"):
                expected = (old_files[key] or {}).get("consumers", []) + new_sidecars
                if (files.get(key) or {}).get("consumers") != expected:
                    problems.append("limit: %s reaches %r, expected the previous consumers plus the new sidecars %r"
                                    % (key, (files.get(key) or {}).get("consumers"), expected))
            elif files.get(key) != old_files[key]:
                problems.append("own-delivery: %s changes when a profile is added" % key)
        for pid in added:
            key = "vpn-manifest-" + pid
            reached = set((files.get(key) or {}).get("consumers") or [])
            if key not in files:
                problems.append("limit: the key of the added profile %s is missing" % key)
            elif not set(old_sidecars) <= reached:
                problems.append("limit: %s does not reach the existing sidecars %s — the delivered configuration of "
                                "an existing sidecar would not change; the limit as named no longer holds"
                                % (key, sorted(set(old_sidecars) - reached)))
    return problems


def test_panel_delivery_limit(h, composegen, manifest, panel_renders):
    # The materialized panel template of the active set.
    doc = yaml.safe_load(read(os.path.join(REPO_ROOT, VARIANT_FILES["with-vpn-panel"])))
    problems = panel_delivery_findings(doc)
    h.check("panel-delivery-limit-active-set", not problems, "; ".join(problems[:4]))
    if not panel_renders:
        h.not_proven("panel-delivery-limit-growth", "the panel template was not rendered for the two sets")
        return
    old_doc, new_doc = yaml.safe_load(panel_renders["two"]), yaml.safe_load(panel_renders["three"])
    added = sorted(name[4:] for name in new_doc["services"]
                   if name.startswith("vpn-") and name not in old_doc["services"])
    h.equal("panel-delivery-limit-added-profiles", added, ["gamma-x"])
    problems = panel_delivery_findings(old_doc)
    h.check("panel-delivery-limit-two-set", not problems, "; ".join(problems[:4]))
    # The limit, stated as a fact and held: with the third profile every
    # existing sidecar becomes a consumer of the new key.
    limit = panel_delivery_findings(new_doc, old_doc, added)
    h.check("panel-delivery-limit-growth-is-the-named-limit", not limit, "; ".join(limit[:4]))
    old_sidecars = sorted(name for name in old_doc["services"] if name.startswith("vpn-"))
    gained = {name: [key for key in (new_doc["x-g9s-config"]["files"] or {})
                     if name in ((new_doc["x-g9s-config"]["files"][key] or {}).get("consumers") or [])
                     and name not in ((old_doc["x-g9s-config"]["files"].get(key) or {}).get("consumers") or [])]
              for name in old_sidecars}
    h.check("panel-delivery-limit-existing-sidecars-gain-the-new-key",
            gained == {name: ["vpn-manifest-gamma-x"] for name in old_sidecars}, "%r" % (gained,))
    # Mutations: the pin goes red when the scheme changes in either direction.
    def narrowed(doc, key, consumers):
        broken = copy.deepcopy(doc)
        broken["x-g9s-config"]["files"][key]["consumers"] = consumers
        return broken

    for name, broken, expect in (
            ("set-no-longer-delivered-to-sidecars", narrowed(new_doc, "vpn-manifest-gamma-x", ["router", "vpn-gamma-x"]),
             "set-delivery"),
            ("router-removed-from-a-key", narrowed(new_doc, "vpn-manifest-alpha", ["vpn-alpha", "vpn-beta", "vpn-gamma-x"]),
             "set-delivery"),
            ("key-of-the-added-profile-missing",
             {**copy.deepcopy(new_doc), "x-g9s-config": dict(new_doc["x-g9s-config"], files={
                 k: v for k, v in new_doc["x-g9s-config"]["files"].items() if k != "vpn-manifest-gamma-x"})},
             "limit"),
            ("old-key-not-extended-to-the-new-sidecar",
             narrowed(new_doc, "vpn-manifest-alpha", ["router", "vpn-alpha", "vpn-beta"]), "limit"),
            ("consumers-order-changed", narrowed(new_doc, "vpn-manifest-beta", ["vpn-alpha", "router", "vpn-beta", "vpn-gamma-x"]),
             "set-delivery"),
            ("credential-key-shared-with-another-sidecar", narrowed(new_doc, "vpn-cred-alpha-auth", ["vpn-alpha", "vpn-beta"]),
             "own-delivery"),
            ("driver-key-made-visible",
             {**copy.deepcopy(new_doc), "x-g9s-config": dict(new_doc["x-g9s-config"], files={
                 k: (dict(v, visibility="visible") if k == "vpn-driver-alpha-config" else v)
                 for k, v in new_doc["x-g9s-config"]["files"].items()})},
             "own-delivery")):
        findings = panel_delivery_findings(broken, old_doc, added)
        h.mutation("panel-delivery-limit-" + name,
                   lambda findings=findings, expect=expect: any(item.startswith(expect + ":") for item in findings))
    h.mutation("panel-delivery-limit-control-unmodified-docs-pass",
               lambda: not panel_delivery_findings(new_doc, old_doc, added))


def test_generator_library(h, composegen, manifest):
    active = active_set(manifest)
    h.raises("library-rejects-a-non-profile", TypeError, composegen.regions, [{"id": "corp1"}])
    h.raises("library-rejects-an-empty-set", composegen.ComposeGenError, composegen.regions, [])
    h.raises("library-rejects-a-twice-named-id", composegen.ComposeGenError, composegen.regions, [active[0], active[0]])
    h.raises("library-rejects-an-invalid-id", composegen.ComposeGenError, composegen.regions,
             [dataclasses.replace(active[0], id="Bad Id")])
    h.raises("library-refuses-an-unquotable-scalar", composegen.ComposeGenError, composegen.regions,
             [dataclasses.replace(active[0], listener_address='100.100.1.3"')])
    h.raises("library-refuses-a-non-address", composegen.ComposeGenError, composegen.regions,
             [dataclasses.replace(active[0], listener_address="100.100.1.3\n")])
    model_text = read(os.path.join(REPO_ROOT, MODEL))
    regions = composegen.regions(active)
    spliced = composegen.splice_regions(model_text, dict(regions, R4=regions["R4"] + '  vpn-extra:\n    image: "x"\n'))
    before, after = composegen.split_regions(model_text), composegen.split_regions(spliced)
    h.check("library-splice-touches-the-named-region-only",
            all(after[name].lines == before[name].lines for name in after if name != "R4")
            and after["R4"].lines != before["R4"].lines and len(after["R4"].lines) == len(before["R4"].lines) + 2)
    h.check("library-splice-keeps-the-rest-of-the-model",
            re.sub(r"(?ms)^ *# g9s-generated-begin: \w+\n.*?^ *# g9s-generated-end: \w+\n", "", model_text)
            == re.sub(r"(?ms)^ *# g9s-generated-begin: \w+\n.*?^ *# g9s-generated-end: \w+\n", "", spliced))
    h.raises("library-splice-needs-every-region", composegen.ComposeGenError, composegen.splice_regions,
             model_text, {name: text for name, text in regions.items() if name != "R3e"})
    h.raises("library-refuses-a-nested-region", composegen.ComposeGenError, composegen.splice_regions,
             model_text.replace("      proxy-corp1:\n", "      proxy-corp1:\n      # g9s-generated-begin: R3x\n", 1),
             regions)
    h.raises("library-refuses-indented-generated-text", composegen.ComposeGenError, composegen.splice_regions,
             model_text, dict(regions, R4="  indented\n"))


# -----------------------------------------------------------------------
# 6. Mutation self-tests: every checker goes red on a broken copy
# -----------------------------------------------------------------------

DNS_BLOCK = '    dns:\n      - "${VPN_ROUTER_TRANSIT_IP:?VPN_ROUTER_TRANSIT_IP is not set}"\n'
BARRIER = 'DEVBOX_RUNTIME_ROUTE_BARRIER: "1"\n'
# The one namespaced sysctl of devbox in the VPN variants (found on the stand, 2026-12-16): its
# devices are born with the loose reverse-path filter — strict drops inbound SSH once the default
# route leaves through the router, and /proc/sys is read-only inside the container.
DEVBOX_SYSCTL_KEY = "net.ipv4.conf.default.rp_filter"
DEVBOX_SYSCTL = {DEVBOX_SYSCTL_KEY: "2"}
DEVBOX_SYSCTL_FORMS = ([DEVBOX_SYSCTL_KEY + "=2"], DEVBOX_SYSCTL)
DEVBOX_SYSCTLS = '    sysctls:\n      net.ipv4.conf.default.rp_filter: "2"\n'
R3E_BEGIN = "      # g9s-generated-begin: R3e\n"
BOOTSTRAP = '    bootstrap.json: {consumers: [sftpgo], mode: "0644", visibility: invisible}\n'
# The generated lines of the first sidecar of the active set (FR-9 pins).
BIND_TAIL = '        read_only: true\n        bind:\n          create_host_path: false\n'
# The router address of devbox (both VPN deliveries) and the hand-written
# healthcheck and state bind of route-init (the value of create_host_path
# differs per delivery and is not part of the anchor).
ROUTER_IP_LINE = '      DEVBOX_RUNTIME_ROUTER_IP: "${VPN_ROUTER_TRANSIT_IP:?VPN_ROUTER_TRANSIT_IP is not set}"\n'
ROUTE_INIT_HEALTHCHECK_TEXT = (
    '    healthcheck:\n'
    '      # The status command of the keeper: readiness enabled with the identity\n'
    '      # of this namespace plus a live readback of the routes. While the keeper\n'
    '      # waits for the router, the status is not ok: the container is unhealthy\n'
    '      # for the whole wait. That is a state to read, never one to react on by\n'
    '      # restarting the container — the wait is the design, and the barrier of\n'
    '      # devbox bounds it.\n'
    '      test: ["CMD", "/usr/local/bin/route-init-entrypoint.sh", "status"]\n'
    '      interval: 10s\n      timeout: 10s\n      retries: 3\n      start_period: 20s\n')
ROUTE_INIT_STATE_BIND = ('      - type: bind\n        source: "%s/services/vpn/route-init"\n        target: /state\n'
                         '        bind:\n' % HOST_SUBST)


def manifest_bind_text(pid):
    """A bind of one manifest — the shape the contract no longer allows."""
    return ('      - type: "bind"\n        source: "%s/services/vpn/%s/manifest.yaml"\n'
            '        target: "/etc/g9s/vpn/profiles/%s.yaml"\n' % (HOST_SUBST, pid, pid)) + BIND_TAIL


# The generated mount of the manifest directory (identical in every sidecar).
MANIFESTS_DIR_BIND = ('      - type: "bind"\n        source: "%s/services/vpn/manifests"\n'
                      '        target: "%s"\n' % (HOST_SUBST, MANIFESTS_DIR)) + BIND_TAIL
SIDECAR_CORP1_VOLUMES = ('      egress-corp1: {}\n    tmpfs:\n      - "%s"\n    volumes:\n' % WORK_TMPFS)
CORP1_DRIVER_HEAD = '      - type: "bind"\n        source: "%s/services/vpn/corp1/driver"\n' % HOST_SUBST
CORP1_DRIVER_BIND = CORP1_DRIVER_HEAD + '        target: "%s"\n' % DRIVER_MOUNT + BIND_TAIL
FOREIGN_DRIVER_BIND = ('      - type: "bind"\n        source: "%s/services/vpn/corp2/driver"\n'
                       '        target: "/run/g9s-vpn/driver2"\n' % HOST_SUBST) + BIND_TAIL
CORP1_DESCRIPTOR = '      G9S_PROFILE_DESCRIPTOR: "%s"\n' % GOLDEN_DESCRIPTORS["corp1"]
# The hand-written mount of the manifest directory in the router.
ROUTER_MANIFESTS_BIND = ('      - type: bind\n        source: "%s/services/vpn/manifests"\n'
                         '        target: %s\n        read_only: true\n        bind:\n'
                         '          create_host_path: false\n' % (HOST_SUBST, MANIFESTS_DIR))


def replace(old, new):
    return lambda text: mutate(text, old, new)


def mutate(text, old, new):
    if old not in text:
        raise ValueError("mutation anchor not found: %r" % (old,))
    return text.replace(old, new, 1)


ROUTER_OPEN = '  router:\n    image: "${VPN_ROUTER_IMAGE:?VPN_ROUTER_IMAGE is not set}"\n'
# (name, variant, tag of the pin that must go red, how the copy is broken)
FILE_MUTATIONS = (
    ("privileged-key", "with-vpn", "no-privileged", replace(ROUTER_OPEN, "  router:\n    privileged: true\n" + ROUTER_OPEN[len("  router:\n"):])),
    ("port-on-sidecar", "with-vpn", "no-ports", replace("  vpn-corp1:\n", '  vpn-corp1:\n    ports:\n      - "1080:1080"\n')),
    ("compose-profiles", "with-vpn", "no-profiles", replace("  route-init:\n", "  route-init:\n    profiles:\n      - vpn\n")),
    ("undeclared-key", "with-vpn", "undeclared-key",
     replace('image: "${VPN_CORP1_IMAGE:?VPN_CORP1_IMAGE is not set}"', 'image: "${VPN_CORP9_IMAGE:?VPN_CORP9_IMAGE is not set}"')),
    ("key-without-consumers", "with-vpn", "no-consumer",
     replace("VPN_CORP1_IMAGE: {consumers: [vpn-corp1]}", "VPN_CORP1_IMAGE: {consumers: []}")),
    ("consumer-without-use", "with-vpn", "consumers-mismatch",
     replace("VPN_CORP2_IMAGE: {consumers: [vpn-corp2]}", "VPN_CORP2_IMAGE: {consumers: [router]}")),
    ("declared-but-never-used", "with-vpn", "declared-but-unused",
     replace("    VPN_ROUTE_INIT_IMAGE: {consumers: [route-init]}\n",
             "    VPN_ROUTE_INIT_IMAGE: {consumers: [route-init]}\n    VPN_EXTRA_IMAGE: {consumers: [router]}\n")),
    ("envs-key-in-environment", "with-vpn", "envs-in-environment", replace(R3E_BEGIN, '      VPN_ROUTER_IMAGE: "x"\n' + R3E_BEGIN)),
    ("bind-without-create-host-path", "with-vpn", "create-host-path",
     replace(ROUTER_MANIFESTS_BIND, ROUTER_MANIFESTS_BIND.replace("        bind:\n          create_host_path: false\n",
                                                                   "        bind: {}\n"))),
    ("router-bind-writable", "with-vpn", "router-volumes",
     replace(ROUTER_MANIFESTS_BIND, ROUTER_MANIFESTS_BIND.replace("        read_only: true\n", "", 1))),
    ("router-without-manifest-dir", "with-vpn", "router-volumes", replace(ROUTER_MANIFESTS_BIND, "")),
    ("router-individual-manifest-bind", "with-vpn", "router-volumes",
     replace(ROUTER_MANIFESTS_BIND, ROUTER_MANIFESTS_BIND + manifest_bind_text("corp1"))),
    ("router-manifest-dir-of-one-profile", "with-vpn", "router-volumes",
     replace(ROUTER_MANIFESTS_BIND, ROUTER_MANIFESTS_BIND.replace('/services/vpn/manifests"',
                                                                   '/services/vpn/corp1/manifest.yaml"'))),
    ("sidecar-bind-writable", "with-vpn", "sidecar-corp1-driver",
     replace('        target: "%s"\n        read_only: true\n' % DRIVER_MOUNT,
             '        target: "%s"\n' % DRIVER_MOUNT)),
    # FR-9 as one directory: the manifest directory once, the driver
    # directory of its own profile, nothing else, no set descriptor.
    ("sidecar-individual-manifest-bind", "with-vpn", "sidecar-corp1-manifest-mount",
     replace(SIDECAR_CORP1_VOLUMES, SIDECAR_CORP1_VOLUMES + manifest_bind_text("corp1"))),
    ("sidecar-without-manifest-dir", "with-vpn", "sidecar-corp1-manifest-mount", replace(MANIFESTS_DIR_BIND, "")),
    ("sidecar-manifest-dir-writable", "with-vpn", "sidecar-corp1-manifest-mount",
     replace(MANIFESTS_DIR_BIND, MANIFESTS_DIR_BIND.replace("        read_only: true\n", "", 1))),
    ("sidecar-foreign-manifest-dir", "with-vpn", "sidecar-corp1-manifest-mount",
     replace(MANIFESTS_DIR_BIND, MANIFESTS_DIR_BIND.replace('/services/vpn/manifests"',
                                                              '/services/vpn/corp2/driver"'))),
    ("sidecar-foreign-driver", "with-vpn", "sidecar-corp1-driver",
     replace('        source: "%s/services/vpn/corp1/driver"\n' % HOST_SUBST,
             '        source: "%s/services/vpn/corp2/driver"\n' % HOST_SUBST)),
    ("sidecar-second-driver-mount", "with-vpn", "sidecar-corp1-foreign-mount",
     replace(CORP1_DRIVER_BIND, CORP1_DRIVER_BIND + FOREIGN_DRIVER_BIND)),
    ("sidecar-without-driver", "with-vpn", "sidecar-corp1-driver", replace(CORP1_DRIVER_BIND, "")),
    ("sidecar-set-descriptor-env", "with-vpn", "sidecar-corp1-set-descriptor-env",
     replace(CORP1_DESCRIPTOR, CORP1_DESCRIPTOR + '      G9S_SET_DESCRIPTOR: "%s"\n' % GOLDEN_SET_DESCRIPTOR)),
    ("wrong-label", "with-vpn", "labels", replace("      g9s.devbox.role: router\n", "      g9s.devbox.role: sidecar\n")),
    ("route-init-networks", "with-vpn", "route-init", replace("  route-init:\n", "  route-init:\n    networks:\n      default: {}\n")),
    ("route-init-restart", "with-vpn", "route-init", replace('    restart: unless-stopped\n    command:\n      - keep\n', '    restart: "no"\n    command:\n      - keep\n')),
    ("route-init-command", "with-vpn", "route-init", replace("    command:\n      - keep\n", "    command:\n      - enable\n")),
    ("route-init-healthcheck-missing", "with-vpn", "route-init", replace(ROUTE_INIT_HEALTHCHECK_TEXT, "")),
    ("route-init-state-bind-created", "with-vpn", "create-host-path",
     replace(ROUTE_INIT_STATE_BIND + "          create_host_path: false\n", ROUTE_INIT_STATE_BIND + "          create_host_path: true\n")),
    ("panel-route-init-state-bind-not-created", "with-vpn-panel", "create-host-path",
     replace(ROUTE_INIT_STATE_BIND + "          create_host_path: true\n", ROUTE_INIT_STATE_BIND + "          create_host_path: false\n")),
    ("panel-second-created-bind", "with-vpn-panel", "create-host-path",
     replace('        target: /var/lib/devbox\n        bind:\n          create_host_path: false\n',
             '        target: /var/lib/devbox\n        bind:\n          create_host_path: true\n')),
    ("named-volume", "with-vpn", "no-named-volumes", lambda text: text + "\nvolumes:\n  state: {}\n"),
    ("route-init-waits-healthy-devbox", "with-vpn", "route-init",
     replace("        condition: service_started\n", "        condition: service_healthy\n")),
    ("devbox-cap-add", "with-vpn", "devbox-no-cap_add", replace(DNS_BLOCK, "    cap_add:\n      - NET_ADMIN\n" + DNS_BLOCK)),
    ("devbox-cap-drop", "with-vpn", "devbox-no-cap_drop", replace(DNS_BLOCK, "    cap_drop:\n      - ALL\n" + DNS_BLOCK)),
    ("devbox-device", "with-vpn", "devbox-no-devices", replace(DNS_BLOCK, "    devices:\n      - /dev/net/tun\n" + DNS_BLOCK)),
    ("devbox-without-reverse-path-sysctl", "with-vpn", "devbox-sysctls", replace(DEVBOX_SYSCTLS, "")),
    ("devbox-without-static-transit-address", "with-vpn", "devbox-transit-address",
     replace('      vpn-transit:\n        ipv4_address: "${VPN_DEVBOX_TRANSIT_IP:?VPN_DEVBOX_TRANSIT_IP is not set}"\n', "      vpn-transit: {}\n")),
    ("devbox-reverse-path-sysctl-strict", "with-vpn", "devbox-sysctls",
     replace(DEVBOX_SYSCTLS, '    sysctls:\n      net.ipv4.conf.default.rp_filter: "1"\n')),
    ("devbox-foreign-sysctl", "with-vpn", "devbox-sysctls",
     replace(DEVBOX_SYSCTLS, "    sysctls:\n      net.ipv4.ip_forward: \"1\"\n")),
    ("panel-devbox-without-reverse-path-sysctl", "with-vpn-panel", "devbox-sysctls", replace(DEVBOX_SYSCTLS, "")),
    ("router-without-sysctl", "with-vpn", "router-sysctls", replace("    sysctls:\n      - net.ipv4.ip_forward=1\n", "")),
    # The control process of the router cannot drop root without SETUID and
    # SETGID (RB-A2-09, measured by package R); no other service gets them.
    ("router-without-setuid", "with-vpn", "router-cap_add", replace("      - SETUID\n      - SETGID\n", "      - SETGID\n")),
    ("router-without-setgid", "with-vpn", "router-cap_add", replace("      - SETUID\n      - SETGID\n", "      - SETUID\n")),
    ("panel-router-without-setuid", "with-vpn-panel", "router-cap_add", replace("      - SETUID\n      - SETGID\n", "      - SETGID\n")),
    ("sidecar-gets-setuid", "with-vpn", "sidecar-corp1-cap_add",
     replace('    cap_add:\n      - "NET_ADMIN"\n', '    cap_add:\n      - "NET_ADMIN"\n      - "SETUID"\n')),
    ("route-init-gets-setgid", "with-vpn", "route-init",
     replace("    cap_add:\n      - NET_ADMIN\n    security_opt:\n      - no-new-privileges:true\n    restart: unless-stopped\n",
             "    cap_add:\n      - NET_ADMIN\n      - SETGID\n    security_opt:\n      - no-new-privileges:true\n    restart: unless-stopped\n")),
    ("router-sysctl-value", "with-vpn", "router-sysctls", replace("      - net.ipv4.ip_forward=1\n", "      - net.ipv4.ip_forward=0\n")),
    ("devbox-second-dns", "with-vpn", "devbox-dns", replace(DNS_BLOCK, DNS_BLOCK + '      - "127.0.0.11"\n')),
    ("devbox-dns-not-router", "with-vpn", "devbox-dns",
     replace(DNS_BLOCK, '    dns:\n      - "${VPN_TRANSIT_SUBNET:?VPN_TRANSIT_SUBNET is not set}"\n')),
    ("devbox-barrier-off", "with-vpn", "devbox-barrier", replace(BARRIER, 'DEVBOX_RUNTIME_ROUTE_BARRIER: "0"\n')),
    ("sidecar-depends-on-router", "with-vpn", "no-depends-on",
     replace("  vpn-corp1:\n", "  vpn-corp1:\n    depends_on:\n      router:\n        condition: service_healthy\n")),
    ("router-depends-on-devbox", "with-vpn", "no-depends-on",
     replace(ROUTER_OPEN, "  router:\n    depends_on:\n      devbox:\n        condition: service_started\n" + ROUTER_OPEN[len("  router:\n"):])),
    ("profile-descriptor", "with-vpn", "sidecar-corp1-environment",
     replace('G9S_PROFILE_DESCRIPTOR: "c6f114ab173f1722"', 'G9S_PROFILE_DESCRIPTOR: "0000000000000000"')),
    ("set-descriptor", "with-vpn", "router-environment",
     replace('G9S_SET_DESCRIPTOR: "db69d5ded35a17dc"', 'G9S_SET_DESCRIPTOR: "0000000000000000"')),
    ("sidecar-front-port", "with-vpn", "sidecar-corp1-environment", replace('G9S_FRONT_PORT: "1080"', 'G9S_FRONT_PORT: "2080"')),
    ("sidecar-address", "with-vpn", "sidecar-corp1-networks", replace('ipv4_address: "100.100.1.3"', 'ipv4_address: "100.100.1.4"')),
    # The router's address in a proxy network is static and derived (the
    # first host of the subnet): a drifted or dynamic one must be refused.
    ("router-proxy-address-drifted", "with-vpn", "router-networks",
     replace('      proxy-corp1:\n        ipv4_address: "100.100.1.2"\n', '      proxy-corp1:\n        ipv4_address: "100.100.1.9"\n')),
    ("router-proxy-address-dynamic", "with-vpn", "router-networks", replace('        ipv4_address: "100.100.2.2"\n', "")),
    ("router-proxy-address-into-the-sidecar", "with-vpn", "router-networks",
     replace('        ipv4_address: "100.100.1.2"\n', '        ipv4_address: "100.100.1.3"\n')),
    ("sidecar-egress-dropped", "with-vpn", "sidecar-corp1-networks", replace("    egress-corp1: {}\n", "")),
    ("host-path-consumers", "with-vpn", "host-path-consumers", replace("samba, router, route-init, vpn-corp1", "samba, route-init, vpn-corp1")),
    ("set-image-key-consumers", "with-vpn", "set-image-keys",
     replace("VPN_ROUTER_IMAGE: {consumers: [router]}", "VPN_ROUTER_IMAGE: {consumers: [router, devbox]}")),
    ("profile-image-key-consumers", "with-vpn", "image-key",
     replace("VPN_CORP2_IMAGE: {consumers: [vpn-corp2]}", "VPN_CORP2_IMAGE: {consumers: [vpn-corp1]}")),
    ("panel-file-in-local-variant", "with-vpn", "no-panel-files",
     replace(BOOTSTRAP, BOOTSTRAP + "    vpn-manifest-corp1: {consumers: [router, vpn-corp1]}\n")),
    ("panel-file-missing", "with-vpn-panel", "panel-files",
     replace('    vpn-manifest-corp2: {consumers: [router, vpn-corp1, vpn-corp2], mode: "0600"}\n', "")),
    ("panel-file-consumers", "with-vpn-panel", "panel-files",
     replace('vpn-manifest-corp1: {consumers: [router, vpn-corp1, vpn-corp2], mode: "0600"}',
             'vpn-manifest-corp1: {consumers: [vpn-corp1, vpn-corp2], mode: "0600"}')),
    ("panel-file-loses-a-sidecar", "with-vpn-panel", "panel-files",
     replace('vpn-manifest-corp2: {consumers: [router, vpn-corp1, vpn-corp2], mode: "0600"}',
             'vpn-manifest-corp2: {consumers: [router, vpn-corp1], mode: "0600"}')),
    ("panel-manifest-key-invisible", "with-vpn-panel", "panel-files",
     replace('vpn-manifest-corp1: {consumers: [router, vpn-corp1, vpn-corp2], mode: "0600"}',
             'vpn-manifest-corp1: {consumers: [router, vpn-corp1, vpn-corp2], mode: "0600", visibility: invisible}')),
    ("panel-manifest-key-mode", "with-vpn-panel", "panel-files",
     replace('vpn-manifest-corp1: {consumers: [router, vpn-corp1, vpn-corp2], mode: "0600"}',
             'vpn-manifest-corp1: {consumers: [router, vpn-corp1, vpn-corp2], mode: "0644"}')),
    ("panel-driver-key-missing", "with-vpn-panel", "panel-files",
     replace('    vpn-driver-corp1-config: {consumers: [vpn-corp1], mode: "0600", visibility: invisible}\n', "")),
    ("panel-driver-key-visible", "with-vpn-panel", "panel-files",
     replace('vpn-driver-corp1-config: {consumers: [vpn-corp1], mode: "0600", visibility: invisible}',
             'vpn-driver-corp1-config: {consumers: [vpn-corp1], mode: "0600"}')),
    ("panel-credential-key-shared", "with-vpn-panel", "panel-files",
     replace('vpn-cred-corp1-auth: {consumers: [vpn-corp1], mode: "0600", visibility: invisible}',
             'vpn-cred-corp1-auth: {consumers: [vpn-corp1, vpn-corp2], mode: "0600", visibility: invisible}')),
    ("panel-credential-key-optional", "with-vpn-panel", "panel-files",
     replace('vpn-cred-corp1-auth: {consumers: [vpn-corp1], mode: "0600", visibility: invisible}',
             'vpn-cred-corp1-auth: {consumers: [vpn-corp1], mode: "0600", visibility: invisible, presence: optional}')),
    ("panel-driver-key-named-like-a-manifest", "with-vpn-panel", "panel-files",
     replace("    vpn-driver-corp1-config: {consumers: [vpn-corp1], mode: \"0600\", visibility: invisible}",
             "    vpn-manifest-corp1-config: {consumers: [vpn-corp1], mode: \"0600\", visibility: invisible}")),
    ("panel-driver-key-in-local-variant", "with-vpn", "no-panel-files",
     replace(BOOTSTRAP, BOOTSTRAP + '    vpn-driver-corp1-config: {consumers: [vpn-corp1], mode: "0600", visibility: invisible}\n')),
    ("panel-host-path-consumers", "with-vpn-panel", "host-path-consumers",
     replace("DEVBOX_HOST_PATH: {consumers: [devbox, sftpgo, samba, route-init]}", "DEVBOX_HOST_PATH: {consumers: [devbox, sftpgo, samba, router, route-init]}")),
    ("panel-router-with-volumes", "with-vpn-panel", "router-volumes",
     replace("    environment:\n      G9S_ROUTER_IP:", "    volumes:\n" + ROUTER_MANIFESTS_BIND + "    environment:\n      G9S_ROUTER_IP:")),
    ("panel-sidecar-with-volumes", "with-vpn-panel", "sidecar-corp1-volumes",
     replace('      - "/run/g9s-vpn/work:mode=0700,size=16m,uid=0,gid=0"\n    environment:\n      G9S_PROFILE: "corp1"',
             '      - "/run/g9s-vpn/work:mode=0700,size=16m,uid=0,gid=0"\n    volumes:\n' + MANIFESTS_DIR_BIND + '    environment:\n      G9S_PROFILE: "corp1"')),
    ("sidecar-stdin-open", "with-vpn", "sidecar-corp1-stdin",
     replace('    security_opt:\n      - "no-new-privileges:true"\n    restart: "unless-stopped"\n',
             '    security_opt:\n      - "no-new-privileges:true"\n    stdin_open: true\n    tty: true\n    restart: "unless-stopped"\n')),
    ("devbox-router-ip-missing", "with-vpn", "devbox-router-ip", replace(ROUTER_IP_LINE, "")),
    ("devbox-router-ip-wrong", "with-vpn", "devbox-router-ip",
     replace(ROUTER_IP_LINE, '      DEVBOX_RUNTIME_ROUTER_IP: "${VPN_TRANSIT_SUBNET:?VPN_TRANSIT_SUBNET is not set}"\n')),
    ("devbox-gets-route-state-dir", "with-vpn", "devbox-no-route-state-dir",
     replace(ROUTER_IP_LINE, ROUTER_IP_LINE + '      DEVBOX_RUNTIME_ROUTE_STATE_DIR: "/var/lib/devbox/services/vpn/route-init"\n')),
    ("devbox-gets-a-second-mount", "with-vpn", "devbox-volumes",
     replace('        target: /var/lib/devbox\n        bind:\n          create_host_path: false\n',
             '        target: /var/lib/devbox\n        bind:\n          create_host_path: false\n      - type: bind\n        source: "/tmp"\n        target: /tmp\n        bind:\n          create_host_path: false\n')),
    ("proxy-network-not-internal", "with-vpn", "networks", replace("  proxy-corp1:\n    internal: true\n", "  proxy-corp1:\n    internal: false\n")),
    ("egress-network-internal", "with-vpn", "networks", replace("  egress-corp1:\n    ipam:\n", "  egress-corp1:\n    internal: true\n    ipam:\n")),
    ("transit-subnet-not-a-key", "with-vpn", "networks", replace('subnet: "${VPN_TRANSIT_SUBNET:?VPN_TRANSIT_SUBNET is not set}"', 'subnet: "100.100.0.0/24"')),
    ("proxy-subnet-drifted", "with-vpn", "networks", replace('      - subnet: "100.100.1.0/24"\n', '      - subnet: "100.100.9.0/24"\n')),
    ("required-key-with-default", "with-vpn", "required-key",
     replace("${DEVBOX_UID:?DEVBOX_UID is not set}", "${DEVBOX_UID:-DEVBOX_UID is not set}")),
    ("directive-line-in-generated", "with-vpn", "directive", replace("# Variant: with-vpn\n", "# Variant: with-vpn\n#@ variant panel\n")),
    ("foreign-banner", "with-vpn", "banner", replace("# Variant: with-vpn\n", "# Variant: panel\n")),
    ("model-prose-in-generated", "with-vpn", "model-prose",
     replace("# Variant: with-vpn\n", "# Variant: with-vpn\n# single hand-maintained source of truth\n")),
    ("build-in-panel-template", "with-vpn-panel", "no-build", replace("  samba:\n", "  samba:\n    build: {}\n")),
    ("second-document", "with-vpn-panel", "template-document", lambda text: text + "\n---\n"),
    ("template-too-large", "with-vpn-panel", "template-size", lambda text: text + "#" + "x" * TEMPLATE_LIMIT + "\n"),
)

TOPOLOGY_MUTATIONS = (
    ("sftpgo-gets-a-key", "sftpgo", replace("    image: drakkan/sftpgo:v2.7.6\n", "    image: drakkan/sftpgo:v2.7.6\n    mem_limit: 1g\n")),
    ("samba-image-changed", "samba", replace("    image: crazymax/samba:4.23.8\n", "    image: crazymax/samba:4.23.9\n")),
    ("devbox-gets-a-key", "devbox", replace(DNS_BLOCK, "    ulimits:\n      nproc: 100\n" + DNS_BLOCK)),
    ("devbox-loses-the-barrier", "devbox", replace("      " + BARRIER, "")),
    ("devbox-loses-the-router-address", "devbox", replace(ROUTER_IP_LINE, "")),
    ("devbox-router-address-is-not-the-router", "devbox",
     replace(ROUTER_IP_LINE, '      DEVBOX_RUNTIME_ROUTER_IP: "${VPN_TRANSIT_SUBNET:?VPN_TRANSIT_SUBNET is not set}"\n')),
    ("devbox-gets-the-state-dir-variable", "devbox",
     replace(ROUTER_IP_LINE, ROUTER_IP_LINE + '      DEVBOX_RUNTIME_ROUTE_STATE_DIR: "/var/lib/devbox/services/vpn/route-init"\n')),
    ("devbox-loses-dns", "devbox", replace(DNS_BLOCK, "")),
    ("devbox-loses-the-router-dependency", "devbox", replace("    depends_on:\n      router:\n        condition: service_healthy\n", "")),
    ("devbox-ssh-port-changed", "devbox", replace("${DEVBOX_SSH_PORT:?DEVBOX_SSH_PORT is not set}:22", "${DEVBOX_SSH_PORT:?DEVBOX_SSH_PORT is not set}:23")),
    ("devbox-gets-a-port", "devbox", replace(DNS_BLOCK, '    ports:\n      - "1080:1080"\n' + DNS_BLOCK)),
    ("devbox-gets-a-volume", "devbox", replace(DNS_BLOCK, "    volumes:\n      - /tmp:/tmp\n" + DNS_BLOCK)),
    ("declared-key-attribute-changed", "x-g9s-config", replace("DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox], visibility: invisible}",
                                                                "DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox]}")),
)


def first_document(text):
    """The first YAML document of ``text`` (a second one is the pin's own
    finding, not a crash of the checker)."""
    return next(iter(yaml.safe_load_all(text)), None)


def red(variant, tag, text):
    """Detector: the pin ``tag`` of ``variant`` fires on the broken ``text``."""
    return lambda: any(item.startswith(tag + ":") for item in pin_findings(first_document(text), text, variant))


def directive_in_region(composegen, text):
    """True when a directive line stands inside a generated region (or the
    region grammar itself is broken by the attempt): the renderer would read
    it as a directive of the model."""
    try:
        found = composegen.split_regions(text)
    except composegen.ComposeGenError:
        return True
    return any(line.startswith("#@") for region in found.values() for line in region.lines)


def test_mutations(h, composegen, manifest, docs):
    for name, variant, tag, change in FILE_MUTATIONS:
        h.mutation("pin-" + name, red(variant, tag, change(docs[variant][1])))
    # The growth pin: a sidecar definition that depends on the set (one bind
    # per manifest and the set descriptor in the environment — the first
    # shape of FR-9) is reported; the real generator passes the same checker.
    holder = {}

    def set_bound_renderer(profile):
        service = composegen.sidecar_service(profile)
        service["volumes"] = [
            {"type": "bind", "source": HOST_SUBST + "/services/vpn/%s/manifest.yaml" % other.id,
             "target": "/etc/g9s/vpn/profiles/%s.yaml" % other.id, "read_only": True,
             "bind": {"create_host_path": False}} for other in holder["set"]] + [service["volumes"][-1]]
        service["environment"]["G9S_SET_DESCRIPTOR"] = manifest.set_descriptor(holder["set"])
        return service

    three = manifest.load_and_validate(manifest.profile_paths_in(FIX_PROFILES))
    two = [profile for profile in three if profile.id != "gamma-x"]
    h.mutation("growth-set-bound-sidecar-is-reported",
               lambda: any(item.startswith("sidecar-alpha") or item.startswith("sidecar-beta")
                           for item in growth_findings(composegen, manifest, two, three,
                                                       service_renderer=set_bound_renderer,
                                                       before_set=lambda profiles: holder.__setitem__("set", profiles))))
    h.mutation("growth-control-the-real-generator-passes",
               lambda: not growth_findings(composegen, manifest, two, three))
    base = yaml.safe_load(read(os.path.join(REPO_ROOT, VARIANT_FILES["standalone"])))
    for name, tag, change in TOPOLOGY_MUTATIONS:
        broken = change(docs["with-vpn"][1])
        h.mutation("topology-" + name,
                   lambda broken=broken, tag=tag: any(item.startswith(tag + ":")
                                                       for item in topology_findings(base, yaml.safe_load(broken), ROUTER_IP_SUBST,
                                                                                      HOST_TAIL["with-vpn"])))
    model_text = read(os.path.join(REPO_ROOT, MODEL))
    model_mutations = (
        ("panel-block-loses-the-vpn-delivery", lambda text: model_combination_problems(text),
         replace("#@ variant panel, with-vpn-panel\n    image:", "#@ variant panel\n    image:")),
        # A shared VPN block that reaches one delivery only is a legal
        # combination now — the table of the delivery-specific blocks sees it.
        ("vpn-block-reaches-one-delivery", lambda text: model_delivery_blocks(text) != DELIVERY_BLOCKS,
         replace("#@ variant with-vpn, with-vpn-panel\n\n  # Transparent policy routing", "#@ variant with-vpn\n\n  # Transparent policy routing")),
        ("local-delivery-block-named-with-the-panel", lambda text: model_combination_problems(text),
         replace("#@ variant standalone, with-vpn\n    image: g9s-devbox:p2-local",
                 "#@ variant standalone, with-vpn, panel\n    image: g9s-devbox:p2-local")),
        ("region-r2-in-both-deliveries", lambda text: model_region_problems(composegen, text),
         replace("#@ variant with-vpn-panel\n    # Path A delivers the whole VPN input",
                 "#@ variant with-vpn, with-vpn-panel\n    # Path A delivers the whole VPN input")),
        ("region-r1c-in-both-deliveries", lambda text: model_region_problems(composegen, text),
         replace("#@ variant with-vpn\n    # Local delivery: with VPN the same key",
                 "#@ variant with-vpn, with-vpn-panel\n    # Local delivery: with VPN the same key")),
        ("region-r1p-in-both-deliveries", lambda text: model_region_problems(composegen, text),
         replace("#@ variant with-vpn-panel\n    # Panel delivery: the VPN input arrives",
                 "#@ variant with-vpn, with-vpn-panel\n    # Panel delivery: the VPN input arrives")),
        ("region-r4p-in-both-deliveries", lambda text: model_region_problems(composegen, text),
         replace("#@ variant with-vpn-panel\n\n  # The same sidecars in the panel delivery",
                 "#@ variant with-vpn, with-vpn-panel\n\n  # The same sidecars in the panel delivery")),
        ("region-r4-outside-the-vpn-blocks", lambda text: model_region_problems(composegen, text),
         replace("#@ variant with-vpn, with-vpn-panel\n\n  # Transparent policy routing",
                 "#@ variant panel, with-vpn-panel\n\n  # Transparent policy routing")),
        ("directive-inside-a-region", lambda text: directive_in_region(composegen, text),
         replace("    # g9s-generated-end: R1c\n", "    #@ variant panel\n    # g9s-generated-end: R1c\n")),
        ("directive-spelled-with-a-tab", lambda text: model_combination_problems(text),
         replace("#@ variant panel, with-vpn-panel\n    image:", "#@ variant panel,\twith-vpn-panel\n    image:")),
    )
    for name, detector, change in model_mutations:
        h.mutation("model-" + name, lambda detector=detector, change=change: bool(detector(change(model_text))))


# -----------------------------------------------------------------------
# 7. .env.example, public hygiene, static checks
# -----------------------------------------------------------------------

def env_findings(current, base):
    problems = []
    if not current.startswith(base):
        problems.append("prefix: the lines before the VPN block changed")
    body = current[len(base):] if current.startswith(base) else current
    keys = dict(ENV_VALUE.findall(body))
    for key in sorted(SET_IMAGE_KEYS) + sorted("VPN_%s_IMAGE" % pid.upper() for pid in ACTIVE_SIDECARS):
        if key not in keys:
            problems.append("missing-key: %s" % key)
    for key, value in (("VPN_TRANSIT_SUBNET", "100.100.0.0/24"), ("VPN_ROUTER_TRANSIT_IP", "100.100.0.2"),
                      ("VPN_DEVBOX_TRANSIT_IP", "100.100.0.3")):
        if keys.get(key) != value:
            problems.append("placeholder: %s=%r, expected %r" % (key, keys.get(key), value))
    for key, value in sorted(keys.items()):
        if key.startswith("VPN_") and key.endswith("_IMAGE") and not value.startswith("ghcr.io/governetics/g9s-devbox-vpn-"):
            problems.append("image-name: %s=%r" % (key, value))
    if "p3v-" in body:
        problems.append("image-name: a phase identifier is in an image name")
    for needle in ("profiles.py --write", "render.py with-vpn --write", "render.py with-vpn-panel --write",
                   "profiles.py --check", "render.py --check", "panel-push.py", "host-prep.sh --with-vpn"):
        if needle not in body:
            problems.append("how-to: %r is not explained" % needle)
    if "Driver configs and\n# credentials never go through the panel" in body:
        problems.append("stale: the VPN block still says the driver files never go through the panel")
    return problems


def test_env_example(h):
    if not base_available():
        h.not_proven("env-example-vs-base", SHALLOW_REASON % BASE_COMMIT)
        return
    base = run(["git", "-C", REPO_ROOT, "show", "%s:%s" % (BASE_COMMIT, ENV_EXAMPLE)])
    current = read(os.path.join(REPO_ROOT, ENV_EXAMPLE))
    h.check("env-example-base-readable", base.returncode == 0, base.stderr)
    problems = env_findings(current, base.stdout)
    h.check("env-example", not problems, "; ".join(problems[:6]))
    for name, tag, change in (
            ("second-image-key-removed", "missing-key", replace("VPN_CORP2_IMAGE=", "# VPN_CORP2_IMAGE=")),
            ("transit-placeholder-changed", "placeholder", replace("VPN_ROUTER_TRANSIT_IP=100.100.0.2", "VPN_ROUTER_TRANSIT_IP=100.100.0.3")),
            ("phase-name-in-image", "image-name", replace("g9s-devbox-vpn-router@", "g9s-devbox-p3v-router@")),
            ("generator-not-mentioned", "how-to", lambda text: text.replace("profiles.py --write", "profiles.py --rewrite")),
            ("uploader-not-mentioned", "how-to", lambda text: text.replace("panel-push.py", "the uploader")),
            ("stale-driver-channel", "stale",
             lambda text: text.replace("# ---- Transparent policy routing (P3V)",
                                       "# Driver configs and\n# credentials never go through the panel\n# ---- Transparent policy routing (P3V)")),
            ("old-line-changed", "prefix", replace("DEVBOX_PIDS_LIMIT=1024", "DEVBOX_PIDS_LIMIT=2048"))):
        h.mutation("env-example-" + name,
                   lambda change=change, tag=tag: any(item.startswith(tag + ":")
                                                       for item in env_findings(change(current), base.stdout)))


PLACEHOLDER_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "100.100.0.0/16", "10.250.0.0/16", "10.251.0.0/24", "10.254.10.0/24", "192.0.2.0/24", "198.51.100.0/24", "198.18.0.0/15"))
PRODUCT_IDS = {"corp1", "corp2"}
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# vpn-<id> / proxy-<id> / egress-<id> / vpn-manifest-<id>: the design's own
# names vpn-transit (network), vpn-healthcheck (binary), with-vpn-panel
# (variant), the panel file keys vpn-driver-<id>-config / vpn-cred-<id>-<slot>,
# the image names g9s-devbox-vpn-<driver> and the prose vpn-manifest-<id> are
# not profiles.
NAME_RE = re.compile(r"(?<!g9s-devbox-)\b(?:vpn-manifest|vpn|proxy|egress)-"
                     r"(?!transit\b|healthcheck\b|manifest\b|panel\b|driver\b|cred\b)([a-z0-9][a-z0-9-]*[a-z0-9])")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|dev|local)\b")
# The registry of the published images is the one host name the product files name.
REGISTRY = "ghcr.io"
UNSPECIFIED_ADDRESS = "0.0.0.0"


def hygiene_findings(texts, product):
    """``texts``: [(name, text)]. Product files: every IPv4 literal inside the
    placeholder ranges of the design, every profile name of the active set,
    no real-looking domain. Fixture files: the address rule and no domain
    outside .example."""
    problems = []
    for name, text in texts:
        for literal in IPV4_RE.findall(text):
            if literal != UNSPECIFIED_ADDRESS and not any(
                    ipaddress.ip_address(literal) in net for net in PLACEHOLDER_NETWORKS):
                problems.append("%s: address %s outside the placeholder ranges" % (name, literal))
        if DOMAIN_RE.search(text.replace(REGISTRY, "")):
            problems.append("%s: a real-looking domain name" % name)
        if product:
            for pid in NAME_RE.findall(text):
                if pid not in PRODUCT_IDS:
                    problems.append("%s: profile name %r outside the active set" % (name, pid))
    return problems


def test_hygiene(h):
    product = [(rel, read(os.path.join(REPO_ROOT, rel))) for rel in
               (VARIANT_FILES["with-vpn"], VARIANT_FILES["with-vpn-panel"], MODEL, "deploy/vpn/panel-push.py")]
    # The VPN block by its own boundary, the marker comment: the check does not
    # depend on the base revision and runs in a shallow checkout as well (with
    # the base read the whole file was checked there, and its three pre-VPN
    # publication addresses of the operator's own node were reported).
    env_text = read(os.path.join(REPO_ROOT, ENV_EXAMPLE))
    env_tail = env_text[env_text.index(ENV_VPN_MARKER):] if ENV_VPN_MARKER in env_text else env_text
    product.append((ENV_EXAMPLE + " (VPN block)", env_tail))
    fixtures = [("tests/fixtures/p3v/a2/" + name, read(os.path.join(FIX_A2, name)))
                for name in sorted(os.listdir(FIX_A2)) if os.path.isfile(os.path.join(FIX_A2, name))]
    fixtures += [("tests/fixtures/p3v/a2/profiles/" + name, read(os.path.join(FIX_PROFILES, name)))
                 for name in sorted(os.listdir(FIX_PROFILES))]
    problems = hygiene_findings(product, True) + hygiene_findings(fixtures, False)
    h.check("hygiene-product-and-fixtures", not problems, "; ".join(problems[:6]))
    text = read(os.path.join(REPO_ROOT, VARIANT_FILES["with-vpn"]))
    h.mutation("hygiene-private-lan-address",
               lambda: any("outside the placeholder ranges" in item
                           for item in hygiene_findings([("copy", text + "    # 192.168.1.10\n")], True)))
    h.mutation("hygiene-profile-name-outside-the-set",
               lambda: any("profile name" in item for item in hygiene_findings([("copy", text + "  # vpn-corp9\n")], True)))


def imported_stdlib_names(source):
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


def test_static(h):
    for rel in (RENDER, PROFILES_PY, "image/vpn/vpnlib/composegen.py", "deploy/vpn/panel-push.py",
                "tests/p3v/test_a2_compose.py"):
        try:
            compile(read(os.path.join(REPO_ROOT, rel)), rel, "exec")
            h.ok("py%d%d-syntax-%s" % (sys.version_info[0], sys.version_info[1], rel.replace("/", "-")))
        except SyntaxError as exc:
            h.fail("py%d%d-syntax-%s" % (sys.version_info[0], sys.version_info[1], rel.replace("/", "-")), str(exc))
    source = read(os.path.join(REPO_ROOT, RENDER))
    names = imported_stdlib_names(source)
    h.check("render-stdlib-only", names <= {"argparse", "hashlib", "os", "re", "sys", "tempfile"}, "%s" % sorted(names))
    h.mutation("render-imports-a-third-party-module",
               lambda: not imported_stdlib_names(source.replace("import sys\n", "import sys\nimport yaml\n", 1))
               <= {"argparse", "hashlib", "os", "re", "sys", "tempfile"})
    caches = []
    for root in ("deploy", "image", "tests"):
        for directory, subdirs, files in os.walk(os.path.join(REPO_ROOT, root)):
            if "__pycache__" in subdirs:
                caches.append(os.path.join(directory, "__pycache__"))
    h.check("no-bytecode-cache-in-the-tree", not caches, "%s" % (caches,))


def main():
    h = Harness(MODULE)
    vpnlib = load_vpnlib(h)
    composegen = manifest = None
    if vpnlib is not None:
        try:
            from vpnlib import composegen, manifest
        except ImportError as exc:
            h.not_proven("vpnlib-composegen-import", LIBRARY_REASON % exc)
    module = load_render()
    test_pristine(h)
    test_render_synthetic(h, module)
    test_render_repo(h)
    docs = test_pins(h)
    if docs is not None and composegen is not None:
        test_model_pins(h, composegen)
        test_topology(h, docs)
        test_generator(h, composegen, manifest, docs)
        test_generator_cli(h, composegen, manifest)
        panel_renders = test_growth(h, composegen, manifest)
        test_panel_delivery_limit(h, composegen, manifest, panel_renders)
        test_generator_library(h, composegen, manifest)
        test_mutations(h, composegen, manifest, docs)
    else:
        h.not_proven("generator-topology-mutations",
                     LIBRARY_REASON % "vpnlib, PyYAML or jsonschema is not importable")
    test_env_example(h)
    test_hygiene(h)
    test_static(h)
    return h.finish()


if __name__ == "__main__":
    sys.exit(main())

