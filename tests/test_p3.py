#!/usr/bin/env python3
"""g9s-devbox P3 test suite (stdlib only, Python 3.9+).

P3 adds the file-exchange siblings (sftpgo WebDAV, samba SMB) beside the
devbox core, rendered from one canonical compose model in the two no-VPN
deployment variants: `standalone` (deploy/compose.yml, local install: the
service configs are bind-mounted from the host tree) and `panel`
(deploy/compose.panel.yml, the Path A template: the panel delivers the envs
and the config files itself, so the variant declares no config binds and
names the devbox image by a declared key, and joins the authorized list
from the first key and one optional second key — a panel env value is one
line — with a YAML line break). Both variants read the configs at the same
in-container path, /etc/g9s/files/<key>, and differ in nothing else.
Phase P3V adds the two VPN variants of the same model (with-vpn /
with-vpn-panel, the policy router, route-init and one sidecar per profile;
their service contracts are pinned by the P3V suite). This suite pins where
that contract meets the P3 one: the four-way variant table, the directive
with a list of names, exactly five compose files in deploy/, the no-VPN
variants byte for byte as before, and devbox waiting for the router being
healthy in the VPN variants only. Same three-kind discipline as
tests/test_p1.py:

1. TEXTUAL PINS — string/regex/structure assertions on the contract files.
   A textual pin proves the file carries the agreed contract, nothing
   more; it is NOT a runtime proof. Every checker is a pure function over
   file text. The secret-boundary pin on the UID preflight is TEXTUAL by
   name: it proves wording (no password field is extracted or printed by
   the written commands), not that no secret can ever reach a log.
2. MUTATION SELF-TESTS — every textual checker must reject a deliberately
   broken variant of the real file, and — where a message is named — by
   the pin it targets. The summary prints the number of controls that
   executed AND rejected; attestations cite that number from the log.
3. BEHAVIORAL — render.py on a temp copy of deploy/ (never the repo
   files; all four materialized variants), the variant mechanism through the
   imported module on a synthetic model, `docker compose config` on both
   variants (rendered mounts / ports / limits / required keys / start
   order / entrypoints not interpolated, and the step-A equivalence of the
   devbox service against the P2 baseline), the entrypoints read back from
   containers Compose CREATED — never started — out of the generated files
   and EXECUTED on the pinned images (their final exec replaced by a
   marker) on positive and negative configs, the authorized list the panel
   variant hands to devbox read back from a created devbox container, and
   scripts/host-prep.sh on real directories.
4. BEHAVIOURAL TEST DOUBLE — scripts/p3-uid-preflight.sh runs unmodified
   inside an explicit sandbox PATH (tests/fixtures/p3-preflight-double/:
   a docker double answering canned per-subcommand data, uname/stat/id
   shims, a symlink to the real jq). Scenarios drive rc / RESULT line /
   stopped writers / named message; mutation controls run mutated COPIES
   of the script against them. The double executes no yq and starts no
   container: these tests prove the script's decision logic given the
   measured answers of the tools, not the tools themselves (the yq
   expressions are proven on the real image by the manager's node run).

Structural lints on the entrypoint scripts — a program that does not parse
is not a weaker check but one that fails on every file or on none: every
regular expression handed to test()/capture() is balanced; no apostrophe
inside a single-quoted jq/yq program (an apostrophe ends the block where it
stands and turns the rest into shell: measured on the real images, a shell
syntax error); /bin/sh -n on the runtime scripts of both variants; every
`$` of the model is the escaped `$$` or a substitution of a declared key.

Honesty contract: nothing here claims runtime properties of the services
(SMB/WebDAV behaviour, symlink escapes, persistence, container identity).
Those are proven on the Linux node by the manager's validation run. The
three multi-line entrypoint expressions (the Samba ownership check, the
Samba identity check, the SFTPGo bootstrap gate) are pinned BYTE for byte
against copies of the texts that were executed on the pinned images
(tests/fixtures/panel-ownership.yq, panel-identity.yq,
panel-bootstrap-gate.jq); the runtime probe reads the very text back from
created containers, and the execution probe runs it on the real yq / jq of
the images against positive and negative configs: that proves the DECISION
of every check, and nothing about what the services do after the exec
(nothing is started).

Linux + root: host-prep behaviour runs ONLY on Linux with euid 0. Anywhere
else each of those tests reports NOT PROVEN — never a skip, never green.
The preflight double needs bash, jq and the docker CLI (for one client-side
`compose config` render); without them its class reports NOT PROVEN too.
The runtime-entrypoint probes need a reachable Docker daemon and the two
pinned sibling images present locally (they pull and build nothing); without
them their tests report NOT PROVEN. The execution probe runs one throw-away
container per case (`docker run --rm --network none`); the containers Compose
creates for the readback are removed again. The authorized-keys probe needs
the locally built image g9s-devbox:p2-local (absent: NOT PROVEN).

Exit codes: 0 = all green; 1 = failures; 3 = at least one NOT PROVEN and
no failures.
"""

import ast
import collections
import hashlib
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)

# Modules are loaded by path below and render.py is imported as a module:
# no bytecode cache may appear in the repository tree.
sys.dont_write_bytecode = True

# Load the P1 module by explicit path (same reason as tests/test_p2.py:
# `python3 -I` does not put the script directory on sys.path).
_spec = importlib.util.spec_from_file_location(
    "test_p1", os.path.join(TESTS_DIR, "test_p1.py"))
test_p1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(test_p1)

read = test_p1.read
strip_comments = test_p1.strip_comments
split_services = test_p1.split_services
list_items = test_p1.list_items
parse_volume_item = test_p1.parse_volume_item
unquote = test_p1.unquote
limit_literals = test_p1.limit_literals
scan_recursive_delete_flags = test_p1.scan_recursive_delete_flags
NotProvenError = test_p1.NotProvenError
ProbeMixin = test_p1.ProbeMixin
DevboxTestResult = test_p1.DevboxTestResult
VALID_ENV = test_p1.VALID_ENV
write_env = test_p1.write_env

MODEL = "deploy/compose.model.yml"
GENERATED = "deploy/compose.yml"
GENERATED_PANEL = "deploy/compose.panel.yml"
# The two no-VPN variants materialized from the model: name -> generated
# file. Every "for variant in VARIANT_FILES" probe below renders its file
# with the P1/P3 fake env, which carries no VPN key — the VPN variants have
# their own table and are pinned only where the P3 contract reaches them.
VARIANT_FILES = {"standalone": GENERATED, "panel": GENERATED_PANEL}
# The two VPN variants (P3V, D-004): the policy router, route-init and one
# sidecar per profile beside the three services. The same two deliveries
# (local operator .env / panel) on the VPN topology.
GENERATED_VPN = "deploy/compose.vpn.yml"
GENERATED_VPN_PANEL = "deploy/compose.vpn.panel.yml"
VPN_VARIANT_FILES = {"with-vpn": GENERATED_VPN, "with-vpn-panel": GENERATED_VPN_PANEL}
ALL_VARIANT_FILES = dict(VARIANT_FILES, **VPN_VARIANT_FILES)
# A no-VPN variant and the VPN variant of the same delivery.
VPN_COUNTERPART = {"standalone": "with-vpn", "panel": "with-vpn-panel"}
MATERIALIALIZED = ["compose.model.yml", "compose.panel.yml", "compose.vpn.panel.yml",
                   "compose.vpn.yml", "compose.yml"]
RENDER = "deploy/render.py"
SAMBA_EXAMPLE = "deploy/samba.example.yml"
BOOTSTRAP = "deploy/sftpgo-bootstrap.example.json"
HOSTPREP = "scripts/host-prep.sh"
PREFLIGHT = "scripts/p3-uid-preflight.sh"
BASELINE = "tests/fixtures/compose.p2-baseline.yml"
# Byte-identical copy of the implementation session's evidence 52b: the final
# yq expressions as verified on the real yq of the pinned image.
EXPRESSIONS_52B = "tests/fixtures/f3-expressions-52b.txt"
# Byte-identical copies of the two multi-line expressions that were executed
# on the pinned images (real yq v4.53.3 of the Samba image, real jq 1.7 of
# the SFTPGo image): the entrypoint texts are compared with them byte for
# byte after the block-scalar indentation is removed and the escaped `$$`
# is read as the `$` the container receives.
IDENTITY_52B = "tests/fixtures/panel-identity.yq"
OWNERSHIP_52B = "tests/fixtures/panel-ownership.yq"
BOOTSTRAP_GATE_52B = "tests/fixtures/panel-bootstrap-gate.jq"
# Sources of the docker test double and its shims (copied into a sandbox PATH
# by PreflightBehavior; nothing there is executed from the repository).
DOUBLE_DIR = "tests/fixtures/p3-preflight-double"

# ---------------------------------------------------------------------------
# The verified yq expressions. They are READ from the evidence copy, never
# retyped into this file, and the script / model text is compared with them
# byte for byte. The evidence records superseded drafts under the same name
# (and marks them VOID itself): the LAST definition of a name is the final
# verified form. A definition must be one single-quoted line.
# ---------------------------------------------------------------------------

EXPRESSION_LINE = re.compile(r"([A-Z][A-Z0-9_]*)='(.*)'")


def load_expressions():
    """{name: expression} of the evidence copy (last definition per name)."""
    found = {}
    for number, line in enumerate(read(EXPRESSIONS_52B).split("\n"), 1):
        if not re.match(r"[A-Z][A-Z0-9_]*='", line):
            continue
        match = EXPRESSION_LINE.fullmatch(line)
        if not match or not match.group(2) or "'" in match.group(2):
            raise AssertionError("%s:%d: not a single NAME='...' line"
                                 % (EXPRESSIONS_52B, number))
        found[match.group(1)] = match.group(2)
    return found


EXPRESSIONS = load_expressions()
# The five hard refusals of the Samba entrypoint (in the order of the model).
SAMBA_ENTRYPOINT_FAILS = ("STRUCT", "ONE", "PATHOPT", "GOVRB", "SOVRB")
# Every pinned-image yq call of the preflight: (command array, leading flags,
# expression name, bind-mounted path). STRUCT/ONE/PATHOPT and the bootstrap
# predicate use the exit-status form; counters and raw lists the JSON form.
PREFLIGHT_YQ_CALLS = (
    ("yq_e_cmd", "", "STRUCT", "/cfg/samba.yml"),
    ("yq_e_cmd", "", "ONE", "/cfg/samba.yml"),
    ("yq_e_cmd", "", "PATHOPT", "/cfg/samba.yml"),
    ("yq_cmd", "", "GOVR", "/cfg/samba.yml"),
    ("yq_cmd", "", "SOVR", "/cfg/samba.yml"),
    ("yq_cmd", "", "GRAW", "/cfg/samba.yml"),
    ("yq_cmd", "", "ORAW", "/cfg/samba.yml"),
    ("yq_bs_cmd", "-e ", "BV", "/bs/bootstrap.json"),
    ("yq_bs_cmd", "--output-format=json e ", "BC", "/bs/bootstrap.json"),
)
WHITESPACE_ROBUST_EXPRS = ("PATHOPT", "GOVR", "SOVR", "GOVRB", "SOVRB")
# The ONE in-container path both variants read the service configs from
# (standalone: bind-mounted from the host tree; panel: delivered by the
# panel). The Samba image receives it as CONFIG_FILE, SFTPGo as
# SFTPGO_LOADDATA_FROM; the container targets of the standalone config
# binds are the directory itself.
CONFIG_DIR = "/etc/g9s/files"
SAMBAYQL_PATH = CONFIG_DIR + "/samba.yml"
BOOTSTRAP_PATH = CONFIG_DIR + "/bootstrap.json"
# Required effective Samba values (product contract): (parameter, value) in
# the order the post-start preflight requires them.
REQUIRED_EFFECTIVE = (
    ("wide links", "No"),
    ("follow symlinks", "Yes"),
    ("allow insecure wide links", "No"),
    ("fruit:nfs_aces", "no"),
    ("create mask", "0664"),
    ("force create mode", "0664"),
    ("directory mask", "0775"),
    ("force directory mode", "0775"),
)
# Canonical model vs generated file (fix round 3): the model-only header and
# the directive lines are never rendered — the generated file is the direct
# local and Path A input and starts with its own banner.
#   MODEL_ONLY_PINS        prose that must sit inside the `#@ model-only`
#                          block and nowhere else;
#   MODEL_ONLY_DIRECTIVES  the directive spellings the header explains: they
#                          must sit inside the block too, while outside it
#                          the same bytes are legitimate DIRECTIVE LINES of
#                          the variant blocks (so they are not "prose outside").
MODEL_ONLY_PINS = (
    "single hand-maintained source of truth",
    "Do not run this file directly with docker compose",
    "deploy/render.py",
    "Variant-specific model blocks are marked at column 0",
    "Directive lines never appear in generated output",
    "#@ variant <name>",
)
MODEL_ONLY_DIRECTIVES = ("#@ model-only", "#@ variant", "#@ end")
MODEL_ONLY_PROSE = MODEL_ONLY_PINS + MODEL_ONLY_DIRECTIVES
# What a generated file must never carry: the model-only prose and the
# directive spellings. (Its own banner names deploy/render.py legitimately.)
GENERATED_FORBIDDEN = tuple(frag for frag in MODEL_ONLY_PROSE if frag != "deploy/render.py")
# A directive line outside the model-only block: `#@ end`, or `#@ variant`
# with ONE name or with several separated by a comma (an optional single
# space may follow it) — one block that belongs to several variants.
VARIANT_NAME = r"[A-Za-z0-9][A-Za-z0-9_-]*"
DIRECTIVE_LINE = re.compile(
    r"#@ variant %s(?:, ?%s)*|#@ end" % (VARIANT_NAME, VARIANT_NAME))
DIRECTIVE_VARIANT_LINE = re.compile(
    r"#@ variant (%s(?:, ?%s)*)" % (VARIANT_NAME, VARIANT_NAME))
GENERATED_FIRST_LINE = "# GENERATED FILE — DO NOT EDIT."
# The SFTPGo bootstrap contract stated in the sftpgo service block.
MERGE_ONLY_PINS = (
    "add/update, not reconcile",
    "It never deletes anything",
    "REST delete",
    "read back",
)

# Keys P3 adds to the template. Their fake values in VALID_ENV are all
# distinct from each other and from the SSH endpoint, so a key used in the
# wrong place is visible in the rendered config.
P3_KEYS = ("DEVBOX_SMB_BIND", "DEVBOX_WEBDAV_BIND", "DEVBOX_WEBDAV_PORT")

HOST_ROOT_SUBST = "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}"

# Exact consumer table of the x-g9s-config env keys: consumers are what the
# panel appends env_file / file volumes to, so they are part of the contract.
# DEVBOX_UID/DEVBOX_GID are consumed by samba too (the entrypoint cross-check
# reads them back as DEVBOX_RUNTIME_UID/DEVBOX_RUNTIME_GID).
CONSUMERS = {
    "DEVBOX_HOST_PATH": ["devbox", "sftpgo", "samba"],
    "DEVBOX_UID": ["devbox", "sftpgo", "samba"],
    "DEVBOX_GID": ["devbox", "sftpgo", "samba"],
    "DEVBOX_AUTHORIZED_KEYS": ["devbox"],
    "DEVBOX_SSH_BIND": ["devbox"],
    "DEVBOX_SSH_PORT": ["devbox"],
    "DEVBOX_SMB_BIND": ["samba"],
    "DEVBOX_WEBDAV_BIND": ["sftpgo"],
    "DEVBOX_WEBDAV_PORT": ["sftpgo"],
    "DEVBOX_CPU_LIMIT": ["devbox"],
    "DEVBOX_MEMORY_LIMIT": ["devbox"],
    "DEVBOX_PIDS_LIMIT": ["devbox"],
    # A required key, substituted by the panel variant only: the standalone
    # file builds its own local tag and never names it.
    "DEVBOX_IMAGE": ["devbox"],
    # The one optional key (panel variant only): a panel env value is ONE
    # line, so the authorized list continues in a second key, which the
    # service joins to the first with a line break.
    "DEVBOX_AUTHORIZED_KEYS_2": ["devbox"],
}
# Keys substituted by the panel variant only: the standalone file builds
# its own local tag and carries the whole authorized list in the multi-line
# .env value of the first key.
PANEL_ONLY_KEYS = ("DEVBOX_IMAGE", "DEVBOX_AUTHORIZED_KEYS_2")
# Keys DECLARED by the panel variant only (inside a `#@ variant panel` block
# of x-g9s-config): the standalone file declares 13 keys, the panel 14.
PANEL_DECLARED_KEYS = ("DEVBOX_AUTHORIZED_KEYS_2",)
# The one optional key: declared `presence: optional` and substituted with
# the default-empty form `${KEY:-}`. Every other key is `${KEY:?...}`:
# 13 required keys in both variants, + 1 optional one in the panel variant.
OPTIONAL_KEY = "DEVBOX_AUTHORIZED_KEYS_2"
REQUIRED_KEY_COUNT = 13
ENV_PRESENCE = {OPTIONAL_KEY: "optional"}
ENV_VISIBILITY = {"DEVBOX_AUTHORIZED_KEYS": "invisible", OPTIONAL_KEY: "invisible"}
ENV_ATTRIBUTES = ("consumers", "visibility", "presence")
# The delivered files of x-g9s-config: name -> consumers / mode / visibility.
# A file is read by its consumers only, at /etc/g9s/files/<name>.
DELIVERED_FILES = {
    "samba.yml": {"consumers": ["samba"], "mode": "0600", "visibility": "invisible"},
    "bootstrap.json": {"consumers": ["sftpgo"], "mode": "0644", "visibility": "invisible"},
}
FILE_ATTRIBUTES = ("consumers", "mode", "visibility")
# The authorized-keys mapping of devbox (service `environment`, indent 6).
# standalone: the first key alone — the operator's .env value carries the
# list one key per line; the P2 baseline's line, unchanged.
KEYS_LINE_STANDALONE = ('      DEVBOX_RUNTIME_AUTHORIZED_KEYS: "${DEVBOX_AUTHORIZED_KEYS:?'
                        'DEVBOX_AUTHORIZED_KEYS is not set}"')
# panel: the first key, then `\n` — TWO characters, the YAML escape of a
# line break inside the double-quoted scalar — then the optional second key
# in the default-empty form: an unset second key adds only a blank line.
KEYS_LINE_PANEL = ('      DEVBOX_RUNTIME_AUTHORIZED_KEYS: "${DEVBOX_AUTHORIZED_KEYS:?'
                   'DEVBOX_AUTHORIZED_KEYS is not set}\\n${DEVBOX_AUTHORIZED_KEYS_2:-}"')
KEYS_ENV_BLOCK = [
    "      # The \\n is a YAML escape inside the quoted scalar: the panel's two",
    "      # single-line values reach the entrypoint as two key lines. An unset",
    "      # second key adds only a blank line, which the entrypoint skips.",
    KEYS_LINE_PANEL,
]
# The declaration of the optional key in x-g9s-config (panel variant only).
KEYS_DECLARATION_2 = ("    DEVBOX_AUTHORIZED_KEYS_2: {consumers: [devbox], "
                      "visibility: invisible, presence: optional}")
KEYS_2_BLOCK = [
    "    # Panel variant only: a panel env value is ONE line, so the authorized",
    "    # list continues in its own optional key — the second key. The service",
    "    # joins both into DEVBOX_RUNTIME_AUTHORIZED_KEYS with a line break",
    "    # (services.devbox.environment); the entrypoint is unchanged.",
    KEYS_DECLARATION_2,
]
# The devbox image of each variant, as the model writes it (service level:
# indent 4).
DEVBOX_IMAGE_LOCAL = "image: g9s-devbox:p2-local"
DEVBOX_IMAGE_KEY = 'image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"'
DEVBOX_IMAGE_LOCAL_LINE = "    " + DEVBOX_IMAGE_LOCAL
DEVBOX_IMAGE_KEY_LINE = "    " + DEVBOX_IMAGE_KEY
# The local build block of the standalone devbox service (the P2 baseline's).
DEVBOX_BUILD_LINES = ["    build:", "      context: ..", "      dockerfile: image/Dockerfile"]
# A fake, non-routable reference for the panel-only image key.
PANEL_IMAGE = "g9s-devbox:test-panel"

# Sibling contract as written in the canonical model (comments aside).
#   binds: container target -> (source suffix under the host root, read-only)
# `binds` is the set of BOTH variants (state + the two exports). The config
# bind exists in the standalone variant only: the panel delivers
# /etc/g9s/files itself, so a config bind there would shadow the delivered
# file. Both services mount their config directory at the same target; they
# are told apart by the service name, never by the target.
SIBLING_CONTRACT = {
    "sftpgo": {
        "image": "drakkan/sftpgo:v2.7.6",
        "user": ('"${DEVBOX_UID:?DEVBOX_UID is not set}:'
                 '${DEVBOX_GID:?DEVBOX_GID is not set}"'),
        "env": (
            'SFTPGO_SFTPD__BINDINGS__0__PORT: "0"',
            'SFTPGO_WEBDAVD__BINDINGS__0__PORT: "10080"',
            'SFTPGO_HTTPD__BINDINGS__0__PORT: "8080"',
            'SFTPGO_HTTPD__BINDINGS__0__ENABLE_WEB_CLIENT: "false"',
            'SFTPGO_COMMON__DEFENDER__ENABLED: "true"',
            'SFTPGO_COMMON__ALLOWLIST_STATUS: "1"',
            'SFTPGO_LOADDATA_FROM: "%s"' % BOOTSTRAP_PATH,
            'SFTPGO_LOADDATA_MODE: "0"',
        ),
        "port": ('"${DEVBOX_WEBDAV_BIND:?DEVBOX_WEBDAV_BIND is not set}:'
                 '${DEVBOX_WEBDAV_PORT:?DEVBOX_WEBDAV_PORT is not set}:10080"'),
        "binds": {
            "/var/lib/sftpgo": ("/services/sftpgo/state", False),
            "/export/home": ("/home", False),
            "/export/workspaces": ("/workspaces", False),
        },
        "health_test": 'test: ["CMD", "sftpgo", "ping"]',
        "health_values": ("interval: 30s", "timeout: 10s", "retries: 3",
                          "start_period: 30s"),
    },
    "samba": {
        "image": "crazymax/samba:4.23.8",
        "env": (
            "CONFIG_FILE: %s" % SAMBAYQL_PATH,
            # The expected numeric identity, for the entrypoint cross-check.
            'DEVBOX_RUNTIME_UID: "${DEVBOX_UID:?DEVBOX_UID is not set}"',
            'DEVBOX_RUNTIME_GID: "${DEVBOX_GID:?DEVBOX_GID is not set}"',
            'S6_BEHAVIOUR_IF_STAGE2_FAILS: "2"',
            'SAMBA_WIDE_LINKS: "no"',
            'SAMBA_FOLLOW_SYMLINKS: "yes"',
        ),
        "port": '"${DEVBOX_SMB_BIND:?DEVBOX_SMB_BIND is not set}:445:445"',
        "binds": {
            "/data": ("/services/samba/state", False),
            "/export/home": ("/home", False),
            "/export/workspaces": ("/workspaces", False),
        },
        "health_test": 'test: ["CMD", "sh", "/usr/local/bin/healthcheck"]',
        "health_values": ("interval: 30s", "timeout: 10s", "retries: 3",
                          "start_period: 30s"),
    },
}
# The config bind of the standalone variant: service -> source suffix under
# the host root. It is read-only and its target is the config directory.
CONFIG_BINDS = {"sftpgo": "/services/sftpgo/config", "samba": "/services/samba/config"}

# Constructs that would share a namespace, add capabilities or reorder the
# writers among themselves (P3-2: siblings in the same source, no shared
# PID namespace; each service fails loudly on its own). The ONE start-order
# rule of the model is a contract, not a forbidden construct: both file
# services start only after devbox is healthy (SIBLING_DEPENDS_ON), because
# the devbox entrypoint is the only reader of the identity marker.
SIBLING_FORBIDDEN_KEYS = (
    "network_mode", "pid", "ipc", "uts", "privileged", "cap_add", "devices",
    "volumes_from", "userns_mode", "profiles",
)
# depends_on of every file service, as the model writes it: the devbox
# service and nothing else, with the healthy condition.
SIBLING_DEPENDS_ON = "      devbox:\n        condition: service_healthy"

SMB_PORT_LINE = "${DEVBOX_SMB_BIND:?DEVBOX_SMB_BIND is not set}:445:445"

# Sibling limits are plain literals (no substitution): CPU cores, a byte
# size with an optional k/m/g suffix, an integer PID count.
LIMIT_SHAPES = {"cpus": r"[0-9]+(\.[0-9]+)?",
                "memory": r"[0-9]+[kKmMgGbB]?",
                "pids": r"[0-9]+"}

# ---------------------------------------------------------------------------
# Compose-text readers (pure functions of text).
# ---------------------------------------------------------------------------

def service_blocks(text):
    """(names, blocks) of a compose text; comments stripped, blank lines kept."""
    names, blocks, _stray = split_services(strip_comments(text))
    return names, blocks


def indent4_values(block, key):
    """Values of the service-level mapping lines `    key: value`."""
    return re.findall(r"(?m)^    %s:[ \t]*(.*?)[ \t]*$" % re.escape(key), block)


def indent6_mapping(block, key):
    """{name: raw value} of the indent-6 lines under `    key:`."""
    tree = subtree(block, key)
    if tree is None:
        return None
    return dict((m.group(1), m.group(2)) for m in
                re.finditer(r"(?m)^      ([A-Za-z0-9_]+):[ \t]*(.*?)[ \t]*$", tree))


def subtree(block, key):
    """Lines nested under the indent-4 `key:` of a service block, or None."""
    lines = block.splitlines()
    start = None
    for index, line in enumerate(lines):
        body = line.lstrip(" ")
        if body and len(line) - len(body) == 4 and body == key + ":":
            start = index
            break
    if start is None:
        return None
    out = []
    for line in lines[start + 1:]:
        body = line.lstrip(" ")
        if body and len(line) - len(body) <= 4:
            break
        out.append(line)
    return "\n".join(out)


def bind_table(block):
    """{target: parsed long-syntax bind} of a service block."""
    table = {}
    for item in (list_items(block, "volumes") or []):
        parsed = parse_volume_item(item)
        target = parsed.get("target") if isinstance(parsed, dict) else None
        table.setdefault(target, parsed)
    return table


def declared_consumers(text):
    stripped = strip_comments(text)
    block = re.search(r"(?ms)^x-g9s-config:\n(.*?)(?=^\S)", stripped)
    out = {}
    if block:
        for match in re.finditer(
                r"(?m)^    ([A-Z][A-Z0-9_]*): \{consumers: \[([^\]]*)\]",
                block.group(1)):
            out[match.group(1)] = [c.strip() for c in match.group(2).split(",")
                                   if c.strip()]
    return out


def first_position(text, fragment):
    pos = text.find(fragment)
    return pos if pos != -1 else len(text) + 1


def variant_binds(variant):
    """{service: binds} of a variant (bind shape: see SIBLING_CONTRACT).
    The model is read as the standalone variant: it carries the standalone
    config bind blocks and no panel-only sibling lines."""
    out = {}
    for name, contract in SIBLING_CONTRACT.items():
        binds = dict(contract["binds"])
        if variant != "panel":
            binds[CONFIG_DIR] = (CONFIG_BINDS[name], True)
        out[name] = binds
    return out


def entrypoint_scalar(text, name):
    """Script of the [/bin/sh, -c, |script] entrypoint of service `name` in
    a RAW compose text (model or generated file), or None for any other
    shape. Read as YAML reads the block scalar: a content line loses the
    scalar's 8-space indentation, an empty line stays empty, a `#` line is
    content and trailing empty lines are clipped. The comment strippers of
    this suite drop the first two, so the multi-line expressions are read
    from here, never from a comment-stripped block."""
    lines = text.split("\n")
    try:
        start = lines.index("services:")
        head = lines.index("  %s:" % name, start)
    except ValueError:
        return None
    index = head + 1
    while index < len(lines):
        line = lines[index]
        if line.strip() and not line.startswith("    "):
            return None  # the service block ended without the entrypoint
        if (line == "    entrypoint:"
                and lines[index + 1:index + 4] == ["      - /bin/sh", "      - -c", "      - |"]):
            out = []
            for body in lines[index + 4:]:
                if not body.strip():
                    out.append("")
                elif body.startswith("        "):
                    out.append(body[8:])
                else:
                    break
            while out and not out[-1]:
                out.pop()
            return "".join(l + "\n" for l in out)
        index += 1
    return None


def dollar_problems(text, label, declared_keys, optional_keys=()):
    """No `$` that Compose could interpolate: in the scanned text every
    dollar is either the second half of an escaped `$$` (a literal dollar
    for the container) or opens a substitution of a declared x-g9s-config
    key — the required `${KEY:?...}` form, or, for an optional key only, the
    default-empty `${KEY:-}`. Anything else — `$var`, `$(...)`, `$1`,
    `${KEY}` without a modifier, `${KEY:-default}`, a key that is not
    declared — is reported."""
    problems = []
    index = 0
    while True:
        index = text.find("$", index)
        if index == -1:
            return problems
        line = text.count("\n", 0, index) + 1
        if text.startswith("$$", index):
            index += 2
            continue
        match = re.match(r"\$\{([A-Z][A-Z0-9_]*)(:\?[^}\n]*|:-)\}", text[index:])
        if match is None or match.group(1) not in declared_keys \
                or (match.group(2) == ":-" and match.group(1) not in optional_keys):
            problems.append("%s line %d carries a `$` Compose would interpolate (only "
                            "the escaped `$$` and a substitution of a declared "
                            "x-g9s-config key are allowed: the required `${KEY:?...}`, "
                            "or `${KEY:-}` for the one optional key): %r"
                            % (label, line, text.split("\n")[line - 1].strip()[:120]))
        index += match.end() if match else 1


# ---------------------------------------------------------------------------
# Textual checkers. Each returns a list of problems (empty list = pinned).
# ---------------------------------------------------------------------------

# The words a parameter-name regular expression of the entrypoints is made
# of. A `test()` matching none of them (the `...$` envsubst probe, the
# `[A-Z]` key-case probe) is not a parameter-name pattern: the whitespace
# rule below is about names Samba itself accepts with any whitespace.
PARAMETER_NAME_WORDS = ("force", "fruit", "links", "symlinks", "unix", "smb3", "path",
                        "admin", "create", "directory", "security", "inherit", "map",
                        "acl", "nt", "store", "dos", "vfs", "objects", "mask", "mode",
                        "user", "group", "owner", "permissions", "acls", "users")


def parameter_name_regex(regex):
    return any(word in regex for word in PARAMETER_NAME_WORDS)


def whitespace_problems(label, regex):
    """`regex` is one `test("...")` regular expression of a yq expression
    that matches parameter names. Whitespace must be matched with the POSIX
    class everywhere — before the name, between its words, before `=`. `[ ]`
    matches the ASCII space only and Samba itself honours a tab-obfuscated
    name, so a literal space (inside a character class, between two words of
    the name, or before a quantifier) is the obfuscation hole again."""
    problems = []
    shown = regex[:70]
    if "[[:space:]]" not in regex:
        problems.append("%s must match whitespace with [[:space:]] (never the "
                        "ASCII space only): %r" % (label, shown))
    for match in re.finditer(r"\[[^\]]* [^\]]*\]", regex):
        problems.append("%s matches whitespace with a literal space inside a "
                        "character class: %r" % (label, match.group(0)))
    if " " in re.sub(r"\[[^\]]*\]", "", regex):
        problems.append("%s carries a literal space in the parameter regular "
                        "expression (between the words of a name, or before a "
                        "quantifier): %r" % (label, shown))
    return problems


def test_regexes(expr):
    """The `test("...")` regular expressions of a yq expression."""
    return re.findall(r'test\("([^"]*)"\)', expr)


def capture_regexes(expr):
    """The `capture("...")` regular expressions of a yq expression (the
    identity check names the force user/group through them)."""
    return re.findall(r'capture\("([^"]*)"', expr)


def string_literal_value(literal):
    """Value of a double-quoted string literal body for the escapes the
    entrypoint expressions use (jq and YAML agree): `\\\\x` keeps one
    backslash, `\\"` is a quote; any other escape is left as written."""
    out = []
    index = 0
    while index < len(literal):
        char = literal[index]
        if char == "\\" and index + 1 < len(literal) and literal[index + 1] in '\\"':
            out.append(literal[index + 1])
            index += 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def regex_arguments(text):
    """[(kind, regular expression)] of every `test("...")` / `capture("...")`
    of an entrypoint script. The argument is read as ONE double-quoted
    literal (an escaped quote does not end it) and decoded one level, so the
    result is the regular expression the engine receives."""
    out = []
    for match in re.finditer(r'\b(test|capture)\("', text):
        index = match.end()
        literal = []
        while index < len(text):
            char = text[index]
            if char == "\\" and index + 1 < len(text):
                literal.append(text[index:index + 2])
                index += 2
                continue
            if char == '"':
                break
            literal.append(char)
            index += 1
        out.append((match.group(1), string_literal_value("".join(literal))))
    return out


def single_quoted_segments(script):
    """([(start, end)], open_quote) of the single-quoted strings of a shell
    script: a single-quoted string never contains an apostrophe, so every
    apostrophe outside double quotes opens or closes one. Text in double
    quotes and backslash escapes outside single quotes are skipped."""
    out = []
    quote = None
    start = None
    index = 0
    while index < len(script):
        char = script[index]
        if quote is None:
            if char == "\\" and index + 1 < len(script):
                index += 2
                continue
            if char == "'":
                quote, start = "'", index
            elif char == '"':
                quote = '"'
        elif quote == "'":
            if char == "'":
                out.append((start, index))
                quote = None
        else:
            if char == "\\" and index + 1 < len(script):
                index += 2
                continue
            if char == '"':
                quote = None
        index += 1
    return out, quote


def apostrophe_problems(script, label, programs):
    """No apostrophe inside a single-quoted jq/yq program of an entrypoint
    script: an apostrophe ends the quoted block where it stands and turns
    the rest of the program into shell (measured on the real images: an
    apostrophe in a program comment was a shell syntax error). A program
    block is ONE single-quoted string spanning lines, closed on a line whose
    remainder names the config file; the script carries exactly `programs`
    of them."""
    problems = []
    segments, open_quote = single_quoted_segments(script)
    if open_quote is not None:
        problems.append("%s carries an unterminated quote" % label)
    blocks = [(start, end) for start, end in segments if "\n" in script[start:end]]
    if len(blocks) != programs:
        problems.append("%s must carry exactly %d single-quoted program block(s) spanning "
                        "lines, found %d (an apostrophe inside a program splits it)"
                        % (label, programs, len(blocks)))
    for _start, end in blocks:
        if not script[end + 1:].startswith(" /etc/g9s/files/"):
            problems.append("%s: a single-quoted program block is not closed where the config "
                            "file is named — an apostrophe closed it early: %r"
                            % (label, script[end:end + 60]))
    return problems


def regex_balance_problems(regex):
    """Why `regex` is not a balanced regular expression: a `(`/`[` left
    open, a `)`/`]` without its opener, a bracket closed by a parenthesis.
    Escapes (`\\(`, `\\[`) and POSIX classes (`[[:space:]]`) are not
    brackets; a `]` right behind `[` or `[^` belongs to the class."""
    problems = []
    stack = []
    index = 0
    length = len(regex)
    while index < length:
        char = regex[index]
        if char == "\\":
            index += 2
            continue
        if stack and stack[-1] == "[":
            if char == "[" and regex.startswith("[:", index):
                end = regex.find(":]", index + 2)
                if end == -1:
                    return ["an unterminated POSIX class at offset %d" % index]
                index = end + 2
                continue
            if char == "]":
                stack.pop()
            index += 1
            continue
        if char == "[":
            stack.append("[")
            index += 1
            if index < length and regex[index] == "^":
                index += 1
            if index < length and regex[index] == "]":
                index += 1
            continue
        if char == "(":
            stack.append("(")
        elif char == ")":
            if not stack or stack.pop() != "(":
                return ["a ')' without its '(' at offset %d" % index]
        index += 1
    if stack:
        problems.append("%r left open at the end of the expression" % stack[-1])
    return problems


# The multi-line refusals of the Samba entrypoint: `yq -e '<expression>'
# <config> >/dev/null 2>&1 || { echo "..." >&2; exit 1; }`, the expression
# on its own lines (the form the model writes), in this order:
#   ownership  `fruit:nfs_aces = no` exactly once in global and no other
#              fruit parameter; no override of the creation masks, the ACL
#              inheritance, `vfs objects` or `admin users` (global and share
#              options); no `admin users` field of a share; no `$` anywhere
#              in the file (the image runs every string through envsubst);
#   identity   exactly one `force user` / `force group` (whatever the case
#              and the whitespace); the named auth entries carry
#              uid/gid == DEVBOX_UID/DEVBOX_GID.
MULTI_CALL = re.compile(
    r"(?m)^yq -e '\n(?P<expr>.+?)' " + re.escape(SAMBAYQL_PATH)
    + r" >/dev/null 2>&1 \|\| \{ echo \"(?P<message>[^\n]+)\" >&2; exit 1; \}\n",
    re.S)
MULTI_REFUSALS = (
    ("ownership", OWNERSHIP_52B, "@@ownership-refusal@@",
     "devbox: invalid Samba config: global must set fruit:nfs_aces = no exactly once"),
    ("identity", IDENTITY_52B, "@@identity-refusal@@",
     "devbox: invalid Samba config: global must set exactly one force user and one force group"),
)
MULTI_MARKS = dict((mark, name) for name, _fixture, mark, _prefix in MULTI_REFUSALS)
EXTRA_MARK = "@@extra-refusal@@"
# The expected numeric identity reaches the expression through the container
# environment, never through a config value.
IDENTITY_STRENV = ("strenv(DEVBOX_RUNTIME_UID)", "strenv(DEVBOX_RUNTIME_GID)")
# The hard-fail `[ ... ] || { echo "..." >&2; exit 1; }` checks, in order.
SAMBA_CHECKS = ("[ -d /export/home ] || {", "[ -d /export/workspaces ] || {",
                "[ -r %s ] || {" % SAMBAYQL_PATH)
# The document guard, right after the STRUCT refusal: the image renders
# EVERY YAML document of the file, so a second one would be a second
# smb.conf source the checks below never see. One JSON document per input
# document on one line each: exactly one line = exactly one document.
SAMBA_DOCS_GUARD = (
    '[ "$$(yq -N -o=json -I=0 \'.\' %s 2>/dev/null | wc -l | tr -d \' \')" = 1 ] '
    '|| { echo \'devbox: invalid Samba config: the file must hold exactly one YAML document '
    '(the image renders every document)\' >&2; exit 1; }' % SAMBAYQL_PATH)
# The closed command set of the Samba entrypoint, in this order: the
# document guard sits between the first (STRUCT) and the second hard refusal.
SAMBA_ORDER = (["set"] + ["check"] * len(SAMBA_CHECKS)
               + ["hard", "docs"] + ["hard"] * (len(SAMBA_ENTRYPOINT_FAILS) - 1)
               + [name for name, _fixture, _mark, _prefix in MULTI_REFUSALS]
               + ["warn", "warn", "warn", "exec"])
SAMBA_WARNINGS = (
    "WARNING: at least one Samba share does not set guestok to no",
    "WARNING: at least one Samba share has empty validusers",
    "WARNING: at least one Samba auth entry has an empty/null password "
    "and no password_file",
)


def hard_fail_problems(label, script, checks):
    """Each `[ ... ] || {` check exactly once, ending `echo "..." >&2; exit 1; }`."""
    problems = []
    lines = [l for l in script.split("\n") if l.strip()]
    for frag in checks:
        hits = [l for l in lines if frag in l]
        if len(hits) != 1:
            problems.append("%s must carry exactly one hard-fail check %r, "
                            "found %d" % (label, frag, len(hits)))
        elif not re.fullmatch(re.escape(frag) + r" echo [\"'][^\"']+[\"'] >&2; exit 1; \}",
                              hits[0]):
            problems.append("%s hard-fail check %r must end the start with "
                            "`exit 1; }` (its message goes to stderr): %r"
                            % (label, frag, hits[0].strip()))
    return problems


def check_samba_entrypoint(script, declared_keys):
    """P3-9 + operator decision 4 + the Path A model: `set -eu`; hard-fail
    checks of the two export directories and of the readable config; five
    hard refusals whose yq expressions are the verified ones byte for byte
    (STRUCT, ONE, PATHOPT, GOVRB, SOVRB); two multi-line refusals with the
    expressions verified on the real yq byte for byte — first the ownership
    check (`fruit:nfs_aces = no` exactly once and no other fruit parameter,
    no override of the creation masks / ACL inheritance / vfs objects /
    admin users, no share `admin users` field, no `$` anywhere in the
    file), then the identity check (exactly one `force user` and one
    `force group` whatever their case and whitespace; the named auth
    entries carrying uid/gid equal to DEVBOX_UID/DEVBOX_GID); WARN (not
    refuse) for the guest / empty-validusers / null-password forms;
    `exec /init` as the last line; a closed command set in this order; every
    regular expression balanced; and no `$` that Compose could interpolate
    (`$$` and `${KEY:?...}` of a declared key excepted)."""
    if script is None:
        return ["samba entrypoint is not the [/bin/sh, -c, |script] list form"]
    problems = []
    lines = [l for l in script.split("\n") if l.strip()]
    if not lines or lines[0].strip() != "set -eu":
        problems.append("samba entrypoint must start with set -eu")
    problems.extend(hard_fail_problems("samba entrypoint", script, SAMBA_CHECKS))
    # The document guard, verbatim: `= 1` is the whole point (any `>= 1`
    # would let every second document through).
    if script.count(SAMBA_DOCS_GUARD) != 1:
        problems.append("samba entrypoint must carry exactly one document guard, verbatim "
                        "(exactly one YAML document), right after the STRUCT refusal: %r"
                        % SAMBA_DOCS_GUARD)
    problems.extend(apostrophe_problems(script, "samba entrypoint", len(MULTI_REFUSALS)))
    # Hard refusals: `yq -e '<verified expression>' <config>` decides, the
    # parser output is suppressed, the message names the class of the defect
    # and the start ends with exit 1.
    for name in SAMBA_ENTRYPOINT_FAILS:
        head = "yq -e '%s' %s" % (EXPRESSIONS[name], SAMBAYQL_PATH)
        hits = [l for l in lines if l.startswith(head)]
        if len(hits) != 1:
            problems.append("samba entrypoint must carry exactly one hard-fail "
                            "check with the verified %s expression, found %d"
                            % (name, len(hits)))
            continue
        if not re.fullmatch(re.escape(head)
                            + r" >/dev/null 2>&1 \|\| \{ echo '[^']+' >&2; exit 1; \}",
                            hits[0]):
            problems.append("samba entrypoint hard-fail check %s must suppress the "
                            "parser output and end `exit 1; }`: %r"
                            % (name, hits[0].strip()))
    # The multi-line refusals: each expression is the verified one, byte for
    # byte (the block-scalar indentation removed, `$$` read as `$`), its
    # output is suppressed and the start ends with exit 1.
    found = list(MULTI_CALL.finditer(script))
    rest = script
    if len(found) != len(MULTI_REFUSALS):
        problems.append("samba entrypoint must carry exactly %d multi-line yq refusals "
                        "of the form `yq -e '<expression>' %s >/dev/null 2>&1 || { echo "
                        "\"...\" >&2; exit 1; }` with the expression on its own lines "
                        "(%s, in this order), found %d"
                        % (len(MULTI_REFUSALS), SAMBAYQL_PATH,
                           ", ".join(name for name, _f, _m, _p in MULTI_REFUSALS),
                           len(found)))
    for index, match in enumerate(found):
        if index < len(MULTI_REFUSALS):
            label, fixture, _mark, prefix = MULTI_REFUSALS[index]
        else:
            label, fixture, prefix = "extra", None, None
        written = match.group("expr")
        if fixture is not None and written.replace("$$", "$") != read(fixture):
            problems.append("samba entrypoint %s expression must be the one verified on "
                            "the real yq byte for byte (%s; the block-scalar indentation "
                            "removed, `$$` read as `$`)" % (label, fixture))
        if prefix is not None and not match.group("message").startswith(prefix):
            problems.append("the %s refusal must name its defect class with the prefix "
                            "%r, found %r" % (label, prefix, match.group("message")))
        if label == "identity":
            for pin in IDENTITY_STRENV:
                if pin not in written:
                    problems.append("samba entrypoint identity expression must read the "
                                    "expected identity from the container environment "
                                    "(%s)" % pin)
            # Parameter names are matched without regard to case: a second
            # `Force User = root` line is still a second force user.
            for _kind, regex in regex_arguments(written):
                if "force" in regex and not regex.startswith("(?i)"):
                    problems.append("samba entrypoint identity expression must match "
                                    "parameter names case-insensitively ((?i) in every "
                                    "test()/capture() that names force user/group): %r"
                                    % regex[:70])
        for regex in test_regexes(written) + capture_regexes(written):
            if parameter_name_regex(regex):
                problems.extend(whitespace_problems(
                    "samba entrypoint %s yq expression" % label, regex))
    # Blank the refusal blocks out (back to front: the offsets stay valid).
    for index in reversed(range(len(found))):
        mark = MULTI_REFUSALS[index][2] if index < len(MULTI_REFUSALS) else EXTRA_MARK
        rest = rest[:found[index].start()] + mark + "\n" + rest[found[index].end():]
    warn_lines = [l for l in lines if "WARNING" in l]
    if len(warn_lines) != len(SAMBA_WARNINGS):
        problems.append("samba entrypoint must carry exactly %d WARNING checks, "
                        "found %d" % (len(SAMBA_WARNINGS), len(warn_lines)))
    for text in SAMBA_WARNINGS:
        hits = [l for l in lines if text in l]
        if len(hits) != 1:
            problems.append("samba entrypoint must carry exactly one %r, found %d"
                            % (text, len(hits)))
            continue
        if re.fullmatch(r"yq -e '[^']+' %s >/dev/null 2>&1 \|\| echo \"devbox: %s\" >&2"
                        % (re.escape(SAMBAYQL_PATH), re.escape(text)), hits[0]) is None:
            problems.append("samba entrypoint %r must be a yq -e check of %s whose "
                            "only consequence is the warning on stderr: %r"
                            % (text, SAMBAYQL_PATH, hits[0].strip()))
        if re.search(r"(^|[\s;|&({])exit\b", unquoted_skeleton(hits[0])):
            problems.append("operator decision 4: %r must WARN, not refuse "
                            "(no exit): %r" % (text, hits[0].strip()))
    execs = [l for l in lines if l.strip().startswith("exec ")]
    if len(execs) != 1 or execs[0].strip() != "exec /init" \
            or lines.index(execs[0]) != len(lines) - 1:
        problems.append("samba entrypoint must end with a single `exec /init` "
                        "as its last line")
    # Whitespace-robust parameter matching of EVERY yq line of the script,
    # independently of the evidence text the expressions are compared with
    # (a weakened line fails the comparison above, this names the hole).
    for line in lines:
        if line.startswith("yq "):
            for regex in test_regexes(line) + capture_regexes(line):
                if parameter_name_regex(regex):
                    problems.extend(whitespace_problems("samba entrypoint yq line", regex))
    # Structural lint: every regular expression handed to test()/capture()
    # is balanced. An unbalanced one is not a weaker check but an engine
    # parse error: the refusal then fires on every config (or the expression
    # no longer says what it seems to) — the defect the independent review
    # found in the share-options branch of the ownership check.
    for kind, regex in regex_arguments(script):
        for why in regex_balance_problems(regex):
            problems.append("samba entrypoint %s(\"...\") regular expression is not "
                            "balanced (%s): %r" % (kind, why, regex[:90]))
    # Closed command set, in order: everything that is neither a hard-fail
    # check, one of the five hard refusals, a multi-line refusal, a WARN-only
    # audit nor `exec /init` is refused.
    kinds = []
    for line in [l for l in rest.split("\n") if l.strip()]:
        if line in MULTI_MARKS:
            kinds.append(MULTI_MARKS[line])
        elif line == EXTRA_MARK:
            kinds.append("extra")
        elif line.strip() == "set -eu":
            kinds.append("set")
        elif any(line.startswith(frag) for frag in SAMBA_CHECKS):
            kinds.append("check")
        elif line.strip() == "exec /init":
            kinds.append("exec")
        elif line == SAMBA_DOCS_GUARD:
            kinds.append("docs")
        elif any(line.startswith("yq -e '%s' %s" % (EXPRESSIONS[n], SAMBAYQL_PATH))
                 for n in SAMBA_ENTRYPOINT_FAILS):
            kinds.append("hard")
        elif line.startswith("yq ") and "WARNING" in line:
            kinds.append("warn")
        else:
            kinds.append("unknown")
            if line.startswith("yq "):
                problems.append("samba entrypoint yq line is neither one of the five "
                                "hard refusals nor a WARN-only audit: %r" % line.strip())
            else:
                problems.append("samba entrypoint line is outside the closed command "
                                "set (the directory/config checks, the five verified "
                                "hard refusals, the ownership and identity refusals, "
                                "the three WARN-only audits, exec /init): %r"
                                % line.strip())
    if kinds != SAMBA_ORDER:
        problems.append("samba entrypoint commands must be exactly, in this order: "
                        "set -eu, the directory/config checks, STRUCT, the document guard, "
                        "the four other verified hard refusals, the ownership refusal, the "
                        "identity refusal, the three WARN-only audits, exec /init; found %r"
                        % kinds)
    problems.extend(dollar_problems(script, "samba entrypoint", declared_keys))
    return problems


# The bootstrap gate of the SFTPGo entrypoint (the program on its own
# lines): `violations=$$(jq -r '<program>' <bootstrap> 2>/dev/null) || { echo
# '...' >&2; exit 1; }`, then the refusal on any violation.
GATE_MARK = "@@bootstrap-gate@@"
SFTPGO_STRUCTURE_PREFIX = "devbox: invalid SFTPGo bootstrap: "
# The diagnostic carries the gate's answer and nothing else; the verified
# program emits only a static category and an array index.
SFTPGO_BOUNDARY_MESSAGE = ("devbox: invalid SFTPGo bootstrap (violation "
                           "category:index): $$violations")
SFTPGO_ORDER = ["set", "check", "check", "check", "gate", "exec"]


# The gate is called with the undecoded file beside the decoded input:
# `--rawfile raw` hands the program the exact bytes (a byte-order mark would
# be swallowed by the decoder).
SFTPGO_GATE_CALL = "jq -r --rawfile raw %s '" % BOOTSTRAP_PATH
# The branches the gate adds on top of the verified structure and boundary:
# a byte-order mark (passes jq, stops the loader of the service), a JSON key
# in another spelling (the service decodes keys case-insensitively and folds
# non-ASCII letters; `/` names the permissions of a path), and an
# IPv4-mapped address (the loader normalizes it to IPv4). The mapped
# address is recognized by the GROUPS of the address — a textual branch held
# the compressed spelling only (the review W3 found `0:0:0:0:0:ffff:0:0/96`
# passing) — so every spelling is caught: compressed or expanded, zero-padded
# or not, with a dotted IPv4 tail.
SFTPGO_GATE_PINS = (
    'if ($raw | startswith("\\uFEFF")) then "byte-order-mark" elif structure_ok then (',
    'select(. != "/" and (test("^[a-z0-9_]+$") | not))',
    'elif $v6 and ($address | groups | ipv4_mapped) then "ip-mapped"',
)
# The address as eight groups (`::` expanded by zeroes, an IPv4 tail standing
# in as two zero groups), then the mapped test on them: eight groups, the
# first five all zero, the sixth `ffff`.
SFTPGO_GATE_GROUPS = (
    "    def groups:\n"
    "      (if contains(\".\") then\n"
    "         split(\":\")\n"
    "         | if (.[-1] | ipv4) then (.[0:-1] + [\"0\", \"0\"] | join(\":\")) else \"!\" end\n"
    "       else . end)\n"
    "      | split(\"::\") as $parts\n"
    "      | ($parts | map(hextets) | add) as $words\n"
    "      | if ($parts | length) == 2\n"
    "        then (($parts[0] | hextets) + ([range(8 - ($words | length)) | \"0\"]) + ($parts[1] | hextets))\n"
    "        else $words end;\n"
)
SFTPGO_GATE_MAPPED = (
    "    def ipv4_mapped:\n"
    "      (length == 8)\n"
    "      and all(.[0:5][]; test(\"\\\\A(?:0|00|000|0000)\\\\z\"))\n"
    "      and ((.[5] // \"\") | test(\"\\\\A[fF]{4}\\\\z\"));\n"
)


def sftpgo_gate_pattern(bootstrap_path):
    return re.compile(
        r"(?m)^violations=\$\$\(jq -r --rawfile raw " + re.escape(bootstrap_path)
        + r" '\n(?P<expr>.+?)' " + re.escape(bootstrap_path)
        + r" 2>/dev/null\) \|\| \{ echo '(?P<structure>[^\n]+)' >&2; exit 1; \}\n"
          r"\[ \"\$\$violations\" = OK \] \|\| \{ echo \"(?P<boundary>[^\n]+)\" >&2; "
          r"exit 1; \}\n", re.S)


def check_sftpgo_entrypoint(script, bootstrap_path, declared_keys):
    """The SFTPGo bootstrap is fail-loud at the container itself, in both
    variants: `set -eu`; hard-fail checks that the bootstrap file is
    readable and that both export directories exist; then the jq gate over
    the file — the program verified on the real jq of the image, byte for
    byte (structure, every user rooted exactly at /export, no virtual
    folder / filesystem override / group mapping, no right to create
    symlinks or change ownership/modes, no zero-length allow-list network,
    no JSON key in another case: the service decodes keys case-insensitively)
    — whose parse failure or any violation ends the start with a diagnostic
    that names only a category and an array index; `exec sftpgo serve`
    (PID 1) as the last line. The tested path is the SFTPGO_LOADDATA_FROM
    value. A closed command set in this order, and no `$` that Compose
    could interpolate (`$$` and `${KEY:?...}` of a declared key excepted)."""
    if script is None:
        return ["sftpgo entrypoint is not the [/bin/sh, -c, |script] list form"]
    problems = []
    checks = ("[ -r %s ] || {" % bootstrap_path, "[ -d /export/home ] || {",
              "[ -d /export/workspaces ] || {")
    lines = [l for l in script.split("\n") if l.strip()]
    if not lines or lines[0].strip() != "set -eu":
        problems.append("sftpgo entrypoint must start with set -eu")
    problems.extend(hard_fail_problems("sftpgo entrypoint", script, checks))
    # The raw file must reach the program undecoded: the call form is
    # pinned on its own, so a broken call is named even when the gate as a
    # whole no longer matches its form.
    if script.count(SFTPGO_GATE_CALL) != 1:
        problems.append("sftpgo entrypoint must call the gate exactly once as %r "
                        "(the undecoded file beside the decoded input)"
                        % SFTPGO_GATE_CALL)
    gates = list(sftpgo_gate_pattern(bootstrap_path).finditer(script))
    rest = script
    if len(gates) != 1:
        problems.append("sftpgo entrypoint must carry exactly one bootstrap gate of "
                        "the form `violations=$$(jq -r --rawfile raw %s '<program>' %s "
                        "2>/dev/null) || { echo '...' >&2; exit 1; }` followed by the "
                        "`[ \"$$violations\" = OK ]` refusal, found %d"
                        % (bootstrap_path, bootstrap_path, len(gates)))
    else:
        found = gates[0]
        # The de-indented program, `$$` read as `$`: the form it is compared in.
        program = found.group("expr").replace("$$", "$")
        if program != read(BOOTSTRAP_GATE_52B):
            problems.append("sftpgo entrypoint bootstrap gate must be the program "
                            "verified on the real jq byte for byte (%s; the "
                            "block-scalar indentation removed, `$$` read as `$`)"
                            % BOOTSTRAP_GATE_52B)
        # The three branches added in the W2 round must be there verbatim.
        for pin in SFTPGO_GATE_PINS:
            if pin not in program:
                problems.append("sftpgo entrypoint bootstrap gate must carry %r"
                                % pin)
        # The mapped-address check verbatim, and in order: the groups, then
        # the test on them, then `ip_violation` that uses both.
        for name, pin in (("the address as eight groups", SFTPGO_GATE_GROUPS),
                          ("the IPv4-mapped test", SFTPGO_GATE_MAPPED)):
            if program.count(pin) != 1:
                problems.append("sftpgo entrypoint bootstrap gate must carry %s "
                                "verbatim, exactly once: %r" % (name, pin))
        positions = [program.find(text) for text in
                     (SFTPGO_GATE_GROUPS, SFTPGO_GATE_MAPPED, "    def ip_violation:")]
        if -1 not in positions and positions != sorted(positions):
            problems.append("sftpgo entrypoint bootstrap gate must define groups, then "
                            "ipv4_mapped, then ip_violation (a definition used before "
                            "it exists is a parse error)")
        problems.extend(apostrophe_problems(script, "sftpgo entrypoint", 1))
        if not found.group("structure").startswith(SFTPGO_STRUCTURE_PREFIX):
            problems.append("the structural refusal must name its defect class with "
                            "the prefix %r, found %r"
                            % (SFTPGO_STRUCTURE_PREFIX, found.group("structure")))
        if found.group("boundary") != SFTPGO_BOUNDARY_MESSAGE:
            problems.append("the export-boundary refusal must print the gate's answer "
                            "and nothing else, as %r, found %r"
                            % (SFTPGO_BOUNDARY_MESSAGE, found.group("boundary")))
        # Structural lint: a regular expression the engine cannot parse is
        # not a weaker gate but a parse error on every file.
        for kind, regex in regex_arguments(found.group("expr")):
            for why in regex_balance_problems(regex):
                problems.append("sftpgo entrypoint bootstrap gate %s(\"...\") regular "
                                "expression is not balanced (%s): %r"
                                % (kind, why, regex[:90]))
        rest = script[:found.start()] + GATE_MARK + "\n" + script[found.end():]
    execs = [l for l in lines if l.strip().startswith("exec ")]
    if len(execs) != 1 or execs[0].strip() != "exec sftpgo serve" \
            or lines.index(execs[0]) != len(lines) - 1:
        problems.append("sftpgo entrypoint must end with a single "
                        "`exec sftpgo serve` (PID 1) as its last line")
    kinds = []
    for line in [l for l in rest.split("\n") if l.strip()]:
        if line == GATE_MARK:
            kinds.append("gate")
        elif line.strip() == "set -eu":
            kinds.append("set")
        elif any(line.startswith(frag) for frag in checks):
            kinds.append("check")
        elif line.strip() == "exec sftpgo serve":
            kinds.append("exec")
        else:
            kinds.append("unknown")
            problems.append("sftpgo entrypoint line is outside the closed command "
                            "set (set -eu, the readable-file and export-directory "
                            "checks, the bootstrap gate, exec sftpgo serve): %r"
                            % line.strip())
    if kinds != SFTPGO_ORDER:
        problems.append("sftpgo entrypoint commands must be exactly, in this order: "
                        "set -eu, the readable-file check, the two export-directory "
                        "checks, the bootstrap gate, exec sftpgo serve; found %r"
                        % kinds)
    problems.extend(dollar_problems(script, "sftpgo entrypoint", declared_keys))
    return problems


def check_siblings(text, variant="standalone"):
    """sftpgo/samba contract + export white-list, on the comment-stripped
    text of the model (read as the standalone variant) or of a generated
    variant (`standalone` with the config binds, `panel` without)."""
    problems = []
    stripped = strip_comments(text)
    names, blocks = service_blocks(stripped)
    declared = declared_consumers(text)
    want_binds = variant_binds(variant)
    for name, want in sorted(SIBLING_CONTRACT.items()):
        block = blocks.get(name)
        if block is None:
            problems.append("%s service block not found" % name)
            continue
        if indent4_values(block, "image") != [want["image"]]:
            problems.append("%s image must be %s" % (name, want["image"]))
        if name == "samba":
            problems.extend(check_samba_entrypoint(entrypoint_scalar(text, name), declared))
        if name == "sftpgo":
            # The entrypoint tests the very path the service loads from.
            problems.extend(check_sftpgo_entrypoint(
                entrypoint_scalar(text, name),
                unquote(dict(l.split(": ", 1) for l in want["env"])["SFTPGO_LOADDATA_FROM"]),
                declared))
        if "user" in want and indent4_values(block, "user") != [want["user"]]:
            problems.append("%s must run as %s" % (name, want["user"]))
        env = indent6_mapping(block, "environment")
        if env is None:
            problems.append("%s has no environment mapping" % name)
        else:
            expected = dict(l.split(": ", 1) for l in want["env"])
            for key, value in sorted(expected.items()):
                if env.get(key) != value:
                    problems.append("%s environment must carry %r, found %r"
                                    % (name, key + ": " + value, env.get(key)))
            for key in sorted(env):
                if key not in expected:
                    problems.append("%s carries an environment key outside the "
                                    "contract: %s" % (name, key))
                if "PROXY_ALLOWED" in key or "CLIENT_IP_PROXY_HEADER" in key:
                    problems.append("%s must not declare %s (proxy_allowed is "
                                    "not an ACL)" % (name, key))
        ports = list_items(block, "ports")
        if ports != [want["port"]]:
            problems.append("%s must publish exactly one endpoint %r, found %r"
                            % (name, want["port"], ports))
        binds = bind_table(block)
        # bind_table is keyed by target: a duplicate target must not hide
        # behind the first entry, so the item count is pinned as well.
        if len(test_p1.service_binds(block)) != len(want_binds[name]):
            problems.append("%s must carry exactly %d bind mounts, found %d"
                            % (name, len(want_binds[name]), len(test_p1.service_binds(block))))
        # A short-syntax or unparsable item leaves no target: it sorts as
        # the empty string and is reported as a target drift below.
        if sorted(binds, key=lambda t: t or "") != sorted(want_binds[name]):
            problems.append("%s bind targets must be exactly %r, found %r"
                            % (name, sorted(want_binds[name]), sorted(binds, key=lambda t: t or "")))
        for target, (suffix, read_only) in sorted(want_binds[name].items()):
            parsed = binds.get(target)
            if not isinstance(parsed, dict):
                continue
            source = unquote(parsed.get("source"))
            if source != HOST_ROOT_SUBST + suffix:
                problems.append("%s bind %s must source %r, found %r"
                                % (name, target, HOST_ROOT_SUBST + suffix, source))
            if (("read_only" in parsed) != read_only):
                problems.append("%s bind %s read_only must be %s"
                                % (name, target, read_only))
        if variant == "panel":
            # The panel delivers /etc/g9s/files itself: a config bind of
            # ours would shadow the delivered file.
            for target, parsed in sorted(binds.items(), key=lambda item: item[0] or ""):
                source = (unquote(parsed.get("source")) or "") \
                    if isinstance(parsed, dict) else ""
                if target == CONFIG_DIR or source.endswith(CONFIG_BINDS[name]):
                    problems.append("%s of the panel variant must not bind-mount the "
                                    "operator config directory (the panel delivers %s "
                                    "itself): %r -> %r" % (name, CONFIG_DIR, source, target))
        if not re.search(r"(?m)^      %s$" % re.escape(want["health_test"]), block):
            problems.append("%s healthcheck test must be %r" % (name, want["health_test"]))
        for value in want["health_values"]:
            if not re.search(r"(?m)^      %s$" % re.escape(value), block):
                problems.append("%s healthcheck must carry %r" % (name, value))
        # Start order: the devbox entrypoint is the only reader of the
        # identity marker, so a writer starts only after devbox is healthy
        # — and depends on nothing else.
        depends_on = subtree(block, "depends_on")
        if len(re.findall(r"(?m)^    depends_on\s*:", block)) != 1 \
                or depends_on != SIBLING_DEPENDS_ON:
            problems.append("%s must depend on devbox being healthy and on nothing "
                            "else (depends_on -> %r), found %r"
                            % (name, SIBLING_DEPENDS_ON, depends_on))
        for frag in ("restart: unless-stopped", "stop_grace_period: 30s",
                     "driver: json-file", 'max-size: "10m"', 'max-file: "3"'):
            if frag not in block:
                problems.append("%s missing exploitation fragment: %s" % (name, frag))
        limits = limit_literals(block)
        if not limits:
            problems.append("%s has no deploy.resources.limits block" % name)
        for key, value in sorted(limits.items()):
            if not value:
                problems.append("%s has no explicit %s limit" % (name, key))
            elif "${" in value:
                problems.append("%s %s limit is a substitution, not a literal"
                                % (name, key))
            elif not re.fullmatch(LIMIT_SHAPES[key], value):
                problems.append("%s %s limit is not a plain numeric literal: %r"
                                % (name, key, value))
        for key in SIBLING_FORBIDDEN_KEYS:
            if re.search(r"(?m)^    %s\s*:" % key, block):
                problems.append("%s must not carry %r" % (name, key + ":"))
    return problems


def check_export_boundary(text, variant="standalone"):
    """P3-3 / P3-5: file services mount exactly the white-listed sources
    under the host root; nothing mounts the root itself, system/, a foreign
    service directory, or the Docker socket — and the panel variant declares
    no config bind at all (the panel delivers /etc/g9s/files itself)."""
    problems = []
    names, blocks = service_blocks(text)
    binds_by_service = variant_binds(variant)
    allowed = dict((svc, sorted(set(suffix for suffix, _ro in binds.values())))
                   for svc, binds in binds_by_service.items())
    for name in names:
        block = blocks.get(name, "")
        for parsed, raw in test_p1.service_binds(block):
            source = (unquote(parsed.get("source")) or "") \
                if isinstance(parsed, dict) else raw
            if "docker.sock" in source:
                problems.append("%s must not mount the Docker socket: %r" % (name, source))
            if name not in allowed:
                continue
            if not source.startswith(HOST_ROOT_SUBST):
                problems.append("%s bind source outside %r: %r"
                                % (name, "DEVBOX_HOST_PATH", source))
                continue
            suffix = source[len(HOST_ROOT_SUBST):]
            if suffix == "":
                problems.append("%s must not mount the host root itself" % name)
            elif suffix not in allowed[name]:
                if variant == "panel" and suffix == CONFIG_BINDS[name]:
                    problems.append("%s must not bind-mount the operator config "
                                    "directory %r in the panel variant (the panel "
                                    "declares no config bind; it delivers %s itself)"
                                    % (name, suffix, CONFIG_DIR))
                else:
                    problems.append("%s bind source %r is outside the export white-list %r"
                                    % (name, suffix, allowed[name]))
    return problems


def model_only_block(text):
    """(lines of the column-0 `#@ model-only` ... `#@ end` block of a model,
    lines outside it), or (None, None) when there is not exactly one closed
    block."""
    lines = text.split("\n")
    opens = [i for i, line in enumerate(lines) if line == "#@ model-only"]
    if len(opens) != 1:
        return None, None
    ends = [i for i in range(opens[0] + 1, len(lines)) if lines[i] == "#@ end"]
    if not ends:
        return None, None
    return lines[opens[0]:ends[0] + 1], lines[:opens[0]] + lines[ends[0] + 1:]


def raw_service_text(text, name):
    """Raw text (comments included) of the indent-2 service block `name`."""
    match = re.search(r"(?ms)^  %s:\n(.*?)(?=^  [A-Za-z0-9_-]+:$|^[^\s#])"
                      % re.escape(name), text)
    if match is None:
        return None
    return match.group(1)


def comment_prose(block):
    """The comment lines of a block as one line of prose (comment markers,
    line breaks and whitespace runs collapsed)."""
    return re.sub(r"\s+", " ", " ".join(
        re.sub(r"^\s*#\s?", "", line) for line in block.split("\n")))


def check_merge_only_contract(text, where):
    """The SFTPGo bootstrap contract is MERGE-ONLY and the sftpgo service
    block must say so: loaddata mode 0 adds/updates and never deletes, an
    entry is revoked by a REST delete plus its removal from the file plus a
    readback — an entry left in the file returns at the next start."""
    block = raw_service_text(text, "sftpgo")
    if block is None:
        return ["%s: sftpgo service block not found" % where]
    prose = comment_prose(block)
    return ["%s: the sftpgo block must state the merge-only bootstrap contract (%r)"
            % (where, pin) for pin in MERGE_ONLY_PINS if pin not in prose]


def config_bind_block(service):
    """The standalone config bind item of `service`, comment lines included,
    exactly as the model writes it inside `#@ variant standalone` and as the
    generated standalone file carries it."""
    return [
        "      # The operator config directory, at the same path the panel uses for",
        "      # its delivered files (the panel variant declares no config bind).",
        "      - type: bind",
        '        source: "%s%s"' % (HOST_ROOT_SUBST, CONFIG_BINDS[service]),
        "        target: %s" % CONFIG_DIR,
        "        read_only: true",
        "        bind:",
        "          create_host_path: false",
    ]


# What the `#@ variant` blocks of the model may contain: variant ->
# container -> [block, ...] (each block a list of lines, in file order).
# Everything outside them and outside the VPN-only blocks is shared by both
# no-VPN variants, so these blocks ARE the differences between the two
# generated no-VPN files:
#   standalone  x-g9s-config: the host root key with its three consumers
#               (a block of its own since P3V: the VPN variants declare the
#               same key with more consumers). devbox: the local image +
#               build; the single-key mapping of DEVBOX_RUNTIME_AUTHORIZED_KEYS.
#               sftpgo, samba: the config bind.
#   panel       x-g9s-config: the host root key; the optional second key.
#               devbox: the image key; the two-key join of
#               DEVBOX_RUNTIME_AUTHORIZED_KEYS.
# A block that names a no-VPN variant is compared with its table above
# whatever else it names: a block `standalone, with-vpn` carries the local
# delivery for both topologies and is the standalone block here.
HOST_PATH_LINE = "    DEVBOX_HOST_PATH: {consumers: [devbox, sftpgo, samba]}"
VARIANT_BLOCKS = {
    "standalone": {
        "x-g9s-config": [[HOST_PATH_LINE]],
        "devbox": [[DEVBOX_IMAGE_LOCAL_LINE] + DEVBOX_BUILD_LINES, [KEYS_LINE_STANDALONE]],
        "sftpgo": [config_bind_block("sftpgo")],
        "samba": [config_bind_block("samba")],
    },
    "panel": {
        "x-g9s-config": [[HOST_PATH_LINE], KEYS_2_BLOCK],
        "devbox": [[DEVBOX_IMAGE_KEY_LINE], KEYS_ENV_BLOCK],
    },
}
# The VPN variants of the model (P3V). A block naming only VPN variants is
# the VPN contract, pinned block by block by the P3V suite; this suite pins
# that every name of every block is a known variant and that a block never
# mixes the two deliveries (a no-VPN variant may share a block with its own
# VPN counterpart only).
VPN_VARIANTS = ("with-vpn", "with-vpn-panel")
NO_VPN_VARIANTS = ("standalone", "panel")
KNOWN_VARIANTS = NO_VPN_VARIANTS + VPN_VARIANTS


def is_vpn_only(names):
    """True when every name of a block is a VPN variant."""
    return bool(names) and all(name in VPN_VARIANTS for name in names)


def model_variant_blocks(text):
    """[(names, container, [non-blank content lines])] of the column-0
    `#@ variant` ... `#@ end` blocks of a model, in file order. `names` is
    the tuple of the variants the block is emitted to (one name, or several
    separated by a comma). `container` names where the block sits: a service
    of `services:`, or another top-level section by its key
    (`x-g9s-config`)."""
    out = []
    current = None
    container = None
    in_services = False
    for line in text.split("\n"):
        if line and not line.startswith((" ", "\t", "#")) and line.endswith(":"):
            # A top-level key opens a section.
            in_services = line == "services:"
            container = line[:-1]
            continue
        head = re.fullmatch(r"  ([A-Za-z0-9][A-Za-z0-9_-]*):", line)
        if in_services and head is not None:
            container = head.group(1)
        opened = DIRECTIVE_VARIANT_LINE.fullmatch(line)
        if opened is not None:
            names = tuple(name.strip() for name in opened.group(1).split(","))
            current = (names, container, [])
            out.append(current)
            continue
        if line == "#@ end":
            current = None
            continue
        if current is not None and line.strip():
            current[2].append(line)
    return out


def model_without_vpn_blocks(text):
    """The model reduced to what the no-VPN variants are made of: the lines
    of every block that names only VPN variants — its two directive lines
    included — are left out; every other line stays, byte for byte and in
    place. Read as a compose file this is the standalone variant without
    its banner, so a checker written for one generated variant can be run
    on the model itself."""
    out = []
    names = None
    for line in text.split("\n"):
        opened = DIRECTIVE_VARIANT_LINE.fullmatch(line)
        if opened is not None:
            names = tuple(name.strip() for name in opened.group(1).split(","))
            continue
        if line == "#@ end" and names is not None:
            names = None
            continue
        if names is not None and is_vpn_only(names):
            continue
        out.append(line)
    return "\n".join(out)


def variant_block_tables(text):
    """{(variant, container): [block, ...]} of the `#@ variant` blocks of a
    model that name `variant` (a no-VPN variant), in file order."""
    table = {}
    for names, container, lines in model_variant_blocks(text):
        for variant in names:
            if variant in NO_VPN_VARIANTS:
                table.setdefault((variant, container), []).append(lines)
    return table


def check_model_variant_blocks(text):
    """The variant blocks of the model are exactly the declared differences
    between the two generated no-VPN files (VARIANT_BLOCKS): nothing else
    may be specific to a no-VPN variant, and nothing declared may be missing
    or reworded. The VPN variants add blocks of their own: every name of a
    block must be a known variant, and a block never mixes the two
    deliveries — it names no-VPN variants only, VPN variants only, or a
    no-VPN variant together with its own VPN counterpart."""
    problems = []
    blocks = model_variant_blocks(text)
    for names, container, _lines in blocks:
        if any(name not in KNOWN_VARIANTS for name in names):
            problems.append("unknown variant in a `#@ variant %s` block in %r (known "
                            "variants: %s)" % (", ".join(names), container,
                                               ", ".join(KNOWN_VARIANTS)))
        no_vpn = sorted(name for name in names if name in NO_VPN_VARIANTS)
        vpn = sorted(name for name in names if name in VPN_VARIANTS)
        if no_vpn and vpn and sorted(names) != sorted(no_vpn + [VPN_COUNTERPART[v]
                                                                for v in no_vpn]):
            problems.append("the `#@ variant %s` block in %r mixes the deliveries: a block "
                            "names no-VPN variants only, VPN variants only, or a no-VPN "
                            "variant with its own VPN counterpart (%s)"
                            % (", ".join(names), container,
                               ", ".join("%s + %s" % pair for pair in sorted(VPN_COUNTERPART.items()))))
    found = variant_block_tables(text)
    expected = dict(((variant, container), blocks_of_variant)
                    for variant, containers in VARIANT_BLOCKS.items()
                    for container, blocks_of_variant in containers.items())
    for key in sorted(set(found) | set(expected), key=lambda k: (k[0], k[1] or "")):
        variant, container = key
        if key not in expected:
            problems.append("unexpected `#@ variant %s` block in %r (the no-VPN variants differ "
                            "only in what VARIANT_BLOCKS declares: the host root key block, "
                            "the devbox image/build, the authorized-keys mapping, the optional "
                            "key, the two config binds; the VPN variants add VPN-only blocks, "
                            "never a block of their own for a no-VPN variant): %r"
                            % (variant, container, found[key]))
        elif key not in found:
            problems.append("the model must carry `#@ variant %s` block(s) in %r with "
                            "exactly %r" % (variant, container, expected[key]))
        elif found[key] != expected[key]:
            for index, (want, have) in enumerate(zip(expected[key] + [None] * len(found[key]),
                                                      found[key] + [None] * len(expected[key]))):
                if want == have:
                    continue
                if want is None:
                    # A block beyond the declared ones: a no-VPN variant
                    # is given something specific that VARIANT_BLOCKS does
                    # not declare.
                    problems.append("unexpected `#@ variant %s` block in %r (block #%d is "
                                    "beyond what VARIANT_BLOCKS declares for the variant): %r"
                                    % (variant, container, index, have))
                elif have is None:
                    problems.append("the model must carry `#@ variant %s` block(s) in %r with "
                                    "exactly %r (block #%d is missing), found %r"
                                    % (variant, container, expected[key], index, found[key]))
                else:
                    problems.append("the `#@ variant %s` block #%d of %r must be exactly "
                                    "%r, found %r" % (variant, index, container, want, have))
    return problems


def declared_config(text):
    """{section: {key: {attribute: value}}} of the x-g9s-config block of a
    comment-stripped text (`envs`, `files`, ...); a line of any other shape
    lands in the list under "malformed". None without the block."""
    block = re.search(r"(?ms)^x-g9s-config:\n(.*?)(?=^\S)", strip_comments(text))
    if not block:
        return None
    out = {"malformed": []}
    section = None
    for line in block.group(1).splitlines():
        if not line.strip():
            continue
        head = re.fullmatch(r"  ([A-Za-z0-9_.-]+):", line)
        if head is not None:
            section = head.group(1)
            out.setdefault(section, {})
            continue
        entry = re.fullmatch(r"    ([A-Za-z0-9_.-]+): \{(.*)\}", line)
        if entry is None or section is None:
            out["malformed"].append(line.strip())
            continue
        attrs = {}
        broken = False
        # A comma outside brackets separates the attributes (a list carries
        # commas of its own).
        for item in re.split(r",(?![^\[]*\])", entry.group(2)):
            key, sep, value = item.strip().partition(":")
            if not sep or not key.strip():
                broken = True
                break
            value = value.strip()
            if value.startswith("[") and value.endswith("]"):
                value = [c.strip() for c in value[1:-1].split(",") if c.strip()]
            else:
                value = unquote(value)
            attrs[key.strip()] = value
        if broken:
            out["malformed"].append(line.strip())
            continue
        out[section][entry.group(1)] = attrs
    return out


def variant_env_tables(variant):
    """(consumers, presence, visibility) the env keys of a variant declare.
    The model and the panel file carry every key (13 required + the one
    optional second authorized key); the standalone file does not declare
    the panel-declared ones (13 required)."""
    if variant == "standalone":
        consumers = dict((key, value) for key, value in CONSUMERS.items()
                         if key not in PANEL_DECLARED_KEYS)
        return consumers, {}, dict((key, value) for key, value in ENV_VISIBILITY.items()
                                   if key in consumers)
    return dict(CONSUMERS), dict(ENV_PRESENCE), dict(ENV_VISIBILITY)


def check_x_g9s_config(text, variant):
    """x-g9s-config and its use, on the model (`model`: both variants) or on
    a generated variant. The env table (consumers, presence, visibility) and
    the delivered-files table (consumers, mode, visibility) are the expected
    ones: 13 required keys in both variants and the one optional key
    DEVBOX_AUTHORIZED_KEYS_2 in the panel variant only; every key has a
    consumer that is a service of the file; an invisible env key stays
    devbox-only; every `$` of the file is either the escaped `$$` or a
    substitution of a declared key — `${KEY:?...}` for a required key,
    `${KEY:-}` for the optional one, nowhere else; a key is substituted by
    exactly its consumers (DEVBOX_IMAGE: a required key of the panel
    variant, never named by the standalone file); a delivered file is named
    by exactly its consumers, at /etc/g9s/files/<name>."""
    where = VARIANT_FILES.get(variant, MODEL)
    problems = []
    stripped = strip_comments(text)
    config = declared_config(text)
    if config is None:
        return ["%s: x-g9s-config block not found before services:" % where]
    for line in config["malformed"]:
        problems.append("malformed x-g9s-config entry: %r" % line)
    for section in sorted(set(config) - {"envs", "files", "malformed"}):
        problems.append("unknown x-g9s-config section %r" % section)
    names, blocks = service_blocks(stripped)
    envs, files = config.get("envs", {}), config.get("files", {})
    want_consumers, want_presence, want_visibility = variant_env_tables(variant)
    consumers = dict((key, attrs.get("consumers")) for key, attrs in envs.items())
    if consumers != want_consumers:
        problems.append("x-g9s-config consumer table != expected: %r" % consumers)
    presence = dict((key, attrs["presence"]) for key, attrs in envs.items()
                    if "presence" in attrs)
    if presence != want_presence:
        problems.append("x-g9s-config presence != expected %r (the one optional key is "
                        "%s; every other key is required): %r"
                        % (want_presence, OPTIONAL_KEY, presence))
    visibility = dict((key, attrs["visibility"]) for key, attrs in envs.items()
                      if "visibility" in attrs)
    if visibility != want_visibility:
        problems.append("x-g9s-config env visibility != expected %r: %r"
                        % (want_visibility, visibility))
    required = sorted(key for key in envs if key not in presence)
    optional = sorted(presence)
    if len(required) != REQUIRED_KEY_COUNT or len(optional) != len(want_presence):
        problems.append("x-g9s-config must declare %d required keys and %d optional one(s) "
                        "in the %s variant, found %d and %d: required %r, optional %r"
                        % (REQUIRED_KEY_COUNT, len(want_presence), variant, len(required),
                           len(optional), required, optional))
    for key, attrs in sorted(envs.items()):
        for attr in sorted(attrs):
            if attr not in ENV_ATTRIBUTES:
                problems.append("x-g9s-config env key %s carries an unknown attribute "
                                "%r (allowed: %s)" % (key, attr, ", ".join(ENV_ATTRIBUTES)))
            elif attr == "presence" and key != OPTIONAL_KEY:
                problems.append("only the optional key %s declares its presence; %s "
                                "declares %r (a required key must stay required)"
                                % (OPTIONAL_KEY, key, attrs[attr]))
    for key, attrs in sorted(files.items()):
        for attr in sorted(attrs):
            if attr not in FILE_ATTRIBUTES:
                problems.append("x-g9s-config file %s carries an unknown attribute %r "
                                "(allowed: %s)" % (key, attr, ", ".join(FILE_ATTRIBUTES)))
    if files != DELIVERED_FILES:
        problems.append("x-g9s-config files table != expected (consumers / mode / "
                        "visibility): %r" % files)
    for key, attrs in sorted(list(envs.items()) + list(files.items())):
        if not attrs.get("consumers"):
            problems.append("declared key %s has no consumer" % key)
        for consumer in attrs.get("consumers") or []:
            if consumer not in names:
                problems.append("declared key %s names a service that is not in the "
                                "file: %r" % (key, consumer))
    # An invisible env key carries login secrets: the panel appends its
    # env_file to its consumers only, so they stay devbox.
    for key, attrs in sorted(envs.items()):
        if attrs.get("visibility") == "invisible" \
                and sorted(attrs.get("consumers") or []) != ["devbox"]:
            problems.append("invisible env key %s must stay devbox-only (it carries "
                            "login secrets), found consumers %r"
                            % (key, attrs.get("consumers")))
    problems.extend(dollar_problems(stripped, "%s substitution" % where, envs, optional))
    required_form = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*):\?", stripped))
    default_form = re.findall(r"\$\{([A-Z][A-Z0-9_]*):-\}", stripped)
    want_default_form = [OPTIONAL_KEY] if variant != "standalone" else []
    if sorted(default_form) != sorted(want_default_form):
        problems.append("the default-empty form ${KEY:-} belongs to the one optional key "
                        "%s and to the panel variant only (every other key is "
                        "${KEY:?...}); found %r" % (OPTIONAL_KEY, default_form))
    for key in optional:
        if key in required_form:
            problems.append("the optional key %s must substitute as ${KEY:-}, never as "
                            "${KEY:?...}" % key)
    by_service = dict((n, set(re.findall(r"\$\{([A-Z][A-Z0-9_]*):\?", blocks[n]))
                       | set(re.findall(r"\$\{([A-Z][A-Z0-9_]*):-\}", blocks[n])))
                      for n in names)
    substituted = required_form | set(default_form)
    for key, attrs in sorted(envs.items()):
        actual = sorted(n for n in names if key in by_service.get(n, set()))
        declared = sorted(attrs.get("consumers") or [])
        if variant == "standalone" and key in PANEL_ONLY_KEYS:
            # Substituted by the panel variant only: the standalone file
            # builds its own local tag and carries the whole authorized list
            # in the multi-line .env value of the first key.
            if actual:
                problems.append("the standalone variant must not substitute %s, found %r"
                                % (key, actual))
        elif declared != actual:
            problems.append("x-g9s-config consumers of %s %r != services that "
                            "substitute it %r" % (key, declared, actual))
    for key in PANEL_DECLARED_KEYS:
        if variant == "standalone":
            if key in envs:
                problems.append("the standalone variant must not declare %s (it is "
                                "declared by the panel variant only)" % key)
        elif key not in envs:
            problems.append("x-g9s-config must declare the key %s" % key)
        elif variant == "panel" and key not in substituted:
            problems.append("the panel variant must name the second authorized key "
                            "through the declared %s key" % key)
    if variant == "panel" and "DEVBOX_IMAGE" not in substituted:
        problems.append("the panel variant must name the devbox image through the "
                        "declared DEVBOX_IMAGE key")
    for key, attrs in sorted(files.items()):
        actual = sorted(n for n in names if "%s/%s" % (CONFIG_DIR, key) in blocks[n])
        if sorted(attrs.get("consumers") or []) != actual:
            problems.append("x-g9s-config file %s is named by the services %r, its "
                            "declared consumers are %r"
                            % (key, actual, attrs.get("consumers")))
    return problems


def check_devbox_variant(text, variant):
    """devbox of a generated variant: the standalone file builds the local
    P2 tag (the P2 baseline block); the panel file names the image through
    the declared DEVBOX_IMAGE key and builds nothing."""
    if variant not in VARIANT_FILES:
        return []  # the model is pinned through its variant blocks
    problems = []
    block = service_blocks(strip_comments(text))[1].get("devbox")
    if block is None:
        return ["%s: devbox service block not found" % VARIANT_FILES[variant]]
    want = [DEVBOX_IMAGE_LOCAL[len("image: "):]] if variant == "standalone" \
        else [DEVBOX_IMAGE_KEY[len("image: "):]]
    images = indent4_values(block, "image")
    if images != want:
        problems.append("%s devbox image must be exactly %r, found %r"
                        % (variant, want[0], images))
    build = subtree(block, "build")
    if variant == "standalone":
        if build is None or build.split("\n") != DEVBOX_BUILD_LINES[1:]:
            problems.append("standalone devbox must carry exactly the P2 local build "
                            "block %r" % (DEVBOX_BUILD_LINES,))
        # The P2 baseline's single-key mapping: the operator's .env value
        # carries the authorized list one key per line.
        if block.count(KEYS_LINE_STANDALONE) != 1 or "${DEVBOX_AUTHORIZED_KEYS_2" in block:
            problems.append("standalone devbox must map DEVBOX_RUNTIME_AUTHORIZED_KEYS from "
                            "the first key alone, exactly once (the P2 baseline's line %r); "
                            "the optional second key belongs to the panel variant"
                            % KEYS_LINE_STANDALONE)
    else:
        if build is not None or re.search(r"(?m)^    build\s*:", block):
            problems.append("panel devbox must not build: the panel pulls the image named "
                            "by DEVBOX_IMAGE")
        # A panel env value is ONE line: the service joins the first key and
        # the optional second one with a YAML line break (`\\n`, two
        # characters) inside the quoted scalar.
        if block.count(KEYS_LINE_PANEL) != 1 or KEYS_LINE_STANDALONE in block:
            problems.append("panel devbox must map DEVBOX_RUNTIME_AUTHORIZED_KEYS exactly "
                            "once as the join of the first key and the optional second key "
                            "(a YAML line break `\\n` — two characters — inside the quoted "
                            "scalar, the second key as ${DEVBOX_AUTHORIZED_KEYS_2:-}): %r"
                            % KEYS_LINE_PANEL)
    return problems


# depends_on of devbox in the VPN variants, as the model writes it: the
# policy router and nothing else, with the healthy condition (D-004: sshd
# is held back until the router answers).
DEVBOX_VPN_DEPENDS_ON = "      router:\n        condition: service_healthy"


def check_devbox_dependencies(text, variant):
    """devbox is the root of the start chain in the no-VPN variants: it
    depends on nobody. In the VPN variants it depends on exactly one
    service, the router being healthy — nothing else may ride on it. On the
    model (`variant` = "model") both hold at once: outside the VPN-only
    blocks devbox depends on nobody, and in the whole model its one
    dependency is the router."""
    problems = []
    label = variant
    if variant == "model":
        problems.extend(check_devbox_dependencies(model_without_vpn_blocks(text),
                                                  "standalone"))
        # The whole model: its one devbox dependency is the router's.
        variant = VPN_COUNTERPART["standalone"]
    if variant not in VPN_VARIANT_FILES:
        block = service_blocks(strip_comments(text))[1].get("devbox")
        if block is not None and re.search(r"(?m)^    depends_on\s*:", block):
            problems.append("devbox must not depend on any service (its entrypoint is the "
                            "root of the marker -> identity -> writers chain)")
        return problems
    block = service_blocks(strip_comments(text))[1].get("devbox")
    if block is None:
        return ["%s: devbox service block not found" % label]
    depends_on = subtree(block, "depends_on")
    if len(re.findall(r"(?m)^    depends_on\s*:", block)) != 1 \
            or depends_on != DEVBOX_VPN_DEPENDS_ON:
        problems.append("%s devbox must depend on exactly the router being healthy and on "
                        "nothing else (depends_on -> %r), found %r"
                        % (label, DEVBOX_VPN_DEPENDS_ON, depends_on))
    return problems


def generated_banner(variant):
    return [
        GENERATED_FIRST_LINE,
        "# Source: deploy/compose.model.yml",
        "# Variant: %s" % variant,
        "# Render: python3 deploy/render.py %s --write" % variant,
        "# Check: python3 deploy/render.py --check",
        "#",
    ]


def check_model(text):
    problems = []
    # Model header: exactly one column-0 `#@ model-only` ... `#@ end` block
    # carrying the model-only prose; the rest of the model never repeats it
    # (everything outside the block is rendered).
    block, outside = model_only_block(text)
    if block is None:
        problems.append("canonical model must carry exactly one column-0 "
                        "`#@ model-only` ... `#@ end` block")
    else:
        if text.split("\n")[0] != "#@ model-only":
            problems.append("the `#@ model-only` block must open on the first "
                            "line of the model")
        for frag in MODEL_ONLY_PINS:
            if frag not in "\n".join(block):
                problems.append("model-only header must declare %r" % frag)
        for frag in MODEL_ONLY_DIRECTIVES:
            if frag not in "\n".join(block):
                problems.append("model-only header must explain the directive %r" % frag)
        for frag in MODEL_ONLY_PINS:
            if frag in "\n".join(outside):
                problems.append("model-only prose %r must sit inside the "
                                "`#@ model-only` block only" % frag)
        # The block closes at its own `#@ end`: a variant block nested into
        # it would silently take the header prose out of every variant.
        for line in block[1:-1]:
            if line.startswith("#@"):
                problems.append("the `#@ model-only` block must close at its own "
                                "`#@ end` before any other directive (render.py "
                                "refuses the nesting); found %r" % line)
    # Outside the block a `#@` line is a directive line and nothing else.
    if outside is not None:
        for line in outside:
            if "#@" in line and DIRECTIVE_LINE.fullmatch(line) is None:
                problems.append("outside the `#@ model-only` block a `#@` line must be "
                                "a column-0 `#@ variant <name>` / `#@ end` directive, "
                                "found %r" % line)
    if "GENERATED FILE" in text:
        problems.append("canonical model must not carry the GENERATED banner")
    # The no-VPN contracts are read off the model without its VPN-only
    # blocks: those lines belong to the VPN variants (pinned by the P3V
    # suite) and would read as foreign services, keys and dependencies.
    no_vpn_model = model_without_vpn_blocks(text)
    problems.extend(check_merge_only_contract(no_vpn_model, MODEL))
    problems.extend(check_siblings(no_vpn_model, "standalone"))
    problems.extend(check_export_boundary(no_vpn_model, "standalone"))
    problems.extend(check_devbox_dependencies(text, "model"))
    problems.extend(check_x_g9s_config(no_vpn_model, "model"))
    # The dollar rule holds for every line of the model, the VPN-only
    # blocks included: every `$` is the escaped `$$` or a substitution of a
    # key the model declares (VPN keys included).
    config = declared_config(text)
    if config is not None:
        envs = config.get("envs", {})
        problems.extend(dollar_problems(
            strip_comments(text), "%s substitution" % MODEL, envs,
            [key for key, attrs in envs.items() if attrs.get("presence") == "optional"]))
    problems.extend(check_model_variant_blocks(text))
    return problems


def check_generated(text, variant="standalone"):
    path = VARIANT_FILES[variant]
    problems = []
    lines = text.split("\n")
    banner = generated_banner(variant)
    if lines[0] != GENERATED_FIRST_LINE:
        problems.append("generated file must start with the banner line %r"
                        % GENERATED_FIRST_LINE)
    for frag in ("# GENERATED FILE", "DO NOT EDIT", "# Source: deploy/compose.model.yml",
                 "# Variant: %s" % variant,
                 "# Render: python3 deploy/render.py %s --write" % variant,
                 "# Check: python3 deploy/render.py --check"):
        if frag not in text:
            problems.append("generated file banner must carry %r" % frag)
    if lines[:len(banner)] != banner:
        problems.append("generated file must start with the exact banner of the %s "
                        "variant %r, found %r" % (variant, banner, lines[:len(banner)]))
    # Each generated file is the direct input of its deployment form (local
    # install / Path A paste): it carries neither the model-only header (it
    # would call itself a file one must not run) nor a directive line.
    for frag in GENERATED_FORBIDDEN:
        if frag in text:
            problems.append("generated file must not carry model-only prose or "
                            "a directive line: %r" % frag)
    # The operator-facing contracts of the comments are rendered.
    problems.extend(check_merge_only_contract(text, path))
    problems.extend(check_siblings(text, variant))
    problems.extend(check_export_boundary(text, variant))
    problems.extend(check_devbox_variant(text, variant))
    problems.extend(check_devbox_dependencies(text, variant))
    problems.extend(check_x_g9s_config(text, variant))
    return problems


def first_difference(expected, actual):
    """`line N: expected ..., found ...` of the first differing line."""
    wanted = expected.split("\n") + [None]
    found = actual.split("\n") + [None]
    for number, (want, have) in enumerate(zip(wanted, found), 1):
        if want != have:
            return "line %d: expected %r, found %r" % (number, want, have)
    return ""


def variant_pair_problems(standalone, panel):
    """The two generated variants differ in the declared places only: the
    panel file is the standalone file without the standalone variant blocks
    (the devbox build, the two config binds) and with the devbox image line
    replaced by the declared image key. Everything else — ports, healthcheck,
    restart, limits, logging, entrypoints, environment — is byte for byte
    the same."""
    problems = []
    for name in sorted(SIBLING_CONTRACT):
        first, second = entrypoint_scalar(standalone, name), entrypoint_scalar(panel, name)
        if first is None or first != second:
            problems.append("%s entrypoint must be byte-identical in both variants "
                            "(the entrypoint is shared by the model)" % name)
    expected = "\n".join(body_lines(standalone)) + "\n"
    for service in ("sftpgo", "samba"):
        block = "\n".join(config_bind_block(service)) + "\n"
        if expected.count(block) != 1:
            problems.append("standalone file must carry exactly one config bind block "
                            "of %s, found %d" % (service, expected.count(block)))
        expected = expected.replace(block, "", 1)
    build = DEVBOX_IMAGE_LOCAL_LINE + "\n" + "\n".join(DEVBOX_BUILD_LINES) + "\n"
    if expected.count(build) != 1:
        problems.append("standalone file must carry exactly one devbox image + local "
                        "build block, found %d" % expected.count(build))
    expected = expected.replace(build, DEVBOX_IMAGE_KEY_LINE + "\n", 1)
    # The authorized-keys mapping: the single-key line becomes the two-key
    # join, and x-g9s-config gains the optional key right after the first.
    keys_line = KEYS_LINE_STANDALONE + "\n"
    if expected.count(keys_line) != 1:
        problems.append("standalone file must carry the single-key DEVBOX_RUNTIME_"
                        "AUTHORIZED_KEYS mapping exactly once, found %d"
                        % expected.count(keys_line))
    expected = expected.replace(keys_line, "\n".join(KEYS_ENV_BLOCK) + "\n", 1)
    first_key = "    DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox], visibility: invisible}\n"
    if expected.count(first_key) != 1:
        problems.append("standalone file must declare DEVBOX_AUTHORIZED_KEYS exactly "
                        "once, found %d" % expected.count(first_key))
    expected = expected.replace(first_key, first_key + "\n".join(KEYS_2_BLOCK) + "\n", 1)
    actual = "\n".join(body_lines(panel)) + "\n"
    if actual != expected:
        problems.append("the panel variant must be the standalone variant byte for byte "
                        "except in the declared places (devbox image and build, the "
                        "authorized-keys mapping, the optional second key, the two "
                        "config binds); first difference %s"
                        % first_difference(expected, actual))
    return problems


# ---------------------------------------------------------------------------
# render.py (canonical model -> variant).
# ---------------------------------------------------------------------------

def imported_modules(source):
    """Top-level module names imported by `source` (None marks a relative
    import, i.e. a local module). Returns (names, problems)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return None, ["render.py does not parse under Python %s: %s"
                      % (sys.version.split()[0], exc)]
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.append(None if node.level else node.module.split(".")[0])
    return names, []


def non_stdlib_modules(source):
    names, problems = imported_modules(source)
    if names is None:
        return problems
    stdlib_dir = sysconfig.get_paths()["stdlib"]
    known = getattr(sys, "stdlib_module_names", None)  # Python 3.10+
    for name in names:
        if name is None:
            problems.append("relative import: a local module is not stdlib")
        elif name in sys.builtin_module_names:
            continue
        elif known is not None and name in known:
            continue
        elif importlib.machinery.PathFinder.find_spec(name, [stdlib_dir]) is not None:
            continue
        problems.append("non-stdlib import: %s" % name)
    return problems


def check_render_py(text):
    problems = non_stdlib_modules(text)
    for opt in ('"--check"', '"--write"', '"--list"'):
        if opt not in text:
            problems.append("render.py must offer the %s action" % opt)
    if "class RenderError(Exception)" not in text:
        problems.append("render.py must define RenderError")
    # The raise-message templates, not docstring prose: each directive
    # error must stay a named RenderError.
    for kind, frag in (
            ("nested", "nested variant %r"),
            ("unknown", "unknown variant %r"),
            ("unclosed", "unclosed variant %r"),
            ("end-without-open", "#@ end without an open variant"),
            ("malformed", "malformed directive %r")):
        if frag not in text:
            problems.append("render.py must reject the %s directive error (%r)"
                            % (kind, frag))
    if text.count("raise RenderError(") < 5:
        problems.append("render.py must raise RenderError for every directive error")
    if '"standalone"' not in text or '"compose.yml"' not in text:
        problems.append("render.py VARIANTS must map standalone -> compose.yml")
    if '"panel"' not in text or '"compose.panel.yml"' not in text:
        problems.append("render.py VARIANTS must map panel -> compose.panel.yml")
    # The VPN variants (P3V): each table row, by its own materialized file.
    for variant, row in (("with-vpn", '"with-vpn": os.path.join(DEPLOY_DIR, "compose.vpn.yml"),'),
                         ("with-vpn-panel", '"with-vpn-panel": os.path.join(DEPLOY_DIR, "compose.vpn.panel.yml"),')):
        if row not in text:
            problems.append("render.py VARIANTS must map %s -> %s"
                            % (variant, VPN_VARIANT_FILES[variant].rsplit("/", 1)[1]))
    if not re.search(r"return\s+2\b", text):
        problems.append("render.py must exit 2 on a render error")
    if not re.search(r"return\s+1\s+if\s+failed\s+else\s+0", text):
        problems.append("render.py --check must exit 1 on drift")
    return problems


def check_materialized(names):
    """No second hand-maintained edition and no extra variant file: deploy/
    carries exactly the model and its four renders (the two no-VPN variants
    and the two VPN variants of P3V)."""
    compose_files = sorted(n for n in names if n.startswith("compose"))
    if compose_files != MATERIALIALIZED:
        return ["deploy/ must hold exactly compose.model.yml, compose.yml, "
                "compose.panel.yml, compose.vpn.yml and compose.vpn.panel.yml "
                "(the four renders of the one model), found %r"
                % compose_files]
    return []


# ---------------------------------------------------------------------------
# Example configurations.
# ---------------------------------------------------------------------------

SERVICE_ACCOUNT = "devbox"


def yaml_lists(stripped):
    """{section: entries} of the samba example: `auth:`/`share:` entries are
    dicts, `global:` entries are scalars. Returns None when malformed."""
    sections = {}
    section = None
    entry = None
    for line in stripped.splitlines():
        if not line.strip():
            continue
        body = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            section, entry = body.rstrip(":"), None
            sections.setdefault(section, [])
            continue
        if section is None:
            return None
        if indent == 2 and body.startswith("- "):
            body = body[2:].strip()
            if body[0] in "\"'":
                entry = body
            else:
                key, sep, value = body.partition(":")
                if not sep:
                    return None
                entry = {key.strip(): value.strip()}
            sections[section].append(entry)
        elif isinstance(entry, dict) and indent == 4:
            key, sep, value = body.partition(":")
            if not sep:
                return None
            entry[key.strip()] = value.strip()
        else:
            return None
    return sections


def check_samba_example(text):
    """The example must be a config the image starts and the preflight
    accepts: service account 1000/1000, placeholder passwords, safe share
    posture, and a resolvable force group (every auth entry names the
    Linux group the image creates for it)."""
    stripped = strip_comments(text)
    problems = []
    for line in stripped.splitlines():
        if "$" in line:
            problems.append("samba example carries '$' (the image runs every YAML "
                            "string through envsubst): %r" % line.strip())
    sections = yaml_lists(stripped)
    if sections is None:
        return problems + ["samba example is not the expected auth/global/share layout"]
    auth = sections.get("auth", [])
    accounts = [e for e in auth if isinstance(e, dict) and e.get("user") == SERVICE_ACCOUNT]
    if len(accounts) != 1:
        problems.append("samba example must carry exactly one auth entry for the "
                        "service account %r" % SERVICE_ACCOUNT)
    elif accounts[0].get("uid") != "1000" or accounts[0].get("gid") != "1000":
        problems.append("service account uid/gid must be 1000/1000, found %r"
                        % (accounts[0],))
    for entry in auth:
        password = unquote(entry.get("password", "")) if isinstance(entry, dict) else None
        if not isinstance(password, str) or "REPLACE" not in password:
            problems.append("every samba auth entry must carry a placeholder password, "
                            "found %r" % (entry,))
    # `group` is the name the image gives the Linux group it creates for the
    # entry (addgroup -g <gid> -S <group>). A missing field reads as the
    # string "null", which no force group resolves to; the preflight needs
    # exactly one entry providing the force group.
    groups = []
    for entry in auth:
        group = unquote(entry.get("group", "")) if isinstance(entry, dict) else None
        if not isinstance(group, str) or not group.strip() or group.strip().lower() in ("null", "~"):
            problems.append("every samba auth entry must carry a non-empty group (the "
                            "image names the Linux group after it), found %r" % (entry,))
        else:
            groups.append(group.strip())
    glob = [unquote(e) for e in sections.get("global", []) if isinstance(e, str)]
    for setting in ("force user = %s" % SERVICE_ACCOUNT,
                    "force group = %s" % SERVICE_ACCOUNT,
                    "fruit:nfs_aces = no"):
        if glob.count(setting) != 1:
            problems.append("samba example global must carry exactly one %r" % setting)
    force_groups = [g.partition("=")[2].strip() for g in glob
                    if re.match(r"force group\s*=", g)]
    if len(force_groups) != 1:
        problems.append("samba example global must carry exactly one 'force group = ...' line")
    elif groups.count(force_groups[0]) != 1:
        problems.append("samba example global force group %r must name the group of "
                        "exactly one auth entry, found %d"
                        % (force_groups[0], groups.count(force_groups[0])))
    shares = sections.get("share", [])
    # Exactly one share: the image serves every share of the list, so a
    # second one would be a second export (the ONE contract of the entrypoint
    # and of the preflight).
    if len(shares) != 1:
        problems.append("samba example must define exactly one share, found %d"
                        % len(shares))
    for share in shares:
        if not isinstance(share, dict):
            problems.append("malformed share entry: %r" % (share,))
            continue
        if unquote(share.get("name", "")) != SERVICE_ACCOUNT:
            problems.append("the single samba share must be named %r, found %r"
                            % (SERVICE_ACCOUNT, share.get("name")))
        if unquote(share.get("path", "")) != "/export":
            problems.append("every samba share must export /export, found %r" % share.get("path"))
        if unquote(share.get("guestok", "")).lower() != "no":
            problems.append("every samba share must set guestok \"no\", found %r" % share.get("guestok"))
        valid = unquote(share.get("validusers", "")).split()
        if not valid:
            problems.append("every samba share must name a non-empty validusers")
        if SERVICE_ACCOUNT in valid:
            problems.append("the service account %r must stay out of validusers" % SERVICE_ACCOUNT)
    return problems


# The example is closed to a safe set (security review, fix round 3): the
# exact minimal WebDAV grant list of a user on /, and the exact allow-list —
# the loopback health entry plus ONE private example subnet entry. An allow
# list is enabled in the compose model, so a wrong entry admits a source.
MINIMAL_GRANTS = frozenset(("list", "download", "upload", "overwrite", "delete",
                            "rename", "create_dirs"))
IP_LIST_KEYS = frozenset(("ipornet", "type", "mode", "protocols"))
IP_LIST_ENTRY = {"type": 1, "mode": 1, "protocols": 0}
RFC1918 = tuple(ipaddress.ip_network(block) for block in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def iter_dicts(obj):
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            for item in iter_dicts(value):
                yield item
    elif isinstance(obj, list):
        for value in obj:
            for item in iter_dicts(value):
                yield item


def example_subnet_problems(value):
    """Why `value` is not a usable example subnet of the allow-list: an
    IPv4 CIDR network inside an RFC 1918 private block — never the whole
    address space (a /0 admits every source), never the loopback."""
    if not isinstance(value, str):
        return ["an IPv4 CIDR network"]
    try:
        network = ipaddress.ip_network(value, strict=True)
        inside = any(network.subnet_of(block) for block in RFC1918)
    except (ValueError, TypeError) as exc:
        return ["an IPv4 CIDR network: %s" % exc]
    reasons = []
    if network.prefixlen == 0:
        reasons.append("not the whole address space (a /0 entry admits every source)")
    if not inside:
        reasons.append("a private (RFC 1918) network")
    if network.is_loopback:
        reasons.append("not the loopback network")
    return reasons


def check_bootstrap(text):
    try:
        data = json.loads(text)
    except ValueError as exc:
        return ["bootstrap example is not valid JSON: %s" % exc]
    problems = []
    if not isinstance(data, dict):
        return ["bootstrap example must be a JSON object"]
    if data.get("version") != 17:
        problems.append("bootstrap dump version must be 17 (SFTPGo v2.7 DumpVersion), found %r"
                        % (data.get("version"),))
    for section in ("admins", "users"):
        if not isinstance(data.get(section), list) or not data[section]:
            problems.append("bootstrap example must carry a non-empty %s list" % section)
    for holder in iter_dicts(data):
        if "password" in holder and not (
                isinstance(holder["password"], str) and "REPLACE" in holder["password"]):
            problems.append("bootstrap passwords must be placeholders, found %r in %r"
                            % (holder["password"], holder.get("username")))
    minimal = ", ".join(sorted(MINIMAL_GRANTS))
    for user in data.get("users") or []:
        if not isinstance(user, dict):
            problems.append("malformed user entry: %r" % (user,))
            continue
        if user.get("home_dir") != "/export":
            problems.append("bootstrap user %r must live under /export, found %r"
                            % (user.get("username"), user.get("home_dir")))
        grants = user.get("permissions")
        if not isinstance(grants, dict) or sorted(grants) != ["/"]:
            problems.append("bootstrap user %r must grant permissions on / only, found %r"
                            % (user.get("username"),
                               sorted(grants) if isinstance(grants, dict) else grants))
            continue
        names = grants["/"]
        if not isinstance(names, list) \
                or sorted(str(name) for name in names) != sorted(MINIMAL_GRANTS):
            problems.append("bootstrap user %r must hold exactly the minimal grants on / "
                            "(%s), found %r"
                            % (user.get("username"), minimal, names))
    ip_lists = data.get("ip_lists")
    if not isinstance(ip_lists, list) or len(ip_lists) != 2:
        problems.append("bootstrap ip_lists must hold exactly two entries: the "
                        "127.0.0.1/32 loopback health entry and one private example "
                        "subnet entry, found %r" % (ip_lists,))
    else:
        for entry in ip_lists:
            if not isinstance(entry, dict) or sorted(entry) != sorted(IP_LIST_KEYS):
                problems.append("every bootstrap ip_lists entry must carry exactly "
                                "ipornet/type/mode/protocols, found %r" % (entry,))
                continue
            if dict((key, entry[key]) for key in IP_LIST_ENTRY) != IP_LIST_ENTRY:
                problems.append("every bootstrap ip_lists entry must be allow-list/allow "
                                "for every protocol (type 1, mode 1, protocols 0), "
                                "found %r" % (entry,))
        first, second = ip_lists
        if isinstance(first, dict) and first.get("ipornet") != "127.0.0.1/32":
            problems.append("the first bootstrap ip_lists entry must be the "
                            "127.0.0.1/32 loopback health entry, found %r"
                            % (first.get("ipornet"),))
        if isinstance(second, dict):
            reasons = example_subnet_problems(second.get("ipornet"))
            if reasons:
                problems.append("the second bootstrap ip_lists entry must be one "
                                "private example subnet in CIDR form (%s), found %r"
                                % ("; ".join(reasons), second.get("ipornet")))
    return problems


# ---------------------------------------------------------------------------
# scripts/host-prep.sh — P3 layer (the P1 contract stays pinned in test_p1).
# ---------------------------------------------------------------------------

# path under the host root -> (owner uid, owner gid, mode) as written in the
# script's own arguments (uid/gid of the unprivileged dev identity, or 0).
DERIVED_DIRS = {
    "services/sftpgo": ('"$UID_ARG"', '"$GID_ARG"', "750"),
    "services/sftpgo/config": ('"$UID_ARG"', '"$GID_ARG"', "750"),
    "services/sftpgo/state": ('"$UID_ARG"', '"$GID_ARG"', "700"),
    "services/samba": ("0", "0", "700"),
    "services/samba/config": ("0", "0", "700"),
    "services/samba/state": ("0", "0", "700"),
}
READY_FILES = {
    "services/samba/config/samba.yml": ("0", "0", "600"),
    "services/sftpgo/config/bootstrap.json": ('"$UID_ARG"', '"$GID_ARG"', "640"),
}

OWNER_MODE_CALL = (r'(?m)^[ \t]*%s "(\$ROOT/[^"]+)"[ \t]+("[^"]+"|[^"\s]+)[ \t]+'
                   r'("[^"]+"|[^"\s]+)[ \t]+([0-9]+)(?:[ \t]+"[^"]*")?[ \t]*$')


def owner_mode_calls(code, func):
    """{path under $ROOT: (uid, gid, mode)} of the `func "$ROOT/..." ...` calls."""
    calls = {}
    for match in re.finditer(OWNER_MODE_CALL % func, code):
        calls[match.group(1)[len("$ROOT/"):]] = (match.group(2), match.group(3), match.group(4))
    return calls


def check_hostprep_p3(text):
    problems = []
    code = strip_comments(text)
    # --- six derived directories with their final owners/modes, on both the
    # strict pre-mutation path and the idempotent create/verify path ------
    for func in ("ensure_derived_dir", "check_existing_derived_dir"):
        calls = owner_mode_calls(code, func)
        if calls != DERIVED_DIRS:
            problems.append("%s calls != the six derived directories with "
                            "owners/modes: %r" % (func, calls))
    for func in ("report_ready_file", "validate_ready_file"):
        calls = owner_mode_calls(code, func)
        if calls != READY_FILES:
            problems.append("%s calls != the two readiness files with "
                            "owners/modes: %r" % (func, calls))
    # --- gating by the identity marker -------------------------------------
    top_roots = re.findall(r'(?m)^ensure_dir "(\$ROOT[^"]*)"', code)
    if sorted(top_roots) != sorted(["$ROOT", "$ROOT/home", "$ROOT/workspaces",
                                    "$ROOT/system", "$ROOT/services"]):
        problems.append("the five top roots must be prepared by ensure_dir, found %r"
                        % (top_roots,))
    no_marker = code.find('if [ "$HAVE_MARKER" -eq 0 ]; then')
    first_derived = first_position(code, 'ensure_derived_dir "$ROOT/')
    last_top_root = max([first_position(code, 'ensure_dir "%s"' % r) for r in top_roots]
                        or [len(code) + 1])
    if no_marker == -1:
        problems.append("host-prep must gate P3 preparation on the identity marker")
    else:
        branch_end = code.find("\nfi\n", no_marker)
        branch = code[no_marker:branch_end if branch_end != -1 else no_marker]
        if "exit 0" not in branch:
            problems.append("without a marker host-prep must stop after the top roots "
                            "(P3 readiness is deferred to the second run)")
        if not no_marker < first_derived:
            problems.append("derived directories may only be created AFTER the "
                            "no-marker early exit")
        if not last_top_root < no_marker:
            problems.append("the top roots must be prepared before the no-marker early exit")
    if not (first_position(code, 'check_existing_derived_dir "$ROOT/services/sftpgo"')
            < first_position(code, 'ensure_dir "$ROOT"')):
        problems.append("every P3 refusal (unknown entries, damaged derived directories, "
                        "damaged config files) must be checked BEFORE the first mutation")
    # --- refusals: damage is named, never auto-corrected -------------------
    for frag in ("! -name sftpgo ! -name samba", "! -name config ! -name state"):
        if frag not in code:
            problems.append("host-prep P3 refusal missing: %r" % frag)
    # Refusal wording counts only where it ends the run: on a `die "..."` line
    # (the same words in a log line would be a silently tolerated damage).
    code_lines = code.splitlines()
    for frag in ("derived directory '$dir' is a symlink",
                 "refusing without automatic correction",
                 "unknown state: an entry other than sftpgo/samba exists under",
                 "unknown state: an entry other than config/state exists under"):
        if not any(frag in line and ('|| die "' in line or line.lstrip().startswith('die "'))
                   for line in code_lines):
            problems.append("host-prep P3 refusal missing (a die carrying it): %r" % frag)
    # --- NOT READY is a nonzero outcome, after directory preparation -------
    for frag in ('log "NOT READY: missing $file ($label)"', "READY=0",
                 'err "P3 NOT READY:'):
        if frag not in code:
            problems.append("host-prep must report a missing config file NOT READY: %r" % frag)
    ready_exit = re.search(r'if \[ "\$READY" -ne 1 \]; then\n(?:[^\n]*\n)*?[ \t]*exit ([0-9]+)',
                           code)
    if not ready_exit or ready_exit.group(1) != "1":
        problems.append("NOT READY must exit 1 (file services must not be started)")
    # --- writability / isolation proven as the numeric dev identity --------
    for frag in (
        "command -v setpriv > /dev/null 2>&1 || die",
        'setpriv --reuid="$UID_ARG" --regid="$GID_ARG" --clear-groups test -w "$ROOT/home"',
        'setpriv --reuid="$UID_ARG" --regid="$GID_ARG" --clear-groups test -w "$ROOT/workspaces"',
        'setpriv --reuid="$UID_ARG" --regid="$GID_ARG" --clear-groups test -w .',
        'test -x "$ROOT/services"',
        'die "isolation probe failed',
    ):
        if frag not in code:
            problems.append("host-prep setpriv probe missing: %r" % frag)
    # --- never recursive, never delete (same token scan as the P1 pins) ---
    problems.extend(scan_recursive_delete_flags(code, {
        "chown": ("R", {"--recursive"}),
        "chmod": ("R", {"--recursive"}),
        "rm": ("rf", {"--recursive"}),
    }))
    if re.search(r"(^|[\s;|&])rm\s", code):
        problems.append("host-prep must not run rm at all (no deletes)")
    # --- config values are never read --------------------------------------
    for line in code.splitlines():
        if "samba.yml" not in line and "bootstrap.json" not in line:
            continue
        if re.search(r"(^|[\s;|&(])(cat|grep|sed|awk|yq|jq|head|tail|wc|source|read|vi|less)\s",
                     line) or " <" in line or line.lstrip().startswith("<"):
            problems.append("host-prep must never read config values, offending line: %s"
                            % line.strip())
    problems.extend(check_hostprep_fix3(code))
    return problems


# `name() { case "$1" in ''|*[!0-9]*) return 1 ;; 0|[1-9]*) return 0 ;; *) return 1 ;; esac; }`
CANONICAL_DECIMAL_FN = (
    r'%s\(\) \{[^\n]*\n'
    r'  case "\$1" in\n'
    r"    ''\|\*\[!0-9\]\*\) return 1 ;;\n"
    r'    0\|\[1-9\]\*\) return 0 ;;\n'
    r'    \*\) return 1 ;;\n'
    r'  esac\n'
    r'\}'
)
DIRNAME_GUARD = ' || die "dirname failed while walking \'$PATH_ARG\' for symlinks; refusing"'


def check_hostprep_fix3(code):
    """Fix round 3 contracts of host-prep (comment-stripped code): --uid/--gid
    and the marker ids must be canonical decimals (the marker stores the
    spelling verbatim and every later comparison is a string comparison, so
    "01000" is refused here with the form to write), the P1-inherited
    owner/mode readback of ensure_dir is fail-closed, and every step of the
    two symlink walks guards dirname (a missing or failing dirname left the
    walk looping forever)."""
    problems = []
    if re.search(CANONICAL_DECIMAL_FN % "canonical_decimal", code) is None:
        problems.append("host-prep must define canonical_decimal as "
                        "^(0|[1-9][0-9]*)$ (no leading zeros, no padding)")
    for frag in ('canonical_decimal "$UID_ARG" || die "--uid',
                 'canonical_decimal "$GID_ARG" || die "--gid',
                 'canonical_decimal "$m_uid" || die "marker',
                 'canonical_decimal "$m_gid" || die "marker'):
        if code.count(frag) != 1:
            problems.append("host-prep must refuse a non-canonical decimal exactly "
                            "once per id: %r (found %d)" % (frag, code.count(frag)))
    if code.count("is not a canonical decimal; write $(canonical_form_of") != 4:
        problems.append("every non-canonical-decimal refusal must name the form to "
                        "write (... is not a canonical decimal; write $(canonical_form_of ...))")
    ensure_stat = "actual=$(stat -c '%u %g %a' \"$dir\") || die \"cannot stat '$dir'; refusing\""
    if code.count(ensure_stat) != 1:
        problems.append("the ensure_dir owner/mode readback must be fail-closed "
                        "(stat ... || die): %r" % ensure_stat)
    walks = code.count("$(dirname ")
    if walks != 3 or code.count(DIRNAME_GUARD) != 3:
        problems.append("every dirname of the two symlink walks must be guarded "
                        "(a missing/failing dirname is a refusal, never an endless "
                        "loop): %d calls, %d guards" % (walks, code.count(DIRNAME_GUARD)))
    return problems


# ---------------------------------------------------------------------------
# scripts/p3-uid-preflight.sh — textual contracts.
#
# TEXTUAL pins by name: they prove the written commands and expressions, not
# what a run does with them. The run is PreflightBehavior (docker test
# double); the real tools are the manager's node run.
# ---------------------------------------------------------------------------

# A pinned-image yq invocation: the command array, optional leading flags,
# one single-quoted expression, the bind-mounted file, then the rest of the
# line (output and stderr handling).
YQ_CALL = re.compile(
    r'"\$\{[A-Za-z_]+\[@\]\}"[ \t]*(?:(--output-format=json[ \t]+e|-e)[ \t]+)?'
    r'\'([^\']*)\'[ \t]+(/cfg/samba\.yml|/bs/bootstrap\.json)([^)\n]*)',
    re.S)
# Any host-side jq invocation: flags, --arg pairs, one single-quoted filter,
# an optional file operand, then the stderr handling. Every jq call of the
# script must match (the coverage check below compares the counts).
JQ_CALL = re.compile(
    r'\bjq[ \t]+-([A-Za-z]+)\b((?:[ \t]+--arg[ \t]+[A-Za-z_]+[ \t]+"[^"]*")*)'
    r'[ \t]*\'([^\']*)\'[ \t]*("[^"]*")?[ \t]*(2>/dev/null)?',
    re.S)
RESULT_PREFIXES = ("NOT PROVEN — services: ", "FAIL — writer blocked: ",
                   "FAIL — writer block NOT PROVEN: ")
# What the Samba auth extraction may carry: the identity and nothing else.
IDENTITY_FIELDS = ("user", "uid", "gid", "group")
RAW_CAPTURE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*(_json|_out|_JSON|_OUT|_set))\b")
# A captured docker/compose answer: `name=$("${X_CMD[@]}" <subcommand> ...)`.
DOCKER_CAPTURE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_]*)=\$\("\$\{[A-Za-z_]+\[@\]\}"[ \t]+'
    r'((?:compose[ \t]+)?[a-z]+)')
# Captures that are plain values, not raw readbacks: container ids, the
# container start time and the numeric identity of a container. Every other
# captured answer must carry the raw-capture suffix (no log line prints it).
PLAIN_CAPTURES = ("ids", "configured_user", "started_at", "runtime_uid", "runtime_gid")
# Raw readbacks (mount lists, container log, full testparm dump): a plain
# name for one of them would take it out of the never-printed namespace.
RAW_READBACK = re.compile(r"\{\{json \.Mounts\}\}|\slogs\s|testparm -sv")


def quoted_mask(text):
    """Per-character mask: True where a character is a quote delimiter or
    stands inside quotes (same length as `text`). A backslash escapes the
    next character inside double quotes — shell, jq and yq agree — and
    escapes nothing inside single quotes. THE one quote scanner of this
    suite: command words, message prose and the string literals of an
    expression are all told apart by it."""
    mask = []
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is None and char in "\"'":
            quote = char
            mask.append(True)
        elif quote == char:
            quote = None
            mask.append(True)
        else:
            mask.append(quote is not None)
            if quote == '"' and char == "\\" and index + 1 < len(text):
                mask.append(True)
                index += 1
        index += 1
    return mask


def unquoted_skeleton(line):
    """The line with every quoted segment blanked out (same length): what is
    left is the command structure, without message prose."""
    return "".join(" " if quoted else char
                   for quoted, char in zip(quoted_mask(line), line))


def unquoted_word_lines(code, word):
    """Lines where `word` stands as a shell word OUTSIDE quotes (the same
    word inside a quoted message, e.g. "failed to stop ...", does not
    count). Comments are expected to be stripped already."""
    pattern = re.compile(r"(?<![\w-])%s(?![\w-])" % re.escape(word))
    found = []
    for line in code.splitlines():
        mask = quoted_mask(line)
        if any(not mask[match.start()] for match in pattern.finditer(line)):
            found.append(line)
    return found


def projection_fields(expr):
    """Field names of an `.auth | map({...})` projection, None without one.

    Accepts both spellings of a yq object projection — the `{user,uid,gid}`
    shorthand and `{"user": .user, ...}`. An aliased item (`"uid": .password`)
    is reported as the non-identity field it really extracts.
    """
    match = re.search(r"\.auth\s*\|\s*map\(\{([^}]*)\}\)", expr)
    if not match:
        return None
    fields = []
    for item in match.group(1).split(","):
        item = item.strip()
        if not item:
            continue
        key, sep, value = item.partition(":")
        key = key.strip().strip("\"'")
        if sep and value.strip() != "." + key:
            fields.append("<%s>" % item)
        else:
            fields.append(key)
    return fields


def without_select(expr):
    """The expression with every balanced `select(...)` group removed."""
    out, start = [], 0
    while True:
        open_at = expr.find("select(", start)
        if open_at == -1:
            out.append(expr[start:])
            return "".join(out)
        out.append(expr[start:open_at])
        depth, pos = 0, open_at + len("select")
        while pos < len(expr):
            if expr[pos] == "(":
                depth += 1
            elif expr[pos] == ")":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        start = pos + 1


def blank_strings(expr):
    """The expression with every string literal replaced by blanks (same
    length): no brace, comma or colon inside a string survives. Same quote
    scanner as unquoted_skeleton (quoted_mask)."""
    return unquoted_skeleton(expr)


def top_level_items(body):
    """Comma-separated items of an object constructor body, ignoring commas
    nested in parentheses/brackets (inside a value expression)."""
    items, depth, start = [], 0, 0
    for index, char in enumerate(body):
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif char == "," and depth == 0:
            items.append(body[start:index])
            start = index + 1
    items.append(body[start:])
    return items


def object_key_problems(expr):
    """Object-constructor items of a yq/jq expression whose key is not a
    quoted string: a bare `key: value` and the jq-style `{a,b}` shorthand
    alike. Evaluated on the blanked copy, where a quoted key leaves only
    blanks before its `:`; innermost constructors first, so nested ones are
    all visited. The image's yq lexer rejects both other forms, which turns
    the readback into a FAIL instead of counts."""
    skeleton = blank_strings(expr)
    found = []
    while True:
        constructors = list(re.finditer(r"\{([^{}]*)\}", skeleton))
        if not constructors:
            return found
        for match in constructors:
            for item in top_level_items(match.group(1)):
                if item.strip() and not item.lstrip().startswith(":"):
                    found.append(item.strip()[:40])
        skeleton = re.sub(r"\{[^{}]*\}", lambda m: " " * len(m.group(0)), skeleton)


def check_preflight(text):
    problems = []
    # The leading comment block must place the tool: the local variant.
    header = text.split("\nset -uo pipefail\n", 1)[0]
    for frag in PREFLIGHT_HEADER_PINS:
        if frag not in header:
            problems.append("the preflight header must state that it is the tool of "
                            "the local (standalone) variant and that the panel variant "
                            "holds its invariants in the container entrypoints "
                            "(missing %r)" % frag)
    code = strip_comments(text)
    lines = code.splitlines()
    # --- closed RESULT vocabulary and a matching exit code -----------------
    results = re.findall(r'"RESULT: ([^"]*)"', code)
    for value in results:
        if not (value in ("PASS", "FAIL")
                or any(value.startswith(prefix) for prefix in RESULT_PREFIXES)):
            problems.append("RESULT vocabulary is closed (PASS / FAIL / NOT PROVEN / "
                            "writer blocked); unknown value %r" % value)
    for frag in ("PASS", "FAIL") + RESULT_PREFIXES:
        if not any(value == frag or value.startswith(frag) for value in results):
            problems.append("preflight must be able to report RESULT: %s" % frag)
    for index, line in enumerate(lines):
        match = re.search(r'echo "RESULT: (PASS|FAIL|NOT PROVEN)', line)
        if not match:
            continue
        following = next((l.strip() for l in lines[index + 1:]
                          if re.match(r"\s*exit [0-9]+\s*$", l)), None)
        wanted = "exit 0" if match.group(1) == "PASS" else "exit 1"
        if following != wanted:
            problems.append("RESULT: %s must be followed by %s (never a silent green), "
                            "found %r" % (match.group(1), wanted, following))
    # --- phases and readbacks ----------------------------------------------
    if not re.search(r"pre-up\|post-start", code):
        problems.append("preflight usage must name both phases: pre-up|post-start")
    # Commands, not message prose: searched on the unquoted skeleton of
    # each line ("getent passwd failed for ..." in a message does not count).
    skeletons = [unquoted_skeleton(line) for line in lines]
    if not any(re.search(r"(?<![\w-])testparm[ \t]+-sv(?![\w-])", s) for s in skeletons):
        problems.append("the effective Samba readback must use testparm -sv")
    if any(re.search(r"(?<![\w-])testparm[ \t]+-s(?![\w])", s) for s in skeletons):
        problems.append("testparm -s hides values equal to the Samba default; use -sv")
    if not any(re.search(r"(?<![\w-])getent[ \t]+passwd(?![\w-])", s) for s in skeletons):
        problems.append("the effective numeric identity must be read with getent passwd")
    # --- writer block: through Compose stop, only on a real mismatch -------
    stop_lines = unquoted_word_lines(code, "stop")
    if len(stop_lines) != 1:
        problems.append("preflight must stop a mismatched writer in exactly one place, "
                        "found %d" % len(stop_lines))
    else:
        line = stop_lines[0]
        if not re.search(r'"\$\{[A-Za-z_]+\[@\]\}" stop "\$[A-Za-z_]+"', line):
            problems.append("a mismatched writer must be stopped through the Compose "
                            "command array, found %r" % line.strip())
        if re.search(r"DOCKER|(?<![\w-])docker(?![\w-])", line):
            problems.append("a mismatched writer must be stopped through Compose stop, "
                            "not raw docker: %r" % line.strip())
    # The stop must sit inside a `case " $LIST " in` guard whose list is the
    # mismatch list: NOT PROVEN alone never blocks a writer.
    guard = None
    if len(stop_lines) == 1:
        stop_index = lines.index(stop_lines[0])
        for previous in reversed(lines[max(stop_index - 8, 0):stop_index]):
            found = re.search(r'case " \$([A-Za-z_]+) " in', previous)
            if found:
                guard = found.group(1)
                break
    if guard != "MISMATCH_SERVICES":
        problems.append("the writer stop must be guarded by the MISMATCH list only "
                        "(NOT PROVEN alone never blocks a writer), found guard %r"
                        % (guard,))
    for frag in ("append_service BLOCK_FAILED_SERVICES", "writer block is NOT PROVEN"):
        if frag not in code:
            problems.append("a failed writer stop must stay visible: %r" % frag)
    # --- secret boundary (TEXTUAL pin: wording, not runtime proof) ---------
    for frag in (':/cfg:ro"', ':/bs:ro"'):
        if frag not in code:
            problems.append("the pinned-image yq readback must expose its file "
                            "read-only (%s)" % frag)
    calls = YQ_CALL.findall(code)
    files_named = len(re.findall(r"/cfg/samba\.yml|/bs/bootstrap\.json", code))
    if files_named != len(calls):
        problems.append("unrecognized yq invocation form (every yq expression over "
                        "either file must be checked for the secret boundary): "
                        "%d file mentions, %d recognized calls" % (files_named, len(calls)))
    projections = []
    for _form, expr, path, tail in calls:
        if not re.search(r"2>/dev/null\b|> ?/dev/null 2>&1", tail):
            problems.append("parser output must be suppressed (explicit non-secret "
                            "refusals instead): %r" % expr.strip()[:60])
        fields = projection_fields(expr)
        if fields is not None:
            projections.extend(fields)
        if re.search(r"\.password\b|\.password_file\b", without_select(expr)):
            problems.append("no yq expression may emit a password field (only counts "
                            "and identity): %r" % expr.strip()[:60])
        problems.extend(yq_form_problems(expr, path))
        for regex in test_regexes(expr):
            problems.extend(whitespace_problems("preflight yq line", regex))
        # yq syntax, pinned over every expression: the image's yq lexer
        # rejects a bare object key and the jq `{a,b}` shorthand, so either
        # form fails the readback instead of evaluating it.
        for item in object_key_problems(expr):
            problems.append("yq object keys must be quoted strings (a bare key and "
                            "the {a,b} shorthand do not lex in the image's yq): %r" % item)
    if not projections:
        problems.append("the Samba auth extraction must project identity fields only")
    for field in sorted(set(projections)):
        if field not in IDENTITY_FIELDS:
            problems.append("the Samba auth extraction projects the non-identity field %r"
                            % field)
    if len(re.findall(r"\bjq[ \t]+-", code)) != len(JQ_CALL.findall(code)):
        problems.append("unrecognized jq invocation form (every jq filter must be "
                        "checked for the secret boundary): %d calls, %d recognized"
                        % (len(re.findall(r"\bjq[ \t]+-", code)), len(JQ_CALL.findall(code))))
    for flags, _args, expr, operand, stderr in JQ_CALL.findall(code):
        # A null-input call (jq -n ...) builds the internal whitelist out of
        # constants; every filter that reads captured or file data keeps its
        # stderr suppressed in favour of the explicit non-secret refusals.
        if "n" not in flags and stderr != "2>/dev/null":
            problems.append("jq stderr must be suppressed: %r" % expr.strip()[:60])
        if re.search(r"\.password\b|\.password_file\b", expr):
            problems.append("no jq filter may read a password field: %r" % expr.strip()[:60])
        if operand:
            problems.extend(bootstrap_jq_problems(expr, operand))
        # Same rule for the host-side jq filters: no bare key, no shorthand.
        for item in object_key_problems(expr):
            problems.append("jq object keys must be quoted strings (no {a,b} "
                            "shorthand): %r" % item)
    # Captured docker/compose answers: a raw readback (mount list, container
    # log, testparm dump) lives under a raw-capture name that no log line may
    # print; only plain values (ids, start time, numeric identity) may not.
    for var, _subcommand in DOCKER_CAPTURE.findall(code):
        if var not in PLAIN_CAPTURES and RAW_CAPTURE.fullmatch("$" + var) is None:
            problems.append("a captured docker answer must carry the raw-capture "
                            "suffix (_json/_out; never printed): %r" % var)
    for line in lines:
        if RAW_READBACK.search(line):
            for var, _subcommand in DOCKER_CAPTURE.findall(line):
                if var in PLAIN_CAPTURES:
                    problems.append("a raw readback (mount list, container log, "
                                    "testparm dump) must not be captured under a "
                                    "plain name: %r" % var)
        if re.match(r"\s*(log|warn|err|echo)\b", line) and RAW_CAPTURE.search(line):
            problems.append("a raw readback capture must never be printed, offending "
                            "line: %s" % line.strip())
        if "ENV_FILE" in line and (
                re.search(r"(^|[\s;|&(])(cat|grep|sed|awk|jq|yq|head|tail|wc|source|read|vi|less)\s",
                          line) or " <" in line):
            problems.append("the env file is passed to Compose and never opened, "
                            "offending line: %s" % line.strip())
    problems.extend(check_preflight_fix3(code))
    return problems


WARN_AUDIT_COUNT = r"\s*:\s*\(\[.+?\|\s*length\s*\)"
WARN_AUDIT_FORM = re.compile(r"^\{" + WARN_AUDIT_COUNT + r"," + WARN_AUDIT_COUNT + r","
                             + WARN_AUDIT_COUNT + r"\s*\}$", re.S)
WARN_AUDIT_KEYS = ("guestok_not_no", "empty_validusers", "empty_password")
# yq expressions the preflight shares verbatim with the evidence, and the
# entrypoint forms that are not in the evidence (the identity projection, the
# raw global list, the one share name).
SAMBAYQL_FORMS = tuple(EXPRESSIONS[name] for name in
                       ("STRUCT", "ONE", "PATHOPT", "GOVR", "SOVR", "GRAW", "ORAW"))


def yq_form_problems(expr, path):
    """The secret boundary of one pinned-image yq expression, form by form
    (TEXTUAL). From samba.yml only the identity fields, parameter-NAME lists,
    counts and the single share name leave the file; from the bootstrap only
    the verified predicate and three counts."""
    shown = expr.strip()[:70]
    if path == "/bs/bootstrap.json":
        if expr not in (EXPRESSIONS["BV"], EXPRESSIONS["BC"]):
            return ["a bootstrap yq expression is outside the non-secret forms (the "
                    "verified predicate and the three counts only): %r" % shown]
        return []
    if expr in SAMBAYQL_FORMS or expr in (".global", ".share[0].name"):
        return []
    if projection_fields(expr) is not None:
        return []  # the projected field names are checked by the caller
    if WARN_AUDIT_FORM.fullmatch(without_select(blank_strings(expr))) \
            and tuple(re.findall(r'"([a-z_]+)": \(', expr)) == WARN_AUDIT_KEYS:
        return []
    return ["a samba yq expression is outside the non-secret forms (identity "
            "fields, parameter-name lists, counts, the single share name): %r" % shown]


# The host-side semantic check of the SFTPGo bootstrap (fix round 4): the ONLY
# jq filter allowed to open the file itself. It emits static category codes and
# numeric array indexes; usernames, passwords, addresses and every other value
# of the file stay out of both output streams.
BOOTSTRAP_FILE_OPERAND = '"$bootstrap_file"'
BOOTSTRAP_JQ_PINS = (
    '["admins", "users", "ip_lists", "version"]',
    'if $user.home_dir != "/export" then "home-dir:\\($index)"',
    '"virtual-folders:\\($index)"',
    '"filesystem:\\($index)"',
    '["create_symlinks", "chmod", "chown", "*"]',
    '"forbidden-permission:\\($index)"',
    'if $user.groups == null or $user.groups == []',
    'if type != "string" then "ip-type"',
    'elif $parts[1] == "0" then "wildcard"',
    '(.value.ipornet | ip_violation) + ":\\($index)"',
    'if length == 0 then "OK" else .[] end',
)
BOOTSTRAP_JQ_MESSAGES = (
    "unsupported top-level sections; only admins, users, ip_lists and version are allowed",
    "must have home_dir exactly /export",
    "declares virtual_folders; only absent, null or an empty array is allowed",
    "declares a filesystem override; only absent or null is allowed",
    "permissions must be an object with the single key / and a list of string rights",
    "permissions contain a forbidden or non-string right (create_symlinks, chmod, chown and * are forbidden)",
    "declares group mappings; only absent, null or an empty array is allowed",
    "must provide ipornet as a string",
    "must provide a valid IP address or CIDR prefix",
    "uses a forbidden wildcard allowlist network (prefix length zero)",
)


def bootstrap_jq_problems(expr, operand):
    """The only host-side jq filter that may open the bootstrap file, and its
    secret boundary: static violation categories and array indexes only."""
    problems = []
    if operand != BOOTSTRAP_FILE_OPERAND:
        return ["a jq filter may open no file operand other than the SFTPGo "
                "bootstrap: %r" % operand]
    for pin in BOOTSTRAP_JQ_PINS:
        if pin not in expr:
            problems.append("the bootstrap semantic filter must carry %r" % pin)
    for match in re.finditer(r"\\\(([^)]*)\)", expr):
        if match.group(1) not in ("$index", ".key"):
            problems.append("the bootstrap semantic filter may interpolate only an "
                            "array index, found \\(%s)" % match.group(1))
    for forbidden in ("capture(", ".username"):
        if forbidden in expr:
            problems.append("the bootstrap semantic filter must not extract values "
                            "(%s)" % forbidden)
    return problems


# Every input of checked_id: (marker, rendered user, source auth, source force
# group, effective user/group, container user, runtime id).
# The targets the preflight used before both configs moved to /etc/g9s/files.
RETIRED_CONFIG_TARGETS = ("/etc/devbox-samba", "/etc/devbox-sftpgo")
# What the leading comment block of the preflight must state: it is the tool
# of the local (standalone) variant; in the panel variant the invariants are
# held by the entrypoints of the containers.
PREFLIGHT_HEADER_PINS = (
    "the tool of the LOCAL install",
    "(the `standalone`",
    "deploy/compose.yml",
    "deploy/compose.panel.yml",
    "declares no config binds",
    "this script does not apply to",
    "invariants are held by the entrypoints of the containers",
)

# Every input of checked_id: (marker, rendered user, source auth, source force
# group, effective user/group, container user, runtime id).
CHECKED_ID_INPUTS = (
    "Samba auth uid for", "Samba auth gid for", "Samba force-group source gid for",
    "rendered SFTPGo user uid", "rendered SFTPGo user gid",
    "effective Samba force user '$effective_force_user' uid",
    "effective Samba force user '$effective_force_user' primary gid",
    "effective Samba force group",
    "SFTPGo container .Config.User uid", "SFTPGo container .Config.User gid",
    "SFTPGo runtime uid", "SFTPGo runtime gid",
)


def check_preflight_fix3(code):
    """Fix round 3 contracts of the UID preflight (comment-stripped code).

    Canonical decimal ids (a form failure is a FAIL, never a writer block);
    the rendered Compose as the ONLY source of the host root and of every
    bind; the ACTUAL container mounts compared with it post-start; forbidden
    operator overrides through the verified yq expressions byte for byte and
    in their required output form; the required effective Samba values; the
    effective share composition; bootstrap validation and its load signal;
    the Compose project flag, the force-group lookup by the auth `group`
    field and the exact phase names.
    """
    problems = []

    def need(frag, why, count=1):
        if code.count(frag) != count:
            problems.append("%s: %r (found %d, expected exactly %d)"
                            % (why, frag.strip()[:100], code.count(frag), count))

    # --- canonical decimal ids ---------------------------------------------
    if re.search(CANONICAL_DECIMAL_FN % "is_canonical_decimal", code) is None:
        problems.append("preflight must define is_canonical_decimal as "
                        "^(0|[1-9][0-9]*)$ (no leading zeros, no padding)")
    need('is_canonical_decimal "$2" && return 0',
         "checked_id must refuse a non-canonical decimal")
    need('record_fail "FAIL: $(form_message "$1" "$2")"',
         "a form failure is a recorded FAIL, never a writer block")
    need("is not a canonical decimal; write %s",
         "the form refusal must name the canonical form to write")
    need('is_canonical_decimal "$MARKER_UID" || fail_now',
         "the marker uid must be a canonical decimal")
    need('is_canonical_decimal "$MARKER_GID" || fail_now',
         "the marker gid must be a canonical decimal")
    for what in CHECKED_ID_INPUTS:
        need('checked_id "%s' % what, "this id input must go through checked_id: %s" % what)
    # --- the host root comes from the rendered Compose file ----------------
    for pin in (
        ("[ (.services.devbox.volumes // [])[]",
         "the host root is read from the rendered Compose devbox bind"),
        ('(.target | strings) == "/var/lib/devbox")) ]',
         "the devbox bind is selected by its container target"),
        ('error("rendered-devbox-root-count")',
         "exactly one devbox bind with target /var/lib/devbox is required"),
        ('case "$RENDERED_ROOT" in /*) ;; *) fail_now',
         "the rendered root must be absolute"),
        ('[ "$RENDERED_ROOT" != / ] || fail_now',
         "a rendered root of / is refused"),
        ("MARKER=$RENDERED_ROOT/system/identity",
         "the identity marker is read below the RENDERED root (never below a "
         "CLI/env path of its own)"),
        ('[ "$SAMBA_CONFIG_SOURCE" = "$RENDERED_ROOT/services/samba/config" ] || fail_now',
         "the Samba source config is the rendered one"),
        ("outside the rendered root",
         "every sibling bind source must lie below the rendered root"),
        ("inspect --format '{{json .Mounts}}' \"$1\"",
         "the ACTUAL container mounts are read with docker inspect"),
        ('check_service_mounts "$service"\n',
         "post-start compares the writer mounts with the exact whitelist", 2),
        # Both config binds share the target /etc/g9s/files: the detail
        # diagnostics must tell them apart by the service name.
        ('if ! SAMBA_CONFIG_SOURCE=$(rendered_bind_source samba /etc/g9s/files); then',
         "the Samba config bind is located by the panel path /etc/g9s/files"),
        ('if ! SFTPGO_CONFIG_SOURCE=$(rendered_bind_source sftpgo /etc/g9s/files); then',
         "the SFTPGo config bind is located by the panel path /etc/g9s/files"),
        ('fail_now "rendered Compose samba must carry exactly one bind mount with target /etc/g9s/files"',
         "a missing Samba config bind at /etc/g9s/files is a named refusal"),
        ('fail_now "rendered Compose sftpgo must carry exactly one bind mount with target /etc/g9s/files"',
         "a missing SFTPGo config bind at /etc/g9s/files is a named refusal"),
        ('first_target=/etc/g9s/files\n      targets="/etc/g9s/files /data /export/home /export/workspaces"',
         "the exact samba mount whitelist covers config, state and both exports"),
        ('first_target=/etc/g9s/files\n      targets="/etc/g9s/files /var/lib/sftpgo /export/home /export/workspaces"',
         "the exact sftpgo mount whitelist covers config, state and both exports"),
        ('samba:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/samba/config; expected_mode=ro',
         "the samba detail diagnostic names the Samba config source and ro"),
        ('sftpgo:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/sftpgo/config; expected_mode=ro',
         "the sftpgo detail diagnostic names the SFTPGo config source and ro"),
        ("\ncheck_devbox_mount\n",
         "post-start compares the devbox root mount too"),
        ("(two different roots). devbox is not stopped and no writer is blocked for this alone",
         "a devbox root drift is a FAIL that blocks no writer"),
    ):
        need(*pin)
    # --- forbidden overrides: the verified expressions, byte for byte -------
    for array, flags, name, path in PREFLIGHT_YQ_CALLS:
        expr = EXPRESSIONS[name]
        call = '"${%s[@]}" %s\'%s\' %s' % (array, flags, expr, path)
        need(call, "the %s yq call must pass the verified expression byte for "
                   "byte, in the %s form" % (name, flags.strip() or array))
        if code.count("'%s'" % expr) != 1:
            problems.append("the verified %s expression must appear exactly once "
                            "in the preflight (found %d)" % (name, code.count("'%s'" % expr)))
    # The host-side jq mirror uses the SAME whitespace normalization in both
    # filters: every run collapsed with gsub (sub replaces the first run only).
    if code.count('ascii_downcase | gsub("[[:space:]]+"; " ")') != 2:
        problems.append("the host-side parameter-name mirror must collapse EVERY "
                        "whitespace run in both of its jq filters (gsub, not sub): "
                        "found %d" % code.count('ascii_downcase | gsub("[[:space:]]+"; " ")'))
    # --- required effective Samba values ------------------------------------
    calls = re.findall(r'(?m)^  require_samba_testparm "([^"]+)" "([^"]+)"$', code)
    if tuple(calls) != REQUIRED_EFFECTIVE:
        problems.append("the required effective Samba values must be exactly %r, found %r"
                        % (REQUIRED_EFFECTIVE, calls))
    need('0) [ "$TESTPARM_VALUE" = "$required" ] || mark_mismatch samba',
         "a required effective value is ENFORCED: another value is a mismatch "
         "that blocks Samba")
    # --- effective share composition ---------------------------------------
    for pin in (
        ("\n  check_effective_share\n",
         "post-start verifies the effective share composition"),
        ('case "$name" in global|printers|print\\$) in_share=0; continue ;; esac',
         "the image's print-service sections are not shares"),
        ('if [ "$EFFECTIVE_SHARE_COUNT" -ne 1 ]; then',
         "exactly one effective share section is required"),
        ('if [ "$EFFECTIVE_SHARE_PATH" = /export ]; then path_ok=1',
         "the effective share must be rooted at /export"),
        ('elif [ "$EFFECTIVE_SHARE_NAME" = "$SOURCE_SHARE_NAME" ]; then',
         "the effective share name must be the source config's"),
        ('conflict) mark_mismatch "$service" "effective share',
         "a CONFIRMED conflict of the effective share path is a mismatch that "
         "blocks Samba (no longer NOT PROVEN)"),
        ("SOURCE_SHARE_NAME=$(printf '%s\\n' \"$share_name_json\"",
         "the source share name is read with the pinned-image yq"),
    ):
        need(*pin)
    # --- bootstrap validation and the load signal ---------------------------
    for pin in (
        ('-v "$config_dir:/bs:ro"',
         "the bootstrap is exposed to the pinned-image yq read-only"),
        ('[ "$admins" -ge 1 ] || record_fail "FAIL: SFTPGo bootstrap must declare at least one admin',
         "at least one admin is required"),
        ('[ "$ip_lists" -ge 1 ] || record_fail "FAIL: SFTPGo bootstrap must declare at least one ip_lists entry',
         "at least one allow-list entry is required (an empty list denies every source)"),
        ('*"unable to load initial data"*)\n      mark_mismatch "$service" "SFTPGo bootstrap not loaded',
         "the bootstrap failure line of the container log blocks sftpgo"),
        ('*"data loaded from file"*)\n      log "SFTPGo bootstrap load confirmed',
         "a positive load signal is logged, nothing more"),
        ('mark_not_proven "$service" "the SFTPGo container log since its start carries neither',
         "without a load signal nothing proves the load: NOT PROVEN, never PASS"),
        ('--no-log-prefix --since "$started_at" sftpgo',
         "only the log since THIS container start decides"),
        ("inspect --format '{{.State.StartedAt}}' \"$CONTAINER_ID\"",
         "the container start time is read back"),
    ):
        need(*pin)
    # --- Compose project flag, force-group lookup, exact phase names --------
    need('COMPOSE_CMD=("${DOCKER_CMD[@]}" compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE")\n'
         'if [ -n "$PROJECT" ]; then COMPOSE_CMD+=(-p "$PROJECT"); fi',
         "the Compose project name is passed as -p (there is no --project flag)")
    need('jq -er --arg group "$force_group" \'\n      [.[] | select(.group == $group)] | length\'',
         "the force group resolves against the auth GROUP field")
    need('jq -er --arg group "$force_group" \'\n      [.[] | select(.group == $group)][0].gid',
         "the force-group gid is read from the entry that declares that group")
    need('[ "$group_gid" = "$MARKER_GID" ] || record_fail "MISMATCH: Samba source force group',
         "the source force-group gid is compared with the marker")
    need('[ "$PHASE" = pre-up ] || [ "$PHASE" = post-start ] || usage',
         "the phase argument is compared exactly (nocasematch must not accept PRE-Up)")
    # --- fix round 4: the exact mount whitelist, the host-side bootstrap ------
    # --- semantics and a confirmed effective-value conflict ------------------
    for pin in (
        ("for mount_service in devbox samba sftpgo; do",
         "pre-up checks the rendered mount set of every file service"),
        ('check_rendered_mount_set "$mount_service"',
         "the rendered mounts are compared with the exact whitelist before up"),
        ("expected_mount_set() {",
         "the exact source/target/read-only bind whitelist is declared in the script"),
        ("canonical_rendered_mounts() {",
         "the rendered mounts are canonicalized (type, source, target, read-only)"),
        ("canonical_actual_mounts() {",
         "docker inspect .Mounts is canonicalized the same way (RW -> read_only)"),
        ('{"type":"bind","source":($root + "/services/samba/config"),"target":"/etc/g9s/files","read_only":true}',
         "the samba config bind is read-only in the whitelist"),
        ('{"type":"bind","source":($root + "/services/sftpgo/config"),"target":"/etc/g9s/files","read_only":true}',
         "the sftpgo config bind is read-only in the whitelist"),
        ('{"type":"bind","source":($root + "/services/sftpgo/state"),"target":"/var/lib/sftpgo","read_only":false}',
         "the sftpgo state bind is read-write in the whitelist"),
        ('[{"type":"bind","source":$root,"target":"/var/lib/devbox","read_only":false}]',
         "devbox carries exactly the single root bind"),
        ('[ "$actual_set" != "$expected_set" ] || return 0',
         "a writer whose actual mount set equals the whitelist is left alone"),
        ('mark_mismatch "$service" "running $service mount set differs from the exact bind whitelist',
         "missing/additional/non-bind/source/mode drift is a writer mismatch"),
        ('[ "$actual_mode" = "$expected_mode" ] || mark_mismatch "$service"',
         "a read-write drift of a running writer mount is a mismatch"),
        ('record_fail "FAIL: running devbox container mount set differs',
         "a devbox mount-set drift is a FAIL that blocks no writer"),
        ('check_sftpgo_bootstrap_semantics "$bootstrap_file" || return 1',
         "pre-up runs the host-side bootstrap semantic check"),
        ("check_sftpgo_bootstrap_semantics() {",
         "the host-side bootstrap semantic checker is defined"),
        ('2) mark_mismatch samba "effective Samba \'$parameter\' has conflicting values between reported sections; required \'$required\'"',
         "a CONFIRMED conflict of an effective value is a mismatch that blocks "
         "Samba (no longer NOT PROVEN)"),
    ):
        need(*pin)
    # --- the tool of the local variant: one in-container config path ---------
    # Both config binds target the panel path /etc/g9s/files; the retired
    # per-service targets must not reappear anywhere in the script.
    for retired in RETIRED_CONFIG_TARGETS:
        if retired in code:
            problems.append("the retired config target %r must not reappear in the "
                            "preflight (both configs live under /etc/g9s/files)"
                            % retired)
    for message in BOOTSTRAP_JQ_MESSAGES:
        need(message, "each bootstrap semantic violation is named: %s" % message[:50])
    return problems


# ---------------------------------------------------------------------------
# .env.example — P3 keys.
# ---------------------------------------------------------------------------

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def check_env_example_p3(text):
    problems = []
    values = dict(re.findall(r"(?m)^([A-Z][A-Z0-9_]*)=(.*?)[ \t]*$", text))
    for key in P3_KEYS:
        if key not in values:
            problems.append(".env.example missing P3 key: %s" % key)
        elif not values[key].strip():
            problems.append(".env.example P3 key %s must show a non-empty value" % key)
    # "No real address beyond the previous style": the example keeps the
    # address family of its own P1 keys — a P3 key may not introduce another
    # literal address.
    p1_keys = [k for k in test_p1.COMPOSE_KEYS if k not in P3_KEYS]
    p1_addresses = set()
    for key in p1_keys:
        p1_addresses.update(IPV4.findall(values.get(key, "")))
    for key in P3_KEYS:
        extra = set(IPV4.findall(values.get(key, ""))) - p1_addresses
        if extra:
            problems.append(".env.example P3 key %s introduces an address outside the P1 "
                            "example style: %r" % (key, sorted(extra)))
    for key in ("DEVBOX_SMB_BIND", "DEVBOX_WEBDAV_BIND"):
        if key in values and not IPV4.fullmatch(values[key].strip()):
            problems.append(".env.example %s must be an address literal, found %r"
                            % (key, values[key]))
    if "DEVBOX_WEBDAV_PORT" in values and not re.fullmatch(r"[0-9]+", values["DEVBOX_WEBDAV_PORT"].strip()):
        problems.append(".env.example DEVBOX_WEBDAV_PORT must be numeric, found %r"
                        % (values["DEVBOX_WEBDAV_PORT"],))
    return problems


def check_generated_standalone(text):
    return check_generated(text, "standalone")


def check_generated_panel(text):
    return check_generated(text, "panel")


CHECKERS = {
    MODEL: check_model,
    GENERATED: check_generated_standalone,
    GENERATED_PANEL: check_generated_panel,
    RENDER: check_render_py,
    SAMBA_EXAMPLE: check_samba_example,
    BOOTSTRAP: check_bootstrap,
    HOSTPREP: check_hostprep_p3,
    PREFLIGHT: check_preflight,
    ".env.example": check_env_example_p3,
}

def devbox_drift(baseline_text, new_text):
    """P3-1, textual half: the devbox service block and the project name of
    the generated file are the P2 baseline's (comment lines aside)."""
    problems = []
    old_names, old_blocks = service_blocks(baseline_text)
    new_names, new_blocks = service_blocks(new_text)
    if old_names != ["devbox"] or old_blocks.get("devbox") is None:
        return ["P2 baseline fixture must hold exactly the devbox service"]
    if new_blocks.get("devbox") != old_blocks.get("devbox"):
        problems.append("devbox block of the generated file differs from the P2 baseline")
    old_name = re.findall(r"(?m)^name: (.*)$", strip_comments(baseline_text))
    new_name = re.findall(r"(?m)^name: (.*)$", strip_comments(new_text))
    if old_name != ["g9s-devbox"] or new_name != old_name:
        problems.append("project name must stay the P2 baseline's, found %r" % (new_name,))
    return problems


def devbox_panel_drift(baseline_text, new_text):
    """P3-1 for the panel variant, textual half: the devbox block of the
    panel file is the P2 baseline's with the local image + build replaced by
    the declared image key and the single-key mapping replaced by the
    two-key join — nothing else differs — and the project name is the
    baseline's."""
    problems = []
    old_names, old_blocks = service_blocks(baseline_text)
    new_names, new_blocks = service_blocks(new_text)
    if old_names != ["devbox"] or old_blocks.get("devbox") is None:
        return ["P2 baseline fixture must hold exactly the devbox service"]
    lines = old_blocks["devbox"].split("\n")
    if DEVBOX_IMAGE_LOCAL_LINE not in lines:
        return ["P2 baseline fixture must carry the local image line %r"
                % DEVBOX_IMAGE_LOCAL_LINE]
    image_at = lines.index(DEVBOX_IMAGE_LOCAL_LINE)
    if lines[image_at + 1:image_at + 1 + len(DEVBOX_BUILD_LINES)] != DEVBOX_BUILD_LINES:
        return ["P2 baseline fixture must carry the local build block %r right after "
                "its image line" % (DEVBOX_BUILD_LINES,)]
    expected = (lines[:image_at] + [DEVBOX_IMAGE_KEY_LINE]
                + lines[image_at + 1 + len(DEVBOX_BUILD_LINES):])
    if expected.count(KEYS_LINE_STANDALONE) != 1:
        return ["P2 baseline fixture must carry the single-key mapping line %r"
                % KEYS_LINE_STANDALONE]
    # The P2 baseline's block without the local build, the image by the key,
    # and the authorized list joined from the first key and the optional one.
    expected = [KEYS_LINE_PANEL if line == KEYS_LINE_STANDALONE else line
                for line in expected]
    if sorted(new_names) != ["devbox", "samba", "sftpgo"]:
        problems.append("panel file must hold exactly the three services, found %r" % (new_names,))
    if new_blocks.get("devbox") != "\n".join(expected):
        problems.append("devbox block of the panel file differs from the P2 baseline's "
                        "block without the local build (the image named by the "
                        "DEVBOX_IMAGE key, the authorized keys joined from the first key "
                        "and the optional second one)")
    new_name = re.findall(r"(?m)^name: (.*)$", strip_comments(new_text))
    if new_name != ["g9s-devbox"]:
        problems.append("project name must stay the P2 baseline's, found %r" % (new_name,))
    return problems


# ---------------------------------------------------------------------------
# 1. Textual pins.
# ---------------------------------------------------------------------------

class TextualPins(ProbeMixin, unittest.TestCase):
    """TEXTUAL PINS: P3 contract wording/structure in the files. Not runtime
    proofs; the secret-boundary pin of the UID preflight is textual by name."""

    def test_all_textual_pins(self):
        for rel, checker in sorted(CHECKERS.items()):
            with self.subTest(file=rel):
                problems = checker(read(rel))
                self.assertEqual(problems, [], "%s: %r" % (rel, problems))

    def test_devbox_block_is_the_p2_baseline_block(self):
        problems = devbox_drift(read(BASELINE), read(GENERATED))
        self.assertEqual(problems, [], repr(problems))

    def test_panel_devbox_is_the_p2_baseline_block_without_build(self):
        problems = devbox_panel_drift(read(BASELINE), read(GENERATED_PANEL))
        self.assertEqual(problems, [], repr(problems))

    def test_panel_is_the_standalone_minus_the_declared_places(self):
        """Both generated variants are pinned file by file (above); this
        pins their RELATION: one entrypoint text for both, and everything
        outside the devbox image/build and the two config binds byte for
        byte the same."""
        problems = variant_pair_problems(read(GENERATED), read(GENERATED_PANEL))
        self.assertEqual(problems, [], repr(problems))

    def test_deploy_holds_only_the_model_and_its_renders(self):
        self.assertEqual(
            check_materialized(os.listdir(os.path.join(REPO_ROOT, "deploy"))), [])

    def test_vpn_variants_devbox_waits_for_the_router_only(self):
        """Where the P3V contract meets the P3 start chain: in both VPN
        variants devbox depends on exactly the router being healthy and on
        nothing else (TEXTUAL pins on the generated files; the no-VPN files
        keep "depends on nobody" above, the VPN service contracts are pinned
        by the P3V suite)."""
        for variant, rel in sorted(VPN_VARIANT_FILES.items()):
            with self.subTest(variant=variant):
                problems = check_devbox_dependencies(read(rel), variant)
                self.assertEqual(problems, [], "%s: %r" % (rel, problems))


# ---------------------------------------------------------------------------
# 2. Mutation self-tests: every checker must reject a broken variant, and a
# control that names a message must be rejected BY that pin.
# ---------------------------------------------------------------------------

MUTATION_CONTROLS = {"rejected": 0}


def sub1(pattern, repl, text):
    """re.sub that must apply exactly once (guards against vacuous controls)."""
    out, count = re.subn(pattern, repl, text, count=1, flags=re.M)
    if count != 1:
        raise AssertionError("mutation pattern did not apply exactly once: %r" % pattern)
    return out


def replace_nth(text, old, new, n):
    """Replace the n-th (1-based) occurrence of `old`; it must exist."""
    found = [m.start() for m in re.finditer(re.escape(old), text)]
    if len(found) < n:
        raise AssertionError("no %d-th occurrence of %r" % (n, old))
    return text[:found[n - 1]] + new + text[found[n - 1] + len(old):]


class MutationSelfTests(ProbeMixin, unittest.TestCase):
    """In-memory negative controls for the P3 textual checkers."""

    def assert_rejected(self, checker, base, mutated, expect=None, label=""):
        self.assertNotEqual(base, mutated, "mutation did not change the text: %s" % label)
        problems = checker(mutated)
        self.assertNotEqual(problems, [], "mutation was NOT rejected: %s" % label)
        if expect is not None:
            self.assertTrue(any(expect in p for p in problems),
                            "mutation %s was not rejected by the targeted pin %r: %r"
                            % (label, expect, problems))
        MUTATION_CONTROLS["rejected"] += 1

    # --- canonical model: siblings, entrypoint, export white-list ----------

    def test_model_header_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        r(c, base, base.replace("single hand-maintained source of truth", "a compose file"),
          expect="model-only header must declare", label="canonical-source declaration removed")
        r(c, base, base.replace("Do not run this file directly with docker compose",
                                "Run this file with docker compose"),
          expect="model-only header must declare", label="do-not-run declaration removed")
        r(c, base, "# GENERATED FILE - DO NOT EDIT\n" + base,
          expect="must not carry the GENERATED banner", label="model carries the banner")
        # Without the directive lines the header prose would be rendered into
        # every variant; prose outside the block would be rendered as well.
        r(c, base, sub1(r"(?m)^#@ model-only\n", "", base),
          expect="exactly one column-0", label="model-only directive removed")
        # Without its own `#@ end` the block would run into the first variant
        # block: render.py refuses that nesting, and the header prose would
        # drop out of every variant were it not refused.
        r(c, base, sub1(r"(?m)^#@ end\n", "", base),
          expect="must close at its own `#@ end`", label="model-only end removed")
        r(c, base, base.replace("#@ model-only\n",
                                "#@ model-only\n#@ variant panel\n# nested\n#@ end\n", 1),
          expect="must close at its own `#@ end`", label="variant block nested in the header")
        r(c, base, "# a note first\n" + base,
          expect="must open on the first line", label="model-only block is not the header")
        r(c, base, base.replace("\nname: g9s-devbox\n",
                                "\n# single hand-maintained source of truth\nname: g9s-devbox\n", 1),
          expect="must sit inside the `#@ model-only` block only",
          label="model-only prose outside the block")
        r(c, base, base.replace("Variant-specific model blocks are marked at column 0",
                                "Variant blocks are marked somehow", 1),
          expect="model-only header must declare", label="variant-block explanation removed")
        # Both spellings of the header (the one-name form and the list form).
        self.assertEqual(base.count("#@ variant <name>"), 2, "precondition: the header")
        r(c, base, base.replace("#@ variant <name>", "#@ variant <NAME>"),
          expect="model-only header must declare", label="variant directive spelling changed")
        # Outside the block a `#@` line is a directive and nothing else: the
        # one-name form or the name list of a block shared by variants.
        r(c, base, base + "#@ just a note\n",
          expect="must be a column-0 `#@ variant <name>` / `#@ end` directive",
          label="directive-like note outside the block")
        r(c, base, base.replace("#@ variant standalone, panel\n",
                                "#@ variant standalone, ,panel\n", 1),
          expect="must be a column-0 `#@ variant <name>` / `#@ end` directive",
          label="an empty name in the list of a directive")
        r(c, base, base.replace("#@ variant with-vpn, with-vpn-panel\n",
                                "#@ variant with-vpn, third-variant\n", 1),
          expect="unknown variant in a `#@ variant with-vpn, third-variant` block",
          label="a block for an unknown variant")

    def test_merge_only_contract_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        for old, new, expect, label in (
            ("add/update, not reconcile", "add/update", "add/update, not reconcile",
             "reconcile caveat removed"),
            ("It never deletes anything", "It reconciles the database",
             "It never deletes anything", "no-delete statement removed"),
            ("REST delete over the internal admin channel", "a file edit", "REST delete",
             "REST revocation removed"),
            ("then read back", "then restart again", "read back", "readback removed"),
        ):
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        # The contract is operator-facing in the generated files as well.
        for rel, checker in ((GENERATED, check_generated_standalone),
                             (GENERATED_PANEL, check_generated_panel)):
            gen = read(rel)
            r(checker, gen, gen.replace("add/update, not reconcile", "add/update", 1),
              expect="add/update, not reconcile",
              label="merge-only caveat missing from %s" % rel)

    def test_sftpgo_contract_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        for old, new, expect, label in (
            ("image: drakkan/sftpgo:v2.7.6", "image: drakkan/sftpgo:v2.7.5",
             "sftpgo image must be", "image tag"),
            ('user: "${DEVBOX_UID:?DEVBOX_UID is not set}:${DEVBOX_GID:?DEVBOX_GID is not set}"',
             'user: "1000:1000"', "sftpgo must run as", "user literal instead of keys"),
            ('SFTPGO_SFTPD__BINDINGS__0__PORT: "0"', 'SFTPGO_SFTPD__BINDINGS__0__PORT: "2022"',
             "sftpgo environment must carry 'SFTPGO_SFTPD__BINDINGS__0__PORT: \"0\"'", "SFTPD enabled"),
            ('SFTPGO_WEBDAVD__BINDINGS__0__PORT: "10080"', 'SFTPGO_WEBDAVD__BINDINGS__0__PORT: "0"',
             "sftpgo environment must carry 'SFTPGO_WEBDAVD__BINDINGS__0__PORT", "WebDAVD disabled"),
            ('SFTPGO_HTTPD__BINDINGS__0__PORT: "8080"', 'SFTPGO_HTTPD__BINDINGS__0__PORT: "0"',
             "sftpgo environment must carry 'SFTPGO_HTTPD__BINDINGS__0__PORT", "HTTPD port"),
            ('SFTPGO_HTTPD__BINDINGS__0__ENABLE_WEB_CLIENT: "false"',
             'SFTPGO_HTTPD__BINDINGS__0__ENABLE_WEB_CLIENT: "true"',
             "sftpgo environment must carry", "web client on"),
            ('SFTPGO_COMMON__DEFENDER__ENABLED: "true"', 'SFTPGO_COMMON__DEFENDER__ENABLED: "false"',
             "sftpgo environment must carry", "defender off"),
            ('SFTPGO_COMMON__ALLOWLIST_STATUS: "1"', 'SFTPGO_COMMON__ALLOWLIST_STATUS: "0"',
             "sftpgo environment must carry", "allowlist off"),
            ('SFTPGO_LOADDATA_FROM: "%s"' % BOOTSTRAP_PATH,
             'SFTPGO_LOADDATA_FROM: "/etc/sftpgo/bootstrap.json"',
             "sftpgo environment must carry", "bootstrap path"),
            ('SFTPGO_LOADDATA_MODE: "0"', 'SFTPGO_LOADDATA_MODE: "1"',
             "sftpgo environment must carry", "loaddata mode 1"),
        ):
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        webdav = ("${DEVBOX_WEBDAV_BIND:?DEVBOX_WEBDAV_BIND is not set}:"
                  "${DEVBOX_WEBDAV_PORT:?DEVBOX_WEBDAV_PORT is not set}:10080")
        r(c, base, base.replace(webdav + '"', webdav[:-5] + '8080"', 1),
          expect="sftpgo must publish exactly one endpoint", label="HTTPD published instead of WebDAV")
        r(c, base, base.replace("      - \"" + webdav + "\"\n",
                                "      - \"" + webdav + "\"\n"
                                "      - \"${DEVBOX_WEBDAV_BIND:?DEVBOX_WEBDAV_BIND is not set}:8080:8080\"\n", 1),
          expect="sftpgo must publish exactly one endpoint", label="second sftpgo port (admin)")
        r(c, base, base.replace('SFTPGO_LOADDATA_MODE: "0"\n',
                                'SFTPGO_LOADDATA_MODE: "0"\n'
                                '      SFTPGO_WEBDAVD__BINDINGS__0__PROXY_ALLOWED: "*"\n', 1),
          expect="must not declare SFTPGO_WEBDAVD__BINDINGS__0__PROXY_ALLOWED", label="proxy_allowed declared")
        r(c, base, base.replace("      start_period: 30s\n    restart: unless-stopped",
                                "      start_period: 30s\n    pid: \"service:devbox\"\n    restart: unless-stopped", 1),
          expect="sftpgo must not carry 'pid:'", label="shared PID namespace")
        r(c, base, base.replace('test: ["CMD", "sftpgo", "ping"]', 'test: ["CMD", "true"]', 1),
          expect="sftpgo healthcheck test must be", label="sftpgo healthcheck probe")
        r(c, base, base.replace("      timeout: 10s\n", "      timeout: 60s\n", 1),
          expect="sftpgo healthcheck must carry 'timeout: 10s'", label="sftpgo healthcheck timeout")
        for old, new, expect, label in (
            ("          memory: 256m", "          memory:", "sftpgo has no explicit memory limit", "empty sftpgo memory"),
            ("          memory: 256m", "          memory: 256 mega",
             "sftpgo memory limit is not a plain numeric literal", "unparsable memory"),
            ("          cpus: 1.0", "          cpus: ${DEVBOX_CPU_LIMIT:?DEVBOX_CPU_LIMIT is not set}",
             "sftpgo cpus limit is a substitution", "substituted cpu limit"),
        ):
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)

    def test_start_order_mutations(self):
        """The one start-order rule of the no-VPN variants: each file service
        starts only after devbox is healthy (its entrypoint is the only
        reader of the identity marker) and depends on nothing else; devbox
        depends on nobody. In the VPN variants devbox depends on the router
        being healthy and on nothing else."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        # In the model the 1st `condition: service_healthy` line is the
        # router dependency of devbox (a VPN-only block); the file services
        # follow. The devbox-named fragments occur in the file services only.
        for service, healthy_nth, devbox_nth in (("sftpgo", 2, 1), ("samba", 3, 2)):
            pin = "%s must depend on devbox being healthy and on nothing else" % service
            with self.subTest(service=service):
                r(c, base, replace_nth(base, "        condition: service_healthy\n",
                                       "        condition: service_started\n", healthy_nth),
                  expect=pin, label="%s starts before devbox is healthy" % service)
                r(c, base, replace_nth(base, "        condition: service_healthy\n", "", healthy_nth),
                  expect=pin, label="%s dependency without a condition" % service)
                r(c, base, replace_nth(base, "    depends_on:\n      devbox:\n"
                                       "        condition: service_healthy\n", "", devbox_nth),
                  expect=pin, label="%s dependency removed" % service)
                r(c, base, replace_nth(base, "      devbox:\n        condition: service_healthy\n",
                                       "      devbox-1:\n        condition: service_healthy\n", devbox_nth),
                  expect=pin, label="%s depends on an unknown service" % service)
        # A writer waiting for the other writer, a long-syntax form, an
        # inline list: all are another dependency than the declared one.
        extra = ("    depends_on:\n      devbox:\n        condition: service_healthy\n"
                 "      samba:\n        condition: service_healthy\n")
        r(c, base, base.replace("    depends_on:\n      devbox:\n        condition: service_healthy\n",
                                extra, 1),
          expect="sftpgo must depend on devbox being healthy and on nothing else",
          label="sftpgo also waits for samba")
        r(c, base, base.replace("    depends_on:\n      devbox:\n        condition: service_healthy\n",
                                "    depends_on: [devbox]\n", 1),
          expect="sftpgo must depend on devbox being healthy and on nothing else",
          label="sftpgo waits for devbox to be started, not healthy")
        r(c, base, base.replace("    depends_on:\n      devbox:\n        condition: service_healthy\n",
                                "    depends_on:\n      devbox:\n        condition: service_completed_successfully\n", 1),
          expect="sftpgo must depend on devbox being healthy and on nothing else",
          label="sftpgo waits for devbox to complete")
        # devbox is the root of the chain.
        devbox_depends = ("    stop_grace_period: 30s\n    depends_on: [sftpgo]\n")
        r(c, base, base.replace("    stop_grace_period: 30s\n", devbox_depends, 1),
          expect="devbox must not depend on any service", label="devbox depends on a writer")
        for rel, checker in ((GENERATED, check_generated_standalone),
                             (GENERATED_PANEL, check_generated_panel)):
            gen = read(rel)
            r(checker, gen, replace_nth(gen, "        condition: service_healthy\n",
                                        "        condition: service_started\n", 2),
              expect="samba must depend on devbox being healthy",
              label="samba start order relaxed in %s" % rel)
            r(checker, gen, replace_nth(gen, "    depends_on:\n      devbox:\n"
                                        "        condition: service_healthy\n", "", 1),
              expect="sftpgo must depend on devbox being healthy",
              label="sftpgo dependency removed in %s" % rel)
            r(checker, gen, gen.replace("    stop_grace_period: 30s\n",
                                        "    stop_grace_period: 30s\n    depends_on: [sftpgo]\n", 1),
              expect="devbox must not depend on any service",
              label="devbox depends on a writer in %s" % rel)
        # The VPN variants: devbox waits for the router being healthy and
        # for nothing else. On the model the dependency sits in a VPN-only
        # block; moved out of it, it would reach the no-VPN variants too.
        router = "    depends_on:\n" + DEVBOX_VPN_DEPENDS_ON + "\n"
        router_pin = "devbox must depend on exactly the router being healthy"
        self.assertEqual(base.count(router), 1, "precondition: the router dependency of the model")
        self.assertEqual(base.count(router + "#@ end\n"), 1,
                         "precondition: the router dependency closes a variant block")
        for new, label in ((None, "the router dependency removed"),
                           ("    depends_on:\n      samba:\n        condition: service_healthy\n",
                            "devbox waits for a writer instead of the router"),
                           ("    depends_on:\n      router:\n        condition: service_started\n",
                            "devbox waits for the router to be started, not healthy"),
                           (router + "      samba:\n        condition: service_healthy\n",
                            "a second dependency rides on devbox"),
                           (router + router.replace("router", "router-1"),
                            "a second depends_on key on devbox")):
            r(c, base, base.replace(router, new or "", 1), expect=router_pin,
              label="model: %s" % label)
        r(c, base, base.replace(router + "#@ end\n", "#@ end\n" + router, 1),
          expect="devbox must not depend on any service",
          label="model: the router dependency moved out of the VPN-only block")
        for variant, rel in sorted(VPN_VARIANT_FILES.items()):
            gen = read(rel)
            self.assertEqual(gen.count(router), 1,
                             "precondition: %s carries the router dependency" % rel)
            self.assertEqual(check_devbox_dependencies(gen, variant), [],
                             "precondition: the pin holds on %s" % rel)
            for new, label in ((None, "router dependency removed"),
                               ("    depends_on:\n      router:\n", "router dependency without its condition"),
                               ("    depends_on:\n      sftpgo:\n        condition: service_healthy\n",
                                "devbox waits for a writer instead of the router"),
                               ("    depends_on:\n      router:\n        condition: service_started\n",
                                "devbox waits for the router to be started, not healthy"),
                               (router + "      samba:\n        condition: service_healthy\n",
                                "a second dependency rides on devbox"),
                               (router + router, "a second depends_on key on devbox")):
                r(lambda text: check_devbox_dependencies(text, variant), gen,
                  gen.replace(router, new or "", 1),
                  expect=router_pin, label="%s: %s" % (rel, label))

    def test_samba_contract_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        for old, new, expect, label in (
            ("image: crazymax/samba:4.23.8", "image: crazymax/samba:4.23.7",
             "samba image must be", "image tag"),
            ("CONFIG_FILE: %s" % SAMBAYQL_PATH, "CONFIG_FILE: /data/config.yml",
             "samba environment must carry", "config file path"),
            ('S6_BEHAVIOUR_IF_STAGE2_FAILS: "2"', 'S6_BEHAVIOUR_IF_STAGE2_FAILS: "0"',
             "samba environment must carry", "stage2 failure swallowed"),
            ('SAMBA_WIDE_LINKS: "no"', 'SAMBA_WIDE_LINKS: "yes"',
             "samba environment must carry", "wide links on"),
            ('SAMBA_FOLLOW_SYMLINKS: "yes"', 'SAMBA_FOLLOW_SYMLINKS: "no"',
             "samba environment must carry", "follow symlinks off"),
            (SMB_PORT_LINE, SMB_PORT_LINE.replace("DEVBOX_SMB_BIND:?DEVBOX_SMB_BIND is not set", "0.0.0.0"),
             "samba must publish exactly one endpoint", "SMB published on all addresses"),
            (SMB_PORT_LINE, SMB_PORT_LINE[:-7] + "139:445",
             "samba must publish exactly one endpoint", "SMB container port changed"),
        ):
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        r(c, base, base.replace("      - \"" + SMB_PORT_LINE + "\"\n",
                                "      - \"" + SMB_PORT_LINE + "\"\n"
                                "      - \"${DEVBOX_SMB_BIND:?DEVBOX_SMB_BIND is not set}:139:139\"\n", 1),
          expect="samba must publish exactly one endpoint", label="second samba port")
        # Both config binds share the target /etc/g9s/files: the 2nd
        # occurrence of the target is samba's.
        r(c, base, replace_nth(base, "        target: %s\n        read_only: true\n" % CONFIG_DIR,
                               "        target: %s\n" % CONFIG_DIR, 2),
          expect="samba bind %s read_only must be True" % CONFIG_DIR, label="config writable")
        r(c, base, replace_nth(base, "      start_period: 30s\n    restart: unless-stopped",
                               "      start_period: 30s\n    privileged: true\n    restart: unless-stopped", 2),
          expect="samba must not carry 'privileged:'", label="privileged samba")
        r(c, base, replace_nth(base, "      start_period: 30s\n    restart: unless-stopped",
                               "      start_period: 30s\n    network_mode: \"service:devbox\"\n    restart: unless-stopped", 2),
          expect="samba must not carry 'network_mode:'", label="samba shares the devbox network")
        r(c, base, base.replace('S6_BEHAVIOUR_IF_STAGE2_FAILS: "2"\n', 'S6_BEHAVIOUR_IF_STAGE2_FAILS: "2"\n      EXTRA: "x"\n', 1),
          expect="samba carries an environment key outside the contract: EXTRA", label="extra samba env")
        r(c, base, base.replace('test: ["CMD", "sh", "/usr/local/bin/healthcheck"]',
                                'test: ["CMD", "true"]', 1),
          expect="samba healthcheck test must be", label="samba healthcheck probe")
        r(c, base, base.replace("          memory: 512m", "          memory:", 1),
          expect="samba has no explicit memory limit", label="empty samba memory")
        # The identity the entrypoint cross-checks against reaches it
        # through DEVBOX_RUNTIME_*: absent, swapped or literal are all a
        # config that could move file ownership unnoticed. devbox maps the
        # same two names (its block comes first): the 2nd occurrence is
        # samba's.
        uid = 'DEVBOX_RUNTIME_UID: "${DEVBOX_UID:?DEVBOX_UID is not set}"'
        gid = 'DEVBOX_RUNTIME_GID: "${DEVBOX_GID:?DEVBOX_GID is not set}"'
        for nth, line, pin in ((2, "      " + uid + "\n", "DEVBOX_RUNTIME_UID"),
                               (2, "      " + gid + "\n", "DEVBOX_RUNTIME_GID")):
            r(c, base, replace_nth(base, line, "", nth),
              expect=pin, label="samba %s mapping removed" % pin)
        for old, new, pin, label in (
            (uid, 'DEVBOX_RUNTIME_UID: "${DEVBOX_GID:?DEVBOX_GID is not set}"',
             "DEVBOX_RUNTIME_UID", "runtime uid mapped from the gid key"),
            (uid, 'DEVBOX_RUNTIME_UID: "1000"', "DEVBOX_RUNTIME_UID", "runtime uid as a literal"),
            (gid, 'DEVBOX_RUNTIME_GID: "${DEVBOX_UID:?DEVBOX_UID is not set}"',
             "DEVBOX_RUNTIME_GID", "runtime gid mapped from the uid key"),
        ):
            r(c, base, replace_nth(base, old, new, 2), expect=pin, label=label)
        # 1st occurrence of these fragments is sftpgo's, 2nd is samba's.
        r(c, base, replace_nth(base, "      timeout: 10s\n", "      timeout: 60s\n", 2),
          expect="samba healthcheck must carry 'timeout: 10s'", label="samba healthcheck timeout")
        r(c, base, replace_nth(base, "    restart: unless-stopped\n", "    restart: always\n", 3),
          expect="samba missing exploitation fragment: restart: unless-stopped", label="samba restart policy")

    def test_samba_entrypoint_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        warn = ('|| echo "devbox: WARNING: at least one Samba share does not set guestok to no" >&2')
        r(c, base, base.replace(warn, '|| { echo "devbox: WARNING: at least one Samba share does not '
                                       'set guestok to no" >&2; exit 1; }', 1),
          expect="must WARN, not refuse", label="guest warning turned into a refusal")
        for check in ("[ -d /export/workspaces ]", "[ -d /export/home ]",
                      "[ -r %s ]" % SAMBAYQL_PATH):
            frag = "exactly one hard-fail check '%s || {'" % check
            r(c, base, sub1(r"(?m)^\s*%s[^\n]*\n" % re.escape(check), "", base),
              expect=frag, label="%s check removed" % check)
            r(c, base, sub1(r"(?m)^\s*%s[^\n]*\n" % re.escape(check),
                            lambda m: m.group(0).replace(">&2; exit 1; }", ">&2; }"), base),
              expect="must end the start with `exit 1; }`", label="%s check without exit" % check)
        r(c, base, base.replace("        exec /init\n", "        exec /init \"$@\"\n", 1),
          expect="carries a `$` Compose would interpolate", label="shell variable in the entrypoint")
        r(c, base, base.replace("        exec /init\n", "        /init\n", 1),
          expect="must end with a single `exec /init`", label="exec removed")
        r(c, base, base.replace("        exec /init\n",
                                "        echo starting\n        exec /init\n", 1),
          expect="outside the closed command set", label="an extra command line")
        # The readable-config check must precede the yq refusals that read
        # the file: moved behind them, the file is parsed before it is tested.
        readable = next(l for l in base.split("\n")
                        if l.strip().startswith("[ -r %s ]" % SAMBAYQL_PATH))
        r(c, base, base.replace(readable + "\n", "", 1).replace(
            "        exec /init\n", readable + "\n        exec /init\n", 1),
          expect="commands must be exactly, in this order", label="config read after the refusals")
        r(c, base, sub1(r"(?m)^[ \t]*yq -e '\[\.share\[\] \| \(\(\.validusers[^\n]*\n", "", base),
          expect="exactly 3 WARNING checks, found 2", label="validusers warning removed")
        r(c, base, sub1(r"""(?m)^[ \t]*yq -e '[^\n]*\|\| echo "devbox: WARNING: at least one Samba auth entry[^\n]*""",
                        lambda m: m.group(0)[:m.group(0).rfind(">&2")], base),
          expect="whose only consequence is the warning on stderr", label="warning on stdout")

    def test_samba_entrypoint_hard_refusal_mutations(self):
        """Each of the five hard refusals is load-bearing: removal, a refusal
        that no longer exits, a substituted (weaker) expression, a config
        path moved and a shell variable are all rejected."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        weaker = {
            # The pre-fix hole: non-empty length accepted scalars and lists
            # of scalars as users/shares.
            "STRUCT": "(.auth | length > 0) and (.share | length > 0)",
            # Any number of shares, rooted anywhere.
            "ONE": "((.share | length) > 0)",
            # Always true: nothing is refused.
            "PATHOPT": "((.share | length) >= 0)",
            "GOVRB": "(([(.global // [])[] | select(type == \"!!str\")] | length) >= 0)",
            "SOVRB": "(([((.share // [])[] | (.options // [])[]) | select(type == \"!!str\")] | length) >= 0)",
        }
        for name in SAMBA_ENTRYPOINT_FAILS:
            expr = EXPRESSIONS[name]
            head = "yq -e '%s' %s" % (expr, SAMBAYQL_PATH)
            line = next(l for l in base.split("\n") if l.strip().startswith(head))
            self.assertIn(expr, base, "precondition: the model carries %s" % name)
            with self.subTest(expression=name):
                r(c, base, sub1(re.escape(head) + r"[^\n]*\n", "", base),
                  expect="exactly one hard-fail check with the verified %s expression" % name,
                  label="%s refusal removed" % name)
                r(c, base, base.replace(line, line.replace(">&2; exit 1; }", ">&2; }"), 1),
                  expect="end `exit 1; }`", label="%s refusal without exit" % name)
                r(c, base, base.replace(expr, weaker[name], 1),
                  expect="exactly one hard-fail check with the verified %s expression" % name,
                  label="%s expression substituted by a weaker one" % name)
                r(c, base, base.replace(line, line.replace(SAMBAYQL_PATH, "/tmp/samba.yml"), 1),
                  expect="exactly one hard-fail check with the verified %s expression" % name,
                  label="%s reads another file" % name)
                r(c, base, base.replace(line, line + ' "$(yq)"', 1),
                  expect="carries a `$` Compose would interpolate",
                  label="shell variable in the %s line" % name)

    def samba_refusal_block(self, base, index):
        """(start, end, refusal line) of the index-th multi-line yq refusal
        of the samba entrypoint in the model text (0 = ownership, 1 =
        identity)."""
        openers = [m.start() for m in re.finditer(
            r"(?m)^        yq -e '\n        \. as \$\$root\n", base)]
        closing = [l for l in base.split("\n")
                   if l.startswith("        ' %s >/dev/null 2>&1" % SAMBAYQL_PATH)]
        self.assertEqual(len(openers), 2, "precondition: the two multi-line refusals")
        self.assertEqual(len(closing), 2, "precondition: the two refusal lines")
        end = base.index(closing[index]) + len(closing[index]) + 1
        return openers[index], end, closing[index]

    def test_samba_identity_refusal_mutations(self):
        """The identity refusal is load-bearing in both variants (Path A has
        no host-side preflight): the verified expression byte for byte, the
        expected identity read from the container environment, parameter
        names matched case-insensitively (`(?i)`: a second `Force User`
        line is a second force user), a refusal that exits, the config
        path, the `$$` escaping."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        identity = read(IDENTITY_52B)
        # The de-indented script of the model, `$$` read as `$`: the form the
        # expression is compared in.
        model_script = entrypoint_scalar(base, "samba").replace("$$", "$")
        self.assertIn(identity, model_script,
                      "precondition: the model carries the identity expression")
        byte_for_byte = "identity expression must be the one verified on the real yq byte for byte"
        form = "must carry exactly 2 multi-line yq refusals"
        start, end, refusal = self.samba_refusal_block(base, 1)
        self.assertIn("exit 1; }", refusal, "precondition: the refusal line of the identity check")
        r(c, base, base[:start] + base[end:], expect=form, label="identity refusal removed")
        r(c, base, base.replace(refusal, refusal.replace(">&2; exit 1; }", ">&2; }"), 1),
          expect=form, label="identity refusal without exit")
        r(c, base, base.replace(refusal, refusal.replace(" >/dev/null 2>&1 ||", " ||"), 1),
          expect=form, label="identity parser output not suppressed")
        r(c, base, base.replace(
            refusal, refusal.replace("' %s " % SAMBAYQL_PATH, "' /tmp/samba.yml ", 1), 1),
          expect=form, label="identity reads another file")
        r(c, base, base.replace(refusal, refusal.replace(
            "devbox: invalid Samba config: ", "devbox: note: "), 1),
          expect="must name its defect class", label="identity refusal message renamed")
        # Case-insensitive names: every test()/capture() of the identity
        # that names force user / force group carries (?i) — without it the
        # engine does not count a second `Force User = root` line.
        case = "must match parameter names case-insensitively"
        named = [regex for _kind, regex in regex_arguments(identity) if "force" in regex]
        self.assertEqual(len(named), 6,
                         "precondition: four test() and two capture() name the identity")
        for kind in ("test", "capture"):
            for name in ("user", "group"):
                literal = '%s("(?i)^[[:space:]]*force[[:space:]]+%s[[:space:]]*=' % (kind, name)
                self.assertIn(literal, base, "precondition: %r" % literal)
                r(c, base, base.replace(literal, literal.replace("(?i)", "", 1), 1),
                  expect=case, label="(?i) dropped from a force %s %s()" % (name, kind))
        for old, new, expect, label in (
            # Weakened expressions: each is still a valid yq program.
            ("!= strenv(DEVBOX_RUNTIME_UID))),", "== strenv(DEVBOX_RUNTIME_UID))),",
             byte_for_byte, "uid comparison inverted"),
            ("!= strenv(DEVBOX_RUNTIME_GID))),", "!= strenv(DEVBOX_RUNTIME_UID))),",
             byte_for_byte, "gid compared with the uid"),
            ('(["force-user-line"] | select(', '(["force-user-line"] | select(false and ',
             byte_for_byte, "a second force user line accepted"),
            ('(["force-group-line"] | select(', '(["force-group-line"] | select(false and ',
             byte_for_byte, "a second force group line accepted"),
            ('(["force-user-entry"] | select(', '(["force-group-entry"] | select(false and ',
             byte_for_byte, "a missing force-user auth entry accepted"),
            ('(["uid"] | select(', '(["uid"] | select(false or ',
             byte_for_byte, "auth uid no longer compared"),
            # The expected identity must come from the container environment.
            ("strenv(DEVBOX_RUNTIME_UID)", "strenv(DEVBOX_UID)",
             "must read the expected identity from the container environment",
             "identity read from the panel-delivered key instead of the runtime mapping"),
            # A `$` Compose would interpolate (`$$fu` is the identity's own).
            ("as $$fu", "as $fu",
             "carries a `$` Compose would interpolate", "unescaped dollar in the expression"),
        ):
            self.assertEqual(base.count(old), 1, "precondition: %r applies exactly once" % old)
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        # The multi-line form is the verified one: the program flattened onto
        # the `yq -e '` line is another text.
        flat = base[:start] + base[start:].replace(
            "        yq -e '\n        . as $$root", "        yq -e '. as $$root", 1)
        r(c, base, flat, expect=form, label="identity expression flattened onto one line")
        # The dollar rule in the entrypoint: `$$` is the literal dollar, a
        # declared key in the required form is allowed, everything else not.
        for added, label in (("echo ${DEVBOX_UID}", "a declared key without the required :? form"),
                             ("echo ${DEVBOX_NOPE:?x}", "an undeclared key substituted in the entrypoint"),
                             ("echo $(id -u)", "a command substitution in the entrypoint")):
            r(c, base, base.replace("        exec /init\n",
                                    "        %s\n        exec /init\n" % added, 1),
              expect="carries a `$` Compose would interpolate", label=label)

    def test_samba_ownership_refusal_mutations(self):
        """The ownership refusal holds the file-creation boundary without any
        host-side tool (Path A has no preflight): `fruit:nfs_aces = no`
        exactly once and no other fruit parameter in global; no override of
        the creation masks / ACL inheritance / vfs objects / admin users in
        global or in share options; no share `admin users` field; no `$`
        anywhere in the file; only string entries in global and in share
        options — the expression verified on the real yq byte for byte, a
        refusal that exits, the config path, and its place BEFORE the
        identity check and the exec."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        ownership = read(OWNERSHIP_52B)
        self.assertIn(ownership, entrypoint_scalar(base, "samba").replace("$$", "$"),
                      "precondition: the model carries the ownership expression")
        byte_for_byte = "ownership expression must be the one verified on the real yq byte for byte"
        form = "must carry exactly 2 multi-line yq refusals"
        opener, end, refusal = self.samba_refusal_block(base, 0)
        self.assertIn("exit 1; }", refusal, "precondition: the refusal line of the ownership check")
        for pin in ("fruit:nfs_aces = no exactly once", "must hold no other fruit parameter",
                    "admin users field must stay empty",
                    "no dollar sign or line break may appear in any value or key of the file"):
            self.assertIn(pin, refusal, "precondition: the refusal names %r" % pin)
        r(c, base, base[:opener] + base[end:], expect=form, label="ownership refusal removed")
        r(c, base, base.replace(refusal, refusal.replace(">&2; exit 1; }", ">&2; }"), 1),
          expect=form, label="ownership refusal without exit")
        r(c, base, base.replace(refusal, refusal.replace(" >/dev/null 2>&1 ||", " ||"), 1),
          expect=form, label="ownership parser output not suppressed")
        r(c, base, base.replace(refusal, refusal.replace("' %s " % SAMBAYQL_PATH,
                                                         "' /tmp/samba.yml ", 1), 1),
          expect=form, label="ownership reads another file")
        r(c, base, base.replace(refusal, refusal.replace(
            "devbox: invalid Samba config: ", "devbox: note: "), 1),
          expect="must name its defect class", label="ownership refusal message renamed")
        # (old, new, how many times the model carries `old`: the parameter
        # list of the ownership expression exists twice, for global and for
        # the share options; a weakened name must leave both lists).
        for old, new, times, label in (
            # Weakened expressions: each is still a valid yq program.
            ('(["nfs-aces"] | select((', '(["nfs-aces"] | select(false and (', 1,
             "fruit:nfs_aces = no no longer required"),
            ('(["fruit"] | select((', '(["fruit"] | select(false and (', 1,
             "a second fruit parameter in global accepted"),
            ('(["ownership-global"] | select((', '(["ownership-global"] | select(false and (', 1,
             "the ownership deny-list of global accepted"),
            ('(["ownership-share"] | select((', '(["ownership-share"] | select(false and (', 1,
             "the ownership deny-list of share options accepted"),
            ('fruit:nfs_aces[[:space:]]*=[[:space:]]*no[[:space:]]*$$',
             'fruit:nfs_aces[[:space:]]*=[[:space:]]*yes[[:space:]]*$$', 1,
             "fruit:nfs_aces = yes required"),
            ("|vfs[[:space:]]+objects)", ")", 2, "vfs objects allowed"),
            ("|map[[:space:]]+acl[[:space:]]+inherit", "", 2, "ACL inheritance allowed"),
            ("|nt[[:space:]]+acl[[:space:]]+support", "", 2, "nt acl support allowed"),
            ("security[[:space:]]+mask|", "", 2, "the security mask allowed"),
            ('select(test("\\\\$$|[\\\\n\\\\r]"))', 'select(test("\\\\$$"))', 2,
             "a line break in a value or in a key accepted"),
            ("[[:space:]]*=|fruit[[:space:]]*:", "[[:space:]]*=", 1,
             "fruit parameters allowed in share options"),
            ("|force[[:space:]]+(create[[:space:]]+mode|", "|force[[:space:]]+(", 2,
             "force create mode allowed"),
            # admin users: one name in two deny-lists, and the share field.
            ('^[[:space:]]*(admin[[:space:]]+users|create[[:space:]]+(',
             '^[[:space:]]*(create[[:space:]]+(', 1, "admin users allowed in global"),
            ('^[[:space:]]*((admin[[:space:]]+users|create[[:space:]]+(',
             '^[[:space:]]*((create[[:space:]]+(', 1, "admin users allowed in share options"),
        ):
            self.assertEqual(base.count(old), times,
                             "precondition: %r applies exactly %d times" % (old, times))
            r(c, base, base.replace(old, new), expect=byte_for_byte, label=label)
        for old, new, label in (
            ('select((.adminusers // "") != "")', "select(false)",
             "a share admin users field accepted"),
            # Two counters: the strings (values) and the keys of mappings.
            (' + ([$$root | .. | select(type == "!!map") | keys[] | '
            'select(test("\\\\$$|[\\\\n\\\\r]"))] | length)', "",
             "a $ or a line break in a KEY accepted"),
            ('([$$root | .. | select(type == "!!str") | select(test("\\\\$$|[\\\\n\\\\r]"))] | length)',
             "(0", "a $ or a line break in a VALUE accepted"),
            ('select(([$$root.global[]? | select(type != "!!str")] | length) != 0)',
             "select(false)", "a non-string entry in global accepted"),
            ('select(([$$root.share[]? | (.options // [])[]? | select(type != "!!str")] | length) != 0)',
             "select(false)", "a non-string share option accepted"),
        ):
            self.assertEqual(base.count(old), 1, "precondition: %r applies exactly once" % old)
            r(c, base, base.replace(old, new, 1), expect=byte_for_byte, label=label)
        # The defect the independent review found: a bracket left open in
        # the share-options branch is an engine parse error on EVERY file,
        # not a weaker check — the structural lint names it.
        unbalanced = '[[:space:]]*=|fruit[[:space:]]*:)"))]'
        self.assertEqual(base.count(unbalanced), 1, "precondition: the share branch closing")
        r(c, base, base.replace(unbalanced, '[[:space:]]*=|fruit[[:space:]]*:"))]', 1),
          expect="regular expression is not balanced",
          label="one ')' removed from the share-options branch")
        # The defect of the W2 round: an apostrophe in a program comment
        # ends the single-quoted block where it stands.
        r(c, base, base.replace("# A dollar (envsubst) or a line break (the image echoes every string",
                                "# A dollar's (envsubst) or a line break (the image echoes every string", 1),
          expect="single-quoted program", label="an apostrophe in the ownership program comment")
        # The whitespace-robust name matching of the ownership expression.
        r(c, base, base.replace("store[[:space:]]+dos[[:space:]]+attributes", "store dos attributes"),
          expect="samba entrypoint ownership yq expression carries a literal space",
          label="ownership: literal spaces in a parameter name")
        r(c, base, base.replace('test("^[[:space:]]*fruit[[:space:]]*:")', 'test("^[ ]*fruit[[:space:]]*:")', 1),
          expect="samba entrypoint ownership yq expression matches whitespace with a literal "
                 "space inside a character class",
          label="ownership: ASCII-space-only class")
        # Place in the script: before the identity check, before the exec —
        # behind `exec /init` no check is ever reached.
        r(c, base, base[:opener] + base[end:].replace(
            "        exec /init\n", "        exec /init\n" + base[opener:end], 1),
          expect="commands must be exactly, in this order",
          label="ownership check moved behind the exec (unreachable)")
        # The order of the two multi-line refusals is part of the verified
        # text: the n-th block of the script is compared with the n-th
        # fixture, so a swap is an ownership expression that is not the
        # verified one (and a refusal naming the other's defect class).
        identity_start, identity_end, _line = self.samba_refusal_block(base, 1)
        swapped = (base[:opener] + base[identity_start:identity_end] + base[end:identity_start]
                   + base[opener:end] + base[identity_end:])
        self.assertNotEqual(swapped, base)
        r(c, base, swapped, expect=byte_for_byte,
          label="identity and ownership refusals swapped (ownership no longer first)")

    def test_samba_document_guard_mutations(self):
        """The document guard: the image renders EVERY YAML document, so the
        file must hold exactly one. The guard turns the file into one JSON
        document per line and counts the lines; only `= 1` refuses a second
        document (clean, dirty or junk), right after the STRUCT refusal."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        guard = SAMBA_DOCS_GUARD
        self.assertEqual(base.count(guard + "\n"), 1, "precondition: the guard line")
        verbatim = "must carry exactly one document guard"
        order = "commands must be exactly, in this order"
        r(c, base, base.replace(guard + "\n", "", 1), expect=verbatim,
          label="the document guard removed")
        r(c, base, base.replace(guard + "\n", "", 1), expect=order,
          label="the document guard removed (order)")
        for old, new, label in ((')" = 1 ]', ')" >= 1 ]', "`= 1` relaxed to `>= 1`"),
                                (')" = 1 ]', ')" = 2 ]', "two documents accepted"),
                                (')" = 1 ]', ')" != 2 ]', "every count but two refused"),
                                ("yq -N -o=json", "yq -o=json", "the multi-document flag dropped"),
                                (" -o=json -I=0 '.'", " '.'", "one document per line dropped"),
                                ("2>/dev/null | wc -l", "| wc -l", "parser errors counted as lines"),
                                ("| wc -l | tr -d ' ')", "| wc -l)", "the line count not trimmed"),
                                ("the file must hold exactly one YAML document (the image renders every document)",
                                 "several documents are fine", "the refusal message renamed")):
            self.assertIn(old, guard, "precondition: %r in the guard" % old)
            r(c, base, base.replace(guard, guard.replace(old, new, 1), 1), expect=verbatim,
              label=label)
        # Behind the exec no check is ever reached.
        moved = base.replace(guard + "\n", "", 1).replace(
            "        exec /init\n", "        exec /init\n" + guard + "\n", 1)
        r(c, base, moved, expect=order, label="the document guard moved behind the exec")
        # Ahead of STRUCT: a second document would then fail STRUCT's own
        # count first and the refusal would name the wrong defect.
        ahead = base.replace(guard + "\n", "", 1)
        struct = next(l for l in ahead.split("\n") if l.strip().startswith(
            "yq -e '%s'" % EXPRESSIONS["STRUCT"]))
        ahead = ahead.replace(struct, guard + "\n" + struct, 1)
        r(c, base, ahead, expect=order, label="the document guard moved ahead of STRUCT")

    def test_samba_entrypoint_whitespace_mutations(self):
        """The parameter regexes match whitespace with [[:space:]]: an
        ASCII-space-only class, a literal space between the words of a name
        or no class at all reopens the tab-obfuscation hole (measured on the
        real Samba: `\\tWide\\tLinks = yes` yields effective wide links = Yes)."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        r(c, base, base.replace("wide[[:space:]]+links", "wide links", 1),
          expect="carries a literal space", label="GOVRB: literal space between the words")
        r(c, base, base.replace("force[[:space:]]+user", "force user", 1),
          expect="carries a literal space", label="SOVRB: literal space between the words")
        r(c, base, base.replace('test("^[[:space:]]*path[[:space:]]*=")',
                                'test("^[ ]*path[ ]*=")', 1),
          expect="literal space inside a character class", label="PATHOPT: ASCII-space-only classes")
        r(c, base, base.replace('test("^[[:space:]]*path[[:space:]]*=")',
                                'test("^ *path *=")', 1),
          expect="must match whitespace with [[:space:]]", label="PATHOPT: no whitespace class")
        r(c, base, base.replace("wide[[:space:]]+links", "wide links", 1)
                       .replace("follow[[:space:]]+symlinks", "follow symlinks", 1),
          expect="carries a literal space", label="two names weakened at once")
        # The identity expression names force user / force group through the
        # same whitespace-robust patterns, in test() and in capture() alike
        # (the 1st occurrence is SOVRB's, the 2nd the identity test()).
        identity = "samba entrypoint identity yq expression"
        r(c, base, replace_nth(base, "force[[:space:]]+user", "force user", 2),
          expect=identity + " carries a literal space", label="identity test(): literal space")
        r(c, base, replace_nth(base, "force[[:space:]]+group", "force group", 2),
          expect=identity + " carries a literal space", label="identity test(): literal space (group)")
        capture = ('capture("(?i)^[[:space:]]*force[[:space:]]+user[[:space:]]*=[[:space:]]*'
                   '(?<n>[^[:space:]]+)[[:space:]]*$$")')
        self.assertIn(capture, base, "precondition: the identity capture pattern")
        r(c, base, base.replace(capture, capture.replace("^[[:space:]]*", "^[ ]*", 1), 1),
          expect=identity + " matches whitespace with a literal space inside a character class",
          label="identity capture(): ASCII-space-only class")
        r(c, base, base.replace(capture, capture.replace("force[[:space:]]+user", "force user", 1), 1),
          expect=identity + " carries a literal space", label="identity capture(): literal space")

    def test_sftpgo_entrypoint_mutations(self):
        """The SFTPGo entrypoint is fail-loud at the container itself, in
        both variants: the readable-file and export-directory refusals (the
        pre-fix behaviour was: upstream logs `unable to load initial data`
        and keeps serving the old database), `exec sftpgo serve` as PID 1."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        readable = next(l for l in base.split("\n")
                        if l.strip().startswith("[ -r %s ]" % BOOTSTRAP_PATH))
        removed = "exactly one hard-fail check '[ -r %s ] || {'" % BOOTSTRAP_PATH
        serve = "must end with a single `exec sftpgo serve` (PID 1)"
        r(c, base, base.replace(readable + "\n", "", 1),
          expect=removed, label="readable-file check removed")
        r(c, base, base.replace(readable, readable.replace(">&2; exit 1; }", ">&2; }"), 1),
          expect="must end the start with `exit 1; }`", label="readable-file refusal without exit")
        r(c, base, base.replace(readable, readable.replace("[ -r %s ]" % BOOTSTRAP_PATH,
                                                           "[ -r %s ]" % CONFIG_DIR), 1),
          expect=removed, label="a directory instead of the bootstrap file")
        for check in ("[ -d /export/home ]", "[ -d /export/workspaces ]"):
            r(c, base, sub1(r"(?m)^\s*%s[^\n]*\n" % re.escape(check), "", base),
              expect="exactly one hard-fail check '%s || {'" % check,
              label="%s check removed" % check)
        r(c, base, base.replace("        exec sftpgo serve\n", "        sftpgo serve\n", 1),
          expect=serve, label="exec removed (not PID 1)")
        r(c, base, base.replace("        exec sftpgo serve\n", "        exec sftpgo init\n", 1),
          expect=serve, label="init instead of serve")
        r(c, base, base.replace("        exec sftpgo serve\n", '        exec sftpgo serve "$@"\n', 1),
          expect="carries a `$` Compose would interpolate",
          label="shell variable in the sftpgo entrypoint")
        r(c, base, base.replace("        exec sftpgo serve\n",
                                "        echo started\n        exec sftpgo serve\n", 1),
          expect="outside the closed command set", label="a second command line")
        r(c, base, base.replace('SFTPGO_LOADDATA_FROM: "%s"' % BOOTSTRAP_PATH,
                                'SFTPGO_LOADDATA_FROM: "/etc/sftpgo/bootstrap.json"', 1),
          expect="sftpgo environment must carry", label="loaddata path moved")
        r(c, base, base.replace("    entrypoint:\n      - /bin/sh\n      - -c\n      - |\n",
                                "    entrypoint: [sftpgo, serve]\n", 1),
          expect="sftpgo entrypoint is not the [/bin/sh, -c, |script] list form",
          label="entrypoint list replaced")
        # The gate must come after the directory checks and before the exec.
        gate = next(l for l in base.split("\n") if l.startswith("        violations=$$(jq -r "))
        r(c, base, base.replace("        set -eu\n", "        set -eu\n" + gate + "\n", 1),
          expect="commands must be exactly, in this order", label="a second gate call")

    def test_sftpgo_gate_mutations(self):
        """The bootstrap gate: the verified program byte for byte (the text
        that ran on the real jq of the image), a refusal that exits on a
        parse failure and on any violation, a diagnostic that prints the
        gate's answer and nothing else, the `$$` escaping."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        program = read(BOOTSTRAP_GATE_52B)
        self.assertIn(program, entrypoint_scalar(base, "sftpgo").replace("$$", "$"),
                      "precondition: the model carries the gate program")
        byte_for_byte = "bootstrap gate must be the program verified on the real jq byte for byte"
        form = "must carry exactly one bootstrap gate"
        start = base.index("        violations=$$(" + SFTPGO_GATE_CALL + "\n")
        boundary = next(l for l in base.split("\n")
                        if l.strip().startswith('[ "$$violations" = OK ] || {'))
        end = base.index(boundary) + len(boundary) + 1
        r(c, base, base[:start] + base[end:], expect=form, label="gate removed")
        r(c, base, base.replace(boundary + "\n", "", 1), expect=form,
          label="violation refusal removed")
        r(c, base, base.replace(boundary, boundary.replace(">&2; exit 1; }", ">&2; }"), 1),
          expect=form, label="violation refusal without exit")
        r(c, base, base.replace('[ "$$violations" = OK ] || {', '[ "$$violations" != never ] || {', 1),
          expect=form, label="any gate answer accepted")
        structural = next(l for l in base.split("\n")
                          if l.startswith("        ' %s 2>/dev/null) || {" % BOOTSTRAP_PATH))
        self.assertIn("exit 1; }", structural, "precondition: the structural refusal line")
        r(c, base, base.replace(structural, structural.replace(">&2; exit 1; }", ">&2; }"), 1),
          expect=form, label="structural refusal without exit")
        r(c, base, base.replace(
            structural, structural.replace("' %s 2>/dev/null) || {" % BOOTSTRAP_PATH,
                                           "' /tmp/bootstrap.json 2>/dev/null) || {", 1), 1),
          expect=form, label="gate reads another file")
        r(c, base, base.replace(
            structural, structural.replace("2>/dev/null) || {", ") || {", 1), 1),
          expect=form, label="gate stderr not suppressed")
        r(c, base, base.replace(
            boundary,
            boundary.replace("category:index): $$violations", "category:index)"), 1),
          expect="must print the gate's answer and nothing else",
          label="boundary diagnostic prints no answer")
        r(c, base, base.replace(
            boundary,
            boundary.replace(': $$violations"', ': $$violations $$SFTPGO_LOADDATA_FROM"'), 1),
          expect="must print the gate's answer and nothing else",
          label="boundary diagnostic prints another variable")
        dollar = "carries a `$` Compose would interpolate"
        for old, new, expect, label in (
            # Weakened programs: each is still a valid jq program.
            ('elif $$parts[1] == "0" then "wildcard"', 'elif false then "wildcard"',
             byte_for_byte, "zero-length network allowed"),
            ('["create_symlinks", "chmod", "chown", "*"]', '["create_symlinks", "chown", "*"]',
             byte_for_byte, "chmod allowed in the bootstrap"),
            ('if $$user.home_dir != "/export" then', 'if false then',
             byte_for_byte, "users no longer rooted at /export"),
            ('if ($$user.virtual_folders | length) > 0 then', 'if false then',
             byte_for_byte, "virtual folders no longer reported"),
            ('else "structure" end', 'else "OK" end',
             byte_for_byte, "a structurally invalid bootstrap reported as OK"),
        ):
            self.assertEqual(base.count(old), 1, "precondition: %r applies exactly once" % old)
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        # The service decodes JSON keys case-insensitively and folds
        # non-ASCII letters: only the canonical spelling is accepted, and
        # `/` names the permissions of a path.
        keys = ('            (if ([.. | objects | keys[] | select(. != "/" and '
                '(test("^[a-z0-9_]+$$") | not))] | length) > 0 '
                'then "keys" else empty end),\n')
        self.assertEqual(base.count(keys), 1, "precondition: the keys check of the gate")
        r(c, base, base.replace(keys, "", 1), expect=byte_for_byte,
          label="a JSON key in another spelling accepted")
        key_rule = 'select(. != "/" and (test("^[a-z0-9_]+$$") | not))'
        call_pin = "must call the gate exactly once as"
        for old, new, expect, label in (
            # The pre-W2 rule: only the ASCII upper case was refused.
            (key_rule, 'select(test("[A-Z]"))', SFTPGO_GATE_PINS[1],
             "the key rule back to the upper-case check"),
            (key_rule, key_rule.replace('. != "/" and ', ""), byte_for_byte,
             "the exception for the permissions path removed (a canonical file would be refused)"),
            ('test("^[a-z0-9_]+$$")', 'test("^[a-zA-Z0-9_]+$$")', byte_for_byte,
             "upper-case key letters accepted"),
            ('test("^[a-z0-9_]+$$")', 'test("^[a-z0-9_-]+$$")', byte_for_byte,
             "a dash in a key accepted"),
            # `$$raw` is the compose escape of the jq variable: a single `$`
            # is eaten by Compose and the program sees nothing.
            ("$$raw", "$raw", dollar, "$$raw written as $raw"),
            # An apostrophe in a program comment ends the single-quoted block.
            ("# A zero-length prefix covers the entire", "# A zero-length prefix's cover of the entire",
             "single-quoted program", "an apostrophe in a gate comment"),
        ):
            self.assertIn(old, base, "precondition: %r in the gate" % old[:50])
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        # The undecoded file beside the decoded input.
        r(c, base, base.replace(SFTPGO_GATE_CALL, "jq -r '", 1), expect=call_pin,
          label="--rawfile removed from the call")
        r(c, base, base.replace(SFTPGO_GATE_CALL, "jq -r '", 1), expect=form,
          label="--rawfile removed from the call (form)")
        r(c, base, base.replace(SFTPGO_GATE_CALL, "jq -r --rawfile text " + BOOTSTRAP_PATH + " '", 1),
          expect=call_pin, label="the raw file bound under another name")
        # A byte-order mark passes jq and stops the loader of the service;
        # an IPv4-mapped address is normalized to IPv4 by the service.
        # The pins are runtime text (`$$` read as `$`); the model is edited
        # in its own spelling.
        bom, _key_pin, mapped = (pin.replace("$", "$$") for pin in SFTPGO_GATE_PINS)
        # The named pin is printed with %r: its backslash is doubled there,
        # so the expectation is the backslash-free part of it.
        bom_named = 'then "byte-order-mark" elif structure_ok then ('
        for old, new, expect, label in (
            (bom, "if structure_ok then (", bom_named,
             "the byte-order-mark check removed"),
            ('startswith("\\uFEFF")', 'startswith("\\uFEFF") and false', byte_for_byte,
             "the byte-order-mark check disabled"),
        ):
            self.assertIn(old, base, "precondition: %r in the gate" % old[:50])
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        # The IPv4-mapped address by the GROUPS of the address (W3): the
        # textual branch held the compressed spelling only. Model spelling.
        def in_model(text):
            """A program pin in the spelling of the model: `$$` and the
            8-space block-scalar indentation on every line after the first."""
            return text.replace("$", "$$").replace("\n", "\n        ")

        groups, mapped_test = (in_model(pin) for pin in
                               (SFTPGO_GATE_GROUPS, SFTPGO_GATE_MAPPED))
        # A multi-line pin is printed with %r: the expectation is its message.
        groups_named = "must carry the address as eight groups verbatim"
        mapped_named = "must carry the IPv4-mapped test verbatim"
        five_zero = 'and all(.[0:5][]; test("\\\\A(?:0|00|000|0000)\\\\z"))\n'
        ffff = 'and ((.[5] // "") | test("\\\\A[fF]{4}\\\\z"))'
        expansion = '([range(8 - ($$words | length)) | "0"])'
        for old, new, expect, label in (
            (mapped, "", SFTPGO_GATE_PINS[2], "the IPv4-mapped branch removed"),
            (mapped, 'elif ($$address | ascii_downcase | test("^::ffff:")) then "ip-mapped"',
             SFTPGO_GATE_PINS[2], "the IPv4-mapped branch back to the textual form"),
            (groups, "", groups_named, "def groups removed"),
            (groups, "def groups: $words;", groups_named,
             "def groups replaced by the bare groups of the address"),
            ("(length == 8)", "(length > 0)", mapped_named,
             "ipv4_mapped without the eight-groups condition"),
            (five_zero, "", mapped_named, "the five zero groups no longer required"),
            (ffff, "true", mapped_named, "the ffff group no longer required"),
            (expansion, "([])", groups_named, "`::` no longer expanded to eight groups"),
            (expansion, expansion.replace("8 - ", "7 - "), groups_named,
             "`::` expanded to seven groups"),
            ("elif $$v6 and ($$address | groups | ipv4_mapped)",
             "elif ($$address | groups | ipv4_mapped)", SFTPGO_GATE_PINS[2],
             "the IPv6 guard of the branch removed"),
        ):
            self.assertIn(old, base, "precondition: %r in the gate" % old[:50])
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        # Order: a definition used before it exists is a parse error on every
        # file — the gate would refuse the canonical file.
        first = base.index(groups)
        second = base.index(mapped_test)
        reordered = (base[:first] + mapped_test + "\n        " + base[first:second]
                     + base[second + len(mapped_test):])
        r(c, base, reordered, expect="must define groups, then ipv4_mapped, then ip_violation",
          label="ipv4_mapped defined before groups")
        # The structural lint: a bracket left open in a gate regex is an
        # engine parse error on every file.
        ipv4_prefix = r'test("\\A(?:0|[1-9][0-9]{0,2})\\z")'
        self.assertEqual(base.count(ipv4_prefix), 1, "precondition: the prefix-length regex")
        r(c, base, base.replace(ipv4_prefix, r'test("\\A(?:0|[1-9][0-9]{0,2}\\z")', 1),
          expect="regular expression is not balanced",
          label="one ')' removed from a gate regex")
        # `$$parts` / `$$words` are the compose escape of the jq variables in
        # BOTH definitions (ipv6 and groups): a single `$` in either is eaten
        # by Compose.
        for old in ('split("::") as $$parts', '($$parts | map(hextets) | add) as $$words'):
            self.assertEqual(base.count(old), 2, "precondition: %r in both definitions" % old)
            for nth, where in ((1, "ipv6"), (2, "groups")):
                r(c, base, replace_nth(base, old, old.replace("$$", "$"), nth), expect=dollar,
                  label="unescaped dollar in the %s definition of the gate" % where)
        # The comparison reads the RAW block scalar: an empty line and a `#`
        # line of the program are part of the verified text.
        empty_line = ("byte-order-mark\" elif structure_ok then (\n\n"
                      "            def ipv4:")
        self.assertIn(empty_line, base, "precondition: the empty line inside the gate program")
        r(c, base, base.replace(empty_line, empty_line.replace("(\n\n", "(\n"), 1),
          expect=byte_for_byte, label="empty line of the program dropped")
        for comment in (
                "            # A zero-length prefix covers the entire address family after masking.\n",
                "            # The address as eight groups: :: expanded, an IPv4 tail standing\n",
                "            # in as two zero groups (enough for the mapped check).\n",
                "            # An IPv4-mapped address (five zero groups, then ffff) is normalized\n",
                "            # to IPv4 by the service (::ffff:0:0/96 becomes 0.0.0.0/0): refused\n",
                "            # in every spelling, compressed or expanded.\n",
                "        # A byte-order mark passes jq and stops the loader of the service:\n",
                "        # the service would then stay healthy on its previous database.\n",
                "            # The service decodes JSON keys case-insensitively and folds\n",
        ):
            self.assertEqual(base.count(comment), 1,
                             "precondition: the comment line inside the gate program: %r" % comment)
            r(c, base, base.replace(comment, "", 1),
              expect=byte_for_byte, label="comment line of the program dropped: %r" % comment.strip())

    def test_read_only_bind_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        # The 1st occurrence of the shared target /etc/g9s/files is
        # sftpgo's (the 2nd is samba's: test_samba_contract_mutations).
        r(c, base, replace_nth(base, "        target: %s\n        read_only: true\n" % CONFIG_DIR,
                               "        target: %s\n" % CONFIG_DIR, 1),
          expect="sftpgo bind %s read_only must be True" % CONFIG_DIR, label="sftpgo config writable")
        home_bind = ('      - type: bind\n        source: "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}/home"\n'
                     '        target: /export/home\n        bind:\n          create_host_path: false\n')
        r(c, base, base.replace(home_bind, home_bind + home_bind, 1),
          expect="sftpgo must carry exactly 4 bind mounts, found 5", label="duplicate bind target")
        r(c, base, base.replace('        target: /data\n', '        target: /export\n', 1),
          expect="samba bind targets must be exactly", label="samba state bound elsewhere")

    def test_export_boundary_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        host = HOST_ROOT_SUBST
        r(c, base, base.replace(host + "/services/sftpgo/state\"", host + "/services/samba/state\"", 1),
          expect="is outside the export white-list", label="sftpgo mounts the samba state")
        r(c, base, base.replace(host + "/services/sftpgo/state\"", host + "\"", 1),
          expect="must not mount the host root itself", label="sftpgo mounts the host root")
        r(c, base, base.replace(host + "/workspaces\"", host + "/system\"", 1),
          expect="is outside the export white-list", label="sftpgo mounts system/")
        r(c, base, base.replace(host + "/home\"", "/var/run/docker.sock\"", 1),
          expect="must not mount the Docker socket", label="sftpgo mounts docker.sock")
        r(c, base, base.replace("        target: /var/lib/devbox\n        bind:",
                                "        target: /var/lib/devbox\n        bind:\n"
                                "          create_host_path: false\n      - type: bind\n"
                                "        source: /var/run/docker.sock\n        target: /var/run/docker.sock\n"
                                "        bind:\n          create_host_path: false", 1),
          expect="devbox must not mount the Docker socket", label="devbox gets docker.sock")
        r(c, base, base.replace(host + "/services/samba/state\"", host + "/services/sftpgo/state\"", 1),
          expect="is outside the export white-list", label="samba mounts the sftpgo state")

    def test_consumer_table_mutations(self):
        base, r, c = read(MODEL), self.assert_rejected, check_model
        for old, new, label in (
            ("DEVBOX_SMB_BIND: {consumers: [samba]}", "DEVBOX_SMB_BIND: {consumers: [devbox]}", "SMB_BIND consumer"),
            ("DEVBOX_HOST_PATH: {consumers: [devbox, sftpgo, samba]}", "DEVBOX_HOST_PATH: {consumers: [devbox]}", "HOST_PATH consumers"),
            # samba consumes UID/GID too: its entrypoint cross-check reads
            # them back, so the panel must deliver them to samba as well.
            ("DEVBOX_UID: {consumers: [devbox, sftpgo, samba]}", "DEVBOX_UID: {consumers: [devbox, sftpgo]}", "UID consumers without samba"),
            ("DEVBOX_GID: {consumers: [devbox, sftpgo, samba]}", "DEVBOX_GID: {consumers: [devbox]}", "GID consumers"),
            ("DEVBOX_IMAGE: {consumers: [devbox]}", "DEVBOX_IMAGE: {consumers: [samba]}", "IMAGE consumer"),
        ):
            r(c, base, base.replace(old, new, 1), expect="consumer table != expected", label=label)
        for old, new, expect, label in (
            # Only the one optional key declares a presence.
            ("DEVBOX_IMAGE: {consumers: [devbox]}", "DEVBOX_IMAGE: {consumers: [devbox], presence: optional}",
             "only the optional key", "IMAGE declared optional"),
            ("DEVBOX_UID: {consumers: [devbox, sftpgo, samba]}", "DEVBOX_UID: {consumers: [devbox, sftpgo, samba], presence: required}",
             "only the optional key", "a presence attribute on UID"),
            ("    DEVBOX_AUTHORIZED_KEYS_2: {consumers: [devbox], visibility: invisible, presence: optional}\n", "",
             "consumer table != expected", "the second authorized key no longer declared"),
            ("DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox], visibility: invisible}", "DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox]}",
             "env visibility != expected", "keys visible"),
            ("DEVBOX_UID: {consumers: [devbox, sftpgo, samba]}", "DEVBOX_UID: {consumers: [devbox, sftpgo, samba], secret: yes}",
             "carries an unknown attribute", "unknown env attribute"),
            ('samba.yml: {consumers: [samba], mode: "0600", visibility: invisible}',
             'samba.yml: {consumers: [sftpgo], mode: "0600", visibility: invisible}',
             "files table != expected", "samba.yml delivered to sftpgo"),
            ('samba.yml: {consumers: [samba], mode: "0600", visibility: invisible}',
             'samba.yml: {consumers: [samba], mode: "0644", visibility: invisible}',
             "files table != expected", "samba.yml world-readable"),
            ('samba.yml: {consumers: [samba], mode: "0600", visibility: invisible}',
             'samba.yml: {consumers: [samba], mode: "0600"}',
             "files table != expected", "samba.yml visible"),
            ('bootstrap.json: {consumers: [sftpgo], mode: "0644", visibility: invisible}',
             'bootstrap.json: {consumers: [samba], mode: "0644", visibility: invisible}',
             "files table != expected", "bootstrap.json delivered to samba"),
            ('bootstrap.json: {consumers: [sftpgo], mode: "0644", visibility: invisible}',
             'bootstrap.json: {consumers: [sftpgo], mode: "0600", visibility: invisible}',
             "files table != expected", "bootstrap.json unreadable for the arbitrary sftpgo identity"),
            ('bootstrap.json: {consumers: [sftpgo], mode: "0644", visibility: invisible}',
             'bootstrap.json: {consumers: [sftpgo], mode: "0644", visibility: invisible, owner: samba}',
             "carries an unknown attribute", "unknown file attribute"),
            ("    samba.yml: {consumers: [samba], mode: \"0600\", visibility: invisible}\n", "",
             "files table != expected", "samba.yml no longer declared"),
            ("    DEVBOX_IMAGE: {consumers: [devbox]}\n", "",
             "consumer table != expected", "DEVBOX_IMAGE no longer declared"),
            ("    DEVBOX_IMAGE: {consumers: [devbox]}", "    DEVBOX_IMAGE: {consumers: []}",
             "declared key DEVBOX_IMAGE has no consumer", "a key without consumer"),
            ("DEVBOX_SSH_PORT: {consumers: [devbox]}", "DEVBOX_SSH_PORT: {consumers: [noservice]}",
             "names a service that is not in the file", "a consumer that is no service"),
            ("    samba.yml: {consumers: [samba], mode: \"0600\", visibility: invisible}",
             "    samba.yml: consumers: [samba]", "malformed x-g9s-config entry", "a file entry without the mapping braces"),
            ("  files:\n", "  delivered:\n", "unknown x-g9s-config section", "the files section renamed"),
        ):
            self.assertIn(old, base, "precondition: %r" % old)
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)

    def test_generated_banner_mutations(self):
        for rel, checker, variant in ((GENERATED, check_generated_standalone, "standalone"),
                                      (GENERATED_PANEL, check_generated_panel, "panel")):
            base, r, c = read(rel), self.assert_rejected, checker
            with self.subTest(variant=variant):
                r(c, base, sub1(r"(?m)^# GENERATED FILE[^\n]*\n", "", base),
                  expect="banner must carry '# GENERATED FILE'", label="banner removed")
                r(c, base, base.replace("# Variant: %s" % variant, "# Variant: with-vpn", 1),
                  expect="banner must carry '# Variant: %s'" % variant, label="wrong variant named")
                r(c, base, base.replace("# Source: deploy/compose.model.yml", "# Source: elsewhere", 1),
                  expect="banner must carry '# Source: deploy/compose.model.yml'", label="source hidden")
                r(c, base, base.replace(GENERATED_FIRST_LINE, "# generated, edit freely", 1),
                  expect="must start with the banner line", label="banner first line reworded")
                r(c, base, base.replace("# Render: python3 deploy/render.py %s --write" % variant,
                                        "# Render: by hand", 1),
                  expect="must start with the exact banner", label="render command reworded")
                # Model-only prose or a directive line in the generated file (the
                # pre-fix defect: it called itself a file one must not run).
                for frag in GENERATED_FORBIDDEN:
                    r(c, base, base + "\n# %s\n" % frag,
                      expect="must not carry model-only prose", label="generated file carries %r" % frag)
        # The banner must name the file's own variant: the standalone banner
        # pasted over the panel file is the wrong deployment form.
        r(check_generated_panel, read(GENERATED_PANEL),
          "\n".join(generated_banner("standalone") + body_lines(read(GENERATED_PANEL))) + "\n",
          expect="must start with the exact banner of the panel variant",
          label="standalone banner on the panel file")

    def test_authorized_keys_2_mutations(self):
        """The second authorized key (panel variant only): the ONE optional
        key — `presence: optional`, `${KEY:-}` — declared invisible and
        devbox-only and joined to the first key by a YAML line break; the
        first key stays required; the standalone file neither declares nor
        names the second key."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        panel, cp = read(GENERATED_PANEL), check_generated_panel
        local, cs = read(GENERATED), check_generated_standalone
        table = "x-g9s-config consumer table != expected"
        presence = "x-g9s-config presence != expected"
        visibility = "x-g9s-config env visibility != expected"
        devbox_only = "invisible env key DEVBOX_AUTHORIZED_KEYS_2 must stay devbox-only"
        join = "panel devbox must map DEVBOX_RUNTIME_AUTHORIZED_KEYS exactly once"
        dollar = "carries a `$` Compose would interpolate"
        default_form = "the default-empty form ${KEY:-} belongs to the one optional key"
        first_key = "${DEVBOX_AUTHORIZED_KEYS:?DEVBOX_AUTHORIZED_KEYS is not set}"
        second_key = "${DEVBOX_AUTHORIZED_KEYS_2:-}"
        # In the model the join line sits inside the panel block of devbox:
        # its exact text is pinned by the variant-block comparison; in the
        # generated panel file by the devbox checker.
        join_pins = {c: "block #1 of 'devbox' must be exactly", cp: join}
        first = "    DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox], visibility: invisible}\n"
        # The same controls on the model and on the generated panel file.
        for where, text, checker in (("model", base, c), ("panel file", panel, cp)):
            self.assertIn(KEYS_DECLARATION_2, text, "precondition: the declaration")
            self.assertIn(KEYS_LINE_PANEL, text, "precondition: the join line")
            self.assertEqual(text.count(first), 1, "precondition: the first key's declaration")

            def mutated(old, new):
                self.assertIn(old, text, "precondition: %r in the %s" % (old[:50], where))
                return text.replace(old, new, 1)

            # 1-3. The declaration: optional, devbox-only, invisible.
            r(checker, text, mutated(KEYS_DECLARATION_2,
                                     KEYS_DECLARATION_2.replace(", presence: optional", "")),
              expect=presence, label=where + ": the second key without presence: optional")
            r(checker, text, mutated(KEYS_DECLARATION_2,
                                     KEYS_DECLARATION_2.replace(", visibility: invisible", "")),
              expect=visibility, label=where + ": the second key without visibility: invisible")
            for consumers in ("[sftpgo]", "[samba]", "[devbox, sftpgo, samba]"):
                changed = mutated(KEYS_DECLARATION_2,
                                  KEYS_DECLARATION_2.replace("{consumers: [devbox],",
                                                             "{consumers: %s," % consumers))
                r(checker, text, changed, expect=table,
                  label="%s: the second key consumed by %s" % (where, consumers))
                r(checker, text, changed, expect=devbox_only,
                  label="%s: the second key delivered to the writers (%s)" % (where, consumers))
            # 4. The join without the line break.
            r(checker, text, mutated(KEYS_LINE_PANEL, KEYS_LINE_PANEL.replace("}\\n${", "}${")),
              expect=join_pins[checker], label=where + ": the join without the line break")
            # 5. The join with :? instead of :-.
            r(checker, text, mutated(KEYS_LINE_PANEL, KEYS_LINE_PANEL.replace(
                second_key, "${DEVBOX_AUTHORIZED_KEYS_2:?DEVBOX_AUTHORIZED_KEYS_2 is not set}")),
              expect=join_pins[checker], label=where + ": the join with :? instead of :-")
            # 8. The second key without braces, and with a non-empty default.
            r(checker, text, mutated(KEYS_LINE_PANEL, KEYS_LINE_PANEL.replace(
                second_key, "$DEVBOX_AUTHORIZED_KEYS_2")),
              expect=dollar, label=where + ": the second key without braces")
            r(checker, text, mutated(KEYS_LINE_PANEL, KEYS_LINE_PANEL.replace(
                second_key, "${DEVBOX_AUTHORIZED_KEYS_2:-fallback}")),
              expect=dollar, label=where + ": the second key with a non-empty default")
            # 9. The first key made optional.
            r(checker, text, mutated(KEYS_LINE_PANEL, KEYS_LINE_PANEL.replace(first_key,
                                                                              "${DEVBOX_AUTHORIZED_KEYS:-}")),
              expect=join_pins[checker], label=where + ": the join with the first key made optional")
            r(checker, text, mutated(KEYS_LINE_PANEL, KEYS_LINE_PANEL.replace(first_key,
                                                                              "${DEVBOX_AUTHORIZED_KEYS:-}")),
              expect=default_form,
              label=where + ": the first key substituted with the default-empty form")
            r(checker, text, mutated(first, first.replace("}", ", presence: optional}")),
              expect=presence, label=where + ": the first key declared optional")
            r(checker, text, mutated(first, first.replace("}", ", presence: optional}")),
              expect="only the optional key", label=where + ": the first key declares a presence")
            r(checker, text, mutated(first, ""), expect=table,
              label=where + ": the first key no longer declared")
        # The count: 13 required keys and the one optional one.
        r(cp, panel, panel.replace(first, "", 1), expect="must declare 13 required keys",
          label="panel file: a required key missing")
        # 6. The join line in the standalone variant.
        r(c, base, base.replace(KEYS_LINE_STANDALONE + "\n", KEYS_LINE_PANEL + "\n", 1),
          expect="`#@ variant standalone` block #1 of 'devbox'",
          label="model: the join line in the standalone block")
        r(cs, local, local.replace(KEYS_LINE_STANDALONE + "\n", KEYS_LINE_PANEL + "\n", 1),
          expect="standalone devbox must map DEVBOX_RUNTIME_AUTHORIZED_KEYS from the first key alone",
          label="standalone file: the join line")
        # In the standalone file the second key is not declared: naming it
        # is a substitution of an undeclared key.
        r(cs, local, local.replace(KEYS_LINE_STANDALONE + "\n", KEYS_LINE_PANEL + "\n", 1),
          expect=dollar, label="standalone file: the second key named")
        # 7. The second key declared for the standalone variant too.
        shared = local.replace(first, first + "\n".join(KEYS_2_BLOCK) + "\n", 1)
        r(cs, local, shared, expect=table, label="standalone file: the second key declared")
        r(cs, local, shared, expect="the standalone variant must not declare DEVBOX_AUTHORIZED_KEYS_2",
          label="standalone file: the panel-declared key present")
        start = base.index(KEYS_2_BLOCK[0])
        # The block of the panel variant of x-g9s-config (shared with its
        # VPN counterpart): the last variant directive before the key.
        directives = [m for m in re.finditer(r"(?m)^#@ variant [^\n]*\n", base[:start])]
        opener = directives[-1].start()
        opened = directives[-1].group(0)
        self.assertIn("panel", opened, "precondition: the key sits in the panel block")
        end = base.index("#@ end\n", start)
        r(c, base, base[:opener] + base[opener + len(opened):end]
          + base[end + len("#@ end\n"):],
          expect="must carry `#@ variant panel` block(s) in 'x-g9s-config'",
          label="model: the second key declared outside the panel block")

    # --- the panel variant against the standalone one ------------------------

    def test_panel_variant_mutations(self):
        """The panel template declares no config binds and no build, names
        the image by the declared key, and is the standalone file everywhere
        else byte for byte (one entrypoint text for both variants)."""
        base, r, c = read(GENERATED_PANEL), self.assert_rejected, check_generated_panel
        pair = lambda text: variant_pair_problems(read(GENERATED), text)
        image = 'image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"'
        build = '    image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"\n    build:\n      context: ..\n      dockerfile: image/Dockerfile\n'
        r(c, base, base.replace("    " + image + "\n", build, 1),
          expect="panel devbox must not build", label="build added to the panel devbox")
        r(c, base, base.replace("    " + image + "\n", "    image: g9s-devbox:p2-local\n", 1),
          expect="panel devbox image must be exactly", label="local tag in the panel file")
        r(c, base, base.replace(image, 'image: "g9s-devbox:latest"', 1),
          expect="panel devbox image must be exactly", label="a literal image instead of the key")
        r(c, base, base.replace(image, 'image: "${DEVBOX_IMAGE}"', 1),
          expect="carries a `$` Compose would interpolate", label="image key without the required :? form")
        r(c, base, base.replace(image, 'image: "${DEVBOX_NOPE:?DEVBOX_NOPE is not set}"', 1),
          expect="carries a `$` Compose would interpolate", label="an undeclared key names the image")
        # A config bind in the panel variant would shadow the delivered file.
        for service, at in (("sftpgo", '        source: "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}/services/sftpgo/state"\n'
                                       '        target: /var/lib/sftpgo\n        bind:\n          create_host_path: false\n'),
                            ("samba", '        source: "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}/services/samba/state"\n'
                                      '        target: /data\n        bind:\n          create_host_path: false\n')):
            bind = "\n".join(config_bind_block(service)) + "\n"
            # Inserted after the complete state bind item of the service.
            mutated = base.replace("      - type: bind\n" + at,
                                   "      - type: bind\n" + at + bind, 1)
            self.assertIn(bind, mutated, "precondition: the config bind of %s is inserted" % service)
            self.assertIn("      - type: bind\n" + at + bind, mutated)
            for checker, expect, what in ((c, "must not bind-mount the operator config directory", "sibling contract"),
                                          (c, "must carry exactly 3 bind mounts, found 4", "bind count"),
                                          (lambda text: check_export_boundary(text, "panel"),
                                           "declares no config bind", "export boundary"),
                                          (pair, "must be the standalone variant byte for byte", "pair")):
                r(checker, base, mutated, expect=expect,
                  label="config bind of %s added to the panel file (%s)" % (service, what))
        # One config bind removed from the standalone file: the pair pin sees it.
        standalone = read(GENERATED)
        standalone_pair = lambda text: variant_pair_problems(text, read(GENERATED_PANEL))
        r(standalone_pair, standalone,
          standalone.replace("\n".join(config_bind_block("samba")) + "\n", "", 1),
          expect="standalone file must carry exactly one config bind block of samba",
          label="samba config bind removed from the standalone file")
        r(standalone_pair, standalone,
          standalone.replace("\n".join(config_bind_block("sftpgo")) + "\n", "", 1),
          expect="standalone file must carry exactly one config bind block of sftpgo",
          label="sftpgo config bind removed from the standalone file")
        r(standalone_pair, standalone,
          standalone.replace(DEVBOX_IMAGE_LOCAL_LINE + "\n" + "\n".join(DEVBOX_BUILD_LINES) + "\n",
                             DEVBOX_IMAGE_LOCAL_LINE + "\n", 1),
          expect="must carry exactly one devbox image + local build block",
          label="build removed from the standalone file")
        # Anything else must be byte for byte the same in both files.
        for old, new, label in (
            (SMB_PORT_LINE + '"', SMB_PORT_LINE[:-7] + '139:445"', "samba port changed in the panel file"),
            ("      timeout: 10s\n", "      timeout: 60s\n", "healthcheck timeout changed in the panel file"),
            ('      SAMBA_WIDE_LINKS: "no"\n', '      SAMBA_WIDE_LINKS: "yes"\n', "environment changed in the panel file"),
            ('      SFTPGO_LOADDATA_MODE: "0"\n', '      SFTPGO_LOADDATA_MODE: "1"\n', "loaddata mode changed in the panel file"),
            ("    restart: unless-stopped\n", "    restart: always\n", "restart policy changed in the panel file"),
            ('          memory: 512m\n', '          memory: 256m\n', "limit changed in the panel file"),
            ("        [ -r %s ]" % SAMBAYQL_PATH, "        [ -r /etc/g9s/files/other.yml ]",
             "samba entrypoint changed in the panel file"),
            ('        yq -e \'[.share[] | (.guestok == "no")] | all\'', '        yq -e \'true\'',
             "samba entrypoint audit removed in the panel file"),
            ("            # A zero-length prefix covers the entire address family after masking.\n", "",
             "sftpgo entrypoint comment line dropped in the panel file"),
            ("byte-order-mark\" elif structure_ok then (\n\n",
             "byte-order-mark\" elif structure_ok then (\n",
             "sftpgo entrypoint empty line dropped in the panel file"),
        ):
            self.assertGreaterEqual(base.count(old), 1, "precondition: %r applies" % old[:60])
            with self.subTest(mutation=label):
                r(pair, base, base.replace(old, new, 1), expect="byte for byte except in the declared places",
                  label=label)

    def test_x_g9s_config_mutations(self):
        """Every `${...}` of a template stands for a declared key in the
        required form; a required key is substituted by exactly its
        consumers, the optional image key by the panel variant only; every
        declared key has a consumer; a delivered file is named by exactly
        its consumers."""
        image = '    image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"\n'
        for rel, checker, variant in ((GENERATED, check_generated_standalone, "standalone"),
                                      (GENERATED_PANEL, check_generated_panel, "panel")):
            base, r, c = read(rel), self.assert_rejected, checker
            with self.subTest(variant=variant):
                port = '      - "${DEVBOX_SSH_BIND:?DEVBOX_SSH_BIND is not set}:${DEVBOX_SSH_PORT:?DEVBOX_SSH_PORT is not set}:22"\n'
                r(c, base, base.replace(port, port + '      - "${DEVBOX_NOPE:?DEVBOX_NOPE is not set}:1:1"\n', 1),
                  expect="carries a `$` Compose would interpolate", label="an undeclared key substituted")
                r(c, base, base.replace("${DEVBOX_SSH_PORT:?DEVBOX_SSH_PORT is not set}", "${DEVBOX_SSH_PORT}", 1),
                  expect="carries a `$` Compose would interpolate", label="a key without the required :? form")
                r(c, base, base.replace("${DEVBOX_SSH_PORT:?DEVBOX_SSH_PORT is not set}", "$DEVBOX_SSH_PORT", 1),
                  expect="carries a `$` Compose would interpolate", label="a bare $VAR substitution")
                # A required key consumed by one more service than declared.
                r(c, base, base.replace('      S6_BEHAVIOUR_IF_STAGE2_FAILS: "2"\n',
                                        '      S6_BEHAVIOUR_IF_STAGE2_FAILS: "2"\n'
                                        '      EXTRA: "${DEVBOX_SSH_PORT:?DEVBOX_SSH_PORT is not set}"\n', 1),
                  expect="consumers of DEVBOX_SSH_PORT ['devbox'] != services that substitute it",
                  label="a key substituted outside its declared consumers")
                # A delivered file read by a service that is not its consumer.
                r(c, base, base.replace('SFTPGO_HTTPD__BINDINGS__0__PORT: "8080"',
                                        'SFTPGO_HTTPD__BINDINGS__0__PORT: "8080" # /etc/g9s/files/samba.yml', 1),
                  expect="x-g9s-config file samba.yml is named by", label="samba.yml named by sftpgo")
                r(c, base, base.replace("CONFIG_FILE: %s" % SAMBAYQL_PATH, "CONFIG_FILE: /data/samba.yml", 1),
                  expect="samba environment must carry", label="samba no longer names its delivered file")
                # The image key belongs to the panel variant only.
                if variant == "panel":
                    r(c, base, base.replace(image, "    image: g9s-devbox:latest\n", 1),
                      expect="the panel variant must name the devbox image through the declared DEVBOX_IMAGE key",
                      label="panel variant without the image key")
                else:
                    r(c, base, base.replace("    image: g9s-devbox:p2-local\n", image, 1),
                      expect="must not substitute DEVBOX_IMAGE", label="standalone variant substitutes the image key")
        # The model carries both variants; its tables are the canonical ones.
        base, r, c = read(MODEL), self.assert_rejected, check_model
        r(c, base, base.replace("    DEVBOX_IMAGE: {consumers: [devbox]}\n",
                                "    DEVBOX_IMAGE: {consumers: [devbox]}\n"
                                '    DEVBOX_EXTRA: {consumers: [devbox]}\n', 1),
          expect="consumer table != expected", label="a key declared in the model only")

    def test_model_variant_block_mutations(self):
        """The variant blocks of the model ARE the differences between the
        two generated no-VPN files: anything moved into or out of them
        changes what one deployment form runs. The VPN variants add blocks
        of their own: their names are known variants and never mix the two
        deliveries."""
        base, r, c = read(MODEL), self.assert_rejected, check_model
        block = "must be exactly"
        # The directive lines of the model (the no-VPN variant first, then
        # its VPN counterpart of the same delivery).
        local = "#@ variant standalone, with-vpn\n"
        panel = "#@ variant panel, with-vpn-panel\n"
        both_vpn = "#@ variant with-vpn, with-vpn-panel\n"
        self.assertEqual(base.count(local), 4, "precondition: the local-delivery blocks")
        self.assertEqual(base.count(panel), 3, "precondition: the panel-delivery blocks")
        self.assertGreaterEqual(base.count(both_vpn), 4, "precondition: the VPN-only blocks")
        # The config bind of samba shared by both no-VPN variants (its
        # `#@ variant standalone, with-vpn` / `#@ end` pair dropped): the
        # panel file would mount the operator directory over the delivered
        # file.
        samba_bind = "\n".join(config_bind_block("samba")) + "\n"
        start = base.index(samba_bind)
        opener = base.rindex(local, 0, start)
        self.assertTrue(base[start + len(samba_bind):].startswith("#@ end\n"),
                        "precondition: the block closes right after the bind")
        shared = base[:opener] + samba_bind + base[start + len(samba_bind):].replace("#@ end\n", "", 1)
        self.assertNotIn("services/samba/config", shared[shared.index("#@ variant panel"):][:0] or "")
        r(c, base, shared, expect="must carry `#@ variant standalone` block(s) in 'samba'",
          label="samba config bind shared by both variants")
        # A config bind added to the panel block.
        r(c, base, base.replace('    image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"\n#@ end\n',
                                '    image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"\n'
                                '    environment:\n      CONFIG_FILE: /etc/g9s/files/samba.yml\n#@ end\n', 1),
          expect=block, label="panel block extended")
        # The standalone block loses its build / its image.
        r(c, base, base.replace("    image: g9s-devbox:p2-local\n    build:\n      context: ..\n"
                                "      dockerfile: image/Dockerfile\n#@ end\n",
                                "    image: g9s-devbox:p2-local\n#@ end\n", 1),
          expect=block, label="standalone block without the build")
        r(c, base, base.replace("    image: g9s-devbox:p2-local\n    build:\n",
                                '    image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"\n    build:\n', 1),
          expect=block, label="standalone block takes the image key")
        # A variant-specific line outside any block is not detected here but
        # by render --check / the pair pin; a block named for the wrong
        # variant, for an unknown one, or mixing the deliveries is.
        r(c, base, sub1(r"(?m)^#@ variant panel, with-vpn-panel\n",
                        "#@ variant with-vpn, with-vpn-panel\n", base),
          expect="must carry `#@ variant panel` block(s) in 'x-g9s-config'",
          label="the panel block of x-g9s-config relabelled a VPN-only block")
        r(c, base, sub1(r"(?m)^#@ variant panel, with-vpn-panel\n",
                        "#@ variant standalone, with-vpn-panel\n", base),
          expect="unexpected `#@ variant standalone` block in 'x-g9s-config'",
          label="the panel block of x-g9s-config relabelled standalone")
        r(c, base, sub1(r"(?m)^#@ variant panel, with-vpn-panel\n",
                        "#@ variant standalone, with-vpn\n", base),
          expect="unexpected `#@ variant standalone` block in 'x-g9s-config'",
          label="the panel block of x-g9s-config relabelled the local delivery")
        r(c, base, sub1(r"(?m)^#@ variant standalone, with-vpn\n",
                        "#@ variant panel, with-vpn-panel\n", base),
          expect="block #0 of 'devbox' must be exactly",
          label="the first standalone block of devbox relabelled panel")
        r(c, base, sub1(r"(?m)^#@ variant with-vpn, with-vpn-panel\n",
                        "#@ variant standalone, with-vpn-panel\n", base),
          expect="mixes the deliveries",
          label="a VPN-only block relabelled: standalone with the panel VPN delivery")
        r(c, base, sub1(r"(?m)^#@ variant panel, with-vpn-panel\n",
                        "#@ variant panel, with-vpn\n", base),
          expect="mixes the deliveries",
          label="the panel block of x-g9s-config takes the local VPN delivery")
        r(c, base, sub1(r"(?m)^#@ variant with-vpn, with-vpn-panel\n",
                        "#@ variant no-such-variant, with-vpn-panel\n", base),
          expect="unknown variant in a `#@ variant no-such-variant, with-vpn-panel` block",
          label="a block for an unknown variant")
        r(c, base, sub1(r"(?m)^#@ variant panel, with-vpn-panel\n", "", base),
          expect="must carry `#@ variant panel` block(s) in 'x-g9s-config'",
          label="panel directive removed")

    # --- render.py ---------------------------------------------------------

    def test_render_py_mutations(self):
        base, r, c = read(RENDER), self.assert_rejected, check_render_py
        r(c, base, base.replace("import argparse\n", "import argparse\nimport yaml\n", 1),
          expect="non-stdlib import: yaml", label="third-party import")
        r(c, base, base.replace("import os\n", "from somewhere import helper\n", 1),
          expect="non-stdlib import: somewhere", label="local import")
        for opt in ('"--check"', '"--write"', '"--list"'):
            r(c, base, base.replace(opt, '"--disabled"', 1), expect="must offer the %s action" % opt,
              label="action %s removed" % opt)
        r(c, base, base.replace("class RenderError(Exception)", "class RenderError(BaseException)", 1),
          expect="must define RenderError", label="RenderError base changed")
        for kind, frag in (("nested", "nested variant %r"), ("unknown", "unknown variant %r"),
                           ("unclosed", "unclosed variant %r"),
                           ("end-without-open", "#@ end without an open variant"),
                           ("malformed", "malformed directive %r")):
            r(c, base, base.replace(frag, "some other error %r"),
              expect="must reject the %s directive error" % kind, label="%s error dropped" % kind)
        r(c, base, base.replace('"compose.yml"', '"compose.yaml"', 1),
          expect="VARIANTS must map standalone -> compose.yml", label="materialization path")
        r(c, base, base.replace('"compose.panel.yml"', '"compose.panel.yaml"', 1),
          expect="VARIANTS must map panel -> compose.panel.yml", label="panel materialization path")
        r(c, base, base.replace('    "panel": os.path.join(DEPLOY_DIR, "compose.panel.yml"),\n', "", 1),
          expect="VARIANTS must map panel -> compose.panel.yml", label="panel variant dropped")
        # The two VPN variants of the table (P3V): each row is load-bearing.
        for variant, row in (("with-vpn", '    "with-vpn": os.path.join(DEPLOY_DIR, "compose.vpn.yml"),\n'),
                             ("with-vpn-panel", '    "with-vpn-panel": os.path.join(DEPLOY_DIR, "compose.vpn.panel.yml"),\n')):
            self.assertEqual(base.count(row), 1, "precondition: the %s row of VARIANTS" % variant)
            pin = "VARIANTS must map %s -> %s" % (variant, VPN_VARIANT_FILES[variant].rsplit("/", 1)[1])
            r(c, base, base.replace(row, "", 1), expect=pin, label="%s variant dropped" % variant)
            r(c, base, base.replace(row, row.replace(".yml", ".yaml"), 1), expect=pin,
              label="%s materialized under another name" % variant)
        r(c, base, base.replace("return 2", "return 0", 1),
          expect="must exit 2 on a render error", label="render error exits 0")
        r(c, base, base.replace("return 1 if failed else 0", "return 0", 1),
          expect="--check must exit 1 on drift", label="drift exits 0")

    def test_materialized_names_control(self):
        model_renders = list(MATERIALIALIZED)
        self.assert_rejected(check_materialized, model_renders,
                             model_renders + ["compose.with-vpn.yml"],
                             expect="must hold exactly compose.model.yml, compose.yml, "
                                    "compose.panel.yml, compose.vpn.yml and compose.vpn.panel.yml",
                             label="second edition file")
        for missing in ("compose.panel.yml", "compose.yml",
                        "compose.vpn.yml", "compose.vpn.panel.yml"):
            self.assert_rejected(check_materialized, model_renders,
                                 [name for name in model_renders if name != missing],
                                 expect="must hold exactly compose.model.yml",
                                 label="the %s render missing" % missing)

    # --- devbox block against the P2 baseline -------------------------------

    def test_devbox_drift_control(self):
        base, new = read(BASELINE), read(GENERATED)
        self.assert_rejected(lambda t: devbox_drift(base, t), new,
                             new.replace("image: g9s-devbox:p2-local", "image: g9s-devbox:p3-local", 1),
                             expect="differs from the P2 baseline", label="devbox image tag changed")
        self.assert_rejected(lambda t: devbox_drift(base, t), new,
                             sub1(r'(?m)^(    stop_grace_period: )30s$', r"\g<1>10s", new),
                             expect="differs from the P2 baseline", label="devbox stop grace changed")
        # The same comparison for the panel file: only the image (by the
        # declared key) and the absent build may differ from the baseline.
        panel = read(GENERATED_PANEL)
        image = DEVBOX_IMAGE_KEY_LINE
        self.assert_rejected(lambda t: devbox_panel_drift(base, t), panel,
                             panel.replace(image, "    image: g9s-devbox:latest", 1),
                             expect="devbox block of the panel file differs", label="panel image literal")
        self.assert_rejected(lambda t: devbox_panel_drift(base, t), panel,
                             panel.replace(image, image + "\n".join([""] + DEVBOX_BUILD_LINES) + "\n", 1),
                             expect="devbox block of the panel file differs", label="panel devbox builds")
        self.assert_rejected(lambda t: devbox_panel_drift(base, t), panel,
                             sub1(r'(?m)^(    stop_grace_period: )30s$', r"\g<1>10s", panel),
                             expect="devbox block of the panel file differs",
                             label="panel devbox stop grace changed")
        # The same facts through the per-variant checkers of the generated files.
        build = "\n".join(DEVBOX_BUILD_LINES) + "\n"
        self.assert_rejected(check_generated_standalone, new,
                             new.replace(build, "", 1),
                             expect="standalone devbox must carry exactly the P2 local build block",
                             label="standalone devbox without the build")
        self.assert_rejected(check_generated_standalone, new,
                             new.replace(DEVBOX_IMAGE_LOCAL_LINE + "\n",
                                         DEVBOX_IMAGE_KEY_LINE + "\n", 1),
                             expect="standalone devbox image must be exactly",
                             label="standalone devbox takes the image key")
        self.assert_rejected(check_generated_panel, panel,
                             panel.replace(DEVBOX_IMAGE_KEY_LINE + "\n", DEVBOX_IMAGE_LOCAL_LINE + "\n", 1),
                             expect="panel devbox image must be exactly",
                             label="panel devbox takes the local tag")

        # --- example configurations --------------------------------------------

    def test_samba_example_mutations(self):
        base, r, c = read(SAMBA_EXAMPLE), self.assert_rejected, check_samba_example
        for old, new, expect, label in (
            ("uid: 1000", "uid: 1001", "uid/gid must be 1000/1000", "service uid"),
            ("gid: 1000", "gid: 1001", "uid/gid must be 1000/1000", "service gid"),
            ("user: devbox", "user: svc", "exactly one auth entry for the service account", "service account renamed"),
            ("password: REPLACE-WITH-GENERATED-PASSWORD-1", 'password: "pa$word"',
             "carries '$'", "dollar in a password"),
            ("password: REPLACE-WITH-GENERATED-PASSWORD-1", "password: null",
             "must carry a placeholder password", "null password"),
            ("password: REPLACE-WITH-GENERATED-PASSWORD-2", "password: hunter2",
             "must carry a placeholder password", "literal password"),
            ('"force user = devbox"', '"force user = operator"', "exactly one 'force user = devbox'", "force user"),
            ('"force group = devbox"', '"force group = operator"', "exactly one 'force group = devbox'", "force group"),
            ('"fruit:nfs_aces = no"', '"fruit:nfs_aces = yes"', "exactly one 'fruit:nfs_aces = no'", "nfs aces"),
            ('guestok: "no"', 'guestok: "yes"', 'must set guestok "no"', "guest access"),
            ("validusers: operator", 'validusers: ""', "non-empty validusers", "empty validusers"),
            ("validusers: operator", "validusers: operator devbox", "must stay out of validusers", "service account in validusers"),
            ("path: /export", "path: /", "must export /export", "share path"),
        ):
            r(c, base, base.replace(old, new, 1), expect=expect, label=label)
        r(c, base, sub1(r"(?m)^\s*- \"force group = devbox\"\n", "", base),
          expect="exactly one 'force group = devbox'", label="force group removed")
        # `group` names the Linux group the image creates for the entry.
        # Removing it restores the example's found defect (the group would
        # be named "null"; no force group resolves, preflight refuses).
        group_pin = "must carry a non-empty group"
        for pattern, repl, expect, label in (
            (r"(?m)^    group: devbox\n", "", group_pin, "service account group removed (the found defect)"),
            (r"(?m)^    group: operator\n", "", group_pin, "login account group removed"),
            (r"(?m)^    group: devbox$", "    group: null", group_pin, "null group"),
            (r"(?m)^    group: operator$", '    group: ""', group_pin, "empty group"),
            (r"(?m)^    group: devbox$", "    group: devs",
             "must name the group of exactly one auth entry", "force group names no entry's group"),
            (r"(?m)^    group: operator$", "    group: devbox",
             "must name the group of exactly one auth entry", "force group provided by two entries"),
        ):
            r(c, base, sub1(pattern, repl, base), expect=expect, label=label)
        # Exactly one share, named devbox: the image serves every share of
        # the list, so a second entry is a second export.
        share_block = ('  - name: devbox\n    path: /export\n    browsable: "yes"\n'
                       '    readonly: "no"\n    guestok: "no"\n    validusers: operator\n')
        self.assertIn(share_block, base, "precondition: the share block of the example")
        second_share = ('  - name: other\n    path: /export\n    browsable: "yes"\n'
                        '    readonly: "no"\n    guestok: "no"\n    validusers: operator\n')
        r(c, base, base.replace(share_block, share_block + second_share, 1),
          expect="must define exactly one share, found 2", label="a second share")
        r(c, base, base.replace("  - name: devbox\n", "  - name: homes\n", 1),
          expect="must be named 'devbox'", label="share renamed")
        r(c, base, sub1(r'(?m)^  - name: devbox\n    path: /export\n    browsable: "yes"\n'
                        r'    readonly: "no"\n    guestok: "no"\n    validusers: operator\n',
                        "", base),
          expect="must define exactly one share, found 0", label="no share at all")

    def test_bootstrap_example_mutations(self):
        base = read(BOOTSTRAP)

        def boot(mutate):
            data = json.loads(base)
            mutate(data)
            return json.dumps(data, indent=2)

        r, c = self.assert_rejected, check_bootstrap
        cases = (
            (lambda d: d.__setitem__("version", 16), "dump version must be 17", "dump version"),
            (lambda d: d["ip_lists"].pop(0), "exactly two entries", "loopback entry removed"),
            (lambda d: d["ip_lists"].pop(1), "exactly two entries", "example subnet removed"),
            (lambda d: d["ip_lists"][0].__setitem__("mode", 2), "type 1, mode 1, protocols 0", "deny mode"),
            (lambda d: d["ip_lists"][0].__setitem__("type", 2), "type 1, mode 1, protocols 0", "deny type"),
            # The allow list is enabled in the model: a /0 entry admits every
            # source, an added third entry widens the pinned set silently.
            (lambda d: d["ip_lists"].append({"ipornet": "0.0.0.0/0", "type": 1, "mode": 1, "protocols": 0}),
             "exactly two entries", "0.0.0.0/0 allow entry added"),
            (lambda d: d["ip_lists"][1].__setitem__("ipornet", "0.0.0.0/0"),
             "private example subnet", "example subnet replaced by 0.0.0.0/0"),
            (lambda d: d["ip_lists"][1].__setitem__("ipornet", "8.8.8.0/24"),
             "private (RFC 1918)", "public example subnet"),
            (lambda d: d["ip_lists"][1].__setitem__("ipornet", "127.0.0.1/32"),
             "not the loopback network", "a second loopback entry"),
            (lambda d: d["ip_lists"][1].__setitem__("protocols", 1), "type 1, mode 1, protocols 0", "protocols restricted"),
            (lambda d: d["ip_lists"][0].__setitem__("protocols", 1), "type 1, mode 1, protocols 0", "loopback protocols restricted"),
            (lambda d: d["ip_lists"][1].pop("mode"), "exactly ipornet/type/mode/protocols", "mode key removed"),
            (lambda d: d["users"][0]["permissions"]["/"].append("create_symlinks"),
             "exactly the minimal grants", "create_symlinks grant"),
            (lambda d: d["users"][0]["permissions"]["/"].append("chmod"), "exactly the minimal grants", "chmod grant"),
            (lambda d: d["users"][0]["permissions"]["/"].append("chown"), "exactly the minimal grants", "chown grant"),
            (lambda d: d["users"][0]["permissions"]["/"].append("chtimes"), "exactly the minimal grants", "chtimes grant"),
            (lambda d: d["users"][0]["permissions"]["/"].append("*"), "exactly the minimal grants", "wildcard grant"),
            (lambda d: d["users"][0]["permissions"]["/"].remove("rename"), "exactly the minimal grants", "rename grant removed"),
            (lambda d: d["users"][0].__setitem__("home_dir", "/"), "must live under /export", "home outside export"),
            (lambda d: d["users"][0].__setitem__("permissions", {}), "must grant permissions on / only", "no root grant"),
            (lambda d: d["users"][0]["permissions"].__setitem__("/admin", sorted(MINIMAL_GRANTS)),
             "must grant permissions on / only", "a second grant path"),
            (lambda d: d["admins"][0].__setitem__("password", "hunter2"), "must be placeholders", "literal admin password"),
            (lambda d: d.__setitem__("admins", []), "non-empty admins list", "no admin"),
            (lambda d: d.__setitem__("users", []), "non-empty users list", "no user"),
        )
        for mutate, expect, label in cases:
            r(c, base, boot(mutate), expect=expect, label=label)
        r(c, base, base.replace('"version": 17', '"version": 17,', 1),
          expect="not valid JSON", label="broken JSON")

    # --- scripts/host-prep.sh, P3 layer --------------------------------------

    def test_hostprep_p3_mutations(self):
        base, r, c = read(HOSTPREP), self.assert_rejected, check_hostprep_p3
        six = "!= the six derived directories with owners/modes"
        r(c, base, base.replace('if [ "$HAVE_MARKER" -eq 0 ]; then', "if false; then", 1),
          expect="must gate P3 preparation on the identity marker", label="marker gate removed")
        r(c, base, base.replace("  exit 0\nfi\n", "fi\n", 1),
          expect="must stop after the top roots", label="no-marker run continues into P3")
        r(c, base, sub1(r'(ensure_derived_dir "\$ROOT/services/samba/state"[ \t]+)0([ \t]+)0',
                        r'\1"$UID_ARG"\2"$GID_ARG"', base),
          expect="ensure_derived_dir calls " + six, label="samba state owned by dev")
        r(c, base, sub1(r'(ensure_derived_dir "\$ROOT/services/sftpgo/config"[ \t]+)"\$UID_ARG"([ \t]+)"\$GID_ARG"([ \t]+)750',
                        r'\1"$UID_ARG"\2"$GID_ARG"\g<3>755', base),
          expect="ensure_derived_dir calls " + six, label="sftpgo config mode widened")
        r(c, base, sub1(r'(?m)^  check_existing_derived_dir "\$ROOT/services/samba/state"[^\n]*\n', "", base),
          expect="check_existing_derived_dir calls " + six, label="strict check dropped for one dir")
        r(c, base, base.replace('[ ! -L "$dir" ] || die "derived directory', '[ ! -L "$dir" ] || : "derived directory', 1),
          expect='a die carrying it): "derived directory', label="symlink refusal demoted")
        r(c, base, base.replace("refusing without automatic correction", "correcting automatically", 1),
          expect="a die carrying it): 'refusing without automatic correction'", label="auto-correction")
        r(c, base, base.replace("! -name sftpgo ! -name samba", "", 1),
          expect="P3 refusal missing: '! -name sftpgo ! -name samba'", label="services/ scan loosened")
        r(c, base, base.replace("! -name config ! -name state", "", 1),
          expect="P3 refusal missing: '! -name config ! -name state'", label="service dir scan loosened")
        r(c, base, base.replace("    READY=0\n", "    READY=1\n", 1),
          expect="must report a missing config file NOT READY: 'READY=0'", label="missing config is READY")
        # The NOT READY branch ends in `exit 1` right after its message —
        # since P3V optionally followed by the with-vpn hint (`--with-vpn`
        # only), which sits between the message and the exit. The same
        # mutation applies to both spellings of the branch.
        not_ready_exit = (r'(file services must not be started yet"\n'
                          r'(?:  if \[ "\$WITH_VPN" -eq 1 \]; then\n'
                          r'    err "with-vpn:[^\n]*\n  fi\n)?)  exit 1\n')
        r(c, base, sub1(not_ready_exit, lambda m: m.group(1) + "  exit 0\n", base),
          expect="NOT READY must exit 1", label="NOT READY exits 0")
        r(c, base, base.replace("command -v setpriv > /dev/null 2>&1 || die", "command -v setpriv > /dev/null 2>&1 || true", 1),
          expect="setpriv probe missing: 'command -v setpriv > /dev/null 2>&1 || die'", label="setpriv gate removed")
        r(c, base, base.replace('die "isolation probe failed', 'log "isolation probe failed', 1),
          expect='setpriv probe missing', label="isolation probe demoted")
        r(c, base, base.replace('chown "$ouid:$ogid" "$dir"', 'chown -R "$ouid:$ogid" "$dir"'),
          expect="carries forbidden short flag", label="recursive chown")
        r(c, base, base.replace('log "done. P3 prepared and ready;', 'rm -rf "$ROOT/services/sftpgo/state"\nlog "done. P3 prepared and ready;', 1),
          expect="must not run rm at all", label="recursive delete")
        r(c, base, base.replace('report_ready_file "$ROOT/services/samba/config/samba.yml"',
                                'cat "$ROOT/services/samba/config/samba.yml" >/dev/null\n'
                                'report_ready_file "$ROOT/services/samba/config/samba.yml"', 1),
          expect="must never read config values", label="config read")

    def test_hostprep_fix3_mutations(self):
        base, r, c = read(HOSTPREP), self.assert_rejected, check_hostprep_p3
        r(c, base, base.replace("    0|[1-9]*) return 0 ;;", "    0|[0-9]*) return 0 ;;", 1),
          expect="canonical_decimal as ^(0|[1-9][0-9]*)$", label="leading zeros accepted")
        for frag, label in (('canonical_decimal "$UID_ARG" || die', "--uid canonical check removed"),
                            ('canonical_decimal "$GID_ARG" || die', "--gid canonical check removed"),
                            ('canonical_decimal "$m_uid" || die', "marker uid canonical check removed"),
                            ('canonical_decimal "$m_gid" || die', "marker gid canonical check removed")):
            r(c, base, base.replace(frag, "true || die", 1),
              expect="exactly once per id", label=label)
        r(c, base, base.replace('is not a canonical decimal; write $(canonical_form_of "$UID_ARG")',
                                "is not a canonical decimal", 1),
          expect="must name the form to write", label="--uid refusal does not name the form")
        # The P1-inherited owner/mode readback of ensure_dir, fail-closed:
        # an unanswered stat must not turn into an "adjusted" mutation.
        r(c, base, base.replace("actual=$(stat -c '%u %g %a' \"$dir\") || die \"cannot stat '$dir'; refusing\"",
                                "actual=$(stat -c '%u %g %a' \"$dir\")", 1),
          expect="ensure_dir owner/mode readback must be fail-closed", label="ensure_dir stat unchecked")
        # Both symlink walks guard dirname: an absent/failing dirname left
        # the walk looping forever (measured: killed by a watchdog).
        r(c, base, base.replace(DIRNAME_GUARD, "", 1),
          expect="every dirname of the two symlink walks must be guarded",
          label="first dirname guard removed")
        r(c, base, base.replace(DIRNAME_GUARD, ""),
          expect="every dirname of the two symlink walks must be guarded",
          label="all dirname guards removed")

    def test_preflight_fix3_mutations(self):
        base, r, c = read(PREFLIGHT), self.assert_rejected, check_preflight
        # --- canonical decimal ----------------------------------------------
        r(c, base, base.replace("    0|[1-9]*) return 0 ;;", "    0|[0-9]*) return 0 ;;", 1),
          expect="is_canonical_decimal as ^(0|[1-9][0-9]*)$", label="leading zeros accepted")
        r(c, base, base.replace('is_canonical_decimal "$2" && return 0', "return 0", 1),
          expect="checked_id must refuse", label="checked_id accepts everything")
        r(c, base, base.replace('if checked_id "SFTPGo runtime uid" "$runtime_uid"; then',
                                "if true; then # form check removed", 1),
          expect="this id input must go through checked_id: SFTPGo runtime uid",
          label="runtime uid unchecked")
        r(c, base, base.replace("is not a canonical decimal; write %s",
                                "is not a canonical decimal", 1),
          expect="must name the canonical form", label="form to write not named")
        r(c, base, base.replace('is_canonical_decimal "$MARKER_UID" || fail_now', "true || true", 1),
          expect="the marker uid must be a canonical decimal", label="marker uid unchecked")
        # --- rendered root and actual mounts --------------------------------
        r(c, base, base.replace("MARKER=$RENDERED_ROOT/system/identity",
                                "MARKER=$HOST_PATH/system/identity", 1),
          expect="below the RENDERED root", label="marker below the CLI path again")
        r(c, base, base.replace('[ "$RENDERED_ROOT" != / ] || fail_now',
                                '[ "$RENDERED_ROOT" != "" ] || fail_now', 1),
          expect="a rendered root of / is refused", label="root / accepted")
        r(c, base, sub1(r'(?m)^  check_service_mounts "\$service"\n', "", base),
          expect="post-start compares the writer mounts with the exact whitelist",
          label="samba mounts not compared")
        r(c, base, base.replace('targets="/etc/g9s/files /data /export/home /export/workspaces"',
                                'targets="/etc/g9s/files /data"', 1),
          expect="the exact samba mount whitelist covers", label="export mounts not compared")
        # --- the tool of the local variant: one in-container config path ------
        header = "the preflight header must state"
        r(c, base, base.replace("the tool of the LOCAL install", "a tool for every install", 1),
          expect=header, label="header: the local variant is not stated")
        r(c, base, base.replace("declares no config binds", "declares its own config binds", 1),
          expect=header, label="header: the panel variant misdescribed")
        r(c, base, base.replace("this script does not apply to", "this script also serves", 1),
          expect=header, label="header: applicability to the panel variant widened")
        r(c, base, base.replace("invariants are held by the entrypoints of the containers",
                                "nothing holds the invariants there", 1),
          expect=header, label="header: where the panel invariants live is not stated")
        retired = "the retired config target"
        locate = "config bind is located by the panel path"
        r(c, base, base.replace("rendered_bind_source samba /etc/g9s/files",
                                "rendered_bind_source samba /etc/devbox-samba", 1),
          expect=retired, label="the retired Samba target reintroduced")
        r(c, base, base.replace("rendered_bind_source sftpgo /etc/g9s/files",
                                "rendered_bind_source sftpgo /etc/devbox-sftpgo", 1),
          expect=retired, label="the retired SFTPGo target reintroduced")
        r(c, base, base.replace("rendered_bind_source samba /etc/g9s/files",
                                "rendered_bind_source samba /etc/g9s/files.yml", 1),
          expect="Samba " + locate, label="Samba config bind located by another path")
        r(c, base, base.replace("rendered_bind_source sftpgo /etc/g9s/files",
                                "rendered_bind_source sftpgo /data", 1),
          expect="SFTPGo " + locate, label="SFTPGo config bind located by another path")
        r(c, base, base.replace('fail_now "rendered Compose samba must carry exactly one bind mount with target /etc/g9s/files"',
                                'fail_now "rendered Compose samba must carry a config bind"', 1),
          expect="a missing Samba config bind at /etc/g9s/files is a named refusal",
          label="missing Samba config bind refusal does not name the target")
        r(c, base, base.replace('fail_now "rendered Compose sftpgo must carry exactly one bind mount with target /etc/g9s/files"',
                                'fail_now "rendered Compose sftpgo must carry a config bind"', 1),
          expect="a missing SFTPGo config bind at /etc/g9s/files is a named refusal",
          label="missing SFTPGo config bind refusal does not name the target")
        r(c, base, base.replace('first_target=/etc/g9s/files\n      targets="/etc/g9s/files /var/lib/sftpgo',
                                'first_target=/etc/g9s/files\n      targets="/var/lib/sftpgo', 1),
          expect="the exact sftpgo mount whitelist covers", label="sftpgo config mount not compared")
        r(c, base, base.replace("samba:/etc/g9s/files) expected_source",
                                "samba:/etc/g9s/other) expected_source", 1),
          expect="the samba detail diagnostic names", label="samba detail label drifted")
        r(c, base, base.replace("sftpgo:/etc/g9s/files) expected_source",
                                "sftpgo:/etc/g9s/other) expected_source", 1),
          expect="the sftpgo detail diagnostic names", label="sftpgo detail label drifted")
        r(c, base, base.replace("sftpgo:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/sftpgo/config",
                                "sftpgo:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/samba/config", 1),
          expect="the sftpgo detail diagnostic names", label="sftpgo detail names the samba config")
        r(c, base, base.replace('{"type":"bind","source":($root + "/services/sftpgo/config"),"target":"/etc/g9s/files","read_only":true}',
                                '{"type":"bind","source":($root + "/services/sftpgo/config"),"target":"/etc/g9s/files","read_only":false}', 1),
          expect="the sftpgo config bind is read-only in the whitelist",
          label="whitelist allows a writable sftpgo config")
        # --- fix round 4: exact mount whitelist, bootstrap semantics, conflict
        r(c, base, base.replace('    check_rendered_mount_set "$mount_service"', "    : # skipped", 1),
          expect="compared with the exact whitelist before up", label="rendered mount set not checked")
        r(c, base, base.replace('for mount_service in devbox samba sftpgo; do',
                                'for mount_service in samba sftpgo; do', 1),
          expect="pre-up checks the rendered mount set of every file service",
          label="devbox mounts not checked pre-up")
        r(c, base, base.replace('{"type":"bind","source":($root + "/services/samba/config"),"target":"/etc/g9s/files","read_only":true}',
                                '{"type":"bind","source":($root + "/services/samba/config"),"target":"/etc/g9s/files","read_only":false}', 1),
          expect="the samba config bind is read-only in the whitelist",
          label="whitelist allows a writable config")
        r(c, base, base.replace('[ "$actual_mode" = "$expected_mode" ] || mark_mismatch "$service"',
                                '[ "$actual_mode" = "$expected_mode" ] || true', 1),
          expect="read-write drift of a running writer mount is a mismatch",
          label="mount mode not compared")
        r(c, base, base.replace('[ "$actual_set" != "$expected_set" ] || return 0', 'return 0', 1),
          expect="a writer whose actual mount set equals the whitelist is left alone",
          label="actual mount set not compared")
        r(c, base, base.replace('check_sftpgo_bootstrap_semantics "$bootstrap_file" || return 1',
                                ": # skipped", 1),
          expect="pre-up runs the host-side bootstrap semantic check",
          label="bootstrap semantics not checked")
        r(c, base, base.replace('if $user.home_dir != "/export" then "home-dir:\\($index)"',
                                'if false then "home-dir:\\($index)"', 1),
          expect="the bootstrap semantic filter must carry", label="home_dir check removed")
        r(c, base, base.replace('["admins", "users", "ip_lists", "version"]',
                                '["admins", "users", "ip_lists", "version", "groups"]', 1),
          expect="the bootstrap semantic filter must carry", label="an extra top-level section allowed")
        r(c, base, base.replace('["create_symlinks", "chmod", "chown", "*"]',
                                '["create_symlinks", "chown", "*"]', 1),
          expect="the bootstrap semantic filter must carry", label="chmod allowed in the bootstrap")
        r(c, base, base.replace('elif $parts[1] == "0" then "wildcard"',
                                'elif false then "wildcard"', 1),
          expect="the bootstrap semantic filter must carry", label="zero-length prefix allowed")
        r(c, base, base.replace('"home-dir:\\($index)"', '"home-dir:\\($user.username)"', 1),
          expect="may interpolate only an array index", label="bootstrap username leaked into a violation")
        r(c, base, base.replace('must have home_dir exactly /export', 'must have home_dir below /export', 1),
          expect="each bootstrap semantic violation is named", label="home_dir message changed")
        r(c, base, base.replace("2) mark_mismatch samba \"effective Samba '$parameter' has conflicting values",
                                "2) mark_not_proven samba \"effective Samba '$parameter' has conflicting values", 1),
          expect="a CONFIRMED conflict of an effective value is a mismatch",
          label="conflict only NOT PROVEN")
        r(c, base, sub1(r"(?m)^check_devbox_mount\n", "", base),
          expect="post-start compares the devbox root mount", label="devbox mount not compared")
        r(c, base, base.replace("inspect --format '{{json .Mounts}}'",
                                "inspect --format '{{json .NetworkSettings.Networks}}'", 1),
          expect="the ACTUAL container mounts are read", label="mounts not inspected")
        r(c, base, base.replace('error("rendered-devbox-root-count")', '""', 1),
          expect="exactly one devbox bind", label="devbox bind count unchecked")
        # --- the verified expressions and their forms -----------------------
        for name in ("STRUCT", "ONE", "PATHOPT", "GOVR", "SOVR", "BV", "BC"):
            with self.subTest(expression=name):
                r(c, base, base.replace(EXPRESSIONS[name], "(.auth | length > 0)", 1),
                  expect="the %s yq call must pass the verified expression" % name,
                  label="%s expression substituted" % name)
        r(c, base, base.replace("wide[[:space:]]+links", "wide links", 1),
          expect="carries a literal space", label="GOVR: literal space between the words")
        r(c, base, base.replace("force[[:space:]]+user", "force user", 1),
          expect="carries a literal space", label="SOVR: literal space between the words")
        r(c, base, base.replace('test("^[[:space:]]*path[[:space:]]*=")',
                                'test("^[ ]*path[ ]*=")', 1),
          expect="literal space inside a character class", label="PATHOPT: ASCII-space-only classes")
        r(c, base, base.replace('test("^[[:space:]]*path[[:space:]]*=")',
                                'test("^ *path *=")', 1),
          expect="must match whitespace with [[:space:]]", label="PATHOPT: no whitespace class")
        r(c, base, base.replace('ascii_downcase | gsub("[[:space:]]+"; " ")',
                                'ascii_downcase | sub("[[:space:]]+"; " ")'),
          expect="gsub, not sub", label="mirror replaces the first run only")
        r(c, base, base.replace('ascii_downcase | gsub("[[:space:]]+"; " ")',
                                "ascii_downcase", 1),
          expect="gsub, not sub", label="mirror normalization removed in one filter")
        # --- required effective Samba values --------------------------------
        r(c, base, sub1(r'(?m)^  require_samba_testparm "wide links" "No"\n', "", base),
          expect="required effective Samba values must be exactly", label="wide links not required")
        r(c, base, base.replace('require_samba_testparm "create mask" "0664"',
                                'require_samba_testparm "create mask" "0644"', 1),
          expect="required effective Samba values must be exactly", label="required create mask weakened")
        r(c, base, base.replace('require_samba_testparm "fruit:nfs_aces" "no"',
                                'require_samba_testparm "fruit:nfs_aces" "yes"', 1),
          expect="required effective Samba values must be exactly", label="required nfs_aces inverted")
        r(c, base, base.replace('0) [ "$TESTPARM_VALUE" = "$required" ] || mark_mismatch samba',
                                '0) [ "$TESTPARM_VALUE" = "$required" ] || mark_not_proven samba', 1),
          expect="required effective value is ENFORCED", label="required value only NOT PROVEN")
        # --- effective share composition ------------------------------------
        r(c, base, sub1(r"(?m)^  check_effective_share\n", "", base),
          expect="post-start verifies the effective share composition", label="share composition not checked")
        r(c, base, base.replace('if [ "$EFFECTIVE_SHARE_COUNT" -ne 1 ]; then',
                                'if [ "$EFFECTIVE_SHARE_COUNT" -lt 1 ]; then', 1),
          expect="exactly one effective share section", label="several shares accepted")
        r(c, base, base.replace('if [ "$EFFECTIVE_SHARE_PATH" = /export ]; then path_ok=1',
                                'if true; then path_ok=1', 1),
          expect="effective share must be rooted at /export", label="another export root accepted")
        r(c, base, base.replace('elif [ "$EFFECTIVE_SHARE_NAME" = "$SOURCE_SHARE_NAME" ]; then',
                                "if false; then", 1),
          expect="effective share name must be the source config's", label="another share name accepted")
        r(c, base, base.replace('conflict) mark_mismatch "$service" "effective share',
                                'conflict) mark_not_proven "$service" "effective share', 1),
          expect="a CONFIRMED conflict of the effective share path is a mismatch",
          label="conflicting share path only NOT PROVEN")
        r(c, base, base.replace('case "$name" in global|printers|print\\$) in_share=0; continue ;; esac',
                                'case "$name" in global) in_share=0; continue ;; esac', 1),
          expect="print-service sections are not shares", label="print sections counted as shares")
        r(c, base, base.replace("SOURCE_SHARE_NAME=$(printf '%s\\n' \"$share_name_json\"",
                                "SOURCE_SHARE_NAME=$share_name_json # unchecked", 1),
          expect="the source share name is read with the pinned-image yq",
          label="source share name not type-checked")
        r(c, base, base.replace("'.share[0].name' /cfg/samba.yml", "'\"devbox\"' /cfg/samba.yml", 1),
          expect="outside the non-secret forms", label="source share name hardcoded")
        # --- bootstrap validation and load signal ---------------------------
        r(c, base, base.replace('"${yq_bs_cmd[@]}" -e \'', '"${yq_bs_cmd[@]}" --output-format=json e \'', 1),
          expect="in the -e form", label="bootstrap predicate in the JSON form (false exits 0)")
        r(c, base, base.replace('[ "$admins" -ge 1 ] || record_fail', '[ "$admins" -ge 0 ] || record_fail', 1),
          expect="at least one admin is required", label="zero admins accepted")
        r(c, base, sub1(r'(?m)^  \[ "\$ip_lists" -ge 1 \] \|\| record_fail[^\n]*\n', "", base),
          expect="at least one allow-list entry is required", label="empty allow list accepted")
        r(c, base, base.replace('*"unable to load initial data"*)\n      mark_mismatch "$service" "SFTPGo bootstrap not loaded',
                                '*"unable to load initial data"*)\n      mark_not_proven "$service" "SFTPGo bootstrap not loaded', 1),
          expect="bootstrap failure line of the container log blocks sftpgo",
          label="failed load does not block the writer")
        r(c, base, base.replace('mark_not_proven "$service" "the SFTPGo container log since its start carries neither',
                                'log "the SFTPGo container log since its start carries neither', 1),
          expect="without a load signal nothing proves the load", label="absent signal would be a PASS")
        r(c, base, base.replace('--no-log-prefix --since "$started_at" sftpgo', "--no-log-prefix sftpgo", 1),
          expect="only the log since THIS container start decides", label="the whole log decides")
        r(c, base, base.replace('*"data loaded from file"*', '*"initial data loaded"*', 1),
          expect="a positive load signal is logged", label="positive signal changed")
        # --- Compose project flag, force-group lookup, phase -----------------
        r(c, base, base.replace('COMPOSE_CMD+=(-p "$PROJECT")', 'COMPOSE_CMD+=(--project "$PROJECT")', 1),
          expect="the Compose project name is passed as -p", label="--project instead of -p")
        r(c, base, base.replace('if [ -n "$PROJECT" ]; then COMPOSE_CMD+=(-p "$PROJECT"); fi\n', "", 1),
          expect="the Compose project name is passed as -p", label="project flag dropped")
        r(c, base, base.replace("select(.group == $group)", "select(.user == $force_group)"),
          expect="the force group resolves against the auth GROUP field",
          label="force group looked up by user name")
        r(c, base, base.replace('[ "$PHASE" = pre-up ] || [ "$PHASE" = post-start ] || usage',
                                'case "$PHASE" in pre-up|post-start) ;; *) usage ;; esac', 1),
          expect="the phase argument is compared exactly", label="phase pattern matched case-insensitively")
        # --- secret boundary of the extended surface ------------------------
        r(c, base, base.replace(EXPRESSIONS["BC"], '{"admins": [.admins[].username]}', 1),
          expect="outside the non-secret forms", label="bootstrap usernames extracted")
        r(c, base, base.replace("'.share[0].name' /cfg/samba.yml", "'.share[0].options' /cfg/samba.yml", 1),
          expect="outside the non-secret forms", label="share options extracted instead of the name")
        r(c, base, base.replace("/bs/bootstrap.json > /dev/null 2>&1", "/bs/bootstrap.json", 1),
          expect="parser output must be suppressed", label="bootstrap parser output not suppressed")
        r(c, base, base.replace('-v "$config_dir:/bs:ro"', '-v "$config_dir:/bs:rw"', 1),
          expect=":/bs:ro", label="bootstrap exposed writable")
        r(c, base, base.replace('mounts_json=$("${DOCKER_CMD[@]}" inspect',
                                'mounts=$("${DOCKER_CMD[@]}" inspect', 1),
          expect="must carry the raw-capture suffix", label="mount list captured without the suffix")
        r(c, base, base.replace('mounts_json=$("${DOCKER_CMD[@]}" inspect',
                                'configured_user=$("${DOCKER_CMD[@]}" inspect', 1),
          expect="must not be captured under a plain name", label="mount list captured under a plain name")

    # --- scripts/p3-uid-preflight.sh, stable contracts ------------------------

    def test_preflight_mutations(self):
        base, r, c = read(PREFLIGHT), self.assert_rejected, check_preflight
        not_proven = 'echo "RESULT: NOT PROVEN — services: '
        r(c, base, base + '\necho "RESULT: OK-ISH"\n',
          expect="RESULT vocabulary is closed", label="unknown RESULT value")
        r(c, base, base.replace(not_proven, 'echo "OUTCOME: NOT PROVEN — services: ', 1),
          expect="must be able to report RESULT: NOT PROVEN", label="NOT PROVEN outcome removed")
        r(c, base, base.replace('  echo "RESULT: PASS"\n  exit 0\n', '  echo "RESULT: PASS"\n  exit 1\n', 1),
          expect="RESULT: PASS must be followed by exit 0", label="PASS exits 1")
        r(c, base, base.replace(not_proven + '$NOT_PROVEN_SERVICES"\n  exit 1',
                                not_proven + '$NOT_PROVEN_SERVICES"\n  exit 0', 1),
          expect="must be followed by exit 1", label="NOT PROVEN exits 0")
        r(c, base, base.replace("$0 pre-up|post-start --compose", "$0 pre-up --compose", 1),
          expect="must name both phases", label="phase dropped from usage")
        r(c, base, base.replace("testparm -sv", "testparm -s"),
          expect="must use testparm -sv", label="readback without -v")
        r(c, base, base.replace('getent passwd "$effective_force_user"', 'id -u "$effective_force_user"', 1),
          expect="read with getent passwd", label="identity readback replaced")
        r(c, base, base.replace('"${COMPOSE_CMD[@]}" stop "$service"', '"${DOCKER_CMD[@]}" stop "$service"', 1),
          expect="not raw docker", label="writer stopped through raw docker")
        r(c, base, base.replace('"${COMPOSE_CMD[@]}" stop "$service"', 'docker stop "$CONTAINER_ID"', 1),
          expect="through the Compose command array", label="writer stopped by container id")
        r(c, base, base.replace('case " $MISMATCH_SERVICES " in', 'case " $NOT_PROVEN_SERVICES " in', 1),
          expect="guarded by the MISMATCH list only", label="NOT PROVEN blocks a writer")
        r(c, base, sub1(r"(?m)^\s*append_service BLOCK_FAILED_SERVICES \"\$service\"\n", "", base),
          expect="a failed writer stop must stay visible", label="failed stop silent")
        # The auth projection is edited by a parallel fix-round: mutate
        # whatever spelling the file carries, never a hardcoded one.
        auth_map = re.search(r"\.auth\s*\|\s*map\(\{[^}]*\}\)", base).group(0)
        r(c, base, base.replace(auth_map, '.auth | map({"user": .user, "uid": .uid, "gid": .gid, '
                                             '"group": .group, "password": .password})', 1),
          expect="projects the non-identity field 'password'", label="auth projection widened")
        r(c, base, base.replace(auth_map, '.auth | map({"user": .user, "uid": .password})', 1),
          expect="projects the non-identity field", label="password under an identity name")
        r(c, base, base.replace(auth_map, ".auth", 1),
          expect="must project identity fields only", label="auth projection removed")
        # Object keys are quoted strings in every yq/jq expression: the
        # target image's yq returned a lexer error for the pre-fix bare
        # keys of the WARN-only audit, and the {a,b} shorthand does not
        # lex either. Both spellings below are the rejected idioms.
        for key in ("guestok_not_no", "empty_validusers", "empty_password"):
            r(c, base, sub1(r'"(%s)": \(' % key, r"\1: (", base),
              expect="yq object keys must be quoted strings",
              label="bare key %s in the WARN-only audit" % key)
        r(c, base, base.replace(auth_map, ".auth | map({user,uid,gid,group})", 1),
          expect="yq object keys must be quoted strings", label="shorthand auth projection")
        r(c, base, base.replace(auth_map, '.auth | map({user: .user, "uid": .uid})', 1),
          expect="yq object keys must be quoted strings", label="bare key in the auth projection")
        r(c, base, base.replace("jq -er '.guestok_not_no | numbers'",
                                "jq -er '{guestok_not_no, empty_validusers} | .guestok_not_no | numbers'", 1),
          expect="jq object keys must be quoted strings", label="shorthand in a jq filter")
        r(c, base, base.replace(
            "\"empty_password\": ([(.auth // [])[] | select(((.password // \"\") == \"\") and "
            "((.password_file // \"\") == \"\"))] | length)",
            "\"empty_password\": ([(.auth // [])[] | .password] | length)", 1),
          expect="no yq expression may emit a password field", label="audit emits passwords")
        r(c, base, base.replace("  SAMBA_IMAGE=\n", '  log "rendered: $RENDERED_JSON"\n  SAMBA_IMAGE=\n', 1),
          expect="a raw readback capture must never be printed", label="rendered JSON printed")
        r(c, base, base.replace("HOST_PATH=$HOST_PATH_ARG\n", 'cat "$ENV_FILE" >/dev/null\nHOST_PATH=$HOST_PATH_ARG\n', 1),
          expect="env file is passed to Compose and never opened", label="env file opened")
        r(c, base, base.replace(':/cfg:ro"', ':/cfg:rw"', 1),
          expect="expose its file read-only", label="config exposed writable")
        r(c, base, base.replace("' /cfg/samba.yml 2>/dev/null", "' /cfg/samba.yml", 1),
          expect="parser output must be suppressed", label="yq stderr not suppressed")
        r(c, base, base.replace("jq -er '.guestok_not_no | numbers'", "jq -er '.auth[].password'", 1),
          expect="no jq filter may read a password field", label="jq reads a password")
        r(c, base, base.replace("jq -er '.empty_password | numbers' 2>/dev/null", "jq -er '.empty_password | numbers'", 1),
          expect="jq stderr must be suppressed", label="jq stderr not suppressed")

    # --- .env.example ---------------------------------------------------------

    def test_env_example_p3_mutations(self):
        base, r, c = read(".env.example"), self.assert_rejected, check_env_example_p3
        for key in P3_KEYS:
            r(c, base, sub1(r"(?m)^%s=[^\n]*\n" % key, "", base),
              expect="missing P3 key: %s" % key, label="%s removed" % key)
        r(c, base, base.replace("DEVBOX_SMB_BIND=10.0.0.100", "DEVBOX_SMB_BIND=192.168.1.50", 1),
          expect="introduces an address outside the P1 example style", label="new literal address")
        r(c, base, base.replace("DEVBOX_WEBDAV_PORT=8081", "DEVBOX_WEBDAV_PORT=webdav", 1),
          expect="DEVBOX_WEBDAV_PORT must be numeric", label="non-numeric port")
        r(c, base, base.replace("DEVBOX_WEBDAV_BIND=10.0.0.100", "DEVBOX_WEBDAV_BIND=", 1),
          expect="must show a non-empty value", label="empty bind")

# ---------------------------------------------------------------------------
# 3. Behavioral checks (local tools; NOT PROVEN when tools are absent).
# ---------------------------------------------------------------------------

def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load_render_module():
    spec = importlib.util.spec_from_file_location(
        "g9s_devbox_render", os.path.join(REPO_ROOT, RENDER))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RenderBehavior(ProbeMixin, unittest.TestCase):
    """render.py driven as a CLI on a TEMP COPY of deploy/ (its paths derive
    from its own __file__, so the copy is the measured instance). The
    repository's deploy/compose.yml is asserted untouched at cleanup."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-render-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.deploy = os.path.join(self.tmp, "deploy")
        shutil.copytree(os.path.join(REPO_ROOT, "deploy"), self.deploy)
        self.target = os.path.join(self.deploy, "compose.yml")
        self.panel_target = os.path.join(self.deploy, "compose.panel.yml")
        self.vpn_target = os.path.join(self.deploy, "compose.vpn.yml")
        self.vpn_panel_target = os.path.join(self.deploy, "compose.vpn.panel.yml")
        self.model = os.path.join(self.deploy, "compose.model.yml")
        with open(self.target, "rb") as fh:
            self.pristine = fh.read()
        with open(self.panel_target, "rb") as fh:
            self.pristine_panel = fh.read()
        with open(self.vpn_target, "rb") as fh:
            self.pristine_vpn = fh.read()
        with open(self.vpn_panel_target, "rb") as fh:
            self.pristine_vpn_panel = fh.read()
        with open(self.model, "rb") as fh:
            self.pristine_model = fh.read()
        for rel in sorted(ALL_VARIANT_FILES.values()):
            repo_file = os.path.join(REPO_ROOT, rel)
            repo_digest = sha256_file(repo_file)
            self.addCleanup(lambda rel=rel, repo_file=repo_file, repo_digest=repo_digest:
                            self.assertEqual(sha256_file(repo_file), repo_digest,
                                             "the harness wrote the repository's %s" % rel))

    def render(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.deploy, "render.py")] + list(args),
            capture_output=True, cwd=self.tmp)

    def drift(self, path=None):
        with open(path or self.target, "ab") as fh:
            fh.write(b"# hand edit\n")

    def restore(self, path, payload):
        with open(path, "wb") as fh:
            fh.write(payload)

    # (variant, generated file in the temp copy, its pristine bytes): the
    # two no-VPN variants first, then the two VPN variants (P3V) — all four
    # are materialized by the one table and byte-compared by --check.
    def variants(self):
        return (("standalone", self.target, self.pristine),
                ("panel", self.panel_target, self.pristine_panel),
                ("with-vpn", self.vpn_target, self.pristine_vpn),
                ("with-vpn-panel", self.vpn_panel_target, self.pristine_vpn_panel))

    def test_check_passes_on_the_pristine_copy(self):
        proc = self.render("--check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # One OK line per materialized variant (four since P3V), each
        # naming its file.
        self.assertEqual(proc.stdout.count(b"OK "), len(ALL_VARIANT_FILES), proc.stdout)
        for _variant, path, _payload in self.variants():
            self.assertIn(("OK %s  sha256=" % path).encode("utf-8"), proc.stdout)

    def test_stdout_render_is_byte_identical_to_the_file(self):
        for variant, path, payload in self.variants():
            with self.subTest(variant=variant):
                out = self.render(variant)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(out.stdout, payload)
                self.assertIn(("# Variant: %s\n" % variant).encode("utf-8"), out.stdout)

    def test_manual_edit_is_detected(self):
        # Stand control: the same copy passes --check BEFORE the edit, so the
        # nonzero rc below measures the edit and nothing else. Each variant
        # file is drifted on its own: --check names the drifted file.
        self.assertEqual(self.render("--check").returncode, 0)
        for variant, path, payload in self.variants():
            with self.subTest(variant=variant):
                self.drift(path)
                proc = self.render("--check")
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(b"DIFFERS", proc.stderr)
                self.assertIn(("DIFFERS %s (variant %s)" % (path, variant)).encode("utf-8"),
                              proc.stderr)
                self.restore(path, payload)
                self.assertEqual(self.render("--check").returncode, 0)

    def test_write_restores_and_is_idempotent(self):
        for variant, path, payload in self.variants():
            with self.subTest(variant=variant):
                self.drift(path)
                self.assertEqual(self.render("--check").returncode, 1,
                                 "precondition: the copy must be drifted before --write")
                written = self.render(variant, "--write")
                self.assertEqual(written.returncode, 0, written.stderr)
                self.assertIn(b"written", written.stdout)
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(), payload)
                self.assertEqual(self.render("--check").returncode, 0)
                again = self.render(variant, "--write")
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertIn(b"unchanged", again.stdout)
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(), payload)

    def test_write_of_one_variant_leaves_the_other_untouched(self):
        """`standalone --write` rewrites compose.yml only: a drifted panel
        file stays drifted (and named) until its own write."""
        self.drift(self.panel_target)
        written = self.render("standalone", "--write")
        self.assertEqual(written.returncode, 0, written.stderr)
        with open(self.panel_target, "rb") as fh:
            self.assertEqual(fh.read(), self.pristine_panel + b"# hand edit\n")
        check = self.render("--check")
        self.assertEqual(check.returncode, 1, check.stderr)
        self.assertIn(b"DIFFERS %s (variant panel)" % self.panel_target.encode("utf-8"),
                      check.stderr)
        self.assertNotIn(b"DIFFERS %s " % self.target.encode("utf-8"), check.stderr)
        self.assertEqual(self.render("panel", "--write").returncode, 0)
        self.assertEqual(self.render("--check").returncode, 0)

    def test_list_is_exactly_the_four_variants(self):
        out = self.render("--list")
        self.assertEqual(out.returncode, 0, out.stderr)
        # The two no-VPN variants and the two VPN variants (P3V), and
        # nothing else (the order is the table's, not a contract).
        self.assertEqual(sorted(out.stdout.decode().split()),
                         ["panel", "standalone", "with-vpn", "with-vpn-panel"])
        self.assertEqual(len(out.stdout.decode().split()), len(ALL_VARIANT_FILES))

    def test_unknown_variant_is_a_usage_error(self):
        out = self.render("no-such-variant")
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertIn(b"invalid choice", out.stderr)

    def test_model_directive_error_is_a_render_error(self):
        with open(self.model, "a", encoding="utf-8") as fh:
            fh.write("#@ variant no-such-variant\n  vpn:\n    image: x\n")
        proc = self.render("--check")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"unknown variant", proc.stderr)

    def test_no_local_module_shadows_the_stdlib(self):
        # A module named like a stdlib import inside deploy/ (the script's
        # own directory) would be picked up before the stdlib.
        names, problems = imported_modules(read(RENDER))
        self.assertEqual(problems, [])
        local = set(os.listdir(self.deploy))
        self.assertEqual(sorted(n for n in names if n and (n + ".py") in local), [])

    # --- fix round 3: the two reproduced edge defects and their controls ----

    def reset_model(self):
        with open(self.model, "wb") as fh:
            fh.write(self.pristine_model)

    def append_model(self, text):
        with open(self.model, "a", encoding="utf-8") as fh:
            fh.write(text)

    def test_indented_directive_is_rejected_with_column_0(self):
        self.append_model("  #@ variant standalone\n")
        proc = self.render("--check")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"column 0", proc.stderr)
        out = self.render("standalone")
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertEqual(self.render("standalone", "--write").returncode, 2)
        with open(self.target, "rb") as fh:
            self.assertEqual(fh.read(), self.pristine, "a render error must not write")

    def test_indented_directive_inside_a_block_scalar_is_kept_verbatim(self):
        marker = "        #@ keep me\n"
        self.assertNotIn(marker, self.pristine_model.decode("utf-8"))
        model = self.pristine_model.decode("utf-8").replace(
            "        set -eu\n", "        set -eu\n" + marker, 1)
        self.assertIn(marker, model, "the marker must land inside the sftpgo entrypoint scalar")
        with open(self.model, "w", encoding="utf-8") as fh:
            fh.write(model)
        out = self.render("standalone")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(("        set -eu\n" + marker).encode("utf-8"), out.stdout)
        # Every generated file predates the line, so the check reports drift
        # until EACH variant is written (one write covers one file only).
        self.assertEqual(self.render("--check").returncode, 1)
        written_after = {}
        for variant, _path, _payload in self.variants():
            with self.subTest(written=variant):
                rendered = self.render(variant)
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                self.assertIn(("        set -eu\n" + marker).encode("utf-8"), rendered.stdout)
                self.assertEqual(self.render(variant, "--write").returncode, 0)
                still = self.render("--check")
                for other, other_path, _payload in self.variants():
                    line = b"DIFFERS %s (variant %s)" % (other_path.encode("utf-8"),
                                                         other.encode("utf-8"))
                    if other == variant or other in written_after:
                        self.assertNotIn(line, still.stderr)
                    else:
                        self.assertIn(line, still.stderr)
                written_after[variant] = True
                # The check is green only once the last variant is written.
                self.assertEqual(still.returncode,
                                 0 if len(written_after) == len(self.variants()) else 1,
                                 still.stderr)
        for _variant, path, _payload in self.variants():
            with open(path, "rb") as fh:
                self.assertIn(marker.encode("utf-8"), fh.read())

    def test_bom_at_the_start_is_rejected(self):
        with open(self.model, "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + self.pristine_model)
        proc = self.render("--check")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"byte order mark", proc.stderr)
        for variant, path, payload in self.variants():
            with self.subTest(variant=variant):
                self.assertEqual(self.render(variant).returncode, 2)
                self.assertEqual(self.render(variant, "--write").returncode, 2)
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(), payload,
                                     "a render error must not write %s" % path)

    def test_model_only_directive_errors_exit_2(self):
        cases = (
            ("model-only-inside-variant", "#@ variant standalone\n#@ model-only\n#@ end\n",
             b"nested model-only block"),
            ("variant-inside-model-only", "#@ model-only\n#@ variant standalone\n#@ end\n",
             b"nested variant"),
            ("unclosed-model-only", "#@ model-only\n# only\n", b"unclosed model-only block"),
            ("end-without-open", "#@ end\n", b"without an open variant"),
            ("trailing-space-model-only", "#@ model-only \n", b"malformed directive"),
        )
        for label, addition, message in cases:
            with self.subTest(case=label):
                self.reset_model()
                self.append_model(addition)
                proc = self.render("--check")
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn(message, proc.stderr)

    def test_crlf_model_renders_with_crlf_line_endings(self):
        with open(self.model, "wb") as fh:
            fh.write(self.pristine_model.replace(b"\n", b"\r\n"))
        out = self.render("standalone")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue(out.stdout.endswith(b'      max-file: "3"\r\n'), repr(out.stdout[-30:]))
        self.assertNotIn(b"single hand-maintained", out.stdout)
        # The materialized LF files differ, the writes converge to CRLF
        # (each variant file on its own); the check stays red until every
        # variant is written.
        self.assertEqual(self.render("--check").returncode, 1)
        rendered = {}
        for variant, path, _payload in self.variants():
            self.assertEqual(self.render(variant, "--write").returncode, 0, variant)
            rendered[variant] = self.render(variant)
            self.assertEqual(rendered[variant].returncode, 0, rendered[variant].stderr)
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), rendered[variant].stdout, variant)
            self.assertNotIn(b"single hand-maintained", rendered[variant].stdout)
        self.assertEqual(self.render("--check").returncode, 0)
        with open(self.target, "rb") as fh:
            self.assertEqual(fh.read(), out.stdout)
        panel = self.render("panel")
        self.assertEqual(panel.returncode, 0, panel.stderr)
        self.assertTrue(panel.stdout.endswith(b'      max-file: "3"\r\n'), repr(panel.stdout[-30:]))

    # Behaviour mutations of the probes themselves: a mutated render.py in a
    # temp copy reproduces the pre-fix behaviour, which is what makes the
    # probes above sensitive to it. The repository's deploy/ is untouched.

    RENDER_MUTANTS = {
        "no-column-0-check": ('if indent and body.lstrip(" \\t").startswith("#@"):',
                              'if indent and body.lstrip(" \\t").startswith("#@") and False:'),
        "no-bom-check": ("if model_text.startswith(BYTE_ORDER_MARK):",
                         "if model_text.startswith(BYTE_ORDER_MARK) and False:"),
        "no-model-only-filter": (
            "        if model_only or (active_variants and variant not in active_variants):",
            "        if (active_variants and variant not in active_variants):"),
        "no-block-scalar-tracking": (
            "        if scalar_indent is not None and (not body.strip() or indent > scalar_indent):",
            "        if scalar_indent is not None and False:"),
        # The name list of a shared block (`#@ variant A,B`) read as its
        # first name only: the block drops out of every other named variant.
        "first-name-only": (
            "                names = [name.strip() for name in match.group(1).split(\",\")]",
            "                names = [match.group(1).split(\",\")[0].strip()]"),
    }

    def mutant_deploy(self, name):
        old, new = self.RENDER_MUTANTS[name]
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-rendermut-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        deploy = os.path.join(tmp, "deploy")
        shutil.copytree(os.path.join(REPO_ROOT, "deploy"), deploy)
        source = read(RENDER)
        self.assertEqual(source.count(old), 1, "the mutation must apply exactly once")
        with open(os.path.join(deploy, "render.py"), "w", encoding="utf-8") as fh:
            fh.write(source.replace(old, new, 1))
        return deploy

    def mutant_render(self, deploy, *args):
        return subprocess.run(
            [sys.executable, os.path.join(deploy, "render.py")] + list(args),
            capture_output=True)

    def test_control_pre_fix_indented_directive_slipped_into_the_output(self):
        deploy = self.mutant_deploy("no-column-0-check")
        with open(os.path.join(deploy, "compose.model.yml"), "a", encoding="utf-8") as fh:
            fh.write("  #@ variant standalone\n  extra:\n    image: leaked\n  #@ end\n")
        proc = self.mutant_render(deploy, "standalone")
        self.assertEqual(proc.returncode, 0, "pre-fix: an indented directive was not an error")
        self.assertIn(b"  #@ variant standalone\n", proc.stdout)  # the directive line leaked
        self.assertIn(b"  extra:\n", proc.stdout)  # ... and its body is shared by all variants
        self.assertIn(b"  #@ end\n", proc.stdout)
        # The real renderer on the very same addition refuses it.
        self.append_model("  #@ variant standalone\n  extra:\n    image: leaked\n  #@ end\n")
        self.assertEqual(self.render("standalone").returncode, 2)
        self.assertIn(b"column 0", self.render("standalone").stderr)

    def test_control_pre_fix_bom_gave_a_green_check(self):
        """Pre-fix, with the model header of that time (no model-only
        directive on line 1), the BOM was an ordinary character: the banner
        was emitted BEFORE it, so the generated file carried the BOM after
        the banner and the byte-wise --check was green. The real renderer
        refuses the same model with a named RenderError instead."""
        # The pre-fix header: the model-only directive lines did not exist.
        pre_fix_model = self.pristine_model.decode("utf-8")
        for directive in ("#@ model-only\n", "#@ end\n"):
            self.assertIn(directive, pre_fix_model)
            pre_fix_model = pre_fix_model.replace(directive, "", 1)
        payload = b"\xef\xbb\xbf" + pre_fix_model.encode("utf-8")
        deploy = self.mutant_deploy("no-bom-check")
        with open(os.path.join(deploy, "compose.model.yml"), "wb") as fh:
            fh.write(payload)
        written = self.mutant_render(deploy, "standalone", "--write")
        self.assertEqual(written.returncode, 0, written.stderr)
        with open(os.path.join(deploy, "compose.yml"), "rb") as fh:
            generated = fh.read()
        banner_end = self.pristine.index(b"#\n") + 2
        self.assertTrue(generated.startswith(self.pristine[:banner_end] + b"\xef\xbb\xbf"),
                        "the banner came first, the BOM landed after it")
        # Every other variant is written by the same pre-fix generator (each
        # variant file carries the BOM after its banner), so the byte-wise
        # check below is the check of ALL the files the generator left
        # behind — not of the standalone file alone.
        for variant, path, pristine in self.variants()[1:]:
            with self.subTest(variant=variant):
                written = self.mutant_render(deploy, variant, "--write")
                self.assertEqual(written.returncode, 0, written.stderr)
                with open(os.path.join(deploy, os.path.basename(path)), "rb") as fh:
                    generated = fh.read()
                banner_end = pristine.index(b"#\n") + 2
                self.assertTrue(generated.startswith(pristine[:banner_end] + b"\xef\xbb\xbf"),
                                "the %s file too: the banner came first, the BOM after it"
                                % variant)
        check = self.mutant_render(deploy, "--check")
        self.assertEqual(check.returncode, 0,
                         "pre-fix: the byte-wise check was green although the generated "
                         "file carries a BOM after its banner (compose rejects it — "
                         "see test_bom_generated_file_fails_compose)")
        # Paired control: the real renderer on the same model.
        with open(self.model, "wb") as fh:
            fh.write(payload)
        proc = self.render("--check")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"byte order mark", proc.stderr)

    def test_control_bom_on_the_current_header_is_not_a_false_green(self):
        """With the F3 header (line 1 IS the model-only directive) dropping
        the BOM check would not even render: the directive no longer matches
        and the failure surfaces later as a misleading `#@ end without an
        open variant`. The explicit BOM check is what names the defect."""
        deploy = self.mutant_deploy("no-bom-check")
        with open(os.path.join(deploy, "compose.model.yml"), "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + self.pristine_model)
        proc = self.mutant_render(deploy, "--check")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"without an open variant", proc.stderr)
        self.assertNotIn(b"byte order mark", proc.stderr)
        with open(self.model, "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + self.pristine_model)
        real = self.render("--check")
        self.assertEqual(real.returncode, 2, real.stderr)
        self.assertIn(b"byte order mark", real.stderr)

    def test_bom_generated_file_fails_compose(self):
        """Why the false green mattered: the pre-fix generator put the banner
        BEFORE the model, so the model's BOM ended up after the banner — and
        Compose refuses that file. (A BOM at the very first byte is legal
        YAML and is accepted; the defect is precisely the BOM after the
        banner. The refusal wording is version dependent: measured on
        Compose v5.8.1 as `additional properties '<BOM># g9s-devbox — ...'
        not allowed`; the node run of the review measured a YAML document
        start error on v5.7.1.)"""
        if not shutil.which("docker"):
            self.not_proven("docker CLI not found; the compose-side BOM control is NOT PROVEN")
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-bomcompose-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        banner_end = self.pristine.index(b"#\n") + 2
        plain = os.path.join(tmp, "plain.yml")
        bom = os.path.join(tmp, "bom-after-banner.yml")
        with open(plain, "wb") as fh:
            fh.write(self.pristine)
        with open(bom, "wb") as fh:
            fh.write(self.pristine[:banner_end] + b"\xef\xbb\xbf" + self.pristine[banner_end:])
        env = write_env(VALID_ENV)
        try:
            good = compose_run(env, plain, "--format", "json")
            self.assertEqual(good.returncode, 0, good.stderr)
            bad = compose_run(env, bom, "--format", "json")
            self.assertNotEqual(bad.returncode, 0,
                                "a BOM after the banner must break compose config "
                                "(stderr: %s)" % bad.stderr[:200])
        finally:
            os.unlink(env)

    def test_control_model_only_filter_is_load_bearing(self):
        out = self.render("standalone")
        self.assertEqual(out.returncode, 0, out.stderr)
        for frag in (b"single hand-maintained source of truth", b"Do not run this file directly"):
            self.assertNotIn(frag, out.stdout)
        deploy = self.mutant_deploy("no-model-only-filter")
        proc = self.mutant_render(deploy, "standalone")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"single hand-maintained source of truth", proc.stdout)
        self.assertIn(b"Do not run this file directly with docker compose", proc.stdout)

    def test_control_name_list_is_load_bearing(self):
        """Behaviour mutation of the probes above: a renderer that reads only
        the FIRST name of a `#@ variant A,B` block drops the block from every
        other named variant — the panel file loses its declared keys, both
        VPN files lose the local or panel delivery — and the byte-wise
        --check names each drifted file while the standalone file, named
        first in every block it shares, stays green. The real renderer keeps
        every name (test_check_passes_on_the_pristine_copy)."""
        deploy = self.mutant_deploy("first-name-only")
        proc = self.mutant_render(deploy, "--check")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout.count(b"OK "), 1, proc.stdout)
        self.assertIn(b"OK %s  sha256=" % os.path.join(deploy, "compose.yml").encode("utf-8"),
                      proc.stdout)
        # The paths render.py names are relative to its own directory: the
        # temp copy of deploy/, not the repository root.
        drifted = [os.path.join(deploy, os.path.basename(rel))
                   for rel in sorted(ALL_VARIANT_FILES.values()) if rel != GENERATED]
        self.assertEqual(len(drifted), 3)
        for path in drifted:
            with self.subTest(drifted=path):
                self.assertIn(b"DIFFERS %s " % path.encode("utf-8"), proc.stderr)
        # Paired control: the same pristine copy under the real renderer.
        self.assertEqual(self.render("--check").returncode, 0)

    def test_control_block_scalar_tracking_is_load_bearing(self):
        marker = "        #@ keep me\n"
        model = self.pristine_model.decode("utf-8").replace(
            "        set -eu\n", "        set -eu\n" + marker, 1)
        with open(self.model, "w", encoding="utf-8") as fh:
            fh.write(model)
        good = self.render("standalone")
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn(marker.encode("utf-8"), good.stdout)
        deploy = self.mutant_deploy("no-block-scalar-tracking")
        with open(os.path.join(deploy, "compose.model.yml"), "w", encoding="utf-8") as fh:
            fh.write(model)
        bad = self.mutant_render(deploy, "standalone")
        self.assertEqual(bad.returncode, 2,
                         "without the block-scalar tracker the directive-like line is parsed")
        self.assertIn(b"column 0", bad.stderr)

    def test_control_config_bind_leaking_into_the_panel_is_caught(self):
        """A model edit that makes the samba config bind shared (its
        `#@ variant standalone` / `#@ end` pair dropped) renders cleanly for
        both variants — render.py has no opinion on it — and would mount the
        operator directory over the panel-delivered file. The pins on the
        generated panel file are what catch it."""
        with open(self.model, "r", encoding="utf-8") as fh:
            model = fh.read()
        bind = "\n".join(config_bind_block("samba")) + "\n"
        start = model.index(bind)
        opener = model.rindex("#@ variant standalone, with-vpn\n", 0, start)
        end = model.index("#@ end\n", start)
        shared = model[:opener] + bind + model[end + len("#@ end\n"):]
        with open(self.model, "w", encoding="utf-8") as fh:
            fh.write(shared)
        self.assertEqual(self.render("--check").returncode, 1)
        # Every variant carries the samba block: each file is re-rendered on
        # its own, so that the check below measures the renderer's opinion
        # and nothing else.
        for variant, _path, _payload in self.variants():
            self.assertEqual(self.render(variant, "--write").returncode, 0)
        self.assertEqual(self.render("--check").returncode, 0,
                         "the renderer is satisfied by the shared bind")
        with open(self.panel_target, "r", encoding="utf-8") as fh:
            panel = fh.read()
        with open(self.target, "r", encoding="utf-8") as fh:
            standalone = fh.read()
        self.assertIn(bind, panel, "precondition: the leaked bind reached the panel file")
        self.assertEqual(check_generated(standalone, "standalone"), [])
        problems = check_generated(panel, "panel")
        self.assertTrue(any("must not bind-mount the operator config directory" in p
                            for p in problems), problems)
        self.assertTrue(any("must be the standalone variant byte for byte" in p
                            for p in variant_pair_problems(standalone, panel)),
                        variant_pair_problems(standalone, panel))
        model_problems = check_model(shared)
        self.assertTrue(any("must carry `#@ variant standalone` block(s) in 'samba'" in p
                            for p in model_problems), model_problems)

    def test_control_second_key_declared_for_both_variants_is_caught(self):
        """A model edit that makes the optional second key shared (its
        `#@ variant panel` / `#@ end` pair dropped) renders cleanly for both
        variants and would declare the key in the standalone file as well,
        where nothing substitutes it. The pins on the generated standalone
        file are what catch it."""
        with open(self.model, "r", encoding="utf-8") as fh:
            model = fh.read()
        start = model.index(KEYS_2_BLOCK[0])
        opener = model.rindex("#@ variant panel, with-vpn-panel\n", 0, start)
        end = model.index("#@ end\n", start)
        shared = (model[:opener] + model[opener + len("#@ variant panel, with-vpn-panel\n"):end]
                  + model[end + len("#@ end\n"):])
        with open(self.model, "w", encoding="utf-8") as fh:
            fh.write(shared)
        for variant, _path, _payload in self.variants():
            self.assertEqual(self.render(variant, "--write").returncode, 0)
        self.assertEqual(self.render("--check").returncode, 0,
                         "the renderer is satisfied by the shared declaration")
        with open(self.target, "r", encoding="utf-8") as fh:
            standalone = fh.read()
        with open(self.panel_target, "r", encoding="utf-8") as fh:
            panel = fh.read()
        self.assertIn(KEYS_DECLARATION_2, standalone,
                      "precondition: the shared declaration reached the standalone file")
        self.assertEqual(check_generated(panel, "panel"), [])
        problems = check_generated(standalone, "standalone")
        for expect in ("x-g9s-config consumer table != expected",
                       "the standalone variant must not declare DEVBOX_AUTHORIZED_KEYS_2"):
            self.assertTrue(any(expect in p for p in problems), (expect, problems))
        model_problems = check_model(shared)
        self.assertTrue(any("must carry `#@ variant panel` block(s) in 'x-g9s-config'" in p
                            for p in model_problems), model_problems)


FIXTURE_MODEL = (
    "name: g9s-devbox\n"
    "\n"
    "services:\n"
    "  devbox:\n"
    "    image: g9s-devbox:p2-local\n"
    "    restart: unless-stopped\n"
    "#@ variant standalone\n"
    "  only-standalone:\n"
    "    image: standalone-only\n"
    "#@ end\n"
    "#@ variant fixture-x\n"
    "  only-fixture:\n"
    "    image: fixture-only\n"
    "#@ end\n"
    "  samba:\n"
    "    image: crazymax/samba:4.23.8\n"
)
STANDALONE_BLOCK = ["  only-standalone:", "    image: standalone-only"]
FIXTURE_BLOCK = ["  only-fixture:", "    image: fixture-only"]
DIRECTIVE_ERRORS = (
    ("nested", "services:\n#@ variant standalone\n#@ variant fixture-x\n#@ end\n#@ end\n",
     "nested variant"),
    ("unknown", "#@ variant nope\n#@ end\n", "unknown variant"),
    ("unclosed", "#@ variant standalone\n  x:\n    y: 1\n", "unclosed variant"),
    ("end-without-open", "#@ end\n", "#@ end without an open variant"),
    ("malformed-trailing-text", "#@ variant standalone extra\n", "malformed directive"),
    ("malformed-verb", "#@ variantt standalone\n", "malformed directive"),
    ("malformed-no-space", "#@variant standalone\n", "malformed directive"),
    # Fix round 3: model-only blocks nest with variants neither way, and a
    # directive line must start at column 0 and carry no trailing whitespace.
    ("model-only-nested", "#@ model-only\n#@ model-only\n#@ end\n",
     "nested model-only block (opened at line"),
    ("model-only-inside-variant", "#@ variant standalone\n#@ model-only\n#@ end\n",
     "nested model-only block (variant"),
    ("variant-inside-model-only", "#@ model-only\n#@ variant standalone\n#@ end\n",
     "(model-only block opened at line"),
    ("unclosed-model-only", "#@ model-only\n# only\n", "unclosed model-only block"),
    ("malformed-model-only-trailing", "#@ model-only extra\n", "malformed directive"),
    # The name list of a block shared by variants (P3V): every name is
    # known and named once; the list is never empty and carries names only.
    ("list-unknown-second", "#@ variant standalone, nope\n#@ end\n", "unknown variant"),
    ("list-unknown-first", "#@ variant nope, with-vpn\n#@ end\n", "unknown variant"),
    ("list-named-twice", "#@ variant standalone, standalone\n#@ end\n",
     "variant named twice in one directive"),
    ("list-empty-second", "#@ variant standalone,\n#@ end\n", "malformed directive"),
    ("list-empty-first", "#@ variant , standalone\n#@ end\n", "malformed directive"),
    ("list-two-spaces", "#@ variant standalone,  panel\n#@ end\n", "malformed directive"),
    ("indented-variant", "  #@ variant standalone\n", "column 0"),
    ("indented-end", "  #@ end\n", "column 0"),
    ("indented-model-only", "\t#@ model-only\n", "column 0"),
    ("indented-directive-like", "  #@ keep me\n", "column 0"),
    ("trailing-space-variant", "#@ variant standalone \n", "malformed directive"),
    ("trailing-tab-end", "#@ end\t\n", "malformed directive"),
    ("trailing-space-model-only", "#@ model-only  \n", "malformed directive"),
    ("crlf-indented-directive", "  #@ variant standalone\r\n", "column 0"),
    ("crlf-trailing-space", "#@ variant standalone \r\n", "malformed directive"),
)


def banner_lines(text):
    lines = text.splitlines()
    return lines[:lines.index("#") + 1]


def body_lines(text):
    lines = text.splitlines()
    return lines[lines.index("#") + 1:]


class VariantFixture(unittest.TestCase):
    """P3-1 mechanism proof: variant extensions do not rewrite base blocks.
    render.py is imported as a module and its VARIANTS table is extended IN
    PROCESS with a fixture variant; a synthetic model carries one
    `#@ variant standalone` and one `#@ variant <fixture>` block."""

    def setUp(self):
        self.render = load_render_module()
        original = dict(self.render.VARIANTS)

        def restore():
            self.render.VARIANTS.clear()
            self.render.VARIANTS.update(original)
        self.addCleanup(restore)

    def use_fixture_variant(self):
        self.render.VARIANTS["fixture-x"] = os.path.join(
            tempfile.gettempdir(), "compose.fixture-x.yml")

    def test_variants_table_is_the_four_renders(self):
        """The table holds the two no-VPN variants and the two VPN variants
        of P3V, each materialized under its own file next to the module."""
        self.assertEqual(sorted(self.render.VARIANTS),
                         ["panel", "standalone", "with-vpn", "with-vpn-panel"])
        deploy = os.path.dirname(os.path.abspath(self.render.__file__))
        for variant, rel in sorted(ALL_VARIANT_FILES.items()):
            with self.subTest(variant=variant):
                self.assertEqual(os.path.basename(self.render.VARIANTS[variant]),
                                 rel.rsplit("/", 1)[1])
                self.assertEqual(os.path.dirname(self.render.VARIANTS[variant]), deploy)
                self.assertTrue(os.path.exists(self.render.VARIANTS[variant]),
                                "the materialized file of the %s variant" % variant)
        # The no-VPN pair alone is not the table any more (the contract P3V
        # replaced), and neither is the table with a fifth name.
        self.assertNotEqual(sorted(self.render.VARIANTS), ["panel", "standalone"])
        widened = dict(self.render.VARIANTS, **{"fifth-variant": "x"})
        self.assertNotEqual(sorted(widened), sorted(self.render.VARIANTS))  # control of the comparison

    def test_variant_without_own_block_renders_the_shared_lines(self):
        """`panel` is a table entry like any other: a model that carries no
        `#@ variant panel` block (the fixture model) renders for it with the
        shared lines only, under its own banner."""
        self.use_fixture_variant()
        panel = self.render.render_text(FIXTURE_MODEL, "panel")
        self.assertNotIn("#@", panel)
        self.assertNotIn("standalone-only", panel)
        self.assertNotIn("fixture-only", panel)
        self.assertIn("image: g9s-devbox:p2-local", panel)
        self.assertEqual(banner_lines(panel)[2], "# Variant: panel")
        self.assertEqual(banner_lines(panel)[3], "# Render: python3 deploy/render.py panel --write")
        standalone = self.render.render_text(FIXTURE_MODEL, "standalone")
        self.assertEqual([l.replace("panel", "<v>") for l in banner_lines(panel)],
                         [l.replace("standalone", "<v>") for l in banner_lines(standalone)])

    def test_fixture_variant_is_gated_by_the_table(self):
        # Stand control: without the table extension the very model below is
        # rejected, so the renders in the other tests come from the extension.
        with self.assertRaises(self.render.RenderError) as blocked:
            self.render.render_text(FIXTURE_MODEL, "fixture-x")
        self.assertIn("unknown variant", str(blocked.exception))
        self.use_fixture_variant()
        self.assertIn("image: fixture-only",
                      self.render.render_text(FIXTURE_MODEL, "fixture-x"))

    def renders(self):
        self.use_fixture_variant()
        return (self.render.render_text(FIXTURE_MODEL, "standalone"),
                self.render.render_text(FIXTURE_MODEL, "fixture-x"))

    def test_shared_lines_are_identical_in_both_variants(self):
        standalone, fixture = self.renders()
        every = FIXTURE_MODEL.splitlines()
        shared = [l for l in every if not l.startswith("#@")
                  and l not in STANDALONE_BLOCK and l not in FIXTURE_BLOCK]
        # (a) every line outside the directives is rendered, byte for byte
        #     and in place, by both variants — plus its own block's lines.
        self.assertGreater(len(shared), 5, "fixture must carry a non-trivial base")
        self.assertEqual(body_lines(standalone),
                         [l for l in every if not l.startswith("#@") and l not in FIXTURE_BLOCK])
        self.assertEqual(body_lines(fixture),
                         [l for l in every if not l.startswith("#@") and l not in STANDALONE_BLOCK])
        self.assertEqual([l for l in body_lines(standalone) if l not in STANDALONE_BLOCK], shared)
        self.assertEqual([l for l in body_lines(fixture) if l not in FIXTURE_BLOCK], shared)

    def test_variant_block_lines_appear_only_in_their_own_variant(self):
        standalone, fixture = self.renders()
        for line in STANDALONE_BLOCK:
            self.assertIn(line, standalone.splitlines())
            self.assertNotIn(line, fixture.splitlines())
        for line in FIXTURE_BLOCK:
            self.assertIn(line, fixture.splitlines())
            self.assertNotIn(line, standalone.splitlines())

    def test_directive_lines_never_render(self):
        standalone, fixture = self.renders()
        for rendered in (standalone, fixture):
            self.assertNotIn("#@", rendered)
        # The banner is the only part allowed to differ, by the variant name.
        self.assertEqual([l.replace("standalone", "<v>") for l in banner_lines(standalone)],
                         [l.replace("fixture-x", "<v>") for l in banner_lines(fixture)])
        self.assertTrue(banner_lines(standalone)[0].startswith("# GENERATED FILE"))
        self.assertEqual(banner_lines(standalone)[2], "# Variant: standalone")
        self.assertEqual(banner_lines(fixture)[2], "# Variant: fixture-x")

    def test_directive_errors_raise_render_error(self):
        for label, model, message in DIRECTIVE_ERRORS:
            with self.subTest(case=label):
                with self.assertRaises(self.render.RenderError) as raised:
                    self.render.render_text(model, "standalone")
                self.assertIn(message, str(raised.exception))

    # --- fix round 3: model-only blocks, block scalars, CRLF, BOM -----------

    def test_model_only_block_is_left_out_of_every_variant(self):
        self.use_fixture_variant()
        model = ("#@ model-only\n"
                 "# ONLY-IN-MODEL prose\n"
                 "model-only: yes\n"
                 "#@ end\n"
                 "name: g9s-devbox\n"
                 "services:\n"
                 "  devbox:\n"
                 "    image: g9s-devbox:p2-local\n"
                 "#@ variant standalone\n"
                 "  extra:\n"
                 "    image: standalone-only\n"
                 "#@ end\n")
        for variant in ("standalone", "fixture-x"):
            with self.subTest(variant=variant):
                rendered = self.render.render_text(model, variant)
                self.assertNotIn("ONLY-IN-MODEL", rendered)
                self.assertNotIn("model-only: yes", rendered)
                self.assertNotIn("#@", rendered)
                self.assertIn("name: g9s-devbox", rendered)
        self.assertIn("standalone-only", self.render.render_text(model, "standalone"))
        self.assertNotIn("standalone-only", self.render.render_text(model, "fixture-x"))

    def test_directive_like_line_inside_a_block_scalar_is_kept_verbatim(self):
        """`#@ ...` inside a block scalar is shell content, not a directive:
        it renders byte for byte (the model's samba entrypoint is the load
        bearing case: a `#@ keep me` comment there must survive)."""
        self.use_fixture_variant()
        lines = (
            "services:",
            "  samba:",
            "    entrypoint:",
            "      - /bin/sh",
            "      - -c",
            "      - |",
            "        set -eu",
            "        #@ keep me",
            "          #@ deeper too",
            "        #@ model-only",
            "        #@ variant standalone",
            "        #@ end",
            "        exec /init",
            "  other:",
            "    image: x",
            "# a comment at column 0 ends the scalar, so this one must parse",
            "#@ model-only",
            "# ONLY-IN-MODEL",
            "#@ end",
        )
        model = "\n".join(lines) + "\n"
        for variant in ("standalone", "fixture-x"):
            with self.subTest(variant=variant):
                rendered = self.render.render_text(model, variant)
                self.assertNotIn("ONLY-IN-MODEL", rendered)
                for line in lines:
                    if line.startswith(" "):  # inside the block scalar
                        self.assertIn(line + "\n", rendered)
                self.assertIn("services:\n  samba:\n", rendered)
                self.assertIn("  other:\n    image: x\n", rendered)
        self.assertIn("        #@ keep me\n          #@ deeper too\n",
                      self.render.render_text(model, "standalone"))

    def test_bom_at_the_start_is_a_render_error(self):
        for model in ("﻿" + FIXTURE_MODEL, "﻿name: x\n"):
            with self.subTest(model=model[:20]):
                with self.assertRaises(self.render.RenderError) as raised:
                    self.render.render_text(model, "standalone")
                self.assertIn("byte order mark", str(raised.exception))

    def test_crlf_model_recognizes_directives_and_keeps_its_line_endings(self):
        """The fact of the current contract: CRLF is accepted, directives are
        recognized (the CR belongs to the line terminator), and every emitted
        line keeps its own CRLF ending."""
        self.use_fixture_variant()
        model = ("a: 1\r\n"
                 "s: |\r\n"
                 "  text\r\n"
                 "#@ variant standalone\r\n"
                 "b: 2\r\n"
                 "#@ end\r\n"
                 "#@ model-only\r\n"
                 "# only\r\n"
                 "#@ end\r\n"
                 "c: 3\r\n")
        standalone = self.render.render_text(model, "standalone")
        fixture = self.render.render_text(model, "fixture-x")
        self.assertTrue(standalone.endswith("c: 3\r\n"), repr(standalone[-20:]))
        self.assertIn("s: |\r\n  text\r\nb: 2\r\n", standalone)
        self.assertNotIn("b: 2", fixture)
        self.assertIn("s: |\r\n  text\r\nc: 3\r\n", fixture)
        self.assertNotIn("#@", standalone)
        self.assertNotIn("only", standalone)
        self.assertNotIn("only", fixture)
        # CRLF in a directive-like line inside a block scalar is content too.
        scalar = "s: |\r\n  #@ keep me\r\nx: 1\r\n"
        self.assertIn("  #@ keep me\r\n", self.render.render_text(scalar, "standalone"))

    def test_block_scalar_header_forms_open_a_scalar(self):
        for header in ("key: |", "key: |-", "key: |+", "key: |2", "key: |-2",
                       "key: >", "key: >+ # note", "  - |", "  - |-2"):
            with self.subTest(header=header):
                indent = len(header) - len(header.lstrip()) + 2
                content = " " * indent + "#@ keep me"
                model = "%s\n%s\nnext: 1\n" % (header, content)
                self.assertIn(content + "\n", self.render.render_text(model, "standalone"))


def compose_run(env_path, compose_path, *args):
    return subprocess.run(
        ["docker", "compose", "--env-file", env_path, "-f", compose_path, "config"] + list(args),
        capture_output=True, text=True)


def resolve(value):
    """Model literal -> its value under VALID_ENV (`${KEY:?...}` substitutes)."""
    match = re.fullmatch(r"\$\{([A-Z][A-Z0-9_]+):\?[^}]*\}", value)
    return VALID_ENV[match.group(1)] if match else value


def byte_size(value):
    match = re.fullmatch(r"([0-9]+)([kKmMgGbB]?)", value.strip())
    if not match:
        raise ValueError("not a compose byte size: %r" % value)
    return int(match.group(1)) * {"": 1, "b": 1, "k": 1024, "m": 1024 ** 2,
                                  "g": 1024 ** 3}[match.group(2).lower()]


def expected_mounts(variant="standalone"):
    """{service: [(type, source, target, read_only)]} Compose must render for
    a variant: the devbox root bind, and per file service its binds — with
    the config bind in the standalone variant, without it in the panel."""
    root = VALID_ENV["DEVBOX_HOST_PATH"]
    mounts = {"devbox": [("bind", root, "/var/lib/devbox", False)]}
    for name, binds in variant_binds(variant).items():
        mounts[name] = sorted(
            ("bind", root + suffix, target, read_only)
            for target, (suffix, read_only) in binds.items())
    return mounts


# The fake env of the panel variant: the standalone keys plus the devbox
# image key (a local-looking tag: nothing routable).
PANEL_ENV = dict(VALID_ENV, DEVBOX_IMAGE=PANEL_IMAGE)
# The two fake authorized keys as single-line values (a panel env value is
# one line; the standalone .env carries both lines in the first key).
AUTHORIZED_KEY_1, AUTHORIZED_KEY_2 = test_p1.FAKE_KEYS.split("\n")


def depends_map(services):
    """{service: {dependency: condition}} of a rendered config."""
    return dict((name, dict((dep, attrs.get("condition"))
                            for dep, attrs in (svc.get("depends_on") or {}).items()))
                for name, svc in services.items())


def expected_depends():
    """The one start-order rule as Compose must render it in both variants."""
    return {"devbox": {}, "sftpgo": {"devbox": "service_healthy"},
            "samba": {"devbox": "service_healthy"}}


def actual_mounts(services):
    return dict((name, sorted((v.get("type"), v.get("source"), v.get("target"),
                               bool(v.get("read_only")))
                              for v in svc.get("volumes", [])))
                for name, svc in services.items())


def published_map(services):
    """{service: [(host_ip, published, target)]} of a rendered config."""
    return dict((name, [(p.get("host_ip"), str(p.get("published")), p.get("target"))
                        for p in sorted(svc.get("ports", []),
                                        key=lambda p: p.get("target", 0))])
                for name, svc in services.items())


def expected_published():
    return {
        "devbox": [(VALID_ENV["DEVBOX_SSH_BIND"], VALID_ENV["DEVBOX_SSH_PORT"], 22)],
        "sftpgo": [(VALID_ENV["DEVBOX_WEBDAV_BIND"], VALID_ENV["DEVBOX_WEBDAV_PORT"], 10080)],
        "samba": [(VALID_ENV["DEVBOX_SMB_BIND"], "445", 445)],
    }


class ComposeBehaviorP3(ProbeMixin, unittest.TestCase):
    """`docker compose config` on both generated files with a fake env: what
    Compose would really start from the three-service template of each
    deployment form."""

    _cache = {}

    def setUp(self):
        if not shutil.which("docker"):
            self.not_proven("docker CLI not found; compose behaviour NOT PROVEN")
        for key in P3_KEYS + ("DEVBOX_IMAGE",):
            if key not in PANEL_ENV:
                self.fail("VALID_ENV of tests/test_p1.py lacks the key %s" % key)

    def render_json(self, variant="standalone", values=None):
        """(proc, parsed config or None) of a variant; the valid-env render
        of each variant is cached."""
        if values is None and variant in ComposeBehaviorP3._cache:
            return ComposeBehaviorP3._cache[variant]
        env = write_env((PANEL_ENV if variant == "panel" else VALID_ENV)
                        if values is None else values)
        try:
            proc = compose_run(env, os.path.join(REPO_ROOT, VARIANT_FILES[variant]),
                               "--format", "json")
        finally:
            os.unlink(env)
        parsed = json.loads(proc.stdout) if proc.returncode == 0 else None
        if values is None:
            ComposeBehaviorP3._cache[variant] = (proc, parsed)
        return proc, parsed

    def test_valid_env_renders_exactly_three_services(self):
        for variant in VARIANT_FILES:
            with self.subTest(variant=variant):
                proc, data = self.render_json(variant)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(sorted(data["services"]), ["devbox", "samba", "sftpgo"])
                self.assertFalse(data.get("volumes"),
                                 "named volumes rendered: %r" % (data.get("volumes"),))

    def test_sftpgo_runs_as_the_devbox_identity(self):
        for variant in VARIANT_FILES:
            with self.subTest(variant=variant):
                _proc, data = self.render_json(variant)
                self.assertEqual(data["services"]["sftpgo"]["user"],
                                 "%s:%s" % (VALID_ENV["DEVBOX_UID"], VALID_ENV["DEVBOX_GID"]))

    def test_published_endpoints_exactly(self):
        for variant in VARIANT_FILES:
            with self.subTest(variant=variant):
                _proc, data = self.render_json(variant)
                published = published_map(data["services"])
                self.assertEqual(published, expected_published())
                self.assertEqual(sum(len(v) for v in published.values()), 3)
                for name, svc in data["services"].items():
                    self.assertFalse(svc.get("expose"), "%s exposes extra ports" % name)

    def test_file_services_start_after_a_healthy_devbox(self):
        """The one start-order rule reaches the rendered config of both
        variants: each writer depends on devbox being healthy, devbox on
        nobody."""
        for variant in VARIANT_FILES:
            with self.subTest(variant=variant):
                _proc, data = self.render_json(variant)
                for name in ("sftpgo", "samba"):
                    depends = data["services"][name].get("depends_on")
                    self.assertEqual(sorted(depends or {}), ["devbox"], depends)
                    self.assertEqual(depends["devbox"].get("condition"), "service_healthy",
                                     depends)
                    # Compose may spell its long-syntax default `required`:
                    # nothing else may ride on the dependency.
                    self.assertEqual(sorted(k for k in depends["devbox"] if k != "required"),
                                     ["condition"], depends)
                self.assertFalse(data["services"]["devbox"].get("depends_on"),
                                 "devbox depends on nobody")
                self.assertEqual(depends_map(data["services"]), expected_depends())

    def test_panel_devbox_takes_the_image_from_the_key_and_builds_nothing(self):
        _proc, panel = self.render_json("panel")
        _proc, standalone = self.render_json("standalone")
        self.assertEqual(panel["services"]["devbox"]["image"], PANEL_IMAGE)
        self.assertNotIn("build", panel["services"]["devbox"])
        self.assertEqual(standalone["services"]["devbox"]["image"], "g9s-devbox:p2-local")
        self.assertTrue(standalone["services"]["devbox"].get("build"),
                        "precondition: the standalone devbox builds")
        self.assertNotEqual(panel["services"]["devbox"], standalone["services"]["devbox"])

    def test_panel_runtime_authorized_keys_join(self):
        """What the panel variant hands the devbox entrypoint: the first
        key, a line break, the optional second key. An unset or an empty
        second key adds only the one line break (the entrypoint skips the
        blank line); the standalone mapping is the operator's multi-line .env
        value as it is."""
        both = dict(PANEL_ENV, DEVBOX_AUTHORIZED_KEYS=AUTHORIZED_KEY_1,
                    DEVBOX_AUTHORIZED_KEYS_2=AUTHORIZED_KEY_2)
        proc, data = self.render_json("panel", both)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        value = data["services"]["devbox"]["environment"]["DEVBOX_RUNTIME_AUTHORIZED_KEYS"]
        self.assertEqual(value, AUTHORIZED_KEY_1 + "\n" + AUTHORIZED_KEY_2)
        self.assertEqual(len([line for line in value.split("\n") if line.strip()]), 2)
        for label, second in (("unset", None), ("empty", "")):
            with self.subTest(second_key=label):
                values = dict(PANEL_ENV, DEVBOX_AUTHORIZED_KEYS=AUTHORIZED_KEY_1)
                if second is not None:
                    values["DEVBOX_AUTHORIZED_KEYS_2"] = second
                proc, data = self.render_json("panel", values)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                value = data["services"]["devbox"]["environment"]["DEVBOX_RUNTIME_AUTHORIZED_KEYS"]
                self.assertEqual(value, AUTHORIZED_KEY_1 + "\n")
                self.assertEqual(len([line for line in value.split("\n") if line.strip()]), 1)
                self.assertNotIn(AUTHORIZED_KEY_2, value)
        proc, data = self.render_json(
            "standalone", dict(VALID_ENV,
                               DEVBOX_AUTHORIZED_KEYS=AUTHORIZED_KEY_1 + "\n" + AUTHORIZED_KEY_2))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(data["services"]["devbox"]["environment"]["DEVBOX_RUNTIME_AUTHORIZED_KEYS"],
                         AUTHORIZED_KEY_1 + "\n" + AUTHORIZED_KEY_2)

    def test_panel_second_key_is_optional(self):
        """DEVBOX_AUTHORIZED_KEYS_2 is the one optional key: absent or empty
        it does not fail the render — unlike the first key."""
        for label, values in (("absent", PANEL_ENV),
                              ("empty", dict(PANEL_ENV, DEVBOX_AUTHORIZED_KEYS_2=""))):
            with self.subTest(second_key=label):
                proc, _data = self.render_json("panel", values)
                self.assertEqual(proc.returncode, 0, proc.stderr)
        # Control of the comparison: the first key is required.
        self.assert_fails_loud(dict(PANEL_ENV, DEVBOX_AUTHORIZED_KEYS=""),
                               "DEVBOX_AUTHORIZED_KEYS", "panel")

    def test_samba_runtime_identity_is_mapped_from_the_keys(self):
        """The identity the Samba entrypoint cross-checks against reaches it
        through DEVBOX_RUNTIME_* mapped from DEVBOX_UID/DEVBOX_GID (distinct
        fake values: a swapped mapping is visible), never through the
        DEVBOX_* originals that the panel-appended env_file carries."""
        values = dict(PANEL_ENV, DEVBOX_UID="1000", DEVBOX_GID="1001")
        for variant in VARIANT_FILES:
            with self.subTest(variant=variant):
                proc, data = self.render_json(variant, values)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                env = data["services"]["samba"]["environment"]
                self.assertEqual(env.get("DEVBOX_RUNTIME_UID"), "1000")
                self.assertEqual(env.get("DEVBOX_RUNTIME_GID"), "1001")
                self.assertNotIn("DEVBOX_UID", env)
                self.assertNotIn("DEVBOX_GID", env)
                self.assertEqual(data["services"]["sftpgo"]["user"], "1000:1001")

    def test_control_the_identity_mapping_probe_sees_a_swap(self):
        """Behaviour mutation of the probe above: with the samba mapping of
        DEVBOX_RUNTIME_UID pointing at the GID key in a temp copy of the
        model (re-rendered), the rendered value is the fake gid where the
        probe expects the fake uid. The repository files are untouched."""
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-idmap-")
        env = None
        try:
            deploy = os.path.join(tmp, "deploy")
            shutil.copytree(os.path.join(REPO_ROOT, "deploy"), deploy)
            model_path = os.path.join(deploy, "compose.model.yml")
            with open(model_path, "r", encoding="utf-8") as fh:
                model = fh.read()
            uid = 'DEVBOX_RUNTIME_UID: "${DEVBOX_UID:?DEVBOX_UID is not set}"'
            with open(model_path, "w", encoding="utf-8") as fh:
                # devbox maps the same name: the 2nd occurrence is samba's.
                fh.write(replace_nth(model, uid,
                                     'DEVBOX_RUNTIME_UID: "${DEVBOX_GID:?DEVBOX_GID is not set}"', 2))
            rendered = subprocess.run(
                [sys.executable, os.path.join(deploy, "render.py"), "standalone", "--write"],
                capture_output=True, cwd=tmp)
            self.assertEqual(rendered.returncode, 0, rendered.stderr)
            env = write_env(dict(PANEL_ENV, DEVBOX_UID="1000", DEVBOX_GID="1001"))
            proc = compose_run(env, os.path.join(deploy, "compose.yml"), "--format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            environment = json.loads(proc.stdout)["services"]["samba"]["environment"]
        finally:
            if env:
                os.unlink(env)
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertEqual(environment.get("DEVBOX_RUNTIME_UID"), "1001",
                         "the probe must see the swapped mapping where it expects the uid")
        self.assertEqual(environment.get("DEVBOX_RUNTIME_GID"), "1001")

    def test_control_config_substitutes_a_declared_key_written_into_an_entrypoint(self):
        """Behaviour mutation of the not-interpolated pin: a `${KEY:?...}` of
        a declared key written into a COPY of the panel entrypoint IS
        substituted by `compose config` — the rendered script differs from
        the model text in exactly that line — while `$$` stays as written
        (it is read as `$` when the container is written). The repository
        file is untouched."""
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-cfginterp-")
        env = None
        try:
            copy = os.path.join(tmp, "compose.panel.yml")
            text = read(GENERATED_PANEL)
            marker = "        exec /init\n"
            self.assertEqual(text.count(marker), 1)
            added = 'echo ${DEVBOX_UID:?DEVBOX_UID is not set}\n'
            mutated = text.replace(marker, "        " + added + marker, 1)
            with open(copy, "w", encoding="utf-8") as fh:
                fh.write(mutated)
            env = write_env(PANEL_ENV)
            proc = compose_run(env, copy, "--format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            script = json.loads(proc.stdout)["services"]["samba"]["entrypoint"][2]
        finally:
            if env:
                os.unlink(env)
            shutil.rmtree(tmp, ignore_errors=True)
        model_script = entrypoint_scalar(mutated, "samba")
        self.assertIn(added, model_script)
        self.assertEqual(script, model_script.replace(
            added, "echo %s\n" % VALID_ENV["DEVBOX_UID"], 1),
            "exactly the declared key is substituted; `$$` is not touched by config")

    def test_probes_measure_the_rendered_file(self):
        """Behaviour mutation of the probes above: with the test code
        unchanged, a changed MODEL (re-rendered in a temp copy) must change
        what the mount / port / limit comparisons see. The pristine file
        gives equal comparisons (the tests above), the mutated one must not."""
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-composemut-")
        env = None
        try:
            deploy = os.path.join(tmp, "deploy")
            shutil.copytree(os.path.join(REPO_ROOT, "deploy"), deploy)
            model_path = os.path.join(deploy, "compose.model.yml")
            with open(model_path, "r", encoding="utf-8") as fh:
                model = fh.read()
            with open(model_path, "w", encoding="utf-8") as fh:
                # The 1st occurrence of the shared target is sftpgo's.
                fh.write(model
                         .replace("        target: %s\n        read_only: true\n" % CONFIG_DIR,
                                  "        target: %s\n" % CONFIG_DIR, 1)
                         .replace(SMB_PORT_LINE, SMB_PORT_LINE[:-3] + "446", 1)
                         .replace("          memory: 512m", "          memory: 256m", 1)
                         # The 1st `condition: service_healthy` line of the
                         # model is devbox's dependency on the router (a
                         # VPN-only block, not rendered here); the two file
                         # services follow.
                         .replace("        condition: service_healthy\n",
                                  "        condition: service_started\n", 3))
            rendered = subprocess.run(
                [sys.executable, os.path.join(deploy, "render.py"), "standalone", "--write"],
                capture_output=True, cwd=tmp)
            self.assertEqual(rendered.returncode, 0, rendered.stderr)
            env = write_env(VALID_ENV)
            proc = compose_run(env, os.path.join(deploy, "compose.yml"), "--format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            services = json.loads(proc.stdout)["services"]
        finally:
            if env:
                os.unlink(env)
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertEqual(sorted(services), ["devbox", "samba", "sftpgo"],
                         "the mutation is targeted: still the three services")
        self.assertNotEqual(published_map(services), expected_published())
        self.assertNotEqual(actual_mounts(services), expected_mounts("standalone"))
        self.assertIn(("bind", VALID_ENV["DEVBOX_HOST_PATH"] + "/services/sftpgo/config",
                       CONFIG_DIR, False), actual_mounts(services)["sftpgo"])
        self.assertEqual(int(services["samba"]["deploy"]["resources"]["limits"]["memory"]),
                         byte_size("256m"))
        self.assertNotEqual(depends_map(services), expected_depends())
        self.assertEqual(depends_map(services)["samba"], {"devbox": "service_started"})

    def test_probes_measure_the_rendered_panel_file(self):
        """The panel twin of the control above: with the test code unchanged,
        a MODEL edit that makes the sftpgo config bind shared (its
        `#@ variant standalone` / `#@ end` pair dropped) changes what the
        mount comparison sees for the panel variant — a config bind would
        shadow the panel-delivered file."""
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-composemutpanel-")
        env = None
        try:
            deploy = os.path.join(tmp, "deploy")
            shutil.copytree(os.path.join(REPO_ROOT, "deploy"), deploy)
            model_path = os.path.join(deploy, "compose.model.yml")
            with open(model_path, "r", encoding="utf-8") as fh:
                model = fh.read()
            bind = "\n".join(config_bind_block("sftpgo")) + "\n"
            start = model.index(bind)
            opener = model.rindex("#@ variant standalone, with-vpn\n", 0, start)
            end = model.index("#@ end\n", start)
            with open(model_path, "w", encoding="utf-8") as fh:
                fh.write(model[:opener] + bind + model[end + len("#@ end\n"):])
            self.assertEqual(
                subprocess.run([sys.executable, os.path.join(deploy, "render.py"),
                                "panel", "--write"], capture_output=True, cwd=tmp).returncode,
                0, "the renderer accepts the shared bind")
            env = write_env(PANEL_ENV)
            proc = compose_run(env, os.path.join(deploy, "compose.panel.yml"),
                               "--format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            services = json.loads(proc.stdout)["services"]
        finally:
            if env:
                os.unlink(env)
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertEqual(sorted(services), ["devbox", "samba", "sftpgo"],
                         "the mutation is targeted: still the three services")
        self.assertEqual(published_map(services), expected_published())
        self.assertNotEqual(actual_mounts(services)["sftpgo"], expected_mounts("panel")["sftpgo"])
        self.assertEqual(actual_mounts(services)["samba"], expected_mounts("panel")["samba"])
        self.assertIn(("bind", VALID_ENV["DEVBOX_HOST_PATH"] + "/services/sftpgo/config",
                       CONFIG_DIR, True), actual_mounts(services)["sftpgo"])

    def test_mounts_exactly_the_allow_list(self):
        for variant in VARIANT_FILES:
            with self.subTest(variant=variant):
                _proc, data = self.render_json(variant)
                self.assertEqual(actual_mounts(data["services"]), expected_mounts(variant))
                for name, svc in data["services"].items():
                    for volume in svc.get("volumes", []):
                        self.assertIs(volume.get("bind", {}).get("create_host_path"), False,
                                      "%s: %s" % (name, volume.get("source")))
                        self.assertNotIn("docker.sock", volume.get("source", ""))
                    self.assertFalse(svc.get("devices"), "%s gets host devices" % name)
                if variant == "panel":
                    # The panel delivers /etc/g9s/files itself: state and the
                    # two exports are all a writer mounts.
                    for name in ("sftpgo", "samba"):
                        volumes = data["services"][name].get("volumes", [])
                        targets = sorted(v["target"] for v in volumes)
                        self.assertEqual(targets, sorted(SIBLING_CONTRACT[name]["binds"]),
                                         "%s: the panel variant declares no config bind" % name)
                        self.assertNotIn(CONFIG_DIR, targets)
                        for volume in volumes:
                            self.assertNotIn(CONFIG_BINDS[name], volume.get("source", ""))

    def test_limits_reach_the_rendered_config(self):
        blocks = service_blocks(read(MODEL))[1]
        for variant in VARIANT_FILES:
            _proc, data = self.render_json(variant)
            for name in ("devbox", "sftpgo", "samba"):
                with self.subTest(variant=variant, service=name):
                    want = limit_literals(blocks[name])
                    got = data["services"][name]["deploy"]["resources"]["limits"]
                    self.assertAlmostEqual(float(got["cpus"]), float(resolve(want["cpus"])))
                    self.assertEqual(int(got["memory"]), byte_size(resolve(want["memory"])))
                    self.assertEqual(int(got["pids"]), int(resolve(want["pids"])))

    def test_exploitation_settings_reach_the_rendered_config(self):
        blocks = service_blocks(read(MODEL))[1]
        for variant in VARIANT_FILES:
            _proc, data = self.render_json(variant)
            for name in ("devbox", "sftpgo", "samba"):
                with self.subTest(variant=variant, service=name):
                    svc = data["services"][name]
                    self.assertEqual(svc["restart"], "unless-stopped")
                    self.assertEqual(svc["stop_grace_period"], "30s")
                    self.assertEqual(svc["logging"], {"driver": "json-file",
                                                      "options": {"max-size": "10m", "max-file": "3"}})
                    model_test = re.search(r"(?m)^      test: (\[.*\])$", blocks[name])
                    self.assertIsNotNone(model_test, "%s healthcheck test" % name)
                    self.assertEqual(svc["healthcheck"]["test"], json.loads(model_test.group(1)))
                    self.assertEqual(svc["healthcheck"]["retries"], 3)
                    self.assertEqual(svc["healthcheck"]["interval"], "30s")

    def test_entrypoints_are_not_interpolated_by_config(self):
        """`docker compose config` substitutes nothing in an entrypoint: the
        rendered script is the model text, the escaped `$$` included (the
        config output keeps them; Compose reads `$$` as `$` when it writes
        the container — the runtime text is read back from containers in
        EntrypointRuntimeP3)."""
        for variant in VARIANT_FILES:
            text = read(VARIANT_FILES[variant])
            with self.subTest(variant=variant):
                _proc, data = self.render_json(variant)
                for name in ("sftpgo", "samba"):
                    script = entrypoint_scalar(text, name)
                    self.assertIsNotNone(script, "%s entrypoint of the %s file" % (name, variant))
                    self.assertEqual(data["services"][name]["entrypoint"],
                                     ["/bin/sh", "-c", script])

    def assert_fails_loud(self, values, key, variant="standalone"):
        proc, data = self.render_json(variant, values)
        self.assertNotEqual(proc.returncode, 0, "%s must fail config" % key)
        self.assertIsNone(data)
        self.assertIn(key, proc.stderr)

    def test_missing_p3_key_fails_loud(self):
        # The valid env renders in the same class (rc 0), so each nonzero rc
        # below is attributable to the removed key named in the message.
        for variant in VARIANT_FILES:
            self.assertEqual(self.render_json(variant)[0].returncode, 0)
            for key in P3_KEYS + (("DEVBOX_IMAGE",) if variant == "panel" else ()):
                with self.subTest(variant=variant, key=key):
                    values = dict(PANEL_ENV)
                    del values[key]
                    self.assert_fails_loud(values, key, variant)

    def test_empty_p3_key_fails_loud(self):
        for variant in VARIANT_FILES:
            for key in P3_KEYS + (("DEVBOX_IMAGE",) if variant == "panel" else ()):
                with self.subTest(variant=variant, key=key):
                    values = dict(PANEL_ENV)
                    values[key] = ""
                    self.assert_fails_loud(values, key, variant)


class StepAEquivalence(ProbeMixin, unittest.TestCase):
    """P3-1 step A: the effective devbox service of the generated file is the
    P2 baseline's. Both files sit at the same depth of one temp root, so
    `build.context: ..` resolves identically and the comparison is literal."""

    def setUp(self):
        if not shutil.which("docker"):
            self.not_proven("docker CLI not found; step-A equivalence NOT PROVEN")

    def read_pair(self, mutate_new=None, new_source=GENERATED, values=None):
        """(old services.devbox, new services.devbox, hash lines) for a temp
        root holding the baseline and a generated file."""
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-stepa-")
        env = None
        try:
            paths = {}
            for slot, source in (("old", BASELINE), ("new", new_source)):
                os.makedirs(os.path.join(tmp, slot))
                paths[slot] = os.path.join(tmp, slot, "compose.yml")
                with open(os.path.join(REPO_ROOT, source), "rb") as fh:
                    payload = fh.read()
                if slot == "new" and mutate_new:
                    payload = mutate_new(payload.decode("utf-8")).encode("utf-8")
                with open(paths[slot], "wb") as fh:
                    fh.write(payload)
            env = write_env(values or VALID_ENV)
            hashes = dict((slot, compose_run(env, path, "--hash", "devbox"))
                          for slot, path in paths.items())
            services = dict(
                (slot, json.loads(compose_run(env, path, "--format", "json").stdout)["services"]["devbox"])
                for slot, path in paths.items())
            return services["old"], services["new"], hashes
        finally:
            if env:
                os.unlink(env)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_devbox_hash_and_json_equal_the_p2_baseline(self):
        old, new, hashes = self.read_pair()
        for slot, proc in hashes.items():
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(proc.stdout.startswith("devbox "), proc.stdout)
        self.assertEqual(hashes["old"].stdout, hashes["new"].stdout)
        self.assertTrue(new.get("build"), "precondition: devbox carries a build section")
        self.assertEqual(new["build"], old["build"], "same depth => same build.context")
        self.assertEqual(new, old)

    def test_comparison_is_sensitive_to_a_devbox_change(self):
        # Behaviour mutation of the probe: one changed devbox value must make
        # both the hash and the JSON comparison differ.
        old, new, hashes = self.read_pair(
            mutate_new=lambda text: sub1(r"(?m)^(    stop_grace_period: )30s$", r"\g<1>20s", text))
        self.assertEqual(new["stop_grace_period"], "20s")
        self.assertEqual(old["stop_grace_period"], "30s")
        self.assertNotEqual(hashes["old"].stdout, hashes["new"].stdout)
        self.assertNotEqual(new, old)

    # --- the panel variant: the baseline's devbox without the build ---------

    def baseline_without_build(self, old):
        """The P2 baseline's devbox service as the panel variant renders it:
        no build, the image by the key, and DEVBOX_RUNTIME_AUTHORIZED_KEYS
        joined from the first key and the optional second one (PANEL_ENV
        sets only the first: its value and one line break)."""
        expected = dict(old)
        expected.pop("build")
        expected["image"] = PANEL_IMAGE
        expected["environment"] = dict(
            old["environment"],
            DEVBOX_RUNTIME_AUTHORIZED_KEYS=VALID_ENV["DEVBOX_AUTHORIZED_KEYS"] + "\n")
        return expected

    def test_panel_devbox_is_the_baseline_minus_the_build_plus_the_image_key(self):
        """Step A for the panel variant: the effective devbox service is the
        P2 baseline's without the build section, with the image named by
        DEVBOX_IMAGE and with DEVBOX_RUNTIME_AUTHORIZED_KEYS joined from the
        first key and the optional second one (here: the first key alone, so
        its value and one line break) — and nothing else differs."""
        old, new, hashes = self.read_pair(new_source=GENERATED_PANEL, values=PANEL_ENV)
        for slot, proc in hashes.items():
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(proc.stdout.startswith("devbox "), proc.stdout)
        self.assertNotIn("build", new)
        self.assertEqual(new, self.baseline_without_build(old))

    def test_panel_comparison_is_sensitive_to_a_devbox_change(self):
        # Behaviour mutation of the probe: one changed devbox value must make
        # the JSON comparison differ.
        old, new, hashes = self.read_pair(
            new_source=GENERATED_PANEL, values=PANEL_ENV,
            mutate_new=lambda text: sub1(r"(?m)^(    stop_grace_period: )30s$", r"\g<1>20s", text))
        self.assertEqual(new["stop_grace_period"], "20s")
        self.assertNotEqual(new, self.baseline_without_build(old))
        self.assertNotEqual(hashes["old"].stdout, hashes["new"].stdout)


# ---------------------------------------------------------------------------
# 3b. The entrypoint as the container receives it, and EXECUTED on the pinned
# images: containers CREATED (never started) by Compose out of the generated
# files.
# ---------------------------------------------------------------------------

RUNTIME_HOST_TREE = ("services/samba/config", "services/samba/state",
                     "services/sftpgo/config", "services/sftpgo/state", "home", "workspaces")
RUNTIME_SERVICES = ("samba", "sftpgo")
RUNTIME_FIXTURES = {"samba": (IDENTITY_52B, OWNERSHIP_52B), "sftpgo": (BOOTSTRAP_GATE_52B,)}


class RuntimeImagesMixin(object):
    """Docker plumbing shared by the runtime probes of the entrypoints. Not
    a TestCase — nothing here is collected. A reachable Docker daemon and
    the two pinned sibling images present locally (the suite pulls and
    builds nothing; absent: NOT PROVEN, with the reason), a throwaway host
    tree and env file, and the readback of `.Config.Entrypoint` from the
    containers Compose CREATES — never starts — out of a generated file."""

    def daemon_precheck(self):
        """A docker CLI and a reachable daemon, or NOT PROVEN with the reason."""
        docker = shutil.which("docker")
        if not docker:
            self.not_proven("docker CLI not found; the runtime entrypoint probes are NOT PROVEN")
        info = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"],
                              capture_output=True, text=True, timeout=120)
        if info.returncode != 0:
            self.not_proven("Docker daemon not reachable; the runtime entrypoint probes are "
                            "NOT PROVEN (%s)" % info.stderr.strip()[:160])
        self.docker = docker

    def make_host_tree(self):
        """A throwaway host root below a temp directory: the state and config
        directories, the two exports (every bind source the files declare)."""
        self.tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-runtime-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = os.path.join(self.tmp, "state")
        for rel in RUNTIME_HOST_TREE:
            os.makedirs(os.path.join(self.root, rel))

    def docker_precheck(self):
        self.daemon_precheck()
        self.images = dict((name, contract["image"]) for name, contract in SIBLING_CONTRACT.items())
        for image in sorted(self.images.values()):
            if not self.image_exists(image):
                self.not_proven("image %s is not present locally (the suite pulls nothing); "
                                "the runtime entrypoint probes are NOT PROVEN" % image)
        self.make_host_tree()
        # A stand-in for the panel-only image key: an image this probe
        # already requires locally. The devbox container is created as the
        # writers' dependency and never started.
        self.values = dict(VALID_ENV, DEVBOX_HOST_PATH=self.root,
                           DEVBOX_IMAGE=self.images["samba"])
        self.env = write_env(self.values)
        self.addCleanup(os.unlink, self.env)

    def image_exists(self, image):
        return subprocess.run(
            [self.docker, "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True, text=True, timeout=120).returncode == 0

    def compose(self, path, project, *args):
        return subprocess.run(
            [self.docker, "compose", "--env-file", self.env, "-f", path, "-p", project]
            + list(args), capture_output=True, text=True, timeout=300)

    def runtime_entrypoints(self, path, project):
        """{service: .Config.Entrypoint} of the file-service containers
        Compose created (and did not start) out of `path`; the containers
        are removed again whatever the outcome."""
        created = self.compose(path, project, "create")
        try:
            self.assertEqual(created.returncode, 0,
                             "docker compose create out of %s: %s"
                             % (path, created.stderr[-500:]))
            out = {}
            for name in RUNTIME_SERVICES:
                ids = self.compose(path, project, "ps", "-a", "-q", name)
                self.assertEqual(ids.returncode, 0, ids.stderr)
                self.assertEqual(len(ids.stdout.split()), 1,
                                 "exactly one %s container, got %r" % (name, ids.stdout))
                container = ids.stdout.strip()
                state = subprocess.run(
                    [self.docker, "inspect", "--format", "{{.State.Status}}", container],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(state.stdout.strip(), "created",
                                 "the probe never starts a container (%s is %r)"
                                 % (name, state.stdout.strip()))
                entry = subprocess.run(
                    [self.docker, "inspect", "--format", "{{json .Config.Entrypoint}}", container],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(entry.returncode, 0, entry.stderr)
                out[name] = json.loads(entry.stdout)
            return out
        finally:
            down = self.compose(path, project, "down")
            self.assertEqual(down.returncode, 0, "docker compose down: %s" % down.stderr[-300:])


class EntrypointRuntimeP3(RuntimeImagesMixin, ProbeMixin, unittest.TestCase):
    """The runtime scripts, taken from containers: Compose CREATES (never
    starts) the file services out of a generated file in a throwaway project
    on a throwaway host tree, and `.Config.Entrypoint` of each container is
    read back with docker inspect. Compose reads `$$` as the literal `$`
    when it writes the container (its `config` output keeps `$$`), so the
    runtime script must be the model text with `$$` -> `$`, carrying the
    verified expressions byte for byte — the very text that ran on the
    pinned images.

    The suite neither builds nor pulls. The panel variant names the devbox
    image through DEVBOX_IMAGE: the probe hands it a locally present
    stand-in (the writers' dependency container is created and never
    started). The standalone variant names the local build tag and is probed
    only where that image exists. Without a daemon, or without the two
    pinned sibling images locally: NOT PROVEN, never green.
    """

    def setUp(self):
        self.docker_precheck()

    def check_runtime(self, variant, path, project):
        runtime = self.runtime_entrypoints(path, project)
        for name in RUNTIME_SERVICES:
            script = entrypoint_scalar(read(path), name)
            self.assertIsNotNone(script, "%s entrypoint of %s" % (name, path))
            self.assertEqual(runtime[name], ["/bin/sh", "-c", script.replace("$$", "$")],
                             "%s: the runtime script is the model text with `$$` read as `$`"
                             % name)
            self.assertNotIn("$$", runtime[name][2])
            for fixture in RUNTIME_FIXTURES[name]:
                self.assertIn(read(fixture), runtime[name][2],
                              "%s must reach the %s container byte for byte (%s)"
                              % (fixture, name, variant))
        return runtime

    def test_panel_runtime_entrypoints(self):
        self.check_runtime("panel", os.path.join(REPO_ROOT, GENERATED_PANEL),
                           "g9sp3rt%d-panel" % os.getpid())

    def test_standalone_runtime_entrypoints(self):
        tag = DEVBOX_IMAGE_LOCAL[len("image: "):]
        if not self.image_exists(tag):
            self.not_proven("the local build tag %s is not present (the suite builds nothing); "
                            "the runtime entrypoint of the standalone variant is NOT PROVEN"
                            % tag)
        self.check_runtime("standalone", os.path.join(REPO_ROOT, GENERATED),
                           "g9sp3rt%d-standalone" % os.getpid())

    def test_control_the_probe_measures_real_interpolation(self):
        """Behaviour mutation of the probe: a `${KEY:?...}` of a declared key
        written into a COPY of the panel entrypoint is substituted by Compose
        when the container is written — the runtime text then differs from
        the model text and carries the fake value — while `$$` only loses its
        escape. The repository file is untouched."""
        repo_file = os.path.join(REPO_ROOT, GENERATED_PANEL)
        repo_digest = sha256_file(repo_file)
        copy = os.path.join(self.tmp, "compose.panel.yml")
        text = read(GENERATED_PANEL)
        marker = "        exec /init\n"
        self.assertEqual(text.count(marker), 1)
        mutated = text.replace(
            marker, '        echo ${DEVBOX_UID:?DEVBOX_UID is not set}\n' + marker, 1)
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(mutated)
        try:
            runtime = self.runtime_entrypoints(copy, "g9sp3rt%d-control" % os.getpid())
        finally:
            self.assertEqual(sha256_file(repo_file), repo_digest,
                             "the probe wrote the repository's %s" % GENERATED_PANEL)
        script = entrypoint_scalar(mutated, "samba").replace("$$", "$")
        self.assertIn("${DEVBOX_UID:?DEVBOX_UID is not set}", script)
        self.assertNotEqual(runtime["samba"], ["/bin/sh", "-c", script],
                            "the declared key was substituted when the container was written")
        self.assertIn("echo %s\n" % VALID_ENV["DEVBOX_UID"], runtime["samba"][2])
        self.assertNotIn("${DEVBOX_UID", runtime["samba"][2])
        for fixture in RUNTIME_FIXTURES["samba"]:
            self.assertIn(read(fixture), runtime["samba"][2])


# ---------------------------------------------------------------------------
# 3c. The runtime entrypoints EXECUTED on the pinned images.
# ---------------------------------------------------------------------------

# The byte-order mark, written as an escape: an invisible literal is not
# something a reader or an editor should keep track of.
BOM = "\ufeff"
# The marker a script reaches when every check passed: the final exec is
# replaced by it, so no service is ever started.
EXECUTION_MARKER = {"samba": "PRECHECK-PASSED", "sftpgo": "GATE-PASSED"}
EXECUTION_TAIL = {"samba": "exec /init\n", "sftpgo": "exec sftpgo serve\n"}
# Anchors of the repository Samba example (hand-made variants of it are the
# configs of the cases; placeholders only, no secret).
SM_FRUIT = '  - "fruit:nfs_aces = no"\n'
SM_FORCE_USER = '  - "force user = devbox"\n'
SM_FORCE_GROUP = '  - "force group = devbox"\n'
SM_VALIDUSERS = '    validusers: operator\n'


def network(value):
    """A bootstrap mutation adding one allow-list network."""
    return lambda d: d["ip_lists"].append(
        {"ipornet": value, "type": 1, "mode": 1, "protocols": 0})


def dirty_samba(text):
    """The example with a second `force user` line and a creation mask in
    global: refused by the ownership and identity checks when it is the one
    document; as a SECOND document only the document guard sees it."""
    return text.replace(SM_FRUIT, SM_FRUIT + '  - "create mask = 0777"\n'
                        '  - "force user = root"\n', 1)

SM_UID = "    uid: 1000\n"
SM_PASSWORD = "password: REPLACE-WITH-GENERATED-PASSWORD-1"


class EntrypointExecutionP3(RuntimeImagesMixin, ProbeMixin, unittest.TestCase):
    """The runtime entrypoints EXECUTED on the pinned images. The scripts
    are the ones Compose wrote into containers it created out of
    deploy/compose.panel.yml (never started); their final `exec` is replaced
    by an echo marker, and every case runs the script in a throw-away
    container of its own image (`docker run --rm --network none`) with the
    config directory mounted read-only at /etc/g9s/files, the two export
    directories, and — for samba — the identity env. A PASS case must reach
    the marker (rc 0); a REJECT case must stop before it (rc != 0) naming
    its class of defect and never the marker. The configs are the repository
    examples and hand-made variants of them.

    Proven here: the decision of each check by the real yq of the Samba
    image and the real jq of the SFTPGo image. Not proven: anything the
    services do after the exec (nothing is started). Without a daemon or
    without the two pinned sibling images locally: NOT PROVEN, never green.
    """

    def setUp(self):
        self.docker_precheck()
        self.scripts = self.runtime_entrypoints(
            os.path.join(REPO_ROOT, GENERATED_PANEL), "g9sp3ex%d-panel" % os.getpid())
        self.run_script = {}
        for name in RUNTIME_SERVICES:
            entry = self.scripts[name]
            self.assertEqual(entry[:2], ["/bin/sh", "-c"], "%s entrypoint shape" % name)
            script = entry[2]
            self.assertEqual(script.count(EXECUTION_TAIL[name]), 1,
                             "precondition: the single final exec of %s" % name)
            path = os.path.join(self.tmp, "run-%s.sh" % name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(script.replace(EXECUTION_TAIL[name],
                                        "echo %s\n" % EXECUTION_MARKER[name]))
            self.run_script[name] = path
        self.cases = os.path.join(self.tmp, "cases")
        os.mkdir(self.cases)

    # --- cases and the executor ------------------------------------------------

    def write_case(self, name, filename, text):
        path = os.path.join(self.cases, name)
        os.mkdir(path)
        if filename is not None:
            with open(os.path.join(path, filename), "w", encoding="utf-8") as fh:
                fh.write(text)
        return path

    def samba_case(self, name, *replacements):
        """A samba.yml variant of the repository example: each (old, new) is
        applied once and `old` must be part of the example."""
        text = read(SAMBA_EXAMPLE)
        for old, new in replacements:
            self.assertIn(old, text, "precondition: the example carries %r" % old[:50])
            text = text.replace(old, new, 1)
        return self.write_case(name, "samba.yml", text)

    def bootstrap_case(self, name, mutate=None, raw=None):
        """A bootstrap.json variant of the repository example."""
        data = json.loads(read(BOOTSTRAP))
        if mutate is not None:
            mutate(data)
        return self.write_case(name, "bootstrap.json",
                               raw if raw is not None else json.dumps(data, indent=2) + "\n")

    def execute(self, service, case, uid="1000", gid="1000", script=None):
        """(rc, output) of the runtime script of `service` run in a
        throw-away container of its image on the config directory `case`."""
        argv = [self.docker, "run", "--rm", "--network", "none"]
        # The service identity the compose file declares for the writer.
        if service == "samba":
            argv += ["-e", "DEVBOX_RUNTIME_UID=%s" % uid, "-e", "DEVBOX_RUNTIME_GID=%s" % gid]
        argv += ["--user", "%s:%s" % (uid, gid)] if service == "sftpgo" else []
        argv += ["-v", "%s:/ep.sh:ro" % (script or self.run_script[service]),
                 "-v", "%s:/export/home" % os.path.join(self.root, "home"),
                 "-v", "%s:/export/workspaces" % os.path.join(self.root, "workspaces"),
                 "-v", "%s:/etc/g9s/files:ro" % case,
                 "--entrypoint", "/bin/sh", self.images[service], "/ep.sh"]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        return proc.returncode, proc.stdout + proc.stderr

    def assert_pass(self, service, case, uid="1000", gid="1000", script=None):
        rc, output = self.execute(service, case, uid, gid, script)
        self.assertEqual(rc, 0, "%s on %s: a config that passes every check must reach "
                                "the marker; output:\n%s" % (service, case, output[-800:]))
        self.assertIn(EXECUTION_MARKER[service], output)
        for refusal in ("devbox: invalid", "is missing or unreadable"):
            self.assertNotIn(refusal, output)

    def assert_reject(self, service, case, *fragments, **kwargs):
        rc, output = self.execute(service, case, kwargs.get("uid", "1000"),
                                  kwargs.get("gid", "1000"), kwargs.get("script"))
        self.assertNotEqual(rc, 0, "%s on %s: this config must be refused; output:\n%s"
                            % (service, case, output[-800:]))
        self.assertNotIn(EXECUTION_MARKER[service], output,
                         "a refused config must never reach the marker")
        self.assertIn("devbox: ", output, "the refusal is named on the output")
        for fragment in fragments:
            self.assertIn(fragment, output)

    def without_refusal(self, service, index):
        """A copy of the run script of `service` without its index-th
        multi-line yq refusal (0 = ownership, 1 = identity)."""
        with open(self.run_script[service], encoding="utf-8") as fh:
            script = fh.read()
        blocks = list(re.finditer(
            r"(?m)^yq -e '\n(?P<expr>.+?)' " + re.escape(SAMBAYQL_PATH)
            + r" >/dev/null 2>&1 \|\| \{ echo \"[^\n]+\" >&2; exit 1; \}\n", script, re.S))
        self.assertEqual(len(blocks), 2, "precondition: the two multi-line refusals")
        found = blocks[index]
        path = os.path.join(self.tmp, "run-%s-without-%d.sh" % (service, index))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script[:found.start()] + script[found.end():])
        return path

    def with_gate_bypassed(self):
        """A copy of the sftpgo run script whose gate answer is ignored."""
        with open(self.run_script["sftpgo"], encoding="utf-8") as fh:
            script = fh.read()
        gate = next(l for l in script.split("\n") if l.startswith('[ "$violations" = OK ] || {'))
        path = os.path.join(self.tmp, "run-sftpgo-gate-bypassed.sh")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script.replace(gate + "\n", ": # gate answer ignored\n", 1))
        return path

    # --- Samba: positive controls ---------------------------------------------

    SAMBA_PASS = (
        ("the repository example", ()),
        ("identity lines in upper case",
         ((SM_FORCE_USER + SM_FORCE_GROUP,
           '  - "Force User = devbox"\n  - "Force Group = devbox"\n'),)),
        ("identity lines with tabs and uneven spaces",
         ((SM_FORCE_USER + SM_FORCE_GROUP,
           '  - "force\tuser\t=\tdevbox"\n  - "force   group =devbox"\n'),)),
        ("harmless share options beside the deny-list",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    options:\n      - "veto files = /_tmp_/"\n'
                                         '      - "acl allow execute always = yes"\n'
                                         '    recycle: "no"\n'),)),
        ("fruit:nfs_aces in another case",
         ((SM_FRUIT, '  - "Fruit:NFS_Aces = NO"\n'),)),
        ("an explicit marker of the first document", (("auth:\n", "---\nauth:\n"),)),
        ("dots inside a value",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    comment: "a.b.c and text"\n'),)),
    )

    def test_samba_passes(self):
        for index, (label, replacements) in enumerate(self.SAMBA_PASS):
            with self.subTest(case=label):
                self.assert_pass("samba", self.samba_case("sm-pass-%d" % index, *replacements))

    # --- Samba: identity -------------------------------------------------------

    SAMBA_IDENTITY_REJECT = (
        ("a second Force User = root in another case",
         ((SM_FORCE_USER, SM_FORCE_USER + '  - "Force User = root"\n'),), "1000", "1000"),
        ("a second force user = root with tabs",
         ((SM_FORCE_USER, SM_FORCE_USER + '  - "force\tuser = root"\n'),), "1000", "1000"),
        ("a second FORCE GROUP = other",
         ((SM_FORCE_GROUP, SM_FORCE_GROUP + '  - "FORCE GROUP = other"\n'),), "1000", "1000"),
        ("a trailing word on the force user line",
         ((SM_FORCE_USER, '  - "force user = devbox extra"\n'),), "1000", "1000"),
        ("auth uid different from the identity env", ((SM_UID, "    uid: 1001\n"),), "1000", "1000"),
        ("the identity env of another uid", (), "2000", "2000"),
        ("an empty identity env", (), "", "1000"),
    )

    def test_samba_identity_refusals(self):
        for index, (label, replacements, uid, gid) in enumerate(self.SAMBA_IDENTITY_REJECT):
            with self.subTest(case=label):
                self.assert_reject("samba", self.samba_case("sm-identity-%d" % index, *replacements),
                                   MULTI_REFUSALS[1][3], uid=uid, gid=gid)

    # --- Samba: ownership (masks, ACL, vfs objects, admin users, `$`, shape) --

    SAMBA_OWNERSHIP_REJECT = (
        ("fruit:nfs_aces missing", ((SM_FRUIT, ""),)),
        ("fruit:nfs_aces = yes", ((SM_FRUIT, '  - "fruit:nfs_aces = yes"\n'),)),
        ("a fruit parameter in share options",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    options:\n      - "FRUIT:nfs_aces=no"\n'),)),
        ("force create mode in share options with inner whitespace",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    options:\n      - "Force  Create\tMode=0666"\n'),)),
        ("create mask in global", ((SM_FRUIT, SM_FRUIT + '  - "create mask = 0777"\n'),)),
        ("vfs objects in global", ((SM_FRUIT, SM_FRUIT + '  - "vfs objects = full_audit"\n'),)),
        ("ACL inheritance in global with uneven whitespace",
         ((SM_FRUIT, SM_FRUIT + '  - "Inherit  Owner  =  unix"\n'),)),
        ("admin users in global with a tab", ((SM_FRUIT, SM_FRUIT + '  - "Admin\tUsers = operator"\n'),)),
        ("admin users in share options",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    options:\n      - "admin users = operator"\n'),)),
        ("the admin users field of the share set",
         ((SM_VALIDUSERS, SM_VALIDUSERS + "    adminusers: operator\n"),)),
        ("a $ in a global line", ((SM_FRUIT, SM_FRUIT + '  - "comment = a$b"\n'),)),
        ("a $ in a share option",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    options:\n      - "veto files = /$x/"\n'),)),
        ("a $ in a password", ((SM_PASSWORD, SM_PASSWORD + "$"),)),
        ("a non-string entry in global", ((SM_FRUIT, "  - fruit: nfs_aces\n"),)),
        ("a non-string share option",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    options:\n      - "veto files = /_tmp_/"\n'
                                         '      - {veto: files}\n'),)),
        # W2: a dollar or a line break in a value or in a key (envsubst, and
        # the image echoes every string as one smb.conf line).
        ("a line break inside a share value",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    comment: "line one\\nforce user = root"\n'),)),
        ("a line break inside a global line",
         ((SM_FRUIT, SM_FRUIT + '  - "comment = a\\nforce group = root"\n'),)),
        ("a carriage return inside a value",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    comment: "line one\\rforce user = root"\n'),)),
        # An EXTRA key carrying a dollar: every other check still passes
        # (a dollar in place of the `user` field would be refused by STRUCT
        # whatever the envsubst branch says — measured on the image).
        ("a dollar in an extra key of the share",
         ((SM_VALIDUSERS, SM_VALIDUSERS + '    "$note": x\n'),)),
        ("a dollar in an extra key of an auth entry",
         (("    group: devbox\n", '    group: devbox\n    "$note": x\n'),)),
    )

    def test_samba_ownership_refusals(self):
        for index, (label, replacements) in enumerate(self.SAMBA_OWNERSHIP_REJECT):
            with self.subTest(case=label):
                self.assert_reject("samba", self.samba_case("sm-ownership-%d" % index, *replacements),
                                   MULTI_REFUSALS[0][3])

    # --- Samba: a second YAML document (the image renders every document) ------

    SAMBA_DOCUMENT_REJECT = (
        ("a clean second document", lambda text: text + "---\n" + text),
        ("a dirty second document", lambda text: text + "---\n" + dirty_samba(text)),
        ("a dirty first document", lambda text: dirty_samba(text) + "---\n" + text),
        ("a junk second document",
         lambda text: text + "---\n# a comment only, a second document\n{}\n"),
    )

    def test_samba_second_document_refusals(self):
        for index, (label, build) in enumerate(self.SAMBA_DOCUMENT_REJECT):
            with self.subTest(case=label):
                case = self.write_case("sm-two-docs-%d" % index, "samba.yml", build(read(SAMBA_EXAMPLE)))
                self.assert_reject("samba", case,
                                   "the file must hold exactly one YAML document")

    # --- Samba: the other refusals --------------------------------------------

    def test_samba_structure_and_boundary_refusals(self):
        cases = (
            ("wide links in global", ((SM_FRUIT, SM_FRUIT + '  - "wide links = yes"\n'),),
             "global must not override wide links"),
            ("a second share rooted elsewhere",
             ((SM_VALIDUSERS, SM_VALIDUSERS + "  - name: extra\n    path: /data\n"),),
             "exactly one share with path /export is required"),
        )
        for index, (label, replacements, fragment) in enumerate(cases):
            with self.subTest(case=label):
                self.assert_reject("samba", self.samba_case("sm-boundary-%d" % index, *replacements),
                                   fragment)
        with self.subTest(case="no config file"):
            self.assert_reject("samba", self.write_case("sm-missing", None, None),
                               "is missing or unreadable")

    # --- SFTPGo ----------------------------------------------------------------

    def test_bootstrap_passes(self):
        for index, (label, mutate) in enumerate((
                ("the repository example", None),
                ("an empty group list", lambda d: d["users"][0].update(groups=[])),
                ("an IPv6 network", lambda d: d["ip_lists"].append(
                    {"ipornet": "fd00::/64", "type": 1, "mode": 1, "protocols": 0})),
                ("a NAT64 network", network("64:ff9b::/96")),
                ("an IPv4-compatible network", network("::/96")))):
            with self.subTest(case=label):
                self.assert_pass("sftpgo", self.bootstrap_case("bs-pass-%d" % index, mutate))

    BOOTSTRAP_REJECT = (
        ("home_dir /", lambda d: d["users"][0].update(home_dir="/"), "home-dir:0"),
        ("virtual folders", lambda d: d["users"][0].update(virtual_folders=[
            {"name": "x", "virtual_path": "/x", "mapped_path": "/etc"}]), "virtual-folders:0"),
        ("group mappings", lambda d: d["users"][0].update(groups=[{"name": "g", "type": 1}]),
         "groups:0"),
        ("the wildcard right", lambda d: d["users"][0]["permissions"]["/"].append("*"),
         "forbidden-permission:0"),
        ("the chmod right", lambda d: d["users"][0]["permissions"]["/"].append("chmod"),
         "forbidden-permission:0"),
        ("a zero-length network", lambda d: d["ip_lists"].append(
            {"ipornet": "192.0.2.1/0", "type": 1, "mode": 1, "protocols": 0}), "wildcard:2"),
        ("no admin", lambda d: d.update(admins=[]), "structure"),
    )

    def test_bootstrap_boundary_refusals(self):
        for index, (label, mutate, fragment) in enumerate(self.BOOTSTRAP_REJECT):
            with self.subTest(case=label):
                self.assert_reject("sftpgo", self.bootstrap_case("bs-boundary-%d" % index, mutate),
                                   SFTPGO_BOUNDARY_MESSAGE.replace("$$violations", ""), fragment)

    # W2: the allow-list notation and the spelling of keys. The service
    # decodes keys case-insensitively and folds non-ASCII letters, and it
    # normalizes an IPv4-mapped address to IPv4 (::ffff:0:0/96 is
    # 0.0.0.0/0); `/` names the permissions of a path and is not a key
    # spelling problem — a slash key elsewhere is an unknown section.
    BOOTSTRAP_NOTATION_REJECT = (
        ("an IPv4-mapped network in hex", network("::ffff:0:0/96"), "ip-mapped"),
        ("an IPv4-mapped network in dotted form", network("::ffff:10.0.0.0/104"), "ip-mapped"),
        ("a key with a long s", lambda d: d["users"][0].update(**{"permſions": {"/": ["*"]}}),
         "keys"),
        ("a key with a Cyrillic letter",
         lambda d: d["users"][0].update(**{"grоups": [{"name": "g", "type": 1}]}), "keys"),
        ("a key with a dash", lambda d: d["users"][0].update(**{"created-at": "2026-01-01"}),
         "keys"),
        ("a slash key at the top level", lambda d: d.__setitem__("/", "x"), "top-level"),
        # W3: the mapped address by the GROUPS of the address — every spelling.
        ("an IPv4-mapped network in upper-case hex", network("::FFFF:0:0/96"), "ip-mapped"),
        ("an IPv4-mapped network spelled out", network("0:0:0:0:0:ffff:0:0/96"), "ip-mapped"),
        ("an IPv4-mapped network with zero-padded groups",
         network("0000:0000:0000:0000:0000:FFFF:0000:0000/96"), "ip-mapped"),
        ("an IPv4-mapped network spelled out with a dotted tail",
         network("0:0:0:0:0:ffff:10.0.0.0/104"), "ip-mapped"),
        ("a single IPv4-mapped address", network("::ffff:1.2.3.4"), "ip-mapped"),
        ("an all-zero IPv6 network", network("0:0:0:0:0:0:0:0/0"), "wildcard"),
        ("an IPv6 network with a prefix beyond 128", network("fd00::/130"), "ip-form"),
    )

    def test_bootstrap_notation_refusals(self):
        for index, (label, mutate, fragment) in enumerate(self.BOOTSTRAP_NOTATION_REJECT):
            with self.subTest(case=label):
                self.assert_reject("sftpgo", self.bootstrap_case("bs-notation-%d" % index, mutate),
                                   SFTPGO_BOUNDARY_MESSAGE.replace("$$violations", ""), fragment)

    def test_bootstrap_byte_order_mark_is_refused(self):
        """A byte-order mark passes jq and stops the loader of the service:
        the gate reads the undecoded file beside the decoded input. The
        paired control is the same document without the mark."""
        document = json.dumps(json.loads(read(BOOTSTRAP)))
        self.assert_reject("sftpgo", self.bootstrap_case("bs-bom", raw=BOM + document),
                           SFTPGO_BOUNDARY_MESSAGE.replace("$$violations", ""), "byte-order-mark")
        self.assert_pass("sftpgo", self.bootstrap_case("bs-no-bom", raw=document))

    def test_bootstrap_broken_json_is_refused(self):
        self.assert_reject("sftpgo", self.bootstrap_case("broken", raw='{"broken'),
                           SFTPGO_STRUCTURE_PREFIX)
        with self.subTest(case="no bootstrap file"):
            self.assert_reject("sftpgo", self.write_case("bs-missing", None, None),
                               "is missing or unreadable")

    # The service decodes JSON keys case-insensitively: a key in another
    # case would slip past every check of the gate, so the gate refuses it.
    BOOTSTRAP_KEY_CASE = (
        ("HOME_DIR beside home_dir", lambda d: d["users"][0].__setitem__("HOME_DIR", "/")),
        ("a Users section beside users",
         lambda d: d.__setitem__("Users", [{"username": "root2", "password": "x",
                                            "home_dir": "/", "permissions": {"/": ["*"]}}])),
        ("PERMISSIONS beside permissions",
         lambda d: d["users"][0].__setitem__("PERMISSIONS", {"/": ["*"]})),
        ("VIRTUAL_FOLDERS beside virtual_folders",
         lambda d: d["users"][0].__setitem__(
             "VIRTUAL_FOLDERS", [{"name": "x", "virtual_path": "/x", "mapped_path": "/etc"}])),
    )

    def test_bootstrap_key_case_refusals(self):
        for index, (label, mutate) in enumerate(self.BOOTSTRAP_KEY_CASE):
            with self.subTest(case=label):
                self.assert_reject("sftpgo", self.bootstrap_case("bs-keys-%d" % index, mutate), "keys")

    # --- behaviour mutations of the scripts under test -------------------------

    def test_control_each_refusal_is_owned_by_its_check(self):
        """With the check that refuses a config removed, the very same
        config reaches the marker: a REJECT above is owned by that check
        (not by a parse error or by another check), and the positive path is
        open for this config. Paired controls: the full script refuses."""
        pairs = (
            ("the admin users field", "samba",
             self.samba_case("ctl-admin-field", (SM_VALIDUSERS,
                                                 SM_VALIDUSERS + "    adminusers: operator\n")),
             MULTI_REFUSALS[0][3], lambda: self.without_refusal("samba", 0)),
            ("a $ in the file", "samba",
             self.samba_case("ctl-dollar", (SM_FRUIT, SM_FRUIT + '  - "comment = a$b"\n')),
             MULTI_REFUSALS[0][3], lambda: self.without_refusal("samba", 0)),
            ("a non-string entry in global", "samba",
             self.samba_case("ctl-shape", (SM_FRUIT, "  - fruit: nfs_aces\n")),
             MULTI_REFUSALS[0][3], lambda: self.without_refusal("samba", 0)),
            ("a second Force User = root", "samba",
             self.samba_case("ctl-second-root", (SM_FORCE_USER,
                                                 SM_FORCE_USER + '  - "Force User = root"\n')),
             MULTI_REFUSALS[1][3], lambda: self.without_refusal("samba", 1)),
            ("an uppercase JSON key", "sftpgo",
             self.bootstrap_case("ctl-keys", lambda d: d["users"][0].__setitem__("HOME_DIR", "/")),
             "keys", lambda: self.with_gate_bypassed()),
        )
        for label, service, case, fragment, weakened in pairs:
            with self.subTest(case=label):
                self.assert_reject(service, case, fragment)
                self.assert_pass(service, case, script=weakened())

    def weakened_script(self, service, name, old, new, times=1):
        """A copy of the run script of `service` with ONE branch weakened:
        `old` must occur exactly `times` times."""
        with open(self.run_script[service], encoding="utf-8") as fh:
            script = fh.read()
        self.assertEqual(script.count(old), times,
                         "precondition: %r applies %d time(s) in the %s script"
                         % (old[:50], times, service))
        path = os.path.join(self.tmp, "run-%s-%s.sh" % (service, name))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script.replace(old, new))
        return path

    def test_control_each_w2_refusal_is_owned_by_its_branch(self):
        """The branches of the W2 round: with the branch removed from the
        run script, the very same config reaches the marker — the refusal is
        owned by that branch and nothing else. Paired controls: the full
        script refuses."""
        ownership = MULTI_REFUSALS[0][3]
        # samba: the document guard (the image renders every document).
        junk = self.write_case("ctl-two-docs", "samba.yml", read(SAMBA_EXAMPLE)
                               + "---\n# a comment only, a second document\n{}\n")
        self.assert_reject("samba", junk, "the file must hold exactly one YAML document")
        self.assert_pass("samba", junk, script=self.weakened_script(
            "samba", "no-document-guard", SAMBA_DOCS_GUARD.replace("$$", "$") + "\n", ""))
        # samba: a line break in a value — the `[\n\r]` alternative of the
        # envsubst regular expression (in values and in keys alike).
        line_break = self.samba_case(
            "ctl-line-break", (SM_VALIDUSERS, SM_VALIDUSERS + '    comment: "line one\\nforce user = root"\n'))
        self.assert_reject("samba", line_break, ownership)
        self.assert_pass("samba", line_break, script=self.weakened_script(
            "samba", "no-line-break-alternative",
            'select(test("\\\\$|[\\\\n\\\\r]"))', 'select(test("\\\\$"))', 2))
        # samba: a dollar in a key — the keys counter of the envsubst branch
        # (an extra key: the other checks must stay silent for this config).
        dollar_key = self.samba_case("ctl-dollar-key", (SM_VALIDUSERS, SM_VALIDUSERS + '    "$note": x\n'))
        self.assert_reject("samba", dollar_key, ownership)
        self.assert_pass("samba", dollar_key, script=self.weakened_script(
            "samba", "no-key-counter",
            ' + ([$root | .. | select(type == "!!map") | keys[] | '
            'select(test("\\\\$|[\\\\n\\\\r]"))] | length)', ""))
        # sftpgo: a byte-order mark (the gate reads the undecoded file).
        document = json.dumps(json.loads(read(BOOTSTRAP)))
        mark = self.bootstrap_case("ctl-bom", raw=BOM + document)
        self.assert_reject("sftpgo", mark, "byte-order-mark")
        self.assert_pass("sftpgo", mark, script=self.weakened_script(
            "sftpgo", "no-bom",
            'if ($raw | startswith("\\uFEFF")) then "byte-order-mark" elif structure_ok then (',
            "if structure_ok then ("))
        # sftpgo: an IPv4-mapped network (normalized to IPv4 by the service).
        mapped = self.bootstrap_case("ctl-mapped", lambda d: d["ip_lists"].append(
            {"ipornet": "::ffff:0:0/96", "type": 1, "mode": 1, "protocols": 0}))
        self.assert_reject("sftpgo", mapped, "ip-mapped")
        self.assert_pass("sftpgo", mapped, script=self.weakened_script(
            "sftpgo", "no-mapped",
            'elif $v6 and ($address | groups | ipv4_mapped) then "ip-mapped"\n', ""))
        # sftpgo: a key with a long s — the canonical-spelling rule.
        long_s = self.bootstrap_case("ctl-long-s",
                                     lambda d: d["users"][0].update(**{"permſsions": {"/": ["*"]}}))
        self.assert_reject("sftpgo", long_s, "keys")
        self.assert_pass("sftpgo", long_s, script=self.weakened_script(
            "sftpgo", "no-key-rule",
            '(if ([.. | objects | keys[] | select(. != "/" and '
            '(test("^[a-z0-9_]+$") | not))] | length) > 0 then "keys" else empty end),\n', ""))
        # sftpgo: the mapped address in the expanded spelling — the groups
        # check (see test_control_the_mapped_check_holds_every_spelling).
        # sftpgo: the exception for the key `/` (the permissions of a path).
        # Without it the canonical file itself is refused — a false refusal
        # that the positives catch; a slash key elsewhere is an unknown
        # section, refused as such (measured: only at the top level).
        canonical = self.bootstrap_case("ctl-canonical", None)
        self.assert_pass("sftpgo", canonical)
        stricter = self.weakened_script(
            "sftpgo", "no-slash-exception",
            'select(. != "/" and (test("^[a-z0-9_]+$") | not))',
            'select((test("^[a-z0-9_]+$") | not))')
        rc, output = self.execute("sftpgo", canonical, script=stricter)
        self.assertNotEqual(rc, 0, "without the exception for `/` the canonical file must be refused")
        self.assertNotIn(EXECUTION_MARKER["sftpgo"], output)
        self.assertIn("keys", output)

    def test_control_the_mapped_check_holds_every_spelling(self):
        """The mapped-address check by the GROUPS of the address (W3). With
        the pre-W3 textual branch put back, the expanded spelling passes the
        gate while the compressed one is still refused — the defect the
        review found; with the branch as shipped every spelling is refused.
        Without the expansion of `::` the compressed spelling is no longer
        recognized; without the branch both pass; without `def groups` the
        gate is broken and refuses the canonical file (the positives catch a
        broken gate)."""
        compressed = self.bootstrap_case("ctl-mapped-compressed", network("::ffff:0:0/96"))
        expanded = self.bootstrap_case("ctl-mapped-expanded",
                                       network("0:0:0:0:0:ffff:0:0/96"))
        for case in (compressed, expanded):
            self.assert_reject("sftpgo", case, "ip-mapped")
        branch = 'elif $v6 and ($address | groups | ipv4_mapped) then "ip-mapped"\n'
        textual = self.weakened_script(
            "sftpgo", "textual-mapped-branch", branch,
            'elif ($address | ascii_downcase | test("^::ffff:")) then "ip-mapped"\n')
        self.assert_reject("sftpgo", compressed, "ip-mapped", script=textual)
        self.assert_pass("sftpgo", expanded, script=textual)
        no_expansion = self.weakened_script(
            "sftpgo", "no-expansion", '([range(8 - ($words | length)) | "0"])', "([])")
        self.assert_pass("sftpgo", compressed, script=no_expansion)
        self.assert_reject("sftpgo", expanded, "ip-mapped", script=no_expansion)
        without_branch = self.weakened_script("sftpgo", "no-mapped-branch", branch, "")
        for case in (compressed, expanded):
            self.assert_pass("sftpgo", case, script=without_branch)
        canonical = self.bootstrap_case("ctl-mapped-canonical", None)
        broken = self.weakened_script("sftpgo", "no-groups", SFTPGO_GATE_GROUPS, "")
        rc, output = self.execute("sftpgo", canonical, script=broken)
        self.assertNotEqual(rc, 0, "without def groups the gate is broken: the canonical "
                                   "file must be refused, not passed")
        self.assertNotIn(EXECUTION_MARKER["sftpgo"], output)
        self.assertIn(SFTPGO_STRUCTURE_PREFIX, output)
        self.assert_pass("sftpgo", canonical)


# ---------------------------------------------------------------------------
# 3d. The second authorized key of the panel variant, read back from a
# container Compose CREATED (never started) out of deploy/compose.panel.yml.
# ---------------------------------------------------------------------------

class AuthorizedKeysJoinP3(RuntimeImagesMixin, ProbeMixin, unittest.TestCase):
    """The authorized list the panel variant hands to the devbox entrypoint,
    read back from a container. Compose CREATES (never starts) the devbox
    service out of deploy/compose.panel.yml with an env file written in the
    panel's own codec — one line per value, KEY="<value>", with `\\`, `"` and
    `$` escaped by a backslash, the way the agent writes the file on the
    node — and `.Config.Env` of the container is read with docker inspect.
    The value of DEVBOX_RUNTIME_AUTHORIZED_KEYS must be:

      only the first key set (or the second key empty)  ->  key1, one line
      break: exactly one non-empty line;
      both keys set                                      ->  key1, a line
      break, key2: exactly two non-empty lines.

    Controls: (1) in a COPY of the template without the YAML line break of
    the join the two keys arrive as ONE glued line — the line break is what
    carries the list; (2) in a COPY where the second key substitutes in the
    required form `${KEY:?...}`, a missing second key fails `compose create`
    — the default-empty `${KEY:-}` is what keeps the key optional.

    Proven here: what the entrypoint of devbox would receive. Not proven:
    the SSH login itself (nothing is started; the manager's evidence run
    covers it on the unchanged image). Without a daemon, or without the
    locally built image g9s-devbox:p2-local (the suite builds and pulls
    nothing): NOT PROVEN, never green.
    """

    def setUp(self):
        self.daemon_precheck()
        self.image = DEVBOX_IMAGE_LOCAL[len("image: "):]
        if not self.image_exists(self.image):
            self.not_proven("image %s is not present locally (the suite builds and pulls "
                            "nothing); the authorized-keys join probe is NOT PROVEN"
                            % self.image)
        self.make_host_tree()
        self.template = os.path.join(REPO_ROOT, GENERATED_PANEL)
        self.repo_digest = sha256_file(self.template)
        self.addCleanup(self.assert_sha_untouched)
        # The first key alone; the second key is added by the cases.
        self.first_only = dict(VALID_ENV, DEVBOX_HOST_PATH=self.root,
                               DEVBOX_IMAGE=self.image,
                               DEVBOX_AUTHORIZED_KEYS=AUTHORIZED_KEY_1)
        self.both = dict(self.first_only, DEVBOX_AUTHORIZED_KEYS_2=AUTHORIZED_KEY_2)

    def assert_sha_untouched(self):
        self.assertEqual(sha256_file(self.template), self.repo_digest,
                         "the probe wrote the repository's %s" % GENERATED_PANEL)

    @staticmethod
    def nonempty_lines(value):
        return [line for line in value.split("\n") if line.strip()]

    def panel_env_file(self, name, values):
        """The env file in the panel's own codec: one line per value,
        KEY="<value>", with `\\`, `"` and `$` escaped by a backslash."""
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            for key, value in values.items():
                escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
                fh.write('%s="%s"\n' % (key, escaped))
        return path

    def container_env(self, label, path, values):
        """{name: value} of .Config.Env of a devbox container Compose created
        (and did not start) out of `path`; the container is removed again
        whatever the outcome."""
        env_file = self.panel_env_file("%s.env" % label, values)
        compose = lambda *args: subprocess.run(
            [self.docker, "compose", "--env-file", env_file, "-f", path,
             "-p", "g9sp3keys%d-%s" % (os.getpid(), label)] + list(args),
            capture_output=True, text=True, timeout=300)
        created = compose("create", "devbox")
        try:
            self.assertEqual(created.returncode, 0,
                             "docker compose create devbox out of %s: %s"
                             % (path, created.stderr[-500:]))
            ids = compose("ps", "-a", "-q", "devbox")
            self.assertEqual(ids.returncode, 0, ids.stderr)
            self.assertEqual(len(ids.stdout.split()), 1,
                             "exactly one devbox container, got %r" % ids.stdout)
            container = ids.stdout.strip()
            state = subprocess.run(
                [self.docker, "inspect", "--format", "{{.State.Status}}", container],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(state.stdout.strip(), "created",
                             "the probe never starts a container (devbox is %r)"
                             % state.stdout.strip())
            entry = subprocess.run(
                [self.docker, "inspect", "--format", "{{json .Config.Env}}", container],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(entry.returncode, 0, entry.stderr)
            return dict(item.split("=", 1) for item in json.loads(entry.stdout))
        finally:
            down = compose("down")
            self.assertEqual(down.returncode, 0, "docker compose down: %s" % down.stderr[-300:])

    def runtime_keys(self, label, path, values):
        env = self.container_env(label, path, values)
        self.assertIn("DEVBOX_RUNTIME_AUTHORIZED_KEYS", env, sorted(env))
        return env["DEVBOX_RUNTIME_AUTHORIZED_KEYS"]

    def template_copy(self, name, old, new):
        """A copy of the panel template with one replacement (it must apply)."""
        text = read(GENERATED_PANEL)
        self.assertEqual(text.count(old), 1, "precondition: %r applies exactly once" % old[:60])
        copy = os.path.join(self.tmp, name)
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new, 1))
        return copy

    def test_only_the_first_key_gives_one_key_line(self):
        for label, second in (("unset", None), ("empty", "")):
            with self.subTest(second_key=label):
                values = dict(self.first_only)
                if second is not None:
                    values["DEVBOX_AUTHORIZED_KEYS_2"] = second
                value = self.runtime_keys("first-%s" % label, self.template, values)
                self.assertEqual(value, AUTHORIZED_KEY_1 + "\n")
                self.assertEqual(len(self.nonempty_lines(value)), 1)
                self.assertNotIn(AUTHORIZED_KEY_2, value)

    def test_both_keys_give_two_key_lines(self):
        value = self.runtime_keys("both", self.template, self.both)
        self.assertEqual(value, AUTHORIZED_KEY_1 + "\n" + AUTHORIZED_KEY_2)
        self.assertEqual(len(self.nonempty_lines(value)), 2)

    def test_control_the_line_break_is_load_bearing(self):
        """Behaviour mutation of the template: without the YAML line break
        of the join the second key is glued to the first — one line, one
        authorized key. Paired control: the repository file gives two."""
        copy = self.template_copy("compose.panel.no-break.yml",
                                  KEYS_LINE_PANEL, KEYS_LINE_PANEL.replace("}\\n${", "}${"))
        value = self.runtime_keys("no-break", copy, self.both)
        self.assertEqual(value, AUTHORIZED_KEY_1 + AUTHORIZED_KEY_2)
        self.assertEqual(len(self.nonempty_lines(value)), 1,
                         "without the line break the entrypoint would see ONE key")
        paired = self.runtime_keys("paired", self.template, self.both)
        self.assertEqual(len(self.nonempty_lines(paired)), 2)

    def test_control_the_optional_form_holds_the_key_optional(self):
        """Behaviour mutation of the template: with the second key in the
        required form `${KEY:?...}` a missing second key fails
        `compose create` — the default-empty `${KEY:-}` is what keeps the
        key optional. Paired controls: both keys set on the same copy, and
        only the first key on the repository file, both create fine."""
        copy = self.template_copy(
            "compose.panel.required-second.yml", "${DEVBOX_AUTHORIZED_KEYS_2:-}",
            "${DEVBOX_AUTHORIZED_KEYS_2:?DEVBOX_AUTHORIZED_KEYS_2 is not set}")
        env_file = self.panel_env_file("required-first-only.env", self.first_only)
        project = "g9sp3keys%d-required" % os.getpid()

        def compose(env, *args):
            return subprocess.run(
                [self.docker, "compose", "--env-file", env, "-f", copy, "-p", project]
                + list(args), capture_output=True, text=True, timeout=300)

        created = compose(env_file, "create", "devbox")
        self.assertNotEqual(created.returncode, 0,
                            "a required second key must refuse a missing one; output: %s"
                            % (created.stdout + created.stderr)[-400:])
        self.assertIn("DEVBOX_AUTHORIZED_KEYS_2", created.stderr)
        # The refusal is an interpolation error: nothing was created. The
        # cleanup runs with both keys set, so it can interpolate the file.
        cleanup_env = self.panel_env_file("required-both.env", self.both)
        try:
            ids = compose(cleanup_env, "ps", "-a", "-q", "devbox")
            self.assertEqual(ids.returncode, 0, ids.stderr)
            self.assertEqual(ids.stdout.split(), [], "a refused create leaves no container")
        finally:
            down = compose(cleanup_env, "down")
            self.assertEqual(down.returncode, 0, down.stderr)
        value = self.runtime_keys("required-both", copy, self.both)
        self.assertEqual(value, AUTHORIZED_KEY_1 + "\n" + AUTHORIZED_KEY_2)
        self.assertEqual(self.runtime_keys("optional-first-only", self.template,
                                           self.first_only),
                         AUTHORIZED_KEY_1 + "\n")


# ---------------------------------------------------------------------------
# 4. Behavioural test double: scripts/p3-uid-preflight.sh in a sandbox PATH.
# ---------------------------------------------------------------------------

BEHAVIOR = {"runs": 0, "mutants": 0, "flips": 0}

# Synthetic non-secret stand configs: real files for the script's own
# existence/symlink/readiness checks. The docker double never parses them.
SYNTH_SAMBA_YML = """# synthetic, non-secret stand config (never parsed by the test double)
auth:
  - user: devbox
    uid: 1000
    gid: 1000
    group: devbox
    password: SYNTHETIC-NOT-A-REAL-SECRET-SAMBA-PW
global:
  - "force user = devbox"
  - "force group = devbox"
  - "fruit:nfs_aces = no"
share:
  - name: devbox
    path: /export
    guestok: "no"
    validusers: operator
"""
SYNTH_MARKER = "schema=1\nuid=1000\ngid=1000\n"
SYNTHETIC_SECRET = "SYNTHETIC-NOT-A-REAL-SECRET"
BOOTSTRAP_OK_LOG = ('{"level":"info","sender":"service","message":'
                    '"data loaded from file \\"%s\\" mode: 0"}\n' % BOOTSTRAP_PATH)
BOOTSTRAP_FAIL_LOG = ('{"level":"error","sender":"service","message":"unable to load initial data: '
                      'unable to parse file to restore \\"%s\\": '
                      'invalid character"}\n'
                      '{"level":"info","sender":"common","message":"allow list initialized"}\n'
                      % BOOTSTRAP_PATH)
NO_SIGNAL_LOG = '{"level":"info","sender":"common","message":"allow list initialized"}\n'

Scenario = collections.namedtuple(
    "Scenario", "phase files args env root project rc result stops stderr stdout argv")
Verdict = collections.namedtuple("Verdict", "rc result stops stdout stderr argv")


def build_scenarios(shared):
    """The scenario registry: name -> Scenario. Every expectation (rc, the
    RESULT line, the stopped writers, the required stderr/stdout fragments)
    is part of the verdict a mutation control can flip.

    The double answers the MEASURED verdict of the pinned-image yq for a
    given source (e.g. `one.rc=1` for a share rooted at / and for two
    shares); the real-yq side of those answers is the manager's node run.
    """
    root = shared["root"]
    defaults = shared["defaults"]

    def rendered(mutate):
        data = json.loads(defaults["rendered.json"])
        mutate(data)
        return {"rendered.json": json.dumps(data)}

    def mounts(service, **by_target):
        """by_target: container target -> {"Source"/"Type"/"RW": value} or
        None to drop the mount. `RW` is the read-write flag docker inspect
        reports (the whitelist stores read_only = not RW)."""
        table = json.loads(defaults["mounts.%s-1.json" % service])
        out = []
        for mount in table:
            if mount["Destination"] in by_target:
                change = by_target[mount["Destination"]]
                if change is None:
                    continue
                mount = dict(mount, **change)
            out.append(mount)
        return {"mounts.%s-1.json" % service: json.dumps(out) + "\n"}

    def extra_mount(service, source, target, kind="bind"):
        table = json.loads(defaults["mounts.%s-1.json" % service])
        table.append({"Type": kind, "Source": source, "Destination": target, "RW": True})
        return {"mounts.%s-1.json" % service: json.dumps(table) + "\n"}

    def boot(mutate):
        """A synthetic bootstrap.json variant: the file is REALLY parsed by
        the host-side jq semantic check, so each scenario gets its own tree."""
        data = json.loads(json.dumps(shared["bootstrap_obj"]))
        mutate(data)
        return {"@bootstrap": json.dumps(data, indent=2) + "\n"}

    def testparm(old, new):
        assert old in defaults["testparm.txt"], old
        return {"testparm.txt": defaults["testparm.txt"].replace(old, new, 1)}

    auth = lambda uid, gid: {"auth.json": json.dumps(
        [{"user": "devbox", "uid": uid, "gid": gid, "group": "devbox"}]) + "\n"}
    def make(phase, name, **kw):
        base = Scenario(phase, {}, (), {}, None, "p3test", 0, "RESULT: PASS",
                        (), (), (), None)
        return name, base._replace(**kw)

    pre = lambda name, **kw: make("pre-up", name, **kw)
    post = lambda name, **kw: make("post-start", name, **kw)
    # Scenario(...): the PASS shape by default; each entry below overrides
    # the canned files and/or the expectation through the keywords.
    entries = [
        pre("pre-up-pass"),
        post("post-start-pass",
             stdout=("Samba effective share composition confirmed: one share "
                     "'devbox' rooted at /export",
                     "SFTPGo bootstrap load confirmed by the container log since its start")),
        pre("pre-up-pass-without-project", files={"expect-project": None}, project=None),
        post("post-start-pass-without-project", files={"expect-project": None}, project=None),
        # --- source identity -----------------------------------------------
        pre("source-uid-mismatch", rc=1, result="RESULT: FAIL",
            files=auth(1101, 1000),
            stderr=("MISMATCH: Samba source auth user 'devbox' uid=1101, marker uid=1000",)),
        pre("source-gid-mismatch", rc=1, result="RESULT: FAIL", files=auth(1000, 1101),
            stderr=("MISMATCH: Samba source auth user 'devbox' gid=1101, marker gid=1000",)),
        pre("rendered-sftpgo-user-mismatch", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["sftpgo"].__setitem__("user", "1000:1001")),
            stderr=("MISMATCH: rendered SFTPGo user '1000:1001'",)),
        # --- two different roots --------------------------------------------
        pre("host-path-differs", rc=1, result="RESULT: FAIL",
            args=("--host-path", "/elsewhere/root"), stderr=("two different roots",)),
        pre("env-host-path-differs", rc=1, result="RESULT: FAIL",
            env={"DEVBOX_HOST_PATH": "/elsewhere/root"}, stderr=("two different roots",)),
        pre("host-path-equal-trailing-slash", args=("--host-path", root + "/")),
        pre("env-host-path-equal", env={"DEVBOX_HOST_PATH": root}),
        post("post-start-host-path-differs", rc=1, result="RESULT: FAIL",
             args=("--host-path", "/elsewhere/root"), stderr=("two different roots",)),
        pre("sibling-bind-outside-root", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["samba"]["volumes"][1]
                           .__setitem__("source", "/elsewhere/samba-state")),
            stderr=("outside the rendered root",)),
        pre("samba-config-source-not-canonical", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["samba"]["volumes"][0]
                           .__setitem__("source", root + "/services/samba/altcfg")),
            stderr=("is not '%s/services/samba/config'" % root,)),
        pre("no-devbox-root-bind", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["devbox"].__setitem__("volumes", [])),
            stderr=("exactly one devbox bind mount",)),
        # --- structural and forbidden overrides ------------------------------
        pre("struct-invalid", rc=1, result="RESULT: FAIL", files={"struct.rc": "1\n"},
            stderr=("structurally invalid",)),
        pre("share-rooted-at-slash", rc=1, result="RESULT: FAIL", files={"one.rc": "1\n"},
            stderr=("exactly one share with path /export is required",)),
        pre("two-shares", rc=1, result="RESULT: FAIL", files={"one.rc": "1\n"},
            stderr=("exactly one share with path /export is required",)),
        pre("per-share-force-user", rc=1, result="RESULT: FAIL",
            files={"sovr.txt": "1\n", "oraw.json": '["force user = root"]\n'},
            stderr=("forbidden parameters: force user",)),
        pre("tab-obfuscated-wide-links", rc=1, result="RESULT: FAIL",
            files={"govr.txt": "1\n",
                   "global.json": '["force user = devbox","force group = devbox",'
                                  '"fruit:nfs_aces = no","\\tWide\\tLinks = yes"]\n',
                   "graw.json": '["force user = devbox","force group = devbox",'
                                '"fruit:nfs_aces = no","\\tWide\\tLinks = yes"]\n'},
            stderr=("forbidden parameters: wide links",)),
        pre("tab-leading-path-option", rc=1, result="RESULT: FAIL",
            files={"sovr.txt": "1\n", "oraw.json": '["\\tpath = /"]\n', "pathopt.rc": "1\n"},
            stderr=("must not override 'path'", "forbidden parameters: path")),
        pre("whitespace-run-before-equals", rc=1, result="RESULT: FAIL",
            files={"sovr.txt": "1\n", "oraw.json": '[" \\tforce\\tuser \\t= root"]\n'},
            stderr=("forbidden parameters: force user",)),
        pre("mixed-obfuscated-options", rc=1, result="RESULT: FAIL",
            files={"sovr.txt": "3\n",
                   "oraw.json": '["\\tpath = /","Path=/data","\\tForce\\tUser = root",'
                                '"veto files = /x/"]\n',
                   "pathopt.rc": "1\n"},
            stderr=("must not override 'path'", "forbidden parameters: force user, path")),
        pre("counter-and-names-disagree", rc=1, result="RESULT: FAIL",
            files={"govr.txt": "2\n", "graw.json": '["wide links = yes"]\n'},
            stderr=("disagree",)),
        pre("legal-lines-are-not-forbidden",
            files={"oraw.json": '["veto files = /x/","\\tbrowsable = yes","recycle = yes"]\n',
                   "graw.json": '["\\tfruit:nfs_aces = no","force user = devbox",'
                                '"force   group = devbox"]\n'}),
        pre("source-share-name-null", rc=1, result="RESULT: FAIL",
            files={"sharename.json": "null\n"},
            stderr=("Samba source share name is missing or not a non-empty string",)),
        # --- bootstrap validation --------------------------------------------
        pre("bootstrap-broken", rc=1, result="RESULT: FAIL", files={"bv.rc": "1\n"},
            stderr=("yq rejected the SFTPGo bootstrap file",)),
        pre("bootstrap-empty", rc=1, result="RESULT: FAIL",
            files={"bv.rc": "1\n", "bc.json": '{"admins":0,"users":0,"ip_lists":0}\n'},
            stderr=("yq rejected the SFTPGo bootstrap file",)),
        pre("bootstrap-no-admins", rc=1, result="RESULT: FAIL",
            files={"bc.json": '{"admins":0,"users":1,"ip_lists":1}\n'},
            stderr=("at least one admin",)),
        pre("bootstrap-no-ip-lists", rc=1, result="RESULT: FAIL",
            files={"bc.json": '{"admins":1,"users":1,"ip_lists":0}\n'},
            stderr=("at least one ip_lists entry",)),
        pre("bootstrap-file-missing", rc=1, result="RESULT: FAIL",
            root=shared["root_noboot"], stderr=("SFTPGo bootstrap file is missing",)),
        # --- bootstrap export semantics (the host-side jq really reads the file)
        pre("bootstrap-repository-example-as-is", files={"@bootstrap": shared["bootstrap_repo"]}),
        pre("bootstrap-home-dir-escape", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0].__setitem__("home_dir", "/")),
            stderr=("must have home_dir exactly /export",)),
        pre("bootstrap-virtual-folders", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0].__setitem__(
                "virtual_folders", [{"name": "escape", "mapped_path": "/etc"}])),
            stderr=("declares virtual_folders",)),
        pre("bootstrap-virtual-folders-empty-allowed",
            files=boot(lambda d: d["users"][0].__setitem__("virtual_folders", []))),
        pre("bootstrap-virtual-folders-null-allowed",
            files=boot(lambda d: d["users"][0].__setitem__("virtual_folders", None))),
        pre("bootstrap-filesystem-override", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0].__setitem__("filesystem", {"provider": 1})),
            stderr=("declares a filesystem override",)),
        pre("bootstrap-permissions-second-path", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0]["permissions"].__setitem__("/admin", ["list"])),
            stderr=("permissions must be an object with the single key /",)),
        pre("bootstrap-forbidden-right", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0]["permissions"]["/"].append("chmod")),
            stderr=("forbidden or non-string right",)),
        pre("bootstrap-non-string-right", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0]["permissions"]["/"].append(42)),
            stderr=("forbidden or non-string right",)),
        pre("bootstrap-extra-top-level-section", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d.__setitem__("groups", [])),
            stderr=("unsupported top-level sections",)),
        pre("bootstrap-wildcard-ipv4", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "0.0.0.0/0")),
            stderr=("forbidden wildcard allowlist network",)),
        pre("bootstrap-wildcard-ipv6", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"].append(
                {"ipornet": "::/0", "type": 1, "mode": 1, "protocols": 0})),
            stderr=("forbidden wildcard allowlist network",)),
        pre("bootstrap-no-group-inheritance", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0].__setitem__("groups", [{"name": "example", "type": 1}])),
            stderr=("declares group mappings",)),
        pre("bootstrap-empty-group-list-allowed",
            files=boot(lambda d: d["users"][0].__setitem__("groups", []))),
        pre("bootstrap-zero-prefix-by-length", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "2001:db8::/0")),
            stderr=("prefix length zero",)),
        pre("bootstrap-cidr-requires-string", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", 42)),
            stderr=("must provide ipornet as a string",)),
        pre("bootstrap-cidr-validates-address", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "300.0.0.1/8")),
            stderr=("must provide a valid IP address or CIDR prefix",)),
        pre("bootstrap-ipv6-positive",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "fd00::/8"))),
        pre("bootstrap-null-group-list-allowed",
            files=boot(lambda d: d["users"][0].__setitem__("groups", None))),
        pre("bootstrap-group-list-invalid-type", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["users"][0].__setitem__("groups", {})),
            stderr=("declares group mappings",)),
        pre("bootstrap-expanded-ipv6-zero-prefix", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "0:0:0:0:0:0:0:0/0")),
            stderr=("prefix length zero",)),
        pre("bootstrap-ipv4-zero-prefix-with-host-bits", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "192.0.2.1/0")),
            stderr=("prefix length zero",)),
        pre("bootstrap-ipv4-prefix-limit",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "192.0.2.1/32"))),
        pre("bootstrap-ipv4-prefix-too-long", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "192.0.2.1/33")),
            stderr=("must provide a valid IP address or CIDR prefix",)),
        pre("bootstrap-ipv6-prefix-limit",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "::1/128"))),
        pre("bootstrap-ipv6-prefix-too-long", rc=1, result="RESULT: FAIL",
            files=boot(lambda d: d["ip_lists"][1].__setitem__("ipornet", "::1/129")),
            stderr=("must provide a valid IP address or CIDR prefix",)),
        # --- the exact mount whitelist (rendered, pre-up) -----------------------
        pre("rendered-mount-missing-bind", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["samba"].__setitem__(
                "volumes", [v for v in d["services"]["samba"]["volumes"]
                            if v["target"] != "/export/home"])),
            stderr=("rendered Compose samba mount set differs from the exact",)),
        pre("rendered-config-bind-read-write", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["samba"]["volumes"][0].pop("read_only")),
            stderr=("rendered Compose samba mount set differs from the exact",)),
        pre("rendered-additional-bind", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["samba"]["volumes"].append(
                {"type": "bind", "source": root + "/services/samba/extra", "target": "/mnt/extra"})),
            stderr=("rendered Compose samba mount set differs from the exact",)),
        pre("rendered-devbox-additional-bind", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["devbox"]["volumes"].append(
                {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"})),
            stderr=("rendered Compose devbox mount set differs from the exact",)),
        # --- canonical decimal: a FORM failure, never a writer block ---------
        pre("source-uid-leading-zero", rc=1, result="RESULT: FAIL", files=auth("01000", 1000),
            stderr=("not a canonical decimal; write 1000",)),
        pre("marker-uid-leading-zero", rc=1, result="RESULT: FAIL", root=shared["root_m0100"],
            stderr=("identity marker uid '01000' is not a canonical decimal; write 1000",)),
        pre("rendered-user-leading-zero", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["sftpgo"].__setitem__("user", "01000:1000")),
            stderr=("not a canonical decimal; write 1000",)),
        post("config-user-leading-zero", rc=1, result="RESULT: FAIL",
             files={"config.user": "01000:1000\n"},
             stderr=("not a canonical decimal; write 1000",)),
        post("runtime-uid-leading-zero", rc=1, result="RESULT: FAIL",
             files={"sftpgo.uid": "01000\n"},
             stderr=("SFTPGo runtime uid '01000' is not a canonical decimal; write 1000",)),
        # --- phases ----------------------------------------------------------
        ("wrong-phase-PRE-Up", Scenario("PRE-Up", {}, (), {}, None, "p3test", 2, "", (),
                                        ("usage:",), (), None)),
        ("wrong-phase-preup", Scenario("preup", {}, (), {}, None, "p3test", 2, "", (),
                                       ("usage:",), (), None)),
        # --- effective Samba values -------------------------------------------
        post("effective-wide-links-yes", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=testparm("\twide links = No", "\twide links = Yes"),
             stderr=("effective Samba 'wide links' is 'Yes', required 'No'",)),
        post("effective-follow-symlinks-no", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=testparm("follow symlinks = Yes", "follow symlinks = No"),
             stderr=("effective Samba 'follow symlinks' is 'No', required 'Yes'",)),
        post("effective-insecure-wide-links-yes", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files=testparm("allow insecure wide links = No", "allow insecure wide links = Yes"),
             stderr=("effective Samba 'allow insecure wide links' is 'Yes', required 'No'",)),
        post("effective-nfs-aces-yes", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=testparm("fruit:nfs_aces = no", "fruit:nfs_aces = yes"),
             stderr=("effective Samba 'fruit:nfs_aces' is 'yes', required 'no'",)),
        post("effective-create-mask-differs", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=testparm("create mask = 0664", "create mask = 0644"),
             stderr=("effective Samba 'create mask' is '0644', required '0664'",)),
        post("effective-force-create-mode-differs", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files=testparm("force create mode = 0664", "force create mode = 0644"),
             stderr=("effective Samba 'force create mode' is '0644', required '0664'",)),
        post("effective-directory-mask-differs", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files=testparm("directory mask = 0775", "directory mask = 0700"),
             stderr=("effective Samba 'directory mask' is '0700', required '0775'",)),
        post("effective-force-directory-mode-differs", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files=testparm("force directory mode = 0775", "force directory mode = 0700"),
             stderr=("effective Samba 'force directory mode' is '0700', required '0775'",)),
        post("wide-links-not-reported", rc=1, result="RESULT: NOT PROVEN — services: samba",
             files={"testparm.txt": "\n".join(l for l in defaults["testparm.txt"].split("\n")
                                              if "wide links" not in l) + "\n"},
             stderr=("'wide links' is absent/empty in testparm -sv",)),
        # --- effective identity -----------------------------------------------
        post("effective-uid-mismatch", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files={"passwd.txt": "devbox:x:1101:1000::/home/devbox:/sbin/nologin\n"},
             stderr=("uid=1101, marker uid=1000",)),
        post("effective-force-group-gid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"group.txt": "devbox:x:1101:\n"},
             stderr=("effective Samba force group 'devbox' gid=1101",)),
        post("container-user-mismatch", rc=1, result="RESULT: FAIL — writer blocked: sftpgo",
             stops=("sftpgo",), files={"config.user": "1000:1001\n"},
             stderr=(".Config.User='1000:1001'",)),
        post("runtime-uid-mismatch", rc=1, result="RESULT: FAIL — writer blocked: sftpgo",
             stops=("sftpgo",), files={"sftpgo.uid": "1101\n"},
             stderr=("SFTPGo runtime uid=1101, marker uid=1000",)),
        # --- actual container mounts -------------------------------------------
        # Both config binds share the target /etc/g9s/files: the diagnostic
        # must name the service's own expected source.
        post("samba-config-mount-differs", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",),
             files=mounts("samba", **{"/etc/g9s/files": {"Source": "/elsewhere/config"}}),
             stderr=("mounts '/elsewhere/config' at /etc/g9s/files; exact whitelist requires "
                     "'%s/services/samba/config'" % root,)),
        post("sftpgo-config-mount-differs", rc=1, result="RESULT: FAIL — writer blocked: sftpgo",
             stops=("sftpgo",),
             files=mounts("sftpgo", **{"/etc/g9s/files": {"Source": "/elsewhere/config"}}),
             stderr=("mounts '/elsewhere/config' at /etc/g9s/files; exact whitelist requires "
                     "'%s/services/sftpgo/config'" % root,)),
        post("samba-state-mount-differs", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=mounts("samba", **{"/data": {"Source": "/elsewhere/state"}}),
             stderr=("mounts '/elsewhere/state' at /data",)),
        post("sftpgo-state-mount-absent", rc=1, result="RESULT: FAIL — writer blocked: sftpgo",
             stops=("sftpgo",), files=mounts("sftpgo", **{"/var/lib/sftpgo": None}),
             stderr=("carries no mount at /var/lib/sftpgo",)),
        post("config-mount-is-volume", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=mounts("samba", **{"/etc/g9s/files": {"Type": "volume"}}),
             stderr=("non-bind mount at /etc/g9s/files",)),
        post("devbox-root-differs", rc=1, result="RESULT: FAIL",
             files=mounts("devbox", **{"/var/lib/devbox": {"Source": "/elsewhere/other-state"}}),
             stderr=("two different roots",)),
        post("devbox-not-running", rc=1, result="RESULT: NOT PROVEN — services: devbox",
             files={"ps.devbox": ""}, stderr=("devbox container is absent or not running",)),
        post("inspect-mounts-fails", rc=1, result="RESULT: NOT PROVEN — services: samba",
             files={"inspect.samba-1.rc": "1\n"},
             stderr=(".Mounts for samba:/etc/g9s/files is unreadable",)),
        # --- the exact mount whitelist (actual, post-start) ----------------------
        post("actual-config-mount-read-write", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files=mounts("samba", **{"/etc/g9s/files": {"RW": True}}),
             stderr=("mount at /etc/g9s/files is rw; exact whitelist requires ro",)),
        post("actual-additional-mount", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=extra_mount("samba", "/elsewhere/extra", "/mnt/extra"),
             stderr=("mount set differs from the exact bind whitelist",)),
        post("actual-export-home-differs", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",),
             files=mounts("samba", **{"/export/home": {"Source": "/elsewhere/home"}}),
             stderr=("mounts '/elsewhere/home' at /export/home",)),
        post("devbox-additional-mount", rc=1, result="RESULT: FAIL",
             files=extra_mount("devbox", "/var/run/docker.sock", "/var/run/docker.sock"),
             stderr=("running devbox container mount set differs",)),
        post("devbox-rendered-and-actual-additional-mount", rc=1, result="RESULT: FAIL",
             files={**rendered(lambda d: d["services"]["devbox"]["volumes"].append(
                 {"type": "bind", "source": root + "/workspaces", "target": "/mnt/extra"})),
                    **extra_mount("devbox", root + "/workspaces", "/mnt/extra")},
             stderr=("rendered Compose devbox mount set differs from the single canonical root bind",
                     "running devbox container mount set differs")),
        post("devbox-rendered-drift-without-runtime", rc=1, result="RESULT: FAIL",
             files={**rendered(lambda d: d["services"]["devbox"]["volumes"][0].update(read_only=True)),
                    "ps.devbox": ""},
             stderr=("rendered Compose devbox mount set differs from the single canonical root bind",
                     "devbox container is absent or not running")),
        post("devbox-rendered-drift-with-inspect-unavailable", rc=1, result="RESULT: FAIL",
             files={**rendered(lambda d: d["services"]["devbox"]["volumes"][0].update(read_only=True)),
                    "inspect.devbox-1.rc": "1\n"},
             stderr=("rendered Compose devbox mount set differs", "devbox:/var/lib/devbox is unreadable")),
        post("devbox-rendered-drift-with-writer-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={**rendered(lambda d: d["services"]["devbox"]["volumes"][0].update(read_only=True)),
                    "inspect.devbox-1.rc": "1\n", "sftpgo.uid": "1101\n"},
             stderr=("rendered Compose devbox mount set differs", "devbox:/var/lib/devbox is unreadable",
                     "SFTPGo runtime uid=1101, marker uid=1000")),
        post("devbox-rendered-and-actual-read-only", rc=1, result="RESULT: FAIL",
             files={**rendered(lambda d: d["services"]["devbox"]["volumes"][0].update(read_only=True)),
                    **mounts("devbox", **{"/var/lib/devbox": {"RW": False}})},
             stderr=("rendered Compose devbox mount set differs", "running devbox container mount set differs")),
        post("devbox-rendered-and-actual-extra-volume", rc=1, result="RESULT: FAIL",
             files={**rendered(lambda d: d["services"]["devbox"]["volumes"].append(
                 {"type": "volume", "target": "/mnt/extra"})),
                    **extra_mount("devbox", "/unused", "/mnt/extra", kind="volume")},
             stderr=("rendered Compose devbox mount set differs", "running devbox container mount set differs")),
        post("samba-rendered-config-bind-missing", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files=rendered(lambda d: d["services"]["samba"]["volumes"].__setitem__(
                 slice(None), [v for v in d["services"]["samba"]["volumes"]
                               if v["target"] != "/etc/g9s/files"])),
             stderr=("rendered Compose samba mount set differs",)),
        post("samba-rendered-drift-without-runtime", rc=1, result="RESULT: FAIL",
             files={**rendered(lambda d: d["services"]["samba"]["volumes"].clear()), "ps.samba": ""},
             stderr=("rendered Compose samba mount set differs", "samba container is absent or not running")),
        post("samba-reference-unavailable-with-sftpgo-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={**rendered(lambda d: d["services"]["samba"].pop("image")), "sftpgo.uid": "1101\n"},
             stderr=("rendered Samba image is unavailable", "SFTPGo runtime uid=1101")),
        post("samba-rendered-unreadable-with-actual-drift", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={**rendered(lambda d: d["services"]["samba"]["volumes"][0].update(read_only="bad")),
                    **mounts("samba", **{"/data": {"Source": "/elsewhere/state"}})},
             stderr=("rendered Compose mount set for samba is unreadable", "mounts '/elsewhere/state' at /data")),
        # --- the same split for the second writer, and the no-drift twin -----
        post("sftpgo-rendered-drift-without-runtime", rc=1, result="RESULT: FAIL",
             files={**rendered(lambda d: d["services"]["sftpgo"]["volumes"].clear()), "ps.sftpgo": ""},
             stderr=("rendered Compose sftpgo mount set differs", "sftpgo container is absent or not running")),
        post("sftpgo-rendered-unreadable-with-actual-drift", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={**rendered(lambda d: d["services"]["sftpgo"]["volumes"][0].update(read_only="bad")),
                    **mounts("sftpgo", **{"/var/lib/sftpgo": {"Source": "/elsewhere/state"}})},
             stderr=("rendered Compose mount set for sftpgo is unreadable",
                     "mounts '/elsewhere/state' at /var/lib/sftpgo")),
        post("sftpgo-rendered-unreadable-without-actual-drift", rc=1,
             result="RESULT: NOT PROVEN — services: sftpgo",
             files=rendered(lambda d: d["services"]["sftpgo"]["volumes"][0].update(read_only="bad")),
             stderr=("rendered Compose mount set for sftpgo is unreadable",)),
        post("samba-rendered-unreadable-without-actual-drift", rc=1,
             result="RESULT: NOT PROVEN — services: samba",
             files=rendered(lambda d: d["services"]["samba"]["volumes"][0].update(read_only="bad")),
             stderr=("rendered Compose mount set for samba is unreadable",)),
        # --- channels inside one writer are independent (F8) -------------------
        post("samba-force-user-absent-with-wide-links-yes", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"testparm.txt": "\n".join(
                 ("" if l.startswith("\tforce user = ") else
                  l.replace("\twide links = No", "\twide links = Yes") if l.startswith("\twide links = ") else l)
                 for l in defaults["testparm.txt"].split("\n")) + "\n"},
             stderr=("effective Samba force user is absent/empty in testparm -sv",
                     "effective Samba 'wide links' is 'Yes', required 'No'")),
        post("samba-force-group-conflict-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"testparm.txt": defaults["testparm.txt"].replace(
                        "[devbox]", "[devbox]\n\tforce group = other", 1),
                    "passwd.txt": "devbox:x:1101:1000::/home/devbox:/sbin/nologin\n",
                    "group.rc": "1\n"},
             stderr=("effective Samba force group differs between reported sections",
                     "uid=1101, marker uid=1000")),
        post("samba-group-lookup-failed-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"passwd.txt": "devbox:x:1101:1000::/home/devbox:/sbin/nologin\n",
                    "group.rc": "1\n"},
             stderr=("getent group failed", "uid=1101, marker uid=1000")),
        post("sftpgo-gid-readback-failed-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"sftpgo.uid": "1101\n", "sftpgo.gid.rc": "1\n"},
             stderr=("runtime id -g readback failed", "SFTPGo runtime uid=1101, marker uid=1000")),
        post("samba-passwd-lookup-failed-with-group-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"passwd.rc": "1\n", "group.txt": "devbox:x:1101:\n"},
             stderr=("getent passwd failed", "gid=1101, marker gid=1000")),
        post("config-user-readback-failed-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"inspect.user.rc": "1\n", "sftpgo.uid": "1101\n"},
             stderr=("docker inspect .Config.User failed", "SFTPGo runtime uid=1101, marker uid=1000")),
        post("sftpgo-identity-readback-failed-with-bootstrap-not-loaded", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"sftpgo.uid.rc": "1\n", "sftpgo.gid.rc": "1\n",
                    "sftpgo.log": BOOTSTRAP_FAIL_LOG},
             stderr=("runtime id -u readback failed", "bootstrap not loaded")),
        # --- an unreadable value is never a pass (F9) ---------------------------
        post("runtime-uid-empty", rc=1, result="RESULT: NOT PROVEN — services: sftpgo",
             files={"sftpgo.uid": ""}, stderr=("runtime id -u readback failed or returned nothing",)),
        post("runtime-gid-empty", rc=1, result="RESULT: NOT PROVEN — services: sftpgo",
             files={"sftpgo.gid": ""}, stderr=("runtime id -g readback failed or returned nothing",)),
        post("runtime-uid-empty-with-bootstrap-not-loaded", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"sftpgo.uid": "", "sftpgo.log": BOOTSTRAP_FAIL_LOG},
             stderr=("runtime id -u readback failed or returned nothing", "bootstrap not loaded")),
        post("runtime-uid-shape-with-bootstrap-not-loaded", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"sftpgo.uid": "uid-1000\n", "sftpgo.log": BOOTSTRAP_FAIL_LOG},
             stderr=("SFTPGo runtime uid", "is not a canonical decimal", "bootstrap not loaded")),
        post("config-user-shape-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"config.user": "devbox\n", "sftpgo.uid": "1101\n"},
             stderr=("is not a UID:GID pair", "SFTPGo runtime uid=1101, marker uid=1000")),
        post("config-user-empty-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"config.user": "\n", "sftpgo.uid": "1101\n"},
             stderr=("SFTPGo container .Config.User is empty (image default user)",
                     "SFTPGo runtime uid=1101, marker uid=1000")),
        post("runtime-gid-shape-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"sftpgo.gid": "gid-1000\n", "sftpgo.uid": "1101\n"},
             stderr=("SFTPGo runtime gid", "is not a canonical decimal", "SFTPGo runtime uid=1101, marker uid=1000")),
        post("runtime-gid-shape-with-bootstrap-not-loaded", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"sftpgo.gid": "gid-1000\n", "sftpgo.log": BOOTSTRAP_FAIL_LOG},
             stderr=("SFTPGo runtime gid", "is not a canonical decimal", "bootstrap not loaded")),
        post("samba-config-wrong-mode-post-start", rc=1, result="RESULT: FAIL",
             env={"P3_SAMBA_STAT": "0 0 644"},
             stderr=("Samba source config actual owner/mode '0 0 644', expected '0 0 600'",
                     "the source share name is unreadable"),
             stops=()),
        post("config-user-non-printable", rc=1, result="RESULT: FAIL",
             files={"config.user": "devbox\x01\n"},
             stderr=("<unprintable>", "is not a UID:GID pair")),
        pre("rendered-sftpgo-user-non-printable", rc=1, result="RESULT: FAIL",
            files=rendered(lambda d: d["services"]["sftpgo"].__setitem__("user", "devbox\x01")),
            stderr=("rendered Compose services.sftpgo.user", "is not a UID:GID pair")),
        pre("host-path-with-non-ascii", rc=1, result="RESULT: FAIL",
            args=("--host-path", "/elsewhere/данные"), stderr=("two different roots", "данные")),
        post("devbox-root-differs-non-printable", rc=1, result="RESULT: FAIL",
             files=mounts("devbox", **{"/var/lib/devbox": {"Source": "/elsewhere/\x01root"}}),
             stderr=("<unprintable>", "at /var/lib/devbox")),
        post("effective-value-non-printable", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files=testparm("\twide links = No", "\twide links = No\x01"),
             stdout=("Samba effective wide links = No?",),
             stderr=("effective Samba 'wide links' is 'No?', required 'No'")),
        pre("warn-audit-guestok",
            files={"audit.json": '{"guestok_not_no": 1, "empty_validusers": 0, "empty_password": 0}\n'},
            stderr=('WARN: Samba shares with guestok != "no": 1',)),
        post("runtime-uid-non-printable", rc=1, result="RESULT: FAIL",
             files={"sftpgo.uid": "1000\x01\n"},
             stderr=("<unprintable>", "is not a canonical decimal")),
        post("share-name-non-printable", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"testparm.txt": defaults["testparm.txt"].replace("[devbox]", "[d\x01evbox]", 1)},
             stderr=("effective share name '<unprintable>' differs")),
        post("startedat-unreadable", rc=1, result="RESULT: NOT PROVEN — services: sftpgo",
             files={"inspect.started.rc": "1\n"}, stderr=("docker inspect .State.StartedAt failed",)),
        post("startedat-empty", rc=1, result="RESULT: NOT PROVEN — services: sftpgo",
             files={"startedat.sftpgo-1": ""}, stderr=("docker inspect .State.StartedAt failed",)),
        post("startedat-empty-with-uid-mismatch", rc=1,
             result="RESULT: FAIL — writer blocked: sftpgo", stops=("sftpgo",),
             files={"startedat.sftpgo-1": "", "sftpgo.uid": "1101\n"},
             stderr=("docker inspect .State.StartedAt failed", "SFTPGo runtime uid=1101, marker uid=1000")),
        post("passwd-multiple-records", rc=1, result="RESULT: NOT PROVEN — services: samba",
             files={"passwd.txt": "devbox:x:1000:1000::/home/devbox:/sbin/nologin\n"
                                  "devbox:x:1000:1000::/home/devbox:/sbin/nologin\n"},
             stderr=("getent passwd returned multiple records",)),
        post("group-multiple-records", rc=1, result="RESULT: NOT PROVEN — services: samba",
             files={"group.txt": "devbox:x:1000:\ndevbox:x:1000:\n"},
             stderr=("getent group returned multiple records",)),
        post("samba-multiple-container-ids", rc=1, result="RESULT: NOT PROVEN — services: samba",
             files={"ps.samba": "samba-1\nsamba-2\n"},
             stderr=("multiple running container IDs returned for samba",)),
        post("config-user-multiple-lines", rc=1, result="RESULT: FAIL",
             files={"config.user": "1000:1000\n1001:1001\n"},
             stderr=("SFTPGo container .Config.User is not a single value",)),
        post("samba-force-group-absent-with-wide-links-yes", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"testparm.txt": "\n".join(
                 ("" if l.startswith("\tforce group = ") else
                  l.replace("\twide links = No", "\twide links = Yes") if l.startswith("\twide links = ") else l)
                 for l in defaults["testparm.txt"].split("\n")) + "\n"},
             stderr=("effective Samba force group is absent/empty in testparm -sv",
                     "effective Samba 'wide links' is 'Yes', required 'No'")),
        post("samba-share-without-path-name-differs", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={"testparm.txt": defaults["testparm.txt"].replace("[devbox]", "[other]", 1).replace(
                 "\tpath = /export\n", "", 1)},
             stderr=("reports no path in testparm -sv", "effective share name 'other' differs")),
        post("samba-rendered-drift-with-inspect-unavailable", rc=1,
             result="RESULT: FAIL — writer blocked: samba", stops=("samba",),
             files={**rendered(lambda d: d["services"]["samba"]["volumes"].__setitem__(
                 slice(None), [v for v in d["services"]["samba"]["volumes"]
                               if v["target"] != "/etc/g9s/files"])),
                    "inspect.samba-1.rc": "1\n"},
             stderr=("rendered Compose samba mount set differs",
                     "running writer has a noncanonical rendered mount set",
                     ".Mounts for samba", "is unreadable")),
        # --- a confirmed conflict of an effective value is a mismatch (F4) -------
        post("effective-value-conflict", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",),
             files=testparm("[devbox]\n\tforce group = devbox",
                            "[devbox]\n\twide links = Yes\n\tforce group = devbox"),
             stderr=("effective Samba 'wide links' has conflicting values between "
                     "reported sections; required 'No'",)),
        # --- bootstrap load signal ---------------------------------------------
        post("bootstrap-not-loaded", rc=1, result="RESULT: FAIL — writer blocked: sftpgo",
             stops=("sftpgo",), files={"sftpgo.log": BOOTSTRAP_FAIL_LOG},
             stderr=("bootstrap not loaded",)),
        post("no-bootstrap-signal", rc=1, result="RESULT: NOT PROVEN — services: sftpgo",
             files={"sftpgo.log": NO_SIGNAL_LOG}, stderr=("bootstrap load not proven",)),
        post("logs-fail", rc=1, result="RESULT: NOT PROVEN — services: sftpgo",
             files={"logs.rc": "1\n"}, stderr=("docker compose logs failed for sftpgo",)),
        post("both-writers-mismatch", rc=1, result="RESULT: FAIL — writer blocked: samba sftpgo",
             stops=("samba", "sftpgo"),
             files=dict(testparm("\twide links = No", "\twide links = Yes"),
                        **{"sftpgo.log": BOOTSTRAP_FAIL_LOG}),
             stderr=("bootstrap not loaded",)),
        # --- effective share composition -----------------------------------------
        post("effective-two-shares", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",),
             files={"testparm.txt": defaults["testparm.txt"] + "\n[extra]\n\tpath = /export\n\tread only = No\n"},
             stderr=("serves 2 share sections",)),
        post("effective-share-path-differs", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=testparm("path = /export", "path = /etc"),
             stderr=("rooted at '/etc', required '/export'",)),
        post("effective-share-path-conflict", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",),
             files=testparm("\tpath = /export\n", "\tpath = /export\n\tpath = /data\n"),
             stderr=("effective share 'devbox' reports conflicting path values in "
                     "testparm -sv; exactly '/export' is required",)),
        post("effective-share-name-differs", rc=1, result="RESULT: FAIL — writer blocked: samba",
             stops=("samba",), files=testparm("[devbox]", "[other]"),
             stderr=("effective share name 'other' differs from the source share name 'devbox'",)),
        post("effective-no-share-section", rc=1, result="RESULT: NOT PROVEN — services: samba",
             files={"testparm.txt": shared["testparm_noshare"]},
             stderr=("no share section is reported",)),
        post("source-share-name-unreadable", rc=1, result="RESULT: FAIL",
             files={"sharename.json": "null\n"},
             stderr=("Samba source share name is missing or not a non-empty string",
                     "the source share name is unreadable")),
        # --- a failed stop stays visible -------------------------------------------
        post("stop-fails", rc=1, result="RESULT: FAIL — writer block NOT PROVEN: samba",
             stops=("samba",),
             files={"passwd.txt": "devbox:x:1101:1000::/home/devbox:/sbin/nologin\n",
                    "stop.samba.rc": "1\n"},
             stderr=("failed to stop mismatched writer samba; writer block is NOT PROVEN",)),
        # --- damage refused before any pinned-image yq run ---------------------------
        pre("marker-wrong-mode", rc=1, result="RESULT: FAIL",
            env={"P3_MARKER_STAT": "0 0 644"},
            stderr=("identity marker actual owner/mode '0 0 644', expected '0 0 600'",),
            argv=()),
        pre("samba-config-wrong-mode", rc=1, result="RESULT: FAIL",
            env={"P3_SAMBA_STAT": "0 0 644"},
            stderr=("Samba source config actual owner/mode '0 0 644', expected '0 0 600'",)),
        pre("marker-not-numeric", rc=1, result="RESULT: FAIL", root=shared["root_badmarker"],
            stderr=("identity marker key 'uid' has a non-numeric value",), argv=()),
    ]
    return dict(entries)


# Mutated copies of the preflight: (mutation, scenarios that MUST flip,
# scenarios that MUST stay stable). A flip means the verdict (rc, RESULT,
# stopped writers, required message fragments) no longer matches the
# expectation of that scenario — so each control is sensitive to exactly the
# behaviour the scenario encodes, and to nothing else among the probed set.
def preflight_mutants(source):
    def insert_after(function_header, line):
        assert source.count(function_header) == 1, function_header
        return source.replace(function_header, function_header + "\n" + line, 1)

    def once(old, new):
        assert source.count(old) == 1, (old, source.count(old))
        return source.replace(old, new, 1)

    def in_function(function_header, old, new):
        """Apply a single-text replacement inside one named function only."""
        assert source.count(function_header) == 1, function_header
        start = source.index(function_header)
        end = source.find("\n}\n", start)
        body = source[start:end]
        assert body.count(old) == 1, (function_header, old, body.count(old))
        return source[:start] + body.replace(old, new, 1) + source[end:]

    return (
        ("compose-project-flag-removed",
         once('if [ -n "$PROJECT" ]; then COMPOSE_CMD+=(-p "$PROJECT"); fi',
              ': # project flag dropped'),
         ("pre-up-pass", "post-start-pass"),
         ("pre-up-pass-without-project", "post-start-pass-without-project")),
        ("whitespace-normalization-removed",
         source.replace('gsub("[[:space:]]+"; " ")', "."),
         ("tab-obfuscated-wide-links", "tab-leading-path-option",
          "whitespace-run-before-equals", "mixed-obfuscated-options"),
         ("per-share-force-user", "pre-up-pass", "legal-lines-are-not-forbidden")),
        ("required-effective-value-not-enforced",
         once('0) [ "$TESTPARM_VALUE" = "$required" ] || mark_mismatch samba',
              '0) : # not enforced'),
         ("effective-wide-links-yes", "effective-create-mask-differs",
          "effective-nfs-aces-yes", "both-writers-mismatch"),
         ("wide-links-not-reported", "post-start-pass")),
        ("wide-links-requirement-removed",
         once('  require_samba_testparm "wide links" "No"\n', ""),
         ("effective-wide-links-yes", "wide-links-not-reported", "both-writers-mismatch"),
         ("effective-create-mask-differs", "effective-nfs-aces-yes")),
        ("bootstrap-log-signal-ignored",
         once('  case "$sftpgo_logs_out" in', '  return 0\n  case "$sftpgo_logs_out" in'),
         # post-start-pass flips too: its expectation carries the positive
         # load-signal line of the log.
         ("bootstrap-not-loaded", "no-bootstrap-signal", "both-writers-mismatch",
          "post-start-pass"),
         ("effective-uid-mismatch", "pre-up-pass")),
        ("service-mounts-not-compared",
         insert_after("check_service_mounts() {", "  return 0"),
         ("samba-config-mount-differs", "sftpgo-state-mount-absent",
          "config-mount-is-volume", "inspect-mounts-fails"),
         ("devbox-root-differs", "post-start-pass")),
        ("devbox-mount-not-compared",
         insert_after("check_devbox_mount() {", "  return 0"),
         ("devbox-root-differs", "devbox-not-running"),
         ("samba-config-mount-differs", "post-start-pass")),
        ("canonical-decimal-accepts-everything",
         insert_after("is_canonical_decimal() {", "  return 0"),
         ("source-uid-leading-zero", "marker-uid-leading-zero",
          "config-user-leading-zero", "runtime-uid-leading-zero"),
         ("pre-up-pass", "source-uid-mismatch")),
        ("forbidden-overrides-advisory",
         insert_after("forbidden_overrides() {", "  return 0"),
         ("per-share-force-user", "tab-obfuscated-wide-links",
          "tab-leading-path-option", "counter-and-names-disagree"),
         ("struct-invalid", "pre-up-pass")),
        ("effective-share-check-disabled",
         insert_after("check_effective_share() {", "  return 0"),
         ("effective-two-shares", "effective-share-path-differs",
          "effective-share-name-differs", "effective-no-share-section", "post-start-pass"),
         ("pre-up-pass", "effective-wide-links-yes")),
        ("phase-matched-case-insensitively",
         once('[ "$PHASE" = pre-up ] || [ "$PHASE" = post-start ] || usage',
              'case "$PHASE" in pre-up|post-start) ;; *) usage ;; esac'),
         ("wrong-phase-PRE-Up",),
         ("wrong-phase-preup", "pre-up-pass", "post-start-pass")),
        ("bootstrap-predicate-ignored",
         once('  if [ "$predicate_rc" -ne 0 ]; then\n'
              '    record_fail "FAIL: pinned-image yq rejected the SFTPGo bootstrap file',
              '  if false; then\n'
              '    record_fail "FAIL: pinned-image yq rejected the SFTPGo bootstrap file'),
         ("bootstrap-broken", "bootstrap-empty"),
         ("bootstrap-no-admins", "pre-up-pass")),
        ("host-path-cross-check-removed",
         once('fail_now "two different roots:', ': "two different roots:'),
         ("host-path-differs", "env-host-path-differs", "post-start-host-path-differs"),
         ("host-path-equal-trailing-slash", "pre-up-pass")),
        # --- fix round 4 controls -------------------------------------------
        ("rendered-mount-whitelist-not-checked",
         once('    check_rendered_mount_set "$mount_service"', "    : # whitelist not checked"),
         ("rendered-mount-missing-bind", "rendered-config-bind-read-write",
          "rendered-additional-bind", "rendered-devbox-additional-bind"),
         ("pre-up-pass", "post-start-pass")),
        ("actual-mount-mode-not-compared",
         once('[ "$actual_mode" = "$expected_mode" ] || mark_mismatch "$service"',
              '[ "$actual_mode" = "$expected_mode" ] || true'),
         ("actual-config-mount-read-write",),
         ("samba-config-mount-differs", "post-start-pass")),
        ("effective-conflict-not-enforced",
         once("2) mark_mismatch samba \"effective Samba '$parameter' has conflicting values",
              "2) mark_not_proven samba \"effective Samba '$parameter' has conflicting values"),
         ("effective-value-conflict",),
         ("wide-links-not-reported", "post-start-pass")),
        ("effective-share-path-conflict-not-enforced",
         once('conflict) mark_mismatch "$service" "effective share',
              'conflict) mark_not_proven "$service" "effective share'),
         ("effective-share-path-conflict",),
         ("effective-share-path-differs", "post-start-pass")),
        ("bootstrap-group-check-disabled",
         once('if $user.groups == null or $user.groups == []', 'if true'),
         ("bootstrap-no-group-inheritance", "bootstrap-group-list-invalid-type"),
         ("bootstrap-empty-group-list-allowed", "bootstrap-null-group-list-allowed")),
        ("bootstrap-zero-prefix-check-disabled",
         once('elif $parts[1] == "0" then "wildcard"', 'elif false then "wildcard"'),
         ("bootstrap-expanded-ipv6-zero-prefix", "bootstrap-ipv4-zero-prefix-with-host-bits"),
         ("bootstrap-ipv4-prefix-limit", "bootstrap-ipv6-prefix-limit")),
        ("devbox-rendered-whitelist-mismatch-ignored",
         once('elif [ "$rendered_set" != "$expected_set" ]; then', 'elif false; then'),
         ("devbox-rendered-drift-without-runtime",),
         ("devbox-not-running", "post-start-pass")),
        # --- fix rounds 7 and 8: independent readback channels ------------------
        ("samba-reference-failure-is-global",
         once('  mark_not_proven samba "rendered Samba image is unavailable for source-share readback"',
              '  fail_now "rendered Samba image is unavailable for source-share readback"'),
         ("samba-reference-unavailable-with-sftpgo-mismatch",),
         ("post-start-pass",)),
        ("samba-runtime-checked-before-rendered-mounts",
         in_function("check_samba_post() {",
                     '  check_writer_rendered_mounts "$service" || rendered_drift=1\n'
                     '  running_container_id "$service" || { mark_not_proven "$service" "$CONTAINER_REASON"; return 0; }\n',
                     '  running_container_id "$service" && check_writer_rendered_mounts "$service" || rendered_drift=1\n'
                     '  if [ -z "$CONTAINER_ID" ]; then mark_not_proven "$service" "$CONTAINER_REASON"; return 0; fi\n'),
         ("samba-rendered-drift-without-runtime",),
         ("post-start-pass", "samba-rendered-config-bind-missing")),
        ("sftpgo-runtime-checked-before-rendered-mounts",
         in_function("check_sftpgo_post() {",
                     '  check_writer_rendered_mounts "$service" || rendered_drift=1\n'
                     '  running_container_id "$service" || { mark_not_proven "$service" "$CONTAINER_REASON"; return 0; }\n',
                     '  running_container_id "$service" && check_writer_rendered_mounts "$service" || rendered_drift=1\n'
                     '  if [ -z "$CONTAINER_ID" ]; then mark_not_proven "$service" "$CONTAINER_REASON"; return 0; fi\n'),
         ("sftpgo-rendered-drift-without-runtime",),
         ("post-start-pass",)),
        ("samba-not-proven-render-stops-early",
         in_function("check_samba_post() {",
                     '  check_writer_rendered_mounts "$service" || rendered_drift=1\n',
                     '  check_writer_rendered_mounts "$service" || rendered_drift=1\n'
                     '  case " $NOT_PROVEN_SERVICES " in *" $service "*) return 0 ;; esac\n'),
         ("samba-rendered-unreadable-with-actual-drift",),
         ("post-start-pass", "samba-rendered-unreadable-without-actual-drift")),
        ("sftpgo-not-proven-render-stops-early",
         in_function("check_sftpgo_post() {",
                     '  check_writer_rendered_mounts "$service" || rendered_drift=1\n',
                     '  check_writer_rendered_mounts "$service" || rendered_drift=1\n'
                     '  case " $NOT_PROVEN_SERVICES " in *" $service "*) return 0 ;; esac\n'),
         ("sftpgo-rendered-unreadable-with-actual-drift",),
         ("post-start-pass", "sftpgo-rendered-unreadable-without-actual-drift")),
        ("unreadable-rendered-treated-as-drift",
         once('    mark_not_proven "$service" "rendered Compose mount set for $service is unreadable"\n    return 0',
              '    mark_not_proven "$service" "rendered Compose mount set for $service is unreadable"\n    return 1'),
         ("samba-rendered-unreadable-without-actual-drift",
          "sftpgo-rendered-unreadable-without-actual-drift"),
         ("post-start-pass", "samba-rendered-unreadable-with-actual-drift")),
        ("samba-effective-values-skip-on-identity-gap",
         once('    *) mark_not_proven "$service" "effective Samba force user is absent/empty in testparm -sv" ;;',
              '    *) mark_not_proven "$service" "effective Samba force user is absent/empty in testparm -sv"; return 0 ;;'),
         ("samba-force-user-absent-with-wide-links-yes",),
         ("wide-links-not-reported", "post-start-pass")),
        ("samba-passwd-failure-hides-group-channel",
         once('      mark_not_proven "$service" "getent passwd failed for effective force user \'$effective_force_user\'"\n',
              '      mark_not_proven "$service" "getent passwd failed for effective force user \'$effective_force_user\'"\n'
              '      return 0\n'),
         ("samba-passwd-lookup-failed-with-group-mismatch",),
         ("post-start-pass", "effective-uid-mismatch")),
        ("config-user-failure-hides-runtime-channel",
         once('    mark_not_proven "$service" "docker inspect .Config.User failed"\n',
              '    mark_not_proven "$service" "docker inspect .Config.User failed"\n    return 0\n'),
         ("config-user-readback-failed-with-uid-mismatch",),
         ("post-start-pass", "container-user-mismatch")),
        ("runtime-uid-failure-hides-log-channel",
         once('    mark_not_proven "$service" "runtime id -u readback failed or returned nothing"\n',
              '    mark_not_proven "$service" "runtime id -u readback failed or returned nothing"\n    return 0\n'),
         ("sftpgo-identity-readback-failed-with-bootstrap-not-loaded",),
         ("post-start-pass", "bootstrap-not-loaded")),
        ("runtime-gid-failure-hides-uid-channel",
         once('    mark_not_proven "$service" "runtime id -g readback failed or returned nothing"\n',
              '    mark_not_proven "$service" "runtime id -g readback failed or returned nothing"\n    return 0\n'),
         ("sftpgo-gid-readback-failed-with-uid-mismatch",),
         ("post-start-pass", "runtime-uid-mismatch")),
        # --- fix round 9: the remaining refusal points of every channel ------
        ("force-group-conflict-returns",
         once('    2) mark_mismatch "$service" "effective Samba force group differs between reported sections" ;;',
              '    2) mark_mismatch "$service" "effective Samba force group differs between reported sections"; return 0 ;;'),
         ("samba-force-group-conflict-with-uid-mismatch",),
         ("post-start-pass",)),
        ("force-group-absent-returns",
         once('    *) mark_not_proven "$service" "effective Samba force group is absent/empty in testparm -sv" ;;',
              '    *) mark_not_proven "$service" "effective Samba force group is absent/empty in testparm -sv"; return 0 ;;'),
         ("samba-force-group-absent-with-wide-links-yes",),
         ("post-start-pass", "samba-force-group-conflict-with-uid-mismatch")),
        ("runtime-uid-shape-returns",
         once('    else\n      runtime_uid=\n    fi\n', '    else\n      runtime_uid=\n      return 0\n    fi\n'),
         ("runtime-uid-shape-with-bootstrap-not-loaded",),
         ("post-start-pass", "runtime-uid-leading-zero")),
        ("runtime-gid-shape-returns",
         once('    else\n      runtime_gid=\n    fi\n', '    else\n      runtime_gid=\n      return 0\n    fi\n'),
         ("runtime-gid-shape-with-bootstrap-not-loaded",),
         ("post-start-pass", "runtime-uid-shape-with-bootstrap-not-loaded")),
        ("config-user-shape-returns",
         once('      record_fail "FAIL: SFTPGo container .Config.User \'$(printable "$configured_user")\' is not a UID:GID pair"\n',
              '      record_fail "FAIL: SFTPGo container .Config.User \'$(printable "$configured_user")\' is not a UID:GID pair"\n      return 0\n'),
         ("config-user-shape-with-uid-mismatch",),
         ("post-start-pass", "config-user-leading-zero")),
        ("config-user-empty-returns",
         once('    mark_mismatch "$service" "SFTPGo container .Config.User is empty (image default user), marker expects \'$EXPECTED_IDENTITY\'"\n',
              '    mark_mismatch "$service" "SFTPGo container .Config.User is empty (image default user), marker expects \'$EXPECTED_IDENTITY\'"\n    return 0\n'),
         ("config-user-empty-with-uid-mismatch",),
         ("post-start-pass", "container-user-mismatch")),
        ("empty-runtime-id-is-a-pass",
         once(' || [ -z "$runtime_uid" ]; then', '; then'),
         ("runtime-uid-empty", "runtime-uid-empty-with-bootstrap-not-loaded"),
         ("post-start-pass", "runtime-uid-mismatch")),
        ("empty-runtime-gid-is-a-pass",
         once(' || [ -z "$runtime_gid" ]; then', '; then'),
         ("runtime-gid-empty",),
         ("post-start-pass", "runtime-uid-mismatch")),
        # --- fix round 11: message hygiene and every guard of the stand ------
        ("err-messages-not-sanitized",
         once('''err()  { echo "p3-uid-preflight: ERROR: $(sanitize "$*")" >&2; }''',
              '''err()  { echo "p3-uid-preflight: ERROR: $*" >&2; }'''),
         ("rendered-sftpgo-user-non-printable",),
         ("post-start-pass", "pre-up-pass")),
        ("log-messages-not-sanitized",
         once('''log()  { echo "p3-uid-preflight: $(sanitize "$*")"; }''',
              '''log()  { echo "p3-uid-preflight: $*"; }'''),
         ("effective-value-non-printable",),
         ("post-start-pass", "pre-up-pass")),
        ("sanitize-passes-everything",
         once('  if [[ $text != *[$CONTROL_BYTES]* ]]; then', '  if true; then'),
         ("rendered-sftpgo-user-non-printable", "effective-value-non-printable"),
         ("post-start-pass", "pre-up-pass")),
        ("replaced-bytes-are-silent",
         once("""      [$CONTROL_BYTES]) out=$out'?' ;;""", "      [$CONTROL_BYTES]) ;;"),
         ("effective-value-non-printable",),
         ("post-start-pass", "pre-up-pass", "rendered-sftpgo-user-non-printable")),
        ("testparm-asked-on-sftpgo",
         once('"${COMPOSE_CMD[@]}" exec -T samba testparm -sv', '"${COMPOSE_CMD[@]}" exec -T sftpgo testparm -sv'),
         ("post-start-pass",),
         ("post-start-host-path-differs",)),
        ("getent-asked-on-sftpgo",
         once('"${COMPOSE_CMD[@]}" exec -T samba getent passwd', '"${COMPOSE_CMD[@]}" exec -T sftpgo getent passwd'),
         ("effective-uid-mismatch",),
         ("post-start-host-path-differs",)),
        ("runtime-id-asked-on-samba",
         once('"${COMPOSE_CMD[@]}" exec -T sftpgo id -u', '"${COMPOSE_CMD[@]}" exec -T samba id -u'),
         ("runtime-uid-mismatch",),
         ("post-start-host-path-differs",)),
        ("effective-dump-leaks",
         once('  require_samba_testparm "wide links" "No"\n',
              '  echo "$TESTPARM_OUT" >&2\n  require_samba_testparm "wide links" "No"\n'),
         ("post-start-pass",),
         ("post-start-host-path-differs",)),
        ("mount-dump-leaks",
         once('  [ "$actual_set" != "$expected_set" ] || return 0\n',
              '  echo "$mounts_json" >&2\n  [ "$actual_set" != "$expected_set" ] || return 0\n'),
         ("post-start-pass",),
         ("post-start-host-path-differs",)),
        ("devbox-mount-message-without-printable",
         once("""container mounts '$(printable "$actual")' at /var/lib/devbox""",
              """container mounts '$actual' at /var/lib/devbox"""),
         ("devbox-root-differs-non-printable",),
         ("devbox-root-differs", "post-start-pass")),
        ("yq-run-exposes-a-second-mount",
         once('-v "$SAMBA_CONFIG_SOURCE:/cfg:ro" "$SAMBA_IMAGE"',
              '-v /:/host:ro -v "$SAMBA_CONFIG_SOURCE:/cfg:ro" "$SAMBA_IMAGE"'),
         ("stop-fails",),
         ("post-start-host-path-differs",)),
        ("yq-source-is-not-the-canonical-config",
         once('-v "$SAMBA_CONFIG_SOURCE:/cfg:ro" "$SAMBA_IMAGE"', '-v "$RENDERED_ROOT:/cfg:ro" "$SAMBA_IMAGE"'),
         ("pre-up-pass", "post-start-pass"),
         ("post-start-host-path-differs",)),
        ("samba-config-mode-not-checked",
         once('  [ "$config_stat" = "0 0 600" ] || {\n', '  true || {\n'),
         ("samba-config-wrong-mode",),
         ("pre-up-pass", "post-start-pass")),
        ("share-path-gap-skips-name-check",
         once('  if [ -z "$SOURCE_SHARE_NAME" ]; then\n    mark_not_proven "$service" "the source share name is unreadable',
              '  [ "$path_ok" = 1 ] || return 0\n  if [ -z "$SOURCE_SHARE_NAME" ]; then\n    mark_not_proven "$service" "the source share name is unreadable'),
         ("samba-share-without-path-name-differs",),
         ("post-start-pass", "effective-share-name-differs")),
        ("bootstrap-semantics-skipped",
         once('  check_sftpgo_bootstrap_semantics "$bootstrap_file" || return 1',
              "  : # semantics skipped"),
         ("bootstrap-home-dir-escape", "bootstrap-wildcard-ipv4",
          "bootstrap-extra-top-level-section", "bootstrap-forbidden-right"),
         ("bootstrap-broken", "pre-up-pass", "bootstrap-repository-example-as-is")),
        # --- one in-container config path: the config binds of both writers
        # --- share the target /etc/g9s/files and are told apart by service ---
        ("samba-config-target-dropped-from-the-detail-list",
         once('targets="/etc/g9s/files /data /export/home /export/workspaces"',
              'targets="/data /export/home /export/workspaces"'),
         ("samba-config-mount-differs", "config-mount-is-volume",
          "actual-config-mount-read-write"),
         ("samba-state-mount-differs", "post-start-pass")),
        ("sftpgo-config-target-dropped-from-the-detail-list",
         once('targets="/etc/g9s/files /var/lib/sftpgo /export/home /export/workspaces"',
              'targets="/var/lib/sftpgo /export/home /export/workspaces"'),
         ("sftpgo-config-mount-differs",),
         ("sftpgo-state-mount-absent", "post-start-pass")),
        ("samba-config-detail-names-the-sftpgo-source",
         once("samba:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/samba/config",
              "samba:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/sftpgo/config"),
         ("samba-config-mount-differs",),
         ("samba-state-mount-differs", "post-start-pass")),
        ("sftpgo-config-detail-names-the-samba-source",
         once("sftpgo:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/sftpgo/config",
              "sftpgo:/etc/g9s/files) expected_source=$RENDERED_ROOT/services/samba/config"),
         ("sftpgo-config-mount-differs",),
         ("post-start-pass",)),
        ("samba-config-bind-located-by-a-retired-target",
         once("rendered_bind_source samba /etc/g9s/files",
              "rendered_bind_source samba /etc/devbox-samba"),
         ("pre-up-pass",),
         ("post-start-pass", "post-start-host-path-differs")),
        ("sftpgo-config-bind-located-by-a-retired-target",
         once("rendered_bind_source sftpgo /etc/g9s/files",
              "rendered_bind_source sftpgo /etc/devbox-sftpgo"),
         ("pre-up-pass",),
         ("post-start-pass", "post-start-host-path-differs")),
    )


class PreflightBehavior(ProbeMixin, unittest.TestCase):
    """The UID preflight runs unmodified (or as a mutated copy for the
    controls) with PATH pointing ONLY at an explicit sandbox: the docker
    double, the uname/stat/id shims and a jq symlink. No daemon, no
    container, no yq execution — the double answers canned per-scenario data
    and enforces the call forms (exactly one read-only mount of the canonical
    config directory below the rendered root, the -p project flag, the
    exit-status vs JSON form of each expression, known expressions only). A call
    the double rejects leaves a trace that fails the scenario: the script
    suppresses the double's stderr on purpose.

    What is proven: the script's decisions — exit code, RESULT line, which
    writer is stopped, the named message — given those answers. What is NOT
    proven here: the tools themselves (real yq, real docker inspect/logs,
    Linux host-prep) — the manager's node run.
    """

    def setUp(self):
        self.bash = shutil.which("bash")
        missing = [name for name, path in (("bash", self.bash), ("jq", shutil.which("jq")),
                                           ("docker CLI", shutil.which("docker"))) if not path]
        if missing:
            self.not_proven("%s not found; the preflight test-double behaviour is NOT PROVEN "
                            "(the sandbox holds the double, its shims and a jq symlink; the "
                            "rendered-Compose shape comes from one client-side "
                            "`docker compose config`)" % ", ".join(missing))
        if PreflightBehavior._shared is None:
            PreflightBehavior._shared = self.build_shared()
            self.addClassCleanup(shutil.rmtree, PreflightBehavior._shared["tmp"],
                                 ignore_errors=True)
        self.shared = PreflightBehavior._shared
        self.scenarios = self.shared["scenarios"]
        self.mutants = self.shared["mutants"]

    _shared = None

    def build_shared(self):
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="g9s-devbox-p3-preflight-"))
        sandbox = os.path.join(tmp, "sandbox")
        os.mkdir(sandbox)
        for name in ("docker", "uname", "stat", "id"):
            shutil.copyfile(os.path.join(REPO_ROOT, DOUBLE_DIR, name),
                            os.path.join(sandbox, name))
            os.chmod(os.path.join(sandbox, name), 0o755)
        os.symlink(shutil.which("jq"), os.path.join(sandbox, "jq"))

        bootstrap_obj = json.loads(read(BOOTSTRAP))
        for holder in iter_dicts(bootstrap_obj):
            if "password" in holder:
                holder["password"] = "%s-BS-PW" % SYNTHETIC_SECRET

        def make_tree(name, marker=SYNTH_MARKER, bootstrap=True):
            tree = os.path.join(tmp, name)
            for rel in ("system", "services/samba/config", "services/samba/state",
                        "services/sftpgo/config", "services/sftpgo/state", "home", "workspaces"):
                os.makedirs(os.path.join(tree, rel))
            with open(os.path.join(tree, "system", "identity"), "w", encoding="utf-8") as fh:
                fh.write(marker)
            with open(os.path.join(tree, "services", "samba", "config", "samba.yml"), "w",
                      encoding="utf-8") as fh:
                fh.write(SYNTH_SAMBA_YML)
            if bootstrap:
                # The host-side jq semantic check really parses this file, so
                # it is the repository example shape (placeholders only).
                with open(os.path.join(tree, "services", "sftpgo", "config", "bootstrap.json"),
                          "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(bootstrap_obj, indent=2) + "\n")
            return tree

        root = make_tree("state")
        shared = {
            "tmp": tmp, "sandbox": sandbox, "root": root,
            "root_m0100": make_tree("state-m0100", marker="schema=1\nuid=01000\ngid=1000\n"),
            "root_noboot": make_tree("state-noboot", bootstrap=False),
            "root_badmarker": make_tree("state-badmarker", marker="schema=1\nuid=1e3\ngid=1000\n"),
            "cases": os.path.join(tmp, "cases"),
            "testparm_noshare": read(os.path.join(DOUBLE_DIR, "testparm.noshare")),
            "bootstrap_obj": bootstrap_obj,
            "bootstrap_repo": read(BOOTSTRAP),
        }
        os.mkdir(shared["cases"])
        shared["compose"] = os.path.join(tmp, "compose.yml")
        shutil.copyfile(os.path.join(REPO_ROOT, GENERATED), shared["compose"])
        shared["env"] = os.path.join(tmp, ".env")
        values = dict(VALID_ENV, DEVBOX_HOST_PATH=root,
                      DEVBOX_AUTHORIZED_KEYS="%s-ENV-KEY" % SYNTHETIC_SECRET)
        fd = os.open(shared["env"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for key, value in values.items():
                fh.write("%s='%s'\n" % (key, value))
        # One real client-side render: the shape the script reads is the one
        # Compose really produces from the generated file with a fake env.
        proc = subprocess.run(
            [shutil.which("docker"), "compose", "--env-file", shared["env"],
             "-f", shared["compose"], "-p", "p3test", "config", "--format", "json"],
            capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise AssertionError("the client-side compose render failed: %s" % proc.stderr)
        rendered = proc.stdout
        parsed = json.loads(rendered)
        self.assertEqual(sorted(parsed["services"]), ["devbox", "samba", "sftpgo"])
        defaults = {
            "rendered.json": rendered,
            "expect-project": "p3test\n",
            "auth.json": '[{"user":"devbox","uid":1000,"gid":1000,"group":"devbox",'
                          '"description":"%s-AUTH"}]\n' % SYNTHETIC_SECRET,
            "global.json": '["force user = devbox","force group = devbox","fruit:nfs_aces = no",'
                           '"comment = %s-GLOBAL"]\n' % SYNTHETIC_SECRET,
            "graw.json": '["force user = devbox","force group = devbox","fruit:nfs_aces = no",'
                          '"comment = %s-GRAW"]\n' % SYNTHETIC_SECRET,
            "oraw.json": '["comment = %s-ORAW"]\n' % SYNTHETIC_SECRET,
            "govr.txt": "0\n", "sovr.txt": "0\n",
            "audit.json": '{"guestok_not_no": 0, "empty_validusers": 0, "empty_password": 0}\n',
            "sharename.json": '"devbox"\n',
            "bc.json": '{"admins":1,"users":1,"ip_lists":1}\n',
            # Every raw readback carries the synthetic secret marker: the
            # per-run check below must have something to catch on each channel.
            "testparm.txt": read(os.path.join(DOUBLE_DIR, "testparm.ok")).replace(
                "[printers]\n", "[printers]\n\tcomment = %s-TESTPARM\n" % SYNTHETIC_SECRET, 1),
            "passwd.txt": "devbox:x:1000:1000:%s-PASSWD:/home/devbox:/sbin/nologin\n" % SYNTHETIC_SECRET,
            "group.txt": "devbox:x:1000:%s-GROUP\n" % SYNTHETIC_SECRET,
            "config.user": "1000:1000\n",
            "sftpgo.uid": "1000\n", "sftpgo.gid": "1000\n",
            "sftpgo.log": BOOTSTRAP_OK_LOG + '{"level":"debug","sender":"common","message":"%s-SFTPGO-LOG"}\n' % SYNTHETIC_SECRET,
        }
        for service in ("devbox", "samba", "sftpgo"):
            defaults["ps.%s" % service] = "%s-1\n" % service
            mounts = [{"Type": v.get("type"), "Source": v.get("source"),
                       "Destination": v.get("target"),
                       "RW": not bool(v.get("read_only")),
                       # a field the preflight must never pass to its output
                       "Note": "%s-MOUNT" % SYNTHETIC_SECRET}
                      for v in parsed["services"][service].get("volumes", [])]
            self.assertTrue(mounts, "%s must carry binds in the rendered config" % service)
            defaults["mounts.%s-1.json" % service] = json.dumps(mounts) + "\n"
        shared["defaults"] = defaults
        shared["scenarios"] = build_scenarios(shared)
        shared["mutants"] = preflight_mutants(read(PREFLIGHT))
        return shared

    # --- execution -----------------------------------------------------------

    def run_scenario(self, name, script=None, timeout=60):
        scenario = self.scenarios[name]
        case = tempfile.mkdtemp(prefix=name + "-", dir=self.shared["cases"])
        os.mkdir(os.path.join(case, "out"))
        files = dict(self.shared["defaults"])
        root = scenario.root
        bootstrap_variant = scenario.files.get("@bootstrap")
        if bootstrap_variant is not None:
            # A bootstrap variant needs its own tree: the host-side jq check
            # parses the real file, not a canned answer of the double.
            root = os.path.join(case, "state")
            shutil.copytree(self.shared["root"], root)
            with open(os.path.join(root, "services", "sftpgo", "config", "bootstrap.json"),
                      "w", encoding="utf-8") as fh:
                fh.write(bootstrap_variant)
        if root:
            files["rendered.json"] = files["rendered.json"].replace(
                self.shared["root"], root)
        for fname, content in scenario.files.items():
            if not fname.startswith("@"):
                files[fname] = content
        for fname, content in files.items():
            path = os.path.join(case, fname)
            if content is None:
                if os.path.exists(path):
                    os.unlink(path)
                continue
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
        argv = [self.bash, script or os.path.join(REPO_ROOT, PREFLIGHT), scenario.phase,
                "--compose", self.shared["compose"], "--env-file", self.shared["env"]]
        if scenario.project:
            argv += ["--project", scenario.project]
        argv += list(scenario.args)
        env = {"PATH": self.shared["sandbox"], "P3_CASE": case}
        env.update(scenario.env)
        proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=timeout)
        out = os.path.join(case, "out")
        stopped = os.path.join(out, "stopped.log")
        stops = []
        if os.path.exists(stopped):
            with open(stopped, encoding="utf-8") as fh:
                stops = [l for l in fh.read().split("\n") if l]
        argv_log = os.path.join(out, "docker-argv.log")
        trace = ""
        if os.path.exists(argv_log):
            with open(argv_log, encoding="utf-8") as fh:
                trace = fh.read()
        rejected = os.path.join(out, "double-fail.log")
        if os.path.exists(rejected):
            # A call the double refused: the script suppresses the double's
            # stderr, so the trace must travel with the verdict.
            with open(rejected, encoding="utf-8") as fh:
                trace += "\n" + fh.read()
        result = next((l for l in proc.stdout.splitlines() if l.startswith("RESULT:")), "")
        BEHAVIOR["runs"] += 1
        return Verdict(proc.returncode, result, stops, proc.stdout, proc.stderr, trace)

    def verdict_problems(self, scenario, verdict):
        problems = []
        if verdict.rc != scenario.rc:
            problems.append("rc=%d, expected %d" % (verdict.rc, scenario.rc))
        if verdict.result != scenario.result:
            problems.append("RESULT %r, expected %r" % (verdict.result, scenario.result))
        if verdict.stops != list(scenario.stops):
            problems.append("stopped %r, expected %r" % (verdict.stops, list(scenario.stops)))
        for frag in scenario.stderr:
            if frag not in verdict.stderr:
                problems.append("stderr lacks %r" % frag)
        for frag in scenario.stdout:
            if frag not in verdict.stdout:
                problems.append("stdout lacks %r" % frag)
        if SYNTHETIC_SECRET in verdict.stdout + verdict.stderr:
            problems.append("a synthetic secret reached an output")
        if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", verdict.stdout + verdict.stderr):
            problems.append("a control character reached an output")
        rejected = [line for line in verdict.argv.splitlines() if line.startswith("double-fail:")]
        if rejected:
            problems.append("the docker double rejected a call: %s" % rejected[0])
        return problems

    def assert_scenario(self, name, script=None):
        scenario = self.scenarios[name]
        verdict = self.run_scenario(name, script=script)
        problems = self.verdict_problems(scenario, verdict)
        if scenario.argv is not None and script is None:
            # A refusal of damaged marker/config must happen BEFORE any
            # pinned-image yq run and before any inspect.
            self.assertNotIn("run --rm", verdict.argv,
                             "%s: a pinned-image yq ran before the refusal" % name)
            self.assertNotIn("inspect --format", verdict.argv)
        self.assertEqual(problems, [], "%s: %r\nstdout:\n%s\nstderr:\n%s\nargv:\n%s"
                         % (name, problems, verdict.stdout, verdict.stderr, verdict.argv))
        return verdict

    def flipped(self, name, script):
        verdict = self.run_scenario(name, script=script)
        return bool(self.verdict_problems(self.scenarios[name], verdict))

    # --- the scenario groups ---------------------------------------------------

    def test_pass_paths_and_the_project_flag(self):
        for name in ("pre-up-pass", "post-start-pass", "pre-up-pass-without-project",
                     "post-start-pass-without-project", "host-path-equal-trailing-slash",
                     "env-host-path-equal"):
            with self.subTest(scenario=name):
                verdict = self.assert_scenario(name)
                if not name.endswith("without-project"):
                    self.assertIn("-p p3test", verdict.argv,
                                      "the Compose project name must be passed as -p")

    def test_source_identity_and_roots(self):
        names = ("source-uid-mismatch", "source-gid-mismatch", "rendered-sftpgo-user-mismatch",
                 "host-path-differs", "env-host-path-differs", "post-start-host-path-differs",
                 "sibling-bind-outside-root", "samba-config-source-not-canonical",
                 "no-devbox-root-bind")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_forbidden_overrides_and_structure(self):
        names = ("struct-invalid", "share-rooted-at-slash", "two-shares", "per-share-force-user",
                 "tab-obfuscated-wide-links", "tab-leading-path-option",
                 "whitespace-run-before-equals", "mixed-obfuscated-options",
                 "counter-and-names-disagree", "legal-lines-are-not-forbidden",
                 "source-share-name-null")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_bootstrap_validation_pre_up(self):
        names = ("bootstrap-broken", "bootstrap-empty", "bootstrap-no-admins",
                 "bootstrap-no-ip-lists", "bootstrap-file-missing")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_bootstrap_export_semantics_pre_up(self):
        """The host-side jq check really parses the synthetic bootstrap file
        (the repository example shape), so these are real parser runs, not
        canned answers."""
        names = ("bootstrap-repository-example-as-is", "bootstrap-home-dir-escape",
                 "bootstrap-virtual-folders", "bootstrap-virtual-folders-empty-allowed",
                 "bootstrap-virtual-folders-null-allowed", "bootstrap-filesystem-override",
                 "bootstrap-permissions-second-path", "bootstrap-forbidden-right",
                 "bootstrap-non-string-right", "bootstrap-extra-top-level-section",
                 "bootstrap-wildcard-ipv4", "bootstrap-wildcard-ipv6",
                 "bootstrap-no-group-inheritance", "bootstrap-empty-group-list-allowed",
                 "bootstrap-zero-prefix-by-length", "bootstrap-cidr-requires-string",
                 "bootstrap-cidr-validates-address", "bootstrap-ipv6-positive",
                 "bootstrap-null-group-list-allowed", "bootstrap-group-list-invalid-type",
                 "bootstrap-expanded-ipv6-zero-prefix", "bootstrap-ipv4-zero-prefix-with-host-bits",
                 "bootstrap-ipv4-prefix-limit", "bootstrap-ipv4-prefix-too-long",
                 "bootstrap-ipv6-prefix-limit", "bootstrap-ipv6-prefix-too-long")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_rendered_mount_whitelist_pre_up(self):
        names = ("rendered-mount-missing-bind", "rendered-config-bind-read-write",
                 "rendered-additional-bind", "rendered-devbox-additional-bind")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_leading_zero_ids_are_form_failures_not_writer_blocks(self):
        names = ("source-uid-leading-zero", "marker-uid-leading-zero",
                 "rendered-user-leading-zero", "config-user-leading-zero",
                 "runtime-uid-leading-zero")
        for name in names:
            with self.subTest(scenario=name):
                verdict = self.assert_scenario(name)
                self.assertEqual(verdict.result, "RESULT: FAIL",
                                 "a form failure is a FAIL, never PASS and never a writer block")
                self.assertEqual(verdict.stops, [])

    def test_phase_names_are_exact(self):
        for name in ("wrong-phase-PRE-Up", "wrong-phase-preup"):
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_required_effective_values_and_identity(self):
        names = ("effective-wide-links-yes", "effective-follow-symlinks-no",
                 "effective-insecure-wide-links-yes", "effective-nfs-aces-yes",
                 "effective-create-mask-differs", "effective-force-create-mode-differs",
                 "effective-directory-mask-differs", "effective-force-directory-mode-differs",
                 "wide-links-not-reported", "effective-uid-mismatch",
                 "effective-force-group-gid-mismatch", "container-user-mismatch",
                 "runtime-uid-mismatch", "effective-value-conflict")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_actual_mounts_against_the_rendered_binds(self):
        names = ("samba-config-mount-differs", "sftpgo-config-mount-differs",
                 "samba-state-mount-differs",
                 "sftpgo-state-mount-absent", "config-mount-is-volume", "devbox-root-differs",
                 "devbox-not-running", "inspect-mounts-fails", "actual-config-mount-read-write",
                 "actual-additional-mount", "actual-export-home-differs",
                 "devbox-additional-mount", "devbox-rendered-and-actual-additional-mount",
                 "devbox-rendered-drift-without-runtime",
                 "devbox-rendered-drift-with-inspect-unavailable",
                 "devbox-rendered-drift-with-writer-mismatch",
                 "devbox-rendered-and-actual-read-only",
                 "devbox-rendered-and-actual-extra-volume", "samba-rendered-config-bind-missing",
                 "samba-rendered-drift-without-runtime", "samba-reference-unavailable-with-sftpgo-mismatch",
                 "samba-rendered-unreadable-with-actual-drift")
        for name in names:
            with self.subTest(scenario=name):
                verdict = self.assert_scenario(name)
                if name == "devbox-root-differs":
                    self.assertEqual(verdict.stops, [], "devbox is never stopped")

    def test_bootstrap_load_signal_and_stops(self):
        names = ("bootstrap-not-loaded", "no-bootstrap-signal", "logs-fail",
                 "both-writers-mismatch", "stop-fails")
        for name in names:
            with self.subTest(scenario=name):
                verdict = self.assert_scenario(name)
                if name == "no-bootstrap-signal":
                    self.assertNotEqual(verdict.rc, 0, "NOT PROVEN is never a PASS")
                    self.assertNotIn("RESULT: PASS", verdict.stdout)

    def test_effective_share_composition(self):
        names = ("effective-two-shares", "effective-share-path-differs",
                 "effective-share-path-conflict", "effective-share-name-differs",
                 "effective-no-share-section", "source-share-name-unreadable")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_marker_and_config_damage_refused_before_any_yq_run(self):
        for name in ("marker-wrong-mode", "samba-config-wrong-mode", "marker-not-numeric"):
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_readback_channels_are_independent(self):
        """A failed channel is NOT PROVEN for its own values and never hides a
        confirmed mismatch reported by another channel of the same writer, of
        another writer, or of the rendered Compose declaration."""
        names = ("samba-rendered-drift-without-runtime", "sftpgo-rendered-drift-without-runtime",
                 "samba-rendered-unreadable-with-actual-drift", "sftpgo-rendered-unreadable-with-actual-drift",
                 "samba-rendered-unreadable-without-actual-drift",
                 "sftpgo-rendered-unreadable-without-actual-drift",
                 "samba-reference-unavailable-with-sftpgo-mismatch",
                 "samba-force-user-absent-with-wide-links-yes",
                 "samba-force-group-conflict-with-uid-mismatch",
                 "samba-group-lookup-failed-with-uid-mismatch",
                 "samba-passwd-lookup-failed-with-group-mismatch",
                 "config-user-readback-failed-with-uid-mismatch",
                 "sftpgo-gid-readback-failed-with-uid-mismatch",
                 "sftpgo-identity-readback-failed-with-bootstrap-not-loaded",
                 "runtime-uid-empty", "runtime-gid-empty", "runtime-uid-empty-with-bootstrap-not-loaded",
                 "runtime-uid-shape-with-bootstrap-not-loaded", "runtime-gid-shape-with-uid-mismatch",
                 "runtime-gid-shape-with-bootstrap-not-loaded", "samba-config-wrong-mode-post-start",
                 "config-user-shape-with-uid-mismatch", "config-user-empty-with-uid-mismatch",
                 "config-user-multiple-lines", "config-user-non-printable",
                 "rendered-sftpgo-user-non-printable",
                 "runtime-uid-non-printable", "share-name-non-printable",
                 "startedat-unreadable", "startedat-empty", "startedat-empty-with-uid-mismatch",
                 "passwd-multiple-records", "group-multiple-records", "samba-multiple-container-ids",
                 "samba-force-group-absent-with-wide-links-yes",
                 "samba-share-without-path-name-differs",
                 "samba-rendered-drift-with-inspect-unavailable")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    def test_config_damage_is_refused_before_the_config_is_opened(self):
        """A wrong-mode Samba config is refused by its own stat, before any
        pinned-image yq could read it. Later independent checks (the SFTPGo
        bootstrap) may still run and report their own verdict."""
        name = "samba-config-wrong-mode"
        verdict = self.run_scenario(name)
        self.assertEqual(self.verdict_problems(self.scenarios[name], verdict), [])
        lines = verdict.argv.splitlines()
        stats = [i for i, line in enumerate(lines) if line.startswith("stat ") and line.endswith("/samba.yml")]
        self.assertEqual(len(stats), 1, lines)
        self.assertFalse([line for line in lines if "run --rm" in line and "/cfg/samba.yml" in line],
                         "a pinned-image yq read the refused Samba config: %s" % lines)
        self.assertFalse([line for line in lines[:stats[0]] if "run --rm" in line],
                         "a pinned-image yq ran before the config was refused: %s" % lines)

    def test_output_hygiene(self):
        """Message output: non-ASCII text is kept whatever the locale is, a
        control byte becomes a visible '?', a value that is not printable is
        named as such, and the accepted WARN-only audit is announced."""
        names = ("host-path-with-non-ascii", "devbox-root-differs-non-printable",
                 "effective-value-non-printable", "warn-audit-guestok",
                 "rendered-sftpgo-user-non-printable", "config-user-non-printable",
                 "runtime-uid-non-printable", "share-name-non-printable")
        for name in names:
            with self.subTest(scenario=name):
                self.assert_scenario(name)

    # --- behaviour mutations of the script itself ----------------------------

    def test_script_mutants_flip_declared_cases_and_preserve_selected_controls(self):
        """Check declared flips and stable controls, not the full scenario matrix."""
        tmp = tempfile.mkdtemp(prefix="g9s-devbox-p3-preflight-mutants-",
                               dir=self.shared["tmp"])
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for index, (name, text, flips, stable) in enumerate(self.mutants):
            path = os.path.join(tmp, "mutant-%02d-%s.sh" % (index, name))
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            syntax = subprocess.run([self.bash, "-n", path], capture_output=True, text=True)
            self.assertEqual(syntax.returncode, 0, "%s: %s" % (name, syntax.stderr))
            with self.subTest(mutant=name):
                BEHAVIOR["mutants"] += 1
                for scenario in flips:
                    self.assertTrue(self.flipped(scenario, path),
                                    "mutant %s did NOT flip %s" % (name, scenario))
                    BEHAVIOR["flips"] += 1
                for scenario in stable:
                    self.assertFalse(self.flipped(scenario, path),
                                     "mutant %s unexpectedly flipped %s" % (name, scenario))


HOSTPREP_UID = HOSTPREP_GID = 1000  # numeric ids: no passwd record is used
TOP_LEVEL_TREE = {
    ".": ("dir", 0, 0, 0o755),
    "home": ("dir", HOSTPREP_UID, HOSTPREP_GID, 0o750),
    "workspaces": ("dir", HOSTPREP_UID, HOSTPREP_GID, 0o750),
    "services": ("dir", 0, 0, 0o700),
    "system": ("dir", 0, 0, 0o700),
}
DERIVED_TREE = {
    "services/sftpgo": ("dir", HOSTPREP_UID, HOSTPREP_GID, 0o750),
    "services/sftpgo/config": ("dir", HOSTPREP_UID, HOSTPREP_GID, 0o750),
    "services/sftpgo/state": ("dir", HOSTPREP_UID, HOSTPREP_GID, 0o700),
    "services/samba": ("dir", 0, 0, 0o700),
    "services/samba/config": ("dir", 0, 0, 0o700),
    "services/samba/state": ("dir", 0, 0, 0o700),
}
MARKER_FILE = {"system/identity": ("file", 0, 0, 0o600)}
CONFIG_FILES = {
    "services/samba/config/samba.yml": ("file", 0, 0, 0o600),
    "services/sftpgo/config/bootstrap.json": ("file", HOSTPREP_UID, HOSTPREP_GID, 0o640),
}


def tree_snapshot(root):
    """{relative path: (kind, uid, gid, mode)} of everything below root
    (symlinks are recorded as links and never followed)."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                kind = "link"
            elif stat.S_ISDIR(info.st_mode):
                kind = "dir"
            elif stat.S_ISREG(info.st_mode):
                kind = "file"
            else:
                kind = "other"
            out[os.path.relpath(path, root)] = (kind, info.st_uid, info.st_gid,
                                                stat.S_IMODE(info.st_mode))
    info = os.lstat(root)
    out["."] = ("dir", info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
    return out


class HostPrepBehavior(ProbeMixin, unittest.TestCase):
    """scripts/host-prep.sh on fresh temp directories. Runs ONLY on Linux
    with euid 0 (what the script itself demands); anywhere else every test
    reports NOT PROVEN — the node run of the manager is the proof."""

    def setUp(self):
        euid = getattr(os, "geteuid", lambda: -1)()
        if sys.platform != "linux" or euid != 0:
            self.not_proven("host-prep behaviour is proven only on Linux as root "
                            "(euid 0); here %s with euid=%s" % (sys.platform, euid))
        # /tmp explicitly: the parent must stay traversable for the numeric
        # uid the script drops to, whatever TMPDIR the caller carries.
        self.root = tempfile.mkdtemp(prefix="g9s-devbox-p3-hostprep-", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.bash = shutil.which("bash") or "/bin/bash"

    def path(self, rel):
        return os.path.join(self.root, rel) if rel != "." else self.root

    def run_prep(self, uid=HOSTPREP_UID, gid=HOSTPREP_GID, env=None, script=None, timeout=60):
        return subprocess.run(
            [self.bash, script or os.path.join(REPO_ROOT, HOSTPREP), "--path", self.root,
             "--uid", str(uid), "--gid", str(gid)],
            capture_output=True, text=True, env=env, timeout=timeout)

    def write_file(self, rel, content, uid, gid, mode):
        target = self.path(rel)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chown(target, uid, gid)
        os.chmod(target, mode)

    def put_marker(self, uid=HOSTPREP_UID, gid=HOSTPREP_GID):
        self.write_file("system/identity", "schema=1\nuid=%d\ngid=%d\n" % (uid, gid), 0, 0, 0o600)

    def put_configs(self):
        self.write_file("services/samba/config/samba.yml", "auth: []\nshare: []\n", 0, 0, 0o600)
        self.write_file("services/sftpgo/config/bootstrap.json", "{}\n",
                        HOSTPREP_UID, HOSTPREP_GID, 0o640)

    def first_run(self):
        proc = self.run_prep()
        self.assertEqual(proc.returncode, 0, "precondition, first run:%s%s" % (proc.stdout, proc.stderr))
        return proc

    def ready_tree(self):
        """A fully prepared tree (phases 1 -> 2 -> 3); asserts each phase."""
        self.first_run()
        self.put_marker()
        second = self.run_prep()
        self.assertEqual(second.returncode, 1, "precondition, second run:%s%s" % (second.stdout, second.stderr))
        self.put_configs()
        third = self.run_prep()
        self.assertEqual(third.returncode, 0, "precondition, READY run:%s%s" % (third.stdout, third.stderr))
        return third

    def assert_refused_without_mutation(self, proc, *stderr_fragments):
        self.assertEqual(proc.returncode, 1, "refusal expected:%s%s" % (proc.stdout, proc.stderr))
        for fragment in stderr_fragments:
            self.assertIn(fragment, proc.stderr)

    def test_without_marker_only_the_top_roots_are_prepared(self):
        proc = self.first_run()
        self.assertIn("two-phase first install", proc.stdout)
        self.assertEqual(tree_snapshot(self.root), TOP_LEVEL_TREE)
        self.assertEqual(os.listdir(self.path("services")), [])

    def test_with_marker_derived_dirs_then_not_ready_idempotent(self):
        self.first_run()
        self.put_marker()
        proc = self.run_prep()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("NOT READY", proc.stdout)
        expected = {}
        expected.update(TOP_LEVEL_TREE)
        expected.update(DERIVED_TREE)
        expected.update(MARKER_FILE)
        self.assertEqual(tree_snapshot(self.root), expected)
        again = self.run_prep()
        self.assertEqual(again.returncode, 1)
        self.assertEqual(tree_snapshot(self.root), expected, "second run must not mutate")

    def test_configs_in_place_are_ready_and_stay_ready(self):
        proc = self.ready_tree()
        self.assertNotIn("NOT READY", proc.stdout)
        self.assertEqual(proc.stdout.count("READY: "), 2, proc.stdout)
        self.assertIn("P3 prepared and ready", proc.stdout)
        expected = {}
        for part in (TOP_LEVEL_TREE, DERIVED_TREE, MARKER_FILE, CONFIG_FILES):
            expected.update(part)
        self.assertEqual(tree_snapshot(self.root), expected)
        again = self.run_prep()
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(tree_snapshot(self.root), expected, "rerun must not mutate")

    def test_wrong_derived_owner_is_refused_without_mutation(self):
        self.ready_tree()
        damaged = self.path("services/sftpgo/state")
        os.chown(damaged, 0, 0)
        before = tree_snapshot(self.root)
        proc = self.run_prep()
        self.assert_refused_without_mutation(proc, damaged, "owner/mode")
        self.assertEqual(tree_snapshot(self.root), before)

    def test_unknown_entry_under_services_is_refused_without_mutation(self):
        self.ready_tree()
        os.mkdir(self.path("services/other"))
        before = tree_snapshot(self.root)
        proc = self.run_prep()
        self.assert_refused_without_mutation(proc, self.path("services"), "unknown state")
        self.assertEqual(tree_snapshot(self.root), before)

    def test_symlink_instead_of_derived_dir_is_refused_without_mutation(self):
        self.first_run()
        self.put_marker()
        self.assertEqual(self.run_prep().returncode, 1)
        link = self.path("services/sftpgo/config")
        os.rmdir(link)
        os.symlink("/etc", link)
        before = tree_snapshot(self.root)
        proc = self.run_prep()
        self.assert_refused_without_mutation(proc, link, "is a symlink")
        self.assertEqual(tree_snapshot(self.root), before)

    def test_config_with_wrong_mode_is_refused_without_mutation(self):
        self.ready_tree()
        config = self.path("services/samba/config/samba.yml")
        os.chmod(config, 0o644)
        before = tree_snapshot(self.root)
        proc = self.run_prep()
        self.assert_refused_without_mutation(proc, config, "owner/mode")
        self.assertEqual(tree_snapshot(self.root), before)

    def test_marker_with_foreign_uid_is_refused_without_mutation(self):
        self.first_run()
        self.put_marker(uid=HOSTPREP_UID + 1)
        before = tree_snapshot(self.root)
        proc = self.run_prep()
        self.assert_refused_without_mutation(
            proc, "marker uid %d != --uid %d" % (HOSTPREP_UID + 1, HOSTPREP_UID))
        self.assertEqual(tree_snapshot(self.root), before)

    # --- fix round 3: canonical decimal ids, the dirname guard, the marker ---
    # --- mode predicate; each with its own behaviour control -----------------

    def sandbox_without(self, *excluded):
        """Explicit sandbox PATH (L-001): symlinks to exactly the tools the
        script needs, minus the excluded ones. Never an assumption about what
        a system directory holds (usrmerge made /bin contain git once)."""
        tools = ("find", "id", "uname", "stat", "mkdir", "chown", "chmod", "setpriv",
                 "dirname", "test")
        sandbox = tempfile.mkdtemp(prefix="g9s-devbox-p3-hp-sandbox-", dir="/tmp")
        self.addCleanup(shutil.rmtree, sandbox, ignore_errors=True)
        for name in tools:
            if name in excluded:
                continue
            path = shutil.which(name)
            self.assertIsNotNone(path, "tool %s not found on this host" % name)
            os.symlink(path, os.path.join(sandbox, name))
        return sandbox

    def mutant_hostprep(self, old, new):
        source = read(HOSTPREP)
        self.assertGreaterEqual(source.count(old), 1, "mutation must apply: %r" % old[:60])
        fd, path = tempfile.mkstemp(prefix="g9s-devbox-p3-hp-mutant-", suffix=".sh", dir="/tmp")
        self.addCleanup(os.unlink, path)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(source.replace(old, new))
        return path

    def test_leading_zero_uid_argument_is_refused(self):
        proc = self.run_prep(uid="01000")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("--uid '01000' is not a canonical decimal; write 1000", proc.stderr)
        self.assertNotIn("adjusted", proc.stdout)
        self.assertEqual(os.listdir(self.root), [], "a refused run must not mutate the tree")

    def test_leading_zero_gid_argument_is_refused(self):
        proc = self.run_prep(gid="01000")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("--gid '01000' is not a canonical decimal; write 1000", proc.stderr)
        self.assertEqual(os.listdir(self.root), [])

    def test_marker_with_leading_zero_uid_is_refused_without_mutation(self):
        self.first_run()
        self.put_marker()
        with open(self.path("system/identity"), "w", encoding="utf-8") as fh:
            fh.write("schema=1\nuid=01000\ngid=1000\n")
        before = tree_snapshot(self.root)
        proc = self.run_prep()
        self.assert_refused_without_mutation(
            proc, "marker 'system/identity' uid '01000' is not a canonical decimal; write 1000")
        self.assertEqual(tree_snapshot(self.root), before)

    def test_marker_with_wrong_mode_is_refused_without_mutation(self):
        self.first_run()
        self.put_marker()
        os.chmod(self.path("system/identity"), 0o644)
        before = tree_snapshot(self.root)
        proc = self.run_prep()
        self.assert_refused_without_mutation(
            proc, "has owner/mode '0 0 644', expected '0 0 600' (damaged marker)")
        self.assertEqual(tree_snapshot(self.root), before)

    def test_missing_dirname_is_refused_not_a_hang(self):
        sandbox = self.sandbox_without("dirname")
        before = tree_snapshot(self.root)
        proc = self.run_prep(env={"PATH": sandbox}, timeout=20)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("dirname failed while walking", proc.stderr)
        self.assertEqual(tree_snapshot(self.root), before)

    def test_control_dirname_guard_is_load_bearing(self):
        """Without the guards the walk spins forever on a missing dirname:
        the watchdog kills it (the pre-fix behaviour), the guarded script
        refuses — the test above."""
        mutant = self.mutant_hostprep(DIRNAME_GUARD, "")
        sandbox = self.sandbox_without("dirname")
        with self.assertRaises(subprocess.TimeoutExpired,
                               msg="the unguarded walk must hang on a missing dirname"):
            self.run_prep(env={"PATH": sandbox}, script=mutant, timeout=5)

    def test_control_marker_mode_predicate_is_load_bearing(self):
        self.first_run()
        self.put_marker()
        os.chmod(self.path("system/identity"), 0o644)
        before = tree_snapshot(self.root)
        baseline = self.run_prep()
        self.assertIn("damaged marker", baseline.stderr)
        self.assertEqual(tree_snapshot(self.root), before)
        mutant = self.mutant_hostprep('[ "$marker_stat" = "0 0 600" ] || die',
                                      '[ "$marker_stat" = "0 0 644" ] || die')
        proc = self.run_prep(script=mutant)
        self.assertNotIn("damaged marker", proc.stderr,
                         "with the predicate mutated the damaged marker is accepted")
        self.assertNotEqual(tree_snapshot(self.root), before,
                            "... and the run goes on to mutate the tree")

    def test_control_canonical_decimal_predicate_is_load_bearing(self):
        baseline = self.run_prep(uid="01000")
        self.assertIn("write 1000", baseline.stderr)
        mutant = self.mutant_hostprep("    0|[1-9]*) return 0 ;;", "    0|[0-9]*) return 0 ;;")
        proc = self.run_prep(uid="01000", script=mutant)
        self.assertNotIn("not a canonical decimal", proc.stderr,
                         "with the predicate weakened a leading zero is accepted")
        self.assertNotEqual(proc.returncode, 1,
                            "the weakened predicate no longer refuses --uid 01000")


class ShellSyntaxP3(ProbeMixin, unittest.TestCase):
    def test_bash_n(self):
        bash = shutil.which("bash")
        if not bash:
            self.not_proven("bash not found; shell syntax not checked")
        scripts = [HOSTPREP, PREFLIGHT] + [
            os.path.join(DOUBLE_DIR, name) for name in ("docker", "uname", "stat", "id")]
        for rel in scripts:
            with self.subTest(script=rel):
                proc = subprocess.run([bash, "-n", os.path.join(REPO_ROOT, rel)],
                                      capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, "%s: %s" % (rel, proc.stderr.strip()))

    def test_runtime_scripts_parse_under_sh(self):
        """/bin/sh -n on the entrypoint as the container receives it (the
        model text with `$$` read as `$`): the model, both generated variants,
        both services. Measured on the real images: an apostrophe inside a
        single-quoted program comment is a shell syntax error — compose and
        the textual pins accept that text, the shell does not."""
        sh = "/bin/sh"
        if not os.path.exists(sh):
            self.not_proven("/bin/sh not found; the runtime scripts were not parsed")
        for rel in (MODEL, GENERATED, GENERATED_PANEL):
            text = read(rel)
            for name in RUNTIME_SERVICES:
                with self.subTest(source=rel, service=name):
                    script = entrypoint_scalar(text, name)
                    self.assertIsNotNone(script, "%s entrypoint of %s" % (name, rel))
                    proc = subprocess.run([sh, "-n"], input=script.replace("$$", "$"),
                                          capture_output=True, text=True, timeout=60)
                    self.assertEqual(proc.returncode, 0,
                                     "%s: the %s runtime script does not parse under /bin/sh: %s"
                                     % (rel, name, proc.stderr.strip()[:300]))
        # Control of the probe — the defect this lint was added for.
        script = entrypoint_scalar(read(MODEL), "sftpgo").replace("$$", "$")
        self.assertEqual(subprocess.run([sh, "-n"], input=script, capture_output=True,
                                        text=True, timeout=60).returncode, 0)
        broken = script.replace("# A zero-length prefix covers the entire",
                                "# A zero-length prefix's cover of the entire", 1)
        self.assertNotEqual(broken, script)
        self.assertNotEqual(subprocess.run([sh, "-n"], input=broken, capture_output=True,
                                           text=True, timeout=60).returncode, 0,
                            "an apostrophe inside a single-quoted program must not parse")

    def test_python_sources_parse(self):
        # Under the running interpreter: proves the Python 3.9 syntax level
        # when the suite runs on 3.9.
        for rel in (RENDER, "tests/test_p3.py"):
            with self.subTest(source=rel):
                ast.parse(read(rel))


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=2,
                                     resultclass=DevboxTestResult)
    result = runner.run(suite)
    print("-" * 70)
    print("P3 suite: failures=%d errors=%d skipped=%d not_proven=%d "
          "mutation_controls_rejected=%d" %
          (len(result.failures), len(result.errors), len(result.skipped),
           len(result.not_proven), MUTATION_CONTROLS["rejected"]))
    shared = PreflightBehavior._shared
    print("P3 behavior: preflight_scenarios=%d preflight_runs=%d script_mutants=%d "
          "mutant_flips_confirmed=%d"
          % (len(shared["scenarios"]) if shared else 0, BEHAVIOR["runs"],
             BEHAVIOR["mutants"], BEHAVIOR["flips"]))
    for name in result.not_proven:
        print("NOT PROVEN: %s" % name)
    if result.failures or result.errors:
        return 1
    # Skips and missing tools are NOT PROVEN, never green.
    if result.not_proven or result.skipped:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
