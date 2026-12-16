#!/usr/bin/env python3
"""g9s-devbox P1 test suite (stdlib only).

Three kinds of checks, kept explicitly apart:

1. TEXTUAL PINS — string/regex assertions on the contract files. A textual
   pin proves the file carries the agreed contract wording, nothing more;
   it is NOT a runtime proof. Each checker is a pure function over file
   text so that mutation self-tests can prove the checkers are sensitive
   (a mutated file must be rejected).
2. MUTATION SELF-TESTS — in-memory negative/mutation tests: every textual
   checker must fail on a deliberately broken variant of the real file.
   The suite counts every executed (and rejecting) control and prints the
   count in its summary; attestations cite that number from the log, never
   a hand count.
3. BEHAVIORAL — `docker compose config` runs (valid / missing / empty /
   multiline env) and `bash -n` syntax checks. These need local tools; when
   a tool is absent the check reports NOT PROVEN (exit code 3), never a
   silent green.

Honesty contract: this suite never claims runtime properties (SSH login,
host-prep ownership, container start). Those are proven on the Linux node
by the manager's probe run; see docs/runbooks/p1-local-core.md.

Exit codes: 0 = all green; 1 = failures; 3 = at least one NOT PROVEN and
no failures.
"""

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEBIAN_DIGEST = ("debian:13-slim@sha256:"
                 "a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2")

PACKAGE_PINS = [
    "openssh-server=1:10.0p1-7+deb13u4",
    "openssh-client=1:10.0p1-7+deb13u4",
    "tini=0.19.0-3+b8",
    "git=1:2.47.3-0+deb13u1",
    "curl=8.14.1-2+deb13u7",
    "ca-certificates=20250419+deb13u1",
    "iproute2=6.15.0-1",
    "libstdc++6=14.2.0-19",
    # workspace baseline since v0.2.0 (measured on the same digest)
    "jq=1.7.1-6+deb13u4",
    "python3=3.13.5-1",
]

# The compose template is three services since P3 (siblings sftpgo/samba
# beside devbox). P1 pins the devbox block itself and the whole-file
# invariants; the sibling contracts are pinned by tests/test_p3.py.
SERVICES = ["devbox", "sftpgo", "samba"]

COMPOSE_KEYS = [
    "DEVBOX_HOST_PATH",
    "DEVBOX_UID",
    "DEVBOX_GID",
    "DEVBOX_AUTHORIZED_KEYS",
    "DEVBOX_SSH_BIND",
    "DEVBOX_SSH_PORT",
    "DEVBOX_CPU_LIMIT",
    "DEVBOX_MEMORY_LIMIT",
    "DEVBOX_PIDS_LIMIT",
    # P3 keys (consumers samba / sftpgo); declared in the same
    # x-g9s-config block, required by the same ${KEY:?} rule.
    "DEVBOX_SMB_BIND",
    "DEVBOX_WEBDAV_BIND",
    "DEVBOX_WEBDAV_PORT",
]

# The one secret-bearing key: its declared consumers must stay devbox-only
# (the panel appends env_file / file volumes per declared consumer).
SECRET_KEY = "DEVBOX_AUTHORIZED_KEYS"

# Keys of the panel variant only (P3 / Path A): declared in the same
# x-g9s-config block and substituted by deploy/compose.panel.yml, never by
# the local template (which builds its own tag). Absent from .env.example.
# The second authorized key is declared by the panel variant alone (14 keys
# there: 13 required + 1 optional).
PANEL_ONLY_KEYS = ["DEVBOX_IMAGE"]
# What the local template declares: the 12 keys above + DEVBOX_IMAGE.
LOCAL_KEY_COUNT = len(COMPOSE_KEYS) + len(PANEL_ONLY_KEYS)

# Keys that must never be declared with a consumer other than devbox.
DEVBOX_ONLY_KEYS = (SECRET_KEY, "DEVBOX_SSH_BIND", "DEVBOX_SSH_PORT",
                    "DEVBOX_CPU_LIMIT", "DEVBOX_MEMORY_LIMIT",
                    "DEVBOX_PIDS_LIMIT")

FAKE_KEYS = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeTestKeyOneForComposeProbe p1-macbook\n"
             "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeTestKeyTwoForComposeProbe p1-minipc")

# Fake values only. Every endpoint key gets a value distinct from the
# others, so a key used in the wrong place (e.g. SMB_BIND on the WebDAV
# port line) is distinguishable in the rendered config.
VALID_ENV = {
    "DEVBOX_HOST_PATH": "/var/lib/devbox",
    "DEVBOX_UID": "1000",
    "DEVBOX_GID": "1000",
    "DEVBOX_AUTHORIZED_KEYS": FAKE_KEYS,
    "DEVBOX_SSH_BIND": "10.0.0.100",
    "DEVBOX_SSH_PORT": "2222",
    "DEVBOX_CPU_LIMIT": "6.0",
    "DEVBOX_MEMORY_LIMIT": "6656m",
    "DEVBOX_PIDS_LIMIT": "1024",
    "DEVBOX_SMB_BIND": "10.0.0.101",
    "DEVBOX_WEBDAV_BIND": "10.0.0.102",
    "DEVBOX_WEBDAV_PORT": "18081",
}


def read(rel):
    with open(os.path.join(REPO_ROOT, rel), "r", encoding="utf-8") as fh:
        return fh.read()


def strip_comments(text):
    """Drop full-line comments so pins do not match comment prose."""
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


def scan_recursive_delete_flags(stripped, rules):
    """Token-level scan for forbidden recursive/delete mutation flags.

    rules: {command: (short_letters, long_flags)}. Every token standing
    AFTER the command name on the same line is checked: a short-flag
    cluster (-R, -Rh, -rf, split -r -f, flags positioned after arguments)
    carrying one of short_letters, or one of long_flags, is reported.
    Catches combined/split/positioned variants that plain substring pins
    miss. Textual only — behavior is proven by the Linux run.
    """
    problems = []
    for line in stripped.splitlines():
        tokens = line.split()
        for i, tok in enumerate(tokens):
            name = tok.lstrip("$({;|&").rstrip(";,").split("/")[-1].strip("\"'")
            if name not in rules:
                continue
            shorts, longs = rules[name]
            for t in tokens[i + 1:]:
                tt = t.strip("\"'").rstrip(";,")
                if tt.startswith("--"):
                    if tt.split("=", 1)[0] in longs:
                        problems.append("%s carries forbidden flag '%s'" % (name, tt))
                elif len(tt) > 1 and tt.startswith("-"):
                    if any(c in shorts for c in tt[1:]):
                        problems.append("%s carries forbidden short flag '%s'" % (name, tt))
    return problems


# ---------------------------------------------------------------------------
# Compose structure helpers. Minimal indentation-based readers for the
# subset of YAML this template uses; they read text only (no YAML library,
# stdlib only) and never guess: anything that does not fit the expected
# shape comes back as "unparsed" and is rejected by the caller.
# ---------------------------------------------------------------------------

def split_services(text):
    """Split a comment-stripped compose text into per-service blocks.

    Returns (names, blocks, stray): `names` in file order, `blocks` maps a
    name to its block text (header line excluded, blank lines dropped),
    `stray` holds every other indent-2 line inside the services section
    (a flow-style service, a list item, a stray key) — nothing may hide
    between the service blocks. An indent-0 line ends the section.
    """
    names, blocks, stray = [], {}, []
    head = re.search(r"(?m)^services:[ \t]*$", text)
    if not head:
        return names, blocks, stray
    current = None
    for line in text[head.end():].splitlines()[1:]:
        if not line.strip():
            continue
        body = line.lstrip(" ")
        if body.startswith("\t"):
            stray.append(line)
            continue
        indent = len(line) - len(body)
        if indent == 0:
            break
        if indent == 2:
            match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_-]*):", body)
            if match:
                current = match.group(1)
                names.append(current)
                blocks[current] = []
                continue
            stray.append(line)
        if current is not None:
            blocks[current].append(line)
    return names, dict((n, "\n".join(b)) for n, b in blocks.items()), stray


def list_items(block, key):
    """Items of the service-level list `key` (indent 4) as text chunks.

    An item starts with `- ` at indent 6; deeper-indented lines belong to
    the same item; a line at indent <= 4 ends the list. Returns None when
    the key is absent from the block.
    """
    items = None
    current = None
    for line in block.splitlines():
        body = line.lstrip(" ")
        if not body:
            continue
        indent = len(line) - len(body)
        if items is None:
            if indent == 4 and body == key + ":":
                items = []
            continue
        if indent <= 4:
            break
        if indent == 6 and body.startswith("- "):
            current = [body[2:]]
            items.append(current)
        elif current is not None:
            # Raw line: the indentation is the nesting information.
            current.append(line)
    if items is None:
        return None
    return ["\n".join(item) for item in items]


def parse_volume_item(item):
    """Parse one `volumes:` list item into a nested dict (long syntax).

    Only `key: value` lines are understood; a deeper line nests under the
    previous empty-valued key. A short-syntax item (`/host:/container`)
    has no key structure and yields a dict without `type` — the caller
    rejects it. Returns None when a line is not `key: value` at all.
    """
    root = {}
    stack = [(-1, root)]
    lines = item.split("\n")
    for offset, line in enumerate(lines):
        if offset == 0:
            rel, body = 0, line.strip()
        else:
            raw = line.lstrip(" ")
            rel, body = max(len(line) - len(raw) - 8, 0), raw.strip()
        key, sep, value = body.partition(":")
        if not sep or not key.strip():
            return None
        while stack[-1][0] >= rel:
            stack.pop()
        parent = stack[-1][1]
        if value.strip() == "":
            child = {}
            parent[key.strip()] = child
            stack.append((rel, child))
        else:
            parent[key.strip()] = value.strip()
    return root


def unquote(value):
    if isinstance(value, str) and len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def service_binds(block):
    """(parsed, raw-first-line) pairs for every item of a volumes list."""
    return [(parse_volume_item(item), item.split("\n")[0])
            for item in (list_items(block, "volumes") or [])]


def limit_literals(block):
    """cpus/memory/pids limit values of a service block (None when the
    deploy.resources.limits path or a limit line is missing)."""
    subtree = block
    for depth, key in enumerate(("deploy", "resources", "limits")):
        lines = subtree.splitlines()
        start = None
        for index, line in enumerate(lines):
            body = line.lstrip(" ")
            if body and len(line) - len(body) == 4 + 2 * depth and body == key + ":":
                start = index
                break
        if start is None:
            return {}
        subtree = "\n".join(lines[start + 1:])
    values = {}
    for key in ("cpus", "memory", "pids"):
        match = re.search(r"(?m)^\s+%s:[ \t]*(.*?)[ \t]*$" % key, subtree)
        values[key] = match.group(1) if match else None
    return values


# ---------------------------------------------------------------------------
# Textual checkers. Each returns a list of problems (empty list = pinned).
# ---------------------------------------------------------------------------

def check_dockerfile(text):
    problems = []
    stripped = strip_comments(text)
    if DEBIAN_DIGEST not in stripped:
        problems.append("base image is not the agreed pinned digest")
    for pin in PACKAGE_PINS:
        if pin not in stripped:
            problems.append("missing package pin: %s" % pin)
    if 'ENTRYPOINT ["/usr/bin/tini", "-g", "--"' not in stripped:
        problems.append("PID 1 is not tini -g via ENTRYPOINT")
    lowered = stripped.lower()
    for forbidden in ("vscode", "vs-code", "sftpgo", "samba", "supervisor",
                      "systemd", "code-server", "opencode"):
        if forbidden in lowered:
            problems.append("image must not contain %s (P1 is local core only)" % forbidden)
    if re.search(r"^USER\s", stripped, re.M):
        problems.append("image must keep running as root (bootstrap + sshd)")
    # P3V (Amendment A-7): the VPN control client of the dev user's terminal
    # is copied into the image root-owned and executable; the standard
    # library of the base layer is its only dependency (no pip, ever). The
    # build context must carry it — check_dockerignore reads that file.
    if "COPY image/vpn-client/g9s-vpn /usr/local/bin/g9s-vpn" not in stripped:
        problems.append("missing COPY of the VPN control client image/vpn-client/g9s-vpn")
    if not re.search(r"^RUN chmod 0755[^\n]*/usr/local/bin/g9s-vpn\b", stripped, re.M):
        problems.append("the VPN control client must be chmod 0755 by a RUN line naming it")
    if re.search(r"\b(pip3?|requirements)\b", stripped):
        problems.append("the image must not install Python packages (the VPN control client is standard library only)")
    return problems


CLIENT_PATHS = ("image/vpn-client/g9s-vpn", "image/vpn-client")


def check_dockerignore(text):
    """The build context must carry the VPN control client (P3V): no pattern
    of the allowlist-shaped .dockerignore may exclude it; a later `!` line
    re-includes it (last matching pattern wins, as in the build itself)."""
    problems = []
    excluded = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        negated = line.startswith("!")
        pattern = line[1:] if negated else line
        directory = pattern.rstrip("/") + "/"
        if any(path == pattern or path.startswith(directory) or fnmatch.fnmatch(path, pattern)
               for path in CLIENT_PATHS):
            excluded = not negated
    if excluded:
        problems.append(".dockerignore excludes the VPN control client image/vpn-client/g9s-vpn "
                        "(the COPY of the image would fail)")
    return problems


def check_compose(text):
    """Compose template invariants: the devbox block keeps every P1 pin;
    the whole-file rules hold for the three-service template (P3).

    Block-scoped on purpose: a fragment present in one service must not
    satisfy a pin that another service is expected to carry.
    """
    problems = []
    stripped = strip_comments(text)
    # Exactly the three services, nothing else at the services level
    # (flow-style services, list items and stray keys land in `stray`).
    names, blocks, stray = split_services(stripped)
    if sorted(names) != sorted(SERVICES) or len(names) != len(SERVICES):
        problems.append("compose must contain exactly the services %r, got %r"
                        % (SERVICES, names))
    for line in stray:
        problems.append("unexpected line at the services level: %r" % line.strip())
    # No named volumes in any form.
    if "type: volume" in stripped:
        problems.append("named volume (type: volume) present")
    if re.search(r"^volumes:", stripped, re.M):
        problems.append("top-level volumes section present (named volumes)")
    # No shared-namespace / opt-in constructs anywhere. (Start order is a
    # contract, not a forbidden construct: see the depends_on pins below.)
    for forbidden in ("profiles", "pid", "network_mode", "privileged"):
        if re.search(r"(?m)^\s*%s\s*:" % forbidden, stripped):
            problems.append("compose must not carry %r" % forbidden + ":")
    # --- start order (P3): the file services start only after devbox is
    # --- healthy — its entrypoint is the only reader of the identity marker —
    # --- and depend on nothing else; devbox depends on nobody.
    depends_on = "    depends_on:\n      devbox:\n        condition: service_healthy\n"
    for name in ("sftpgo", "samba"):
        if name in blocks and (blocks[name].count("    depends_on:") != 1
                               or depends_on not in blocks[name]):
            problems.append("%s must depend on devbox being healthy and on nothing "
                            "else (depends_on)" % name)
    if "devbox" in blocks and re.search(r"(?m)^    depends_on\s*:", blocks["devbox"]):
        problems.append("devbox must not depend on any service")
    # Every volumes item in every service is a long-syntax bind with
    # create_host_path: false (short syntax and other volume types are
    # rejected by shape, not by spelling).
    for name in names:
        for parsed, raw in service_binds(blocks[name]):
            nested = parsed.get("bind") if isinstance(parsed, dict) else None
            if not isinstance(parsed, dict) or parsed.get("type") != "bind":
                problems.append("%s: volume item is not a long-syntax bind: %r" % (name, raw))
            elif not isinstance(nested, dict) or nested.get("create_host_path") != "false":
                problems.append("%s: bind to %r lacks create_host_path: false"
                                % (name, parsed.get("target")))
    # --- the devbox block: every P1 pin, scoped to the block ---------------
    devbox = blocks.get("devbox", "")
    binds = service_binds(devbox)
    if len(binds) != 1:
        problems.append("devbox: expected exactly one bind mount, got %d" % len(binds))
    else:
        parsed = binds[0][0]
        if isinstance(parsed, dict):
            if unquote(parsed.get("source")) != "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}":
                problems.append("devbox bind source is not the whole host root ${DEVBOX_HOST_PATH:?}")
            if parsed.get("target") != "/var/lib/devbox":
                problems.append("devbox bind target is not /var/lib/devbox")
            if "read_only" in parsed:
                problems.append("devbox state bind must stay writable (no read_only)")
    port_items = list_items(devbox, "ports")
    port_lines = [p for p in (port_items or [])
                  if re.fullmatch(r'"\$\{DEVBOX_SSH_BIND:\?[^}]*\}:\$\{DEVBOX_SSH_PORT:\?[^}]*\}:22"', p)]
    if port_items is None or len(port_items) != 1 or len(port_lines) != 1:
        problems.append("devbox: expected exactly one port line "
                        "${DEVBOX_SSH_BIND:?}:${DEVBOX_SSH_PORT:?}:22, got %r" % port_items)
    # Exploitation contract of the devbox service (P1 values).
    for frag in ("healthcheck:", "interval: 30s", "timeout: 5s", "retries: 3",
                 "start_period: 15s", "restart: unless-stopped",
                 "stop_grace_period: 30s", "driver: json-file",
                 'max-size: "10m"', 'max-file: "3"'):
        if frag not in devbox:
            problems.append("devbox missing exploitation fragment: %s" % frag)
    # Runtime env mapping must not shadow panel env_file names; limits
    # come from the declared keys.
    for mapping in (
        'DEVBOX_RUNTIME_UID: "${DEVBOX_UID:?DEVBOX_UID is not set}"',
        'DEVBOX_RUNTIME_GID: "${DEVBOX_GID:?DEVBOX_GID is not set}"',
        'DEVBOX_RUNTIME_AUTHORIZED_KEYS: "${DEVBOX_AUTHORIZED_KEYS:?DEVBOX_AUTHORIZED_KEYS is not set}"',
        'cpus: ${DEVBOX_CPU_LIMIT:?DEVBOX_CPU_LIMIT is not set}',
        'memory: ${DEVBOX_MEMORY_LIMIT:?DEVBOX_MEMORY_LIMIT is not set}',
        'pids: ${DEVBOX_PIDS_LIMIT:?DEVBOX_PIDS_LIMIT is not set}',
    ):
        if mapping not in devbox:
            problems.append("devbox missing mapping: %s" % mapping)
    # --- common exploitation contract: carried by EVERY service ------------
    for name in names:
        block = blocks[name]
        for frag in ("healthcheck:", "interval: 30s", "retries: 3",
                     "restart: unless-stopped", "stop_grace_period: 30s",
                     "driver: json-file", 'max-size: "10m"', 'max-file: "3"'):
            if frag not in block:
                problems.append("%s missing exploitation fragment: %s" % (name, frag))
        if "test:" not in block:
            problems.append("%s healthcheck carries no test" % name)
        limits = limit_literals(block)
        if not limits:
            problems.append("%s has no deploy.resources.limits block" % name)
        for key, value in sorted(limits.items()):
            if not value:
                problems.append("%s has no explicit %s limit" % (name, key))
            elif name != "devbox" and "${" in value:
                # devbox limits come from the declared keys (pinned above);
                # the siblings carry literal values.
                problems.append("%s %s limit is a substitution, not a literal" % (name, key))
    # --- x-g9s-config: declared keys, consumers, substitutions --------------
    block = re.search(r"(?ms)^x-g9s-config:\n(.*?)(?=^\S)", stripped)
    if not block:
        problems.append("x-g9s-config block not found before services:")
        return problems
    entry_re = re.compile(r"^    ([A-Z][A-Z0-9_]*): \{consumers: \[([^\]]*)\]"
                          r"(?:, visibility: ([a-z]+))?\}$")
    declared = {}
    in_files = False
    for line in block.group(1).splitlines():
        if not line.strip():
            continue
        if line == "  envs:":
            continue
        if line == "  files:":
            # Delivered files (P3 / Path A): their table is pinned by
            # tests/test_p3.py; this checker reads the env keys.
            in_files = True
            continue
        if in_files:
            continue
        match = entry_re.match(line)
        if not match:
            problems.append("malformed x-g9s-config entry: %r" % line.strip())
            continue
        consumers = [c.strip() for c in match.group(2).split(",") if c.strip()]
        declared[match.group(1)] = (consumers, match.group(3))
    if sorted(declared) != sorted(COMPOSE_KEYS + PANEL_ONLY_KEYS):
        problems.append("x-g9s-config keys != expected set: %r" % sorted(declared))
    # The local template declares exactly 13 keys, all required: the whole
    # authorized list is the multi-line .env value of DEVBOX_AUTHORIZED_KEYS.
    # The one optional key (the second authorized key) and the default-empty
    # form ${KEY:-} belong to the panel variant only.
    if len(declared) != LOCAL_KEY_COUNT:
        problems.append("x-g9s-config must declare exactly %d keys in the local template, "
                        "found %d" % (LOCAL_KEY_COUNT, len(declared)))
    if "DEVBOX_AUTHORIZED_KEYS_2" in stripped:
        problems.append("the local template must not carry the panel-only second authorized "
                        "key DEVBOX_AUTHORIZED_KEYS_2 (the .env value of DEVBOX_AUTHORIZED_KEYS "
                        "holds the list one key per line)")
    if re.search(r"\$\{[A-Z][A-Z0-9_]*:-\}", stripped):
        problems.append("the local template must not use the default-empty form ${KEY:-}: "
                        "its %d keys are all required (the one optional key belongs to "
                        "the panel variant)" % LOCAL_KEY_COUNT)
    # Every ${...} must be the required ${KEY:?...} form (no bare $VAR, no
    # ${KEY} / ${KEY:-default}: those start silently on an empty value).
    for match in re.finditer(r"\$\{([A-Z][A-Z0-9_]*)((?::[^}]*)?)\}", stripped):
        var, modifier = match.group(1), match.group(2)
        if not modifier.startswith(":?"):
            problems.append("substitution ${%s...} must use the required ${KEY:?...} form" % var)
        if var not in COMPOSE_KEYS + PANEL_ONLY_KEYS:
            problems.append("substitution ${%s:?} is not a declared x-g9s-config key" % var)
    # `$$` is the escaped literal dollar of the entrypoint scripts: only an
    # odd run of dollars before a name is a bare variable.
    for match in re.finditer(r"\$+(?=[A-Za-z_])", stripped):
        if len(match.group(0)) % 2 == 1:
            problems.append("bare $VAR substitution bypasses the ${KEY:?...} rule: %r"
                            % stripped[match.start():match.start() + 40].split("\n")[0])
    substituted = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*):", stripped))
    by_service = dict((n, set(re.findall(r"\$\{([A-Z][A-Z0-9_]*):", blocks[n])))
                      for n in names)
    for key in COMPOSE_KEYS:
        if key not in substituted:
            problems.append("declared key %s has no ${KEY:?} substitution" % key)
    # A declared consumer must be exactly a service that substitutes the
    # key: consumers are what the panel appends env_file / file volumes to.
    for key, (consumers, visibility) in sorted(declared.items()):
        actual = sorted(n for n in names if key in by_service.get(n, set()))
        if not consumers:
            problems.append("declared key %s has no consumer" % key)
        elif key in PANEL_ONLY_KEYS:
            # Substituted by the panel variant only: the local template
            # builds its own tag and names none of these keys.
            if actual:
                problems.append("panel-only key %s must not be substituted by the "
                                "local template, found %r" % (key, actual))
        elif sorted(consumers) != actual:
            problems.append("x-g9s-config consumers of %s %r != services that "
                            "substitute it %r" % (key, sorted(consumers), actual))
        if visibility == "invisible" and consumers != ["devbox"]:
            problems.append("invisible key %s must stay devbox-only, got consumers %r"
                            % (key, consumers))
    if SECRET_KEY in declared and declared[SECRET_KEY][1] != "invisible":
        problems.append("%s must stay declared visibility: invisible" % SECRET_KEY)
    for key in DEVBOX_ONLY_KEYS:
        if key in declared and sorted(declared[key][0]) != ["devbox"]:
            problems.append("P1 key %s must stay consumed by devbox only, got %r"
                            % (key, declared[key][0]))
    return problems


def check_sshd(text):
    problems = []
    stripped = strip_comments(text)
    for exact in (
        "PermitRootLogin no",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "AuthenticationMethods publickey",
        "AllowUsers dev",
        "AuthorizedKeysFile /etc/ssh/devbox/authorized_keys",
        "HostKey /var/lib/devbox/system/ssh/ssh_host_ed25519_key",
        "Subsystem sftp internal-sftp",
        "AllowTcpForwarding yes",
        "UsePAM no",
        "StrictModes yes",
    ):
        if exact not in stripped:
            problems.append("sshd_config missing: %s" % exact)
    if stripped.count("HostKey ") != 1:
        problems.append("exactly one HostKey line expected (seed-only ed25519)")
    if stripped.count("AuthorizedKeysFile") != 1:
        problems.append("exactly one AuthorizedKeysFile line expected (central-only)")
    if "AuthorizedKeysCommand" in stripped:
        problems.append("AuthorizedKeysCommand must stay unset (no second channel)")
    if re.search(r"AuthorizedKeysFile[^\n]*%[hu]", stripped):
        problems.append("AuthorizedKeysFile must be a single absolute path, no %h/%u patterns")
    return problems


def check_entrypoint(text):
    problems = []
    stripped = strip_comments(text)
    for frag in (
        "ssh-keygen -lf",
        "sshd -t || die",
        "exec /usr/sbin/sshd -D -e",
        "printf 'schema=%s\\nuid=%s\\ngid=%s\\n'",
        'test -w "$HOME_DIR"',
        'test -w "$WORKSPACES_DIR"',
        'denial_check read      -r "$SYSTEM_DIR"',
        'denial_check traverse  -x "$SYSTEM_DIR"',
        'denial_check read      -r "$SERVICES_DIR"',
        'denial_check traverse  -x "$SERVICES_DIR"',
        "refusing to treat as denied",
        "useradd -M",
        '*[!0-9]*',
    ):
        if frag not in stripped:
            problems.append("entrypoint missing: %r" % frag)
    if stripped.count("-t ed25519") != 1:
        problems.append("exactly one host-key seeding (ed25519, first boot only) expected")
    for wrong in ("-t rsa", "-t ecdsa"):
        if wrong in stripped:
            problems.append("entrypoint must not contain %r" % wrong)
    # Root trust boundary: checked exactly once, BEFORE the known/empty
    # branching (unconditional — known recreate included).
    root_boundary = 'check_mode_owner "$STATE_ROOT" 0 0 755'
    boundary = stripped.find(root_boundary)
    branch = stripped.find('if [ -e "$IDENTITY" ]')
    if stripped.count(root_boundary) != 1:
        problems.append("root trust boundary check must appear exactly once, got %d"
                        % stripped.count(root_boundary))
    if branch == -1 or boundary == -1 or boundary > branch:
        problems.append("root trust boundary must be checked BEFORE the known/empty "
                        "branching (unconditional, incl. recreate)")
    # Top-level unknown-state scan (fix-round 3): exactly once, AFTER the
    # root trust boundary and BEFORE the known/empty branching — the scan
    # is unconditional, so a known state with an extra top-level entry
    # refuses too (host-prep parity; nested emptiness stays no-marker-only).
    top_call = 'top_mark=$(find "$STATE_ROOT"'
    top_scan = stripped.find("-printf 'unexpected-entry\\n' -quit")
    if stripped.count(top_call) != 1:
        problems.append("top-level unknown-state scan must appear exactly once, got %d"
                        % stripped.count(top_call))
    if top_scan == -1 or not boundary < top_scan < branch:
        problems.append("top-level unknown-state scan must run after the root "
                        "owner/mode check and BEFORE the known/empty branching")
    # Recursive/delete mutations: -R / combined / split / positioned short
    # flags and --recursive are all rejected (rm -f of own mktemp temp is
    # the only allowed rm form).
    problems.extend(scan_recursive_delete_flags(stripped, {
        "chown": ("R", {"--recursive"}),
        "chmod": ("R", {"--recursive"}),
        "rm": ("r", {"--recursive"}),
    }))
    if "mktemp" not in stripped or "mv -f" not in stripped:
        problems.append("atomic writes (mktemp + mv -f) expected for marker/authorized_keys")
    # Ephemeral central list (auth-path fix): /etc/ssh/devbox on the
    # container layer, root:root 0755/0644, fail-closed non-recursive
    # parent handling, symlink guards, atomic replace-on-write, the
    # read-as-dev start gate and the dev write denial must all stay.
    for frag in (
        "AUTH_DIR=/etc/ssh/devbox",
        "AUTHORIZED_KEYS=$AUTH_DIR/authorized_keys",
        '[ ! -L "$AUTH_DIR" ] || die',
        '[ -d "$AUTH_DIR" ] || die "$AUTH_DIR exists but is not a directory"',
        "[ -d /etc/ssh ] || die",
        'mkdir "$AUTH_DIR" || die',
        'check_mode_owner "$AUTH_DIR" 0 0 755',
        'write_atomic "$AUTHORIZED_KEYS" 644',
        'check_mode_owner "$AUTHORIZED_KEYS" 0 0 644',
        '[ ! -L "$AUTHORIZED_KEYS" ] || die',
        'runuser -u "$DEV_USER" -- test -r "$AUTHORIZED_KEYS"',
        'denial_check write     -w "$AUTH_DIR"',
    ):
        if frag not in stripped:
            problems.append("entrypoint missing central-keys contract: %r" % frag)
    # Guarded /run/sshd create (auth-path fix 2): fail-closed idempotent
    # form — existence-or-symlink probe, symlink refusal, type check,
    # die-guarded mkdir only in the absent branch, and the unconditional
    # root:root 0755 owner/mode check. The unguarded one-line mkdir of the
    # restart regression (dies on EEXIST when the same container restarts)
    # must not come back.
    for frag in (
        '[ -e "/run/sshd" ] || [ -L "/run/sshd" ]',
        '[ ! -L "/run/sshd" ] || die',
        '[ -d "/run/sshd" ] || die "/run/sshd exists but is not a directory"',
        'mkdir /run/sshd || die',
        'chown 0:0 "/run/sshd"',
        'chmod 0755 "/run/sshd"',
        'check_mode_owner "/run/sshd" 0 0 755',
    ):
        if frag not in stripped:
            problems.append("entrypoint missing guarded /run/sshd create: %r" % frag)
    # The old persistent central path is out of the current contract, and
    # directory creation must stay non-recursive.
    if "$SYSTEM_DIR/authorized_keys" in stripped or "/var/lib/devbox/system/authorized_keys" in stripped:
        problems.append("persistent system/authorized_keys must not be referenced "
                        "(ephemeral /etc/ssh/devbox is the contract)")
    if re.search(r"mkdir\s+-p", stripped):
        problems.append("mkdir must stay non-recursive (no -p)")
    # Fail-closed tree inspection (fix-round 2): find availability gate,
    # fixed-marker probes (never entry names), explicit rc capture + FATAL
    # assertion, and find-side allowed-name exclusion.
    for frag in (
        "command -v find",
        "! -name home ! -name workspaces ! -name system",
        "! -name services ! -name lost+found",
        "-printf 'unexpected-entry\\n' -quit",
        "-printf 'nested-content\\n' -quit",
        "|| top_rc=$?",
        "|| nested_rc=$?",
        '[ "$top_rc" -eq 0 ] || die',
        '[ "$nested_rc" -eq 0 ] || die',
    ):
        if frag not in stripped:
            problems.append("entrypoint missing fail-closed find form: %r" % frag)
    # Known-state root types: symlink first, then -d, then owner/mode (a
    # symlink or a regular file with the right stat bits must not pass).
    for frag in (
        '[ ! -L "$SYSTEM_DIR" ] || die',
        '[ ! -L "$SSH_DIR" ] || die',
        '[ ! -L "$SERVICES_DIR" ] || die',
        '[ ! -L "$HOME_DIR" ] || die',
        '[ ! -L "$WORKSPACES_DIR" ] || die',
        '[ -d "$SYSTEM_DIR" ] || die',
        '[ -d "$SSH_DIR" ] || die',
        '[ -d "$SERVICES_DIR" ] || die',
        '[ -d "$HOME_DIR" ] || die',
        '[ -d "$WORKSPACES_DIR" ] || die',
    ):
        if frag not in stripped:
            problems.append("entrypoint missing known-state directory-type check: %r" % frag)
    # Symlink parity for the identity marker and the empty-branch loop
    # (fix-round 3): [ -e ]/[ -f ]/[ -d ]/stat follow symlinks, so the
    # guards must reject the link before the type/owner/mode checks.
    for frag in (
        '[ ! -L "$IDENTITY" ] || die',
        '[ ! -L "$dir" ] || die',
    ):
        if frag not in stripped:
            problems.append("entrypoint missing symlink guard: %r" % frag)
    # The nested-emptiness verification must run BEFORE the host-key
    # seeding: a refused first boot performs zero mutations.
    emptiness = stripped.find("-printf 'nested-content\\n' -quit")
    seeding = stripped.find("-t ed25519")
    if emptiness == -1 or seeding == -1 or emptiness > seeding:
        problems.append("nested-emptiness check (empty first boot) must precede "
                        "host-key seeding")
    # P3V (Amendment A-7): the VPN client configuration /etc/g9s-devbox/vpn.conf
    # is materialized INSIDE the route barrier function, after its passed
    # line — standalone (barrier off) writes nothing, and the call block
    # stays exactly `route_barrier` followed by `sshd -t` (the P3V suite
    # pins the byte identity of the file without the barrier blocks).
    function = re.search(r"(?ms)^route_barrier\(\) \{\n(.*?)^\}$", text)
    body = function.group(1) if function else ""
    for frag in (
        "local router=${DEVBOX_RUNTIME_ROUTER_IP-}",
        "conf_dir=/etc/g9s-devbox",
        'case "$octet" in \'\'|*[!0-9]*|0?*) die',
        '[ "$octet" -le 255 ]',
        '[ ! -L "$conf_dir" ] || die',
        '[ -d "$conf_dir" ] || die "$conf_dir exists but is not a directory"',
        'mkdir "$conf_dir" || die',
        'chown 0:0 "$conf_dir"',
        'chmod 0755 "$conf_dir"',
        'check_mode_owner "$conf_dir" 0 0 755',
        'printf \'G9S_VPN_ROUTER_IP=%s\\nG9S_VPN_CTL_PORT=%s\\n\' "$router" 9900 | write_atomic "$conf_dir/vpn.conf" 644',
        '[ ! -L "$conf_dir/vpn.conf" ] || die',
        'check_mode_owner "$conf_dir/vpn.conf" 0 0 644',
        "recovery='recovery: route-init is a permanent service and rejoins by itself; "
        "if this repeats, switch the project to the template without VPN and deploy",
    ):
        if frag not in body:
            problems.append("route barrier missing the VPN client configuration contract: %r" % frag)
    passed = body.find('log "route barrier: passed')
    materialized = body.find("local router=${DEVBOX_RUNTIME_ROUTER_IP-}")
    if passed == -1 or materialized == -1 or passed > materialized:
        problems.append("the VPN client configuration must be materialized after the barrier passed line, "
                        "inside the route_barrier function")
    off = stripped.find('log "route barrier: off"')
    first_write = stripped.find("conf_dir=/etc/g9s-devbox")
    if off == -1 or first_write == -1 or off > first_write \
            or 'log "route barrier: off"\n    return 0' not in stripped:
        problems.append("the barrier-off branch must return before anything of the VPN client configuration")
    if not re.search(r"(?m)^route_barrier\nsshd -t \|\| die", stripped):
        problems.append("the route barrier call must be immediately followed by sshd -t (nothing in between)")
    if "paired recreate" in stripped.lower() or "paired-recreate" in stripped:
        problems.append("the barrier recovery text must not point to the paired procedure any more")
    if "docker logs" in text:
        problems.append("the barrier recovery text must not send the panel operator to docker logs")
    return problems


def check_hostprep(text):
    problems = []
    stripped = strip_comments(text)
    for frag in (
        '[ "$(id -u)" -eq 0 ] || die',
        '[ "$(uname -s)" = "Linux" ] || die',
        '*[!0-9]*',
        "-L",
        "unknown non-empty state",
        'MARKER=$ROOT/system/identity',
        '[ ! -L "$MARKER" ]',
        # The marker owner/mode PREDICATE itself (fix round 3): the control
        # below mutates this comparison, not the diagnostic text — a message
        # that still says "expected '0 0 600'" while the predicate accepts
        # 0644 is exactly the hole. Behaviour: tests/test_p3.py
        # HostPrepBehavior (wrong-mode marker, Linux/root).
        '[ "$marker_stat" = "0 0 600" ] || die',
        "nested content, dotfiles included",
        'ensure_dir "$ROOT"',
        'ensure_dir "$ROOT/home"',
        'ensure_dir "$ROOT/workspaces"',
        'ensure_dir "$ROOT/system"',
        'ensure_dir "$ROOT/services"',
        "stat -c '%u %g %a'",
    ):
        if frag not in stripped:
            problems.append("host-prep missing: %r" % frag)
    # Fail-closed tree inspection (fix-round 2): find availability gate,
    # fixed-marker probes (never entry names), explicit rc capture + FATAL
    # assertion, and find-side allowed-name exclusion.
    for frag in (
        "command -v find",
        "! -name home ! -name workspaces ! -name system",
        "! -name services ! -name lost+found",
        "-printf 'unexpected-entry\\n' -quit",
        "-printf 'nested-content\\n' -quit",
        "|| top_rc=$?",
        "|| nested_rc=$?",
        '[ "$top_rc" -eq 0 ] || die',
        '[ "$nested_rc" -eq 0 ] || die',
    ):
        if frag not in stripped:
            problems.append("host-prep missing fail-closed find form: %r" % frag)
    # With no marker, both tree-state scans must run BEFORE the first
    # mutation (ensure_dir): a refused run performs zero mutations.
    first_mutation = stripped.find('ensure_dir "$ROOT"')
    for probe in ("-printf 'unexpected-entry\\n' -quit",
                  "-printf 'nested-content\\n' -quit"):
        pos = stripped.find(probe)
        if pos == -1 or first_mutation == -1 or pos > first_mutation:
            problems.append("tree-state scan (%r) must precede the first "
                            "ensure_dir mutation" % probe)
    # Recursive/delete mutations: -R / combined / split / positioned short
    # flags and --recursive are all rejected; host-prep additionally runs
    # no rm at all (it never deletes anything).
    problems.extend(scan_recursive_delete_flags(stripped, {
        "chown": ("R", {"--recursive"}),
        "chmod": ("R", {"--recursive"}),
        "rm": ("rf", {"--recursive"}),
    }))
    if re.search(r"(^|[\s;|&])rm\s", stripped):
        problems.append("host-prep must not run rm at all (no deletes)")
    for line in stripped.splitlines():
        if "identity" in line and re.search(r">|touch|mktemp|cp ", line):
            problems.append("host-prep must only READ the marker, offending line: %s" % line.strip())
    return problems


def check_healthcheck(text):
    problems = []
    stripped = strip_comments(text)
    for frag in (
        "/usr/sbin/sshd -t || fail",
        "sport = :22",
        "identity",
        "ssh_host_ed25519_key",
        "AUTH_DIR=/etc/ssh/devbox",
        "AUTHORIZED_KEYS=$AUTH_DIR/authorized_keys",
        '[ -s "$AUTHORIZED_KEYS" ] || fail',
        'runuser -u "$DEV_USER" -- test -r "$AUTHORIZED_KEYS"',
    ):
        if frag not in stripped:
            problems.append("healthcheck missing: %r" % frag)
    if "/var/lib/devbox/system/authorized_keys" in stripped or "$SYSTEM_DIR/authorized_keys" in stripped:
        problems.append("healthcheck must check the ephemeral /etc/ssh/devbox list, "
                        "not the old persistent path")
    if "VS Code" in stripped:
        problems.append("healthcheck body mentions VS Code (must not claim UI readiness)")
    return problems


def check_probe(text):
    problems = []
    stripped = strip_comments(text)
    for frag in (
        "--target", "--port", "--identity", "--user",
        "--expect-denied",
        "--selftest-auth-methods",
        "TARGET= PORT=22 IDENTITY=",
        "expect_deny",
        "root@$TARGET",
        "PubkeyAuthentication=no",
        "judge_auth_methods",
        # Only the full OpenSSH debug format is evidence (fix-round 2):
        # anchored, methods charset-restricted, no prefixes/banners.
        "^debug[0-9]+: Authentications that can continue: [a-z0-9,-]+$",
        # The shared rc+text classifier: live probe and selftest must use
        # the same code path, and rc=0 (login succeeded) must be a FAIL.
        "classify_auth_probe",
        '[ "$rc" -eq 0 ]',
        'classify_auth_probe "$password_rc" "$password_out"',
        'classify_auth_probe "$selftest_rc" "$selftest_text"',
        "*,keyboard-interactive,*) bad=1",
        "Permission denied (publickey)",
        "password_out=$(ssh -vv",
        "cmp -s",
        "/var/run/docker.sock",
        "cat /proc/mounts",
        "mp=${mline#* }",
        "/home|/home/*|/Users|/Users/*",
        "put",
        "rename",
        "get",
    ):
        if frag not in stripped:
            problems.append("client probe missing: %r" % frag)
    if re.search(r"10\.0\.0\.|192\.168\.|127\.0\.0\.1", stripped):
        problems.append("client probe must not hardcode personal addresses")
    return problems


def check_env_example(text):
    problems = []
    for key in COMPOSE_KEYS:
        if not re.search(r"^%s=" % key, text, re.M):
            problems.append(".env.example missing key: %s" % key)
    if "DEVBOX_AUTHORIZED_KEYS='ssh-ed25519" not in text:
        problems.append(".env.example must show the single-quoted multiline keys form")
    return problems


def check_gitignore(text):
    problems = []
    if not re.search(r"^\.env$", text, re.M):
        problems.append(".gitignore must ignore .env")
    if not re.search(r"^\.env\.\*$", text, re.M):
        problems.append(".gitignore must ignore .env.* variants")
    if not re.search(r"^!\.env\.example$", text, re.M):
        problems.append(".gitignore must NOT ignore .env.example (negation missing)")
    if text.find("!.env.example") < text.find(".env.*"):
        problems.append("!.env.example must come AFTER .env.* to re-include the template")
    if not re.search(r"^secrets/$", text, re.M):
        problems.append(".gitignore must ignore secrets/ directories")
    return problems


CHECKERS = {
    "image/Dockerfile": check_dockerfile,
    "deploy/compose.yml": check_compose,
    "image/sshd_config": check_sshd,
    "image/entrypoint.sh": check_entrypoint,
    ".dockerignore": check_dockerignore,
    "scripts/host-prep.sh": check_hostprep,
    "image/healthcheck.sh": check_healthcheck,
    "scripts/p1-client-probe.sh": check_probe,
    ".env.example": check_env_example,
    ".gitignore": check_gitignore,
}


class NotProvenError(Exception):
    """Raised when a check cannot run (missing tool), NOT when it fails."""


class ProbeMixin(object):
    def not_proven(self, reason):
        raise NotProvenError(reason)


# ---------------------------------------------------------------------------
# 1. Textual pins.
# ---------------------------------------------------------------------------

class TextualPins(ProbeMixin, unittest.TestCase):
    """TEXTUAL PINS: contract wording present in files. Not runtime proofs."""

    def test_all_textual_pins(self):
        for rel, checker in sorted(CHECKERS.items()):
            with self.subTest(file=rel):
                problems = checker(read(rel))
                self.assertEqual(problems, [], "%s: %r" % (rel, problems))


# ---------------------------------------------------------------------------
# 2. Mutation self-tests: every checker must reject a broken variant.
# ---------------------------------------------------------------------------

# Counts mutation controls that actually executed AND rejected (an
# assertNotEqual failure propagates before the increment). The suite
# summary prints this number; attestations cite it from the log.
MUTATION_CONTROLS = {"rejected": 0}


class MutationSelfTests(ProbeMixin, unittest.TestCase):
    """In-memory negative controls for the textual checkers (a checker that
    passes on mutated text pins nothing)."""

    def assert_rejected(self, rel, mutated, expect=None):
        problems = CHECKERS[rel](mutated)
        self.assertNotEqual(problems, [], "mutation of %s was NOT rejected" % rel)
        if expect is not None:
            # The control must be rejected BY THE PIN IT TARGETS, not as a
            # side effect of another problem.
            self.assertTrue(any(expect in p for p in problems),
                            "mutation of %s was not rejected by the targeted pin %r: %r"
                            % (rel, expect, problems))
        MUTATION_CONTROLS["rejected"] += 1

    def test_compose_mutations(self):
        base = read("deploy/compose.yml")
        r = self.assert_rejected
        # The P1 controls of the single-service template, kept verbatim.
        r("deploy/compose.yml",
          base.replace("create_host_path: false", "create_host_path: true"),
          expect="lacks create_host_path: false")
        r("deploy/compose.yml", base + "\nvolumes:\n  scratch:\n",
          expect="top-level volumes section")
        r("deploy/compose.yml",
          base.replace('restart: unless-stopped', 'restart: always'),
          expect="missing exploitation fragment: restart: unless-stopped")
        r("deploy/compose.yml",
          base.replace('cpus: ${DEVBOX_CPU_LIMIT:?DEVBOX_CPU_LIMIT is not set}', 'cpus: 6.0'),
          expect="devbox missing mapping")
        r("deploy/compose.yml",
          base.replace("image: g9s-devbox:p2-local", "image: ${DEVBOX_NOT_DECLARED:?x}"),
          expect="not a declared x-g9s-config key")
        r("deploy/compose.yml",
          base.replace('    DEVBOX_PIDS_LIMIT: {consumers: [devbox]}\n', ''),
          expect="x-g9s-config keys != expected set")

    def test_compose_three_service_template_mutations(self):
        """P3 adaptation: the template is three services; the new pins
        (service set, per-service binds/ports/exploitation, consumers)
        must each reject a targeted mutation."""
        base = read("deploy/compose.yml")
        r = self.assert_rejected
        C = "deploy/compose.yml"
        # --- exactly three services, nothing else at the services level ---
        r(C, base + "\n  extra:\n    image: busybox\n", expect="exactly the services")
        r(C, base + "\n  extra: {image: busybox}\n", expect="unexpected line at the services level")
        r(C, base[:base.index("\n  samba:\n")] + "\n", expect="got ['devbox', 'sftpgo']")
        r(C, base[:base.index("\n  sftpgo:\n")] + "\n" + base[base.index("\n  samba:\n"):],
          expect="got ['devbox', 'samba']")
        # --- devbox block: one bind of the whole root, one SSH port -------
        r(C, base.replace("    environment:\n      # Mapped here",
                          "      - type: bind\n        source: /var/run/docker.sock\n"
                          "        target: /var/run/docker.sock\n        bind:\n"
                          "          create_host_path: false\n    environment:\n      # Mapped here", 1),
          expect="devbox: expected exactly one bind mount, got 2")
        r(C, base.replace('        target: /var/lib/devbox\n        bind:',
                          '        target: /var/lib/devbox\n        read_only: true\n        bind:', 1),
          expect="must stay writable")
        r(C, base.replace(':22"\n    volumes:',
                          ':22"\n      - "${DEVBOX_SSH_BIND:?DEVBOX_SSH_BIND is not set}:2223:22"\n    volumes:', 1),
          expect="devbox: expected exactly one port line")
        r(C, base.replace("      timeout: 5s\n", "      timeout: 50s\n", 1),
          expect="devbox missing exploitation fragment: timeout: 5s")
        # --- every bind in every service: long syntax + create_host_path --
        r(C, base.replace("        target: /var/lib/sftpgo\n        bind:\n"
                          "          create_host_path: false\n",
                          "        target: /var/lib/sftpgo\n", 1),
          expect="sftpgo: bind to '/var/lib/sftpgo' lacks create_host_path: false")
        r(C, base.replace('      - type: bind\n        source: "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}/home"\n'
                          '        target: /export/home\n        bind:\n          create_host_path: false\n',
                          '      - "${DEVBOX_HOST_PATH:?DEVBOX_HOST_PATH is not set}/home:/export/home"\n', 1),
          expect="volume item is not a long-syntax bind")
        # --- no shared namespace / ordering / opt-in constructs -----------
        anchor = "      start_period: 30s\n    restart: unless-stopped"
        for key, line in (("profiles", '    profiles: ["file"]\n'),
                          ("pid", '    pid: "service:devbox"\n'),
                          ("network_mode", '    network_mode: "service:devbox"\n'),
                          ("privileged", "    privileged: true\n")):
            r(C, base.replace(anchor, "      start_period: 30s\n" + line + "    restart: unless-stopped", 1),
              expect="must not carry %r" % key + ":")
        # --- start order: a writer waits for a HEALTHY devbox, nobody else ---
        healthy = "must depend on devbox being healthy and on nothing else"
        r(C, base.replace(anchor, "      start_period: 30s\n    depends_on: [devbox]\n"
                                  "    restart: unless-stopped", 1),
          expect="sftpgo " + healthy)
        r(C, base.replace("    depends_on:\n      devbox:\n        condition: service_healthy\n", "", 1),
          expect="sftpgo " + healthy)
        r(C, base.replace("        condition: service_healthy\n",
                          "        condition: service_started\n", 2),
          expect="samba " + healthy)
        r(C, base.replace("    environment:\n      # Mapped here",
                          "    depends_on: [sftpgo]\n    environment:\n      # Mapped here", 1),
          expect="devbox must not depend on any service")
        # --- the panel-only key: declared, never named by the local template
        r(C, base.replace("    DEVBOX_IMAGE: {consumers: [devbox]}\n", "", 1),
          expect="x-g9s-config keys != expected set")
        r(C, base.replace("    image: g9s-devbox:p2-local\n",
                          '    image: "${DEVBOX_IMAGE:?DEVBOX_IMAGE is not set}"\n', 1),
          expect="panel-only key DEVBOX_IMAGE must not be substituted by the local template")
        # --- `$$` is the escaped dollar; an unescaped one is a bare variable
        r(C, base.replace(". as $$root", ". as $root", 1),
          expect="bare $VAR substitution")
        # --- common exploitation contract is carried by EVERY service ----
        r(C, base.replace(anchor, "      start_period: 30s\n    restart: always", 1),
          expect="sftpgo missing exploitation fragment: restart: unless-stopped")
        r(C, base.replace('    healthcheck:\n      test: ["CMD", "sh", "/usr/local/bin/healthcheck"]\n'
                          '      interval: 30s\n      timeout: 10s\n      retries: 3\n'
                          '      start_period: 30s\n', '', 1),
          expect="samba missing exploitation fragment: healthcheck:")
        r(C, base.replace('        max-file: "3"\n\n  samba:', '\n  samba:', 1),
          expect='sftpgo missing exploitation fragment: max-file: "3"')
        r(C, base.replace("    restart: unless-stopped\n    stop_grace_period: 30s\n    deploy:",
                          "    restart: unless-stopped\n    deploy:", 1),
          expect="sftpgo missing exploitation fragment: stop_grace_period: 30s")
        # --- limits: explicit in every service, literal in the siblings ---
        r(C, base.replace("          memory: 256m", "          memory:", 1),
          expect="sftpgo has no explicit memory limit")
        r(C, base.replace("        limits:\n          cpus: 1.0\n          memory: 256m\n"
                          "          pids: 128\n", "", 1),
          expect="sftpgo has no deploy.resources.limits block")
        r(C, base.replace("          cpus: 1.0",
                          "          cpus: ${DEVBOX_CPU_LIMIT:?DEVBOX_CPU_LIMIT is not set}", 1),
          expect="sftpgo cpus limit is a substitution, not a literal")
        # --- required-key substitution forms ------------------------------
        r(C, base.replace("${DEVBOX_SMB_BIND:?DEVBOX_SMB_BIND is not set}:445:445", "0.0.0.0:445:445", 1),
          expect="declared key DEVBOX_SMB_BIND has no ${KEY:?} substitution")
        r(C, base.replace(":${DEVBOX_WEBDAV_PORT:?DEVBOX_WEBDAV_PORT is not set}:10080",
                          ":${DEVBOX_WEBDAV_PORT}:10080", 1),
          expect="must use the required ${KEY:?...} form")
        r(C, base.replace(":${DEVBOX_WEBDAV_PORT:?DEVBOX_WEBDAV_PORT is not set}:10080",
                          ":${DEVBOX_WEBDAV_PORT:-8081}:10080", 1),
          expect="must use the required ${KEY:?...} form")
        r(C, base.replace("${DEVBOX_SMB_BIND:?DEVBOX_SMB_BIND is not set}:445:445",
                          "$DEVBOX_SMB_BIND:445:445", 1),
          expect="bare $VAR substitution")
        # --- consumers: exactly the services that substitute the key ------
        r(C, base.replace("DEVBOX_SMB_BIND: {consumers: [samba]}", "DEVBOX_SMB_BIND: {consumers: [devbox]}", 1),
          expect="consumers of DEVBOX_SMB_BIND ['devbox'] != services that substitute it ['samba']")
        r(C, base.replace('      SFTPGO_LOADDATA_MODE: "0"\n',
                          '      SFTPGO_LOADDATA_MODE: "0"\n'
                          '      X_SMB: "${DEVBOX_SMB_BIND:?DEVBOX_SMB_BIND is not set}"\n', 1),
          expect="consumers of DEVBOX_SMB_BIND ['samba'] != services that substitute it ['samba', 'sftpgo']")
        # --- the secret channel stays devbox-only and invisible -----------
        r(C, base.replace("DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox], visibility: invisible}",
                          "DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox, sftpgo], visibility: invisible}", 1),
          expect="invisible key DEVBOX_AUTHORIZED_KEYS must stay devbox-only")
        r(C, base.replace("DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox], visibility: invisible}",
                          "DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox]}", 1),
          expect="must stay declared visibility: invisible")
        # --- the six P1-only keys keep devbox as their only consumer ------
        r(C, base.replace("DEVBOX_PIDS_LIMIT: {consumers: [devbox]}",
                          "DEVBOX_PIDS_LIMIT: {consumers: [devbox, sftpgo]}", 1),
          expect="P1 key DEVBOX_PIDS_LIMIT must stay consumed by devbox only")
        r(C, base.replace("    DEVBOX_PIDS_LIMIT: {consumers: [devbox]}\n",
                          "    DEVBOX_PIDS_LIMIT: {consumers: [devbox]}\n"
                          "    DEVBOX_EXTRA: {consumers: [samba]}\n", 1),
          expect="x-g9s-config keys != expected set")
        # --- the local template: 13 required keys, no optional one ------------
        first = "    DEVBOX_AUTHORIZED_KEYS: {consumers: [devbox], visibility: invisible}\n"
        with_second = base.replace(first, first + "    DEVBOX_AUTHORIZED_KEYS_2: "
                                   "{consumers: [devbox], visibility: invisible, "
                                   "presence: optional}\n", 1)
        self.assertNotEqual(with_second, base)
        r(C, with_second, expect="must not carry the panel-only second authorized key")
        r(C, base.replace("    DEVBOX_PIDS_LIMIT: {consumers: [devbox]}\n", "", 1),
          expect="must declare exactly 13 keys")
        r(C, base.replace("${DEVBOX_SSH_PORT:?DEVBOX_SSH_PORT is not set}",
                          "${DEVBOX_SSH_PORT:-}", 1),
          expect="must not use the default-empty form")
        r(C, base.replace("    DEVBOX_IMAGE: {consumers: [devbox]}",
                          "    DEVBOX_IMAGE: {consumers: [devbox], presence: optional}", 1),
          expect="malformed x-g9s-config entry")

    def test_dockerfile_mutations(self):
        base = read("image/Dockerfile")
        self.assert_rejected("image/Dockerfile",
                             base.replace("@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2", ""))
        self.assert_rejected("image/Dockerfile",
                             base.replace("openssh-server=1:10.0p1-7+deb13u4", "openssh-server"))
        # workspace-baseline pins (v0.2.0): an unpinned form is rejected too
        self.assert_rejected("image/Dockerfile", base.replace("jq=1.7.1-6+deb13u4", "jq"))
        self.assert_rejected("image/Dockerfile", base.replace("python3=3.13.5-1", "python3"))
        self.assert_rejected("image/Dockerfile",
                             base.replace('ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/usr/local/bin/devbox-entrypoint.sh"]',
                                         'ENTRYPOINT ["/bin/bash", "/usr/local/bin/devbox-entrypoint.sh"]'))
        # P3V: the VPN control client is copied, executable, dependency-free.
        self.assert_rejected("image/Dockerfile",
                             base.replace("COPY image/vpn-client/g9s-vpn /usr/local/bin/g9s-vpn\n", ""),
                             expect="missing COPY of the VPN control client")
        self.assert_rejected("image/Dockerfile",
                             base.replace("RUN chmod 0755 /usr/local/bin/g9s-vpn", "RUN chmod 0644 /usr/local/bin/g9s-vpn"),
                             expect="must be chmod 0755")
        self.assert_rejected("image/Dockerfile",
                             base.replace("RUN chmod 0755 /usr/local/bin/g9s-vpn",
                                          "RUN chmod 0755 /usr/local/bin/g9s-vpn && pip install requests"),
                             expect="must not install Python packages")

    def test_dockerignore_mutations(self):
        """P3V: the build context must carry the VPN control client."""
        base = read(".dockerignore")
        self.assert_rejected(".dockerignore", base + "\nimage/vpn-client/\n",
                             expect="excludes the VPN control client")
        self.assert_rejected(".dockerignore", base + "\nimage/\n",
                             expect="excludes the VPN control client")
        self.assert_rejected(".dockerignore", base + "\nimage/vpn-client/g9s-vpn\n",
                             expect="excludes the VPN control client")

    def test_sshd_mutations(self):
        base = read("image/sshd_config")
        self.assert_rejected("image/sshd_config",
                             base.replace("PasswordAuthentication no", "PasswordAuthentication yes"))
        self.assert_rejected("image/sshd_config",
                             base.replace("PermitRootLogin no", "PermitRootLogin yes"))
        # Old persistent path (auth-path fix): must not come back as the
        # AuthorizedKeysFile — the unreadable-as-dev location is the
        # reject-every-login failure class.
        self.assert_rejected("image/sshd_config",
                             base.replace("AuthorizedKeysFile /etc/ssh/devbox/authorized_keys",
                                          "AuthorizedKeysFile /var/lib/devbox/system/authorized_keys"))
        self.assert_rejected("image/sshd_config",
                             base.replace("AuthorizedKeysFile /etc/ssh/devbox/authorized_keys",
                                          "AuthorizedKeysFile /home/dev/.ssh/authorized_keys"))
        self.assert_rejected("image/sshd_config",
                             base + "\nAuthorizedKeysFile /etc/ssh/extra_keys\n")
        # Second channel: AuthorizedKeysCommand must stay unset.
        self.assert_rejected("image/sshd_config",
                             base + "\nAuthorizedKeysCommand /usr/local/bin/devbox-keys\n")
        self.assert_rejected("image/sshd_config",
                             base.replace("Subsystem sftp internal-sftp", "Subsystem sftp /usr/lib/openssh/sftp-server"))

    def test_entrypoint_mutations(self):
        base = read("image/entrypoint.sh")
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("sshd -t || die", "true || die"))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('chown 0:0 "$tmp"', 'chown -R 0:0 "$tmp"'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("-t ed25519", "-t rsa"))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("ssh-keygen -lf \"$keyfile\" >/dev/null 2>&1", "true"))
        # Root trust boundary must not be removable (nor branch-only).
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('check_mode_owner "$STATE_ROOT" 0 0 755\n', ''))
        # Recursive/delete variants: long form, split short flags, combined.
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('chown 0:0 "$tmp"', 'chown --recursive 0:0 "$tmp"'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('rm -f "$keyfile"', 'rm -r -f "$keyfile"'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('chmod 0600 "$HOST_KEY"', 'chmod -Rh 0600 "$HOST_KEY"'))
        # Fail-closed find form (fix-round 2): availability gate, rc capture
        # and fixed-marker probes must not be removed or loosened.
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("command -v find", "command -v true"))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('|| nested_rc=$?', '|| :'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('|| top_rc=$?', '|| :'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("-printf 'nested-content\\n' -quit", "-print -quit"))
        # Known-state root types: -d before owner/mode must not vanish.
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ -d "$SERVICES_DIR" ] || die', 'true'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ -d "$HOME_DIR" ] || die', 'true'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ -d "$WORKSPACES_DIR" ] || die', 'true'))
        # Symlink parity + unconditional top-scan (fix-round 3): the
        # marker/dir/loop symlink guards, the SSH_DIR type check and the
        # top-level scan itself must not be removable.
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ ! -L "$IDENTITY" ] || die', 'true || die'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ ! -L "$SSH_DIR" ] || die', 'true || die'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ ! -L "$dir" ] || die', 'true || die'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ -d "$SSH_DIR" ] || die', 'true'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('top_mark=$(find "$STATE_ROOT" -mindepth 1 -maxdepth 1 \\\n',
                                          ''))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("-printf 'unexpected-entry\\n' -quit", "-print -quit"))
        # Ephemeral central list (auth-path fix): the unreadable-as-dev
        # class — file mode, parent mode, the read-as-dev start gate —
        # plus the symlink guard, write denial, non-recursive create and
        # the old persistent path must all be load-bearing.
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('write_atomic "$AUTHORIZED_KEYS" 644',
                                          'write_atomic "$AUTHORIZED_KEYS" 600'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('check_mode_owner "$AUTHORIZED_KEYS" 0 0 644',
                                          'check_mode_owner "$AUTHORIZED_KEYS" 0 0 600'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('check_mode_owner "$AUTH_DIR" 0 0 755',
                                          'check_mode_owner "$AUTH_DIR" 0 0 700'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ ! -L "$AUTH_DIR" ] || die', 'true || die'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ ! -L "$AUTHORIZED_KEYS" ] || die', 'true || die'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('runuser -u "$DEV_USER" -- test -r "$AUTHORIZED_KEYS"',
                                          'true'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('denial_check write     -w "$AUTH_DIR"', 'true'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('mkdir "$AUTH_DIR" || die', 'mkdir -p "$AUTH_DIR" || die'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('AUTHORIZED_KEYS=$AUTH_DIR/authorized_keys',
                                          'AUTHORIZED_KEYS=$SYSTEM_DIR/authorized_keys'))
        # Guarded /run/sshd create (auth-path fix 2): the restart
        # regression — an unguarded mkdir dies on EEXIST when the same
        # container restarts — must not return; the symlink guard and the
        # root:root 0755 owner/mode check must stay load-bearing.
        self.assert_rejected("image/entrypoint.sh",
                             base.replace(
                                 'if [ -e "/run/sshd" ] || [ -L "/run/sshd" ]; then\n'
                                 '  [ ! -L "/run/sshd" ] || die "/run/sshd is a symlink; '
                                 'symlinks on the sshd runtime path are refused"\n'
                                 '  [ -d "/run/sshd" ] || die "/run/sshd exists but is not a directory"\n'
                                 'else\n'
                                 '  mkdir /run/sshd || die "cannot create /run/sshd (privilege separation dir)"\n'
                                 '  chown 0:0 "/run/sshd"\n'
                                 '  chmod 0755 "/run/sshd"\n'
                                 'fi\n'
                                 'check_mode_owner "/run/sshd" 0 0 755\n',
                                 'mkdir /run/sshd || die "cannot create /run/sshd (privilege separation dir)"\n'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ ! -L "/run/sshd" ] || die', 'true || die'))
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('check_mode_owner "/run/sshd" 0 0 755\n', ''))
        # P3V (Amendment A-7): the VPN client configuration inside the route
        # barrier — the variable (never a literal address), the placement
        # after the passed line, the strict IPv4 form, the off branch, the
        # call block, the recovery text without docker logs / paired procedure.
        client = "route barrier missing the VPN client configuration contract"
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("local router=${DEVBOX_RUNTIME_ROUTER_IP-}", "local router=100.100.0.2"),
                             expect=client)
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('  log "route barrier: passed (', '}\n  log "route barrier: passed ('),
                             expect=client)
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('case "$octet" in \'\'|*[!0-9]*|0?*) die', 'case "$octet" in *[!0-9]*) die'),
                             expect=client)
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ "$octet" -le 255 ]', '[ "$octet" -le 999 ]'),
                             expect=client)
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('write_atomic "$conf_dir/vpn.conf" 644', 'write_atomic "$conf_dir/vpn.conf" 600'),
                             expect=client)
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('[ ! -L "$conf_dir" ] || die', 'true || die'),
                             expect=client)
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('log "route barrier: off"\n', ''),
                             expect="barrier-off branch must return before")
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("\nroute_barrier\nsshd -t || die",
                                          "\nroute_barrier\nlog \"vpn conf\"\nsshd -t || die"),
                             expect="immediately followed by sshd -t")
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("template without VPN", "deploy/vpn/paired-recreate.sh"),
                             expect="template without VPN")
        self.assert_rejected("image/entrypoint.sh",
                             base.replace("if this repeats, switch the project",
                                          "if this repeats, read docker logs and switch the project"),
                             expect="must not send the panel operator to docker logs")
        self.assert_rejected("image/entrypoint.sh",
                             base.replace('die "route barrier: timed out after ${timeout}s waiting for $readiness (last observed: $last)"',
                                          'die "route barrier: timed out after ${timeout}s waiting for $readiness (last observed: $last); paired recreate required"'),
                             expect="must not point to the paired procedure")

    def test_hostprep_mutations(self):
        base = read("scripts/host-prep.sh")
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('[ "$(id -u)" -eq 0 ] || die', "true || die"))
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('log "done.', 'rm -rf "$ROOT"\nlog "done.'))
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('chmod "$mode" "$dir"', 'chmod -R "$mode" "$dir"'))
        # Recursive/delete variants: long form, split/positioned short flags.
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('chown "$ouid:$ogid" "$dir"', 'chown "$ouid:$ogid" -R "$dir"'))
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('log "done.', 'rm --recursive "$ROOT/x"\nlog "done.'))
        # Nested-emptiness (no-marker path) and marker damage must not be
        # removable or weakened. Fix round 3: the control mutates the marker
        # owner/mode PREDICATE (the old control changed only the diagnostic
        # text and proved nothing about the comparison).
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('[ "$marker_stat" = "0 0 600" ] || die',
                                          '[ "$marker_stat" = "0 0 644" ] || die', 1),
                             expect='[ "$marker_stat" = "0 0 600" ] || die')
        # Fail-closed find form (fix-round 2): availability gate, rc capture,
        # fixed-marker probes and the allowed-name exclusion must stay; the
        # old unchecked/name-substitution spellings must not come back.
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace("command -v find", "command -v true"))
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('|| nested_rc=$?', '|| :'))
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace('|| top_rc=$?', '|| :'))
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace("-printf 'nested-content\\n' -quit", "-print -quit"))
        self.assert_rejected("scripts/host-prep.sh",
                             base.replace("! -name services ! -name lost+found", ""))

    def test_healthcheck_mutations(self):
        base = read("image/healthcheck.sh")
        self.assert_rejected("image/healthcheck.sh",
                             base.replace("/usr/sbin/sshd -t || fail", "/bin/true"))
        self.assert_rejected("image/healthcheck.sh",
                             base.replace("sport = :22", "sport = :23"))
        # New health contract (auth-path fix): the read-as-dev probe and
        # the non-empty check must not be removable, and the old
        # persistent path must not replace the ephemeral one.
        self.assert_rejected("image/healthcheck.sh",
                             base.replace('runuser -u "$DEV_USER" -- test -r "$AUTHORIZED_KEYS"',
                                          "/bin/true"))
        self.assert_rejected("image/healthcheck.sh",
                             base.replace('[ -s "$AUTHORIZED_KEYS" ] || fail', "true"))
        self.assert_rejected("image/healthcheck.sh",
                             base.replace("AUTH_DIR=/etc/ssh/devbox", "AUTH_DIR=/var/lib/devbox/system"))

    def test_probe_mutations(self):
        base = read("scripts/p1-client-probe.sh")
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("TARGET= PORT=22 IDENTITY=", "TARGET=10.0.0.100 PORT=22 IDENTITY="))
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("expect_deny", "expect_ok"))
        # Denied-key mode and its explicit-proof requirement.
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("--expect-denied", "--expect-allowed"))
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("Permission denied (publickey)", "Permission denied"))
        # Password probe must stay evidence-based (server auth list, -vv).
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("*,keyboard-interactive,*) bad=1", "*,keyboard-interactive,*) :"))
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("ssh -vv -o BatchMode=yes", "ssh -o BatchMode=yes"))
        # Strict-format parser + shared rc-aware classifier (fix-round 2).
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("^debug[0-9]+: Authentications that can continue: [a-z0-9,-]+$",
                                          "Authentications that can continue:"))
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace('classify_auth_probe "$password_rc" "$password_out"',
                                          'judge_auth_methods "$password_out"'))
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace('[ "$rc" -eq 0 ]', '[ "$rc" -eq 99 ]'))
        # Mount probe: field-2 parsing and exact/descendant globs must stay.
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("/home|/home/*|/Users|/Users/*", "/home/|/Users/"))
        self.assert_rejected("scripts/p1-client-probe.sh",
                             base.replace("mp=${mline#* }; mp=${mp%% *}", "mp=$mline"))

    def test_env_example_mutations(self):
        base = read(".env.example")
        self.assert_rejected(".env.example",
                             re.sub(r"^DEVBOX_GID=.*$", "", base, flags=re.M))
        # P3 keys are required inputs of the same template: dropping one
        # from the example must be rejected.
        for key in ("DEVBOX_SMB_BIND", "DEVBOX_WEBDAV_BIND", "DEVBOX_WEBDAV_PORT"):
            self.assert_rejected(".env.example",
                                 re.sub(r"^%s=.*$" % key, "", base, flags=re.M),
                                 expect="missing key: %s" % key)

    def test_gitignore_mutation(self):
        self.assert_rejected(".gitignore", "# nothing ignored\n")
        base = read(".gitignore")
        self.assert_rejected(".gitignore", base.replace("!.env.example\n", ""))
        self.assert_rejected(".gitignore", base.replace(".env.*\n", ""))
        self.assert_rejected(".gitignore", base.replace("secrets/\n", ""))


# ---------------------------------------------------------------------------
# 3. Behavioral checks (local tools; NOT PROVEN when tools are absent).
# ---------------------------------------------------------------------------

def compose_config(env_path, extra_args=()):
    cmd = ["docker", "compose", "--env-file", env_path,
           "-f", os.path.join(REPO_ROOT, "deploy", "compose.yml"), "config"]
    cmd.extend(extra_args)
    return subprocess.run(cmd, capture_output=True, text=True)


def write_env(values):
    fd, path = tempfile.mkstemp(prefix="g9s-devbox-p1-env-", suffix=".env")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for key, value in values.items():
            if "\n" in value:
                fh.write("%s='%s'\n" % (key, value))
            else:
                fh.write("%s=%s\n" % (key, value))
    return path


class ShellSyntax(ProbeMixin, unittest.TestCase):
    def test_bash_n(self):
        bash = shutil.which("bash")
        if not bash:
            self.not_proven("bash not found; shell syntax not checked")
        for rel in ("image/entrypoint.sh", "image/healthcheck.sh",
                    "scripts/host-prep.sh", "scripts/p1-client-probe.sh"):
            with self.subTest(script=rel):
                proc = subprocess.run([bash, "-n", os.path.join(REPO_ROOT, rel)],
                                      capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0,
                                 "%s: %s" % (rel, proc.stderr.strip()))


class ProbeParserBehavior(ProbeMixin, unittest.TestCase):
    """Behavioral controls for the shared password-probe classifier
    (classify_auth_probe: ssh rc + text), run on SYNTHETIC fixtures through
    the probe's own --selftest-auth-methods hook (stdin: rc line, then the
    ssh -vv output).

    These controls exercise the CLASSIFIER only. They are NOT a proof
    about a real password-enabled sshd; the server-side proof (real sshd
    readback, password-enabled negative fixture, rc=0 login refusal) is
    the manager's Linux run.
    """

    SYNTH_PUBLICKEY_ONLY = (
        "OpenSSH_10.0p1, OpenSSL 3.0.15\n"
        "debug2: service_accept: ssh-userauth\n"
        "debug1: Authentications that can continue: publickey\r\n"
        "Permission denied (publickey).\n")
    SYNTH_PUBLICKEY_PASSWORD = (
        "debug1: Offering public key: nope\n"
        "debug1: Authentications that can continue: publickey,password\r\n")
    SYNTH_PUBLICKEY_KBD = (
        "debug1: Authentications that can continue: publickey,keyboard-interactive\n")
    SYNTH_NO_LIST = (
        "ssh: connect to host example.invalid port 2222: Operation timed out\n")
    # Fix-round 2: only the full OpenSSH debug format is evidence —
    # notice-level, prefixed, charset-violating and trailing-junk lines
    # must yield NOT-PROVEN, never a pass/verdict on a pseudo-list.
    SYNTH_NOTICE_LINE = (
        "notice: Authentications that can continue: publickey\n")
    SYNTH_PREFIXED_LINE = (
        "debug1: wedged Authentications that can continue: publickey\n")
    SYNTH_BAD_CHARSET = (
        "debug1: Authentications that can continue: PublicKey\n")
    SYNTH_TRAILING_JUNK = (
        "debug1: Authentications that can continue: publickey extra\n")

    def run_selftest(self, rc, output):
        bash = shutil.which("bash")
        if not bash:
            self.not_proven("bash not found; parser self-test cannot run")
        return subprocess.run(
            [bash, os.path.join(REPO_ROOT, "scripts", "p1-client-probe.sh"),
             "--selftest-auth-methods"],
            input="%d\n%s" % (rc, output), capture_output=True, text=True)

    def assert_verdict(self, rc, output, verdict, code):
        proc = self.run_selftest(rc, output)
        self.assertEqual(proc.returncode, code,
                         "stderr: %s" % (proc.stderr + proc.stdout))
        self.assertIn("[SELFTEST-auth-methods] %s" % verdict, proc.stdout)

    def test_publickey_only_list_is_pass(self):
        self.assert_verdict(255, self.SYNTH_PUBLICKEY_ONLY, "PASS", 0)

    def test_publickey_password_list_is_fail(self):
        self.assert_verdict(255, self.SYNTH_PUBLICKEY_PASSWORD, "FAIL", 1)

    def test_publickey_keyboard_interactive_list_is_fail(self):
        self.assert_verdict(255, self.SYNTH_PUBLICKEY_KBD, "FAIL", 1)

    def test_missing_list_is_not_proven(self):
        self.assert_verdict(255, self.SYNTH_NO_LIST, "NOT-PROVEN", 2)

    def test_notice_line_is_not_evidence(self):
        self.assert_verdict(255, self.SYNTH_NOTICE_LINE, "NOT-PROVEN", 2)

    def test_prefixed_line_is_not_evidence(self):
        self.assert_verdict(255, self.SYNTH_PREFIXED_LINE, "NOT-PROVEN", 2)

    def test_malformed_methods_charset_is_not_evidence(self):
        self.assert_verdict(255, self.SYNTH_BAD_CHARSET, "NOT-PROVEN", 2)

    def test_trailing_junk_is_not_evidence(self):
        self.assert_verdict(255, self.SYNTH_TRAILING_JUNK, "NOT-PROVEN", 2)

    def test_rc0_login_with_publickey_list_is_fail(self):
        # rc=0 = the attempt LOGGED IN; the publickey list beside it does
        # not cancel the failure. Synthetic classifier control, not a live
        # fixture — real-sshd rc=0 behavior is proven by the manager's
        # Linux run.
        self.assert_verdict(0, self.SYNTH_PUBLICKEY_ONLY, "FAIL", 1)


class ComposeBehavior(ProbeMixin, unittest.TestCase):
    """`docker compose config` proves interpolation/validation behavior:
    required-key enforcement and multiline authorized-keys plumbing."""

    def setUp(self):
        if not shutil.which("docker"):
            self.not_proven("docker CLI not found; compose behavior NOT PROVEN")

    @staticmethod
    def rendered_service(env_values):
        env = write_env(env_values)
        try:
            proc = compose_config(env, ["--format", "json"])
            return proc, (json.loads(proc.stdout)["services"]["devbox"] if proc.returncode == 0 else None)
        finally:
            os.unlink(env)

    def test_valid_env_renders(self):
        proc, svc = self.rendered_service(VALID_ENV)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # The template is three services (P3); this suite proves the devbox
        # block, tests/test_p3.py proves the siblings.
        self.assertEqual(sorted(json.loads(proc.stdout)["services"]),
                         ["devbox", "samba", "sftpgo"])
        # Single published endpoint of devbox, exactly the agreed one
        # (schema-agnostic: render differs across compose versions, the
        # invariant does not).
        ports = svc.get("ports")
        self.assertEqual(len(ports), 1, "exactly one published port expected")
        port_str = json.dumps(ports[0])
        self.assertIn("10.0.0.100", port_str)
        self.assertIn("2222", port_str)
        # The one bind: whole host root, no path creation, no volumes section.
        vols = svc["volumes"]
        self.assertEqual(len(vols), 1, "exactly one bind expected")
        bind = vols[0]
        self.assertEqual(bind["type"], "bind")
        self.assertEqual(bind["source"], "/var/lib/devbox")
        self.assertEqual(bind["target"], "/var/lib/devbox")
        self.assertIs(bind.get("bind", {}).get("create_host_path"), False)
        # Runtime env mapping carries both multiline keys verbatim.
        env = svc["environment"]
        if isinstance(env, list):
            keys_env = [e for e in env if e.startswith("DEVBOX_RUNTIME_AUTHORIZED_KEYS=")][0].split("=", 1)[1]
        else:
            keys_env = env["DEVBOX_RUNTIME_AUTHORIZED_KEYS"]
        self.assertIn("p1-macbook", keys_env)
        self.assertIn("p1-minipc", keys_env)
        self.assertIn("\n", keys_env)
        # Limits made it through interpolation.
        self.assertEqual(float(svc["deploy"]["resources"]["limits"]["cpus"]), 6.0)
        limits = svc["deploy"]["resources"]["limits"]
        pids_value = limits.get("pids", svc.get("pids_limit"))
        self.assertEqual(int(pids_value), 1024, "PIDs limit not rendered: %r" % svc)

    def test_missing_required_key_fails_loud(self):
        values = dict(VALID_ENV)
        del values["DEVBOX_UID"]
        env = write_env(values)
        try:
            proc = compose_config(env)
            self.assertNotEqual(proc.returncode, 0, "missing DEVBOX_UID must fail config")
            self.assertIn("DEVBOX_UID", proc.stderr)
        finally:
            os.unlink(env)

    def test_empty_required_key_fails_loud(self):
        values = dict(VALID_ENV)
        values["DEVBOX_SSH_BIND"] = ""
        env = write_env(values)
        try:
            proc = compose_config(env)
            self.assertNotEqual(proc.returncode, 0, "empty DEVBOX_SSH_BIND must fail config")
            self.assertIn("DEVBOX_SSH_BIND", proc.stderr)
        finally:
            os.unlink(env)

    def test_host_path_is_not_created(self):
        # Behavioral half of create_host_path: false is proven on the Linux
        # node (up against a missing path); here we pin the rendered flag.
        proc, svc = self.rendered_service(VALID_ENV)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIs(svc["volumes"][0]["bind"]["create_host_path"], False)


class DevboxTestResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super(DevboxTestResult, self).__init__(*args, **kwargs)
        self.not_proven = []

    def addError(self, test, err):
        if isinstance(err[1], NotProvenError):
            self.not_proven.append(str(test))
            if self.showAll:
                self.stream.writeln("NOT PROVEN")
            else:
                self.stream.write("N")
                self.stream.flush()
        else:
            super(DevboxTestResult, self).addError(test, err)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=2,
                                     resultclass=DevboxTestResult)
    result = runner.run(suite)
    print("-" * 70)
    print("P1 suite: failures=%d errors=%d skipped=%d not_proven=%d "
          "mutation_controls_rejected=%d" %
          (len(result.failures), len(result.errors), len(result.skipped),
           len(result.not_proven), MUTATION_CONTROLS["rejected"]))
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
