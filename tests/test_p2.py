#!/usr/bin/env python3
"""g9s-devbox P2 test suite (stdlib only): self-updating agent software.

Amendment A-2 contract: ALL agent software (agent extensions and the
standalone agent CLIs) is client/vendor-managed and updates itself; the
image ships only the P1 local core plus two operator entrypoints
(read-only probe + bounded-write git smoke) and carries NO agent
binaries, NO extension manifest, NO convergence runner and NO
update-off contracts.

Same three-kind discipline as tests/test_p1.py:

1. TEXTUAL PINS — string/regex assertions over contract file text. Each
   checker is a pure function over file text so mutation self-tests can
   prove sensitivity. The pins on docs/runbooks/p2-vscode-agents.md and
   on the Amendment A-2 wording in D-001 are TEXTUAL PRESENCE pins on
   docs that are being rewritten IN PARALLEL with this suite: while the
   docs do not yet carry the strings, the suite stays red BY DESIGN —
   the pins must never be fitted to the docs' current absence.
2. MUTATION SELF-TESTS — every checker must reject a deliberately broken
   variant of the real file; the summary counts the controls that
   executed AND rejected. The retired-files absence checker is
   controlled by temporarily materializing each retired path: the tree
   itself is the mutated instance, cleanup is unconditional.
3. BEHAVIORAL — the probe and the git smoke run for real in temporary
   directories with PATH stubs (fake id/agents/code); the probe's cwd
   cleanliness and version-flag-only discipline are asserted, and one
   decisive control runs a TAMPERED TEMP COPY of the probe to prove the
   harness measures the executed instance, not constants. Plus `bash -n`.
   A missing tool is NOT PROVEN (exit 3), never a silent green.

Honesty contract: none of this proves a real docker build, real SSH
login, or the real one-time install of agent software into the
persistent home — those stay real-env validation subjects (runbook).
The probe's DEVBOX_PROBE_SYSTEM_ETC test hook can prove a blockers FAIL
and the overridden-root NOT_PROVEN, but by the hook's honest design it
can never manufacture an update-blockers PASS — so an overall
RESULT: PASS (exit 0) of the probe is real-env only and is never
asserted here. No Docker build, no download, no agent execution beyond
--version fakes.

Exit codes: 0 = all green; 1 = failures; 3 = at least one NOT PROVEN and
no failures.
"""

import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)

# Load the P1 module by explicit path: `python3 -I` does not put the
# script directory on sys.path, so a plain `import test_p1` would fail.
import importlib.util
_spec = importlib.util.spec_from_file_location(
    "test_p1", os.path.join(TESTS_DIR, "test_p1.py"))
test_p1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(test_p1)

read = test_p1.read
strip_comments = test_p1.strip_comments
NotProvenError = test_p1.NotProvenError
ProbeMixin = test_p1.ProbeMixin
DevboxTestResult = test_p1.DevboxTestResult

PROBE = "scripts/p2-remote-probe.sh"
SMOKE = "scripts/p2-git-smoke.sh"

# TEXTUAL pin: the local image tag (a digest replaces it on deploy,
# D-002 (e)).
IMAGE_TAG = "g9s-devbox:p2-local"

# Retired pinned-CLI contract (Amendment A-2): these files must not exist.
REMOVED_PATHS = (
    "config/vscode-extensions.list",
    "scripts/p2-converge-vscode.sh",
    "image/claude-code-managed-settings.json",
    "image/opencode.json",
)

# Parallel-written docs: TEXTUAL PRESENCE pins only. While the strings
# are absent, the suite stays red BY DESIGN (test_parallel_docs_...).
RUNBOOK_DOC = "docs/runbooks/p2-vscode-agents.md"
ADR_DOC = "docs/architecture/decisions/D-001-runtime-devbox.md"
RUNBOOK_REQUIRED_STRINGS = (
    "remote.SSH.defaultExtensions",
    "https://claude.ai/install.sh",
    "https://opencode.ai/v2/install",
)
ADR_REQUIRED_STRINGS = (
    "Amendment A-2",
)

# Paths the build context must keep: patterns that would exclude any of
# these break the image COPY instructions and must never appear in
# .dockerignore.
NEEDED_CONTEXT = (
    "image/Dockerfile",
    "image/sshd_config",
    "image/entrypoint.sh",
    "image/healthcheck.sh",
    "scripts/p2-remote-probe.sh",
    "scripts/p2-git-smoke.sh",
)


# ---------------------------------------------------------------------------
# Textual checkers (P2 layer). Each returns a list of problems.
# ---------------------------------------------------------------------------

def check_dockerfile_p2(text):
    problems = []
    stripped = strip_comments(text)
    # Amendment A-2 absences, scanned over the build instructions
    # (comments stripped). "claude"/"opencode" are the two root tokens —
    # any install path, download URL or env gate of the retired pinned
    # contract carries one of them; the remaining markers are the
    # retired contract's named surfaces.
    lowered = stripped.lower()
    for marker in (
        # agent-CLI install surface
        "claude", "downloads.claude.ai", "claude-code", "opencode",
        "opencode.tgz", "registry.npmjs.org",
        "/usr/bin/claude", "/usr/local/bin/opencode",
        # update-off contracts
        "managed-settings.json", "opencode.json",
        "opencode_disable_autoupdate", "disable_updates",
        # extension manifest + convergence runner
        "vscode-extensions.list", "p2-converge-vscode.sh",
        "devbox-vscode-converge",
        # VS Code Server preload
        "vscode-server", "code-server", "vscode-remote",
    ):
        if marker in lowered:
            problems.append("dockerfile must not contain %r (A-2: agent "
                            "software and update-off contracts are "
                            "client/vendor-managed, not image content)" % marker)
    # Keeps: the P1 base layer holds unchanged — digest, every apt pin
    # (ten since v0.2.0; curl and ca-certificates included), tini -g ENTRYPOINT, root,
    # P1 forbidden list.
    problems.extend(test_p1.check_dockerfile(text))
    # Keeps: curl + ca-certificates re-asserted explicitly — the
    # documented one-time install (into the persistent home) depends on
    # them, they must not be dropped as "agent leftovers".
    for pin in ("curl=8.14.1-2+deb13u7", "ca-certificates=20250419+deb13u1"):
        if pin not in stripped:
            problems.append("dockerfile missing one-time-install pin: %s" % pin)
    # Keeps: the two operator entrypoints (read-only probe + bounded-write
    # git smoke) are still copied INTO the image (the product repo is not
    # mounted into devbox).
    for mapping in (
        "COPY scripts/p2-remote-probe.sh /usr/local/bin/devbox-remote-probe",
        "COPY scripts/p2-git-smoke.sh /usr/local/bin/devbox-git-smoke",
    ):
        if mapping not in stripped:
            problems.append("dockerfile missing operator entrypoint mapping: %r" % mapping)
    if "chmod 0755 /usr/local/bin/devbox-remote-probe /usr/local/bin/devbox-git-smoke" not in stripped:
        problems.append("dockerfile missing chmod 0755 on the operator entrypoints")
    return problems


def check_compose_p2(text):
    problems = []
    stripped = strip_comments(text)
    if "image: %s" % IMAGE_TAG not in stripped:
        problems.append("compose image tag must be %s" % IMAGE_TAG)
    for forbidden in ("p1-local", "OPENCODE_", "CLAUDE_", "VSCODE_",
                      "DISABLE_UPDATES"):
        if forbidden in stripped:
            problems.append("compose must not carry %r (A-2: agent software "
                            "and update-off contracts never surface as "
                            "compose keys)" % forbidden)
    # P1 invariants hold on the three-service template (P3): the devbox
    # block keeps one bind / one port / limits / runtime mappings, and the
    # whole file keeps the service set, declared keys and the per-service
    # bind and exploitation rules.
    problems.extend(test_p1.check_compose(text))
    return problems


def check_sshd_p2(text):
    """A-2: sshd injects NO environment into user sessions.

    The retired pinned-CLI contract carried `SetEnv
    OPENCODE_DISABLE_AUTOUPDATE=1` (Docker ENV is not inherited by SSH
    login sessions); the A-2 image ships no update-off contracts at all,
    so any SetEnv/AcceptEnv/PermitUserEnvironment is a regression.
    Textual pin; the runtime counterpart is the real-env SSH probe."""
    problems = []
    stripped = strip_comments(text)
    for forbidden in ("SetEnv", "AcceptEnv", "PermitUserEnvironment"):
        if forbidden in stripped:
            problems.append("sshd_config must not contain %r (A-2: no env "
                            "injection into user sessions, no update-off "
                            "gates)" % forbidden)
    # P1 sshd contract (auth surface, single trust channel) holds unchanged.
    problems.extend(test_p1.check_sshd(text))
    return problems


def check_dockerignore(text):
    problems = []
    required = (".env", ".env.*", ".git", "secrets/", "docs/", "tests/",
                "deploy/", "README.md", ".DS_Store", "__pycache__/")
    lines = [l.strip() for l in text.splitlines()]
    for req in required:
        if req not in lines:
            problems.append(".dockerignore must ignore %r" % req)
    for raw in lines:
        if not raw or raw.startswith("#") or raw.startswith("!"):
            continue  # negations re-include; they are not exclusions
        for needed in NEEDED_CONTEXT:
            if _pattern_excludes(raw, needed):
                problems.append(".dockerignore pattern %r would exclude the "
                                "required build-context path %r" % (raw, needed))
    return problems


def _pattern_excludes(pattern, path):
    """Approximate .dockerignore match of `pattern` against `path`."""
    if pattern.endswith("/"):
        return path.startswith(pattern) or path == pattern.rstrip("/")
    if fnmatch.fnmatch(path, pattern):
        return True
    if "/" not in pattern:
        # A slash-free pattern matches the basename anywhere AND names a
        # directory: `scripts` excludes everything under scripts/.
        return (fnmatch.fnmatch(path.split("/")[-1], pattern)
                or path.startswith(pattern + "/"))
    return False


def check_probe(text):
    problems = []
    stripped = strip_comments(text)
    for frag in (
        # Identity contract: non-root AND exactly dev, HOME exactly the
        # persistent dev home.
        "EXPECTED_DEV_USER=dev",
        "EXPECTED_HOME=/var/lib/devbox/home",
        '[ "$(id -un)" = "$EXPECTED_DEV_USER" ]',
        '[ "${HOME-}" = "$EXPECTED_HOME" ]',
        # Basic environment.
        "git --version",
        # Update-blockers check (A-2: the image must ship NO update-off
        # contracts — two file blockers plus the three vendor-documented
        # env gates, each named separately in the output; a gate fires
        # only on an enabling value 1/true, case-insensitive).
        # DEVBOX_PROBE_SYSTEM_ETC is the documented host-side test hook;
        # by its honest design an overridden root can prove FAIL/NOT_PROVEN
        # but never PASS.
        "SYSTEM_ETC=${DEVBOX_PROBE_SYSTEM_ETC:-/etc}",
        'CLAUDE_MANAGED_SETTINGS=$SYSTEM_ETC/claude-code/managed-settings.json',
        'OPENCODE_MANAGED_CONFIG=$SYSTEM_ETC/opencode/opencode.json',
        '[ "$SYSTEM_ETC" = "/etc" ]',
        '[ -e "$CLAUDE_MANAGED_SETTINGS" ]',
        '[ -e "$OPENCODE_MANAGED_CONFIG" ]',
        "for gate in OPENCODE_DISABLE_AUTOUPDATE DISABLE_AUTOUPDATER DISABLE_UPDATES",
        "gate_fires",
        'v=$(printf \'%s\' "${1-}" | tr \'[:upper:]\' \'[:lower:]\')',
        '[ "$v" = "1" ] || [ "$v" = "true" ]',
        '${!gate-}',
        "$gate gate is enabled",
        "update-blockers",
        "system path overridden by a test hook",
        # Agent CLIs: presence + bare --version under a bounded run,
        # never a version pin. Absence semantics are split by tool:
        # claude is an optional standalone (informational ABSENT line,
        # counter-neutral), opencode absence is NOT_PROVEN (the
        # extension resolves its CLI through the shell PATH).
        '"$bin" --version',
        "not on PATH (one-time install pending)",
        "not on PATH (optional standalone; the extension bundles its own CLI)",
        'report "$name" ABSENT "not on PATH (optional standalone; the extension bundles its own CLI)"',
        "check_agent_cli claude-version claude ABSENT",
        "check_agent_cli opencode-version opencode NOT_PROVEN",
        "ABSENT) : ;",
        "run_with_timeout",
        "CMD_TIMEOUT_SECS",
        # code CLI: symmetric presence report (NOT_PROVEN before the
        # first desktop connect; the path itself is never printed).
        "code --version",
        "--list-extensions --show-versions",
        "code CLI not found in PATH",
        'report code-cli PASS "code CLI found on PATH"',
        # rc taxonomy.
        "RESULT: PASS",
        "RESULT: FAIL",
        "RESULT: NOT_PROVEN",
        "exit 0",
        "exit 1",
        "exit 2",
    ):
        if frag not in stripped:
            problems.append("probe missing: %r" % frag)
    # Forbidden: the retired exact-version contract must not come back,
    # the retired single-path override must not return, the probe stays
    # read-only (no config-content readbacks, no installs, no TUI/auth/LLM
    # surface, no downloads, no env dumps, no smoke invocation).
    for forbidden in ("EXPECTED_CLAUDE_VERSION_OUTPUT",
                      "EXPECTED_OPENCODE_VERSION_OUTPUT",
                      "2.1.311", "opencode v2.3.0",
                      "DEVBOX_PROBE_CLAUDE_MANAGED_SETTINGS",
                      "expected on a fresh devbox",
                      "doctor", "login", "auth", "token", "serve", "printenv",
                      "update-extensions", "install-extension", "git-smoke",
                      "curl", "wget", "sudo", "SetEnv"):
        if forbidden in stripped:
            problems.append("probe must not contain %r (version-flag-only, "
                            "read-only, no auth/LLM, no version pins)" % forbidden)
    return problems


def check_smoke(text):
    problems = []
    stripped = strip_comments(text)
    for frag in (
        "WORKSPACES_ROOT=/var/lib/devbox/workspaces",
        "--root requires a path argument",
        # Non-root gate BEFORE any creation.
        '[ "$(id -u)" -ne 0 ]',
        "must not run as root",
        "mktemp -d",
        "devbox-git-smoke-XXXXXX",
        "devbox-git-smoke.txt",
        ".vscode/settings.json",
        '"files.autoSave": "off"',
        'git -C "$ws" init -q',
        'git -C "$ws" config user.name "devbox-git-smoke"',
        'git -C "$ws" config user.email "devbox-git-smoke@invalid"',
        'git -C "$ws" add devbox-git-smoke.txt .vscode/settings.json',
        'git -C "$ws" commit -q -m "devbox git smoke (deterministic content)"',
        'git -C "$ws" rev-parse HEAD',
        'git -C "$ws" log -1 --format=%H',
        'git -C "$ws" ls-files',
        # No-remotes must be verified, not assumed.
        'git -C "$ws" remote',
        '[ -z "$remotes" ]',
        "unexpected remotes",
        "RESULT: PASS",
        "RESULT: FAIL",
        "exit 0",
        "exit 1",
    ):
        if frag not in stripped:
            problems.append("git smoke missing: %r" % frag)
    if re.search(r"(^|[\s;|&])rm\s", stripped):
        problems.append("git smoke must not delete anything (rm is forbidden)")
    for forbidden in ("git push", "git remote add", "--global", "git fetch",
                      "git clone", "credential", "authorized", "curl", "wget",
                      "sudo"):
        if forbidden in stripped:
            problems.append("git smoke must not contain %r (fresh workspace, "
                            "repo-local identity, no remotes/push/global "
                            "config)" % forbidden)
    return problems


def check_removed_files():
    """A-2 deletions: the retired pinned-CLI contract files must not
    exist in the tree. Filesystem check (not a text checker, hence not in
    CHECKERS); the negative control materializes the paths temporarily."""
    problems = []
    for rel in REMOVED_PATHS:
        if os.path.exists(os.path.join(REPO_ROOT, rel)):
            problems.append("retired file must be deleted (A-2): %s" % rel)
    if os.path.isdir(os.path.join(REPO_ROOT, "config")):
        problems.append("config/ must be gone once vscode-extensions.list "
                        "is deleted")
    return problems


CHECKERS = {
    "image/Dockerfile": check_dockerfile_p2,
    "deploy/compose.yml": check_compose_p2,
    "image/sshd_config": check_sshd_p2,
    ".dockerignore": check_dockerignore,
    PROBE: check_probe,
    SMOKE: check_smoke,
}


# ---------------------------------------------------------------------------
# 1. Textual pins.
# ---------------------------------------------------------------------------

class TextualPins(ProbeMixin, unittest.TestCase):
    """TEXTUAL PINS: P2 contract wording present in files. Not runtime proofs."""

    def test_all_textual_pins(self):
        for rel, checker in sorted(CHECKERS.items()):
            with self.subTest(file=rel):
                problems = checker(read(rel))
                self.assertEqual(problems, [], "%s: %r" % (rel, problems))

    def test_parallel_docs_carry_a2_wording(self):
        # TEXTUAL presence pins on the two documents rewritten in
        # parallel with this suite (runbook + Amendment A-2 in D-001).
        # While the strings are absent the suite MUST stay red — these
        # pins are deliberately not fitted to the docs' current absence.
        for rel, reqs in ((RUNBOOK_DOC, RUNBOOK_REQUIRED_STRINGS),
                          (ADR_DOC, ADR_REQUIRED_STRINGS)):
            with self.subTest(doc=rel):
                text = read(rel)
                missing = [r for r in reqs if r not in text]
                self.assertEqual(
                    missing, [],
                    "%s: missing A-2 wording %r (parallel-written doc; the "
                    "pin stays red until the doc lands)" % (rel, missing))

    def test_p1_anchors_still_hold_on_p2_files(self):
        # The P1 checkers keep enforcing their invariants over the P2
        # Dockerfile, compose file and sshd_config. Since P3 the compose
        # checker pins the devbox block plus the whole-file rules of the
        # three-service template (sftpgo/samba are pinned by test_p3.py);
        # the devbox block of the generated file is still the P2 one.
        self.assertEqual(test_p1.check_dockerfile(read("image/Dockerfile")), [],
                         "P1 Dockerfile invariants broke under P2")
        self.assertEqual(test_p1.check_compose(read("deploy/compose.yml")), [],
                         "P1 compose invariants (devbox block + three-service "
                         "template rules) broke under P2")
        self.assertEqual(test_p1.check_sshd(read("image/sshd_config")), [],
                         "P1 sshd invariants broke under P2")


# ---------------------------------------------------------------------------
# 2. Mutation self-tests.
# ---------------------------------------------------------------------------

P2_MUTATION_CONTROLS = {"rejected": 0}


def _rmdir_chain(path, stop):
    """Remove now-empty directories from `path` up to (excluding) `stop`
    (unwind the dirs a control created; never touches non-empty ones)."""
    path = os.path.abspath(path)
    stop = os.path.abspath(stop)
    while path != stop and os.path.isdir(path) and not os.listdir(path):
        os.rmdir(path)
        path = os.path.dirname(path)


class RemovedFilesTests(ProbeMixin, unittest.TestCase):
    """A-2 deletions: the retired pinned-CLI contract files must be gone.
    The negative controls temporarily materialize each retired path —
    the tree itself is the mutated instance; cleanup is unconditional."""

    def test_retired_files_are_absent(self):
        problems = check_removed_files()
        self.assertEqual(problems, [], repr(problems))

    def test_control_creating_retired_file_is_rejected(self):
        for rel in REMOVED_PATHS:
            with self.subTest(path=rel):
                path = os.path.join(REPO_ROOT, rel)
                parent = os.path.dirname(path)
                os.makedirs(parent, exist_ok=True)
                self.addCleanup(_rmdir_chain, parent, REPO_ROOT)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("mutation-control placeholder (removed by the test)\n")
                try:
                    problems = check_removed_files()
                    self.assertTrue(any(rel in p for p in problems),
                                    "creating %s was NOT rejected: %r" % (rel, problems))
                    P2_MUTATION_CONTROLS["rejected"] += 1
                finally:
                    os.remove(path)

    def test_control_recreating_config_dir_is_rejected(self):
        cfg = os.path.join(REPO_ROOT, "config")
        os.makedirs(cfg, exist_ok=True)
        self.addCleanup(_rmdir_chain, cfg, REPO_ROOT)
        problems = check_removed_files()
        self.assertTrue(any("config/" in p for p in problems),
                        "recreating config/ was NOT rejected: %r" % problems)
        P2_MUTATION_CONTROLS["rejected"] += 1


class MutationSelfTests(ProbeMixin, unittest.TestCase):
    """In-memory negative controls: every P2 checker must reject a broken
    variant of the real file (a checker that passes on mutated text pins
    nothing)."""

    def assert_rejected(self, rel, mutated):
        problems = CHECKERS[rel](mutated)
        self.assertNotEqual(problems, [], "mutation of %s was NOT rejected" % rel)
        P2_MUTATION_CONTROLS["rejected"] += 1

    # --- Dockerfile (A-2 absences + keeps) -------------------------------

    def test_dockerfile_mutations(self):
        base = read("image/Dockerfile")
        # Injected agent-CLI installs.
        self.assert_rejected("image/Dockerfile",
                             base + "\nRUN curl -fsSL -o /tmp/claude-code.deb "
                                    "https://downloads.claude.ai/claude-code/apt/stable/pool/"
                                    "main/c/claude-code/claude-code_2.1.311-1_amd64.deb\n")
        self.assert_rejected("image/Dockerfile",
                             base + "\nRUN curl -fsSL -o /tmp/opencode.tgz "
                                    "https://registry.npmjs.org/@opencode/cli-linux-x64/-/"
                                    "cli-linux-x64-2.3.0.tgz\n")
        self.assert_rejected("image/Dockerfile",
                             base + "\nRUN install -m 0755 /tmp/x /usr/local/bin/opencode\n")
        self.assert_rejected("image/Dockerfile",
                             base + "\nRUN install -m 0755 /tmp/x /usr/bin/claude\n")
        self.assert_rejected("image/Dockerfile",
                             base + "\nRUN install -m 0755 /tmp/x /opt/claude\n")
        # Injected update-off contracts.
        self.assert_rejected("image/Dockerfile",
                             base + "\nCOPY image/claude-code-managed-settings.json "
                                    "/etc/claude-code/managed-settings.json\n")
        self.assert_rejected("image/Dockerfile",
                             base + "\nCOPY image/opencode.json /etc/opencode/opencode.json\n")
        self.assert_rejected("image/Dockerfile", base + "\nENV OPENCODE_DISABLE_AUTOUPDATE=1\n")
        self.assert_rejected("image/Dockerfile", base + "\nENV DISABLE_UPDATES=1\n")
        # Injected manifest/runner and VS Code Server preload.
        self.assert_rejected("image/Dockerfile",
                             base + "\nCOPY config/vscode-extensions.list "
                                    "/usr/local/share/devbox/vscode-extensions.list\n")
        self.assert_rejected("image/Dockerfile",
                             base + "\nCOPY scripts/p2-converge-vscode.sh "
                                    "/usr/local/bin/devbox-vscode-converge\n")
        self.assert_rejected("image/Dockerfile", base + "\nRUN cp -r /x /home/dev/.vscode-server\n")
        self.assert_rejected("image/Dockerfile", base + "\nRUN install /x /opt/code-server\n")
        self.assert_rejected("image/Dockerfile", base + "\nRUN install /x /opt/vscode-remote\n")
        # Keeps: base digest, the two one-time-install pins, both
        # entrypoint COPYs + chmod, tini ENTRYPOINT, root.
        self.assert_rejected("image/Dockerfile",
                             base.replace("debian:13-slim@sha256:"
                                          "a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2",
                                          "debian:13-slim"))
        self.assert_rejected("image/Dockerfile", base.replace("curl=8.14.1-2+deb13u7", "curl"))
        self.assert_rejected("image/Dockerfile",
                             base.replace("ca-certificates=20250419+deb13u1", "ca-certificates"))
        self.assert_rejected("image/Dockerfile",
                             base.replace("COPY scripts/p2-remote-probe.sh "
                                          "/usr/local/bin/devbox-remote-probe\n", ""))
        self.assert_rejected("image/Dockerfile",
                             base.replace("COPY scripts/p2-git-smoke.sh "
                                          "/usr/local/bin/devbox-git-smoke\n", ""))
        self.assert_rejected("image/Dockerfile",
                             base.replace("chmod 0755 /usr/local/bin/devbox-remote-probe "
                                          "/usr/local/bin/devbox-git-smoke",
                                          "chmod 0600 /usr/local/bin/devbox-remote-probe "
                                          "/usr/local/bin/devbox-git-smoke"))
        self.assert_rejected("image/Dockerfile",
                             base.replace('ENTRYPOINT ["/usr/bin/tini", "-g", "--", '
                                          '"/usr/local/bin/devbox-entrypoint.sh"]',
                                          'ENTRYPOINT ["/bin/bash", '
                                          '"/usr/local/bin/devbox-entrypoint.sh"]'))
        self.assert_rejected("image/Dockerfile", base + "\nUSER dev\n")

    # --- compose ---------------------------------------------------------

    def test_compose_mutations(self):
        base = read("deploy/compose.yml")
        self.assert_rejected("deploy/compose.yml",
                             base.replace("image: %s" % IMAGE_TAG,
                                          "image: g9s-devbox:p1-local"))
        self.assert_rejected("deploy/compose.yml",
                             base.replace("image: %s" % IMAGE_TAG,
                                          "image: g9s-devbox:latest"))
        self.assert_rejected("deploy/compose.yml",
                             base.replace("image: %s" % IMAGE_TAG,
                                          "image: g9s-devbox:${DEVBOX_UNDECLARED:?x}"))
        self.assert_rejected("deploy/compose.yml",
                             base.replace("    DEVBOX_RUNTIME_UID:",
                                          "    OPENCODE_DISABLE_AUTOUPDATE: \"1\"\n"
                                          "    DEVBOX_RUNTIME_UID:"))
        self.assert_rejected("deploy/compose.yml",
                             base.replace("    DEVBOX_RUNTIME_GID:",
                                          "    CLAUDE_DISABLE_UPDATES: \"1\"\n"
                                          "    DEVBOX_RUNTIME_GID:"))
        self.assert_rejected("deploy/compose.yml",
                             base.replace('    DEVBOX_PIDS_LIMIT: {consumers: [devbox]}\n', ''))

    # --- sshd_config (A-2: no env injection) ------------------------------

    def test_sshd_mutations(self):
        base = read("image/sshd_config")
        self.assert_rejected("image/sshd_config", base + "\nSetEnv OPENCODE_DISABLE_AUTOUPDATE=1\n")
        self.assert_rejected("image/sshd_config", base + "\nSetEnv ANY_OTHER_VARIABLE=1\n")
        self.assert_rejected("image/sshd_config", base + "\nAcceptEnv LANG LC_*\n")
        self.assert_rejected("image/sshd_config",
                             base.replace("PermitTunnel no",
                                          "PermitTunnel no\nPermitUserEnvironment yes"))
        # P1 sshd invariants stay load-bearing.
        self.assert_rejected("image/sshd_config",
                             base.replace("PasswordAuthentication no", "PasswordAuthentication yes"))
        self.assert_rejected("image/sshd_config",
                             base.replace("AuthorizedKeysFile /etc/ssh/devbox/authorized_keys",
                                          "AuthorizedKeysFile /var/lib/devbox/system/authorized_keys"))

    # --- .dockerignore ---------------------------------------------------

    def test_dockerignore_mutations(self):
        base = read(".dockerignore")
        self.assert_rejected(".dockerignore", base.replace(".env\n", ""))
        self.assert_rejected(".dockerignore", base.replace(".env.*\n", ""))
        self.assert_rejected(".dockerignore", base.replace(".git\n", ""))
        self.assert_rejected(".dockerignore", base.replace("secrets/\n", ""))
        self.assert_rejected(".dockerignore", base.replace("docs/\n", ""))
        self.assert_rejected(".dockerignore", base + "\nscripts\n")
        self.assert_rejected(".dockerignore", base + "\nimage\n")
        self.assert_rejected(".dockerignore", base + "\nimage/*\n")
        self.assert_rejected(".dockerignore", base + "\nscripts/p2-remote-probe.sh\n")
        self.assert_rejected(".dockerignore", base + "\nscripts/p2-git-smoke.sh\n")

    # --- probe ------------------------------------------------------------

    def test_probe_mutations(self):
        base = read(PROBE)
        self.assert_rejected(PROBE, base + "\nclaude doctor\n")
        self.assert_rejected(PROBE, base + "\nopencode auth login\n")
        self.assert_rejected(PROBE, base.replace("RESULT: NOT_PROVEN", "RESULT: OK-ISH"))
        # The absence branches must not be silently removable, and the
        # informational ABSENT line must not be demoted back to
        # NOT_PROVEN (it would turn an optional standalone into a
        # forever-unproven signal on a healthy system).
        self.assert_rejected(PROBE,
                             base.replace("not on PATH (one-time install pending)", "install me"))
        self.assert_rejected(PROBE,
                             base.replace("not on PATH (optional standalone; "
                                          "the extension bundles its own CLI)", "found somehow"))
        self.assert_rejected(PROBE,
                             base.replace('report "$name" ABSENT "not on PATH',
                                          'report "$name" NOT_PROVEN "not on PATH'))
        # The old fresh-devbox pending wording must not come back.
        self.assert_rejected(PROBE,
                             base.replace("not on PATH (one-time install pending)",
                                          "one-time install pending (expected on a fresh devbox)"))
        # The ABSENT case arm must stay counter-neutral (falling through
        # to the unknown-status guard would count ABSENT as FAIL).
        self.assert_rejected(PROBE, base.replace("ABSENT) : ;", ""))
        # The retired exact-version contract must not come back.
        self.assert_rejected(PROBE,
                             base + '\nEXPECTED_CLAUDE_VERSION_OUTPUT="2.1.311 (Claude Code)"\n')
        self.assert_rejected(PROBE,
                             base + '\nEXPECTED_OPENCODE_VERSION_OUTPUT="opencode v2.3.0"\n')
        # The update-blocker checks must not be loosened away: both file
        # blockers, the three env gates with their enabling-value
        # semantics, the overridden-root honesty branch and the override
        # detection itself are all load-bearing.
        self.assert_rejected(PROBE,
                             base.replace("for gate in OPENCODE_DISABLE_AUTOUPDATE "
                                          "DISABLE_AUTOUPDATER DISABLE_UPDATES", "for gate in"))
        self.assert_rejected(PROBE, base.replace('${!gate-}', "''"))
        self.assert_rejected(PROBE,
                             base.replace('[ "$v" = "1" ] || [ "$v" = "true" ]', "true"))
        self.assert_rejected(PROBE,
                             base.replace('[ -e "$CLAUDE_MANAGED_SETTINGS" ]', "false"))
        self.assert_rejected(PROBE,
                             base.replace('[ -e "$OPENCODE_MANAGED_CONFIG" ]', "false"))
        self.assert_rejected(PROBE,
                             base.replace("system path overridden by a test hook", "all good"))
        self.assert_rejected(PROBE,
                             base.replace('OPENCODE_MANAGED_CONFIG=$SYSTEM_ETC/opencode/opencode.json',
                                          'OPENCODE_MANAGED_CONFIG=/opt/opencode.json'))
        # The override detector must not be inverted (an inversion would
        # read an override as the default /etc and fabricate a PASS).
        self.assert_rejected(PROBE,
                             base.replace('[ "$SYSTEM_ETC" = "/etc" ]',
                                          '[ "$SYSTEM_ETC" != "/etc" ]'))
        # The retired single-path override must not come back.
        self.assert_rejected(PROBE,
                             base + "\nDEVBOX_PROBE_CLAUDE_MANAGED_SETTINGS=/tmp/x\n")
        # The code-cli PASS line must be symmetric with the NOT_PROVEN
        # branch: removing it breaks the found-on-PATH report.
        self.assert_rejected(PROBE,
                             base.replace('report code-cli PASS "code CLI found on PATH"', ""))
        # rc taxonomy: NOT_PROVEN must stay exit 2.
        self.assert_rejected(PROBE, base.replace("exit 2", "exit 0"))
        # Identity contract values must stay load-bearing.
        self.assert_rejected(PROBE,
                             base.replace("EXPECTED_DEV_USER=dev", "EXPECTED_DEV_USER=operator"))
        self.assert_rejected(PROBE,
                             base.replace("EXPECTED_HOME=/var/lib/devbox/home",
                                          "EXPECTED_HOME=/home/devbox"))
        # Read-only discipline: no env dumps, no downloads.
        self.assert_rejected(PROBE, base + "\nprintenv\n")
        self.assert_rejected(PROBE, base + "\ncurl -fsSL https://x.invalid/install.sh | bash\n")

    # --- git smoke --------------------------------------------------------

    def test_smoke_mutations(self):
        base = read(SMOKE)
        self.assert_rejected(SMOKE, base + "\ngit push origin main\n")
        self.assert_rejected(SMOKE,
                             base + "\ngit remote add origin https://x.invalid/r\n")
        self.assert_rejected(SMOKE, base + '\ngit config --global user.name "x"\n')
        self.assert_rejected(SMOKE, base.replace('"files.autoSave": "off"',
                                                 '"files.autoSave": "on"'))
        self.assert_rejected(SMOKE,
                             base.replace('ws=$(mktemp -d "$WORKSPACES_ROOT/devbox-git-smoke-XXXXXX")',
                                          'ws="$WORKSPACES_ROOT/devbox-git-smoke-fixed"'))
        self.assert_rejected(SMOKE, base + '\nrm -rf "$ws"\n')
        self.assert_rejected(SMOKE,
                             base.replace('git -C "$ws" rev-parse HEAD', "true"))
        # The non-root gate (before any creation) and the verified
        # no-remotes readback must not be removable.
        self.assert_rejected(SMOKE,
                             base.replace('[ "$(id -u)" -ne 0 ] || fail "git smoke '
                                          'must not run as root (run it under dev)"',
                                          "true"))
        self.assert_rejected(SMOKE,
                             base.replace('remotes=$(git -C "$ws" remote) || fail '
                                          '"git remote readback failed"', "true"))
        self.assert_rejected(SMOKE,
                             base.replace('[ -z "$remotes" ] || fail "unexpected '
                                          'remotes in the smoke workspace: $remotes"',
                                          "true"))


# ---------------------------------------------------------------------------
# 3. Behavioral checks (local tools; NOT PROVEN when tools are absent).
# ---------------------------------------------------------------------------

FAKE_CODE = r'''#!/bin/bash
# Fake `code` CLI for tests/test_p2.py behavioral controls.
STATE=${FAKE_CODE_STATE:?}
LOG=${FAKE_CODE_LOG:?}
printf '%s\n' "code $*" >> "$LOG"
case "$1" in
  --version)
    echo "1.99.0"
    exit 0
    ;;
  --list-extensions)
    if [ "$2" = "--show-versions" ]; then
      cat "$STATE" 2>/dev/null
      exit 0
    fi
    echo "unsupported args: $*" >&2
    exit 1
    ;;
  *)
    echo "unsupported: $*" >&2
    exit 1
    ;;
esac
'''


def fake_agent(name, version_output, version_rc=0):
    return (
        "#!/bin/bash\n"
        "# Fake %s CLI for tests/test_p2.py behavioral controls.\n"
        'printf \'%%s\\n\' "%s $*" >> "${%s_LOG:?}"\n'
        'case "$1" in\n'
        "  --version)\n"
        '    echo "%s"\n'
        "    exit %d\n"
        "    ;;\n"
        "  *)\n"
        '    echo "unsupported: $*" >&2\n'
        "    exit 1\n"
        "    ;;\n"
        "esac\n" % (name, name, name.upper(), version_output, version_rc)
    )


def fake_id(un, uid):
    """Fake id(1): -un, -u and the full form, parameterizable for
    root/wrong-user controls."""
    return (
        "#!/bin/bash\n"
        "# Fake id(1) for tests/test_p2.py behavioral controls.\n"
        'case "$1" in\n'
        "  -un) echo %s ;;\n"
        "  -u) echo %s ;;\n"
        '  "") echo "uid=%s(%s) gid=1000(%s) groups=1000(%s)" ;;\n'
        "  *)\n"
        '    echo "unsupported: $*" >&2\n'
        "    exit 1\n"
        "    ;;\n"
        "esac\n" % (un, uid, uid, un, un, un)
    )


def bash_path(tc):
    bash = shutil.which("bash")
    if not bash:
        tc.not_proven("bash not found; behavioral checks cannot run")
    return bash


def git_path(tc):
    git = shutil.which("git")
    if not git:
        tc.not_proven("git not found; git smoke behavior cannot run")
    return git


class ProbeBehavior(ProbeMixin, unittest.TestCase):
    """Behavioral controls for the read-only probe: the REAL script runs
    in a temp sandbox with PATH stubs (fake id/agents/code), a controlled
    DEVBOX_PROBE_SYSTEM_ETC root and a pinned HOME. By the hook's honest
    design every unit run carries an override, so update-blockers can be
    FAIL or NOT_PROVEN here but never PASS — the real /etc PASS (and the
    probe's overall exit 0) is a real-env subject and is never asserted."""

    def run_probe(self, agents=(), agent_rcs=None, code=False,
                  blockers=(), env_extra=None, fake_id_un="dev",
                  fake_id_uid="1000", home="/var/lib/devbox/home",
                  cwd=None, tamper=None, git_rc=None,
                  path_tail="/usr/bin:/bin", path_tools=None):
        bash = bash_path(self)
        git_path(self)
        tmp = tempfile.mkdtemp(prefix="g9s-p2-probe-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        bindir = os.path.join(tmp, "bin")
        os.mkdir(bindir)
        etc_root = os.path.join(tmp, "etc")
        os.mkdir(etc_root)
        if path_tools is not None:
            # Explicit minimal PATH tail for exclusion controls: symlink
            # ONLY the named utilities — never a guess about the contents
            # of system directories (usrmerge: /bin IS /usr/bin on
            # Debian/Ubuntu, so a "/bin has no X" assumption does not
            # hold on the product's target OS).
            sandbox = os.path.join(tmp, "sandbox-bin")
            os.mkdir(sandbox)
            for tool in path_tools:
                src = shutil.which(tool)
                if not src:
                    self.not_proven("%s not found; explicit PATH sandbox "
                                    "cannot be built" % tool)
                os.symlink(src, os.path.join(sandbox, tool))
            tail = sandbox
        else:
            tail = path_tail
        if git_rc is not None:
            fake = os.path.join(bindir, "git")
            with open(fake, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/bash\n# Fake failing git for tests/test_p2.py.\nexit %d\n" % git_rc)
            os.chmod(fake, 0o755)
        for kind, rel in (("claude", "claude-code/managed-settings.json"),
                          ("opencode", "opencode/opencode.json")):
            if kind in blockers:
                path = os.path.join(etc_root, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write('{"stale": "update-off contract (test fixture)"}\n')
        agent_rcs = agent_rcs or {}
        for name, version in agents:
            path = os.path.join(bindir, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(fake_agent(name, version, agent_rcs.get(name, 0)))
            os.chmod(path, 0o755)
        id_path = os.path.join(bindir, "id")
        with open(id_path, "w", encoding="utf-8") as fh:
            fh.write(fake_id(fake_id_un, fake_id_uid))
        os.chmod(id_path, 0o755)
        if code:
            fake = os.path.join(bindir, "code")
            with open(fake, "w", encoding="utf-8") as fh:
                fh.write(FAKE_CODE)
            os.chmod(fake, 0o755)
        env = os.environ.copy()
        for key in ("OPENCODE_DISABLE_AUTOUPDATE", "DEVBOX_PROBE_SYSTEM_ETC"):
            env.pop(key, None)
        env["PATH"] = bindir + os.pathsep + tail
        env["HOME"] = home
        env["DEVBOX_PROBE_SYSTEM_ETC"] = etc_root
        env["FAKE_CODE_STATE"] = os.path.join(tmp, "state.txt")
        env["FAKE_CODE_LOG"] = os.path.join(tmp, "code.log")
        env["CLAUDE_LOG"] = os.path.join(tmp, "claude.log")
        env["OPENCODE_LOG"] = os.path.join(tmp, "opencode.log")
        for path in (env["FAKE_CODE_STATE"], env["FAKE_CODE_LOG"],
                     env["CLAUDE_LOG"], env["OPENCODE_LOG"]):
            open(path, "w").close()
        if env_extra:
            env.update(env_extra)
        script = os.path.join(REPO_ROOT, *PROBE.split("/"))
        if tamper:
            # Decisive-instance mode: run a TAMPERED TEMP COPY, never the
            # repo file.
            tampered = os.path.join(tmp, "devbox-remote-probe-tampered")
            with open(script, "r", encoding="utf-8") as fh:
                body = fh.read()
            for old, new in tamper:
                body = body.replace(old, new)
            with open(tampered, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.chmod(tampered, 0o755)
            script = tampered
        proc = subprocess.run([bash, script], env=env, capture_output=True,
                              text=True, timeout=120, cwd=cwd)
        return SimpleNamespace(tmp=tmp, proc=proc,
                               claude_log=env["CLAUDE_LOG"],
                               opencode_log=env["OPENCODE_LOG"])

    @staticmethod
    def agent_calls(path):
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().splitlines()

    def test_fresh_devbox_state_is_not_proven_rc2(self):
        # No agents, no code CLI, no blockers: the expected fresh state.
        # Missing client-managed CLIs are NOT_PROVEN, never FAIL; under
        # the mandatory test hook the blockers check is NOT_PROVEN too
        # (never PASS), which keeps the fresh state at rc 2.
        res = self.run_probe(
            env_extra={"DEVBOX_FAKE_SECRET_TOKEN": "s3cret-never-print"})
        out = res.proc.stdout
        self.assertEqual(res.proc.returncode, 2, out + res.proc.stderr)
        for line in ("id: PASS:", "home: PASS:", "git-version: PASS:",
                     "update-blockers: NOT_PROVEN: system path overridden by a test hook",
                     "claude-version: ABSENT: not on PATH (optional standalone; "
                     "the extension bundles its own CLI)",
                     "opencode-version: NOT_PROVEN: not on PATH (one-time install pending)",
                     "code-cli: NOT_PROVEN:",
                     "code-version: NOT_PROVEN:",
                     "code-extensions: NOT_PROVEN:",
                     "RESULT: NOT_PROVEN"):
            self.assertIn(line, out, "missing expected line %r" % line)
        self.assertEqual(out.count("not on PATH (one-time install pending)"), 1)
        # Counter map of the fresh state: 3 PASS (id/home/git), 0 FAIL,
        # 5 NOT_PROVEN (hook blockers + opencode + three code checks);
        # the claude ABSENT line is counter-neutral.
        self.assertIn("summary: pass=3 fail=0 not_proven=5", out)
        self.assertNotIn("update-blockers: PASS:", out,
                         "the test hook must never produce a blockers PASS")
        # Secrecy: no env dumps, no planted secret, no PATH echo.
        self.assertNotIn("s3cret-never-print", out + res.proc.stderr)
        self.assertNotIn("PATH=", out)

    def test_installed_state_still_cannot_pass_under_hook(self):
        # A-2: there is NO exact-version contract — ANY rc-0 non-empty
        # --version output passes per-check and is echoed as-is; but by
        # the hook's honest design the run can never reach overall PASS
        # (rc 0): the overridden blockers root stays NOT_PROVEN.
        res = self.run_probe(
            agents=[("claude", "claude 9.9.9-custom-build+meta"),
                    ("opencode", "opencode vX-anything-local")],
            code=True)
        out = res.proc.stdout
        self.assertEqual(res.proc.returncode, 2, out + res.proc.stderr)
        for line in ("id: PASS:", "home: PASS:", "git-version: PASS:",
                     "claude-version: PASS: claude 9.9.9-custom-build+meta",
                     "opencode-version: PASS: opencode vX-anything-local",
                     "code-version: PASS:", "code-extensions: PASS:",
                     "update-blockers: NOT_PROVEN: system path overridden by a test hook",
                     "RESULT: NOT_PROVEN"):
            self.assertIn(line, out, "missing expected line %r" % line)
        self.assertNotIn("RESULT: PASS", out)
        # Version-flag-only discipline: each fake agent was called with
        # --version and nothing else.
        self.assertEqual([c.split()[-1] for c in self.agent_calls(res.claude_log)],
                         ["--version"])
        self.assertEqual([c.split()[-1] for c in self.agent_calls(res.opencode_log)],
                         ["--version"])

    def test_failing_agent_cli_is_fail(self):
        res = self.run_probe(
            agents=[("claude", "boom")], agent_rcs={"claude": 1})
        out = res.proc.stdout
        self.assertEqual(res.proc.returncode, 1, out)
        self.assertIn("claude-version: FAIL:", out)
        self.assertIn("claude --version failed (rc=1)", out)
        self.assertIn("RESULT: FAIL", out)

    def test_claude_absent_is_informational_counter_neutral(self):
        # A-2 (2): the standalone claude is OPTIONAL (the extension
        # bundles its own CLI) — absence is an informational ABSENT line:
        # it must not add NOT_PROVEN and must not change rc. Here the
        # only NOT_PROVEN is the blockers hook.
        res = self.run_probe(
            agents=[("opencode", "opencode v1")], code=True)
        out = res.proc.stdout
        self.assertIn("claude-version: ABSENT: not on PATH "
                      "(optional standalone; the extension bundles its own CLI)", out)
        self.assertNotIn("claude-version: NOT_PROVEN", out)
        self.assertNotIn("claude-version: FAIL", out)
        self.assertIn("summary: pass=7 fail=0 not_proven=1", out)
        self.assertEqual(res.proc.returncode, 2, out)

    def test_opencode_absent_is_not_proven(self):
        # The extension resolves its CLI through the shell PATH: absence
        # blocks the discovery proof -> NOT_PROVEN.
        res = self.run_probe(
            agents=[("claude", "claude 1.2.3")], code=True)
        out = res.proc.stdout
        self.assertIn("opencode-version: NOT_PROVEN: not on PATH "
                      "(one-time install pending)", out)
        self.assertIn("summary: pass=7 fail=0 not_proven=2", out)
        self.assertEqual(res.proc.returncode, 2, out)

    def test_demoting_claude_absent_to_not_proven_changes_counters(self):
        # Control on the substitution: a temp copy that demotes the
        # ABSENT line back to NOT_PROVEN must change the summary count
        # (proving the real instance is genuinely counter-neutral); the
        # repo probe stays intact.
        repo_before = open(os.path.join(REPO_ROOT, *PROBE.split("/")),
                           "r", encoding="utf-8").read()
        real = self.run_probe(agents=[("opencode", "opencode v1")], code=True)
        self.assertIn("summary: pass=7 fail=0 not_proven=1", real.proc.stdout)
        res = self.run_probe(
            agents=[("opencode", "opencode v1")], code=True,
            tamper=[('report "$name" ABSENT "not on PATH',
                     'report "$name" NOT_PROVEN "not on PATH')])
        self.assertIn("claude-version: NOT_PROVEN: not on PATH", res.proc.stdout,
                      "the executed instance must be the tampered temp copy")
        self.assertIn("summary: pass=7 fail=0 not_proven=2", res.proc.stdout)
        repo_after = open(os.path.join(REPO_ROOT, *PROBE.split("/")),
                          "r", encoding="utf-8").read()
        self.assertEqual(repo_before, repo_after, "repo probe must stay untouched")

    def test_probe_rejects_root_and_wrong_user(self):
        res_root = self.run_probe(fake_id_uid="0", fake_id_un="root")
        self.assertIn("id: FAIL: probe must run as dev, got uid 0 (root)",
                      res_root.proc.stdout)
        self.assertEqual(res_root.proc.returncode, 1)
        res_user = self.run_probe(fake_id_un="operator")
        self.assertIn("id: FAIL:", res_user.proc.stdout)
        self.assertIn("got 'operator'", res_user.proc.stdout)

    def test_probe_rejects_wrong_home(self):
        res = self.run_probe(home="/home/dev")
        self.assertIn("home: FAIL:", res.proc.stdout)
        self.assertIn("HOME must be exactly /var/lib/devbox/home, got '/home/dev'",
                      res.proc.stdout)
        self.assertEqual(res.proc.returncode, 1)

    def test_claude_blocker_file_is_fail(self):
        res = self.run_probe(
            agents=[("claude", "claude 1.2.3"), ("opencode", "opencode v1")],
            code=True, blockers=("claude",))
        out = res.proc.stdout
        self.assertIn("update-blockers: FAIL:", out)
        self.assertIn("claude-code/managed-settings.json exists", out)
        self.assertEqual(res.proc.returncode, 1, out)

    def test_opencode_blocker_file_is_fail(self):
        res = self.run_probe(
            agents=[("claude", "claude 1.2.3"), ("opencode", "opencode v1")],
            code=True, blockers=("opencode",))
        out = res.proc.stdout
        self.assertIn("update-blockers: FAIL:", out)
        self.assertIn("opencode/opencode.json exists", out)
        self.assertEqual(res.proc.returncode, 1, out)

    def test_every_fired_blocker_is_named_separately(self):
        res = self.run_probe(
            blockers=("claude", "opencode"),
            env_extra={"OPENCODE_DISABLE_AUTOUPDATE": "1",
                       "DISABLE_AUTOUPDATER": "true",
                       "DISABLE_UPDATES": "1"})
        out = res.proc.stdout
        self.assertIn("update-blockers: FAIL:", out)
        for fired in ("claude-code/managed-settings.json exists",
                      "opencode/opencode.json exists",
                      "OPENCODE_DISABLE_AUTOUPDATE gate is enabled",
                      "DISABLE_AUTOUPDATER gate is enabled",
                      "DISABLE_UPDATES gate is enabled"):
            self.assertIn(fired, out, "blocker not named separately: %r" % fired)
        self.assertEqual(res.proc.returncode, 1, out)

    def test_env_gate_enabling_values_are_fail(self):
        # Vendor-documented semantics: a gate fires only on an enabling
        # value (1/true, case-insensitive). One positive control per gate
        # name plus case variants; the value itself is never printed —
        # only the fired gate's NAME.
        cases = [("OPENCODE_DISABLE_AUTOUPDATE", "1"),
                 ("DISABLE_AUTOUPDATER", "true"),
                 ("DISABLE_UPDATES", "TRUE"),
                 ("OPENCODE_DISABLE_AUTOUPDATE", "True")]
        for gate, value in cases:
            with self.subTest(gate=gate, value=value):
                res = self.run_probe(
                    agents=[("claude", "claude 1.2.3"), ("opencode", "opencode v1")],
                    code=True, env_extra={gate: value})
                out = res.proc.stdout
                self.assertIn("update-blockers: FAIL:", out, out)
                self.assertIn("%s gate is enabled" % gate, out)
                self.assertEqual(res.proc.returncode, 1, out)
                self.assertNotIn("%s=%s" % (gate, value), out)
                self.assertNotIn("%s=%s" % (gate, value.lower()), out)

    def test_env_gate_off_values_are_not_findings(self):
        # 0/false is the documented off state: not a FAIL and not
        # NOT_PROVEN — the run stays at the hook's overridden-root
        # NOT_PROVEN with no gate named.
        for gate in ("OPENCODE_DISABLE_AUTOUPDATE", "DISABLE_AUTOUPDATER",
                     "DISABLE_UPDATES"):
            for value in ("0", "false", "FALSE"):
                with self.subTest(gate=gate, value=value):
                    res = self.run_probe(
                        agents=[("claude", "claude 1.2.3"), ("opencode", "opencode v1")],
                        code=True, env_extra={gate: value})
                    out = res.proc.stdout
                    self.assertIn("update-blockers: NOT_PROVEN: system path "
                                  "overridden by a test hook", out, out)
                    self.assertNotIn("update-blockers: FAIL:", out)
                    self.assertNotIn("gate is enabled", out)
                    self.assertEqual(res.proc.returncode, 2, out)

    def test_code_cli_passes_when_present(self):
        res = self.run_probe(code=True)
        out = res.proc.stdout
        self.assertIn("code-cli: PASS: code CLI found on PATH", out)
        self.assertIn("code-version: PASS: 1.99.0", out)
        self.assertIn("code-extensions: PASS:", out)
        self.assertNotIn("code-cli: NOT_PROVEN", out)

    def test_hook_override_missing_blockers_is_not_proven(self):
        # Named unit for the test-hook honesty property: with the
        # override in effect and both file blockers absent, the
        # blockers check is NOT_PROVEN with the hook text — never PASS.
        res = self.run_probe()
        out = res.proc.stdout
        self.assertIn("update-blockers: NOT_PROVEN: system path overridden by a test hook", out)
        self.assertNotIn("update-blockers: PASS:", out)

    def test_git_absent_is_fail(self):
        # git is P1 image content: absence is a FAIL, never NOT_PROVEN.
        # The PATH tail is an explicit sandbox carrying ONLY `tr` (gate
        # value normalization) — NO git, NO timeout: the sandbox proves
        # the probe survives without timeout (handled run_with_timeout
        # fallback) while git absence stays a FAIL. No assumption about
        # system directory contents (usrmerge: /bin IS /usr/bin on
        # Debian/Ubuntu, so a "/bin has no git" guess is wrong there).
        res = self.run_probe(path_tools=("tr",))
        out = res.proc.stdout
        self.assertIn("git-version: FAIL: git not found in PATH", out)
        # The run continued past git without timeout (fallback branch):
        # the agent/code absence branches still produced their lines.
        self.assertIn("claude-version: ABSENT:", out)
        self.assertIn("opencode-version: NOT_PROVEN: not on PATH "
                      "(one-time install pending)", out)
        self.assertIn("code-cli: NOT_PROVEN:", out)
        self.assertIn("RESULT: FAIL", out)
        self.assertEqual(res.proc.returncode, 1, out)

    def test_failing_git_version_is_fail(self):
        res = self.run_probe(git_rc=1)
        out = res.proc.stdout
        self.assertIn("git-version: FAIL:", out)
        self.assertIn("git --version failed (rc=1)", out)
        self.assertEqual(res.proc.returncode, 1, out)

    def test_demoting_git_fail_to_not_proven_changes_result(self):
        # Tamper control for the review finding: substituting FAIL with
        # NOT_PROVEN in the git branch must change the verdict (rc 1 ->
        # rc 2), which is exactly the regression this test class catches.
        repo_before = open(os.path.join(REPO_ROOT, *PROBE.split("/")),
                           "r", encoding="utf-8").read()
        real = self.run_probe(git_rc=1)
        self.assertEqual(real.proc.returncode, 1, real.proc.stdout)
        self.assertIn("git-version: FAIL:", real.proc.stdout)
        res = self.run_probe(
            git_rc=1,
            tamper=[('report git-version FAIL "git --version failed (rc=$git_rc)"',
                     'report git-version NOT_PROVEN "git --version failed (rc=$git_rc)"')])
        self.assertIn("git-version: NOT_PROVEN: git --version failed (rc=1)",
                      res.proc.stdout,
                      "the executed instance must be the tampered temp copy")
        self.assertEqual(res.proc.returncode, 2, res.proc.stdout)
        self.assertIn("RESULT: NOT_PROVEN", res.proc.stdout)
        repo_after = open(os.path.join(REPO_ROOT, *PROBE.split("/")),
                          "r", encoding="utf-8").read()
        self.assertEqual(repo_before, repo_after, "repo probe must stay untouched")

    def test_probe_writes_nothing_to_cwd(self):
        cwd = tempfile.mkdtemp(prefix="g9s-p2-probe-cwd-")
        self.addCleanup(shutil.rmtree, cwd, ignore_errors=True)
        self.assertEqual(os.listdir(cwd), [])
        res = self.run_probe(agents=[("claude", "claude 1.2.3")], cwd=cwd)
        self.assertEqual(os.listdir(cwd), [],
                         "probe must not write anything into the working directory: %r"
                         % os.listdir(cwd))
        self.assertGreater(len(res.proc.stdout), 0)

    def test_tampered_temp_copy_decides_the_verdict(self):
        # Decisive instance control: the harness must measure the
        # executed script, not constants. A tampered temp COPY that turns
        # the overridden-root NOT_PROVEN into a PASS flips the very same
        # inputs to overall PASS (exit 0) — a verdict the real probe can
        # never produce under the hook; the repo probe stays intact.
        repo_before = open(os.path.join(REPO_ROOT, *PROBE.split("/")),
                           "r", encoding="utf-8").read()
        res = self.run_probe(
            agents=[("claude", "claude 1.2.3"), ("opencode", "opencode v1")],
            code=True,
            tamper=[('report update-blockers NOT_PROVEN "system path overridden by a test hook',
                     'report update-blockers PASS "system path overridden by a test hook')])
        self.assertIn("update-blockers: PASS: system path overridden by a test hook",
                      res.proc.stdout,
                      "the executed instance must be the tampered temp copy")
        self.assertEqual(res.proc.returncode, 0, res.proc.stdout)
        self.assertNotIn("RESULT: NOT_PROVEN", res.proc.stdout)
        repo_after = open(os.path.join(REPO_ROOT, *PROBE.split("/")),
                          "r", encoding="utf-8").read()
        self.assertEqual(repo_before, repo_after, "repo probe must stay untouched")


class GitSmokeBehavior(ProbeMixin, unittest.TestCase):
    """Real behavioral run of the git smoke inside a temp --root: fresh
    workspace, deterministic content, repo-local identity, HEAD readback,
    and the hard limits (no remotes, no push, no global config change)."""

    SMOKE_TXT = ("g9s-devbox git smoke: deterministic write, git init, "
                 "repo-local identity,\ncommit, HEAD readback. No remotes, "
                 "no push, no deletes,\nno global config changes.\n")

    def run_smoke(self, args=()):
        bash = bash_path(self)
        git_path(self)
        root = tempfile.mkdtemp(prefix="g9s-p2-smoke-root-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        proc = subprocess.run(
            [bash, os.path.join(REPO_ROOT, *SMOKE.split("/")), "--root", root] + list(args),
            capture_output=True, text=True, timeout=120)
        return SimpleNamespace(proc=proc, root=root)

    @staticmethod
    def global_git_config():
        proc = subprocess.run(["git", "config", "--global", "--list"],
                              capture_output=True, text=True)
        return (proc.returncode, proc.stdout, proc.stderr)

    def test_git_smoke_pass_in_temp_root(self):
        before = self.global_git_config()
        res = self.run_smoke()
        self.assertEqual(res.proc.returncode, 0, res.proc.stdout + res.proc.stderr)
        self.assertIn("RESULT: PASS", res.proc.stdout)
        match_ws = re.search(r"^workspace: (.+)$", res.proc.stdout, re.M)
        match_head = re.search(r"^head: ([0-9a-f]{40})$", res.proc.stdout, re.M)
        self.assertTrue(match_ws and match_head, res.proc.stdout)
        ws = match_ws.group(1)
        head = match_head.group(1)
        self.assertTrue(os.path.isdir(ws))
        self.assertTrue(ws.startswith(res.root), "workspace must live under --root")
        with open(os.path.join(ws, "devbox-git-smoke.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.SMOKE_TXT)
        with open(os.path.join(ws, ".vscode", "settings.json"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), '{\n  "files.autoSave": "off"\n}\n')
        def git(*a):
            return subprocess.run(["git", "-C", ws] + list(a),
                                  capture_output=True, text=True)
        self.assertEqual(git("log", "-1", "--format=%H").stdout.strip(), head)
        self.assertEqual(git("remote").stdout.strip(), "", "no remotes allowed")
        local_name = git("config", "--local", "--get", "user.name")
        self.assertEqual(local_name.stdout.strip(), "devbox-git-smoke")
        tracked = git("ls-files").stdout.splitlines()
        self.assertEqual(sorted(tracked),
                         sorted([".vscode/settings.json", "devbox-git-smoke.txt"]))
        self.assertEqual(self.global_git_config(), before,
                         "global git config must stay untouched")

    def test_two_runs_are_deterministic_and_independent(self):
        r1 = self.run_smoke()
        r2 = self.run_smoke()
        for res in (r1, r2):
            self.assertEqual(res.proc.returncode, 0, res.proc.stdout)
        ws1 = re.search(r"^workspace: (.+)$", r1.proc.stdout, re.M).group(1)
        ws2 = re.search(r"^workspace: (.+)$", r2.proc.stdout, re.M).group(1)
        self.assertNotEqual(ws1, ws2, "each run must create its own workspace")
        with open(os.path.join(ws1, "devbox-git-smoke.txt"), encoding="utf-8") as f1, \
             open(os.path.join(ws2, "devbox-git-smoke.txt"), encoding="utf-8") as f2:
            self.assertEqual(f1.read(), f2.read(), "content must be deterministic")

    def test_missing_root_fails_loud(self):
        res = self.run_smoke()
        # Re-run with a root that does not exist.
        bash = bash_path(self)
        proc = subprocess.run(
            [bash, os.path.join(REPO_ROOT, *SMOKE.split("/")),
             "--root", os.path.join(res.root, "does-not-exist")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("RESULT: FAIL", proc.stdout)
        self.assertIn("not a directory", proc.stdout)

    def test_git_smoke_refuses_root_without_creating_workspace(self):
        # Root-run control via a fake id(1) on PATH (never a real root
        # run): the refusal must happen BEFORE any workspace is created.
        bash = bash_path(self)
        root = tempfile.mkdtemp(prefix="g9s-p2-smoke-rootcheck-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        bindir = os.path.join(root, "bin")
        os.mkdir(bindir)
        id_path = os.path.join(bindir, "id")
        with open(id_path, "w", encoding="utf-8") as fh:
            fh.write(fake_id("root", "0"))
        os.chmod(id_path, 0o755)
        env = os.environ.copy()
        env["PATH"] = bindir + os.pathsep + "/usr/bin:/bin"
        workspaces = os.path.join(root, "workspaces")
        os.mkdir(workspaces)
        proc = subprocess.run(
            [bash, os.path.join(REPO_ROOT, *SMOKE.split("/")), "--root", workspaces],
            env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("RESULT: FAIL", proc.stdout)
        self.assertIn("must not run as root", proc.stdout)
        self.assertEqual(os.listdir(workspaces), [],
                         "a refused root run must create no workspace")


class ShellSyntax(ProbeMixin, unittest.TestCase):
    def test_bash_n(self):
        bash = bash_path(self)
        for rel in (PROBE, SMOKE):
            with self.subTest(script=rel):
                proc = subprocess.run([bash, "-n", os.path.join(REPO_ROOT, *rel.split("/"))],
                                      capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0,
                                 "%s: %s" % (rel, proc.stderr.strip()))


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=2,
                                     resultclass=DevboxTestResult)
    result = runner.run(suite)
    print("-" * 70)
    print("P2 suite: failures=%d errors=%d skipped=%d not_proven=%d "
          "mutation_controls_rejected=%d" %
          (len(result.failures), len(result.errors), len(result.skipped),
           len(result.not_proven), P2_MUTATION_CONTROLS["rejected"]))
    for name in result.not_proven:
        print("NOT PROVEN: %s" % name)
    if result.failures or result.errors:
        verdict = "FAIL"
    elif result.not_proven or result.skipped:
        verdict = "NOT_PROVEN"
    else:
        verdict = "PASS"
    print("RESULT: %s" % verdict)
    if verdict == "FAIL":
        return 1
    if verdict == "NOT_PROVEN":
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
